package harden.jvm;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Startup self-check, run lazily before the first protected class is defined and re-checked
 * periodically afterwards (catches debuggers/tracers attached after startup).
 *
 * <p>Two policies, selected by the per-build generated KeyMaterial:
 * <ul>
 *   <li>report-only (default / debug builds): signals are printed to stderr as
 *       {@code [harden] harden self-check: [...]}; nothing exits or changes app state.</li>
 *   <li>enforcing ({@code enforce=true}, shipping builds): the {@link Enforcer} appends the
 *       event to the local event log, optionally POSTs it to the configured report URL, then
 *       halts the JVM with exit code 87 before any protected class is defined.</li>
 * </ul>
 *
 * <p>Signals cover: launch arguments and agent-related environment variables, the installed
 * system class loader identity, the Ed25519-signed manifest (container hash, every runtime class
 * hash, every embedded native library hash) and the native/Java anti-debug probes.
 */
public final class SelfCheck {
    private static final String MANIFEST_RESOURCE = "harden/manifest.txt";
    private static final String SIGNATURE_RESOURCE = "harden/manifest.sig";
    private static final byte[] ED25519_SPKI_PREFIX = {
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    };
    private static final long RECHECK_DELAY_MS = 4000L;
    private static final long RECHECK_INTERVAL_MS = 10000L;
    private static final String EXPECTED_LOADER = "harden.jvm.BootClassLoader";
    private static final AtomicBoolean RECHECK_SCHEDULED = new AtomicBoolean();
    private static volatile Report last;

    private SelfCheck() {
    }

    public static final class Report {
        private final List<String> signals;

        Report(List<String> signals) {
            this.signals = Collections.unmodifiableList(new ArrayList<String>(signals));
        }

        public boolean ok() {
            return signals.isEmpty();
        }

        public List<String> signals() {
            return signals;
        }

        @Override
        public String toString() {
            return ok() ? "harden self-check: ok" : "harden self-check: " + signals;
        }
    }

    public static Report run() {
        List<String> signals = new ArrayList<String>();
        checkRuntimeArguments(signals);
        checkEnvironment(signals);
        checkClassLoader(signals);
        checkIntegrity(signals);
        checkNativeEnvironment(signals);
        Report r = new Report(signals);
        last = r;
        return r;
    }

    private static void checkNativeEnvironment(List<String> signals) {
        try {
            for (String s : NativeProbe.collect()) {
                if (!signals.contains(s)) {
                    signals.add(s);
                }
            }
        } catch (Throwable ignored) {
            // Native probes are best-effort; absence of native support is not a signal.
        }
    }

    public static Report last() {
        return last;
    }

    public static void logIfSignalled() {
        Report r = run();
        if (!r.ok()) {
            System.err.println("[harden] " + r);
            Enforcer.enforceIfEnabled(r.signals());
        }
        scheduleRecheck();
    }

    /** Periodic re-check on a daemon thread (first after 4s, then every 10s); safe to call twice. */
    private static void scheduleRecheck() {
        if (!RECHECK_SCHEDULED.compareAndSet(false, true)) {
            return;
        }
        try {
            Thread t = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        Thread.sleep(RECHECK_DELAY_MS);
                    } catch (InterruptedException e) {
                        return;
                    }
                    while (true) {
                        try {
                            Report r = SelfCheck.run();
                            if (!r.ok()) {
                                System.err.println("[harden] recheck: " + r);
                                Enforcer.enforceIfEnabled(r.signals());
                            }
                        } catch (Throwable ignored) {
                        }
                        try {
                            Thread.sleep(RECHECK_INTERVAL_MS);
                        } catch (InterruptedException e) {
                            return;
                        }
                    }
                }
            }, "harden-recheck");
            t.setDaemon(true);
            t.start();
        } catch (Throwable ignored) {
        }
    }

    private static void checkRuntimeArguments(List<String> signals) {
        try {
            List<String> args = ManagementFactory.getRuntimeMXBean().getInputArguments();
            boolean loaderSeen = false;
            boolean attachDisabled = false;
            for (String a : args) {
                if (a.startsWith("-Djava.system.class.loader=")
                        && a.contains(EXPECTED_LOADER)) {
                    loaderSeen = true;
                }
                if (a.equals("-XX:+DisableAttachMechanism")) {
                    attachDisabled = true;
                }
                if (a.startsWith("-agentlib") || a.startsWith("-agentpath")
                        || a.startsWith("-javaagent") || a.startsWith("-Xrunjdwp")
                        || a.contains("jdwp")) {
                    signals.add("agent-or-jdwp-option:" + a);
                }
            }
            if (!loaderSeen) {
                signals.add("missing-java-system-class-loader-option");
            }
            if (!attachDisabled) {
                signals.add("missing-disable-attach-mechanism-option");
            }
        } catch (Throwable t) {
            // jlink images without java.management land here; that is a signal, not a crash.
            signals.add("management-api-unavailable:" + t);
        }
    }

    /**
     * JAVA_TOOL_OPTIONS / _JAVA_OPTIONS / JDK_JAVA_OPTIONS are prepended by the launcher and are
     * not always visible in getInputArguments(); an agent or JDWP option hidden there is reported
     * by variable name only (never the value).
     */
    private static void checkEnvironment(List<String> signals) {
        String[] names = { "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS" };
        for (String name : names) {
            String value;
            try {
                value = System.getenv(name);
            } catch (Throwable ignored) {
                continue;
            }
            if (value == null || value.trim().length() == 0) {
                continue;
            }
            for (String tok : value.trim().split("\\s+")) {
                if (tok.startsWith("-agentlib") || tok.startsWith("-agentpath")
                        || tok.startsWith("-javaagent") || tok.startsWith("-Xrunjdwp")
                        || tok.contains("jdwp=")) {
                    signals.add("env-agent-option:" + name);
                    break;
                }
            }
        }
    }

    /** The app must actually run under our loader; a replaced/missing loader is a signal. */
    private static void checkClassLoader(List<String> signals) {
        try {
            ClassLoader sys = ClassLoader.getSystemClassLoader();
            String actual = sys == null ? "null" : sys.getClass().getName();
            if (!EXPECTED_LOADER.equals(actual)) {
                signals.add("unexpected-system-class-loader:" + actual);
            }
        } catch (Throwable t) {
            signals.add("classloader-check-error:" + t);
        }
    }

    private static void checkIntegrity(List<String> signals) {
        try {
            byte[] manifest = readResource(MANIFEST_RESOURCE);
            byte[] signature = readResource(SIGNATURE_RESOURCE);
            if (manifest == null || signature == null) {
                signals.add("manifest-missing");
                return;
            }
            if (!ed25519Verify(KeyMaterial.verifyKey(), manifest, signature)) {
                signals.add("manifest-signature-invalid");
            }
            String text = new String(manifest, StandardCharsets.UTF_8);
            String expected = "sha256=" + sha256Hex(readResource(Container.RESOURCE));
            boolean found = false;
            for (String line : text.split("\n")) {
                if (line.startsWith("container=") && line.equals("container=" + expected)) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                signals.add("container-hash-mismatch");
            }
            // Runtime classes and the patched native library are listed in the signed manifest:
            // patching a runtime class (e.g. to silence a check) changes its jar entry hash.
            for (String line : text.split("\n")) {
                if (!line.startsWith("runtime=")) {
                    continue;
                }
                String rest = line.substring("runtime=".length());
                int eq = rest.lastIndexOf('=');
                if (eq <= 0) {
                    continue;
                }
                String name = rest.substring(0, eq);
                String hash = rest.substring(eq + 1);
                byte[] data = readResource(name);
                if (data == null) {
                    signals.add("runtime-class-missing:" + name);
                } else if (!sha256Hex(data).equalsIgnoreCase(hash)) {
                    signals.add("runtime-class-modified:" + name);
                }
            }
        } catch (Throwable t) {
            signals.add("integrity-check-error:" + t);
        }
    }

    static byte[] readResource(String name) throws Exception {
        ClassLoader loader = SelfCheck.class.getClassLoader();
        InputStream in = loader != null ? loader.getResourceAsStream(name) : ClassLoader.getSystemResourceAsStream(name);
        if (in == null) {
            return null;
        }
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    static boolean ed25519Verify(byte[] rawPublicKey, byte[] message, byte[] signature) throws Exception {
        if (rawPublicKey == null || rawPublicKey.length != 32) {
            return false;
        }
        byte[] spki = new byte[ED25519_SPKI_PREFIX.length + 32];
        System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0, ED25519_SPKI_PREFIX.length);
        System.arraycopy(rawPublicKey, 0, spki, ED25519_SPKI_PREFIX.length, 32);
        PublicKey key = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
        Signature verifier = Signature.getInstance("Ed25519");
        try {
            verifier.initVerify(key);
            verifier.update(message);
            return verifier.verify(signature);
        } catch (java.security.SignatureException e) {
            // Ed25519 providers may throw "Invalid point" for a malformed signature instead of
            // returning false; both mean the same thing here: signature does not verify.
            return false;
        }
    }

    static String sha256Hex(byte[] data) throws Exception {
        if (data == null) {
            throw new IllegalStateException("missing resource");
        }
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(data);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
