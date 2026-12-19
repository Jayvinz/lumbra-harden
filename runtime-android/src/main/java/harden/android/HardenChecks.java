package harden.android;

import android.os.Build;
import android.os.Process;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TimeZone;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * A3 runtime signals. Everything is logged under the "Harden" tag and kept in {@link #signals()}.
 *
 * <p>Three layers:
 * <ul>
 *   <li>Java probes: Debug.isDebuggerConnected/waitingForDebugger, /proc TracerPid, /proc/self/maps,
 *       Xposed-family class / stack probes ({@link XposedDetect}).</li>
 *   <li>Native probes (libharden.so via {@link NativeProbe}): TracerPid across every thread, maps
 *       scan, JNI FindClass Xposed API check, PR_SET_DUMPABLE(0). Native reads are not hidden by
 *       hooking Java methods.</li>
 *   <li>Signing certificate pin ({@link ApkSigningBlock}): SHA-256 of the APK signing certificate
 *       compared against the digest baked into the generated KeyMaterial (empty = not pinned).</li>
 * </ul>
 *
 * <p>Runs once during bootstrap (before any app class is defined) and once more after a short
 * delay on a daemon thread, so a debugger/tracer attached after startup is still observed.
 *
 * <p>Policy: report-only (Log.w only) on debug builds, unless the hardener was invoked with
 * {@code --enforce}. On release builds (non-debuggable APK) or {@code --enforce} builds, a hit is
 * written to {@code <dataDir>/harden-events.log}, optionally POSTed to the baked-in report URL,
 * and the process is killed (exit code 87) before any app class runs. The local log is capped at
 * 64 KB (last 50 lines kept) and an identical signal set within 30 s is neither appended nor
 * re-reported, so Android relaunching a killed foreground activity cannot loop-fill the disk or
 * flood the report endpoint.
 */
public final class HardenChecks {
    public static final String TAG = "Harden";
    public static final int EXIT_CODE = 87;
    private static final int REPORT_TIMEOUT_MS = 1000;
    private static final String EVENT_LOG_NAME = "harden-events.log";
    private static final Set<String> SIGNALS = Collections.synchronizedSet(new LinkedHashSet<String>());
    private static final Set<String> LOGGED = Collections.synchronizedSet(new LinkedHashSet<String>());
    private static final AtomicBoolean ENFORCING = new AtomicBoolean();
    private static final long RECHECK_DELAY_MS = 4000L;
    private static boolean recheckScheduled;

    private HardenChecks() {
    }

    public static void record(String signal) {
        if (signal != null && signal.length() > 0) {
            SIGNALS.add(signal);
        }
    }

    public static List<String> signals() {
        synchronized (SIGNALS) {
            return Collections.unmodifiableList(new ArrayList<String>(SIGNALS));
        }
    }

    static void run(String apkPath, String dataDir, boolean debuggable) {
        try {
            if (android.os.Debug.isDebuggerConnected() || android.os.Debug.waitingForDebugger()) {
                SIGNALS.add("debugger-connected");
            }
        } catch (Throwable ignored) {
        }
        try {
            int tracerPid = readTracerPid();
            if (tracerPid > 0) {
                SIGNALS.add("tracer-pid:" + tracerPid);
            }
        } catch (Throwable ignored) {
        }
        try {
            String hit = scanMapsForInstrumentation();
            if (hit != null) {
                SIGNALS.add("maps-hit:" + hit);
            }
        } catch (Throwable ignored) {
        }
        try {
            String xposed = XposedDetect.classSignal(HardenChecks.class.getClassLoader());
            if (xposed != null) {
                SIGNALS.add(xposed);
            }
        } catch (Throwable ignored) {
        }
        try {
            String stackHit = XposedDetect.stackSignal(new Throwable().getStackTrace());
            if (stackHit != null) {
                SIGNALS.add(stackHit);
            }
        } catch (Throwable ignored) {
        }
        try {
            List<String> nativeSignals = new ArrayList<String>();
            NativeProbe.collect(nativeSignals);
            for (String s : nativeSignals) {
                if (!SIGNALS.contains(s)) {
                    SIGNALS.add(s);
                }
            }
        } catch (Throwable ignored) {
        }
        if (apkPath != null) {
            verifySigningCert(apkPath);
        }
        logNew();
        maybeEnforce(dataDir, debuggable);
    }

    /** Schedules one delayed re-check (daemon thread); safe to call more than once. */
    static void scheduleRecheck(final String apkPath, final String dataDir, final boolean debuggable) {
        synchronized (HardenChecks.class) {
            if (recheckScheduled) {
                return;
            }
            recheckScheduled = true;
        }
        try {
            Thread t = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        Thread.sleep(RECHECK_DELAY_MS);
                    } catch (InterruptedException ignored) {
                        return;
                    }
                    try {
                        HardenChecks.run(apkPath, dataDir, debuggable);
                    } catch (Throwable ignored) {
                    }
                }
            }, "harden-recheck");
            t.setDaemon(true);
            t.start();
        } catch (Throwable ignored) {
        }
    }

    private static void verifySigningCert(String apkPath) {
        byte[] expected;
        try {
            expected = KeyMaterial.signingCertSha256();
        } catch (Throwable t) {
            return; // no pin generated into this build
        }
        if (expected == null || expected.length != 32) {
            return;
        }
        try {
            byte[] actual = ApkSigningBlock.signingCertSha256(new File(apkPath));
            if (!MessageDigest.isEqual(expected, actual)) {
                SIGNALS.add("signature-mismatch");
            }
        } catch (Throwable t) {
            SIGNALS.add("signature-check-failed:" + t.getClass().getSimpleName());
        }
    }

    private static void logNew() {
        synchronized (SIGNALS) {
            for (String s : SIGNALS) {
                if (LOGGED.add(s)) {
                    Log.w(TAG, "signal: " + s);
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Enforcement (release policy)
    // ---------------------------------------------------------------------------------------

    private static boolean enforcingBuild(boolean debuggable) {
        boolean enforceFlag = false;
        try {
            enforceFlag = KeyMaterial.enforce();
        } catch (Throwable ignored) {
        }
        // API 29+ callers pass ApplicationInfo.FLAG_DEBUGGABLE; API 28 callers pass the value
        // parsed from the binary manifest (<application android:debuggable>).
        return EnforcePolicy.shouldEnforce(enforceFlag, debuggable);
    }

    private static void maybeEnforce(String dataDir, boolean debuggable) {
        List<String> snapshot = signals();
        if (snapshot.isEmpty() || !enforcingBuild(debuggable)) {
            return;
        }
        if (!ENFORCING.compareAndSet(false, true)) {
            return;
        }
        String json = buildEvent(snapshot);
        if (appendLocal(dataDir, json, signalsArray(snapshot))) {
            reportRemote(json);
        }
        try {
            Process.killProcess(Process.myPid());
        } catch (Throwable ignored) {
        }
        System.exit(EXIT_CODE);
    }

    private static String buildEvent(List<String> signals) {
        StringBuilder sb = new StringBuilder(256);
        sb.append("{\"time\":\"").append(nowIso()).append('"');
        sb.append(",\"nonce\":\"").append(UUID.randomUUID().toString()).append('"');
        sb.append(",\"platform\":\"android\"");
        sb.append(",\"sdk\":").append(Build.VERSION.SDK_INT);
        sb.append(",\"pid\":").append(Process.myPid());
        sb.append(",\"signals\":").append(signalsArray(signals));
        sb.append('}');
        return sb.toString();
    }

    private static String signalsArray(List<String> signals) {
        StringBuilder sb = new StringBuilder(64);
        sb.append('[');
        for (int i = 0; i < signals.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append('"').append(escape(signals.get(i))).append('"');
        }
        sb.append(']');
        return sb.toString();
    }

    /**
     * Appends one event line. Returns false only when the same signal set was already recorded
     * within {@link EventLogWriter#DEDUPE_MS}; that suppresses both the write and the remote report.
     */
    private static boolean appendLocal(String dataDir, String json, String signalArray) {
        if (dataDir == null || dataDir.length() == 0) {
            return true;
        }
        return EventLogWriter.append(new File(dataDir, EVENT_LOG_NAME), json, signalArray);
    }

    private static void reportRemote(final String json) {
        String url = "";
        try {
            url = KeyMaterial.reportUrl();
        } catch (Throwable ignored) {
        }
        if (url == null || url.length() == 0) {
            return;
        }
        final String target = url;
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                HttpURLConnection conn = null;
                try {
                    conn = (HttpURLConnection) new URL(target).openConnection();
                    conn.setConnectTimeout(REPORT_TIMEOUT_MS);
                    conn.setReadTimeout(REPORT_TIMEOUT_MS);
                    conn.setRequestMethod("POST");
                    conn.setDoOutput(true);
                    conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                    conn.setRequestProperty("User-Agent", "Lumbra-Harden/1");
                    String timestamp = Long.toString(System.currentTimeMillis());
                    conn.setRequestProperty("X-Harden-Timestamp", timestamp);
                    String secret = "";
                    try {
                        secret = KeyMaterial.reportSecret();
                    } catch (Throwable ignored) {
                    }
                    if (secret != null && secret.length() > 0) {
                        conn.setRequestProperty("X-Harden-Signature", hmacHex(secret, timestamp + "\n" + json));
                    }
                    byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
                    conn.setFixedLengthStreamingMode(bytes.length);
                    OutputStream out = conn.getOutputStream();
                    try {
                        out.write(bytes);
                        out.flush();
                    } finally {
                        out.close();
                    }
                    conn.getResponseCode();
                } catch (Throwable ignored) {
                } finally {
                    if (conn != null) {
                        try {
                            conn.disconnect();
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }
        }, "harden-report");
        t.setDaemon(true);
        t.start();
        try {
            t.join(REPORT_TIMEOUT_MS + 500L);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
    }

    /** HMAC-SHA256 over {@code timestamp + "\n" + body}, lowercase hex. */
    private static String hmacHex(String secret, String data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] out = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder(out.length * 2);
        for (byte b : out) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static String nowIso() {
        SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US);
        fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
        return fmt.format(new Date());
    }

    private static String escape(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(value.length() + 8);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"' || c == '\\') {
                sb.append('\\').append(c);
            } else if (c == '\n') {
                sb.append("\\n");
            } else if (c == '\r') {
                sb.append("\\r");
            } else if (c == '\t') {
                sb.append("\\t");
            } else if (c < 0x20) {
                sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static int readTracerPid() throws Exception {
        BufferedReader r = new BufferedReader(new FileReader("/proc/self/status"));
        try {
            String line;
            while ((line = r.readLine()) != null) {
                if (line.startsWith("TracerPid:")) {
                    return Integer.parseInt(line.substring("TracerPid:".length()).trim());
                }
            }
        } finally {
            r.close();
        }
        return 0;
    }

    // Token order matches libharden.so's scan_maps: more specific tokens first. "zygisk" is the
    // last resort for Zygisk-based LSPosed; on a stock Magisk Zygisk setup it is normally absent
    // from an app's own maps (Zygisk hides itself from app processes).
    private static final String[] INSTRUMENTATION_TOKENS = {
            "frida", "gadget", "liblief", "riru", "xposed", "lsposed", "liblsp", "libzygisk", "zygisk",
    };

    private static String scanMapsForInstrumentation() throws Exception {
        // Low-frequency, once at bootstrap. Deliberately narrow substrings to keep false positives low;
        // only the matched token is reported so map paths (which can contain user/install dirs) never
        // leave the device.
        BufferedReader r = new BufferedReader(new FileReader("/proc/self/maps"));
        try {
            String line;
            while ((line = r.readLine()) != null) {
                for (String token : INSTRUMENTATION_TOKENS) {
                    if (line.contains(token)) {
                        return token;
                    }
                }
            }
        } finally {
            r.close();
        }
        return null;
    }
}
