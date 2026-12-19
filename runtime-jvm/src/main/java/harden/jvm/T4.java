package harden.jvm;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Locale;

/**
 * T4 native security core (JNI). libharden_t4 carries the per-build AES-256 master key in its
 * read-only data (patched by the hardener) and performs HKDF-SHA256 + AES-256-GCM decryption;
 * the master key is never exposed to Java. The native library is embedded in the host jar as
 * {@code harden/jvm/native/<platform>/<lib>} and extracted to a private temp file on first use.
 *
 * <p>Hardening details: the jar entry hash is checked against the signed manifest before the
 * library is loaded; the temp directory/file are created with owner-only POSIX permissions and,
 * on POSIX systems, unlinked immediately after {@code System.load} so no path remains on disk;
 * the JNI entry points are bound by {@code JNI_OnLoad} + {@code RegisterNatives} (no exported
 * {@code Java_harden_jvm_T4_*} symbols).
 */
final class T4 {
    private T4() {
    }

    static {
        try {
            loadNative();
        } catch (Throwable t) {
            throw new ExceptionInInitializerError(t);
        }
    }

    private static void loadNative() throws Exception {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        String tag;
        String libName;
        if (os.contains("win")) {
            tag = "windows-x64";
            libName = "harden_t4.dll";
        } else if (os.contains("mac") || os.contains("darwin")) {
            boolean arm = arch.contains("aarch64") || arch.contains("arm64");
            tag = arm ? "macos-arm64" : "macos-x64";
            libName = "libharden_t4.dylib";
        } else {
            boolean arm = arch.contains("aarch64") || arch.contains("arm64");
            tag = arm ? "linux-arm64" : "linux-x64";
            libName = "libharden_t4.so";
        }
        String resource = "harden/jvm/native/" + tag + "/" + libName;
        InputStream in = T4.class.getResourceAsStream("/" + resource);
        if (in == null) {
            throw new IllegalStateException("harden t4 native library missing from jar: " + resource);
        }
        byte[] lib;
        try {
            lib = readAll(in);
        } finally {
            in.close();
        }
        verifyNativeIntegrity(resource, lib);

        boolean posix = !os.contains("win");
        File dir = new File(System.getProperty("java.io.tmpdir", "."), "harden-t4-" + randomHex(8));
        if (!dir.mkdirs()) {
            throw new IllegalStateException("cannot create temp dir for harden t4: " + dir);
        }
        if (posix) {
            restrict(dir, "rwx------");
        }
        String ext = libName.substring(libName.lastIndexOf('.'));
        File out = new File(dir, "h" + randomHex(6) + ext);
        boolean loaded = false;
        try {
            OutputStream os2 = new FileOutputStream(out);
            try {
                os2.write(lib);
                os2.flush();
            } finally {
                os2.close();
            }
            if (posix) {
                restrict(out, "rw-------");
            }
            System.load(out.getAbsolutePath());
            loaded = true;
        } finally {
            if (!loaded) {
                //noinspection ResultOfMethodCallIgnored
                out.delete();
                //noinspection ResultOfMethodCallIgnored
                dir.delete();
            }
        }
        if (posix) {
            // Unlink while mapped: the library stays loaded, but no path is left on disk.
            //noinspection ResultOfMethodCallIgnored
            out.delete();
            //noinspection ResultOfMethodCallIgnored
            dir.delete();
        } else {
            out.deleteOnExit();
            dir.deleteOnExit();
        }
    }

    /** The manifest lists {@code native=<resource>=<sha256>} for every embedded native library. */
    private static void verifyNativeIntegrity(String resource, byte[] lib) throws Exception {
        byte[] manifest = readResource("harden/manifest.txt");
        if (manifest == null) {
            return; // placeholder/dev runtime without a manifest
        }
        String sha = sha256Hex(lib);
        String prefix = "native=" + resource + "=";
        boolean listed = false;
        for (String line : new String(manifest, StandardCharsets.UTF_8).split("\n")) {
            if (line.startsWith(prefix)) {
                listed = true;
                if (!line.substring(prefix.length()).equalsIgnoreCase(sha)) {
                    throw new IllegalStateException("harden t4: native library integrity check failed");
                }
            }
        }
        if (!listed) {
            throw new IllegalStateException("harden t4: native library not listed in manifest: " + resource);
        }
    }

    private static byte[] readResource(String name) throws Exception {
        InputStream in = T4.class.getResourceAsStream("/" + name);
        if (in == null) {
            return null;
        }
        try {
            return readAll(in);
        } finally {
            in.close();
        }
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    private static String sha256Hex(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(data);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static String randomHex(int bytes) {
        byte[] buf = new byte[bytes];
        new SecureRandom().nextBytes(buf);
        StringBuilder sb = new StringBuilder(bytes * 2);
        for (byte b : buf) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static void restrict(File file, String mode) {
        try {
            Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString(mode));
        } catch (Throwable ignored) {
        }
    }

    /** Decrypts a container blob with HKDF(master, salt, info) + AES-256-GCM / AAD; null on failure. */
    static native byte[] open(String info, String aad, byte[] blob, byte[] salt);

    /** Native anti-debug probe (Windows / Linux / macOS); returns an empty array on other systems. */
    static native String[] probe();

    static byte[] decrypt(String info, String aad, byte[] blob, byte[] salt) {
        byte[] plain = open(info, aad, blob, salt);
        if (plain == null) {
            throw new IllegalStateException("harden t4: entry decrypt failed");
        }
        return plain;
    }
}
