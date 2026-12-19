package harden.jvm;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Locale;

/**
 * T4 native security core (JNI). libharden_t4 carries the per-build AES-256 master key in its
 * read-only data (patched by the hardener) and performs HKDF-SHA256 + AES-256-GCM decryption;
 * the master key is never exposed to Java. The native library is embedded in the host jar as
 * {@code harden/jvm/native/<platform>/<lib>} and extracted to a temp file on first use.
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
        String resource = "/harden/jvm/native/" + tag + "/" + libName;
        InputStream in = T4.class.getResourceAsStream(resource);
        if (in == null) {
            throw new IllegalStateException("harden t4 native library missing from jar: " + resource);
        }
        File dir = new File(System.getProperty("java.io.tmpdir", "."), "harden-t4-" + System.nanoTime());
        if (!dir.isDirectory() && !dir.mkdirs()) {
            throw new IllegalStateException("cannot create temp dir for harden t4: " + dir);
        }
        File out = new File(dir, libName);
        try {
            OutputStream os2 = new FileOutputStream(out);
            try {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) {
                    os2.write(buf, 0, n);
                }
                os2.flush();
            } finally {
                os2.close();
            }
        } finally {
            in.close();
        }
        out.deleteOnExit();
        dir.deleteOnExit();
        //noinspection ResultOfMethodCallIgnored
        out.setExecutable(true);
        System.load(out.getAbsolutePath());
    }

    /** Decrypts a container blob with HKDF(master, salt, info) + AES-256-GCM / AAD; null on failure. */
    static native byte[] open(String info, String aad, byte[] blob, byte[] salt);

    /** Native anti-debug probe (Windows x64); returns an empty array on unsupported platforms. */
    static native String[] probe();

    static byte[] decrypt(String info, String aad, byte[] blob, byte[] salt) {
        byte[] plain = open(info, aad, blob, salt);
        if (plain == null) {
            throw new IllegalStateException("harden t4: entry decrypt failed");
        }
        return plain;
    }
}
