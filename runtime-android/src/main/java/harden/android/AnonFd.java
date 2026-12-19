package harden.android;

/**
 * JNI bridge for the anonymous-fd loader route (B2).
 *
 * <p>Each decrypted dex is written into a 0600 temp file under the app's private data dir and the
 * path is unlinked immediately; the still-open fd backs /proc/self/fd/&lt;fd&gt; in
 * {@link HardenClassLoader}. Decryption itself happens inside libharden.so (T4), so the dex
 * plaintext never enters the Java heap on this route.
 */
final class AnonFd {
    static {
        System.loadLibrary("harden");
    }

    private AnonFd() {
    }

    /**
     * Decrypts "@dex/&lt;index&gt;" natively, creates a 0600 file under {@code dir}, unlinks it,
     * writes the plaintext into the unlinked inode and returns the open fd (or -1 on failure).
     */
    static native int createDex(int index, byte[] blob, byte[] salt, String dir);
}
