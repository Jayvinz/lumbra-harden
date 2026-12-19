package harden.android;

/**
 * T4 native key/decryption core. The AES-256 master key lives in libharden.so (patched per build)
 * and never exists as a Java/Dalvik key material method; HKDF-SHA256 + AES-256-GCM run in C.
 */
final class T4 {
    static {
        System.loadLibrary("harden");
    }

    private T4() {
    }

    private static native byte[] openDex(int index, byte[] blob, byte[] salt);

    private static native byte[] openStrings(byte[] blob, byte[] salt);

    private static native byte[] openVm(int index, byte[] blob, byte[] salt);

    /** Decrypts one "@dex/&lt;index&gt;" entry blob (nonce | ciphertext | tag). */
    static byte[] decryptDex(int index, byte[] blob, byte[] salt) {
        byte[] plain = openDex(index, blob, salt);
        if (plain == null) {
            throw new IllegalStateException("harden t4: dex entry " + index + " failed to decrypt");
        }
        return plain;
    }

    /** Decrypts the encrypted string table blob. */
    static byte[] decryptStrings(byte[] blob, byte[] salt) {
        byte[] plain = openStrings(blob, salt);
        if (plain == null) {
            throw new IllegalStateException("harden t4: string table failed to decrypt");
        }
        return plain;
    }

    /** Decrypts one VM program blob ("@vm/&lt;index&gt;"). */
    static byte[] decryptVm(int index, byte[] blob, byte[] salt) {
        byte[] plain = openVm(index, blob, salt);
        if (plain == null) {
            throw new IllegalStateException("harden t4: vm program " + index + " failed to decrypt");
        }
        return plain;
    }
}
