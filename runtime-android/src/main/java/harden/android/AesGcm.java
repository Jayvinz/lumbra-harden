package harden.android;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

/** AES-256-GCM open, identical parameters to the JVM runtime (96-bit nonce, 128-bit tag). */
public final class AesGcm {
    private AesGcm() {
    }

    public static byte[] open(byte[] key, byte[] nonce, byte[] ciphertext, int offset, int length, byte[] aad)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        if (aad != null && aad.length > 0) {
            cipher.updateAAD(aad);
        }
        // doFinal(input, offset, length) avoids copying the ciphertext slice on the heap.
        return cipher.doFinal(ciphertext, offset, length);
    }
}
