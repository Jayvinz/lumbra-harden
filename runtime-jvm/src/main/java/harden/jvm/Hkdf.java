package harden.jvm;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * RFC 5869 HKDF with HMAC-SHA-256. Copied verbatim (package aside) into the Android runtime.
 * JDK does not expose HKDF as a standard JCA algorithm on Java 17, and the implementation is
 * small enough that pulling a dependency into the runtime would be the bigger risk.
 */
public final class Hkdf {
    private Hkdf() {
    }

    public static byte[] derive(byte[] ikm, byte[] salt, String info, int length)
            throws GeneralSecurityException {
        if (length <= 0 || length > 255 * 32) {
            throw new IllegalArgumentException("invalid HKDF output length: " + length);
        }
        byte[] effectiveSalt = (salt == null || salt.length == 0) ? new byte[32] : salt;
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(effectiveSalt, "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);

        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        byte[] infoBytes = info.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream out = new ByteArrayOutputStream(length);
        byte[] t = new byte[0];
        int counter = 1;
        while (out.size() < length) {
            mac.reset();
            mac.update(t);
            mac.update(infoBytes);
            mac.update((byte) counter++);
            t = mac.doFinal();
            int take = Math.min(t.length, length - out.size());
            out.write(t, 0, take);
        }
        byte[] result = out.toByteArray();
        Arrays.fill(prk, (byte) 0);
        return result;
    }
}
