package harden.jvm;

/**
 * Placeholder so the runtime module compiles. The hardener never ships this class: it generates
 * a per-build replacement with the same name and signatures using ASM (see
 * harden.core.KeyMaterialGenerator) and writes that into the hardened jar instead.
 *
 * <p>The generated class answers the same static calls: {@code verifyKey()} (32-byte Ed25519
 * public key for the manifest signature), {@code enforce()} (release policy flag),
 * {@code reportUrl()} / {@code reportSecret()} / {@code eventLog()} (reporting configuration;
 * empty strings when not configured). The AES-256 master key is not here: it lives in the T4
 * native library's read-only data (see {@link T4}), patched per build by the hardener.
 */
public final class KeyMaterial {
    private KeyMaterial() {
    }

    public static byte[] verifyKey() {
        throw new IllegalStateException("KeyMaterial placeholder was not replaced by the hardener");
    }

    public static boolean enforce() {
        return false;
    }

    public static String reportUrl() {
        return "";
    }

    public static String reportSecret() {
        return "";
    }

    public static String eventLog() {
        return "";
    }
}
