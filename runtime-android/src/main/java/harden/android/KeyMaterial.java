package harden.android;

/**
 * Placeholder so the Android runtime module compiles. The hardener replaces it with a generated
 * class (harden.core.KeyMaterialGenerator, class file version 52 for D8) carrying the per-build
 * container key, the preferred loader route and (when the build was signed with --ks) the
 * SHA-256 of the signing certificate. Same contract as the desktop runtime:
 * 32-byte master() / signingCertSha256(), plus route() = "auto" | "b1" | "b2" | "disk".
 * signingCertSha256() returns a zero-length array when the build carries no certificate pin.
 */
public final class KeyMaterial {
    private KeyMaterial() {
    }

    public static String route() {
        return "auto";
    }

    public static byte[] signingCertSha256() {
        return new byte[0];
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
}
