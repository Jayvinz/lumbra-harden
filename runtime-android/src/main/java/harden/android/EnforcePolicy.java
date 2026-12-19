package harden.android;

/**
 * Pure-Java release-policy decision (no android.* references), kept separate so JVM unit tests can
 * cover it without a device.
 */
public final class EnforcePolicy {
    private EnforcePolicy() {
    }

    /**
     * True when a signal must enforce: the build baked {@code --enforce}, or the APK is not
     * debuggable (a release build).
     */
    public static boolean shouldEnforce(boolean enforceFlag, boolean debuggable) {
        return enforceFlag || !debuggable;
    }
}
