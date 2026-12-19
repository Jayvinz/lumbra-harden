package harden.android;

/**
 * Thin JNI wrapper around libharden.so's native probe. If the library is absent (no ABI matched,
 * stripped by a packer, ...) every method degrades to a no-op; this class never throws.
 */
final class NativeProbe {
    private static final Object LOCK = new Object();
    private static boolean loaded;
    private static boolean failed;

    private NativeProbe() {
    }

    private static boolean ensureLoaded() {
        synchronized (LOCK) {
            if (loaded) {
                return true;
            }
            if (failed) {
                return false;
            }
            try {
                System.loadLibrary("harden");
                loaded = true;
            } catch (Throwable t) {
                failed = true;
            }
            return loaded;
        }
    }

    private static native String[] probe();

    /** Appends native signals (deduplicated) to {@code out}; never throws. */
    static void collect(java.util.List<String> out) {
        if (!ensureLoaded()) {
            return;
        }
        try {
            String[] signals = probe();
            if (signals == null) {
                return;
            }
            for (String s : signals) {
                if (s != null && s.length() > 0 && !out.contains(s)) {
                    out.add(s);
                }
            }
        } catch (Throwable ignored) {
        }
    }
}
