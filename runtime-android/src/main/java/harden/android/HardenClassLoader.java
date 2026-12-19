package harden.android;

import dalvik.system.PathClassLoader;

import java.lang.reflect.Method;

/**
 * The single defining loader for every application class in a hardened APK, used by route B2
 * (dexPath = "/proc/self/fd/&lt;memfd&gt;...") and by the disk fallback (dexPath = decrypted files
 * in the app-private dir), with the original application class loader as parent. The APK itself
 * only ships the bootstrap dex, so the parent never wins for app classes and every app class
 * (including classes loaded later from components, providers, reflection or the TCCL) resolves
 * through this one loader.
 *
 * <p>Why PathClassLoader (which takes a native library search path) and not
 * InMemoryDexClassLoader: {@code System.loadLibrary} asks the defining loader's
 * {@code findLibrary} for the .so path. Route B1 therefore uses the API 29+
 * {@code InMemoryDexClassLoader(ByteBuffer[], String librarySearchPath, ClassLoader)} constructor
 * directly; this class serves the routes that go through a dexPath string (memfd or files) and
 * keeps a fallback to the host loader for the API 28 legacy path where ApplicationInfo (and thus
 * nativeLibraryDir) is not available.
 */
final class HardenClassLoader extends PathClassLoader {
    private static final Method FIND_LIBRARY;
    private final ClassLoader host;

    static {
        Method m = null;
        try {
            m = ClassLoader.class.getDeclaredMethod("findLibrary", String.class);
            m.setAccessible(true);
        } catch (Throwable ignored) {
        }
        FIND_LIBRARY = m;
    }

    HardenClassLoader(String dexPath, String librarySearchPath, ClassLoader host) {
        super(dexPath, librarySearchPath, host);
        this.host = host;
    }

    @Override
    public String findLibrary(String name) {
        String path = super.findLibrary(name);
        if (path != null) {
            return path;
        }
        if (FIND_LIBRARY != null) {
            try {
                return (String) FIND_LIBRARY.invoke(host, name);
            } catch (Throwable ignored) {
            }
        }
        return null;
    }
}
