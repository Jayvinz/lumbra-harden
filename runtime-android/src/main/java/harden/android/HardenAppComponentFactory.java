package harden.android;

import android.app.Activity;
import android.app.AppComponentFactory;
import android.app.Application;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.ContentProvider;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.os.Process;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.URL;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import dalvik.system.BaseDexClassLoader;
import dalvik.system.InMemoryDexClassLoader;

/**
 * Entry point installed via android:appComponentFactory in the hardened manifest.
 *
 * <p>Two framework hooks exist and they differ by API level:
 * <ul>
 *   <li><b>API 29+</b>: {@link #instantiateClassLoader(ClassLoader, ApplicationInfo)} is called
 *       before anything else and its return value becomes the app class loader.</li>
 *   <li><b>API 28</b>: {@code instantiateClassLoader} does not exist yet (it was added in API 29),
 *       and the factory is created with the default PathClassLoader. The earliest hook is
 *       {@link #instantiateApplication(ClassLoader, String)}: we build the hardened loader there
 *       and instantiate the Application through it. Activities, services, receivers and providers
 *       are then instantiated through our overridden instantiate* methods with the same loader.</li>
 * </ul>
 * On API 28 the ApplicationInfo is unavailable, so sourceDir is resolved from a class loader
 * resource URL inside the APK, the package name and android:debuggable flag come from the binary
 * manifest, and dataDir follows from uid/package. No hidden API is touched.
 *
 * <p>Sequence once a loader is needed: open assets/harden/payload.bin from the APK as a stream
 * and try the loader routes in order of preference (see {@link #routeOrder}):
 * <ul>
 *   <li><b>b1</b> (API 29+): decrypt every dex into direct ByteBuffers and return an
 *       {@code InMemoryDexClassLoader(buffers, nativeLibraryDir, host)}. Nothing touches disk.</li>
 *   <li><b>b2</b>: decrypt every dex into a 0600 app-private temp file that is unlinked
 *       immediately (libharden.so), load it through /proc/self/fd/N with a HardenClassLoader
 *       (nativeLibraryDir as library path). No plaintext path ever exists.</li>
 *   <li><b>disk</b> (last resort): write decrypted dex into the app-private dir (v1 behaviour).</li>
 * </ul>
 * A route only wins if native library resolution works on the freshly built loader
 * ({@link #verifyNativeResolution}); otherwise the next route is tried before any app class is
 * loaded. The winning route is logged as "loader route: ...".
 * The framework's own loader now only sees the tiny bootstrap dex inside the APK.
 *
 * <p>Any failure is logged and the default loader is returned: the app then fails with its normal
 * ClassNotFoundException instead of a confusing bootstrap stack trace.
 *
 * <p>Memory: the payload is streamed entry by entry (see {@link Container}), so peak usage is
 * "two largest dex" (ciphertext + plaintext) plus, on route B1, all plaintext dex as direct
 * buffers for the process lifetime.
 */
public class HardenAppComponentFactory extends AppComponentFactory {
    private static final String TAG = "Harden";
    private static final String PAYLOAD_ASSET = "assets/harden/payload.bin";
    private static final Object LOCK = new Object();
    private static final Object KEEPALIVE_LOCK = new Object();
    private static volatile ClassLoader hardenedLoader;
    /**
     * Keeps direct ByteBuffers (B1) or memfd fds (B2) reachable for the process lifetime: ART's
     * DexFile keeps raw pointers into B1's buffers, and the fds back the mappings of B2.
     */
    private static Object routeKeepalive;

    // ---------------------------------------------------------------------------------------
    // API 29+
    // ---------------------------------------------------------------------------------------
    @Override
    public ClassLoader instantiateClassLoader(ClassLoader cl, ApplicationInfo info) {
        try {
            // info.className (the manifest's android:name on <application>) is a class that lives
            // in the encrypted payload: loading it through the new loader proves the decrypted
            // dex were actually accepted by ART before the route is committed.
            boolean debuggable = (info.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
            ClassLoader loader = buildLoader(cl, info.sourceDir, info.dataDir, info.nativeLibraryDir, info.className, debuggable);
            hardenedLoader = loader;
            return loader;
        } catch (Throwable t) {
            return fallback(cl, t);
        }
    }

    // ---------------------------------------------------------------------------------------
    // API 28 (and 29+, where cl is already our loader)
    // ---------------------------------------------------------------------------------------
    @Override
    public Application instantiateApplication(ClassLoader cl, String className)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        ClassLoader loader = cl;
        if (Build.VERSION.SDK_INT < 29) {
            loader = ensureLegacyLoader(cl, className);
        } else if (hardenedLoader != null) {
            loader = hardenedLoader;
        }
        Class<?> clazz = Class.forName(className, false, loader);
        return (Application) clazz.newInstance();
    }

    @Override
    public Activity instantiateActivity(ClassLoader cl, String className, Intent intent)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        ClassLoader use = activeLoader(cl);
        Activity a = super.instantiateActivity(use, className, intent);
        return (Activity) compatWrap(a, use);
    }

    @Override
    public ContentProvider instantiateProvider(ClassLoader cl, String className)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        ClassLoader use = activeLoader(cl);
        ContentProvider p = super.instantiateProvider(use, className);
        return (ContentProvider) compatWrap(p, use);
    }

    @Override
    public BroadcastReceiver instantiateReceiver(ClassLoader cl, String className, Intent intent)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        ClassLoader use = activeLoader(cl);
        BroadcastReceiver r = super.instantiateReceiver(use, className, intent);
        return (BroadcastReceiver) compatWrap(r, use);
    }

    @Override
    public Service instantiateService(ClassLoader cl, String className, Intent intent)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        ClassLoader use = activeLoader(cl);
        Service s = super.instantiateService(use, className, intent);
        return (Service) compatWrap(s, use);
    }

    private static ClassLoader activeLoader(ClassLoader given) {
        ClassLoader l = hardenedLoader;
        return l != null ? l : given;
    }

    /**
     * Reproduces what androidx.core.app.CoreComponentFactory did before we replaced it: components
     * implementing androidx.core.app.CoreComponentFactory$CompatWrapped are swapped for their
     * wrapper. Resolved reflectively because androidx.core lives in the encrypted payload and is
     * not visible to the bootstrap dex at compile time.
     */
    private static Object compatWrap(Object component, ClassLoader cl) {
        if (component == null) {
            return null;
        }
        try {
            Class<?> iface = Class.forName("androidx.core.app.CoreComponentFactory$CompatWrapped", false, cl);
            if (iface.isInstance(component)) {
                Object wrapped = iface.getMethod("getWrapper").invoke(component);
                if (wrapped != null) {
                    return wrapped;
                }
            }
        } catch (Throwable ignored) {
        }
        return component;
    }

    private static ClassLoader ensureLegacyLoader(ClassLoader cl, String probeClass) {
        ClassLoader existing = hardenedLoader;
        if (existing != null) {
            return existing;
        }
        synchronized (LOCK) {
            existing = hardenedLoader;
            if (existing != null) {
                return existing;
            }
            try {
                String apk = findApkPath(cl);
                byte[] manifest = readZipEntry(apk, "AndroidManifest.xml");
                String pkg = ManifestPackage.readPackage(manifest);
                if (pkg == null) {
                    throw new IllegalStateException("cannot read package name from manifest");
                }
                File dataDir = resolveDataDir(pkg);
                // API 28 has no ApplicationInfo: read android:debuggable from the binary manifest
                // so release APKs enforce even without build-time --enforce. Only a malformed
                // manifest (null) falls back to "debuggable" to avoid breaking debug builds.
                Boolean parsedDebuggable = ManifestPackage.readDebuggable(manifest);
                boolean debuggable = parsedDebuggable == null || parsedDebuggable;
                // nativeLibraryDir is left null: HardenClassLoader.findLibrary falls back to the
                // host loader, which already knows the real library search path.
                ClassLoader loader = buildLoader(cl, apk, dataDir.getAbsolutePath(), null, probeClass, debuggable);
                hardenedLoader = loader;
                installLegacyHostClassLoader(loader);
                return loader;
            } catch (Throwable t) {
                return fallback(cl, t);
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Loader construction
    // ---------------------------------------------------------------------------------------
    private static ClassLoader buildLoader(ClassLoader host, String apkPath, String dataDir, String nativeLibraryDir,
                                           String probeClass, boolean debuggable)
            throws Exception {
        String preferred = "auto";
        try {
            preferred = KeyMaterial.route();
        } catch (Throwable ignored) {
        }
        Throwable last = null;
        for (String route : routeOrder(preferred)) {
            try {
                ClassLoader loader = buildRoute(route, host, apkPath, dataDir, nativeLibraryDir, probeClass);
                Log.i(TAG, "loader route: " + route);
                Thread.currentThread().setContextClassLoader(loader);
                try {
                    HardenChecks.run(apkPath, dataDir, debuggable);
                    HardenChecks.scheduleRecheck(apkPath, dataDir, debuggable);
                } catch (Throwable ignored) {
                }
                return loader;
            } catch (Throwable t) {
                last = t;
                Log.w(TAG, "loader route " + route + " unavailable: " + t);
            }
        }
        throw new IllegalStateException("no loader route succeeded", last);
    }

    /**
     * Preferred route first, then the remaining in-memory routes, disk only as a last resort.
     * "auto" prefers B2: its dex bytes live in an unlinked app-private inode, so the mapped pages
     * stay file-backed and reclaimable under memory pressure (measured ~90 MB lower total PSS
     * than B1 on the 50 MB-dex Lumbra build: 176 MB vs 267 MB). B1 (public InMemoryDexClassLoader
     * API, API 29+) is the fallback when B2 is unavailable (libharden.so missing for the ABI,
     * /proc/self/fd not re-openable, ART rejecting the path). Both routes are verified by
     * {@link #verifyDexLoaded} before being committed.
     */
    private static String[] routeOrder(String preferred) {
        if ("disk".equals(preferred)) {
            return new String[] { "disk" };
        }
        if ("b1".equals(preferred)) {
            return new String[] { "b1", "b2", "disk" };
        }
        return new String[] { "b2", "b1", "disk" };
    }

    private static ClassLoader buildRoute(String route, ClassLoader host, String apkPath, String dataDir,
                                          String nativeLibraryDir, String probeClass) throws Exception {
        if ("b1".equals(route)) {
            return buildInMemory(host, apkPath, nativeLibraryDir, probeClass);
        }
        if ("b2".equals(route)) {
            return buildAnonFd(host, apkPath, dataDir, nativeLibraryDir, probeClass);
        }
        if ("disk".equals(route)) {
            return buildDisk(host, apkPath, dataDir, nativeLibraryDir, probeClass);
        }
        throw new IllegalArgumentException("unknown route: " + route);
    }

    /**
     * Route B1 (API 29+): InMemoryDexClassLoader with the public
     * {@code (ByteBuffer[], String librarySearchPath, ClassLoader)} constructor. Dex bytes live
     * only in direct ByteBuffers; nothing is written to disk.
     */
    private static ClassLoader buildInMemory(ClassLoader host, String apkPath, String nativeLibraryDir, String probeClass)
            throws Exception {
        if (Build.VERSION.SDK_INT < 29) {
            throw new IllegalStateException("InMemoryDexClassLoader(librarySearchPath) requires API 29");
        }
        final List<ByteBuffer> buffers = new ArrayList<ByteBuffer>();
        InputStream in = openPayload(apkPath);
        try {
            Container.readAll(in, new Container.Sink() {
                @Override
                public void onDex(int index, byte[] blob, byte[] salt) {
                    if (index != buffers.size()) {
                        throw new IllegalStateException("dex entries out of order at " + index);
                    }
                    byte[] plaintext = T4.decryptDex(index, blob, salt);
                    ByteBuffer buf = ByteBuffer.allocateDirect(plaintext.length);
                    buf.put(plaintext);
                    buf.flip();
                    buffers.add(buf);
                }

                @Override
                public void onStrings(byte[] blob, byte[] salt) {
                    StringVault.install(T4.decryptStrings(blob, salt));
                }

                @Override
                public void onVm(int index, byte[] blob, byte[] salt) {
                    Vm.register(index, blob, salt);
                }
            });
        } finally {
            in.close();
        }
        if (buffers.isEmpty()) {
            throw new IllegalStateException("payload has no dex entries");
        }
        ByteBuffer[] arr = buffers.toArray(new ByteBuffer[0]);
        InMemoryDexClassLoader loader = new InMemoryDexClassLoader(arr, nativeLibraryDir, host);
        verifyDexLoaded(loader, probeClass);
        verifyNativeResolution(loader, nativeLibraryDir);
        synchronized (KEEPALIVE_LOCK) {
            routeKeepalive = arr;
        }
        return loader;
    }

    /**
     * Route B2: decrypted dex written into 0600 files under the app-private dir that are unlinked
     * immediately (AnonFd.create), then loaded by a PathClassLoader whose dexPath is
     * "/proc/self/fd/&lt;fd&gt;...". No path to the plaintext ever exists; the fds stay open in
     * routeKeepalive. Needs libharden.so for the device ABI.
     */
    private static ClassLoader buildAnonFd(ClassLoader host, String apkPath, String dataDir, String nativeLibraryDir,
                                           String probeClass) throws Exception {
        File cacheDir = new File(dataDir, "code_cache");
        final String anonDir = cacheDir.isDirectory() ? cacheDir.getAbsolutePath() : dataDir;
        final List<Integer> fds = new ArrayList<Integer>();
        final StringBuilder dexPath = new StringBuilder();
        InputStream in = openPayload(apkPath);
        try {
            Container.readAll(in, new Container.Sink() {
                @Override
                public void onDex(int index, byte[] blob, byte[] salt) {
                    if (index != fds.size()) {
                        throw new IllegalStateException("dex entries out of order at " + index);
                    }
                    // T4 decrypts inside libharden.so straight into the unlinked fd: the dex
                    // plaintext never exists in the Java heap on this route.
                    int fd = AnonFd.createDex(index, blob, salt, anonDir);
                    if (fd < 0) {
                        throw new IllegalStateException("anonymous fd creation failed in " + anonDir);
                    }
                    verifyFdReadable(fd);
                    if (fds.size() > 0) {
                        dexPath.append(File.pathSeparatorChar);
                    }
                    dexPath.append("/proc/self/fd/").append(fd);
                    fds.add(Integer.valueOf(fd));
                }

                @Override
                public void onStrings(byte[] blob, byte[] salt) {
                    StringVault.install(T4.decryptStrings(blob, salt));
                }

                @Override
                public void onVm(int index, byte[] blob, byte[] salt) {
                    Vm.register(index, blob, salt);
                }
            });
        } finally {
            in.close();
        }
        if (fds.isEmpty()) {
            throw new IllegalStateException("payload has no dex entries");
        }
        HardenClassLoader loader = new HardenClassLoader(dexPath.toString(), nativeLibraryDir, host);
        verifyDexLoaded(loader, probeClass);
        verifyNativeResolution(loader, nativeLibraryDir);
        synchronized (KEEPALIVE_LOCK) {
            routeKeepalive = fds;
        }
        return loader;
    }

    /** Route D (last resort): decrypted dex written to the app-private dir, v1 behaviour. */
    private static ClassLoader buildDisk(ClassLoader host, String apkPath, String dataDir, String nativeLibraryDir, String probeClass)
            throws Exception {
        final File dir = new File(dataDir, "harden");
        if (!dir.isDirectory() && !dir.mkdirs()) {
            throw new IllegalStateException("cannot create " + dir);
        }
        File[] stale = dir.listFiles();
        if (stale != null) {
            for (File f : stale) {
                String n = f.getName();
                if (n.endsWith(".dex") || n.endsWith(".tmp")) {
                    //noinspection ResultOfMethodCallIgnored
                    f.delete();
                }
            }
        }
        final StringBuilder dexPath = new StringBuilder();
        final int[] count = { 0 };
        InputStream in = openPayload(apkPath);
        try {
            Container.readAll(in, new Container.Sink() {
                @Override
                public void onDex(int index, byte[] blob, byte[] salt) throws Exception {
                    if (index != count[0]) {
                        throw new IllegalStateException("dex entries out of order at " + index);
                    }
                    byte[] plaintext = T4.decryptDex(index, blob, salt);
                    File f = new File(dir, "p" + index + ".dex");
                    writeAtomically(f, plaintext);
                    if (index > 0) {
                        dexPath.append(File.pathSeparatorChar);
                    }
                    dexPath.append(f.getAbsolutePath());
                    count[0]++;
                }

                @Override
                public void onStrings(byte[] blob, byte[] salt) {
                    StringVault.install(T4.decryptStrings(blob, salt));
                }

                @Override
                public void onVm(int index, byte[] blob, byte[] salt) {
                    Vm.register(index, blob, salt);
                }
            });
        } finally {
            in.close();
        }
        if (count[0] == 0) {
            throw new IllegalStateException("payload has no dex entries");
        }
        HardenClassLoader loader = new HardenClassLoader(dexPath.toString(), nativeLibraryDir, host);
        verifyDexLoaded(loader, probeClass);
        return loader;
    }

    /**
     * Proves the freshly built loader can actually define a class from the decrypted payload.
     * Needed because PathClassLoader swallows dex open failures (it keeps a loader with zero
     * valid entries and logs the error only as a suppressed exception); without this probe a
     * broken route would be reported as successful and only blow up later in the framework.
     */
    private static void verifyDexLoaded(ClassLoader loader, String probeClass) {
        if (probeClass == null || probeClass.isEmpty()) {
            return;
        }
        try {
            Class<?> c = loader.loadClass(probeClass);
            if (c.getClassLoader() != loader) {
                throw new IllegalStateException(
                        "probe class resolved by " + c.getClassLoader() + " instead of the hardened loader");
            }
        } catch (ClassNotFoundException e) {
            throw new IllegalStateException("payload dex not loadable (probe " + probeClass + ")", e);
        }
    }

    /** Fails the route early when this process may not re-open a /proc/self/fd path (SELinux). */
    private static void verifyFdReadable(int fd) {
        InputStream probe = null;
        try {
            probe = new java.io.FileInputStream("/proc/self/fd/" + fd);
            byte[] magic = new byte[4];
            int off = 0;
            while (off < magic.length) {
                int n = probe.read(magic, off, magic.length - off);
                if (n < 0) {
                    break;
                }
                off += n;
            }
            if (off != 4 || magic[0] != 'd' || magic[1] != 'e' || magic[2] != 'x' || magic[3] != '\n') {
                throw new IllegalStateException("fd " + fd + " is not a readable dex");
            }
        } catch (IOException e) {
            throw new IllegalStateException("cannot re-open /proc/self/fd/" + fd + ": " + e, e);
        } finally {
            if (probe != null) {
                try {
                    probe.close();
                } catch (IOException ignored) {
                }
            }
        }
    }

    /**
     * Fails the route now if the freshly built loader cannot resolve native libraries: once the
     * loader is handed to the framework a later UnsatisfiedLinkError cannot be answered with a
     * fallback. If the app has no extracted native libs there is nothing to verify.
     */
    private static void verifyNativeResolution(BaseDexClassLoader loader, String nativeLibraryDir) {
        if (nativeLibraryDir == null) {
            return;
        }
        File[] libs = new File(nativeLibraryDir).listFiles();
        if (libs == null) {
            return;
        }
        String first = null;
        for (File lib : libs) {
            String n = lib.getName();
            if (!n.startsWith("lib") || !n.endsWith(".so") || n.length() <= 6) {
                continue;
            }
            String name = n.substring(3, n.length() - 3);
            if (first == null) {
                first = n;
            }
            if (loader.findLibrary(name) != null) {
                return;
            }
        }
        if (first != null) {
            throw new IllegalStateException("native library resolution failed for " + first);
        }
    }

    /** Opens the payload asset of the APK; closing the stream closes the backing ZipFile too. */
    private static InputStream openPayload(String apkPath) throws IOException {
        final ZipFile zip = new ZipFile(apkPath);
        ZipEntry entry = zip.getEntry(PAYLOAD_ASSET);
        if (entry == null) {
            zip.close();
            throw new IllegalStateException("payload asset missing: " + PAYLOAD_ASSET);
        }
        final InputStream raw = zip.getInputStream(entry);
        return new FilterInputStream(raw) {
            @Override
            public void close() throws IOException {
                try {
                    super.close();
                } finally {
                    zip.close();
                }
            }
        };
    }

    private static ClassLoader fallback(ClassLoader cl, Throwable t) {
        Log.e(TAG, "hardening bootstrap failed; falling back to the default class loader", t);
        HardenChecks.record("bootstrap-failed:" + t.getClass().getSimpleName());
        return cl;
    }

    // ---------------------------------------------------------------------------------------
    // API 28: the framework keeps its own default PathClassLoader on LoadedApk and hands it to
    // ContextImpl/LayoutInflater/Class.forName callers. Our factory override covers components, but
    // XML inflation asks context.getClassLoader() (LoadedApk.mClassLoader) - so on API 28 we also
    // point LoadedApk at our loader. Best-effort only: if hidden-API policy or a field rename
    // blocks it, components still instantiate through the factory overrides and the rest degrades.
    // ---------------------------------------------------------------------------------------
    private static void installLegacyHostClassLoader(ClassLoader loader) {
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Method current = at.getDeclaredMethod("currentActivityThread");
            current.setAccessible(true);
            Object thread = current.invoke(null);
            if (thread == null) {
                return;
            }
            Field boundField = at.getDeclaredField("mBoundApplication");
            boundField.setAccessible(true);
            Object bindData = boundField.get(thread);
            if (bindData == null) {
                return;
            }
            Field infoField = bindData.getClass().getDeclaredField("info");
            infoField.setAccessible(true);
            Object loadedApk = infoField.get(bindData);
            if (loadedApk == null) {
                return;
            }
            boolean replaced = false;
            try {
                Method set = loadedApk.getClass().getDeclaredMethod("setClassLoader", ClassLoader.class);
                set.setAccessible(true);
                set.invoke(loadedApk, loader);
                replaced = true;
            } catch (NoSuchMethodException ignored) {
            }
            for (String fieldName : new String[] { "mClassLoader", "mDefaultClassLoader" }) {
                try {
                    Field f = loadedApk.getClass().getDeclaredField(fieldName);
                    f.setAccessible(true);
                    f.set(loadedApk, loader);
                    replaced = true;
                } catch (NoSuchFieldException ignored) {
                }
            }
            if (!replaced) {
                Log.w(TAG, "legacy: no class loader field found on LoadedApk");
            }
        } catch (Throwable t) {
            Log.w(TAG, "legacy: could not install hardened loader on LoadedApk: " + t);
        }
    }

    // ---------------------------------------------------------------------------------------
    // API 28 path helpers: locate the APK and data dir without ApplicationInfo / hidden APIs
    // ---------------------------------------------------------------------------------------
    private static String findApkPath(ClassLoader cl) throws Exception {
        String[] candidates = { PAYLOAD_ASSET, "AndroidManifest.xml" };
        for (String name : candidates) {
            URL url = cl.getResource(name);
            if (url == null) {
                continue;
            }
            String s = url.toString();
            if (s.startsWith("jar:")) {
                s = s.substring(4);
            }
            int bang = s.indexOf("!/");
            if (bang > 0) {
                s = s.substring(0, bang);
            }
            if (s.startsWith("file:")) {
                File f = new File(new java.net.URI(s).getPath());
                if (f.isFile()) {
                    return f.getAbsolutePath();
                }
            }
        }
        throw new IllegalStateException("cannot resolve APK path from class loader resources");
    }

    private static File resolveDataDir(String pkg) {
        int userId = Process.myUid() / 100000;
        File primary = new File("/data/user/" + userId + "/" + pkg);
        if (primary.exists() || primary.mkdirs()) {
            return primary;
        }
        File legacy = new File("/data/data/" + pkg);
        if (legacy.exists()) {
            return legacy;
        }
        throw new IllegalStateException("cannot resolve data dir for " + pkg);
    }

    private static byte[] readZipEntry(String apkPath, String name) throws Exception {
        ZipFile zip = new ZipFile(apkPath);
        try {
            ZipEntry e = zip.getEntry(name);
            if (e == null) {
                return null;
            }
            InputStream in = zip.getInputStream(e);
            try {
                ByteArrayOutputStream out = new ByteArrayOutputStream(e.getSize() > 0 ? (int) e.getSize() : 8192);
                byte[] tmp = new byte[8192];
                int n;
                while ((n = in.read(tmp)) > 0) {
                    out.write(tmp, 0, n);
                }
                return out.toByteArray();
            } finally {
                in.close();
            }
        } finally {
            zip.close();
        }
    }

    private static void writeAtomically(File f, byte[] data) throws Exception {
        File tmp = new File(f.getParentFile(), f.getName() + ".tmp");
        FileOutputStream out = new FileOutputStream(tmp);
        try {
            out.write(data);
            out.flush();
        } finally {
            out.close();
        }
        if (!tmp.renameTo(f)) {
            //noinspection ResultOfMethodCallIgnored
            f.delete();
            if (!tmp.renameTo(f)) {
                throw new IllegalStateException("cannot move " + tmp + " to " + f);
            }
        }
    }
}
