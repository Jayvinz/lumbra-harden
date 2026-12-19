package harden.jvm;

import java.io.File;
import java.net.URL;
import java.net.URLClassLoader;
import java.security.GeneralSecurityException;
import java.util.LinkedHashSet;
import java.util.regex.Pattern;

/**
 * System class loader installed with {@code -Djava.system.class.loader=harden.jvm.BootClassLoader}.
 *
 * <p>Extends URLClassLoader over the same classpath so that non-protected classes and resources
 * (Compose, Skiko, JNA, Kotlin stdlib, ...) keep loading from the app jars exactly as before.
 * Protected classes live only in {@code harden/container.bin}; {@link #findClass} decrypts and
 * defines them. Removing the {@code -D} option therefore does not "disable" anything: the app
 * simply fails to find its own main class.
 */
public final class BootClassLoader extends URLClassLoader {

    private final Container container;
    private static final java.util.concurrent.atomic.AtomicBoolean SELF_CHECK_DONE =
            new java.util.concurrent.atomic.AtomicBoolean();

    public BootClassLoader(ClassLoader parent) {
        super(classpathUrls(), parent);
        Container c = null;
        try {
            c = Container.shared();
        } catch (Throwable ignored) {
            // No generated KeyMaterial / container: run as a plain URLClassLoader. SelfCheck reports it.
        }
        this.container = c;
        // SelfCheck is deliberately NOT run from this constructor: the JVM instantiates the system
        // class loader during VM init, and java.management / JCA providers via ServiceLoader cannot
        // initialize that early ("not accessible to module java.management during VM init"). It runs
        // once, lazily, the first time a protected class is actually requested.
    }

    private static void maybeSelfCheck() {
        if (SELF_CHECK_DONE.compareAndSet(false, true)) {
            try {
                SelfCheck.logIfSignalled();
            } catch (Throwable ignored) {
            }
        }
    }

    private static URL[] classpathUrls() {
        LinkedHashSet<String> paths = new LinkedHashSet<String>();
        String cp = System.getProperty("java.class.path", "");
        if (cp.length() > 0) {
            for (String p : cp.split(Pattern.quote(File.pathSeparator))) {
                if (p.length() > 0) {
                    paths.add(p);
                }
            }
        }
        if (paths.isEmpty()) {
            try {
                URL own = BootClassLoader.class.getProtectionDomain().getCodeSource().getLocation();
                paths.add(new File(own.toURI()).getAbsolutePath());
            } catch (Throwable ignored) {
            }
        }
        URL[] urls = new URL[paths.size()];
        int i = 0;
        for (String p : paths) {
            try {
                urls[i++] = new File(p).toURI().toURL();
            } catch (Exception e) {
                urls[i++] = null;
            }
        }
        return urls;
    }

    @Override
    protected Class<?> findClass(String name) throws ClassNotFoundException {
        String internalName = name.replace('.', '/');
        if (container != null && container.contains(internalName)) {
            maybeSelfCheck();
            try {
                byte[] bytes = container.bytes(internalName);
                return defineClass(name, bytes, 0, bytes.length);
            } catch (GeneralSecurityException e) {
                throw new ClassNotFoundException(name + " [harden: container integrity check failed]", e);
            }
        }
        return super.findClass(name);
    }
}
