package harden.android;

/**
 * Xposed-family framework probes (stock Xposed, EdXposed, LSPosed). Pure Java with no android.*
 * references so the host JVM test suite can drive it with a synthetic class loader and fake stacks.
 *
 * <p>Two independent heuristics, both cheap:
 * <ul>
 *   <li>{@link #classSignal(ClassLoader)}: the Xposed API classes live on the boot class path in
 *       every Xposed-flavoured framework (original Xposed, EdXposed, LSPosed), whether or not a
 *       module targets this app, so a plain {@code Class.forName} without static init is enough to
 *       see the framework. The native probe runs the same check via JNI {@code FindClass} so a
 *       Java-level hook on this class cannot hide it.</li>
 *   <li>{@link #stackSignal(StackTraceElement[])}: hooked stack frames carry
 *       {@code de.robv.android.xposed.*} / {@code org.lsposed.*} frames, and LSPosed / EdXposed
 *       rename hooked methods to {@code LSPHooker_*} / {@code EdHooker_*} (visible whenever our
 *       code runs below a hooked frame). Auxiliary: only fires when a hook is on the call path.</li>
 * </ul>
 *
 * <p>Only a fixed token is returned (never a class or path from the device), matching the
 * token-only privacy rule used by the maps scan.
 */
public final class XposedDetect {
    /** Xposed API classes present on the boot class path of Xposed / EdXposed / LSPosed. */
    static final String[] API_CLASSES = {
            "de.robv.android.xposed.XposedBridge",
            "de.robv.android.xposed.XposedHelpers",
            "de.robv.android.xposed.XC_MethodHook",
    };

    private XposedDetect() {
    }

    /** Returns {@code "xposed-class"} when any Xposed API class resolves, else null. */
    public static String classSignal(ClassLoader loader) {
        for (String name : API_CLASSES) {
            try {
                Class.forName(name, false, loader);
                return "xposed-class";
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    /** Returns {@code "xposed-stack:<token>"} when a stack frame looks like an Xposed hook, else null. */
    public static String stackSignal(StackTraceElement[] trace) {
        if (trace == null) {
            return null;
        }
        for (StackTraceElement frame : trace) {
            if (frame == null) {
                continue;
            }
            String cls = frame.getClassName();
            if (cls != null) {
                if (cls.startsWith("de.robv.android.xposed.") || cls.contains("XposedBridge")) {
                    return "xposed-stack:XposedBridge";
                }
                if (cls.startsWith("org.lsposed.")) {
                    return "xposed-stack:LSPosed";
                }
            }
            String method = frame.getMethodName();
            if (method != null) {
                if (method.startsWith("LSPHooker_")) {
                    return "xposed-stack:LSPHooker_";
                }
                if (method.startsWith("EdHooker_")) {
                    return "xposed-stack:EdHooker_";
                }
            }
        }
        return null;
    }
}
