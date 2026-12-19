package harden.jvm;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Native-layer anti-debug signals for the desktop runtime. Report-only, like everything else in
 * SelfCheck: callers only log the strings.
 *
 * <p>Pure Java covers Linux ({@code TracerPid} in every {@code /proc/self/task/<tid>/status}).
 * Windows and macOS probes live in {@link JnaProbe}, which is only touched when JNA is actually
 * on the runtime classpath (the desktop app image ships JNA; standalone test jars usually do
 * not). Missing JNA therefore degrades to "no native signals", never to a crash.
 */
public final class NativeProbe {
    private NativeProbe() {
    }

    public static List<String> collect() {
        List<String> out = new ArrayList<String>();
        try {
            if (isLinux()) {
                int tracer = linuxTracerPid();
                if (tracer > 0) {
                    add(out, "tracer-pid:" + tracer);
                }
            }
        } catch (Throwable ignored) {
        }
        boolean nativeCovered = false;
        try {
            // T4 native probe (Windows x64): no JNA required, not hidden by hooking JNA bindings.
            String[] nativeSignals = T4.probe();
            if (nativeSignals != null) {
                for (String s : nativeSignals) {
                    add(out, s);
                }
                if (isWindows()) {
                    nativeCovered = true;
                }
            }
        } catch (Throwable ignored) {
        }
        if (!nativeCovered) {
            try {
                Class.forName("com.sun.jna.Native");
                JnaProbe.collect(out);
            } catch (Throwable ignored) {
            }
        }
        return out;
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }

    static void add(List<String> out, String signal) {
        if (signal != null && !out.contains(signal)) {
            out.add(signal);
        }
    }

    private static boolean isLinux() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("linux");
    }

    private static int linuxTracerPid() throws Exception {
        int tracer = readTracerPid(new File("/proc/self/status"));
        if (tracer > 0) {
            return tracer;
        }
        File[] tasks = new File("/proc/self/task").listFiles();
        if (tasks != null) {
            for (File dir : tasks) {
                tracer = readTracerPid(new File(dir, "status"));
                if (tracer > 0) {
                    return tracer;
                }
            }
        }
        return 0;
    }

    private static int readTracerPid(File status) throws Exception {
        if (!status.isFile()) {
            return 0;
        }
        BufferedReader r = new BufferedReader(new FileReader(status));
        try {
            String line;
            while ((line = r.readLine()) != null) {
                if (line.startsWith("TracerPid:")) {
                    return Integer.parseInt(line.substring("TracerPid:".length()).trim());
                }
            }
        } finally {
            r.close();
        }
        return 0;
    }
}
