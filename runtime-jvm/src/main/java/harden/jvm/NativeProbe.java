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
 * <p>Signals come from the T4 native probe (Windows / Linux / macOS in native code), which does
 * not depend on JNA and is not silenced by patching a Java helper. Pure-Java Linux {@code
 * TracerPid} scanning is kept as a fallback; {@link JnaProbe} is only touched when T4 is
 * unavailable and JNA happens to be on the runtime classpath. Missing native support therefore
 * degrades to "no native signals", never to a crash.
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
            // T4 native probe (Windows / Linux / macOS): no JNA required, not hidden by hooking JNA.
            String[] nativeSignals = T4.probe();
            if (nativeSignals != null) {
                for (String s : nativeSignals) {
                    add(out, s);
                }
                nativeCovered = true;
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

    private static boolean isLinux() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("linux");
    }

    static void add(List<String> out, String signal) {
        if (signal != null && !out.contains(signal)) {
            out.add(signal);
        }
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
