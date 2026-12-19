package harden.android;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Durable JSONL event log for Android enforcement, kept free of android.* so JVM tests can cover
 * the dedupe / cap logic. A relaunch loop of the killed foreground activity must not grow the
 * file without bound or re-send the same report every second.
 */
final class EventLogWriter {
    static final long DEDUPE_MS = 30000L;
    static final long MAX_BYTES = 64L * 1024L;
    static final int KEEP_LINES = 50;

    private EventLogWriter() {
    }

    /**
     * Appends one event line. Returns false only when the same signal set is already the last
     * line and was written within {@link #DEDUPE_MS} (suppresses both write and remote report).
     */
    static boolean append(File file, String json, String signalArray) {
        try {
            long age = System.currentTimeMillis() - file.lastModified();
            if (file.isFile() && age >= 0 && age < DEDUPE_MS) {
                String last = readLastLine(file);
                if (last != null && last.endsWith("\"signals\":" + signalArray + "}")) {
                    return false;
                }
            }
            trimIfNeeded(file);
            OutputStream out = new FileOutputStream(file, true);
            try {
                out.write((json + "\n").getBytes(StandardCharsets.UTF_8));
                out.flush();
            } finally {
                out.close();
            }
        } catch (Throwable ignored) {
        }
        return true;
    }

    private static String readLastLine(File file) {
        try {
            BufferedReader r = new BufferedReader(new FileReader(file));
            try {
                String last = null;
                String line;
                while ((line = r.readLine()) != null) {
                    if (line.length() > 0) {
                        last = line;
                    }
                }
                return last;
            } finally {
                r.close();
            }
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void trimIfNeeded(File file) {
        try {
            if (!file.isFile() || file.length() <= MAX_BYTES) {
                return;
            }
            List<String> lines = new ArrayList<String>();
            BufferedReader r = new BufferedReader(new FileReader(file));
            try {
                String line;
                while ((line = r.readLine()) != null) {
                    if (line.length() > 0) {
                        lines.add(line);
                    }
                }
            } finally {
                r.close();
            }
            int from = Math.max(0, lines.size() - KEEP_LINES);
            StringBuilder sb = new StringBuilder();
            for (int i = from; i < lines.size(); i++) {
                sb.append(lines.get(i)).append('\n');
            }
            File tmp = new File(file.getParentFile(), file.getName() + ".tmp");
            OutputStream out = new FileOutputStream(tmp, false);
            try {
                out.write(sb.toString().getBytes(StandardCharsets.UTF_8));
                out.flush();
            } finally {
                out.close();
            }
            if (!tmp.renameTo(file)) {
                //noinspection ResultOfMethodCallIgnored
                file.delete();
                //noinspection ResultOfMethodCallIgnored
                tmp.renameTo(file);
            }
        } catch (Throwable ignored) {
        }
    }
}
