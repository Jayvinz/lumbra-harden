package harden.jvm;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;
import java.util.UUID;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Local durable record + optional HTTP report for enforcement events.
 *
 * <p>Every method is best-effort and never throws: a broken filesystem or unreachable endpoint
 * must not stop the caller from halting. The local log is one JSON object per line (JSONL) at
 * {@link #resolveLogFile()}: an absolute path from the generated KeyMaterial, otherwise relative
 * to the platform app-data root, otherwise {@code ~/.harden/harden-events.log}. The remote POST
 * only happens when the build baked a report URL into KeyMaterial.
 */
final class EventReporter {
    private static final int TIMEOUT_MS = 1000;

    private EventReporter() {
    }

    static String buildEvent(List<String> signals) {
        StringBuilder sb = new StringBuilder(256);
        sb.append("{\"time\":\"").append(nowIso()).append('"');
        sb.append(",\"nonce\":\"").append(UUID.randomUUID().toString()).append('"');
        sb.append(",\"platform\":\"jvm\"");
        sb.append(",\"pid\":").append(pid());
        sb.append(",\"os\":\"").append(escape(System.getProperty("os.name", "") + " " + System.getProperty("os.version", ""))).append('"');
        sb.append(",\"java\":\"").append(escape(System.getProperty("java.version", ""))).append('"');
        sb.append(",\"signals\":[");
        for (int i = 0; i < signals.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append('"').append(escape(signals.get(i))).append('"');
        }
        sb.append("]}");
        return sb.toString();
    }

    static void appendLocal(String json) {
        try {
            File file = resolveLogFile();
            File parent = file.getParentFile();
            if (parent != null && !parent.isDirectory()) {
                //noinspection ResultOfMethodCallIgnored
                parent.mkdirs();
            }
            OutputStream out = new FileOutputStream(file, true);
            try {
                out.write((json + "\n").getBytes(StandardCharsets.UTF_8));
                out.flush();
            } finally {
                out.close();
            }
        } catch (Throwable ignored) {
        }
    }

    static void report(String json) {
        String url = "";
        try {
            url = KeyMaterial.reportUrl();
        } catch (Throwable ignored) {
        }
        if (url == null || url.length() == 0) {
            return;
        }
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(url).openConnection();
            conn.setConnectTimeout(TIMEOUT_MS);
            conn.setReadTimeout(TIMEOUT_MS);
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            conn.setRequestProperty("User-Agent", "Lumbra-Harden/1");
            byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
            String timestamp = Long.toString(System.currentTimeMillis());
            conn.setRequestProperty("X-Harden-Timestamp", timestamp);
            String secret = "";
            try {
                secret = KeyMaterial.reportSecret();
            } catch (Throwable ignored) {
            }
            if (secret != null && secret.length() > 0) {
                conn.setRequestProperty("X-Harden-Signature", hmacHex(secret, timestamp + "\n" + json));
            }
            conn.setFixedLengthStreamingMode(bytes.length);
            OutputStream out = conn.getOutputStream();
            try {
                out.write(bytes);
                out.flush();
            } finally {
                out.close();
            }
            conn.getResponseCode();
        } catch (Throwable ignored) {
        } finally {
            if (conn != null) {
                try {
                    conn.disconnect();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    /** HMAC-SHA256 over {@code timestamp + "\n" + body}, lowercase hex. */
    private static String hmacHex(String secret, String data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] out = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder(out.length * 2);
        for (byte b : out) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    static File resolveLogFile() {
        String configured = "";
        try {
            configured = KeyMaterial.eventLog();
        } catch (Throwable ignored) {
        }
        if (configured == null || configured.length() == 0) {
            return new File(new File(System.getProperty("user.home", "."), ".harden"), "harden-events.log");
        }
        File given = new File(configured);
        if (given.isAbsolute()) {
            return given;
        }
        return new File(platformDataRoot(), configured);
    }

    private static File platformDataRoot() {
        String home = System.getProperty("user.home", ".");
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            String local = System.getenv("LOCALAPPDATA");
            return local != null && local.length() > 0 ? new File(local) : new File(home, "AppData/Local");
        }
        if (os.contains("mac") || os.contains("darwin")) {
            return new File(home, "Library/Application Support");
        }
        String xdg = System.getenv("XDG_DATA_HOME");
        return xdg != null && xdg.length() > 0 ? new File(xdg) : new File(home, ".local/share");
    }

    private static long pid() {
        try {
            return ProcessHandle.current().pid();
        } catch (Throwable ignored) {
            return -1L;
        }
    }

    private static String nowIso() {
        SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US);
        fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
        return fmt.format(new Date());
    }

    private static String escape(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(value.length() + 8);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"' || c == '\\') {
                sb.append('\\').append(c);
            } else if (c == '\n') {
                sb.append("\\n");
            } else if (c == '\r') {
                sb.append("\\r");
            } else if (c == '\t') {
                sb.append("\\t");
            } else if (c < 0x20) {
                sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}
