package harden.jvm;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.nio.charset.StandardCharsets;

/**
 * Decryption target for strings rewritten by the hardener's T2 string pass. Each original
 * {@code LDC "..."} in a protected class becomes {@code LDC id; INVOKESTATIC StringVault.get(I)}.
 * The whole table is decrypted once on first use and held in memory; entries are never re-encrypted.
 */
public final class StringVault {
    private static final Object LOCK = new Object();
    private static volatile String[] table;

    private StringVault() {
    }

    public static String get(int id) {
        String[] t = table;
        if (t == null) {
            synchronized (LOCK) {
                t = table;
                if (t == null) {
                    t = load();
                    table = t;
                }
            }
        }
        return t[id];
    }

    private static String[] load() {
        try {
            byte[] plain = Container.shared().stringsPlain();
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain));
            int count = in.readUnsignedShort();
            String[] out = new String[count];
            for (int i = 0; i < count; i++) {
                int len = in.readUnsignedShort();
                byte[] b = new byte[len];
                in.readFully(b);
                out[i] = new String(b, StandardCharsets.UTF_8);
            }
            return out;
        } catch (Exception e) {
            throw new IllegalStateException("harden: string table unavailable", e);
        }
    }
}
