package harden.android;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.nio.charset.StandardCharsets;

/**
 * Runtime side of T2 (dex string encryption). The hardener rewrites every `const-string` in a
 * payload dex to `const/16 id; invoke-static StringVault.get(I); move-result-object` and stores
 * the encrypted string table as the container's "@strings" entry. The factory installs the
 * decrypted table right after the loader route is chosen, before any app class runs.
 */
public final class StringVault {
    private static volatile String[] table;

    private StringVault() {
    }

    /** Parses the decrypted table: u16 count, then per entry u16 byte length + UTF-8 bytes. */
    static void install(byte[] plain) {
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain));
            int count = in.readUnsignedShort();
            String[] out = new String[count];
            for (int i = 0; i < count; i++) {
                int len = in.readUnsignedShort();
                byte[] b = new byte[len];
                in.readFully(b);
                out[i] = new String(b, StandardCharsets.UTF_8);
            }
            table = out;
        } catch (Exception e) {
            throw new IllegalStateException("harden: bad string table", e);
        }
    }

    public static String get(int id) {
        String[] t = table;
        if (t == null) {
            throw new IllegalStateException("harden: string table was not installed");
        }
        return t[id];
    }
}
