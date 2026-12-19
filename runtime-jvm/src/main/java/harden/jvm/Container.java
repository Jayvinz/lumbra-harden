package harden.jvm;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Reader for the v1 container written by harden-core ({@code harden.core.ContainerFormat}).
 *
 * <pre>
 * magic     8 bytes   "LMBHARD1"
 * version   1 byte    1
 * flags     1 byte    0
 * reserved  2 bytes   0
 * salt      16 bytes   per-container random salt
 * count     4 bytes   big-endian entry count
 * entries:
 *   nameLen 2 bytes   big-endian unsigned
 *   name    UTF-8     internal class name (a/b/C) or a reserved name starting with '@'
 *   blobLen 4 bytes   big-endian
 *   blob    12-byte GCM nonce followed by ciphertext+tag
 * </pre>
 *
 * Key per class entry: HKDF-SHA256(master, salt, "lumbra-harden/v1/c/" + name) with AAD
 * "lumbra-harden/v1/a/" + name. Decryption happens inside the T4 native core (libharden_t4); this
 * class never sees the master key.
 */
public final class Container {
    public static final String RESOURCE = "harden/container.bin";
    public static final String STRINGS_ENTRY = "@strings";
    static final byte[] MAGIC = "LMBHARD1".getBytes(StandardCharsets.US_ASCII);

    private static volatile Container shared;

    private final byte[] salt;
    private final Map<String, byte[]> blobs;
    private final Map<String, byte[]> plainCache = new ConcurrentHashMap<String, byte[]>();

    private Container(byte[] salt, Map<String, byte[]> blobs) {
        this.salt = salt;
        this.blobs = blobs;
    }

    /** Shared instance backed by the generated KeyMaterial class; throws if unavailable. */
    public static Container shared() {
        Container c = shared;
        if (c == null) {
            synchronized (Container.class) {
                c = shared;
                if (c == null) {
                    try {
                        c = load();
                    } catch (Exception e) {
                        throw new IllegalStateException("harden container is not available", e);
                    }
                    shared = c;
                }
            }
        }
        return c;
    }

    public static Container load() throws IOException {
        ClassLoader loader = Container.class.getClassLoader();
        InputStream raw = loader != null ? loader.getResourceAsStream(RESOURCE) : ClassLoader.getSystemResourceAsStream(RESOURCE);
        if (raw == null) {
            throw new IOException("resource not found: " + RESOURCE);
        }
        byte[] data;
        try {
            data = readAll(raw);
        } finally {
            raw.close();
        }
        DataInputStream in = new DataInputStream(new java.io.ByteArrayInputStream(data));
        byte[] magic = new byte[8];
        in.readFully(magic);
        if (!Arrays.equals(magic, MAGIC)) {
            throw new IOException("bad container magic");
        }
        int version = in.readUnsignedByte();
        if (version != 1) {
            throw new IOException("unsupported container version: " + version);
        }
        in.readUnsignedByte(); // flags
        in.readUnsignedShort(); // reserved
        byte[] salt = new byte[16];
        in.readFully(salt);
        int count = in.readInt();
        if (count < 0 || count > 1_000_000) {
            throw new IOException("bad entry count: " + count);
        }
        Map<String, byte[]> blobs = new HashMap<String, byte[]>(count * 2);
        for (int i = 0; i < count; i++) {
            int nameLen = in.readUnsignedShort();
            byte[] nameBytes = new byte[nameLen];
            in.readFully(nameBytes);
            String name = new String(nameBytes, StandardCharsets.UTF_8);
            int blobLen = in.readInt();
            if (blobLen < 12 + 16 || blobLen > 512 * 1024 * 1024) {
                throw new IOException("bad blob length for " + name + ": " + blobLen);
            }
            byte[] blob = new byte[blobLen];
            in.readFully(blob);
            blobs.put(name, blob);
        }
        return new Container(salt, blobs);
    }

    public boolean contains(String name) {
        return blobs.containsKey(name);
    }

    public int size() {
        return blobs.size();
    }

    /** Decrypts a class entry; returns null when the name is not in the container. */
    public byte[] bytes(String name) throws GeneralSecurityException {
        return open(name, "lumbra-harden/v1/c/" + name, "lumbra-harden/v1/a/" + name);
    }

    /** Decrypted string table: u16 count, then per entry u16 byte length + UTF-8 bytes. */
    public byte[] stringsPlain() throws GeneralSecurityException {
        return open(STRINGS_ENTRY, "lumbra-harden/v1/s", "lumbra-harden/v1/as");
    }

    /** Decrypts an entry with explicit HKDF info and AAD through the T4 native core. */
    public byte[] open(String name, String info, String aad) throws GeneralSecurityException {
        byte[] cached = plainCache.get(name);
        if (cached != null) {
            return cached;
        }
        byte[] blob = blobs.get(name);
        if (blob == null) {
            return null;
        }
        try {
            byte[] plain = T4.decrypt(info, aad, blob, salt);
            plainCache.put(name, plain);
            return plain;
        } catch (RuntimeException e) {
            throw new GeneralSecurityException("harden: container entry failed authentication", e);
        }
    }

    private static byte[] readAll(InputStream in) throws IOException {
        BufferedInputStream bin = new BufferedInputStream(in);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = bin.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }
}
