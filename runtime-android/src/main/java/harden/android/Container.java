package harden.android;

import java.io.BufferedInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * Streaming reader for the v1 container written by harden-core ({@code harden.core.ContainerFormat}).
 *
 * <p>Payload layout: magic "LMBHARD1" (8) | version 1 (1) | flags (1) | reserved (2) |
 * salt (16) | count u32 BE | entries. Each entry: nameLen u16 BE | name UTF-8 | blobLen u32 BE |
 * nonce (12) | ciphertext + GCM tag (16). Entry blobs are handed to a {@link Sink} undecrypted
 * together with the container salt; the loader routes decrypt them through libharden.so (T4) —
 * either natively into an anonymous fd (B2) or into a Java array/direct buffer (B1/disk). The
 * reader itself holds no key material.
 */
public final class Container {
    static final byte[] MAGIC = "LMBHARD1".getBytes(StandardCharsets.US_ASCII);
    static final String STRINGS_ENTRY = "@strings";
    static final String DEX_PREFIX = "@dex/";
    static final String VM_PREFIX = "@vm/";

    /** Receives raw entry blobs in file order. */
    public interface Sink {
        void onDex(int index, byte[] blob, byte[] salt) throws Exception;

        void onStrings(byte[] blob, byte[] salt) throws Exception;

        void onVm(int index, byte[] blob, byte[] salt) throws Exception;
    }

    private Container() {
    }

    /** Streams one payload, handing each "@dex/&lt;n&gt;"-entry blob and "@strings" to {@code sink}. */
    public static void readAll(InputStream in, Sink sink) throws Exception {
        DataInputStream data = new DataInputStream(new BufferedInputStream(in, 64 * 1024));
        byte[] magic = new byte[8];
        data.readFully(magic);
        for (int i = 0; i < 8; i++) {
            if (magic[i] != MAGIC[i]) {
                throw new IllegalArgumentException("bad container magic");
            }
        }
        int version = data.readUnsignedByte();
        if (version != 1) {
            throw new IllegalArgumentException("unsupported container version: " + version);
        }
        data.readUnsignedByte(); // flags
        data.readUnsignedShort(); // reserved
        byte[] salt = new byte[16];
        data.readFully(salt);
        int count = data.readInt();
        if (count < 0 || count > 4096) {
            throw new IllegalArgumentException("bad entry count: " + count);
        }
        int nextDex = 0;
        for (int i = 0; i < count; i++) {
            int nameLen = data.readUnsignedShort();
            if (nameLen <= 0 || nameLen > 256) {
                throw new IllegalArgumentException("bad entry name length: " + nameLen);
            }
            byte[] nameBytes = new byte[nameLen];
            data.readFully(nameBytes);
            String name = new String(nameBytes, StandardCharsets.UTF_8);
            int blobLen = data.readInt();
            if (blobLen < 28 || blobLen > (64 << 20)) {
                throw new IllegalArgumentException("bad blob length for " + name + ": " + blobLen);
            }
            int dexIndex = dexIndex(name);
            boolean strings = STRINGS_ENTRY.equals(name);
            int vmIndex = vmIndex(name);
            if (dexIndex < 0 && !strings && vmIndex < 0) {
                skipFully(data, blobLen);
                continue;
            }
            if (dexIndex >= 0 && dexIndex != nextDex) {
                throw new IllegalArgumentException(
                        "dex entries out of order: expected " + nextDex + " got " + dexIndex);
            }
            byte[] blob = new byte[blobLen];
            data.readFully(blob);
            if (strings) {
                sink.onStrings(blob, salt);
            } else if (vmIndex >= 0) {
                sink.onVm(vmIndex, blob, salt);
            } else {
                sink.onDex(dexIndex, blob, salt);
                nextDex++;
            }
        }
    }

    private static int dexIndex(String name) {
        if (!name.startsWith(DEX_PREFIX)) {
            return -1;
        }
        try {
            return Integer.parseInt(name.substring(DEX_PREFIX.length()));
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static int vmIndex(String name) {
        if (!name.startsWith(VM_PREFIX)) {
            return -1;
        }
        try {
            return Integer.parseInt(name.substring(VM_PREFIX.length()));
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static void skipFully(DataInputStream data, int n) throws IOException {
        int left = n;
        while (left > 0) {
            long skipped = data.skip(left);
            if (skipped > 0) {
                left -= (int) skipped;
                continue;
            }
            if (data.read() < 0) {
                throw new IOException("payload truncated while skipping");
            }
            left--;
        }
    }
}
