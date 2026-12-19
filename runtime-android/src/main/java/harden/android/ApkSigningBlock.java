package harden.android;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Reads the signing certificate digest straight from the APK Signing Block (v3 preferred, v2
 * fallback) without touching PackageManager — no Context is available yet when the factory runs,
 * and reflection into ActivityThread/AppGlobals would be blocked by hidden-API policy anyway.
 *
 * <p>Format (AOSP apksig): EOCD points at the central directory; the APK Signing Block sits
 * immediately before it and ends with a footer carrying the block size and the magic
 * "APK Sig Block 42". Inside are id/value pairs; in both v2 (0x7109871a) and v3 (0xf05368c0) the
 * value is a length-prefixed signer list, each signer starts with length-prefixed signed data
 * whose second field is the length-prefixed certificate list (first certificate = signer cert
 * DER). We return SHA-256 over that DER.
 */
final class ApkSigningBlock {
    private static final int EOCD_SIG = 0x06054b50;
    private static final int V2_ID = 0x7109871a;
    private static final int V3_ID = 0xf05368c0;
    private static final byte[] MAGIC = "APK Sig Block 42".getBytes(StandardCharsets.US_ASCII);

    private ApkSigningBlock() {
    }

    /** SHA-256 of the first signing certificate, or throws with a short reason. */
    static byte[] signingCertSha256(File apk) throws IOException, NoSuchAlgorithmException {
        RandomAccessFile raf = new RandomAccessFile(apk, "r");
        try {
            long cdOffset = findCentralDirectoryOffset(raf);
            if (cdOffset < 24) {
                throw new IOException("no signing block room");
            }
            // Footer: uint64 size-of-block (excluding first uint64), 16-byte magic.
            raf.seek(cdOffset - 24);
            byte[] footer = new byte[24];
            raf.readFully(footer);
            ByteBuffer fb = ByteBuffer.wrap(footer).order(ByteOrder.LITTLE_ENDIAN);
            long size = fb.getLong(0);
            byte[] magic = new byte[16];
            fb.position(8);
            fb.get(magic);
            if (!java.util.Arrays.equals(magic, MAGIC)) {
                throw new IOException("no APK Signing Block");
            }
            long blockStart = cdOffset - (size + 8);
            if (size < 24 || blockStart < 0 || size > 64L * 1024 * 1024) {
                throw new IOException("bad signing block size: " + size);
            }
            int blockLen = (int) (cdOffset - blockStart);
            byte[] block = new byte[blockLen];
            raf.seek(blockStart);
            raf.readFully(block);
            byte[] v2 = null;
            byte[] v3 = null;
            // Block layout: uint64 size (whole block - 8), pairs (uint64 len, uint32 id, value), footer.
            int pos = 8;
            int end = block.length - 24;
            while (pos + 12 <= end) {
                long pairLen = leLong(block, pos);
                if (pairLen < 4 || pairLen > end - pos - 8) {
                    break;
                }
                int id = leInt(block, pos + 8);
                int valueOff = pos + 12;
                int valueLen = (int) (pairLen - 4);
                if (id == V3_ID) {
                    v3 = slice(block, valueOff, valueLen);
                } else if (id == V2_ID) {
                    v2 = slice(block, valueOff, valueLen);
                }
                pos = valueOff + valueLen;
            }
            byte[] value = v3 != null ? v3 : v2;
            if (value == null) {
                throw new IOException("no v2/v3 signature block");
            }
            return sha256(firstCertificate(value));
        } finally {
            raf.close();
        }
    }

    private static long findCentralDirectoryOffset(RandomAccessFile raf) throws IOException {
        long len = raf.length();
        int tailLen = (int) Math.min(len, 65535 + 22);
        byte[] tail = new byte[tailLen];
        raf.seek(len - tailLen);
        raf.readFully(tail);
        for (int i = tailLen - 22; i >= 0; i--) {
            if ((tail[i] & 0xFF) == 0x50 && (tail[i + 1] & 0xFF) == 0x4b
                    && (tail[i + 2] & 0xFF) == 0x05 && (tail[i + 3] & 0xFF) == 0x06) {
                int commentLen = (tail[i + 20] & 0xFF) | ((tail[i + 21] & 0xFF) << 8);
                if (i + 22 + commentLen == tailLen) {
                    return (leInt(tail, i + 16) & 0xFFFFFFFFL);
                }
            }
        }
        throw new IOException("zip EOCD not found");
    }

    /** signer list -> first signer -> signed data -> certificates list -> first cert DER. */
    private static byte[] firstCertificate(byte[] value) throws IOException {
        int signersLen = readLen(value, 0);
        int signersOff = 4;
        if (signersLen <= 0 || signersOff + signersLen > value.length) {
            throw new IOException("bad signer list");
        }
        int signerLen = readLen(value, signersOff);
        int signerOff = signersOff + 4;
        if (signerLen <= 0 || signerOff + signerLen > signersOff + signersLen) {
            throw new IOException("bad signer");
        }
        int signedDataLen = readLen(value, signerOff);
        int signedDataOff = signerOff + 4;
        if (signedDataLen <= 0 || signedDataOff + signedDataLen > signerOff + signerLen) {
            throw new IOException("bad signed data");
        }
        int digestsLen = readLen(value, signedDataOff);
        int certsOff = signedDataOff + 4 + digestsLen;
        if (certsOff + 4 > signedDataOff + signedDataLen) {
            throw new IOException("no certificate list");
        }
        int certsLen = readLen(value, certsOff);
        int certOff = certsOff + 4;
        if (certsLen <= 0 || certOff + certsLen > value.length) {
            throw new IOException("bad certificate list");
        }
        int certLen = readLen(value, certOff);
        int certStart = certOff + 4;
        if (certLen <= 0 || certStart + certLen > certOff + certsLen) {
            throw new IOException("bad certificate");
        }
        return slice(value, certStart, certLen);
    }

    private static int readLen(byte[] buf, int off) throws IOException {
        if (off + 4 > buf.length) {
            throw new IOException("truncated length");
        }
        int len = leInt(buf, off);
        if (len < 0 || len > buf.length - off - 4) {
            throw new IOException("length out of range: " + len);
        }
        return len;
    }

    private static int leInt(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16) | ((b[off + 3] & 0xFF) << 24);
    }

    private static long leLong(byte[] b, int off) {
        return (leInt(b, off) & 0xFFFFFFFFL) | ((long) leInt(b, off + 4) << 32);
    }

    private static byte[] slice(byte[] b, int off, int len) {
        byte[] out = new byte[len];
        System.arraycopy(b, off, out, 0, len);
        return out;
    }

    private static byte[] sha256(byte[] data) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }
}
