package harden.android;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Minimal AXML reader used only by the API 28 bootstrap path, where the framework never hands us
 * an ApplicationInfo. It extracts the android:package and android:debuggable attributes from the
 * binary manifest embedded in the APK so the loader can locate the app's private data directory
 * and apply the release enforcement policy without any hidden API.
 */
final class ManifestPackage {
    private ManifestPackage() {
    }

    static String readPackage(byte[] manifest) {
        if (manifest == null || manifest.length < 8) {
            return null;
        }
        ByteBuffer b = ByteBuffer.wrap(manifest).order(ByteOrder.LITTLE_ENDIAN);
        if ((b.getShort(0) & 0xFFFF) != 0x0003) {
            return null;
        }
        int pos = b.getShort(2) & 0xFFFF;
        int spPos = -1;
        while (pos + 8 <= manifest.length) {
            int type = b.getShort(pos) & 0xFFFF;
            int size = b.getInt(pos + 4);
            if (size < 8) {
                return null;
            }
            if (type == 0x0001) {
                spPos = pos;
            } else if (type == 0x0102 && spPos >= 0) {
                String elem = poolString(b, spPos, b.getInt(pos + 20));
                if ("manifest".equals(elem)) {
                    int attrExt = pos + 16;
                    int attributeStart = b.getShort(attrExt + 8) & 0xFFFF;
                    int attributeCount = b.getShort(attrExt + 12) & 0xFFFF;
                    int attributeSize = b.getShort(attrExt + 10) & 0xFFFF;
                    if (attributeSize < 20) {
                        return null;
                    }
                    for (int i = 0; i < attributeCount; i++) {
                        int a = attrExt + attributeStart + i * attributeSize;
                        int nameIdx = b.getInt(a + 4);
                        if (!"package".equals(poolString(b, spPos, nameIdx))) {
                            continue;
                        }
                        int raw = b.getInt(a + 8);
                        if (raw >= 0) {
                            return poolString(b, spPos, raw);
                        }
                        int dataType = b.get(a + 15) & 0xFF;
                        if (dataType == 0x03) {
                            return poolString(b, spPos, b.getInt(a + 16));
                        }
                    }
                }
            }
            pos += size;
        }
        return null;
    }

    /**
     * Reads {@code android:debuggable} from the {@code <application>} element.
     *
     * @return TRUE/FALSE when the manifest parsed (an absent attribute means Android's default,
     *         FALSE), or null when the manifest is malformed or has no application element.
     */
    static Boolean readDebuggable(byte[] manifest) {
        if (manifest == null || manifest.length < 8) {
            return null;
        }
        ByteBuffer b = ByteBuffer.wrap(manifest).order(ByteOrder.LITTLE_ENDIAN);
        if ((b.getShort(0) & 0xFFFF) != 0x0003) {
            return null;
        }
        int pos = b.getShort(2) & 0xFFFF;
        int spPos = -1;
        while (pos + 8 <= manifest.length) {
            int type = b.getShort(pos) & 0xFFFF;
            int size = b.getInt(pos + 4);
            if (size < 8) {
                return null;
            }
            if (type == 0x0001) {
                spPos = pos;
            } else if (type == 0x0102 && spPos >= 0) {
                String elem = poolString(b, spPos, b.getInt(pos + 20));
                if ("application".equals(elem)) {
                    int attrExt = pos + 16;
                    int attributeStart = b.getShort(attrExt + 8) & 0xFFFF;
                    int attributeCount = b.getShort(attrExt + 12) & 0xFFFF;
                    int attributeSize = b.getShort(attrExt + 10) & 0xFFFF;
                    if (attributeSize < 20) {
                        return null;
                    }
                    for (int i = 0; i < attributeCount; i++) {
                        int a = attrExt + attributeStart + i * attributeSize;
                        int nameIdx = b.getInt(a + 4);
                        if (!"debuggable".equals(poolString(b, spPos, nameIdx))) {
                            continue;
                        }
                        int dataType = b.get(a + 15) & 0xFF;
                        if (dataType == 0x12) { // TYPE_INT_BOOLEAN
                            return b.getInt(a + 16) != 0;
                        }
                        int raw = b.getInt(a + 8);
                        if (raw >= 0) {
                            return "true".equalsIgnoreCase(poolString(b, spPos, raw));
                        }
                        if (dataType == 0x03) {
                            return "true".equalsIgnoreCase(poolString(b, spPos, b.getInt(a + 16)));
                        }
                        return null;
                    }
                    return Boolean.FALSE; // application element without debuggable -> default false
                }
            }
            pos += size;
        }
        return null;
    }

    private static String poolString(ByteBuffer b, int spPos, int index) {
        if (index < 0) {
            return null;
        }
        int count = b.getInt(spPos + 8);
        if (index >= count) {
            return null;
        }
        int flags = b.getInt(spPos + 16);
        int stringsStart = b.getInt(spPos + 20);
        int at = spPos + stringsStart + b.getInt(spPos + 28 + 4 * index);
        if ((flags & 0x100) != 0) {
            // UTF-8 pool: u16 utf16 length, then 1-2 byte utf8 length, then bytes, then 0.
            int p = at + 2;
            int len = b.get(p) & 0xFF;
            if ((len & 0x80) != 0) {
                len = ((len & 0x7F) << 8) | (b.get(p + 1) & 0xFF);
                p += 2;
            } else {
                p += 1;
            }
            byte[] bytes = new byte[len];
            for (int i = 0; i < len; i++) {
                bytes[i] = b.get(p + i);
            }
            return new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
        }
        // UTF-16 pool.
        int p = at;
        int len = b.getShort(p) & 0xFFFF;
        p += 2;
        if ((len & 0x8000) != 0) {
            len = ((len & 0x7FFF) << 16) | (b.getShort(p) & 0xFFFF);
            p += 2;
        }
        char[] chars = new char[len];
        for (int i = 0; i < len; i++) {
            chars[i] = b.getChar(p + 2 * i);
        }
        return new String(chars);
    }
}
