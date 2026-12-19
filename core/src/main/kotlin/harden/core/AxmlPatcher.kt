package harden.core

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Minimal binary AndroidManifest.xml (AXML) editor with one job: repoint the existing
 * android:appComponentFactory string attribute at our factory class.
 *
 * Scope and deliberate limits (v1):
 *  - works on the UTF-16 string pool that aapt2 emits for manifests (flags has no UTF8 bit);
 *  - requires the attribute to already exist. Every app that pulls in androidx.core has it merged
 *    as android:appComponentFactory="androidx.core.app.CoreComponentFactory"; if a manifest lacks
 *    it (no androidx.core), we fail loudly instead of trying to synthesise a resource-mapped
 *    attribute "name" entry, which would need resource-map rewriting.
 *  - existing string indices are preserved (the new string is appended), so nothing else in the
 *    document shifts except chunk sizes / the pool's stringsStart.
 */
object AxmlPatcher {
    const val ATTR_APP_COMPONENT_FACTORY = 0x0101057A
    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_XML_TYPE = 0x0003
    private const val RES_XML_START_ELEMENT_TYPE = 0x0102
    private const val RES_XML_RESOURCE_MAP_TYPE = 0x0180
    private const val TYPE_STRING = 0x03
    private const val UTF8_FLAG = 0x100

    fun setApplicationComponentFactory(manifest: ByteArray, factoryClassName: String): ByteArray {
        require(manifest.size >= 8) { "AndroidManifest.xml is too short" }
        val src = ByteBuffer.wrap(manifest).order(ByteOrder.LITTLE_ENDIAN)
        require(src.getShort(0).toInt() and 0xFFFF == RES_XML_TYPE) {
            "AndroidManifest.xml is not binary AXML (is the APK's manifest already plain text?)"
        }
        val headerSize = src.getShort(2).toInt() and 0xFFFF
        require(src.getInt(4) == manifest.size) { "unexpected AXML file size header" }

        var spPos = -1
        var spSize = 0
        var resMapPos = -1
        var resMapSize = 0
        var appPos = -1

        var pos = headerSize
        while (pos + 8 <= manifest.size) {
            val type = src.getShort(pos).toInt() and 0xFFFF
            val size = src.getInt(pos + 4)
            require(size >= 8) { "corrupt AXML chunk at $pos" }
            when (type) {
                RES_STRING_POOL_TYPE -> { spPos = pos; spSize = size }
                RES_XML_RESOURCE_MAP_TYPE -> { resMapPos = pos; resMapSize = size }
                RES_XML_START_ELEMENT_TYPE -> {
                    val nameIdx = src.getInt(pos + 20)
                    if (readPoolString(src, spPos, nameIdx) == "application" && appPos < 0) {
                        appPos = pos
                    }
                }
            }
            pos += size
        }
        require(spPos >= 0) { "AXML has no string pool" }
        require(appPos >= 0) { "AXML has no <application> element" }

        val stringCount = src.getInt(spPos + 8)
        val styleCount = src.getInt(spPos + 12)
        val flags = src.getInt(spPos + 16)
        val stringsStart = src.getInt(spPos + 20)
        val stylesStart = src.getInt(spPos + 24)
        require(flags and UTF8_FLAG == 0) { "UTF-8 string pools are not supported by AxmlPatcher v1" }
        require(styleCount == 0 && stylesStart == 0) { "AXML with style spans is not supported" }

        // Locate the existing attribute and confirm it is a string.
        val attrExt = appPos + 16
        val attributeStart = src.getShort(attrExt + 8).toInt() and 0xFFFF
        val attributeSize = src.getShort(attrExt + 10).toInt() and 0xFFFF
        val attributeCount = src.getShort(attrExt + 12).toInt() and 0xFFFF
        require(attributeSize >= 20) { "unexpected attribute size: $attributeSize" }
        var attrOffset = -1
        for (i in 0 until attributeCount) {
            val a = attrExt + attributeStart + i * attributeSize
            val dataType = src.get(a + 15).toInt() and 0xFF
            val nameIdx = src.getInt(a + 4)
            val resId = resourceId(src, resMapPos, resMapSize, nameIdx)
            val name = readPoolString(src, spPos, nameIdx)
            if ((resId == ATTR_APP_COMPONENT_FACTORY || name == "appComponentFactory") && dataType == TYPE_STRING) {
                attrOffset = a
                break
            }
        }
        require(attrOffset >= 0) {
            "AndroidManifest.xml <application> has no string attribute android:appComponentFactory. " +
                "This app never merged androidx.core (CoreComponentFactory); AXML attribute synthesis is not supported in v1."
        }

        // Append the factory class name to the UTF-16 string pool.
        val newIndex = stringCount
        val dataLen = spSize - stringsStart
        val newStringData = encodeUtf16PoolString(factoryClassName)
        val newStringsStart = 28 + 4 * (stringCount + 1)
        val pad = (4 - ((dataLen + newStringData.size) % 4)) % 4
        val newSpSize = newStringsStart + dataLen + newStringData.size + pad

        val newPool = ByteBuffer.allocate(newSpSize).order(ByteOrder.LITTLE_ENDIAN)
        newPool.putShort(0, RES_STRING_POOL_TYPE.toShort())
        newPool.putShort(2, 28)
        newPool.putInt(4, newSpSize)
        newPool.putInt(8, stringCount + 1)
        newPool.putInt(12, 0)
        newPool.putInt(16, flags)
        newPool.putInt(20, newStringsStart)
        newPool.putInt(24, 0)
        for (i in 0 until stringCount) {
            // Offsets are relative to stringsStart, and both the offsets table (+4 bytes) and the
            // data start (+4) moved together, so every existing offset is unchanged.
            newPool.putInt(28 + 4 * i, src.getInt(spPos + 28 + 4 * i))
        }
        newPool.putInt(28 + 4 * stringCount, dataLen)
        val oldDataStart = spPos + stringsStart
        System.arraycopy(manifest, oldDataStart, newPool.array(), newStringsStart, dataLen)
        System.arraycopy(newStringData, 0, newPool.array(), newStringsStart + dataLen, newStringData.size)

        // Splice the new pool into the document and fix absolute size fields.
        val delta = newSpSize - spSize
        val out = ByteArray(manifest.size + delta)
        System.arraycopy(manifest, 0, out, 0, spPos)
        System.arraycopy(newPool.array(), 0, out, spPos, newSpSize)
        System.arraycopy(manifest, spPos + spSize, out, spPos + newSpSize, manifest.size - (spPos + spSize))
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).putInt(4, out.size)

        // Repoint rawValue and typedValue.data at the appended string.
        val shift = if (attrOffset > spPos) delta else 0
        val dst = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        val a = attrOffset + shift
        dst.putInt(a + 8, newIndex)
        dst.putInt(a + 16, newIndex)
        dst.put(a + 12, 8) // typedValue.size
        dst.put(a + 14, 0)
        dst.put(a + 15, TYPE_STRING.toByte())
        return out
    }

    /** Reads back the current android:appComponentFactory value, or null when absent. */
    fun readApplicationComponentFactory(manifest: ByteArray): String? {
        val buf = ByteBuffer.wrap(manifest).order(ByteOrder.LITTLE_ENDIAN)
        if (manifest.size < 8 || (buf.getShort(0).toInt() and 0xFFFF) != RES_XML_TYPE) return null
        var spPos = -1
        var resMapPos = -1
        var resMapSize = 0
        var appPos = -1
        var pos = buf.getShort(2).toInt() and 0xFFFF
        while (pos + 8 <= manifest.size) {
            val type = buf.getShort(pos).toInt() and 0xFFFF
            val size = buf.getInt(pos + 4)
            if (size < 8) return null
            when (type) {
                RES_STRING_POOL_TYPE -> spPos = pos
                RES_XML_RESOURCE_MAP_TYPE -> { resMapPos = pos; resMapSize = size }
                RES_XML_START_ELEMENT_TYPE -> if (appPos < 0 && readPoolString(buf, spPos, buf.getInt(pos + 20)) == "application") appPos = pos
            }
            pos += size
        }
        if (spPos < 0 || appPos < 0) return null
        val attrExt = appPos + 16
        val attributeStart = buf.getShort(attrExt + 8).toInt() and 0xFFFF
        val attributeSize = buf.getShort(attrExt + 10).toInt() and 0xFFFF
        val attributeCount = buf.getShort(attrExt + 12).toInt() and 0xFFFF
        for (i in 0 until attributeCount) {
            val a = attrExt + attributeStart + i * attributeSize
            val dataType = buf.get(a + 15).toInt() and 0xFF
            val nameIdx = buf.getInt(a + 4)
            val resId = resourceId(buf, resMapPos, resMapSize, nameIdx)
            if ((resId == ATTR_APP_COMPONENT_FACTORY || readPoolString(buf, spPos, nameIdx) == "appComponentFactory") && dataType == TYPE_STRING) {
                return readPoolString(buf, spPos, buf.getInt(a + 16))
            }
        }
        return null
    }

    /** Returns the IANA string index of an appended pool string; handy for assertions in tests. */
    fun stringCount(manifest: ByteArray): Int {        val b = ByteBuffer.wrap(manifest).order(ByteOrder.LITTLE_ENDIAN)
        val hs = b.getShort(2).toInt() and 0xFFFF
        var pos = hs
        while (pos + 8 <= manifest.size) {
            val type = b.getShort(pos).toInt() and 0xFFFF
            val size = b.getInt(pos + 4)
            if (type == RES_STRING_POOL_TYPE) return b.getInt(pos + 8)
            pos += size
        }
        error("no string pool")
    }

    fun readPoolString(buf: ByteBuffer, spPos: Int, index: Int): String {
        if (index < 0) return ""
        val count = buf.getInt(spPos + 8)
        if (index >= count) return ""
        val stringsStart = buf.getInt(spPos + 20)
        val strOff = buf.getInt(spPos + 28 + 4 * index)
        val at = spPos + stringsStart + strOff
        val len = buf.getShort(at).toInt() and 0xFFFF
        var p = at + 2
        if (len and 0x8000 != 0) {
            p += 2
        }
        val chars = CharArray(len and 0x7FFF)
        for (i in chars.indices) {
            chars[i] = buf.getChar(p + 2 * i)
        }
        return String(chars)
    }

    private fun resourceId(buf: ByteBuffer, resMapPos: Int, resMapSize: Int, nameIndex: Int): Int {
        if (resMapPos < 0 || nameIndex < 0) return 0
        val count = (resMapSize - 8) / 4
        return if (nameIndex < count) buf.getInt(resMapPos + 8 + 4 * nameIndex) else 0
    }

    private fun encodeUtf16PoolString(s: String): ByteArray {
        require(s.length < 0x8000) { "string too long for the short UTF-16 pool encoding" }
        val out = ByteArray(2 + s.length * 2 + 2)
        val b = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        b.putShort(0, s.length.toShort())
        for (i in s.indices) {
            b.putChar(2 + 2 * i, s[i])
        }
        b.putShort(2 + s.length * 2, 0)
        return out
    }
}
