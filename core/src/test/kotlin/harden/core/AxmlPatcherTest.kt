package harden.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class AxmlPatcherTest {
    private val fixture: ByteArray =
        javaClass.getResourceAsStream("/fixtures/AndroidManifest.binary.xml")!!.use { it.readBytes() }
    private val factory = "harden.android.HardenAppComponentFactory"

    @Test
    fun `fixture starts with the androidx CoreComponentFactory attribute`() {
        // Locks the precondition that AxmlPatcher v1 relies on: AGP/androidx.core already merged
        // android:appComponentFactory into the manifest, so we only repoint an existing string.
        assertEquals("androidx.core.app.CoreComponentFactory", AxmlPatcher.readApplicationComponentFactory(fixture))
    }

    @Test
    fun `repointing the attribute rewrites only the value and keeps the document valid`() {
        val before = AxmlPatcher.stringCount(fixture)
        val patched = AxmlPatcher.setApplicationComponentFactory(fixture, factory)

        assertEquals(factory, AxmlPatcher.readApplicationComponentFactory(patched))
        assertEquals(before + 1, AxmlPatcher.stringCount(patched))
        assertTrue(patched.size > fixture.size)

        val src = ByteBuffer.wrap(fixture).order(ByteOrder.LITTLE_ENDIAN)
        val dst = ByteBuffer.wrap(patched).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals(patched.size, dst.getInt(4))

        // Every original string index must still resolve to the same value (pool only grew at the end).
        for (i in 0 until before) {
            val at = stringPos(src, i)
            val bt = stringPos(dst, i)
            assertEquals(chunkString(src, stringPosOffset(src, i)), chunkString(dst, stringPosOffset(dst, i)))
            assertTrue(at > 0 && bt > 0)
        }
        // Still parses as AXML and the pool still resolves the application element's class name.
        val dstPool = stringPoolOffset(dst)
        assertTrue((0 until before).any { AxmlPatcher.readPoolString(dst, dstPool, it) == "top.jayvin.lumbra.LumbraApp" })
    }

    @Test
    fun `patch is idempotent and can be re-pointed again`() {
        val once = AxmlPatcher.setApplicationComponentFactory(fixture, factory)
        val twice = AxmlPatcher.setApplicationComponentFactory(once, "harden.android.OtherFactory")
        assertEquals("harden.android.OtherFactory", AxmlPatcher.readApplicationComponentFactory(twice))
        assertEquals(AxmlPatcher.stringCount(fixture) + 2, AxmlPatcher.stringCount(twice))
    }

    @Test
    fun `plain text or truncated input fails loudly`() {
        assertTrue(runCatching { AxmlPatcher.setApplicationComponentFactory("<manifest/>".toByteArray(), factory) }.isFailure)
        assertTrue(runCatching { AxmlPatcher.setApplicationComponentFactory(fixture.copyOf(64), factory) }.isFailure)
        assertNull(AxmlPatcher.readApplicationComponentFactory(ByteArray(0)))
    }

    // --- tiny helpers to compare pool entries through chunk offsets -------------------------
    private fun stringPoolOffset(buf: ByteBuffer): Int {
        var pos = buf.getShort(2).toInt() and 0xFFFF
        while (pos + 8 <= buf.capacity()) {
            val type = buf.getShort(pos).toInt() and 0xFFFF
            val size = buf.getInt(pos + 4)
            if (type == 0x0001) return pos
            pos += size
        }
        error("no pool")
    }

    private fun stringPos(buf: ByteBuffer, index: Int): Int {
        val sp = stringPoolOffset(buf)
        return sp + buf.getInt(sp + 20) + buf.getInt(sp + 28 + 4 * index)
    }

    private fun stringPosOffset(buf: ByteBuffer, index: Int): Int = stringPos(buf, index)

    private fun chunkString(buf: ByteBuffer, at: Int): String {
        val len = buf.getShort(at).toInt() and 0xFFFF
        var p = at + 2
        if (len and 0x8000 != 0) p += 2
        val chars = CharArray(len and 0x7FFF) { buf.getChar(p + 2 * it) }
        return String(chars)
    }
}
