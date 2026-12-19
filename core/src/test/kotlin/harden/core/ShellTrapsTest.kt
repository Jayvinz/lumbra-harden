package harden.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipFile

/**
 * Host-side coverage for the A5 proprietary notice + per-build watermark (no Android SDK needed):
 * the notice class carries a truthful/neutral copyright + no-reverse-engineering statement, the
 * watermark is derived from the build master and repeated in every trap class.
 */
class ShellTrapsTest {
    private val work: File = Files.createTempDirectory("harden-shell-traps-test").toFile()

    private fun entries(jar: File): Map<String, ByteArray> {
        val out = LinkedHashMap<String, ByteArray>()
        ZipFile(jar).use { z ->
            val en = z.entries()
            while (en.hasMoreElements()) {
                val e = en.nextElement()
                if (!e.isDirectory) out[e.name] = z.getInputStream(e).readBytes()
            }
        }
        return out
    }

    private fun contains(haystack: ByteArray, needle: String): Boolean {
        val n = needle.toByteArray(Charsets.UTF_8)
        outer@ for (i in 0..haystack.size - n.size) {
            for (j in n.indices) if (haystack[i + j] != n[j]) continue@outer
            return true
        }
        return false
    }

    @Test
    fun `proprietary notice and watermark are embedded in every trap class`() {
        val seed = ByteArray(32) { (it * 7 + 3).toByte() }
        val jar = File(work, "traps.jar")
        val stats = ShellTraps.generate(jar, seed, holder = "Acme Studios")
        val entries = entries(jar)
        assertEquals("20 key decoys + 4 runtime mimics + notice + noise", 26, entries.size)
        assertEquals(26, stats.classes)
        assertEquals(ShellTraps.WATERMARK_PREFIX, stats.watermark.take(ShellTraps.WATERMARK_PREFIX.length))
        assertEquals(ShellTraps.WATERMARK_PREFIX.length + 16, stats.watermark.length)
        assertTrue(stats.watermark.drop(ShellTraps.WATERMARK_PREFIX.length).all { it in "0123456789abcdef" })

        val notice = entries.getValue(entries.keys.first { it.endsWith("/ProprietaryNotice.class") })
        assertTrue(contains(notice, ShellTraps.copyrightLine("Acme Studios")))
        assertTrue(contains(notice, "proprietary and confidential"))
        assertTrue(contains(notice, "Reverse engineering"))
        assertTrue(contains(notice, "holder is prohibited"))
        assertTrue(contains(notice, ShellTraps.NOTICE_MARKER))
        assertTrue(contains(notice, stats.watermark))

        for ((name, bytes) in entries) {
            assertTrue("watermark missing from $name", contains(bytes, stats.watermark))
        }
        val bodies = entries.values
        assertTrue("loader mimic missing", bodies.any { contains(it, "assets/harden/payload.bin") && contains(it, "LMBHARD1") })
        assertTrue("JNI bridge mimic missing", bodies.any { contains(it, "openDex") && contains(it, "openStrings") })
        assertTrue("guard mimic missing", bodies.any { contains(it, "/proc/self/maps") })
        assertTrue("reporter mimic missing", bodies.any { contains(it, "https://example.invalid/harden/event") })
        assertTrue(
            "noise class must carry a plausible name, not Noise",
            entries.keys.none { it.endsWith("/Noise.class") } &&
                entries.keys.any { it.contains("/analytics/") },
        )
        assertEquals("marker string must be in all 24 decoy classes", 24, entries.count { contains(it.value, ShellTraps.MARKER) })
    }

    @Test
    fun `watermark and trap layout are deterministic per master and differ across builds`() {
        val seedA = ByteArray(32) { 1 }
        val seedB = ByteArray(32) { 2 }
        val jarA1 = File(work, "a1.jar")
        val jarA2 = File(work, "a2.jar")
        val jarB = File(work, "b.jar")
        val a1 = ShellTraps.generate(jarA1, seedA)
        val a2 = ShellTraps.generate(jarA2, seedA)
        val b = ShellTraps.generate(jarB, seedB)
        assertEquals(a1.watermark, a2.watermark)
        assertEquals(a1.tag, a2.tag)
        assertEquals(a1.classes, a2.classes)
        assertNotEquals(a1.watermark, b.watermark)
        assertNotEquals(a1.tag, b.tag)
        assertFalse(a1.watermark == a1.tag)
        // per-build class names, method names and switch sizes must not be identical across builds
        val namesA = entries(jarA1).keys
        val namesA2 = entries(jarA2).keys
        val namesB = entries(jarB).keys
        assertEquals(namesA, namesA2)
        assertNotEquals("trap class layout should vary per build", namesA, namesB)
        assertTrue("trap class bytes should vary per build", a1.bytes == a2.bytes && a1.bytes != b.bytes)
    }
}
