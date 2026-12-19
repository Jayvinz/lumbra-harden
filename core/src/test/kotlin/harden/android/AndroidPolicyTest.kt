package harden.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
/**
 * JVM-side coverage for the Android release policy and the API 28 binary-manifest debug flag.
 * Both classes are plain Java without android.* imports, so they load on the test JVM.
 */
class AndroidPolicyTest {

    @Test
    fun `release policy enforces on baked flag or non-debuggable APK`() {
        assertFalse("debug build without --enforce stays report-only", EnforcePolicy.shouldEnforce(false, true))
        assertTrue("debug build with --enforce enforces", EnforcePolicy.shouldEnforce(true, true))
        assertTrue("release build without --enforce enforces", EnforcePolicy.shouldEnforce(false, false))
        assertTrue("release build with --enforce enforces", EnforcePolicy.shouldEnforce(true, false))
    }

    @Test
    fun `binary manifest parser reads package and debuggable for the real fixture`() {
        val manifest = javaClass.getResourceAsStream("/fixtures/AndroidManifest.binary.xml")!!
            .use { it.readBytes() }
        assertEquals("top.jayvin.lumbra", ManifestPackage.readPackage(manifest))
        assertEquals(true, ManifestPackage.readDebuggable(manifest))
    }

    @Test
    fun `binary manifest parser returns null for malformed input`() {
        assertNull(ManifestPackage.readDebuggable(null))
        assertNull(ManifestPackage.readDebuggable(ByteArray(0)))
        assertNull(ManifestPackage.readDebuggable(byteArrayOf(1, 2, 3, 4)))
    }

    @Test
    fun `event log dedupes identical signals within the window and records new ones`() {
        val dir = java.nio.file.Files.createTempDirectory("harden-eventlog").toFile()
        try {
            val file = java.io.File(dir, "harden-events.log")
            val a = """{"time":"t","platform":"android","signals":["a"]}"""
            val b = """{"time":"t","platform":"android","signals":["b"]}"""
            assertTrue(EventLogWriter.append(file, a, """["a"]"""))
            assertFalse("same signals within 30s must be deduped", EventLogWriter.append(file, a, """["a"]"""))
            assertTrue("different signals are appended", EventLogWriter.append(file, b, """["b"]"""))
            assertEquals(listOf(a, b), file.readLines())
            assertEquals(b, file.readLines().last())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `event log is capped and keeps the newest lines`() {
        val dir = java.nio.file.Files.createTempDirectory("harden-eventlog-cap").toFile()
        try {
            val file = java.io.File(dir, "harden-events.log")
            val pad = "x".repeat(200)
            val old = StringBuilder()
            for (i in 0 until 1000) {
                old.append("""{"n":$i,"pad":"$pad"}""").append('\n')
            }
            file.writeText(old.toString())
            assertTrue("old file should be above the 64KB cap", file.length() > EventLogWriter.MAX_BYTES)
            val newest = """{"time":"t","platform":"android","signals":["new"]}"""
            assertTrue(EventLogWriter.append(file, newest, """["new"]"""))
            val lines = file.readLines()
            assertTrue("capped log must keep at most KEEP_LINES + the new line, got ${lines.size}", lines.size <= EventLogWriter.KEEP_LINES + 1)
            assertEquals(newest, lines.last())
            assertTrue("oldest lines must be dropped", lines.none { it.contains("\"n\":0,") })
            assertTrue("file must be under the cap again", file.length() <= EventLogWriter.MAX_BYTES)
        } finally {
            dir.deleteRecursively()
        }
    }
}
