package harden.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

class CryptoAndContainerTest {

    @Test
    fun `container round trips through the build-side reader`() {
        val master = Crypto.randomBytes(32)
        val writer = ContainerWriter(master)
        val classBytes = "fake-class-bytes".toByteArray()
        writer.putClass("demo/Secret", classBytes)
        val data = writer.toByteArray()

        val (salt, entries) = ContainerReader.parse(data)
        assertEquals(writer.salt.toList(), salt.toList())
        assertEquals(1, entries.size)
        val e = entries[0]
        assertEquals("demo/Secret", e.name)
        val plain = ContainerReader.openClass(master, salt, e)
        assertArrayEquals(classBytes, plain)
    }

    @Test
    fun `aad binds the entry name - swapping two blobs is rejected`() {
        val master = Crypto.randomBytes(32)
        val writer = ContainerWriter(master)
        writer.putClass("demo/A", "aaa".toByteArray())
        writer.putClass("demo/B", "bbb".toByteArray())
        val (salt, entries) = ContainerReader.parse(writer.toByteArray())
        val a = entries.first { it.name == "demo/A" }
        val b = entries.first { it.name == "demo/B" }
        val swapped = ContainerReader.Entry("demo/A", b.blob)
        val failed = runCatching { ContainerReader.openClass(master, salt, swapped) }.isFailure
        assertTrue("opening B's ciphertext under A's name must fail", failed)
        // sanity: the unswapped blob still opens
        assertEquals("bbb", String(ContainerReader.openClass(master, salt, b)))
        assertNotNull(a.blob)
    }

    @Test
    fun `tampered ciphertext fails authentication`() {
        val master = Crypto.randomBytes(32)
        val writer = ContainerWriter(master)
        writer.putClass("demo/T", ByteArray(64) { it.toByte() })
        val (salt, entries) = ContainerReader.parse(writer.toByteArray())
        val e = entries[0]
        val tampered = e.blob.copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 1).toByte()
        val failed = runCatching { ContainerReader.openClass(master, salt, ContainerReader.Entry(e.name, tampered)) }.isFailure
        assertTrue(failed)
    }

    @Test
    fun `generated desktop KeyMaterial carries only the verify key - master lives in native T4`() {
        val master = Crypto.randomBytes(32)
        val verify = Crypto.randomBytes(32)
        val bytes = KeyMaterialGenerator.generate("harden.jvm", master, verify)
        val loader = object : ClassLoader(javaClass.classLoader) {
            fun define(name: String, data: ByteArray): Class<*> = defineClass(name, data, 0, data.size)
        }
        val clazz = loader.define("harden.jvm.KeyMaterial", bytes)
        val v = clazz.getMethod("verifyKey").invoke(null) as ByteArray
        assertArrayEquals(verify, v)
        assertTrue(
            "desktop KeyMaterial must not expose the container master key",
            clazz.methods.none { it.name == "master" },
        )
        assertFalse("master bytes must not appear in the generated class", bytes.toList().windowed(32).any { it == master.toList() })
    }

    @Test
    fun `harden mapping round trips and annotates stack trace frames with source jar`() {
        val origins = mapOf(
            "demo.Main" to "app-desktop.jar",
            "lib.Secret" to "core.jar",
        )
        val text = HardenMapping.serialize(origins)
        assertEquals(origins, HardenMapping.parse(text))
        val trace = """
            java.lang.IllegalStateException: boom
            	at demo.Main.run(Main.java:12)
            	at lib.Secret.value(Secret.java:7)
            	at kotlin.collections.CollectionsKt.first(Collections.kt:1)
        """.trimIndent()
        val annotated = HardenMapping.annotateTrace(trace, origins)
        assertTrue(annotated.contains("at demo.Main.run(Main.java:12)    # harden: demo.Main from app-desktop.jar"))
        assertTrue(annotated.contains("at lib.Secret.value(Secret.java:7)    # harden: lib.Secret from core.jar"))
        assertTrue(annotated.contains("at kotlin.collections.CollectionsKt.first(Collections.kt:1)"))
        assertFalse(
            "unmapped frames must not be annotated",
            annotated.contains("CollectionsKt.first(Collections.kt:1)    # harden"),
        )
    }

    @Test
    fun `generated KeyMaterial carries the preferred route only when asked`() {
        val master = Crypto.randomBytes(32)
        val loader = object : ClassLoader(javaClass.classLoader) {
            fun define(name: String, data: ByteArray): Class<*> = defineClass(name, data, 0, data.size)
        }
        val android = loader.define(
            "harden.android.KeyMaterial",
            KeyMaterialGenerator.generate("harden.android", master, null, 52, route = "b2"),
        )
        assertEquals("b2", android.getMethod("route").invoke(null))
        val jvm = loader.define("harden.jvm.KeyMaterial", KeyMaterialGenerator.generate("harden.jvm", master))
        assertTrue("desktop KeyMaterial must not grow a route() method", jvm.methods.none { it.name == "route" })
    }

    @Test
    fun `generated KeyMaterial carries enforcement policy flags and defaults are off`() {
        val master = Crypto.randomBytes(32)
        val loader = object : ClassLoader(javaClass.classLoader) {
            fun define(name: String, data: ByteArray): Class<*> = defineClass(name, data, 0, data.size)
        }
        val enforcedBytes = KeyMaterialGenerator.generate(
            "harden.jvm", master, Crypto.randomBytes(32),
            enforce = true,
            reportUrl = "https://reports.example.test/harden",
            reportSecret = "s3cret",
            eventLog = "Lumbra/harden-events.log",
        )
        val enforced = loader.define("harden.jvm.KeyMaterial", enforcedBytes)
        assertEquals(true, enforced.getMethod("enforce").invoke(null))
        assertEquals("https://reports.example.test/harden", enforced.getMethod("reportUrl").invoke(null))
        assertEquals("s3cret", enforced.getMethod("reportSecret").invoke(null))
        assertEquals("Lumbra/harden-events.log", enforced.getMethod("eventLog").invoke(null))
        assertFalse(
            "report secret must not appear as a plaintext constant",
            String(enforcedBytes, Charsets.ISO_8859_1).contains("s3cret"),
        )

        val loader2 = object : ClassLoader(javaClass.classLoader) {
            fun define(name: String, data: ByteArray): Class<*> = defineClass(name, data, 0, data.size)
        }
        val defaults = loader2.define(
            "harden.android.KeyMaterial",
            KeyMaterialGenerator.generate("harden.android", master, null, 52, route = "b2"),
        )
        assertEquals(false, defaults.getMethod("enforce").invoke(null))
        assertEquals("", defaults.getMethod("reportUrl").invoke(null))
        assertEquals("", defaults.getMethod("reportSecret").invoke(null))
        assertTrue(
            "Android KeyMaterial must not grow a desktop-only eventLog()",
            defaults.methods.none { it.name == "eventLog" },
        )
        assertEquals("b2", defaults.getMethod("route").invoke(null))

        val loader3 = object : ClassLoader(javaClass.classLoader) {
            fun define(name: String, data: ByteArray): Class<*> = defineClass(name, data, 0, data.size)
        }
        val androidEnforced = loader3.define(
            "harden.android.KeyMaterial",
            KeyMaterialGenerator.generate(
                "harden.android", master, null, 52,
                route = "b1", enforce = true, reportUrl = "https://reports.example.test/android",
            ),
        )
        assertEquals(true, androidEnforced.getMethod("enforce").invoke(null))
        assertEquals("https://reports.example.test/android", androidEnforced.getMethod("reportUrl").invoke(null))
        assertTrue(androidEnforced.methods.none { it.name == "eventLog" })
    }

    @Test
    fun `ed25519 raw public key round trips through the JDK verifier format`() {
        val kp = Crypto.ed25519KeyPair()
        val raw = Crypto.ed25519RawPublic(kp.public)
        assertEquals(32, raw.size)
        val msg = "harden manifest\n".toByteArray()
        val sig = Crypto.ed25519Sign(kp.private, msg)
        assertEquals(64, sig.size)
        // Rebuild the SPKI the way runtime SelfCheck does and verify.
        val prefix = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)
        val pub = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(prefix + raw))
        val verifier = Signature.getInstance("Ed25519")
        verifier.initVerify(pub)
        verifier.update(msg)
        assertTrue(verifier.verify(sig))
        assertFalse(verifier.verify(sig.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }))
    }

    @Test
    fun `string table serialization shape matches the runtime reader`() {
        val t = StringTable()
        assertEquals(0, t.intern("a"))
        assertEquals(1, t.intern("b"))
        assertEquals(0, t.intern("a"))
        assertEquals(2, t.size)
        val bytes = t.serialize()
        // u16 count = 2, then (u16 len + bytes) x 2
        assertEquals(2, ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF))
        assertEquals(1, ((bytes[2].toInt() and 0xFF) shl 8) or (bytes[3].toInt() and 0xFF))
        assertEquals('a'.code.toByte(), bytes[4])
    }

    @Test
    fun `glob semantics - single star stays in one segment, double star crosses`() {
        val single = Globs.toRegex("top.jayvin.lumbra.desktop.*")
        assertTrue(single.matches("top.jayvin.lumbra.desktop.MainKt"))
        assertFalse(single.matches("top.jayvin.lumbra.desktop.player.Engine"))
        val deep = Globs.toRegex("top.jayvin.lumbra.desktop.**")
        assertTrue(deep.matches("top.jayvin.lumbra.desktop.MainKt"))
        assertTrue(deep.matches("top.jayvin.lumbra.desktop.player.Engine"))
        assertFalse(deep.matches("top.jayvin.lumbra.desktopX.Other"))
    }
}
