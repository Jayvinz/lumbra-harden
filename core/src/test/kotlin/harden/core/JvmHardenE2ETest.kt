package harden.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider

/**
 * End-to-end desktop test: compiles a tiny demo jar with javac, hardens it, then actually launches
 * child JVMs against the hardened jar. Everything the doc promises about "removing -D breaks it",
 * "tampering breaks the container" and "self-check only reports" is asserted here.
 */
class JvmHardenE2ETest {

    private val work: File = Files.createTempDirectory("harden-jvm-e2e").toFile()

    private val secretSrc = """
        package demo;
        public class Secret {
            public String greet(String name) { return "greet:" + name + "-" + "你好世界"; }
            public String literal() { return "秘密字符串-你好世界"; }
            public int compute(int x) { int r = 0; for (int i = 0; i < 3; i++) r += x * i; return r + "A".length(); }
        }
    """.trimIndent()

    private val keepSrc = """
        package demo;
        public class Keep { public static String tag() { return "keep-plain"; } }
    """.trimIndent()

    private val mainSrc = """
        package demo;
        public class Main {
            public static void main(String[] args) {
                String name = args.length > 0 ? args[0] : "world";
                Secret s = new Secret();
                System.out.println(s.greet(name) + "|" + s.compute(7) + "|" + Keep.tag() + "|" + s.literal()
                    + "|loader=" + Secret.class.getClassLoader().getClass().getName());
            }
        }
    """.trimIndent()

    private fun buildDemoJar(): File {
        val srcDir = File(work, "src").apply { mkdirs() }
        val classesDir = File(work, "classes").apply { mkdirs() }
        File(srcDir, "demo").mkdirs()
        File(srcDir, "demo/Secret.java").writeText(secretSrc)
        File(srcDir, "demo/Keep.java").writeText(keepSrc)
        File(srcDir, "demo/Main.java").writeText(mainSrc)
        val compiler = ToolProvider.getSystemJavaCompiler() ?: error("tests need a JDK")
        val args = mutableListOf("-encoding", "UTF-8", "-d", classesDir.absolutePath)
        args += listOf("Secret.java", "Keep.java", "Main.java").map { File(srcDir, "demo/$it").absolutePath }
        val rc = compiler.run(null, null, null, *args.toTypedArray())
        assertEquals("javac failed", 0, rc)

        val jar = File(work, "demo.jar")
        JarOutputStream(jar.outputStream()).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\r\nMain-Class: demo.Main\r\n\r\n".toByteArray())
            jos.closeEntry()
            File(classesDir, "demo").listFiles()!!.forEach { f ->
                jos.putNextEntry(JarEntry("demo/${f.name}"))
                jos.write(f.readBytes())
                jos.closeEntry()
            }
            jos.putNextEntry(JarEntry("demo/resource.txt"))
            jos.write("plain-resource".toByteArray())
            jos.closeEntry()
        }
        return jar
    }

    private fun hardenDemo(): File {
        val input = buildDemoJar()
        val output = File(work, "demo-hardened.jar")
        val result = JvmHardener.harden(
            input, output,
            JvmHardenConfig(includes = listOf("demo.Secret", "demo.Main"), excludes = listOf("demo.Keep")),
        )
        assertEquals(2, result.protectedClasses)
        assertTrue("string pass should have rewritten the plain-LDC literals", result.encryptedStrings >= 2)
        return output
    }

    private fun jarEntries(jar: File): Map<String, ByteArray> = ZipFile(jar).use { z ->
        val out = LinkedHashMap<String, ByteArray>()
        val en = z.entries()
        while (en.hasMoreElements()) {
            val e = en.nextElement()
            if (!e.isDirectory) out[e.name] = z.getInputStream(e).use { it.readBytes() }
        }
        out
    }

    private data class Run(val exit: Int, val stdout: String, val stderr: String) {
        val combined: String get() = stdout + "\n" + stderr
    }

    private fun java(vararg args: String): Run {
        val java = File(System.getProperty("java.home"), "bin/java").absolutePath
        val pb = ProcessBuilder(
            listOf(java, "-Dfile.encoding=UTF-8") + args
        ).redirectErrorStream(false)
        val p = pb.start()
        val out = p.inputStream.bufferedReader().readText()
        val err = p.errorStream.bufferedReader().readText()
        val code = p.waitFor()
        return Run(code, out, err)
    }

    private fun runHardened(jar: File, vararg extraJvmArgs: String, appArgs: List<String> = listOf("李雷")): Run =
        java(
            *extraJvmArgs,
            "-cp", jar.absolutePath,
            "demo.Main",
            *appArgs.toTypedArray(),
        )

    @Test
    fun `protected classes leave the jar, keep class and resources stay, plaintext strings are gone`() {
        val hardened = hardenDemo()
        val entries = jarEntries(hardened)
        assertFalse("demo/Main.class must be encrypted out of the jar", entries.containsKey("demo/Main.class"))
        assertFalse("demo/Secret.class must be encrypted out of the jar", entries.containsKey("demo/Secret.class"))
        assertTrue("excluded class must stay plaintext", entries.containsKey("demo/Keep.class"))
        assertTrue(entries.containsKey("demo/resource.txt"))
        assertTrue(entries.containsKey("harden/container.bin"))
        assertTrue(entries.containsKey("harden/manifest.txt"))
        assertTrue(entries.containsKey("harden/manifest.sig"))
        assertTrue(entries.containsKey("harden/jvm/BootClassLoader.class"))
        assertTrue(entries.containsKey("harden/jvm/KeyMaterial.class"))
        assertFalse(entries.containsKey("harden/jvm/KeyMaterial.class.tmp"))

        val all = entries.values.fold(ByteArray(0)) { acc, b -> acc + b }
        val secretBytes = "秘密字符串-你好世界".toByteArray(Charsets.UTF_8)
        assertFalse("plain-LDC string literal must not survive in the jar", contains(all, secretBytes))
        assertTrue("keep class stays plaintext", contains(all, "keep-plain".toByteArray()))
    }

    private fun contains(haystack: ByteArray, needle: ByteArray): Boolean {
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
            return true
        }
        return false
    }

    @Test
    fun `hardened jar runs only with the system class loader option, and self-check stays quiet when flags are right`() {
        val hardened = hardenDemo()
        val ok = runHardened(
            hardened,
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            "-XX:+DisableAttachMechanism",
        )
        assertEquals(ok.combined, 0, ok.exit)
        assertEquals("greet:李雷-你好世界|22|keep-plain|秘密字符串-你好世界|loader=harden.jvm.BootClassLoader", ok.stdout.trim())
        assertFalse("self-check should be silent when launch flags are correct, got: ${ok.stderr}", ok.stderr.contains("[harden]"))

        val noLoader = runHardened(hardened)
        assertTrue("launching without -Djava.system.class.loader must fail", noLoader.exit != 0)
        assertTrue(noLoader.combined.contains("Could not find or load main class demo.Main") || noLoader.combined.contains("ClassNotFoundException"))
    }

    @Test
    fun `native probe with JNA on the classpath emits no false positives on a clean run`() {
        val jnaJar = runCatching {
            File(Class.forName("com.sun.jna.Native").protectionDomain.codeSource.location.toURI())
        }.getOrNull()
        org.junit.Assume.assumeTrue("JNA not on the test classpath; skipping", jnaJar != null && jnaJar.isFile)
        val hardened = hardenDemo()
        val r = java(
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            "-XX:+DisableAttachMechanism",
            "-cp", hardened.absolutePath + File.pathSeparator + jnaJar!!.absolutePath,
            "demo.Main", "李雷",
        )
        assertEquals(r.combined, 0, r.exit)
        assertTrue(r.stdout.contains("greet:李雷-你好世界|22|keep-plain|秘密字符串-你好世界"))
        assertFalse("clean run must not emit native probe signals, got: ${r.stderr}", r.stderr.contains("[harden]"))
    }

    @Test
    fun `missing DisableAttachMechanism is reported on stderr but the app still runs`() {
        val hardened = hardenDemo()
        val r = runHardened(hardened, "-Djava.system.class.loader=harden.jvm.BootClassLoader")
        assertEquals(r.combined, 0, r.exit)
        assertTrue(r.stdout.contains("greet:李雷-你好世界|22|keep-plain|秘密字符串-你好世界"))
        assertTrue("expected report-only signal, got: ${r.combined}", r.stderr.contains("missing-disable-attach-mechanism-option"))
    }

    @Test
    fun `a javaagent or jdwp option is reported as a signal, not blocked`() {
        // -agentlib:jdwp needs no debugger to be attached (server=y, suspend=n) and works on every JDK.
        val hardened = hardenDemo()
        val r = runHardened(
            hardened,
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            "-XX:+DisableAttachMechanism",
            "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:0",
        )
        assertEquals(r.combined, 0, r.exit)
        assertTrue(r.stdout.contains("greet:李雷-你好世界|22|keep-plain|秘密字符串-你好世界"))
        assertTrue("jdwp option must surface as a signal: ${r.combined}", r.stderr.contains("agent-or-jdwp-option"))
    }

    @Test
    fun `tampered container refuses to load classes`() {
        val hardened = hardenDemo()
        val tampered = File(work, "tampered.jar")
        rewriteZip(hardened, tampered) { name, bytes ->
            if (name == "harden/container.bin") bytes.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x5A).toByte() } else bytes
        }
        val r = runHardened(
            tampered,
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            "-XX:+DisableAttachMechanism",
        )
        assertTrue("tampered class must not load", r.exit != 0)
        assertTrue(
            "expected an authentication failure, got: ${r.combined}",
            r.combined.contains("container integrity check failed") ||
                r.combined.contains("string table unavailable") ||
                r.combined.contains("Tag mismatch"),
        )
    }

    @Test
    fun `tampered manifest signature is reported while decryption still works (report-only)`() {
        val hardened = hardenDemo()
        val tampered = File(work, "bad-sig.jar")
        rewriteZip(hardened, tampered) { name, bytes ->
            if (name == "harden/manifest.sig") bytes.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() } else bytes
        }
        val r = runHardened(
            tampered,
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            "-XX:+DisableAttachMechanism",
        )
        assertEquals(r.combined, 0, r.exit)
        assertTrue(r.stdout.contains("greet:李雷-你好世界|22|keep-plain|秘密字符串-你好世界"))
        assertTrue("expected manifest signal, got: ${r.combined}", r.stderr.contains("manifest-signature-invalid"))
    }

    @Test
    fun `swapping the encrypted container for another build's container fails authentication`() {
        val a = hardenDemo()
        // Re-run the hardener from scratch (new key, new salt) on a second jar in another work dir.
        val other = File(work, "other").apply { mkdirs() }
        val otherJar = File(other, "demo2.jar")
        hardenCopyInto(otherJar)
        val entriesA = jarEntries(a)
        val entriesB = jarEntries(otherJar)
        val mixed = File(work, "mixed.jar")
        rewriteZip(a, mixed) { name, _ ->
            if (name == "harden/container.bin") entriesB["harden/container.bin"]!! else entriesA[name]!!
        }
        assertNotNull(entriesB["harden/container.bin"])
        val r = runHardened(
            mixed,
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            "-XX:+DisableAttachMechanism",
        )
        assertTrue("container from a different build must not decrypt", r.exit != 0)
    }

    private fun hardenCopyInto(out: File) {
        val input = buildDemoJar()
        JvmHardener.harden(
            input, out,
            JvmHardenConfig(includes = listOf("demo.Secret", "demo.Main"), excludes = listOf("demo.Keep")),
        )
    }

    private fun rewriteZip(src: File, dst: File, transform: (String, ByteArray) -> ByteArray) {
        ZipFile(src).use { zin ->
            ZipOutputStream(dst.outputStream()).use { zout ->
                val en = zin.entries()
                while (en.hasMoreElements()) {
                    val e = en.nextElement()
                    if (e.isDirectory) continue
                    val data = transform(e.name, zin.getInputStream(e).use { it.readBytes() })
                    zout.putNextEntry(ZipEntry(e.name))
                    zout.write(data)
                    zout.closeEntry()
                }
            }
        }
    }
}
