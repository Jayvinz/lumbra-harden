package harden.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider

/**
 * Desktop hardening v2 coverage: B1-desktop runtime renaming + debug strip, signed manifest
 * runtime/native hashes (tamper detection), A5-desktop traps/notice/watermark, env-var agent
 * detection and the disable switches.
 */
class JvmDesktopHardeningTest {
    private val work: File = Files.createTempDirectory("harden-jvm-desktop-v2").toFile()

    private fun compile(sources: Map<String, String>, outDir: File) {
        val srcDir = File(work, "src-${outDir.name}").apply { mkdirs() }
        outDir.mkdirs()
        val files = sources.map { (rel, src) ->
            File(srcDir, rel).apply { parentFile.mkdirs(); writeText(src) }
        }
        val compiler = ToolProvider.getSystemJavaCompiler() ?: error("tests need a JDK")
        val args = mutableListOf("-encoding", "UTF-8", "-d", outDir.absolutePath)
        args += files.map { it.absolutePath }
        assertEquals("javac failed", 0, compiler.run(null, null, null, *args.toTypedArray()))
    }

    private fun makeJar(out: File, classesDir: File, entryNames: List<String>) {
        out.parentFile?.mkdirs()
        out.delete()
        java.util.jar.JarOutputStream(out.outputStream()).use { jos ->
            jos.putNextEntry(java.util.jar.JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\r\nMain-Class: demo.Main\r\n\r\n".toByteArray())
            jos.closeEntry()
            for (name in entryNames) {
                val f = File(classesDir, name)
                assertTrue("missing compiled class $name under $classesDir", f.isFile)
                jos.putNextEntry(java.util.jar.JarEntry(name))
                jos.write(f.readBytes())
                jos.closeEntry()
            }
        }
    }

    private fun demoJar(tag: String): File {
        val classes = File(work, "classes-$tag")
        compile(
            mapOf(
                "demo/Main.java" to """
                    package demo;
                    public class Main {
                        public static void main(String[] args) {
                            System.out.println("main:" + Secret.hidden() + "|loader=" + Secret.class.getClassLoader().getClass().getName());
                        }
                    }
                """.trimIndent(),
                "demo/Secret.java" to """
                    package demo;
                    public class Secret { public static String hidden() { return "hidden-secret"; } }
                """.trimIndent(),
            ),
            classes,
        )
        val jar = File(work, "demo-$tag.jar")
        makeJar(jar, classes, listOf("demo/Main.class", "demo/Secret.class"))
        return jar
    }

    private fun harden(tag: String, enforce: Boolean = false, eventLog: String? = null): Pair<JvmHardenResult, File> {
        val input = demoJar(tag)
        val output = File(work, "demo-$tag-hardened.jar")
        val result = JvmHardener.harden(
            input, output,
            JvmHardenConfig(includes = listOf("demo.Main", "demo.Secret"), enforce = enforce, eventLog = eventLog),
        )
        return result to output
    }

    private data class Run(val exit: Int, val stdout: String, val stderr: String) {
        val combined: String get() = stdout + "\n" + stderr
    }

    private fun java(env: Map<String, String> = emptyMap(), vararg args: String): Run {
        val java = File(System.getProperty("java.home"), "bin/java").absolutePath
        val pb = ProcessBuilder(listOf(java, "-Dfile.encoding=UTF-8") + args)
        pb.environment().putAll(env)
        val p = pb.start()
        val out = p.inputStream.bufferedReader().readText()
        val err = p.errorStream.bufferedReader().readText()
        return Run(p.waitFor(), out, err)
    }

    private fun runHardened(jar: File, env: Map<String, String> = emptyMap()): Run = java(
        env,
        "-Djava.system.class.loader=harden.jvm.BootClassLoader",
        "-XX:+DisableAttachMechanism",
        "-cp", jar.absolutePath,
        "demo.Main",
    )

    private fun entries(jar: File): Map<String, ByteArray> = ZipFile(jar).use { z ->
        val out = LinkedHashMap<String, ByteArray>()
        val en = z.entries()
        while (en.hasMoreElements()) {
            val e = en.nextElement()
            if (!e.isDirectory) out[e.name] = z.getInputStream(e).use { it.readBytes() }
        }
        out
    }

    private fun contains(haystack: ByteArray, needle: String): Boolean {
        val n = needle.toByteArray(Charsets.UTF_8)
        outer@ for (i in 0..haystack.size - n.size) {
            for (j in n.indices) if (haystack[i + j] != n[j]) continue@outer
            return true
        }
        return false
    }

    private fun sha256Hex(data: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }

    private data class ManifestLine(val kind: String, val name: String, val hash: String)

    private fun manifestLines(entries: Map<String, ByteArray>): List<ManifestLine> {
        val text = String(entries.getValue("harden/manifest.txt"), Charsets.UTF_8)
        return text.lines().mapNotNull { line ->
            val kind = when {
                line.startsWith("runtime=") -> "runtime"
                line.startsWith("native=") -> "native"
                else -> return@mapNotNull null
            }
            val rest = line.substringAfter("=")
            val eq = rest.lastIndexOf('=')
            ManifestLine(kind, rest.substring(0, eq), rest.substring(eq + 1))
        }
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

    @Test
    fun `runtime is remapped and stripped, traps and notice are embedded, manifest hashes runtime and native`() {
        val (result, jar) = harden("v2")
        val entries = entries(jar)
        val lines = manifestLines(entries)
        val runtimeLines = lines.filter { it.kind == "runtime" }
        val nativeLines = lines.filter { it.kind == "native" }

        assertEquals("13 runtime classes renamed (8 top-level + 5 nested)", 13, result.runtimeObfuscatedClasses)
        assertEquals("20 decoys + 4 mimics + notice + noise", 26, result.shellTrapClasses)
        assertTrue(result.shellTrapMethods > 26)
        assertTrue(result.shellTrapBytes > 0)
        assertTrue(result.shellTrapWatermark.startsWith(ShellTraps.WATERMARK_PREFIX))
        assertEquals(ShellTraps.WATERMARK_PREFIX.length + 16, result.shellTrapWatermark.length)

        // Manifest covers every runtime class (16 runtime + generated KeyMaterial + Vm/Vm$Program/VmBridge) and the native lib.
        assertEquals(20, runtimeLines.size)
        assertEquals(1, nativeLines.size)
        val runtimeNames = runtimeLines.map { it.name }.toSet()
        for (contract in listOf("BootClassLoader", "KeyMaterial", "T4", "StringVault", "Vm", "Vm\$Program", "VmBridge")) {
            assertTrue("contract runtime class missing from manifest: $contract", runtimeNames.contains("harden/jvm/$contract.class"))
        }
        for (old in listOf("SelfCheck", "Container", "Enforcer", "EventReporter", "NativeProbe", "JnaProbe", "AesGcm", "Hkdf")) {
            assertFalse("non-contract runtime class kept its old name: $old", runtimeNames.contains("harden/jvm/$old.class"))
        }
        for (line in runtimeLines + nativeLines) {
            val data = entries[line.name]
            assertTrue("manifest entry missing from jar: ${line.name}", data != null)
            assertEquals("hash mismatch for ${line.name}", line.hash, sha256Hex(data!!))
        }
        val nativeName = nativeLines.single().name
        assertTrue(nativeName.startsWith("harden/jvm/native/"))
        val nativeBytes = entries.getValue(nativeName)
        assertFalse("native lib must not export Java_harden_jvm_T4_* symbols", contains(nativeBytes, "Java_harden_jvm_T4"))
        assertTrue("native lib must export JNI_OnLoad", contains(nativeBytes, "JNI_OnLoad"))

        // Runtime classes lost their debug info (no SourceFile / line number tables).
        for (line in runtimeLines) {
            val bytes = entries.getValue(line.name)
            for (src in listOf("SelfCheck.java", "Container.java", "Enforcer.java", "EventReporter.java", "NativeProbe.java", "JnaProbe.java", "T4.java", "StringVault.java", "BootClassLoader.java", "AesGcm.java", "Hkdf.java", "Vm.java")) {
                assertFalse("debug info leaked from ${line.name}: $src", contains(bytes, src))
            }
        }

        // Traps live in harden/jvm next to the runtime; notice + watermark everywhere.
        val notice = entries.getValue("harden/jvm/ProprietaryNotice.class")
        assertTrue(contains(notice, ShellTraps.copyrightLine(ShellTraps.DEFAULT_HOLDER)))
        assertTrue(contains(notice, ShellTraps.NOTICE_MARKER))
        assertTrue(contains(notice, result.shellTrapWatermark))
        val jvmClasses = entries.keys.filter { it.startsWith("harden/jvm/") && it.endsWith(".class") }
        assertEquals(runtimeLines.size + 26, jvmClasses.size)
        val trapNames = jvmClasses.filter { it !in runtimeNames }
        assertEquals(26, trapNames.size)
        for (name in trapNames) {
            assertTrue("watermark missing from $name", contains(entries.getValue(name), result.shellTrapWatermark))
        }
        assertTrue("desktop loader mimic missing", trapNames.any { contains(entries.getValue(it), "harden/container.bin") })
        assertTrue("desktop bridge mimic missing", trapNames.any { contains(entries.getValue(it), "harden/jvm/native/windows-x64/harden_t4.dll") })
        assertTrue("manifest carries the build watermark", String(entries.getValue("harden/manifest.txt")).contains("watermark=${result.shellTrapWatermark}"))

        val r = runHardened(jar)
        assertEquals(r.combined, 0, r.exit)
        assertTrue(r.stdout.contains("main:hidden-secret|loader=harden.jvm.BootClassLoader"))
        assertFalse("clean run must stay silent, got: ${r.stderr}", r.stderr.contains("[harden]"))
    }

    @Test
    fun `tampering a runtime class reports runtime-class-modified and enforcing build halts with 87`() {
        val eventLog = File(work, "tamper-events.log")
        val (_, enforcing) = harden("tamper-enforce", enforce = true, eventLog = eventLog.absolutePath)
        val (_, reportOnly) = harden("tamper-report")

        // AesGcm is unused by the runtime path (T4 native does the crypto), so a corrupted entry
        // only trips the manifest hash check and never a class-load error. Renamed class names
        // differ per build, so locate the victim in each jar separately.
        fun victimOf(jar: File): String {
            val entries = entries(jar)
            return manifestLines(entries)
                .filter { it.kind == "runtime" }
                .map { it.name }
                .first { contains(entries.getValue(it), "AES/GCM/NoPadding") }
        }
        fun tamper(src: File, dst: File, victim: String) = rewriteZip(src, dst) { name, bytes ->
            if (name == victim) bytes + byteArrayOf(0x7f) else bytes
        }

        val reportVictim = victimOf(reportOnly)
        val badReport = File(work, "tamper-report.jar")
        tamper(reportOnly, badReport, reportVictim)
        val rr = runHardened(badReport)
        assertEquals(rr.combined, 0, rr.exit)
        assertTrue(rr.stdout.contains("main:hidden-secret"))
        assertTrue("expected runtime-class-modified signal, got: ${rr.combined}", rr.stderr.contains("runtime-class-modified:$reportVictim"))

        val enforceVictim = victimOf(enforcing)
        val badEnforce = File(work, "tamper-enforce.jar")
        tamper(enforcing, badEnforce, enforceVictim)
        val er = runHardened(badEnforce)
        assertEquals(er.combined, 87, er.exit)
        assertFalse("main must not run once enforcement halts", er.stdout.contains("main:"))
        assertTrue(er.stderr.contains("runtime-class-modified:$enforceVictim"))
        assertTrue("event log must record the signal", eventLog.isFile && eventLog.readText().contains("runtime-class-modified"))
    }

    @Test
    fun `agent options hidden in JAVA_TOOL_OPTIONS are reported as env-agent-option`() {
        val (_, jar) = harden("env-agent")
        val r = java(
            mapOf(
                "JAVA_TOOL_OPTIONS" to
                    "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:0",
            ),
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            "-XX:+DisableAttachMechanism",
            "-cp", jar.absolutePath,
            "demo.Main",
        )
        assertEquals(r.combined, 0, r.exit)
        assertTrue(r.stdout.contains("main:hidden-secret"))
        assertTrue("expected env-agent-option signal, got: ${r.combined}", r.stderr.contains("env-agent-option:JAVA_TOOL_OPTIONS"))
        assertFalse("loader must still be recognised, got: ${r.stderr}", r.stderr.contains("unexpected-system-class-loader"))
    }

    @Test
    fun `disabling runtime obfuscation and shell traps keeps the original runtime layout`() {
        val input = demoJar("plain")
        val output = File(work, "plain-hardened.jar")
        val result = JvmHardener.harden(
            input, output,
            JvmHardenConfig(
                includes = listOf("demo.Main", "demo.Secret"),
                obfuscateRuntime = false,
                shellTraps = false,
            ),
        )
        assertEquals(0, result.runtimeObfuscatedClasses)
        assertEquals(0, result.shellTrapClasses)
        assertEquals("", result.shellTrapWatermark)
        val entries = entries(output)
        for (name in listOf("SelfCheck", "Container", "Enforcer", "EventReporter", "NativeProbe", "JnaProbe", "AesGcm", "Hkdf", "Vm", "Vm\$Program")) {
            assertTrue("expected original runtime class harden/jvm/$name.class", entries.containsKey("harden/jvm/$name.class"))
        }
        assertFalse(entries.containsKey("harden/jvm/ProprietaryNotice.class"))
        val runtimeLines = manifestLines(entries).filter { it.kind == "runtime" }
        assertEquals(20, runtimeLines.size)
        val r = runHardened(output)
        assertEquals(r.combined, 0, r.exit)
        assertTrue(r.stdout.contains("main:hidden-secret"))
        assertFalse("clean run must stay silent, got: ${r.stderr}", r.stderr.contains("[harden]"))
    }

    @Test
    fun `runtime mapping and watermark differ across builds`() {
        val (a, jarA) = harden("build-a")
        val (b, jarB) = harden("build-b")
        assertNotEquals(a.shellTrapWatermark, b.shellTrapWatermark)
        val namesA = manifestLines(entries(jarA)).filter { it.kind == "runtime" }.map { it.name }.toSet()
        val namesB = manifestLines(entries(jarB)).filter { it.kind == "runtime" }.map { it.name }.toSet()
        assertNotEquals("renamed runtime class layout should vary per build", namesA, namesB)
        assertTrue(namesA.containsAll(listOf("harden/jvm/BootClassLoader.class", "harden/jvm/KeyMaterial.class", "harden/jvm/T4.class", "harden/jvm/StringVault.class")))
        assertTrue(namesB.containsAll(listOf("harden/jvm/BootClassLoader.class", "harden/jvm/KeyMaterial.class", "harden/jvm/T4.class", "harden/jvm/StringVault.class")))
    }
}
