package harden.core

import com.sun.jna.Library
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.net.httpserver.HttpServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.net.InetSocketAddress
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipFile
import javax.tools.ToolProvider

/**
 * Multi-jar unified container + release enforcement (record/report/exit) end-to-end tests.
 */
class JvmHardeningV2Test {
    private val work: File = Files.createTempDirectory("harden-v2-e2e").toFile()

    private fun compile(sources: Map<String, String>, outDir: File, classpath: List<File> = emptyList()) {
        val srcDir = File(work, "src-${outDir.name}").apply { mkdirs() }
        outDir.mkdirs()
        val files = sources.map { (rel, src) ->
            val f = File(srcDir, rel).apply { parentFile.mkdirs(); writeText(src) }
            f
        }
        val compiler = ToolProvider.getSystemJavaCompiler() ?: error("tests need a JDK")
        val args = mutableListOf("-encoding", "UTF-8", "-d", outDir.absolutePath)
        if (classpath.isNotEmpty()) {
            args += listOf("-cp", classpath.joinToString(File.pathSeparator) { it.absolutePath })
        }
        args += files.map { it.absolutePath }
        assertEquals("javac failed", 0, compiler.run(null, null, null, *args.toTypedArray()))
    }

    private fun makeJar(out: File, classesDir: File, entryNames: List<String>, manifest: String? = null, resources: Map<String, ByteArray> = emptyMap()) {
        out.parentFile.mkdirs()
        JarOutputStream(out.outputStream()).use { jos ->
            if (manifest != null) {
                jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
                jos.write(manifest.toByteArray(Charsets.UTF_8))
                jos.closeEntry()
            }
            for (name in entryNames) {
                val f = File(classesDir, name)
                assertTrue("missing compiled class $name under $classesDir", f.isFile)
                jos.putNextEntry(JarEntry(name))
                jos.write(f.readBytes())
                jos.closeEntry()
            }
            for ((name, data) in resources) {
                jos.putNextEntry(JarEntry(name))
                jos.write(data)
                jos.closeEntry()
            }
        }
    }

    private data class Run(val exit: Int, val stdout: String, val stderr: String) {
        val combined: String get() = stdout + "\n" + stderr
    }

    private fun java(vararg args: String): Run {
        val java = File(System.getProperty("java.home"), "bin/java").absolutePath
        val p = ProcessBuilder(listOf(java, "-Dfile.encoding=UTF-8") + args).start()
        val out = p.inputStream.bufferedReader().readText()
        val err = p.errorStream.bufferedReader().readText()
        return Run(p.waitFor(), out, err)
    }

    private fun entries(jar: File): Map<String, ByteArray> = ZipFile(jar).use { z ->
        val out = LinkedHashMap<String, ByteArray>()
        val en = z.entries()
        while (en.hasMoreElements()) {
            val e = en.nextElement()
            if (!e.isDirectory) out[e.name] = z.getInputStream(e).use { it.readBytes() }
        }
        out
    }

    private fun contains(haystack: ByteArray, needle: ByteArray): Boolean {
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
            return true
        }
        return false
    }

    private class DemoJars(
        val appJar: File,
        val libJar: File,
        val unrelatedJar: File,
    )

    private fun buildDemoJars(tag: String): DemoJars {
        val libClasses = File(work, "lib-classes-$tag")
        compile(
            mapOf(
                "lib/Secret.java" to """
                    package lib;
                    public class Secret {
                        public String value() { return "lib-secret-" + "秘密值"; }
                    }
                """.trimIndent(),
                "lib/Keep.java" to """
                    package lib;
                    public class Keep { public static String tag() { return "lib-keep"; } }
                """.trimIndent(),
            ),
            libClasses,
        )
        val libJar = File(work, "lib-$tag.jar")
        makeJar(
            libJar, libClasses, listOf("lib/Secret.class", "lib/Keep.class"),
            manifest = "Manifest-Version: 1.0\r\n\r\n",
            resources = mapOf("lib/res.txt" to "lib-resource".toByteArray()),
        )

        val appClasses = File(work, "app-classes-$tag")
        compile(
            mapOf(
                "demo/Main.java" to """
                    package demo;
                    import lib.Secret;
                    import lib.Keep;
                    public class Main {
                        public static void main(String[] args) {
                            Secret s = new Secret();
                            System.out.println("main:" + s.value() + "|" + Keep.tag()
                                + "|loader=" + Secret.class.getClassLoader().getClass().getName());
                        }
                    }
                """.trimIndent(),
            ),
            appClasses,
            classpath = listOf(libJar),
        )
        val appJar = File(work, "app-$tag.jar")
        makeJar(
            appJar, appClasses, listOf("demo/Main.class"),
            manifest = "Manifest-Version: 1.0\r\nMain-Class: demo.Main\r\n\r\n",
            resources = mapOf("demo/resource.txt" to "app-resource".toByteArray()),
        )

        val otherClasses = File(work, "other-classes-$tag")
        compile(
            mapOf("other/Unrelated.java" to "package other; public class Unrelated { public static int x() { return 1; } }"),
            otherClasses,
        )
        val otherJar = File(work, "other-$tag.jar")
        makeJar(otherJar, otherClasses, listOf("other/Unrelated.class"), manifest = "Manifest-Version: 1.0\r\n\r\n")
        return DemoJars(appJar, libJar, otherJar)
    }

    @Test
    fun `multi jar hardening uses one host container and runs across both jars`() {
        val jars = buildDemoJars("multi")
        val appOut = File(work, "app-out.jar")
        val libOut = File(work, "lib-out.jar")
        val otherOut = File(work, "other-out.jar")
        val result = JvmHardener.hardenJars(
            listOf(
                JvmJarInput(jars.appJar, appOut),
                JvmJarInput(jars.libJar, libOut),
                JvmJarInput(jars.unrelatedJar, otherOut),
            ),
            JvmHardenConfig(includes = listOf("demo.Main", "lib.Secret")),
        )

        assertEquals(2, result.protectedClasses)
        assertEquals(3, result.jars.size)
        assertTrue("host must be rewritten", result.jars[0].rewritten)
        assertEquals(1, result.jars[0].protectedClasses)
        assertTrue("lib jar must be rewritten", result.jars[1].rewritten)
        assertEquals(1, result.jars[1].protectedClasses)
        assertFalse("unrelated jar must stay untouched", result.jars[2].rewritten)
        assertFalse("unrelated jar output must not be produced", otherOut.exists())

        val appEntries = entries(appOut)
        val libEntries = entries(libOut)
        assertFalse("host class must leave the host jar", appEntries.containsKey("demo/Main.class"))
        assertFalse("lib class must leave the lib jar", libEntries.containsKey("lib/Secret.class"))
        assertTrue("excluded lib class stays plaintext", libEntries.containsKey("lib/Keep.class"))
        assertTrue("lib resources stay", libEntries.containsKey("lib/res.txt"))
        assertTrue(appEntries.containsKey("harden/container.bin"))
        assertTrue(appEntries.containsKey("harden/manifest.txt"))
        assertTrue(appEntries.containsKey("harden/manifest.sig"))
        assertTrue(appEntries.containsKey("harden/jvm/BootClassLoader.class"))
        assertTrue(appEntries.containsKey("harden/jvm/KeyMaterial.class"))
        val nativeEntry = appEntries.keys.firstOrNull { it.startsWith("harden/jvm/native/") }
        assertNotNull("desktop jar must embed the T4 native library", nativeEntry)
        assertFalse(
            "embedded T4 native library still has the master placeholder",
            contains(appEntries[nativeEntry]!!, "LUMBRA-HARDEN-MASTER-KEY-DESKTOP".toByteArray()),
        )
        assertFalse("non-host jar must not carry a second container", libEntries.containsKey("harden/container.bin"))
        assertFalse("non-host jar must not carry runtime classes", libEntries.containsKey("harden/jvm/KeyMaterial.class"))

        val appBytes = appEntries.values.fold(ByteArray(0)) { acc, b -> acc + b }
        val libBytes = libEntries.values.fold(ByteArray(0)) { acc, b -> acc + b }
        assertFalse("lib string must not survive in host jar", contains(appBytes, "lib-secret-".toByteArray()))
        assertFalse("lib string must not survive in lib jar", contains(libBytes, "lib-secret-".toByteArray()))
        assertTrue("plaintext excluded literal stays in lib jar", contains(libBytes, "lib-keep".toByteArray()))

        val r = java(
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            "-XX:+DisableAttachMechanism",
            "-cp", appOut.absolutePath + File.pathSeparator + libOut.absolutePath,
            "demo.Main",
        )
        assertEquals(r.combined, 0, r.exit)
        assertEquals(
            "main:lib-secret-秘密值|lib-keep|loader=harden.jvm.BootClassLoader",
            r.stdout.trim(),
        )
        assertFalse("clean multi-jar run must be silent, got: ${r.stderr}", r.stderr.contains("[harden]"))
    }

    @Test
    fun `app image hardener migrates every matching jar and writes launcher options`() {
        val jars = buildDemoJars("image")
        val rawImage = File(work, "raw-image")
        val rawApp = File(rawImage, "app").apply { mkdirs() }
        jars.appJar.copyTo(File(rawApp, "app.jar"))
        jars.libJar.copyTo(File(rawApp, "lib.jar"))
        jars.unrelatedJar.copyTo(File(rawApp, "other.jar"))
        File(rawApp, "Lumbra.cfg").writeText(
            """
            [Application]
            app.mainclass=demo.Main

            [JavaOptions]
            java-options=-Djpackage.app-version=1.0.0
            """.trimIndent() + "\n",
        )

        val target = File(work, "hardened-image")
        val eventLog = File(work, "image-events.log").absolutePath
        val result = AppImageHardener.harden(
            target,
            JvmImageHardenConfig(
                includes = listOf("demo.Main", "lib.Secret"),
                enforce = true,
                reportUrl = "https://reports.invalid/harden",
                eventLog = eventLog,
            ),
            sourceImageDir = rawImage,
        )

        assertEquals("app.jar", result.mainJar.name)
        assertEquals(2, result.harden.protectedClasses)
        val changedNames = result.harden.jars.filter { it.rewritten }.map { it.jar.name }.sorted()
        assertEquals(listOf("app.jar", "lib.jar"), changedNames)
        assertTrue(result.addedOptions.contains("java-options=-Djava.system.class.loader=harden.jvm.BootClassLoader"))
        assertTrue(result.addedOptions.contains("java-options=-XX:+DisableAttachMechanism"))

        val cfgText = result.configFile.readText()
        assertTrue(cfgText.contains("java-options=-Djava.system.class.loader=harden.jvm.BootClassLoader"))
        assertTrue(cfgText.contains("java-options=-XX:+DisableAttachMechanism"))

        val appEntries = entries(File(target, "app/app.jar"))
        val libEntries = entries(File(target, "app/lib.jar"))
        assertFalse(appEntries.containsKey("demo/Main.class"))
        assertFalse(libEntries.containsKey("lib/Secret.class"))
        assertTrue(libEntries.containsKey("lib/Keep.class"))
        assertTrue(appEntries.containsKey("harden/container.bin"))
        assertFalse(libEntries.containsKey("harden/container.bin"))

        // Runnable through the hardened copy with the options the launcher cfg now carries.
        val r = java(
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            "-XX:+DisableAttachMechanism",
            "-cp", File(target, "app/app.jar").absolutePath + File.pathSeparator + File(target, "app/lib.jar").absolutePath,
            "demo.Main",
        )
        assertEquals(r.combined, 0, r.exit)
        assertEquals("main:lib-secret-秘密值|lib-keep|loader=harden.jvm.BootClassLoader", r.stdout.trim())
        assertFalse("hardened image clean run must be silent, got: ${r.stderr}", r.stderr.contains("[harden]"))

        // Re-running in place on an already hardened image must be refused.
        val again = runCatching {
            AppImageHardener.harden(target, JvmImageHardenConfig(includes = listOf("demo.Main")))
        }
        assertTrue("already hardened image must be rejected", again.isFailure)
    }

    @Test
    fun `enforcing build records locally, posts report and halts with 87 before main`() {
        val jar = buildEnforcingJar(
            tag = "enforce",
            eventLog = File(work, "events.log").absolutePath,
            reportUrl = null,
        )
        val eventLog = File(work, "events.log")
        val r = java(
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            // omit -XX:+DisableAttachMechanism on purpose -> self-check signal
            "-cp", jar.absolutePath,
            "demo.Main",
        )
        assertEquals(r.combined, 87, r.exit)
        assertFalse("main must not run once enforcement halts: ${r.stdout}", r.stdout.contains("main:"))
        assertTrue("signal should still be logged on stderr: ${r.stderr}", r.stderr.contains("missing-disable-attach-mechanism-option"))
        assertTrue("local event log must exist", eventLog.isFile)
        val line = eventLog.readLines().single()
        assertTrue("event must be JSON with platform jvm: $line", line.contains("\"platform\":\"jvm\""))
        assertTrue("event must carry the signal: $line", line.contains("missing-disable-attach-mechanism-option"))
        assertTrue("event must carry a timestamp: $line", line.contains("\"time\":\"20"))
    }

    @Test
    fun `enforcing build posts a signed event to the configured report url`() {
        val received = AtomicReference<String>()
        val receivedTimestamp = AtomicReference<String>()
        val receivedSignature = AtomicReference<String>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/event") { exchange ->
            received.set(exchange.requestBody.use { it.readBytes().toString(Charsets.UTF_8) })
            receivedTimestamp.set(exchange.requestHeaders.getFirst("X-Harden-Timestamp"))
            receivedSignature.set(exchange.requestHeaders.getFirst("X-Harden-Signature"))
            exchange.sendResponseHeaders(200, -1)
            exchange.close()
        }
        server.start()
        try {
            val port = server.address.port
            val eventLog = File(work, "events-http.log")
            val secret = "test-report-secret"
            val jar = buildEnforcingJar(
                tag = "http",
                eventLog = eventLog.absolutePath,
                reportUrl = "http://127.0.0.1:$port/event",
                reportSecret = secret,
            )
            val r = java(
                "-Djava.system.class.loader=harden.jvm.BootClassLoader",
                "-XX:+DisableAttachMechanism",
                "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:0",
                "-cp", jar.absolutePath,
                "demo.Main",
            )
            assertEquals(r.combined, 87, r.exit)
            assertTrue(eventLog.isFile)
            assertTrue(eventLog.readText().contains("agent-or-jdwp-option"))
            var body: String? = null
            val deadline = System.currentTimeMillis() + 3000
            while (System.currentTimeMillis() < deadline) {
                body = received.get()
                if (body != null) break
                Thread.sleep(50)
            }
            assertNotNull("report endpoint should have received a POST", body)
            assertTrue("report body must carry signal: $body", body!!.contains("agent-or-jdwp-option"))
            assertTrue("report body must be JSON: $body", body.contains("\"signals\":["))
            assertTrue("report body must carry a nonce: $body", body.contains("\"nonce\":\""))
            val ts = receivedTimestamp.get()
            assertNotNull("X-Harden-Timestamp header missing", ts)
            assertTrue("timestamp must be epoch ms: $ts", ts!!.toLongOrNull() != null)
            val mac = javax.crypto.Mac.getInstance("HmacSHA256")
            mac.init(javax.crypto.spec.SecretKeySpec(secret.toByteArray(Charsets.UTF_8), "HmacSHA256"))
            val expected = mac.doFinal("$ts\n$body".toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
            assertEquals("X-Harden-Signature must match HMAC-SHA256(timestamp + newline + body)", expected, receivedSignature.get())
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `report only build keeps running and writes no event log`() {
        val eventLog = File(work, "report-only-events.log")
        val jar = buildEnforcingJar(tag = "reportonly", eventLog = eventLog.absolutePath, reportUrl = null, enforce = false)
        val r = java(
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            "-cp", jar.absolutePath,
            "demo.Main",
        )
        assertEquals(r.combined, 0, r.exit)
        assertTrue(r.stdout.contains("main:ok"))
        assertTrue(r.stderr.contains("missing-disable-attach-mechanism-option"))
        assertFalse("report-only build must not write the enforcement log", eventLog.exists())
    }

    /** Minimal Windows debugger loop for the delayed-recheck test (attach after the app started). */
    private interface Kernel32Debug : Library {
        fun DebugActiveProcess(dwProcessId: Int): Int
        fun WaitForDebugEvent(lpDebugEvent: Pointer, dwMilliseconds: Int): Int
        fun ContinueDebugEvent(dwProcessId: Int, dwThreadId: Int, dwContinueStatus: Int): Int
    }

    /** Builds a hardened jar whose main class sleeps past the 4 s delayed re-check window. */
    private fun buildSlowJar(tag: String, enforce: Boolean, eventLog: File): File {
        val classes = File(work, "slow-classes-$tag")
        compile(
            mapOf(
                "demo/SlowMain.java" to """
                    package demo;
                    public class SlowMain {
                        public static void main(String[] args) throws Exception {
                            System.out.println("started");
                            System.out.flush();
                            Thread.sleep(6000L);
                            System.out.println("done");
                            System.out.flush();
                        }
                    }
                """.trimIndent(),
                "demo/Secret.java" to """
                    package demo;
                    public class Secret { public static String hidden() { return "hidden"; } }
                """.trimIndent(),
            ),
            classes,
        )
        val input = File(work, "slow-in-$tag.jar")
        makeJar(
            input, classes, listOf("demo/SlowMain.class", "demo/Secret.class"),
            manifest = "Manifest-Version: 1.0\r\nMain-Class: demo.SlowMain\r\n\r\n",
        )
        val out = File(work, "slow-out-$tag.jar")
        JvmHardener.harden(
            input, out,
            JvmHardenConfig(includes = listOf("demo.**"), enforce = enforce, eventLog = eventLog.absolutePath),
        )
        return out
    }

    /** Attaches a debugger and pumps events until the target exits (used by the enforcing test). */
    private fun attachDebuggerAndPump(pid: Int, timeoutMs: Long): Boolean {
        val k = Native.load("kernel32", Kernel32Debug::class.java) as Kernel32Debug
        if (k.DebugActiveProcess(pid) == 0) return false
        val buf = Memory(4096)
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (k.WaitForDebugEvent(buf, 500) == 0) continue
            val code = buf.getInt(0)
            val dpid = buf.getInt(4)
            val tid = buf.getInt(8)
            k.ContinueDebugEvent(dpid, tid, 0x00010002) // DBG_CONTINUE
            if (code == 5) break // EXIT_PROCESS_DEBUG_EVENT
        }
        return true
    }

    /** Background Windows debugger pump for the report-only test (target must keep running). */
    private class DebugPump(pid: Int, timeoutMs: Long) {
        private val k = Native.load("kernel32", Kernel32Debug::class.java) as Kernel32Debug

        @Volatile
        var attached = false

        @Volatile
        private var stopped = false

        val thread = Thread {
            if (k.DebugActiveProcess(pid) == 0) return@Thread
            attached = true
            val buf = Memory(4096)
            val deadline = System.currentTimeMillis() + timeoutMs
            while (!stopped && System.currentTimeMillis() < deadline) {
                if (k.WaitForDebugEvent(buf, 200) == 0) continue
                val code = buf.getInt(0)
                k.ContinueDebugEvent(buf.getInt(4), buf.getInt(8), 0x00010002)
                if (code == 5) break
            }
        }.apply {
            isDaemon = true
            start()
        }

        fun awaitAttached(timeoutMs: Long): Boolean {
            val deadline = System.currentTimeMillis() + timeoutMs
            while (!attached && System.currentTimeMillis() < deadline) Thread.sleep(25)
            return attached
        }

        fun stop() {
            stopped = true
            thread.interrupt()
        }
    }

    private fun collectLines(reader: java.io.BufferedReader): java.util.concurrent.BlockingQueue<String> {
        val queue = java.util.concurrent.LinkedBlockingQueue<String>()
        Thread {
            try {
                while (true) {
                    val line = reader.readLine() ?: break
                    queue.offer(line)
                }
            } catch (ignored: Throwable) {
            }
        }.apply {
            isDaemon = true
            start()
        }
        return queue
    }

    @Test
    fun `delayed recheck catches a debugger attached after startup and halts`() {
        assumeTrue(
            "debugger attach test runs on Windows",
            System.getProperty("os.name", "").lowercase().contains("win"),
        )
        val eventLog = File(work, "recheck-events.log")
        val out = buildSlowJar(tag = "recheck", enforce = true, eventLog = eventLog)
        val java = File(System.getProperty("java.home"), "bin/java").absolutePath
        val jnaJar = File(Class.forName("com.sun.jna.Native").protectionDomain.codeSource.location.toURI())
        val p = ProcessBuilder(
            java, "-Dfile.encoding=UTF-8",
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            "-XX:+DisableAttachMechanism",
            "-cp", out.absolutePath + File.pathSeparator + jnaJar.absolutePath,
            "demo.SlowMain",
        ).redirectErrorStream(false).start()
        val stdout = p.inputStream.bufferedReader()
        val stderr = p.errorStream.bufferedReader()
        try {
            assertEquals("started", stdout.readLine())
            assertTrue("DebugActiveProcess failed", attachDebuggerAndPump(p.pid().toInt(), 15000))
            val finished = p.waitFor(10, TimeUnit.SECONDS)
            if (!finished) {
                p.destroyForcibly()
                throw AssertionError("child did not exit after the delayed recheck")
            }
            val err = stderr.readText()
            assertEquals("stderr: $err", 87, p.exitValue())
            assertTrue("delayed recheck must report on stderr: $err", err.contains("[harden] recheck:"))
            assertTrue("event log must exist", eventLog.isFile)
            val text = eventLog.readText()
            assertTrue(
                "event log must contain a native debugger signal: $text",
                text.contains("native-debugger-present") || text.contains("native-debug-flags") ||
                    text.contains("native-debug-port") || text.contains("native-remote-debugger"),
            )
        } finally {
            if (p.isAlive) p.destroyForcibly()
            runCatching { stdout.close() }
            runCatching { stderr.close() }
        }
    }

    @Test
    fun `delayed recheck stays clean and exits normally when no debugger attaches`() {
        val eventLog = File(work, "recheck-clean-events.log")
        val out = buildSlowJar(tag = "recheck-clean", enforce = true, eventLog = eventLog)
        val r = java(
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            "-XX:+DisableAttachMechanism",
            "-cp", out.absolutePath,
            "demo.SlowMain",
        )
        assertEquals(r.combined, 0, r.exit)
        assertEquals(listOf("started", "done"), r.stdout.trim().lines())
        assertFalse("clean recheck must stay silent, got: ${r.stderr}", r.stderr.contains("[harden]"))
        assertFalse("clean recheck must not write an event log", eventLog.exists())
    }

    @Test
    fun `delayed recheck in report only build reports a late attach but keeps running`() {
        assumeTrue(
            "debugger attach test runs on Windows",
            System.getProperty("os.name", "").lowercase().contains("win"),
        )
        val eventLog = File(work, "recheck-reportonly-events.log")
        val out = buildSlowJar(tag = "recheck-reportonly", enforce = false, eventLog = eventLog)
        val java = File(System.getProperty("java.home"), "bin/java").absolutePath
        val jnaJar = File(Class.forName("com.sun.jna.Native").protectionDomain.codeSource.location.toURI())
        val p = ProcessBuilder(
            java, "-Dfile.encoding=UTF-8",
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            "-XX:+DisableAttachMechanism",
            "-cp", out.absolutePath + File.pathSeparator + jnaJar.absolutePath,
            "demo.SlowMain",
        ).redirectErrorStream(false).start()
        val stdout = p.inputStream.bufferedReader()
        val stderr = p.errorStream.bufferedReader()
        val stderrLines = collectLines(stderr)
        var pump: DebugPump? = null
        try {
            assertEquals("started", stdout.readLine())
            val debugPump = DebugPump(p.pid().toInt(), 20000)
            pump = debugPump
            assertTrue("DebugActiveProcess failed", debugPump.awaitAttached(5000))
            var line: String? = null
            val deadline = System.currentTimeMillis() + 10000
            while (System.currentTimeMillis() < deadline) {
                val got = stderrLines.poll(500, TimeUnit.MILLISECONDS) ?: continue
                if (got.contains("[harden]")) {
                    line = got
                    break
                }
            }
            assertNotNull("delayed recheck must report on stderr", line)
            assertTrue("expected only a recheck line, got: $line", line!!.startsWith("[harden] recheck:"))
            assertTrue("report-only build must stay alive after the recheck", p.isAlive)
            assertFalse("report-only build must not write the enforcement log", eventLog.exists())
        } finally {
            pump?.stop()
            if (p.isAlive) p.destroyForcibly()
            runCatching { stdout.close() }
            runCatching { stderr.close() }
        }
    }

    private fun buildEnforcingJar(
        tag: String,
        eventLog: String,
        reportUrl: String?,
        enforce: Boolean = true,
        reportSecret: String? = null,
    ): File {
        val classes = File(work, "enforce-classes-$tag")
        compile(
            mapOf(
                "demo/Main.java" to """
                    package demo;
                    public class Main {
                        public static void main(String[] args) { System.out.println("main:ok"); }
                    }
                """.trimIndent(),
                "demo/Secret.java" to """
                    package demo;
                    public class Secret { public static String hidden() { return "hidden-secret"; } }
                """.trimIndent(),
            ),
            classes,
        )
        val input = File(work, "enforce-in-$tag.jar").also { it.delete() }
        makeJar(input, classes, listOf("demo/Main.class", "demo/Secret.class"), manifest = "Manifest-Version: 1.0\r\nMain-Class: demo.Main\r\n\r\n")
        // Recreate cleanly: makeJar is append-only, so delete first when reusing a name.
        val out = File(work, "enforce-out-$tag.jar")
        JvmHardener.harden(
            input, out,
            JvmHardenConfig(
                includes = listOf("demo.Main", "demo.Secret"),
                enforce = enforce,
                reportUrl = reportUrl,
                reportSecret = reportSecret,
                eventLog = eventLog,
            ),
        )
        return out
    }
}
