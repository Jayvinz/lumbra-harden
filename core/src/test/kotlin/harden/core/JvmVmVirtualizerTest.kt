package harden.core

import harden.jvm.Vm
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.objectweb.asm.ClassReader
import org.objectweb.asm.Opcodes
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.MethodInsnNode
import java.io.File
import java.net.URLClassLoader
import java.nio.file.Files
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipFile
import javax.tools.ToolProvider

/**
 * Desktop T3 mini-VM coverage: JVM bytecode -> LMBV translation, fail-closed whitelist,
 * interpreter semantics against the original class, explicit/auto/include/cap switches and the
 * end-to-end hardened jar path (container `@vm/<n>` entries executed by `harden.jvm.Vm`).
 */
class JvmVmVirtualizerTest {
    private val work: File = Files.createTempDirectory("harden-jvm-t3").toFile()

    private val calcSource = """
        package demo;

        public final class Calc {
            private Calc() {}

            public static int mix(int a, int b) {
                int x = a * 3 + b;
                if (x < 0) {
                    x = -x;
                }
                return (x ^ 0x55) + (x << 2) - (x >>> 1);
            }

            public static String pick(int n) {
                if (n > 10) return "big-token";
                if (n < 0) return "neg-token";
                return "small-token";
            }

            public static String nullOrName(int n) {
                if (n == 0) return null;
                return "named";
            }

            public static int sum(int n) {
                int s = 0;
                for (int i = 1; i <= n; i++) {
                    s += i;
                }
                return s;
            }

            public static boolean isEven(int n) {
                return (n & 1) == 0;
            }

            public static void noop() {
            }

            public static int complex(int n) {
                StringBuilder sb = new StringBuilder();
                sb.append(n);
                return sb.length();
            }

            public static long wide(long x) {
                return x + 1L;
            }

            public static int switchy(int n) {
                switch (n) {
                    case 0: return 10;
                    case 1: return 20;
                    default: return 30;
                }
            }

            public static int guarded(int n) {
                try {
                    return 100 / n;
                } catch (ArithmeticException e) {
                    return -1;
                }
            }
        }
    """.trimIndent()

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
        JarOutputStream(out.outputStream()).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\r\nMain-Class: demo.Main\r\n\r\n".toByteArray())
            jos.closeEntry()
            for (name in entryNames) {
                val f = File(classesDir, name)
                assertTrue("missing compiled class $name", f.isFile)
                jos.putNextEntry(JarEntry(name))
                jos.write(f.readBytes())
                jos.closeEntry()
            }
        }
    }

    private fun readNode(bytes: ByteArray): ClassNode {
        val node = ClassNode()
        ClassReader(bytes).accept(node, 0)
        return node
    }

    private fun stubMethods(node: ClassNode): Set<String> = node.methods.filter { m ->
        m.instructions.any { insn ->
            insn is MethodInsnNode && insn.owner == "harden/jvm/Vm" && insn.name == "invoke"
        }
    }.map { it.name }.toSet()

    private fun contains(haystack: ByteArray, needle: String): Boolean {
        val n = needle.toByteArray(Charsets.UTF_8)
        outer@ for (i in 0..haystack.size - n.size) {
            for (j in n.indices) if (haystack[i + j] != n[j]) continue@outer
            return true
        }
        return false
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

    @Test
    fun `translator virtualises whitelisted methods and rejects complex ones`() {
        val classes = File(work, "classes-calc")
        compile(mapOf("demo/Calc.java" to calcSource), classes)
        val original = File(classes, "demo/Calc.class").readBytes()

        val table = VmProgramTable()
        val vm = JvmVmVirtualizer(
            table, explicit = emptySet(), auto = true, includePrefixes = emptyList(), maxMethods = 15,
        )
        val transformed = vm.transform(original)
        assertFalse("eligible methods must be rewritten", original.contentEquals(transformed))

        val node = readNode(transformed)
        val stubbed = stubMethods(node)
        assertEquals(setOf("mix", "pick", "nullOrName", "sum", "isEven", "noop", "wide", "switchy"), stubbed)
        assertEquals(8, table.size)
        assertEquals(8, vm.programIds.size)

        // The original arithmetic is gone from the virtualised method body (stub only).
        val mixNode = node.methods.first { it.name == "mix" }
        assertFalse(mixNode.instructions.any { it.opcode == Opcodes.IMUL })
        assertFalse(mixNode.instructions.any { it.opcode == Opcodes.IXOR })
        assertFalse(node.methods.first { it.name == "wide" }.instructions.any { it.opcode == Opcodes.LADD })
        assertFalse(
            node.methods.first { it.name == "switchy" }.instructions.any {
                it.opcode == Opcodes.TABLESWITCH || it.opcode == Opcodes.LOOKUPSWITCH
            }
        )

        // Rejected methods keep their original bytecode untouched.
        for (name in listOf("complex", "guarded")) {
            val m = node.methods.first { it.name == name }
            assertFalse("$name must not be virtualised", m.instructions.any { it is MethodInsnNode && it.owner == "harden/jvm/Vm" })
        }
        assertTrue(node.methods.first { it.name == "complex" }.instructions.any { it.opcode == Opcodes.NEW })
        assertTrue(node.methods.first { it.name == "guarded" }.tryCatchBlocks.isNotEmpty())

        // String literals of virtualised methods no longer exist in the class constant pool.
        assertFalse("virtualised literal leaked into class bytes", contains(transformed, "big-token"))
        assertFalse("virtualised literal leaked into class bytes", contains(transformed, "named"))

        // Execute every program and compare against the original class loaded in a class loader.
        val loader = URLClassLoader(arrayOf(classes.toURI().toURL()))
        val cls = loader.loadClass("demo.Calc")
        val entries = table.entries()
        fun run(method: String, vararg args: Any): Any? {
            val id = vm.programIds.getValue("demo/Calc#$method")
            return Vm.executeProgram(entries[id], arrayOf<Any>(*args))
        }

        val mix = cls.getMethod("mix", Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
        for (a in -40..40) {
            for (b in -40..40) {
                assertEquals("mix($a,$b)", mix.invoke(null, a, b), run("mix", a, b))
            }
        }

        val pick = cls.getMethod("pick", Int::class.javaPrimitiveType)
        for (n in -25..25) {
            assertEquals("pick($n)", pick.invoke(null, n), run("pick", n))
        }
        assertEquals("big-token", run("pick", 20))
        assertEquals("neg-token", run("pick", -1))
        assertEquals("small-token", run("pick", 0))

        val nullOrName = cls.getMethod("nullOrName", Int::class.javaPrimitiveType)
        for (n in -3..3) {
            assertEquals("nullOrName($n)", nullOrName.invoke(null, n), run("nullOrName", n))
        }
        assertNull(run("nullOrName", 0))
        assertEquals("named", run("nullOrName", 5))

        val sum = cls.getMethod("sum", Int::class.javaPrimitiveType)
        for (n in 0..60) {
            assertEquals("sum($n)", sum.invoke(null, n), run("sum", n))
        }

        val isEven = cls.getMethod("isEven", Int::class.javaPrimitiveType)
        for (n in -20..20) {
            val expected = if (isEven.invoke(null, n) as Boolean) 1 else 0
            assertEquals("isEven($n)", expected, run("isEven", n))
        }

        val wide = cls.getMethod("wide", Long::class.javaPrimitiveType)
        for (x in listOf(Long.MIN_VALUE, -5L, -1L, 0L, 1L, 41L, Long.MAX_VALUE)) {
            assertEquals("wide($x)", wide.invoke(null, x), run("wide", x))
        }

        val switchy = cls.getMethod("switchy", Int::class.javaPrimitiveType)
        for (n in -2..4) {
            assertEquals("switchy($n)", switchy.invoke(null, n), run("switchy", n))
        }

        assertNull(run("noop"))
        loader.close()
    }

    @Test
    fun `explicit selection include prefix cap and disabled mode behave as configured`() {
        val classes = File(work, "classes-select")
        compile(mapOf("demo/Calc.java" to calcSource), classes)
        val original = File(classes, "demo/Calc.class").readBytes()

        // Explicit method selector only.
        val t1 = VmProgramTable()
        val v1 = JvmVmVirtualizer(t1, explicit = setOf("demo/Calc#pick"), auto = false, includePrefixes = emptyList())
        val n1 = readNode(v1.transform(original))
        assertEquals(setOf("pick"), stubMethods(n1))
        assertEquals(1, t1.size)
        assertEquals(mapOf("demo/Calc#pick" to 0), v1.programIds)
        // The non-selected eligible method stays untouched.
        assertTrue(n1.methods.first { it.name == "mix" }.instructions.any { it.opcode == Opcodes.IMUL })

        // Auto with a non-matching include prefix leaves the class byte-identical.
        val t2 = VmProgramTable()
        val v2 = JvmVmVirtualizer(t2, explicit = emptySet(), auto = true, includePrefixes = listOf("demo.Other"))
        val out2 = v2.transform(original)
        assertArrayEquals(original, out2)
        assertEquals(0, t2.size)

        // Auto with a matching prefix respects the cap.
        val t3 = VmProgramTable()
        val v3 = JvmVmVirtualizer(t3, explicit = emptySet(), auto = true, includePrefixes = listOf("demo."), maxMethods = 2)
        val n3 = readNode(v3.transform(original))
        assertEquals(2, t3.size)
        assertEquals(2, stubMethods(n3).size)

        // Disabled (no auto, no explicit) is a no-op even with maxMethods > 0.
        val t4 = VmProgramTable()
        val v4 = JvmVmVirtualizer(t4, explicit = emptySet(), auto = false, includePrefixes = emptyList())
        assertArrayEquals(original, v4.transform(original))
        assertEquals(0, t4.size)

        // maxMethods = 0 disables T3.
        val t5 = VmProgramTable()
        val v5 = JvmVmVirtualizer(t5, explicit = setOf("demo/Calc#pick"), auto = true, includePrefixes = emptyList(), maxMethods = 0)
        assertArrayEquals(original, v5.transform(original))
        assertEquals(0, t5.size)
    }

    @Test
    fun `hardened jar with vm auto runs virtualised methods through container programs`() {
        val classes = File(work, "classes-e2e")
        compile(
            mapOf(
                "demo/Calc.java" to calcSource,
                "demo/Main.java" to """
                    package demo;
                    public class Main {
                        public static void main(String[] args) {
                            System.out.println("mix=" + Calc.mix(7, -3));
                            System.out.println("pick=" + Calc.pick(20) + "," + Calc.pick(-5) + "," + Calc.pick(3));
                            System.out.println("sum=" + Calc.sum(10));
                            System.out.println("even=" + Calc.isEven(42) + "," + Calc.isEven(7));
                            System.out.println("null=" + Calc.nullOrName(0) + "," + Calc.nullOrName(2));
                            System.out.println("complex=" + Calc.complex(123));
                            System.out.println("switchy=" + Calc.switchy(1) + "," + Calc.switchy(9));
                            System.out.println("wide=" + Calc.wide(41L));
                        }
                    }
                """.trimIndent(),
            ),
            classes,
        )
        val input = File(work, "vm-e2e.jar")
        makeJar(input, classes, listOf("demo/Main.class", "demo/Calc.class"))

        val output = File(work, "vm-e2e-hardened.jar")
        val result = JvmHardener.harden(
            input, output,
            JvmHardenConfig(
                includes = listOf("demo.**"),
                encryptStrings = false, // isolate T3: literals of virtualised methods must vanish from the class
                shellTraps = false,
                obfuscateRuntime = false,
                vmAuto = true,
                vmMax = 15,
            ),
        )
        assertEquals(8, result.virtualizedMethods)
        assertEquals(8, result.vmPrograms)

        val container = ZipFile(output).use { z ->
            z.getInputStream(z.getEntry("harden/container.bin")).use { it.readBytes() }
        }
        val names = ContainerReader.parse(container).second.map { it.name }
        val vmEntries = names.filter { it.startsWith("@vm/") }.toSet()
        assertEquals((0 until 8).map { "@vm/$it" }.toSet(), vmEntries)
        assertTrue("manifest must cover the Vm runtime classes", ZipFile(output).use { z ->
            val manifest = z.getInputStream(z.getEntry("harden/manifest.txt")).use { it.readBytes() }.toString(Charsets.UTF_8)
            manifest.contains("runtime=harden/jvm/Vm.class=") && manifest.contains("runtime=harden/jvm/Vm\$Program.class=")
        })

        val plain = java("-cp", input.absolutePath, "demo.Main")
        assertEquals(plain.combined, 0, plain.exit)
        assertTrue(plain.stdout.contains("mix="))
        assertTrue(plain.stdout.contains("pick=big-token,neg-token,small-token"))

        val hardened = java(
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            "-XX:+DisableAttachMechanism",
            "-cp", output.absolutePath,
            "demo.Main",
        )
        assertEquals(hardened.combined, 0, hardened.exit)
        assertEquals(plain.stdout, hardened.stdout)
        assertFalse("clean run must stay silent, got: ${hardened.stderr}", hardened.stderr.contains("[harden]"))

        // Explicit selector also works end-to-end (vmAuto stays off).
        val explicitOut = File(work, "vm-explicit-hardened.jar")
        val explicit = JvmHardener.harden(
            input, explicitOut,
            JvmHardenConfig(
                includes = listOf("demo.**"),
                encryptStrings = false,
                shellTraps = false,
                obfuscateRuntime = false,
                vmMethods = listOf("demo.Calc#mix"),
            ),
        )
        assertEquals(1, explicit.virtualizedMethods)
        assertEquals(1, explicit.vmPrograms)
        val explicitRun = java(
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            "-XX:+DisableAttachMechanism",
            "-cp", explicitOut.absolutePath,
            "demo.Main",
        )
        assertEquals(explicitRun.combined, 0, explicitRun.exit)
        assertEquals(plain.stdout, explicitRun.stdout)

        // Default config (T3 off) writes no @vm entries.
        val offOut = File(work, "vm-off-hardened.jar")
        val off = JvmHardener.harden(
            input, offOut,
            JvmHardenConfig(
                includes = listOf("demo.**"),
                encryptStrings = false,
                shellTraps = false,
                obfuscateRuntime = false,
            ),
        )
        assertEquals(0, off.virtualizedMethods)
        val offNames = ZipFile(offOut).use { z ->
            val c = z.getInputStream(z.getEntry("harden/container.bin")).use { it.readBytes() }
            ContainerReader.parse(c).second.map { it.name }
        }
        assertTrue("T3 off must not write @vm entries", offNames.none { it.startsWith("@vm/") })
        assertNotNull(off.manifestSha256)
        assertNotEquals(off.manifestSha256, result.manifestSha256)
    }
}
