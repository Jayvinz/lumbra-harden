package harden.core

import harden.jvm.Vm
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
 * Desktop T3 expanded whitelist coverage:
 *  - phase ①: IDIV/IREM (incl. ArithmeticException and MIN_VALUE/-1), I2B/I2C/I2S,
 *    TABLESWITCH/LOOKUPSWITCH (dense, sparse, switch inside a loop), reference branches;
 *  - phase ②: long/float/double arithmetic, conversions (incl. NaN/Infinity saturation),
 *    LCMP/FCMPL/FCMPG/DCMPL/DCMPG, long/double parameters & returns;
 *  - phase ③: GETSTATIC/PUTSTATIC (all primitive kinds + String + DUP/DUP2 compound
 *    assignment + class initialization), INVOKESTATIC (same class / other class / JDK,
 *    private/package-private, exact wrapper adaptation, exception propagation);
 *  - end-to-end hardened jar comparing plain vs hardened stdout.
 */
class JvmVmExtendedOpsTest {
    private val work: File = Files.createTempDirectory("harden-jvm-t3-ext").toFile()

    private val opsSource = """
        package demo;

        public final class Ops {
            private Ops() {}

            public static int div(int a, int b) { return a / b; }
            public static int rem(int a, int b) { return a % b; }

            public static int narrow(int x) {
                byte b = (byte) x;
                char c = (char) (x >> 3);
                short s = (short) (x * 7);
                return b + c + s;
            }

            public static int denseSwitch(int n) {
                switch (n) {
                    case 0: return 11;
                    case 1: return 22;
                    case 2: return 33;
                    case 3: return 44;
                    default: return -1;
                }
            }

            public static int sparseSwitch(int n) {
                switch (n) {
                    case -50000: return 1;
                    case 7: return 2;
                    case 1000: return 3;
                    case 99999: return 4;
                    default: return 0;
                }
            }

            public static int switchLoop(int n) {
                int acc = 0;
                for (int i = 0; i < n; i++) {
                    switch (i & 3) {
                        case 0: acc += 1; break;
                        case 1: acc -= 2; break;
                        case 2: acc ^= 5; break;
                        default: acc += i; break;
                    }
                }
                return acc;
            }

            public static long longOps(long a, long b) {
                long q = a / (b == 0 ? 1 : b);
                long r = a % (b == 0 ? 1 : b);
                return (a * b + q - r) ^ (a << 3) ^ (b >>> 2);
            }

            public static int longCmp(long a, long b) {
                if (a < b) return -1;
                if (a > b) return 1;
                return 0;
            }

            public static float floatOps(float a, float b) {
                float x = (a + b) * (a - b);
                return x / 2.0f % 7.0f - -a;
            }

            public static int floatCmp(float a, float b) {
                if (a < b) return -1;
                if (a > b) return 1;
                if (a == b) return 0;
                return 9;
            }

            public static double doubleOps(double a, double b) {
                double x = a * 3.5 + b / 1.25 - a % 2.0;
                return x > 0 ? x : -x;
            }

            public static int doubleCmp(double a, double b) {
                if (a < b) return -1;
                if (a > b) return 1;
                if (a == b) return 0;
                return 9;
            }

            public static long mixConvert(int i, long l, float f, double d) {
                int a = (int) f + (int) d;
                long b = i + l + (long) f + (long) d;
                float c = (float) l + (float) d;
                double e = (double) i + (double) f;
                return b + a + (long) c + (long) e;
            }

            public static long wideLoop(long n) {
                long s = 0;
                for (long i = 1; i <= n; i++) {
                    s += i * 3L;
                }
                return s;
            }
        }
    """.trimIndent()

    private val stateSource = """
        package demo;

        public final class State {
            public static int counter;
            public static long big;
            public static boolean flag;
            public static byte tiny;
            public static char letter;
            public static short small;
            public static float ratio;
            public static double scale;
            public static String label;

            static {
                counter = 5;
            }

            public static int bump(int by) {
                counter += by;
                return counter;
            }

            public static long bumpBig(long by) {
                big += by;
                return big;
            }

            public static void setAll(int c, long b, boolean f, byte t, char l, short s, float r, double d, String n) {
                counter = c;
                big = b;
                flag = f;
                tiny = t;
                letter = l;
                small = s;
                ratio = r;
                scale = d;
                label = n;
            }

            public static int snapshot() {
                int sum = counter + (int) big;
                if (flag) sum += 1;
                sum += tiny + letter + small + (int) ratio + (int) scale;
                if (label == null) sum -= 1000;
                return sum;
            }

            public static int labelIsInit() {
                return label == "init" ? 1 : 0;
            }

            public static int readCounter() {
                return counter;
            }
        }
    """.trimIndent()

    private val initSource = """
        package demo;

        public final class Init {
            private Init() {}
            public static int calls;
            public static int value;
            static {
                calls = calls + 1;
                value = 41 + calls;
            }
            public static int read() { return value; }
        }
    """.trimIndent()

    private val helperSource = """
        package demo;

        public final class Helper {
            private Helper() {}

            static int add(int a, int b) {
                return a + b;
            }

            static long mul(long a, long b) {
                return a * b;
            }

            public static int narrow(int x) {
                return (byte) x;
            }

            public static char nextChar(char c) {
                return (char) (c + 1);
            }

            public static boolean negate(boolean b) {
                return !b;
            }

            public static String tag(String s) {
                return s;
            }

            public static int fail(int code) {
                if (code > 0) throw new IllegalStateException("boom-" + code);
                return code;
            }

            public static int checked(int x) throws Exception {
                if (x < 0) throw new Exception("checked-" + x);
                return x * 2;
            }
        }
    """.trimIndent()

    private val callerSource = """
        package demo;

        public final class Caller {
            private Caller() {}

            private static long privMul(long a, long b) {
                // Array use keeps this private helper out of T3 so the generated Caller helper
                // calls it directly without re-entering the VM (works without a container).
                long[] r = new long[] { a * b };
                return r[0];
            }

            public static int callHelper(int a, int b) {
                return Helper.add(a, b) + (int) Helper.mul(a, b) + (int) privMul(a, b)
                    + Helper.narrow(a) + Helper.nextChar((char) b);
            }

            public static boolean callFlag(boolean b) {
                return Helper.negate(b);
            }

            public static String callTag(String s) {
                return Helper.tag(s);
            }

            public static int callMath(int x) {
                return Math.abs(x) + Integer.parseInt("12") + (int) Math.max(3L, (long) x);
            }

            public static int callChecked(int x) throws Exception {
                return Helper.checked(x);
            }

            public static int callFail(int code) {
                return Helper.fail(code);
            }

            public static int refs(String s) {
                if (s == null) return 0;
                if (s == "lit") return 2;
                return 1;
            }
        }
    """.trimIndent()

    private val mainSource = """
        package demo;

        public class Main {
            public static void main(String[] args) throws Exception {
                System.out.println("div=" + Ops.div(7, 2) + "," + Ops.rem(-7, 3));
                System.out.println("narrow=" + Ops.narrow(-300));
                System.out.println("dense=" + Ops.denseSwitch(2) + "," + Ops.denseSwitch(9));
                System.out.println("sparse=" + Ops.sparseSwitch(1000) + "," + Ops.sparseSwitch(7) + "," + Ops.sparseSwitch(-50000));
                System.out.println("switchLoop=" + Ops.switchLoop(9));
                System.out.println("long=" + Ops.longOps(1234567890123L, -77L) + "," + Ops.longCmp(5L, 5L));
                System.out.println("float=" + Ops.floatOps(1.5f, 2.25f) + "," + Ops.floatCmp(Float.NaN, 1f));
                System.out.println("double=" + Ops.doubleOps(3.0, -4.0) + "," + Ops.doubleCmp(Double.NaN, 1.0));
                System.out.println("mix=" + Ops.mixConvert(-3, 7L, 1.5f, 2.25));
                System.out.println("wideLoop=" + Ops.wideLoop(10));
                State.setAll(5, 10L, false, (byte) 1, 'A', (short) 2, 1.5f, 2.5, "init");
                System.out.println("bump=" + State.bump(3) + "," + State.bumpBig(7) + "," + State.snapshot() + "," + State.labelIsInit());
                System.out.println("caller=" + Caller.callHelper(6, 3) + "," + Caller.callFlag(true) + "," + Caller.callTag("t") + "," + Caller.callMath(-9));
                System.out.println("refs=" + Caller.refs(null) + "," + Caller.refs("lit") + "," + Caller.refs(new String("lit")));
                try {
                    Caller.callChecked(-3);
                    System.out.println("checked=none");
                } catch (Exception e) {
                    System.out.println("checked=" + e.getClass().getName() + ":" + e.getMessage());
                }
                try {
                    Caller.callFail(7);
                    System.out.println("fail=none");
                } catch (IllegalStateException e) {
                    System.out.println("fail=" + e.getClass().getName() + ":" + e.getMessage());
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

    private fun readNode(bytes: ByteArray): ClassNode {
        val node = ClassNode()
        ClassReader(bytes).accept(node, 0)
        return node
    }

    private fun stubbed(node: ClassNode): Set<String> = node.methods.filter { m ->
        m.instructions.any { insn ->
            insn is MethodInsnNode && insn.owner == "harden/jvm/Vm" && insn.name == "invoke"
        }
    }.map { it.name }.toSet()

    /** Builds the local-slot-indexed argument array expected by the VM (long/double take 2 slots). */
    private fun slotArgs(kinds: String, vararg values: Any?): Array<Any?> {
        val out = ArrayList<Any?>()
        for (i in kinds.indices) {
            out.add(values[i])
            if (kinds[i] == 'J' || kinds[i] == 'D') out.add(null)
        }
        return out.toTypedArray()
    }

    @Test
    fun `expanded int long float double semantics match the jvm`() {
        val classes = File(work, "classes-ops")
        compile(mapOf("demo/Ops.java" to opsSource), classes)
        val original = File(classes, "demo/Ops.class").readBytes()

        val table = VmProgramTable()
        val vm = JvmVmVirtualizer(
            table, explicit = emptySet(), auto = true, includePrefixes = listOf("demo.Ops"), maxMethods = 64,
        )
        val transformed = vm.transform(original)
        val node = readNode(transformed)
        val stubbedNames = stubbed(node)
        assertEquals(
            setOf(
                "div", "rem", "narrow", "denseSwitch", "sparseSwitch", "switchLoop",
                "longOps", "longCmp", "floatOps", "floatCmp", "doubleOps", "doubleCmp",
                "mixConvert", "wideLoop",
            ),
            stubbedNames,
        )
        assertEquals(stubbedNames.size, table.size)
        // Switches are lowered to compare chains; division / wide arithmetic are gone from the stub.
        for (name in stubbedNames) {
            val m = node.methods.first { it.name == name }
            for (insn in m.instructions) {
                assertFalse(
                    "$name still contains opcode ${insn.opcode}",
                    insn.opcode == Opcodes.TABLESWITCH || insn.opcode == Opcodes.LOOKUPSWITCH ||
                        insn.opcode == Opcodes.IDIV || insn.opcode == Opcodes.LDIV ||
                        insn.opcode == Opcodes.LADD || insn.opcode == Opcodes.FADD || insn.opcode == Opcodes.DADD,
                )
            }
        }

        val loader = URLClassLoader(arrayOf(classes.toURI().toURL()))
        val prevTccl = Thread.currentThread().contextClassLoader
        Thread.currentThread().contextClassLoader = loader
        try {
            val cls = loader.loadClass("demo.Ops")
            fun run(method: String, args: Array<Any?>): Any? =
                Vm.executeProgram(table.entries()[vm.programIds.getValue("demo/Ops#$method")], args)

            // ① IDIV / IREM incl. overflow and divide-by-zero.
            val div = cls.getMethod("div", Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
            val rem = cls.getMethod("rem", Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
            for ((a, b) in listOf(7 to 2, -7 to 2, 7 to -2, -7 to -2, Int.MIN_VALUE to -1, Int.MIN_VALUE to 3, 0 to 5)) {
                assertEquals("div($a,$b)", div.invoke(null, a, b), run("div", arrayOf(a, b)))
                assertEquals("rem($a,$b)", rem.invoke(null, a, b), run("rem", arrayOf(a, b)))
            }
            for (method in listOf("div", "rem")) {
                val ex = try {
                    run(method, arrayOf(5, 0)); null
                } catch (t: Throwable) {
                    t
                }
                assertTrue("$method(5,0) must throw ArithmeticException, got $ex", ex is ArithmeticException)
            }

            val narrow = cls.getMethod("narrow", Int::class.javaPrimitiveType)
            for (x in listOf(0, 1, 127, 128, 255, 256, -1, -300, 65535, 70000, Int.MIN_VALUE, Int.MAX_VALUE)) {
                assertEquals("narrow($x)", narrow.invoke(null, x), run("narrow", arrayOf(x)))
            }

            // ① TABLESWITCH / LOOKUPSWITCH incl. switch inside a loop.
            val dense = cls.getMethod("denseSwitch", Int::class.javaPrimitiveType)
            val sparse = cls.getMethod("sparseSwitch", Int::class.javaPrimitiveType)
            for (n in listOf(-1, 0, 1, 2, 3, 4, 100)) {
                assertEquals("denseSwitch($n)", dense.invoke(null, n), run("denseSwitch", arrayOf(n)))
            }
            for (n in listOf(-50001, -50000, 0, 7, 8, 1000, 99999, 100000)) {
                assertEquals("sparseSwitch($n)", sparse.invoke(null, n), run("sparseSwitch", arrayOf(n)))
            }
            val switchLoop = cls.getMethod("switchLoop", Int::class.javaPrimitiveType)
            for (n in 0..15) {
                assertEquals("switchLoop($n)", switchLoop.invoke(null, n), run("switchLoop", arrayOf(n)))
            }

            // ② long arithmetic / compare / shifts / loop.
            val longOps = cls.getMethod("longOps", Long::class.javaPrimitiveType, Long::class.javaPrimitiveType)
            val longPairs = listOf(
                1L to 2L, -7L to 3L, 1234567890123L to -77L, Long.MIN_VALUE to -1L,
                Long.MIN_VALUE to 3L, 0L to 0L, 5L to 0L, Long.MAX_VALUE to 7L,
            )
            for ((a, b) in longPairs) {
                assertEquals("longOps($a,$b)", longOps.invoke(null, a, b), run("longOps", slotArgs("JJ", a, b)))
            }
            val longCmp = cls.getMethod("longCmp", Long::class.javaPrimitiveType, Long::class.javaPrimitiveType)
            for ((a, b) in listOf(1L to 2L, 2L to 2L, 3L to 2L, Long.MIN_VALUE to Long.MAX_VALUE, Long.MAX_VALUE to Long.MAX_VALUE)) {
                assertEquals("longCmp($a,$b)", longCmp.invoke(null, a, b), run("longCmp", slotArgs("JJ", a, b)))
            }
            val wideLoop = cls.getMethod("wideLoop", Long::class.javaPrimitiveType)
            for (n in listOf(0L, 1L, 2L, 10L, 1000L, -5L)) {
                assertEquals("wideLoop($n)", wideLoop.invoke(null, n), run("wideLoop", arrayOf(n)))
            }

            // ② float / double arithmetic and comparisons (NaN, infinities, -0.0).
            val floatOps = cls.getMethod("floatOps", Float::class.javaPrimitiveType, Float::class.javaPrimitiveType)
            val doubleOps = cls.getMethod("doubleOps", Double::class.javaPrimitiveType, Double::class.javaPrimitiveType)
            val specials = listOf(0.0, -0.0, 1.5, -2.25, 7.0, 1e20, -1e-20)
            for (a in specials) {
                for (b in specials) {
                    val fa = a.toFloat(); val fb = b.toFloat()
                    assertEquals("floatOps($fa,$fb)", floatOps.invoke(null, fa, fb), run("floatOps", arrayOf(fa, fb)))
                    assertEquals("doubleOps($a,$b)", doubleOps.invoke(null, a, b), run("doubleOps", slotArgs("DD", a, b)))
                }
            }
            for ((a, b) in listOf(1.5f to 2.5f, 2.5f to 1.5f, 1.5f to 1.5f, Float.NaN to 1f, 1f to Float.NaN, Float.NaN to Float.NaN, Float.POSITIVE_INFINITY to 1f)) {
                val fc = cls.getMethod("floatCmp", Float::class.javaPrimitiveType, Float::class.javaPrimitiveType)
                assertEquals("floatCmp($a,$b)", fc.invoke(null, a, b), run("floatCmp", arrayOf(a, b)))
            }
            for ((a, b) in listOf(1.5 to 2.5, 2.5 to 1.5, 1.5 to 1.5, Double.NaN to 1.0, 1.0 to Double.NaN, Double.NaN to Double.NaN, Double.NEGATIVE_INFINITY to 1.0)) {
                val dc = cls.getMethod("doubleCmp", Double::class.javaPrimitiveType, Double::class.javaPrimitiveType)
                assertEquals("doubleCmp($a,$b)", dc.invoke(null, a, b), run("doubleCmp", slotArgs("DD", a, b)))
            }

            // ② conversions across all primitive types (incl. NaN / saturation semantics).
            val mix = cls.getMethod(
                "mixConvert",
                Int::class.javaPrimitiveType, Long::class.javaPrimitiveType,
                Float::class.javaPrimitiveType, Double::class.javaPrimitiveType,
            )
            val mixes = listOf(
                listOf(-3, 7L, 1.5f, 2.25),
                listOf(0, 0L, 0f, 0.0),
                listOf(Int.MAX_VALUE, Long.MIN_VALUE, Float.NaN, Double.NEGATIVE_INFINITY),
                listOf(Int.MIN_VALUE, Long.MAX_VALUE, Float.POSITIVE_INFINITY, Double.NaN),
                listOf(12345, -9876543210L, -3.75f, 1e18),
            )
            for (m in mixes) {
                val (i, l, f, d) = listOf(m[0] as Int, m[1] as Long, m[2] as Float, m[3] as Double)
                assertEquals("mixConvert($i,$l,$f,$d)", mix.invoke(null, i, l, f, d), run("mixConvert", slotArgs("IJFD", i, l, f, d)))
            }
        } finally {
            Thread.currentThread().contextClassLoader = prevTccl
            loader.close()
        }
    }

    @Test
    fun `static fields and static calls match the jvm`() {
        val classes = File(work, "classes-static")
        compile(
            mapOf(
                "demo/State.java" to stateSource,
                "demo/Init.java" to initSource,
                "demo/Helper.java" to helperSource,
                "demo/Caller.java" to callerSource,
            ),
            classes,
        )
        val table = VmProgramTable()
        val vm = JvmVmVirtualizer(
            table, explicit = emptySet(), auto = true, includePrefixes = listOf("demo."), maxMethods = 64,
        )
        val transformed = HashMap<String, ByteArray>()
        for (rel in listOf("demo/State.class", "demo/Init.class", "demo/Helper.class", "demo/Caller.class")) {
            transformed[rel] = vm.transform(File(classes, rel).readBytes())
        }
        val stateStubs = stubbed(readNode(transformed.getValue("demo/State.class")))
        assertTrue("State.bump must be virtualised", "bump" in stateStubs)
        assertTrue("State.setAll must be virtualised", "setAll" in stateStubs)
        assertTrue("State.snapshot must be virtualised", "snapshot" in stateStubs)
        assertTrue("State.labelIsInit must be virtualised", "labelIsInit" in stateStubs)
        val callerNode = readNode(transformed.getValue("demo/Caller.class"))
        val callerStubs = stubbed(callerNode)
        assertEquals(
            setOf("callHelper", "callFlag", "callTag", "callMath", "callChecked", "callFail", "refs"),
            callerStubs,
        )
        // Static member accesses become straight-line direct-call helpers on the caller class.
        val callerHelpers = callerNode.methods.filter { it.name.startsWith("harden\$vm\$") }
        assertTrue("expected generated static-member helpers on Caller", callerHelpers.isNotEmpty())
        assertTrue(
            "expected a direct INVOKESTATIC Helper.add helper",
            callerHelpers.any { m ->
                m.instructions.any {
                    it is MethodInsnNode && it.opcode == Opcodes.INVOKESTATIC &&
                        it.owner == "demo/Helper" && it.name == "add"
                }
            },
        )
        val bridges = vm.bridgeClasses()
        assertTrue("expected a generated VmBridge for package demo", bridges.keys.any { it.startsWith("demo/HardenVmBridge") })
        for ((name, bytes) in bridges) {
            val node = readNode(bytes)
            assertTrue("$name must implement VmBridge", node.interfaces.contains("harden/jvm/VmBridge"))
            assertTrue("$name must expose INSTANCE", node.fields.any { it.name == "INSTANCE" })
            assertTrue(
                "$name must define call(int, Object)",
                node.methods.any { it.name == "call" && it.desc == "(I[Ljava/lang/Object;I)Ljava/lang/Object;" },
            )
        }
        // Helper.fail / Helper.checked use string concatenation (invokedynamic) -> left untouched.
        val helperStubs = stubbed(readNode(transformed.getValue("demo/Helper.class")))
        assertTrue("add" in helperStubs && "mul" in helperStubs && "tag" in helperStubs)
        assertFalse("fail" in helperStubs)
        assertFalse("checked" in helperStubs)
        assertTrue("Init.read must be virtualised", "read" in stubbed(readNode(transformed.getValue("demo/Init.class"))))

        // Write transformed classes + generated bridges. Helper stays original so its virtualised
        // stubs are not entered without a container during this in-process test.
        val runtimeDir = File(work, "classes-static-runtime")
        runtimeDir.mkdirs()
        for (rel in listOf("demo/State.class", "demo/Init.class", "demo/Caller.class")) {
            File(runtimeDir, rel).apply { parentFile.mkdirs() }.writeBytes(transformed.getValue(rel))
        }
        File(runtimeDir, "demo/Helper.class").apply { parentFile.mkdirs() }
            .writeBytes(File(classes, "demo/Helper.class").readBytes())
        for ((name, bytes) in bridges) {
            File(runtimeDir, "$name.class").apply { parentFile.mkdirs() }.writeBytes(bytes)
        }

        val originalLoader = URLClassLoader(arrayOf(classes.toURI().toURL()))
        val loader = URLClassLoader(arrayOf(runtimeDir.toURI().toURL()))
        val prevTccl = Thread.currentThread().contextClassLoader
        Thread.currentThread().contextClassLoader = loader
        try {
            fun run(method: String, args: Array<Any?> = emptyArray()): Any? =
                Vm.executeProgram(table.entries()[vm.programIds.getValue(method)], args)

            // ③ class initialization on first GETSTATIC: Init.<clinit> sets value = 41 + calls = 42.
            assertEquals(42, run("demo/Init#read"))
            val initCls = loader.loadClass("demo.Init")
            assertEquals(42, initCls.getField("value").getInt(null))
            assertEquals(1, initCls.getField("calls").getInt(null))

            // ③ PUTSTATIC/GETSTATIC across every primitive kind + String + DUP/DUP2 compound assign.
            val state = loader.loadClass("demo.State")
            // setAll(int,long,boolean,byte,char,short,float,double,String), slot-laid-out args.
            run("demo/State#setAll", arrayOf<Any?>(5, 10L, null, 0, 1, 65, 2, 1.5f, 2.5, null, "init"))
            assertEquals(8, run("demo/State#bump", arrayOf(3)))
            assertEquals(8, state.getField("counter").getInt(null))
            assertEquals(17L, run("demo/State#bumpBig", arrayOf(7L)))
            assertEquals(17L, state.getField("big").getLong(null))
            // snapshot: counter(8) + big(17) + tiny(1) + letter('A'=65) + small(2) + ratio(1) + scale(2) = 96
            assertEquals(96, run("demo/State#snapshot"))
            assertEquals(1, run("demo/State#labelIsInit"))
            assertEquals(8, run("demo/State#readCounter"))

            run("demo/State#setAll", arrayOf<Any?>(-4, -9L, null, 1, -2, 122, 300, -1.75f, -2.9, null, null))
            assertEquals(-4, state.getField("counter").getInt(null))
            assertEquals(-9L, state.getField("big").getLong(null))
            assertEquals(true, state.getField("flag").getBoolean(null))
            assertEquals((-2).toByte(), state.getField("tiny").getByte(null))
            assertEquals('z', state.getField("letter").getChar(null))
            assertEquals(300.toShort(), state.getField("small").getShort(null))
            assertEquals(-1.75f, state.getField("ratio").getFloat(null))
            assertEquals(-2.9, state.getField("scale").getDouble(null), 0.0)
            assertNull(state.getField("label").get(null))
            assertEquals(0, run("demo/State#labelIsInit"))
            // snapshot: counter(-4) + big(-9) + flag(1) + tiny(-2) + letter(122) + small(300)
            //           + ratio(-1) + scale(-2) - 1000 = -595
            assertEquals(-595, run("demo/State#snapshot"))

            // ③ INVOKESTATIC: package-private / private / other class / JDK / wrappers / refs.
            // Expected values come from the original classes (pure static helpers, no shared state).
            val caller = originalLoader.loadClass("demo.Caller")
            val callHelper = caller.getMethod("callHelper", Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
            for ((a, b) in listOf(6 to 3, -5 to 7, 0 to 0, 1000 to -2000)) {
                assertEquals("callHelper($a,$b)", callHelper.invoke(null, a, b), run("demo/Caller#callHelper", arrayOf(a, b)))
            }
            for (b in listOf(true, false)) {
                val expected = (caller.getMethod("callFlag", Boolean::class.javaPrimitiveType).invoke(null, b) as Boolean)
                val actual = run("demo/Caller#callFlag", arrayOf(if (b) 1 else 0))
                assertEquals("callFlag($b)", if (expected) 1 else 0, actual)
            }
            assertEquals("tagged", run("demo/Caller#callTag", arrayOf("tagged")))
            assertNull(run("demo/Caller#callTag", arrayOf<Any?>(null)))

            val callMath = caller.getMethod("callMath", Int::class.javaPrimitiveType)
            for (x in listOf(-9, 0, 5, Int.MIN_VALUE, Int.MAX_VALUE)) {
                assertEquals("callMath($x)", callMath.invoke(null, x), run("demo/Caller#callMath", arrayOf(x)))
            }

            // Reference branches: IFNULL / IF_ACMPEQ with interned vs fresh String.
            assertEquals(0, run("demo/Caller#refs", arrayOf<Any?>(null)))
            assertEquals(2, run("demo/Caller#refs", arrayOf("lit")))
            assertEquals(1, run("demo/Caller#refs", arrayOf(String(charArrayOf('l', 'i', 't')))))

            // Exception propagation from INVOKESTATIC (unchecked and checked).
            val failEx = try {
                run("demo/Caller#callFail", arrayOf(7)); null
            } catch (t: Throwable) {
                t
            }
            assertTrue("expected IllegalStateException, got $failEx", failEx is IllegalStateException)
            assertEquals("boom-7", failEx?.message)
            assertEquals(0, run("demo/Caller#callFail", arrayOf(0)))
            assertEquals(10, run("demo/Caller#callChecked", arrayOf(5)))
            val checkedEx = try {
                run("demo/Caller#callChecked", arrayOf(-3)); null
            } catch (t: Throwable) {
                t
            }
            assertTrue("expected checked Exception, got $checkedEx", checkedEx is Exception && checkedEx !is RuntimeException)
            assertEquals("checked--3", checkedEx?.message)
        } finally {
            Thread.currentThread().contextClassLoader = prevTccl
            loader.close()
            originalLoader.close()
        }
    }

    @Test
    fun `hardened jar with expanded vm runs plain and hardened identically`() {
        val classes = File(work, "classes-e2e")
        compile(
            mapOf(
                "demo/Ops.java" to opsSource,
                "demo/State.java" to stateSource,
                "demo/Init.java" to initSource,
                "demo/Helper.java" to helperSource,
                "demo/Caller.java" to callerSource,
                "demo/Main.java" to mainSource,
            ),
            classes,
        )
        val entries = listOf(
            "demo/Main.class", "demo/Ops.class", "demo/State.class", "demo/Init.class",
            "demo/Helper.class", "demo/Caller.class",
        )
        val input = File(work, "ext.jar")
        makeJar(input, classes, entries)
        val output = File(work, "ext-hardened.jar")
        val result = JvmHardener.harden(
            input, output,
            JvmHardenConfig(
                includes = listOf("demo.**"),
                encryptStrings = false,
                shellTraps = false,
                obfuscateRuntime = false,
                vmAuto = true,
                vmMax = 64,
            ),
        )
        assertTrue("expected many virtualised methods, got ${result.virtualizedMethods}", result.virtualizedMethods >= 30)
        assertEquals(result.virtualizedMethods, result.vmPrograms)

        // Static member refs and switch lowering must not leak original opcodes into stubs.
        val container = ZipFile(output).use { z ->
            z.getInputStream(z.getEntry("harden/container.bin")).use { it.readBytes() }
        }
        val containerNames = ContainerReader.parse(container).second.map { it.name }
        val vmCount = containerNames.count { it.startsWith("@vm/") }
        assertEquals(result.vmPrograms, vmCount)
        assertTrue(
            "expected generated VmBridge class in container, got $containerNames",
            containerNames.any { it.startsWith("demo/HardenVmBridge") },
        )

        val plain = java("-cp", input.absolutePath, "demo.Main")
        assertEquals(plain.combined, 0, plain.exit)
        assertTrue(plain.stdout.contains("div=3,-1"))
        assertTrue(plain.stdout.contains("checked=java.lang.Exception:checked--3"))
        assertTrue(plain.stdout.contains("fail=java.lang.IllegalStateException:boom-7"))

        val hardened = java(
            "-Djava.system.class.loader=harden.jvm.BootClassLoader",
            "-XX:+DisableAttachMechanism",
            "-cp", output.absolutePath,
            "demo.Main",
        )
        assertEquals(hardened.combined, 0, hardened.exit)
        assertEquals(plain.stdout, hardened.stdout)
        assertFalse("clean run must stay silent, got: ${hardened.stderr}", hardened.stderr.contains("[harden]"))
    }
}
