package harden.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes

/**
 * Host-JVM coverage for the Xposed-family heuristics: a synthetic class loader stands in for the
 * boot class path and hand-built stack frames stand in for hook frames. The native FindClass check
 * is covered on-device (see evidence/harden/xposed-detect-2026-12-19.md).
 */
class XposedDetectTest {

    private fun syntheticLoader(vararg names: String): ClassLoader =
        object : ClassLoader(null) {
            init {
                for (name in names) {
                    val cw = ClassWriter(0)
                    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, name.replace('.', '/'), null, "java/lang/Object", null)
                    cw.visitEnd()
                    val bytes = cw.toByteArray()
                    defineClass(name, bytes, 0, bytes.size)
                }
            }
        }

    @Test
    fun `clean class loaders report no xposed class`() {
        assertNull(XposedDetect.classSignal(javaClass.classLoader))
        assertNull(XposedDetect.classSignal(null))
    }

    @Test
    fun `xposed api class reachable from the class loader yields xposed-class`() {
        assertEquals("xposed-class", XposedDetect.classSignal(syntheticLoader("de.robv.android.xposed.XposedBridge")))
        assertEquals("xposed-class", XposedDetect.classSignal(syntheticLoader("de.robv.android.xposed.XposedHelpers")))
        assertNull(
            "an unrelated synthetic class must not trigger the check",
            XposedDetect.classSignal(syntheticLoader("com.example.NotXposed")),
        )
    }

    @Test
    fun `clean stacks yield no signal`() {
        assertNull(XposedDetect.stackSignal(Throwable().stackTrace))
        assertNull(
            XposedDetect.stackSignal(
                arrayOf(
                    StackTraceElement("java.lang.Thread", "run", "Thread.java", 1),
                    StackTraceElement("top.jayvin.lumbra.MainActivity", "onCreate", "MainActivity.kt", 10),
                ),
            ),
        )
    }

    @Test
    fun `xposed bridge and lsposed hook frames are reported as tokens only`() {
        assertEquals(
            "xposed-stack:XposedBridge",
            XposedDetect.stackSignal(
                arrayOf(
                    StackTraceElement("de.robv.android.xposed.XposedBridge", "handleHookedMethod", "XposedBridge.java", 1),
                    StackTraceElement("harden.android.HardenChecks", "run", "HardenChecks.java", 1),
                ),
            ),
        )
        assertEquals(
            "xposed-stack:LSPosed",
            XposedDetect.stackSignal(
                arrayOf(
                    StackTraceElement("org.lsposed.lspd.impl.LSPosedBridge", "hook", "LSPosedBridge.java", 1),
                ),
            ),
        )
        assertEquals(
            "xposed-stack:LSPHooker_",
            XposedDetect.stackSignal(
                arrayOf(
                    StackTraceElement("top.jayvin.lumbra.MainActivity", "LSPHooker_onCreate", "MainActivity.kt", 1),
                ),
            ),
        )
        assertEquals(
            "xposed-stack:EdHooker_",
            XposedDetect.stackSignal(
                arrayOf(
                    StackTraceElement("top.jayvin.lumbra.MainActivity", "EdHooker_onCreate", "MainActivity.kt", 1),
                ),
            ),
        )
    }
}
