package harden.android

import harden.core.AndroidTools
import harden.core.DexStringEncryptor
import harden.core.StringTable
import harden.core.VmProgramTable
import harden.core.VmVirtualizer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import javax.tools.ToolProvider

/** Translates a real javac+D8 dex method into T3 VM bytecode and executes it on the JVM. */
class VmRuntimeTest {
    private val work: File = Files.createTempDirectory("harden-vm-test").toFile()

    private fun sdkOrNull(): AndroidTools.Sdk? {
        val candidates = listOfNotNull(
            System.getProperty("harden.test.androidSdk"),
            System.getenv("ANDROID_HOME"),
            System.getenv("ANDROID_SDK_ROOT"),
        ).map { File(it) }.filter { it.isDirectory }
        for (root in candidates) {
            try {
                return AndroidTools.locate(sdkRoot = root)
            } catch (_: Exception) {
            }
        }
        return null
    }

    private fun buildDex(sdk: AndroidTools.Sdk): ByteArray {
        val src = File(work, "Dummy.java")
        src.writeText(
            """
            public class Dummy {
                public static int calc(int a, int b) {
                    int x = a + b * 2;
                    if (x > 10) {
                        x = x - 3;
                    }
                    return x;
                }
                public static String label(int n) {
                    if (n > 0) {
                        return "pos-harden-secret-秘密";
                    }
                    return "neg";
                }
            }
            """.trimIndent(),
        )
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", work.absolutePath, src.absolutePath))
        return AndroidTools.dex(listOf(File(work, "Dummy.class")), File(work, "dex"), 28, sdk)
    }

    private fun virtualize(dex: ByteArray, method: String): ByteArray {
        val table = VmProgramTable()
        val vm = VmVirtualizer(table, setOf("Dummy#$method"), auto = false, includePrefixes = emptyList(), maxMethods = 15)
        DexStringEncryptor.transform(
            dex, StringTable(), 28, File(work, "smali-$method"),
            DexStringEncryptor.Stats(), vm, encryptStrings = false,
        )
        assertTrue("expected exactly one VM program for $method, got ${table.size}", table.size == 1)
        return table.entries()[0]
    }

    @Test
    fun `virtualized int method executes arithmetic and branch identically`() {
        val sdk = sdkOrNull()
        assumeTrue("Android SDK not available; skipping VM runtime test", sdk != null)
        val dex = buildDex(sdk!!)
        val program = virtualize(dex, "calc")
        assertEquals(3, Vm.executeProgram(program, arrayOf(1, 1))) // 1 + 2 = 3 <= 10
        assertEquals(18, Vm.executeProgram(program, arrayOf(1, 10))) // 1 + 20 = 21 > 10 -> 18
        assertEquals(5, Vm.executeProgram(program, arrayOf(1, 2)))
    }

    @Test
    fun `virtualized string method keeps string constants and branches`() {
        val sdk = sdkOrNull()
        assumeTrue("Android SDK not available; skipping VM runtime test", sdk != null)
        val dex = buildDex(sdk!!)
        val program = virtualize(dex, "label")
        assertEquals("pos-harden-secret-秘密", Vm.executeProgram(program, arrayOf(3)))
        assertEquals("neg", Vm.executeProgram(program, arrayOf(-1)))
    }
}
