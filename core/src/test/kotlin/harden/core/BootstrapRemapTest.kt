package harden.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import java.io.File
import java.net.URLClassLoader
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * Host-side coverage for B1 (bootstrap runtime renaming): contract classes survive untouched,
 * internal classes/methods are renamed with all references rewritten, and the transformed classes
 * still link and run on a real JVM.
 */
class BootstrapRemapTest {
    private val work: File = Files.createTempDirectory("harden-bootstrap-remap-test").toFile()

    private fun buildJar(file: File) {
        val classes = LinkedHashMap<String, ByteArray>()

        // Kept contract class (manifest factory name): calls an internal class.
        classes["harden/android/HardenAppComponentFactory"] = run {
            val cw = ClassWriter(ClassWriter.COMPUTE_MAXS)
            cw.visit(Opcodes.V1_5, Opcodes.ACC_PUBLIC, "harden/android/HardenAppComponentFactory", null, "java/lang/Object", null)
            val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "probe", "()Ljava/lang/String;", null, null)
            mv.visitCode()
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, "harden/android/HardenChecks", "run", "()Ljava/lang/String;", false)
            mv.visitInsn(Opcodes.ARETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
            cw.visitEnd()
            cw.toByteArray()
        }
        // Kept contract class (generated KeyMaterial).
        classes["harden/android/KeyMaterial"] = run {
            val cw = ClassWriter(ClassWriter.COMPUTE_MAXS)
            cw.visit(Opcodes.V1_5, Opcodes.ACC_PUBLIC or Opcodes.ACC_FINAL, "harden/android/KeyMaterial", null, "java/lang/Object", null)
            val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "route", "()Ljava/lang/String;", null, null)
            mv.visitCode()
            mv.visitLdcInsn("auto")
            mv.visitInsn(Opcodes.ARETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
            cw.visitEnd()
            cw.toByteArray()
        }
        // Renamed internal classes: HardenChecks.run() -> "checks:" + XposedDetect.classSignal()
        classes["harden/android/HardenChecks"] = run {
            val cw = ClassWriter(ClassWriter.COMPUTE_MAXS)
            // Package-private on purpose: if the remapper moved it to another package, the kept
            // public factory would fail with IllegalAccessError when it calls run().
            cw.visit(Opcodes.V1_5, Opcodes.ACC_FINAL, "harden/android/HardenChecks", null, "java/lang/Object", null)
            cw.visitSource("HardenChecks.java", null)
            val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "run", "()Ljava/lang/String;", null, null)
            mv.visitCode()
            mv.visitLdcInsn("checks:")
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, "harden/android/XposedDetect", "classSignal", "()Ljava/lang/String;", false)
            mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "concat", "(Ljava/lang/String;)Ljava/lang/String;", false)
            mv.visitInsn(Opcodes.ARETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
            cw.visitEnd()
            cw.toByteArray()
        }
        classes["harden/android/XposedDetect"] = run {
            val cw = ClassWriter(ClassWriter.COMPUTE_MAXS)
            cw.visit(Opcodes.V1_5, Opcodes.ACC_FINAL, "harden/android/XposedDetect", null, "java/lang/Object", null)
            cw.visitSource("XposedDetect.java", null)
            val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "classSignal", "()Ljava/lang/String;", null, null)
            mv.visitCode()
            mv.visitLdcInsn("xposed-class")
            mv.visitInsn(Opcodes.ARETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
            cw.visitEnd()
            cw.toByteArray()
        }

        ZipOutputStream(file.outputStream()).use { zip ->
            for ((name, bytes) in classes) {
                zip.putNextEntry(ZipEntry("$name.class"))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
    }

    private fun entryNames(jar: File): Set<String> = ZipFile(jar).use { z ->
        val out = LinkedHashSet<String>()
        val en = z.entries()
        while (en.hasMoreElements()) {
            val e = en.nextElement()
            if (!e.isDirectory) out.add(e.name)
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

    @Test
    fun `renames internal classes and methods, keeps contracts, and transformed code still links`() {
        val input = File(work, "runtime.jar")
        buildJar(input)
        val output = File(work, "runtime-obfuscated.jar")
        val seed = ByteArray(32) { (it + 5).toByte() }
        val result = BootstrapRemap.transform(input, output, seed)
        assertEquals(2, result.renamedClasses)
        assertTrue("at least classSignal must be renamed", result.renamedMethods >= 1)

        val names = entryNames(output)
        assertEquals(4, names.size)
        assertTrue(names.contains("harden/android/HardenAppComponentFactory.class"))
        assertTrue(names.contains("harden/android/KeyMaterial.class"))
        assertFalse(names.any { it.contains("HardenChecks") || it.contains("XposedDetect") })
        assertEquals(2, names.count { it.startsWith("harden/android/o") })
        assertTrue("renamed classes must stay in harden/android for package-private access", names.all { it.startsWith("harden/android/") })

        ZipFile(output).use { z ->
            val en = z.entries()
            while (en.hasMoreElements()) {
                val e = en.nextElement()
                val bytes = z.getInputStream(e).readBytes()
                assertFalse("${e.name} still mentions HardenChecks", contains(bytes, "HardenChecks"))
                assertFalse("${e.name} still mentions XposedDetect", contains(bytes, "XposedDetect"))
            }
        }

        // The renamed bytecode must link and execute: kept class calls renamed class/method.
        URLClassLoader(arrayOf(output.toURI().toURL()), null).use { cl ->
            val factory = Class.forName("harden.android.HardenAppComponentFactory", true, cl)
            assertEquals("checks:xposed-class", factory.getMethod("probe").invoke(null))
            val keyMaterial = Class.forName("harden.android.KeyMaterial", true, cl)
            assertEquals("auto", keyMaterial.getMethod("route").invoke(null))
        }

        // Deterministic per seed, different names across builds.
        val output2 = File(work, "runtime-obfuscated-2.jar")
        BootstrapRemap.transform(input, output2, seed)
        assertEquals(entryNames(output), entryNames(output2))
        val output3 = File(work, "runtime-obfuscated-3.jar")
        BootstrapRemap.transform(input, output3, ByteArray(32) { 9 })
        assertNotEquals(entryNames(output), entryNames(output3))
    }
}
