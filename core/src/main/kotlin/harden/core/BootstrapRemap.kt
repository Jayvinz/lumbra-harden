package harden.core

import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassVisitor
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.FieldVisitor
import org.objectweb.asm.MethodVisitor
import org.objectweb.asm.Opcodes
import org.objectweb.asm.commons.ClassRemapper
import org.objectweb.asm.commons.Remapper
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * B1: renames the non-contract part of the Android bootstrap runtime before D8.
 *
 * The bootstrap dex is the only readable "shell" (business dex live encrypted in payload.bin).
 * Anything in it that keeps a self-describing name (`HardenChecks`, `XposedDetect`,
 * `EventLogWriter`, `ApkSigningBlock`, `AesGcm`, ...) hands a static analyst a map of the
 * protection. This pass renames every runtime class that is NOT an external contract, plus its
 * methods and fields, to short per-build names in a random package, rewriting all references
 * inside the runtime jar in the same pass (ASM ClassRemapper).
 *
 * Kept unchanged (the true contracts with the outside world):
 *  - `harden/android/HardenAppComponentFactory` (+ its anonymous inner classes): named by the
 *    patched AndroidManifest `android:appComponentFactory` and overriding AppComponentFactory;
 *  - `harden/android/T4`, `AnonFd`, `NativeProbe`: JNI classes/methods registered by name in
 *    libharden.so (`RegisterNatives` in harden.c);
 *  - `harden/android/StringVault` (+ `get`): called by T2-rewritten business dex;
 *  - `harden/android/Vm` (+ `invoke`): called by T3-virtualised method stubs;
 *  - `harden/android/KeyMaterial`: generated class referenced by the runtime.
 *
 * Method names that override framework/library contracts (`run` for Runnable, `findLibrary` for
 * ClassLoader, `onDex/onStrings/onVm` for Container.Sink, Object methods) are kept as well.
 * The renaming is deterministic per build master and changes every build.
 */
object BootstrapRemap {
    data class Result(val renamedClasses: Int, val renamedMethods: Int, val renamedFields: Int)

    private val KEEP_CLASSES = setOf(
        "harden/android/HardenAppComponentFactory",
        "harden/android/KeyMaterial",
        "harden/android/T4",
        "harden/android/AnonFd",
        "harden/android/NativeProbe",
        "harden/android/StringVault",
        "harden/android/Vm",
        "harden/android/Vm\$Program",
    )

    private val KEEP_METHOD_NAMES = setOf(
        "<init>", "<clinit>",
        // java.lang.Object / platform overrides
        "toString", "equals", "hashCode", "clone", "finalize", "getClass", "notify", "notifyAll", "wait",
        // framework / cross-class contracts inside the bootstrap
        "run", "findLibrary", "findClass", "loadClass",
        "onDex", "onStrings", "onVm",
    )

    private fun isKeptClass(name: String): Boolean =
        name in KEEP_CLASSES || name.startsWith("harden/android/HardenAppComponentFactory$")

    private class Collector : ClassVisitor(Opcodes.ASM9) {
        val methods = LinkedHashSet<String>()
        val fields = LinkedHashSet<String>()
        override fun visitMethod(access: Int, name: String, descriptor: String, signature: String?, exceptions: Array<out String>?): MethodVisitor? {
            methods.add(name)
            return null
        }
        override fun visitField(access: Int, name: String, descriptor: String, signature: String?, value: Any?): FieldVisitor? {
            fields.add(name)
            return null
        }
    }

    private class MapRemapper(
        private val classMap: Map<String, String>,
        private val methodMap: Map<String, String>,
        private val fieldMap: Map<String, String>,
    ) : Remapper() {
        override fun map(internalName: String): String = classMap[internalName] ?: internalName
        override fun mapMethodName(owner: String, name: String, descriptor: String): String =
            methodMap["$owner#$name"] ?: name
        override fun mapFieldName(owner: String, name: String, descriptor: String): String =
            fieldMap["$owner#$name"] ?: name
    }

    private fun shortName(index: Int): String {
        val sb = StringBuilder()
        var n = index
        while (true) {
            sb.insert(0, ('a' + (n % 26)))
            n = n / 26 - 1
            if (n < 0) break
        }
        return sb.toString()
    }

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    private fun hex(bytes: ByteArray, len: Int): String {
        val sb = StringBuilder(len)
        for (i in 0 until len) {
            val b = bytes[i / 2].toInt()
            sb.append(Character.forDigit((b ushr (if (i % 2 == 0) 4 else 0)) and 0xF, 16))
        }
        return sb.toString()
    }

    /** Transforms [inputJar] into [outputJar], mapping every non-contract runtime class. */
    fun transform(inputJar: File, outputJar: File, seed: ByteArray): Result {
        val entries = LinkedHashMap<String, ByteArray>()
        ZipFile(inputJar).use { zip ->
            val en = zip.entries()
            while (en.hasMoreElements()) {
                val e = en.nextElement()
                if (!e.isDirectory) entries[e.name] = zip.getInputStream(e).readBytes()
            }
        }
        val classEntries = entries.filterKeys { it.endsWith(".class") }
        val names = classEntries.keys.map { it.removeSuffix(".class") }.sorted()

        // 1) Map classes: keep the `harden.android` package (package-private access between the
        //    runtime classes depends on it — moving them to a subpackage breaks route b2 with
        //    IllegalAccessError), but give every renamed class a per-build opaque name.
        val prefix = "o" + hex(sha256(seed + "bootstrap-remap/v1".toByteArray()), 4)
        val classMap = LinkedHashMap<String, String>()
        var classSeq = 0
        for (name in names.filter { '$' !in it }) {
            if (isKeptClass(name)) continue
            classMap[name] = "harden/android/$prefix${shortName(classSeq++)}"
        }
        for (name in names.filter { '$' in it }) {
            if (isKeptClass(name)) continue
            val outer = name.substringBefore('$')
            val mappedOuter = classMap[outer]
            if (mappedOuter != null) {
                classMap[name] = "$mappedOuter\$${shortName(classSeq++)}"
            } else {
                classMap[name] = "harden/android/$prefix${shortName(classSeq++)}"
            }
        }

        // 2) Map methods/fields of every renamed class (contract method names are kept).
        val methodMap = LinkedHashMap<String, String>()
        val fieldMap = LinkedHashMap<String, String>()
        var methodCount = 0
        var fieldCount = 0
        for ((entryName, bytes) in classEntries) {
            val name = entryName.removeSuffix(".class")
            if (name !in classMap) continue
            val collector = Collector()
            ClassReader(bytes).accept(collector, ClassReader.SKIP_CODE or ClassReader.SKIP_DEBUG or ClassReader.SKIP_FRAMES)
            var mSeq = 0
            for (m in collector.methods) {
                if (m in KEEP_METHOD_NAMES) continue
                methodMap["$name#$m"] = shortName(mSeq++)
                methodCount++
            }
            var fSeq = 0
            for (f in collector.fields) {
                fieldMap["$name#$f"] = shortName(fSeq++)
                fieldCount++
            }
        }

        val remapper = MapRemapper(classMap, methodMap, fieldMap)
        outputJar.parentFile?.mkdirs()
        ZipOutputStream(FileOutputStream(outputJar)).use { zout ->
            for ((entryName, bytes) in entries) {
                val out = if (entryName.endsWith(".class")) {
                    val reader = ClassReader(bytes)
                    val writer = ClassWriter(0)
                    val cv = ClassRemapper(writer, remapper)
                    // Renamed classes lose debug info too: SourceFile would otherwise leak the
                    // original class name ("/* compiled from: HardenChecks.java */" in jadx).
                    val renamed = classMap.containsKey(entryName.removeSuffix(".class"))
                    reader.accept(cv, if (renamed) ClassReader.SKIP_DEBUG else 0)
                    writer.toByteArray()
                } else {
                    bytes
                }
                val outName = if (entryName.endsWith(".class")) {
                    (classMap[entryName.removeSuffix(".class")] ?: entryName.removeSuffix(".class")) + ".class"
                } else {
                    entryName
                }
                zout.putNextEntry(ZipEntry(outName))
                zout.write(out)
                zout.closeEntry()
            }
        }
        return Result(renamedClasses = classMap.size, renamedMethods = methodCount, renamedFields = fieldCount)
    }
}
