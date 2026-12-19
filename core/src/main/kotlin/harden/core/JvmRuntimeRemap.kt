package harden.core

import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassVisitor
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.FieldVisitor
import org.objectweb.asm.MethodVisitor
import org.objectweb.asm.Opcodes
import org.objectweb.asm.commons.ClassRemapper
import org.objectweb.asm.commons.Remapper
import java.security.MessageDigest
import java.util.Random

/**
 * B1-desktop: renames the non-contract part of the desktop runtime per build.
 *
 * The host jar ships the runtime class files in plaintext under `harden/jvm`; self-describing names like
 * `SelfCheck`, `Container`, `Enforcer`, `NativeProbe` or `EventReporter` hand a static analyst a
 * map of the protection and the exact names to patch. This pass renames every runtime class that
 * is NOT an external contract — plus its methods and fields — to short per-build names in the
 * same package (`harden.jvm.<letter>`), rewriting all references inside the runtime in one
 * ClassRemapper pass, and strips debug info (`SourceFile`, line numbers, local variable tables)
 * from every runtime class so decompiled output no longer shows the original file names.
 *
 * Kept unchanged (true contracts with the outside world):
 *  - `harden/jvm/BootClassLoader`: named by `-Djava.system.class.loader`;
 *  - `harden/jvm/KeyMaterial`: per-build generated class referenced by the runtime;
 *  - `harden/jvm/T4` (+ `open`/`probe`): JNI class/methods bound by `JNI_OnLoad` in harden_t4;
 *  - `harden/jvm/StringVault` (+ `get`): called by T2-rewritten protected classes;
 *  - `harden/jvm/Vm` (+ `invoke`/`executeProgram` and the nested `Program` holder): called by
 *    T3-rewritten virtualised method stubs (`INVOKESTATIC harden/jvm/Vm.invoke`);
 *  - `harden/jvm/VmBridge` (+ `call`): implemented by the T3-generated per-package bridge
 *    classes and invoked by the VM for static field/method sites.
 *
 * The mapping is deterministic per build master (seed) and changes every build. Same-package
 * renames keep package-private access intact.
 */
object JvmRuntimeRemap {
    data class Result(
        val entries: Map<String, ByteArray>,
        val renamedClasses: Int,
        val mapping: Map<String, String>,
    )

    private val KEEP_CLASSES = setOf(
        "harden/jvm/BootClassLoader",
        "harden/jvm/KeyMaterial",
        "harden/jvm/T4",
        "harden/jvm/StringVault",
        "harden/jvm/Vm",
        "harden/jvm/Vm\$Program",
        "harden/jvm/VmBridge",
    )

    private val KEEP_METHOD_NAMES = setOf(
        "<init>", "<clinit>",
        // java.lang.Object / Runnable / Thread overrides
        "toString", "equals", "hashCode", "clone", "finalize", "getClass", "notify", "notifyAll", "wait",
        "run", "call",
    )

    private class Collector : ClassVisitor(Opcodes.ASM9) {
        val methods = LinkedHashSet<String>()
        val fields = LinkedHashSet<String>()
        override fun visitMethod(
            access: Int, name: String, descriptor: String, signature: String?, exceptions: Array<out String>?,
        ): MethodVisitor? {
            methods.add(name)
            return null
        }

        override fun visitField(
            access: Int, name: String, descriptor: String, signature: String?, value: Any?,
        ): FieldVisitor? {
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

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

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

    fun remap(entries: Map<String, ByteArray>, seed: ByteArray): Result {
        val classEntries = entries.filterKeys {
            it.startsWith("harden/jvm/") && it.endsWith(".class")
        }
        val names = classEntries.keys.map { it.removeSuffix(".class") }.sorted()
        val topLevel = names.filter { '$' !in it }
        val nested = names.filter { '$' in it }

        // Per-build shuffled single-letter names in the same package (package-private access
        // between runtime classes stays valid; moving to a subpackage would break it).
        val letters = ('a'..'z').map { it.toString() }.toMutableList()
        val rngSeed = sha256(seed + "jvm-runtime-remap/shuffle/v1".toByteArray())
            .fold(0L) { acc, b -> acc * 31 + b }
        val rnd = Random(rngSeed)
        for (i in letters.size - 1 downTo 1) {
            val j = rnd.nextInt(i + 1)
            val tmp = letters[i]
            letters[i] = letters[j]
            letters[j] = tmp
        }
        val existing = names.toSet()
        val classMap = LinkedHashMap<String, String>()
        var seq = 0
        for (name in topLevel) {
            if (name in KEEP_CLASSES) continue
            var candidate: String
            do {
                candidate = "harden/jvm/" + letters.getOrElse(seq) { shortName(seq) }
                seq++
            } while (candidate in existing || candidate in classMap.values)
            classMap[name] = candidate
        }
        for (name in nested) {
            if (name in KEEP_CLASSES) continue
            val outer = name.substringBefore('$')
            val mappedOuter = classMap[outer]
            classMap[name] = if (mappedOuter != null) {
                "$mappedOuter\$${shortName(seq++)}"
            } else {
                "harden/jvm/${shortName(seq++)}"
            }
        }

        val methodMap = LinkedHashMap<String, String>()
        val fieldMap = LinkedHashMap<String, String>()
        for ((entryName, bytes) in classEntries) {
            val name = entryName.removeSuffix(".class")
            if (name !in classMap) continue
            // JNA maps interface method names to native function names by reflection: keep them.
            if (name == "harden/jvm/JnaProbe" || name.startsWith("harden/jvm/JnaProbe$")) continue
            val collector = Collector()
            ClassReader(bytes).accept(collector, ClassReader.SKIP_CODE or ClassReader.SKIP_DEBUG or ClassReader.SKIP_FRAMES)
            var mSeq = 0
            for (m in collector.methods) {
                if (m in KEEP_METHOD_NAMES) continue
                methodMap["$name#$m"] = shortName(mSeq++)
            }
            var fSeq = 0
            for (f in collector.fields) {
                fieldMap["$name#$f"] = shortName(fSeq++)
            }
        }

        val remapper = MapRemapper(classMap, methodMap, fieldMap)
        val out = LinkedHashMap<String, ByteArray>()
        for ((entryName, bytes) in entries) {
            if (!entryName.endsWith(".class") || entryName !in classEntries) {
                out[entryName] = bytes
                continue
            }
            val internal = entryName.removeSuffix(".class")
            val reader = ClassReader(bytes)
            val writer = ClassWriter(0)
            val cv = ClassRemapper(writer, remapper)
            // Every runtime class loses debug info: SourceFile would otherwise leak original names
            // ("compiled from: SelfCheck.java").
            reader.accept(cv, ClassReader.SKIP_DEBUG)
            val outName = (classMap[internal] ?: internal) + ".class"
            out[outName] = writer.toByteArray()
        }
        return Result(out, classMap.size, classMap)
    }
}
