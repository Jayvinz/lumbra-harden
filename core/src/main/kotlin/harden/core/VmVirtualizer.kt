package harden.core

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File

/** Holds VM programs built during dex transformation; hardener stores each as "@vm/<id>". */
class VmProgramTable {
    private val programs = ArrayList<ByteArray>()
    val size: Int get() = programs.size
    fun add(bytes: ByteArray): Int {
        programs.add(bytes)
        return programs.size - 1
    }
    fun entries(): List<ByteArray> = programs
}

/**
 * T3 mini-VM translator. Rewrites selected tiny static methods in a smali tree into a stub that
 * calls `harden.android.Vm.invoke(id, Object[])` and emits a compact register bytecode program.
 *
 * Only a strict whitelist of instructions is accepted (constants, string constants, register
 * moves, int arithmetic, simple branches, returns). Any method containing fields, object
 * allocation, invokes, exceptions, switches or wide registers is rejected and left untouched,
 * so the translator is fail-closed by construction.
 */
class VmVirtualizer(
    private val table: VmProgramTable,
    private val explicit: Set<String>,
    private val auto: Boolean,
    private val includePrefixes: List<String>,
    private val maxMethods: Int = 15,
) {
    private val magic = 0x4C4D4256 // "LMBV"
    private val version = 1

    private class Insn(val op: Int, val a: Int = 0, val b: Int = 0, val c: Int = 0, val label: String? = null, val lit: Int = 0)

    private class Reject : RuntimeException() {
        override fun fillInStackTrace(): Throwable = this
    }

    private fun fail(): Nothing = throw Reject()

    /** Processes the smali directory; returns number of virtualised methods. */
    fun rewriteTree(root: File): Int {
        if (!auto && explicit.isEmpty()) return 0
        val files = root.walkTopDown().filter { it.isFile && it.extension == "smali" }.sortedBy { it.path }.toList()
        var total = 0
        for (file in files) {
            if (total >= maxMethods) break
            val original = file.readText(Charsets.UTF_8).replace("\r\n", "\n").replace("\r", "\n")
            val lines = original.split('\n')
            val classMatch = lines.firstOrNull { it.trim().startsWith(".class ") }
                ?.let { Regex("""L([^;]+);""").find(it)?.groupValues?.get(1) } ?: continue
            if (classMatch.startsWith("harden/")) continue
            val className = classMatch.replace('/', '.')
            if (!auto && explicit.none { it.startsWith(classMatch + "#") }) continue
            if (auto && includePrefixes.isNotEmpty() && includePrefixes.none { className.startsWith(it) }) continue

            val out = StringBuilder(original.length)
            var i = 0
            var changed = false
            while (i < lines.size) {
                val line = lines[i]
                if (!line.trimStart().startsWith(".method ")) {
                    out.append(line).append('\n')
                    i++
                    continue
                }
                var end = i + 1
                while (end < lines.size && !lines[end].trimStart().startsWith(".end method")) end++
                if (end >= lines.size) {
                    out.append(line).append('\n')
                    i++
                    continue
                }
                val block = lines.subList(i, end + 1).toMutableList()
                val replaced = runCatching { tryVirtualize(block, classMatch, total >= maxMethods) }.getOrNull()
                if (replaced != null && total < maxMethods) {
                    for (l in replaced) out.append(l).append('\n')
                    total++
                    changed = true
                } else {
                    for (l in block) out.append(l).append('\n')
                }
                i = end + 1
            }
            if (changed) {
                file.writeText(out.toString(), Charsets.UTF_8)
            }
        }
        return total
    }

    private fun tryVirtualize(block: List<String>, classInternal: String, atCap: Boolean): List<String>? {
        if (atCap) return null
        try {
            return virtualize(block, classInternal)
        } catch (_: Reject) {
            return null
        } catch (_: Throwable) {
            return null
        }
    }

    private fun virtualize(block: List<String>, classInternal: String): List<String> {
        val header = block.first().trim()
        // .method public static name(desc)ret
        val tokens = header.removePrefix(".method ").trim().split(Regex("\\s+"))
        val flags = tokens.dropLast(1).toSet()
        val sig = tokens.last()
        if ("static" !in flags) fail()
        if ("abstract" in flags || "native" in flags || "synchronized" in flags) fail()
        val paren = sig.indexOf('(')
        if (paren <= 0) fail()
        val name = sig.substring(0, paren)
        val desc = sig.substring(paren)
        if (name == "<init>" || name == "<clinit>") fail()
        if (!explicit.contains("$classInternal#$name") && !auto) fail()
        val closeParen = desc.indexOf(')')
        if (closeParen < 0) fail()
        val paramDesc = desc.substring(1, closeParen)
        val retDesc = desc.substring(closeParen + 1)
        val params = parseParams(paramDesc)
        val retKind = returnKind(retDesc)
        val paramWords = params.size
        var regCount = -1
        val insns = ArrayList<Insn>()
        val labels = HashMap<String, Int>()
        val labelFixups = ArrayList<Pair<Int, String>>() // insn index -> label
        val pool = LinkedHashMap<String, Int>()
        val poolList = ArrayList<String>()

        for (raw in block.drop(1).dropLast(1)) {
            val line = raw.trim()
            if (line.isEmpty()) continue
            if (line.startsWith(".registers ")) {
                if (regCount >= 0) fail()
                regCount = line.substringAfter(".registers ").trim().toIntOrNull() ?: fail()
                continue
            }
            if (line.startsWith(".line ") || line.startsWith(".local ") || line.startsWith(".end local") ||
                line.startsWith(".restart local") || line == ".prologue" || line == ".locals" ||
                line.startsWith(".param ") || line.startsWith(".end param")
            ) continue
            if (line.startsWith(".")) fail() // catch/annotation/switch/etc -> skip method
            if (line.startsWith(":")) {
                val label = line.trimEnd()
                if (label.any { !(it.isLetterOrDigit() || it == ':' || it == '_' || it == '$') }) fail()
                labels[label] = insns.size
                continue
            }
            parseInstruction(line, regCount, retKind, insns, labelFixups, pool, poolList)
        }
        if (regCount <= 0 || regCount > 32) fail()
        if (regCount < paramWords) fail()
        if (insns.isEmpty()) fail()
        // Resolve labels to instruction indices and encode.
        val code = ArrayList<Int>(insns.size * 4)
        for ((idx, insn) in insns.withIndex()) {
            var c = insn.c
            var b = insn.b
            if (insn.label != null) {
                val target = labels[insn.label] ?: fail()
                if (target !in 0 until insns.size) fail()
                when (insn.op) {
                    50 -> code.addAll(listOf(insn.op, target, 0, 0))
                    40, 41, 42, 43, 44, 45 -> code.addAll(listOf(insn.op, insn.a, target, 0))
                    else -> code.addAll(listOf(insn.op, insn.a, insn.b, target))
                }
                continue
            }
            // validate register operands
            when (insn.op) {
                1, 2 -> requireReg(insn.a, regCount)
                3 -> { requireReg(insn.a, regCount); requireReg(insn.b, regCount) }
                5, 6 -> requireReg(insn.a, regCount)
                in 10..18 -> { requireReg(insn.a, regCount); requireReg(insn.b, regCount); requireReg(insn.c, regCount) }
                in 20..28 -> { requireReg(insn.a, regCount); requireReg(insn.b, regCount) }
                else -> {}
            }
            if (insn.op == 30 || insn.op == 31 || (insn.op in 32..35)) { /* label handled above */ }
            code.addAll(listOf(insn.op, insn.a, b, c))
            if (idx < 0) fail()
        }
        // Build program binary.
        val bos = ByteArrayOutputStream()
        val out = DataOutputStream(bos)
        out.writeInt(magic)
        out.writeInt(version)
        out.writeInt(regCount)
        out.writeInt(poolList.size)
        for (s in poolList) {
            val utf = s.toByteArray(Charsets.UTF_8)
            out.writeInt(utf.size)
            out.write(utf)
        }
        out.writeInt(insns.size)
        for (v in code) out.writeInt(v)
        out.flush()
        val id = table.add(bos.toByteArray())
        return listOf(block.first()) + buildStub(id, params, retKind) + listOf(".end method")
    }

    private fun requireReg(reg: Int, regCount: Int) {
        if (reg < 0 || reg >= regCount) fail()
    }

    private fun parseParams(s: String): List<Char> {
        val out = ArrayList<Char>()
        var i = 0
        while (i < s.length) {
            when (val c = s[i]) {
                'I', 'Z', 'B', 'S', 'C' -> { out.add(c); i++ }
                'L' -> {
                    val semi = s.indexOf(';', i)
                    if (semi < 0) fail()
                    if (s.substring(i, semi + 1) != "Ljava/lang/String;") fail()
                    out.add('L')
                    i = semi + 1
                }
                else -> fail()
            }
        }
        return out
    }

    private fun returnKind(s: String): Char = when (s) {
        "V" -> 'V'
        "I", "Z", "B", "S", "C" -> 'I'
        "Ljava/lang/String;" -> 'L'
        else -> fail()
    }

    private fun reg(token: String, regCount: Int): Int {
        val t = token.trim()
        if (t.length < 2 || t[0] != 'v') fail()
        val n = t.substring(1).toIntOrNull() ?: fail()
        if (n < 0 || n >= regCount) fail()
        return n
    }

    private fun intLit(token: String): Int {
        val t = token.trim()
        return try {
            when {
                t.startsWith("-0x") || t.startsWith("-0X") -> -java.lang.Long.parseLong(t.substring(3), 16).toInt()
                t.startsWith("0x") || t.startsWith("0X") -> java.lang.Long.parseLong(t.substring(2), 16).toInt()
                else -> t.toLong().toInt()
            }
        } catch (_: Exception) {
            fail()
        }
    }

    private fun parseInstruction(
        line: String,
        regCount: Int,
        retKind: Char,
        insns: MutableList<Insn>,
        fixups: MutableList<Pair<Int, String>>,
        pool: MutableMap<String, Int>,
        poolList: MutableList<String>,
    ) {
        if (regCount < 0) fail()
        val space = line.indexOf(' ')
        val mnemonic = if (space < 0) line else line.substring(0, space)
        val rest = if (space < 0) "" else line.substring(space + 1).trim()
        fun regs(): List<String> = if (rest.isEmpty()) emptyList() else rest.split(',').map { it.trim() }

        if (mnemonic == "nop") return
        if (mnemonic == "return-void") {
            if (retKind != 'V') fail()
            insns.add(Insn(4)); return
        }
        if (mnemonic == "return" || mnemonic == "return-object") {
            if (mnemonic == "return" && retKind != 'I') fail()
            if (mnemonic == "return-object" && retKind != 'L') fail()
            val r = reg(rest, regCount)
            insns.add(Insn(if (mnemonic == "return") 5 else 6, a = r)); return
        }
        if (mnemonic.startsWith("const-string")) {
            // handled by T2 later if T3 is disabled; inside VM store the literal in the program pool
            val parts = rest.split(',', limit = 2)
            if (parts.size != 2) fail()
            val r = reg(parts[0], regCount)
            val lit = parts[1].trim()
            if (lit.length < 2 || lit[0] != '"' || !lit.endsWith("\"")) fail()
            val value = DexStringEncryptor.unescape(lit.substring(1, lit.length - 1))
            val pid = pool.getOrPut(value) { poolList.add(value); poolList.size - 1 }
            insns.add(Insn(2, a = r, b = pid)); return
        }
        if (mnemonic == "const/4" || mnemonic == "const/16" || mnemonic == "const") {
            val p = regs()
            if (p.size != 2) fail()
            insns.add(Insn(1, a = reg(p[0], regCount), b = intLit(p[1]))); return
        }
        if (mnemonic.startsWith("move-object") || mnemonic == "move" || mnemonic == "move/from16" ||
            mnemonic == "move/16" || mnemonic == "move-object/from16" || mnemonic == "move-object/16"
        ) {
            val p = regs()
            if (p.size != 2) fail()
            insns.add(Insn(3, a = reg(p[0], regCount), b = reg(p[1], regCount))); return
        }
        val binOps = mapOf(
            "add-int" to 10, "sub-int" to 11, "mul-int" to 12, "and-int" to 13, "or-int" to 14,
            "xor-int" to 15, "shl-int" to 16, "shr-int" to 17, "ushr-int" to 18,
            "add-int/lit8" to 20, "add-int/lit16" to 20, "sub-int/lit8" to 21, "sub-int/lit16" to 21,
            "mul-int/lit8" to 22, "mul-int/lit16" to 22, "and-int/lit8" to 23, "and-int/lit16" to 23,
            "or-int/lit8" to 24, "or-int/lit16" to 24, "xor-int/lit8" to 25, "xor-int/lit16" to 25,
            "shl-int/lit8" to 26, "shr-int/lit8" to 27, "ushr-int/lit8" to 28,
        )
        val twoAddr = mapOf(
            "add-int/2addr" to 10, "sub-int/2addr" to 11, "mul-int/2addr" to 12, "and-int/2addr" to 13,
            "or-int/2addr" to 14, "xor-int/2addr" to 15, "shl-int/2addr" to 16, "shr-int/2addr" to 17,
            "ushr-int/2addr" to 18,
        )
        binOps[mnemonic]?.let { op ->
            val p = regs()
            if (op >= 20) {
                if (p.size != 3) fail()
                insns.add(Insn(op, a = reg(p[0], regCount), b = reg(p[1], regCount), c = intLit(p[2])))
            } else {
                if (p.size != 3) fail()
                insns.add(Insn(op, a = reg(p[0], regCount), b = reg(p[1], regCount), c = reg(p[2], regCount)))
            }
            return
        }
        twoAddr[mnemonic]?.let { op ->
            val p = regs()
            if (p.size != 2) fail()
            val dst = reg(p[0], regCount)
            insns.add(Insn(op, a = dst, b = dst, c = reg(p[1], regCount)))
            return
        }
        val branchOps = mapOf(
            "if-eq" to 30, "if-ne" to 31, "if-lt" to 32, "if-ge" to 33, "if-gt" to 34, "if-le" to 35,
        )
        branchOps[mnemonic]?.let { op ->
            val p = regs()
            if (p.size != 3) fail()
            val a = reg(p[0], regCount)
            val b = reg(p[1], regCount)
            val target = p[2].trim()
            if (!target.startsWith(":")) fail()
            fixups.add(insns.size to target)
            insns.add(Insn(op, a = a, b = b, label = target))
            return
        }
        val zeroOps = mapOf(
            "if-eqz" to 40, "if-nez" to 41, "if-ltz" to 42, "if-gez" to 43, "if-gtz" to 44, "if-lez" to 45,
        )
        zeroOps[mnemonic]?.let { op ->
            val p = regs()
            if (p.size != 2) fail()
            val a = reg(p[0], regCount)
            val target = p[1].trim()
            if (!target.startsWith(":")) fail()
            fixups.add(insns.size to target)
            insns.add(Insn(op, a = a, label = target))
            return
        }
        if (mnemonic == "goto" || mnemonic == "goto/16" || mnemonic == "goto/32") {
            val target = rest.trim()
            if (!target.startsWith(":")) fail()
            fixups.add(insns.size to target)
            insns.add(Insn(50, label = target))
            return
        }
        fail()
    }

    private fun buildStub(id: Int, params: List<Char>, retKind: Char): List<String> {
        val n = params.size
        val locals = 3 // v0 = Object[] args, v1 = temp / id result, v2 = index literal
        val totalRegs = locals + n
        val out = ArrayList<String>()
        out.add("    .registers $totalRegs")
        out.add("    const/16 v2, 0x${Integer.toHexString(n)}")
        out.add("    new-array v0, v2, [Ljava/lang/Object;")
        for (i in params.indices) {
            val pReg = "p$i"
            val boxed: String
            if (params[i] == 'L') {
                boxed = pReg
            } else {
                out.add("    invoke-static {$pReg}, Ljava/lang/Integer;->valueOf(I)Ljava/lang/Integer;")
                out.add("    move-result-object v1")
                boxed = "v1"
            }
            out.add("    const/16 v2, 0x${Integer.toHexString(i)}")
            out.add("    aput-object $boxed, v0, v2")
        }
        out.add(if (id <= 0x7FFF) "    const/16 v1, 0x${Integer.toHexString(id)}" else "    const v1, 0x${Integer.toHexString(id)}")
        out.add("    invoke-static {v1, v0}, Lharden/android/Vm;->invoke(I[Ljava/lang/Object;)Ljava/lang/Object;")
        out.add("    move-result-object v1")
        when (retKind) {
            'V' -> out.add("    return-void")
            'I' -> {
                out.add("    check-cast v1, Ljava/lang/Integer;")
                out.add("    invoke-virtual {v1}, Ljava/lang/Integer;->intValue()I")
                out.add("    move-result v1")
                out.add("    return v1")
            }
            'L' -> {
                out.add("    check-cast v1, Ljava/lang/String;")
                out.add("    return-object v1")
            }
        }
        return out
    }
}
