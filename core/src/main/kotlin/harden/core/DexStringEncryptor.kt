package harden.core

import org.jf.baksmali.Baksmali
import org.jf.baksmali.BaksmaliOptions
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.smali.Smali
import org.jf.smali.SmaliOptions
import java.io.ByteArrayInputStream
import java.io.File

/**
 * Android T2: dex-level string encryption.
 *
 * Every `const-string vN, "literal"` in the input dex is rewritten (via the smali round trip) to
 *
 *     const/16 vN, <id>
 *     invoke-static {vN}, Lharden/android/StringVault;->get(I)Ljava/lang/String;
 *     move-result-object vN
 *
 * (or `invoke-static/range {vN .. vN}` when vN > 15). The unique strings are collected in a
 * [StringTable] that the hardener stores AES-GCM-encrypted as the container's "@strings" entry;
 * the runtime installs it into harden.android.StringVault before any app class runs.
 *
 * The destination register is reused so `.registers`/`.locals` never change; the smali assembler
 * recomputes code item offsets, tries and debug info after the instruction expansion. Literals
 * longer than 65535 UTF-8 bytes are left untouched (counted as skipped).
 */
object DexStringEncryptor {
    data class Stats(var replaced: Int = 0, var skipped: Int = 0)

    private class Parsed(val indent: String, val reg: String, val rawLiteral: String)

    /** Parses one smali line without a regex (long literals overflow java.util.regex's stack). */
    private fun parseConstString(line: String): Parsed? {
        val indentLen = line.length - line.trimStart().length
        val body = line.substring(indentLen)
        val prefix = when {
            body.startsWith("const-string ") -> "const-string "
            body.startsWith("const-string/jumbo ") -> "const-string/jumbo "
            else -> return null
        }
        val rest = body.substring(prefix.length).trimStart()
        val comma = rest.indexOf(',')
        if (comma <= 0) return null
        val reg = rest.substring(0, comma).trim()
        if (reg.length < 2 || reg[0] != 'v' || !reg.substring(1).all { it.isDigit() }) return null
        val afterComma = rest.substring(comma + 1).trimStart()
        if (afterComma.length < 2 || afterComma[0] != '"' || !afterComma.endsWith("\"")) return null
        return Parsed(line.substring(0, indentLen), reg, afterComma.substring(1, afterComma.length - 1))
    }

    fun transform(
        dex: ByteArray,
        table: StringTable,
        minApi: Int,
        workDir: File,
        stats: Stats = Stats(),
        vm: VmVirtualizer? = null,
        encryptStrings: Boolean = true,
    ): ByteArray {
        workDir.deleteRecursively()
        workDir.mkdirs()
        val dexFile = DexBackedDexFile.fromInputStream(Opcodes.forApi(minApi), ByteArrayInputStream(dex))
        val baksmaliOptions = BaksmaliOptions().apply {
            apiLevel = minApi
            localsDirective = false
            parameterRegisters = false
        }
        check(Baksmali.disassembleDexFile(dexFile, workDir, 1, baksmaliOptions)) {
            "baksmali failed to disassemble dex ($minApi)"
        }
        var anyChanged = false
        if (vm != null && vm.rewriteTree(workDir) > 0) {
            anyChanged = true
        }
        val smaliFiles = workDir.walkTopDown().filter { it.isFile && it.extension == "smali" }.sortedBy { it.path }.toList()
        for (file in smaliFiles) {
            if (!encryptStrings) break
            // Baksmali uses the platform line separator; normalise so literal lines end at '"'.
            val text = file.readText(Charsets.UTF_8).replace("\r\n", "\n").replace("\r", "\n")
            if (!text.contains("const-string")) continue
            val out = StringBuilder(text.length + 256)
            val lines = text.split('\n')
            var fileChanged = false
            for ((idx, line) in lines.withIndex()) {
                val parsed = parseConstString(line)
                if (parsed == null) {
                    out.append(line)
                    if (idx != lines.lastIndex) out.append('\n')
                    continue
                }
                val value = unescape(parsed.rawLiteral)
                val bytes = value.toByteArray(Charsets.UTF_8)
                if (bytes.size > 0xFFFF) {
                    stats.skipped++
                    out.append(line)
                    if (idx != lines.lastIndex) out.append('\n')
                    continue
                }
                val id = table.intern(value)
                val reg = parsed.reg
                val regNum = reg.substring(1).toInt()
                out.append(parsed.indent).append(if (id <= 0x7FFF) "const/16 " else "const ")
                    .append(reg).append(", 0x").append(Integer.toHexString(id)).append('\n')
                if (regNum <= 15) {
                    out.append(parsed.indent).append("invoke-static {").append(reg)
                        .append("}, Lharden/android/StringVault;->get(I)Ljava/lang/String;\n")
                } else {
                    out.append(parsed.indent).append("invoke-static/range {").append(reg).append(" .. ").append(reg)
                        .append("}, Lharden/android/StringVault;->get(I)Ljava/lang/String;\n")
                }
                out.append(parsed.indent).append("move-result-object ").append(reg)
                if (idx != lines.lastIndex) out.append('\n')
                stats.replaced++
                fileChanged = true
                anyChanged = true
            }
            if (fileChanged) {
                file.writeText(out.toString(), Charsets.UTF_8)
            }
        }
        if (!anyChanged) {
            return dex
        }
        val outDex = File(workDir.parentFile, workDir.name + "-out.dex")
        outDex.delete()
        val smaliOptions = SmaliOptions().apply {
            apiLevel = minApi
            outputDexFile = outDex.absolutePath
        }
        check(Smali.assemble(smaliOptions, workDir.absolutePath)) {
            "smali failed to assemble transformed dex"
        }
        return outDex.readBytes()
    }

    /** Decodes smali string-literal escapes into the original Java string. */
    internal fun unescape(raw: String): String {
        val sb = StringBuilder(raw.length)
        var i = 0
        while (i < raw.length) {
            val c = raw[i++]
            if (c != '\\') {
                sb.append(c)
                continue
            }
            if (i >= raw.length) {
                sb.append('\\')
                break
            }
            when (val e = raw[i++]) {
                'n' -> sb.append('\n')
                't' -> sb.append('\t')
                'r' -> sb.append('\r')
                '"' -> sb.append('"')
                '\'' -> sb.append('\'')
                '\\' -> sb.append('\\')
                'b' -> sb.append('\b')
                'f' -> sb.append('\u000C')
                'u' -> {
                    if (i + 4 <= raw.length) {
                        val hex = raw.substring(i, i + 4)
                        sb.append(hex.toInt(16).toChar())
                        i += 4
                    } else {
                        sb.append('?')
                    }
                }
                else -> sb.append(e)
            }
        }
        return sb.toString()
    }
}
