package harden.core

import org.objectweb.asm.ClassVisitor
import org.objectweb.asm.MethodVisitor
import org.objectweb.asm.Opcodes
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

/** Deduplicating table of string literals collected while rewriting protected classes. */
class StringTable {
    private val ids = LinkedHashMap<String, Int>()
    private val values = ArrayList<String>()

    fun intern(value: String): Int = ids.getOrPut(value) {
        values.add(value)
        values.size - 1
    }

    val size: Int get() = values.size

    /**
     * u16 count, then per entry u16 UTF-8 byte length + bytes. Limits (65535 entries, 65535 bytes
     * per string) are enforced here because the runtime reads exactly this shape.
     */
    fun serialize(): ByteArray {
        require(values.size <= 0xFFFF) { "too many encrypted strings: ${values.size}" }
        val bytes = ByteArrayOutputStream()
        val out = DataOutputStream(bytes)
        out.writeShort(values.size)
        for (v in values) {
            val b = v.toByteArray(Charsets.UTF_8)
            require(b.size <= 0xFFFF) { "string literal longer than 65535 UTF-8 bytes cannot be encrypted" }
            out.writeShort(b.size)
            out.write(b)
        }
        out.flush()
        return bytes.toByteArray()
    }
}

/**
 * T2 string pass: every `LDC "constant"` inside a method body becomes
 * `LDC <int id>; INVOKESTATIC harden/jvm/StringVault.get(I)Ljava/lang/String;`.
 *
 * Constraints that keep this safe on Kotlin/Compose bytecode:
 *  - streaming ClassVisitor only; the stack shape is unchanged (1 slot in, 1 slot out) and no
 *    branch targets are added, so existing StackMapTable frames stay valid;
 *  - only LDC instructions are touched: annotation values, field ConstantValue, invokedynamic
 *    bootstrap arguments (Kotlin string-concat recipes) and condy are left alone;
 *  - strings longer than 65535 UTF-8 bytes are left as plain LDC (counted in `skipped`).
 */
class StringEncryptingVisitor(
    next: ClassVisitor,
    private val table: StringTable,
    private val stats: Stats = Stats(),
) : ClassVisitor(Opcodes.ASM9, next) {
    class Stats {
        var replaced = 0
        var skipped = 0
    }

    override fun visitMethod(
        access: Int,
        name: String,
        descriptor: String,
        signature: String?,
        exceptions: Array<out String>?,
    ): MethodVisitor {
        val mv = super.visitMethod(access, name, descriptor, signature, exceptions)
        return object : MethodVisitor(Opcodes.ASM9, mv) {
            override fun visitLdcInsn(value: Any?) {
                if (value is String) {
                    if (value.toByteArray(Charsets.UTF_8).size <= 0xFFFF) {
                        val id = table.intern(value)
                        super.visitLdcInsn(Integer.valueOf(id))
                        super.visitMethodInsn(
                            Opcodes.INVOKESTATIC,
                            RUNTIME_OWNER,
                            "get",
                            "(I)Ljava/lang/String;",
                            false,
                        )
                        stats.replaced++
                        return
                    }
                    stats.skipped++
                }
                super.visitLdcInsn(value)
            }
        }
    }

    companion object {
        const val RUNTIME_OWNER = "harden/jvm/StringVault"
    }
}
