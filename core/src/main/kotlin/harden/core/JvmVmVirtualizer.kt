package harden.core

import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.AbstractInsnNode
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.FrameNode
import org.objectweb.asm.tree.IincInsnNode
import org.objectweb.asm.tree.InsnList
import org.objectweb.asm.tree.InsnNode
import org.objectweb.asm.tree.IntInsnNode
import org.objectweb.asm.tree.JumpInsnNode
import org.objectweb.asm.tree.LabelNode
import org.objectweb.asm.tree.LdcInsnNode
import org.objectweb.asm.tree.LineNumberNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.TypeInsnNode
import org.objectweb.asm.tree.VarInsnNode
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.util.IdentityHashMap

/**
 * T3-desktop: JVM bytecode mini-VM translator.
 *
 * Rewrites selected tiny static methods (the same strict whitelist as the Android T3 translator:
 * int-like/String parameters and returns, constants, locals, int arithmetic, simple branches and
 * returns; no fields, objects, invokes, exceptions, switches, long/float/double or arrays) into a
 * stub that boxes its arguments and calls `harden.jvm.Vm.invoke(id, Object[])`. The original
 * method body is compiled into a compact register-machine program in the shared `LMBV` format
 * (identical to Android's `@vm/<n>` entries) stored encrypted in the container as `@vm/<id>`.
 *
 * JVM local slots map 1:1 to VM registers (all accepted types are single-slot, static methods have
 * no `this`), and operand-stack slots map to temporary registers after the locals
 * (`maxLocals + stackIndex`). The translator simulates stack depths over the whole method before
 * emitting anything and is fail-closed: any unsupported opcode, inconsistent merge depth,
 * unreachable code or out-of-range local rejects the method and leaves it untouched.
 */
class JvmVmVirtualizer(
    private val table: VmProgramTable,
    private val explicit: Set<String>,
    private val auto: Boolean,
    private val includePrefixes: List<String>,
    private val maxMethods: Int = 15,
) {
    private val magic = 0x4C4D4256 // "LMBV"
    private val version = 1

    /** "owner#method" (slash internal name) -> program id, for tests and diagnostics. */
    private val ids = LinkedHashMap<String, Int>()
    val programIds: Map<String, Int> get() = ids

    private class Raw(val op: Int, var a: Int = 0, var b: Int = 0, var c: Int = 0, val target: LabelNode? = null)

    private class Reject : RuntimeException() {
        override fun fillInStackTrace(): Throwable = this
    }

    private fun fail(): Nothing = throw Reject()

    private val normalizedPrefixes = includePrefixes
        .map { it.trim().trimEnd('*').trimEnd('.') }
        .filter { it.isNotEmpty() }

    /**
     * Transforms one class file. Returns [classBytes] unchanged when nothing was virtualised, so
     * the caller can feed the result straight into the next pass (T2 string encryption).
     */
    fun transform(classBytes: ByteArray): ByteArray {
        if (maxMethods <= 0) return classBytes
        if (!auto && explicit.isEmpty()) return classBytes
        val node = ClassNode()
        ClassReader(classBytes).accept(node, 0)
        if (node.name.startsWith("harden/")) return classBytes
        if (node.access and Opcodes.ACC_INTERFACE != 0) return classBytes
        val dotName = node.name.replace('/', '.')
        val autoAllowed = auto &&
            (normalizedPrefixes.isEmpty() || normalizedPrefixes.any { dotName.startsWith(it) })
        if (!autoAllowed && explicit.isEmpty()) return classBytes

        var changed = false
        for (method in node.methods) {
            if (table.size >= maxMethods) break
            val key = "${node.name}#${method.name}"
            val selected = explicit.contains(key) ||
                explicit.contains("$dotName#${method.name}") ||
                (autoAllowed && isAutoCandidate(method))
            if (!selected) continue
            val program = try {
                translate(node, method)
            } catch (_: Reject) {
                null
            } catch (_: Throwable) {
                null
            } ?: continue
            val id = table.add(program)
            replaceWithStub(method, id, parseParamKinds(method.desc), returnKind(method.desc))
            ids[key] = id
            changed = true
        }
        if (!changed) return classBytes
        val writer = ClassWriter(0)
        node.accept(writer)
        return writer.toByteArray()
    }

    private fun isAutoCandidate(method: MethodNode): Boolean {
        val access = method.access
        if (access and Opcodes.ACC_STATIC == 0) return false
        if (access and (Opcodes.ACC_ABSTRACT or Opcodes.ACC_NATIVE or Opcodes.ACC_SYNCHRONIZED or
                Opcodes.ACC_BRIDGE or Opcodes.ACC_SYNTHETIC) != 0) return false
        if (method.name == "<init>" || method.name == "<clinit>") return false
        return runCatching {
            parseParamKinds(method.desc)
            returnKind(method.desc)
            true
        }.getOrDefault(false)
    }

    private fun isIntLike(t: Type): Boolean =
        t.sort == Type.INT || t.sort == Type.BOOLEAN || t.sort == Type.BYTE ||
            t.sort == Type.SHORT || t.sort == Type.CHAR

    private fun parseParamKinds(desc: String): List<Char> {
        val out = ArrayList<Char>()
        for (t in Type.getArgumentTypes(desc)) {
            when {
                isIntLike(t) -> out.add('I')
                t.sort == Type.OBJECT && t.internalName == "java/lang/String" -> out.add('L')
                else -> fail()
            }
        }
        return out
    }

    private fun returnKind(desc: String): Char {
        val t = Type.getReturnType(desc)
        return when {
            t == Type.VOID_TYPE -> 'V'
            isIntLike(t) -> 'I'
            t.sort == Type.OBJECT && t.internalName == "java/lang/String" -> 'L'
            else -> fail()
        }
    }

    private fun stackEffect(insn: AbstractInsnNode): Pair<Int, Int> {
        val op = insn.opcode
        return when {
            op == Opcodes.NOP -> 0 to 0
            op == Opcodes.ACONST_NULL -> 0 to 1
            op in Opcodes.ICONST_M1..Opcodes.ICONST_5 -> 0 to 1
            op == Opcodes.BIPUSH || op == Opcodes.SIPUSH -> 0 to 1
            op == Opcodes.LDC -> {
                val cst = (insn as LdcInsnNode).cst
                if (cst !is Int && cst !is String) fail()
                0 to 1
            }
            op == Opcodes.ILOAD || op == Opcodes.ALOAD -> 0 to 1
            op == Opcodes.ISTORE || op == Opcodes.ASTORE -> 1 to 0
            op == Opcodes.IINC -> 0 to 0
            op == Opcodes.POP -> 1 to 0
            op == Opcodes.POP2 -> 2 to 0
            op == Opcodes.IADD || op == Opcodes.ISUB || op == Opcodes.IMUL ||
                op == Opcodes.IAND || op == Opcodes.IOR || op == Opcodes.IXOR ||
                op == Opcodes.ISHL || op == Opcodes.ISHR || op == Opcodes.IUSHR -> 2 to 1
            op == Opcodes.INEG -> 1 to 1
            op == Opcodes.IFEQ || op == Opcodes.IFNE || op == Opcodes.IFLT ||
                op == Opcodes.IFGE || op == Opcodes.IFGT || op == Opcodes.IFLE -> 1 to 0
            op == Opcodes.IF_ICMPEQ || op == Opcodes.IF_ICMPNE || op == Opcodes.IF_ICMPLT ||
                op == Opcodes.IF_ICMPGE || op == Opcodes.IF_ICMPGT || op == Opcodes.IF_ICMPLE -> 2 to 0
            op == Opcodes.GOTO -> 0 to 0
            op == Opcodes.RETURN -> 0 to 0
            op == Opcodes.IRETURN || op == Opcodes.ARETURN -> 1 to 0
            else -> fail()
        }
    }

    private fun translate(node: ClassNode, method: MethodNode): ByteArray {
        val access = method.access
        if (access and Opcodes.ACC_STATIC == 0) fail()
        if (access and (Opcodes.ACC_ABSTRACT or Opcodes.ACC_NATIVE or Opcodes.ACC_SYNCHRONIZED or
                Opcodes.ACC_BRIDGE or Opcodes.ACC_SYNTHETIC) != 0) fail()
        if (method.name == "<init>" || method.name == "<clinit>") fail()
        if (!method.tryCatchBlocks.isNullOrEmpty()) fail()
        if (!method.attrs.isNullOrEmpty()) fail()

        val paramKinds = parseParamKinds(method.desc)
        val retKind = returnKind(method.desc)
        val maxLocals = method.maxLocals
        if (maxLocals < paramKinds.size || maxLocals > MAX_LOCALS) fail()

        val all = method.instructions.toArray()
        val real = ArrayList<AbstractInsnNode>()
        val labelsAt = IdentityHashMap<LabelNode, Int>()
        for (insn in all) {
            when (insn) {
                is LabelNode -> labelsAt[insn] = real.size
                is LineNumberNode, is FrameNode -> {}
                else -> real.add(insn)
            }
        }
        val n = real.size
        if (n == 0) fail()

        // 1) Stack-depth simulation across the whole control-flow graph (fail-closed on
        //    inconsistent merge depths, stack underflow and unreachable code).
        val depths = IntArray(n) { -1 }
        val queue = ArrayDeque<Int>()
        var maxDepth = 0
        fun push(idx: Int?, depth: Int) {
            if (idx == null || idx < 0 || idx >= n) fail()
            val prev = depths[idx]
            if (prev == -1) {
                depths[idx] = depth
                queue.add(idx)
            } else if (prev != depth) {
                fail()
            }
        }
        depths[0] = 0
        queue.add(0)
        while (queue.isNotEmpty()) {
            val i = queue.removeFirst()
            val d = depths[i]
            val insn = real[i]
            val (pop, pushN) = stackEffect(insn)
            if (d < pop) fail()
            val after = d - pop + pushN
            if (after > MAX_STACK) fail()
            if (after > maxDepth) maxDepth = after
            val op = insn.opcode
            when {
                op == Opcodes.RETURN || op == Opcodes.IRETURN || op == Opcodes.ARETURN -> {}
                op == Opcodes.GOTO -> push(labelsAt[(insn as JumpInsnNode).label], after)
                insn is JumpInsnNode -> {
                    push(labelsAt[insn.label], after)
                    push(if (i + 1 < n) i + 1 else null, after)
                }
                else -> push(if (i + 1 < n) i + 1 else null, after)
            }
        }
        for (i in 0 until n) if (depths[i] < 0) fail()

        val regCount = maxLocals + maxDepth
        if (regCount < 0 || regCount > MAX_REGS) fail()

        // 2) Emit LMBV register instructions. Operand-stack slot i lives in register
        //    maxLocals + i; local slot v lives in register v.
        val out = ArrayList<Raw>()
        val labelPos = IdentityHashMap<LabelNode, Int>()
        val pool = LinkedHashMap<String, Int>()
        val poolList = ArrayList<String>()
        fun s(i: Int): Int = maxLocals + i
        fun reg(v: Int): Int {
            if (v < 0 || v >= maxLocals) fail()
            return v
        }

        var idx = 0
        for (insn in all) {
            when (insn) {
                is LabelNode -> labelPos[insn] = out.size
                is LineNumberNode, is FrameNode -> {}
                else -> {
                    val d = depths[idx]
                    val op = insn.opcode
                    fun binary(vmOp: Int) {
                        if (d < 2) fail()
                        out.add(Raw(vmOp, a = s(d - 2), b = s(d - 2), c = s(d - 1)))
                    }
                    when {
                        op == Opcodes.NOP -> {}
                        op == Opcodes.ACONST_NULL -> out.add(Raw(OP_CONST_NULL, a = s(d)))
                        op in Opcodes.ICONST_M1..Opcodes.ICONST_5 ->
                            out.add(Raw(OP_CONST, a = s(d), b = op - Opcodes.ICONST_0))
                        op == Opcodes.BIPUSH || op == Opcodes.SIPUSH ->
                            out.add(Raw(OP_CONST, a = s(d), b = (insn as IntInsnNode).operand))
                        op == Opcodes.LDC -> {
                            when (val cst = (insn as LdcInsnNode).cst) {
                                is Int -> out.add(Raw(OP_CONST, a = s(d), b = cst))
                                is String -> {
                                    val pid = pool.getOrPut(cst) { poolList.add(cst); poolList.size - 1 }
                                    out.add(Raw(OP_CONST_STR, a = s(d), b = pid))
                                }
                                else -> fail()
                            }
                        }
                        op == Opcodes.ILOAD || op == Opcodes.ALOAD ->
                            out.add(Raw(OP_MOVE, a = s(d), b = reg((insn as VarInsnNode).`var`)))
                        op == Opcodes.ISTORE || op == Opcodes.ASTORE ->
                            out.add(Raw(OP_MOVE, a = reg((insn as VarInsnNode).`var`), b = s(d - 1)))
                        op == Opcodes.IINC -> {
                            val v = insn as IincInsnNode
                            val r = reg(v.`var`)
                            out.add(Raw(OP_ADD_LIT, a = r, b = r, c = v.incr))
                        }
                        op == Opcodes.POP || op == Opcodes.POP2 -> {}
                        op == Opcodes.IADD -> binary(OP_ADD)
                        op == Opcodes.ISUB -> binary(OP_SUB)
                        op == Opcodes.IMUL -> binary(OP_MUL)
                        op == Opcodes.IAND -> binary(OP_AND)
                        op == Opcodes.IOR -> binary(OP_OR)
                        op == Opcodes.IXOR -> binary(OP_XOR)
                        op == Opcodes.ISHL -> binary(OP_SHL)
                        op == Opcodes.ISHR -> binary(OP_SHR)
                        op == Opcodes.IUSHR -> binary(OP_USHR)
                        op == Opcodes.INEG -> {
                            if (d < 1) fail()
                            out.add(Raw(OP_MUL_LIT, a = s(d - 1), b = s(d - 1), c = -1))
                        }
                        op == Opcodes.IFEQ || op == Opcodes.IFNE || op == Opcodes.IFLT ||
                            op == Opcodes.IFGE || op == Opcodes.IFGT || op == Opcodes.IFLE -> {
                            if (d < 1) fail()
                            val vmOp = when (op) {
                                Opcodes.IFEQ -> OP_IF_EQZ
                                Opcodes.IFNE -> OP_IF_NEZ
                                Opcodes.IFLT -> OP_IF_LTZ
                                Opcodes.IFGE -> OP_IF_GEZ
                                Opcodes.IFGT -> OP_IF_GTZ
                                else -> OP_IF_LEZ
                            }
                            out.add(Raw(vmOp, a = s(d - 1), target = (insn as JumpInsnNode).label))
                        }
                        op == Opcodes.IF_ICMPEQ || op == Opcodes.IF_ICMPNE || op == Opcodes.IF_ICMPLT ||
                            op == Opcodes.IF_ICMPGE || op == Opcodes.IF_ICMPGT || op == Opcodes.IF_ICMPLE -> {
                            if (d < 2) fail()
                            val vmOp = when (op) {
                                Opcodes.IF_ICMPEQ -> OP_IF_EQ
                                Opcodes.IF_ICMPNE -> OP_IF_NE
                                Opcodes.IF_ICMPLT -> OP_IF_LT
                                Opcodes.IF_ICMPGE -> OP_IF_GE
                                Opcodes.IF_ICMPGT -> OP_IF_GT
                                else -> OP_IF_LE
                            }
                            out.add(Raw(vmOp, a = s(d - 2), b = s(d - 1), target = (insn as JumpInsnNode).label))
                        }
                        op == Opcodes.GOTO -> out.add(Raw(OP_GOTO, target = (insn as JumpInsnNode).label))
                        op == Opcodes.RETURN -> {
                            if (retKind != 'V') fail()
                            out.add(Raw(OP_RETURN_VOID))
                        }
                        op == Opcodes.IRETURN -> {
                            if (retKind != 'I') fail()
                            out.add(Raw(OP_RETURN, a = s(d - 1)))
                        }
                        op == Opcodes.ARETURN -> {
                            if (retKind != 'L') fail()
                            out.add(Raw(OP_RETURN_OBJECT, a = s(d - 1)))
                        }
                        else -> fail()
                    }
                    idx++
                }
            }
        }
        if (out.isEmpty() || out.size > MAX_INSNS) fail()

        // 3) Resolve labels to LMBV instruction indices and encode.
        for (raw in out) {
            val label = raw.target ?: continue
            val pos = labelPos[label] ?: fail()
            if (pos !in 0 until out.size) fail()
            when (raw.op) {
                OP_GOTO -> raw.a = pos
                in OP_IF_EQZ..OP_IF_LEZ -> raw.b = pos
                else -> raw.c = pos
            }
        }
        if (poolList.size > MAX_POOL) fail()
        val bos = ByteArrayOutputStream()
        val dos = DataOutputStream(bos)
        dos.writeInt(magic)
        dos.writeInt(version)
        dos.writeInt(regCount)
        dos.writeInt(poolList.size)
        for (text in poolList) {
            val utf = text.toByteArray(Charsets.UTF_8)
            dos.writeInt(utf.size)
            dos.write(utf)
        }
        dos.writeInt(out.size)
        for (raw in out) {
            dos.writeInt(raw.op)
            dos.writeInt(raw.a)
            dos.writeInt(raw.b)
            dos.writeInt(raw.c)
        }
        dos.flush()
        return bos.toByteArray()
    }

    private fun replaceWithStub(method: MethodNode, id: Int, paramKinds: List<Char>, retKind: Char) {
        val n = paramKinds.size
        val argsSlot = n
        val list = InsnList()
        list.add(LdcInsnNode(Integer.valueOf(n)))
        list.add(TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"))
        list.add(VarInsnNode(Opcodes.ASTORE, argsSlot))
        for (i in 0 until n) {
            list.add(VarInsnNode(Opcodes.ALOAD, argsSlot))
            list.add(LdcInsnNode(Integer.valueOf(i)))
            if (paramKinds[i] == 'L') {
                list.add(VarInsnNode(Opcodes.ALOAD, i))
            } else {
                list.add(VarInsnNode(Opcodes.ILOAD, i))
                list.add(
                    MethodInsnNode(
                        Opcodes.INVOKESTATIC, "java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;", false,
                    )
                )
            }
            list.add(InsnNode(Opcodes.AASTORE))
        }
        list.add(LdcInsnNode(Integer.valueOf(id)))
        list.add(VarInsnNode(Opcodes.ALOAD, argsSlot))
        list.add(
            MethodInsnNode(
                Opcodes.INVOKESTATIC, "harden/jvm/Vm", "invoke", "(I[Ljava/lang/Object;)Ljava/lang/Object;", false,
            )
        )
        when (retKind) {
            'V' -> {
                list.add(InsnNode(Opcodes.POP))
                list.add(InsnNode(Opcodes.RETURN))
            }
            'I' -> {
                list.add(TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Integer"))
                list.add(
                    MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Integer", "intValue", "()I", false)
                )
                list.add(InsnNode(Opcodes.IRETURN))
            }
            'L' -> {
                list.add(TypeInsnNode(Opcodes.CHECKCAST, "java/lang/String"))
                list.add(InsnNode(Opcodes.ARETURN))
            }
        }
        method.instructions = list
        method.tryCatchBlocks = null
        method.localVariables = null
        method.visibleLocalVariableAnnotations = null
        method.invisibleLocalVariableAnnotations = null
        method.attrs = null
        method.maxStack = 3
        method.maxLocals = argsSlot + 1
    }

    companion object {
        // LMBV opcodes: identical to harden.android.Vm / harden.jvm.Vm.
        private const val OP_CONST = 1
        private const val OP_CONST_STR = 2
        private const val OP_MOVE = 3
        private const val OP_RETURN_VOID = 4
        private const val OP_RETURN = 5
        private const val OP_RETURN_OBJECT = 6
        private const val OP_CONST_NULL = 7
        private const val OP_ADD = 10
        private const val OP_SUB = 11
        private const val OP_MUL = 12
        private const val OP_AND = 13
        private const val OP_OR = 14
        private const val OP_XOR = 15
        private const val OP_SHL = 16
        private const val OP_SHR = 17
        private const val OP_USHR = 18
        private const val OP_ADD_LIT = 20
        private const val OP_MUL_LIT = 22
        private const val OP_IF_EQ = 30
        private const val OP_IF_NE = 31
        private const val OP_IF_LT = 32
        private const val OP_IF_GE = 33
        private const val OP_IF_GT = 34
        private const val OP_IF_LE = 35
        private const val OP_IF_EQZ = 40
        private const val OP_IF_NEZ = 41
        private const val OP_IF_LTZ = 42
        private const val OP_IF_GEZ = 43
        private const val OP_IF_GTZ = 44
        private const val OP_IF_LEZ = 45
        private const val OP_GOTO = 50

        private const val MAX_LOCALS = 48
        private const val MAX_STACK = 16
        private const val MAX_REGS = 64
        private const val MAX_INSNS = 200
        private const val MAX_POOL = 256
    }
}
