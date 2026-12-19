package harden.core

import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Label
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.AbstractInsnNode
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.FieldInsnNode
import org.objectweb.asm.tree.FrameNode
import org.objectweb.asm.tree.IincInsnNode
import org.objectweb.asm.tree.InsnList
import org.objectweb.asm.tree.InsnNode
import org.objectweb.asm.tree.IntInsnNode
import org.objectweb.asm.tree.JumpInsnNode
import org.objectweb.asm.tree.LabelNode
import org.objectweb.asm.tree.LdcInsnNode
import org.objectweb.asm.tree.LineNumberNode
import org.objectweb.asm.tree.LookupSwitchInsnNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.TableSwitchInsnNode
import org.objectweb.asm.tree.TypeInsnNode
import org.objectweb.asm.tree.VarInsnNode
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.util.IdentityHashMap
import java.util.UUID

/**
 * T3-desktop: JVM bytecode mini-VM translator.
 *
 * Rewrites selected tiny static methods into a stub that boxes its arguments and calls
 * `harden.jvm.Vm.invoke(id, Object[])`. The original method body is compiled into a compact
 * register-machine program in the shared `LMBV` format stored encrypted in the container as
 * `@vm/<id>`.
 *
 * Supported subset (fail-closed; anything else rejects the method and leaves it untouched):
 *  - static methods only (no `<init>`/`<clinit>`/synchronized/bridge/synthetic), no try-catch;
 *  - parameters/returns: int-like (Z/B/C/S/I), long, float, double, any reference/array;
 *  - constants, locals (long/double take two JVM slots, mapped 1:1 to VM registers), POP/POP2,
 *    DUP/DUP2, int arithmetic (incl. IDIV/IREM and I2B/I2C/I2S), long/float/double arithmetic,
 *    conversions and comparisons (LCMP/FCMPL/FCMPG/DCMPL/DCMPG), if/goto, TABLESWITCH and
 *    LOOKUPSWITCH (lowered to register/literal compare chains), static field get/put
 *    (GETSTATIC/PUTSTATIC) and static method calls (INVOKESTATIC), returns.
 *  - rejected: instance fields/methods, `new`, arrays, CHECKCAST/INSTANCEOF, MONITOR*, try-catch,
 *    DUP_X1/DUP_X2/SWAP/DUP2_X1/DUP2_X2, invokedynamic, multianewarray, wide locals.
 *
 * Static field/method accesses do not use reflection at run time. Each access becomes a site on a
 * per-package generated `harden.jvm.VmBridge` implementation; the caller class receives a tiny
 * straight-line synthetic helper method that executes the original direct JVM instruction (so
 * access control, nest-mate access, class initialisation and exception propagation match the
 * caller bytecode), and the bridge's `call(int, Object[], int)` dispatches the site index to it.
 * The VM resolves the bridge instance once per program and passes its register array + base
 * index directly through the `VmBridge` interface (no argument array copy per call).
 *
 * JVM local slots map 1:1 to VM registers (static methods have no `this`; a long/double value
 * lives in the register of its first slot and the second slot is unused). Operand-stack slots map
 * to temporary registers after the locals (`maxLocals + stackIndex`). The translator simulates
 * JVM slot depths over the whole method before emitting anything; inconsistent merge depths,
 * stack underflow, unreachable code or out-of-range locals reject the method.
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
    private val bridgeTag: String = UUID.randomUUID().toString().replace("-", "").take(8)

    /** "owner#method" (slash internal name) -> program id, for tests and diagnostics. */
    private val ids = LinkedHashMap<String, Int>()
    val programIds: Map<String, Int> get() = ids

    private enum class SiteKind { GETSTATIC, PUTSTATIC, INVOKESTATIC }

    /** One static field/method access inside a virtualised method, materialised as a direct-call helper. */
    private class Site(
        val kind: SiteKind,
        val caller: String,
        val owner: String,
        val name: String,
        val desc: String,
        val argSlots: Int,
    )

    private class PendingSite(val key: String, val site: Site)

    /** One generated `VmBridge` implementation per package, collecting the package's sites. */
    private class PackageBridge(val internalName: String) {
        val sites = ArrayList<Site>()
    }

    private val packageBridges = LinkedHashMap<String, PackageBridge>()

    /**
     * Per-class transaction while translating methods: sites discovered by one method stay pending
     * until the method translates successfully, so a rejected method leaves no helper behind.
     */
    private inner class ClassContext(val caller: String, val bridge: PackageBridge, val node: ClassNode) {
        private val committed = HashMap<String, Int>()
        private var pending: ArrayList<PendingSite>? = null
        private var pendingIds: HashMap<String, Int>? = null

        fun beginMethod() {
            pending = ArrayList()
            pendingIds = HashMap()
        }

        fun rollback() {
            pending = null
            pendingIds = null
        }

        fun siteIdFor(kind: SiteKind, owner: String, name: String, desc: String, argSlots: Int): Int {
            val key = kind.name + "\u0002" + owner + "\u0002" + name + "\u0002" + desc
            committed[key]?.let { return it }
            val ids = pendingIds ?: error("no active method translation")
            ids[key]?.let { return it }
            val list = pending ?: error("no active method translation")
            val id = bridge.sites.size + list.size
            ids[key] = id
            list.add(PendingSite(key, Site(kind, caller, owner, name, desc, argSlots)))
            return id
        }

        fun commit() {
            val list = pending ?: return
            val base = bridge.sites.size
            for (i in list.indices) {
                val ps = list[i]
                bridge.sites.add(ps.site)
                committed[ps.key] = base + i
                node.methods.add(buildHelper(ps.site, base + i))
            }
            pending = null
            pendingIds = null
        }
    }

    private class Raw(val op: Int, var a: Int = 0, var b: Int = 0, var c: Int = 0, val target: LabelNode? = null)

    private class Reject : RuntimeException() {
        override fun fillInStackTrace(): Throwable = this
    }

    private fun fail(): Nothing = throw Reject()

    /** Method shape: parameter kinds ('I','J','F','D','L'), local slot offsets, return kind/type. */
    private class Shape(
        val paramKinds: List<Char>,
        val paramSlots: IntArray,
        val paramSlotCount: Int,
        val returnKind: Char,
        val returnType: Type,
    )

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
        val ctx = ClassContext(node.name, bridgeFor(node.name), node)
        for (method in node.methods.toList()) {
            if (table.size >= maxMethods) break
            val key = "${node.name}#${method.name}"
            val selected = explicit.contains(key) ||
                explicit.contains("$dotName#${method.name}") ||
                (autoAllowed && isAutoCandidate(method))
            if (!selected) continue
            val shape = try {
                shapeOf(method.desc)
            } catch (_: Reject) {
                null
            } ?: continue
            ctx.beginMethod()
            val program = try {
                translate(method, shape, ctx)
            } catch (_: Reject) {
                null
            } catch (_: Throwable) {
                null
            }
            if (program == null) {
                ctx.rollback()
                continue
            }
            val id = table.add(program)
            ctx.commit()
            replaceWithStub(method, id, shape)
            ids[key] = id
            changed = true
        }
        if (!changed) return classBytes
        val writer = ClassWriter(0)
        node.accept(writer)
        return writer.toByteArray()
    }

    private fun packageOf(internalName: String): String {
        val slash = internalName.lastIndexOf('/')
        return if (slash < 0) "" else internalName.substring(0, slash + 1)
    }

    private fun bridgeFor(caller: String): PackageBridge {
        val pkg = packageOf(caller)
        return packageBridges.getOrPut(pkg) {
            PackageBridge(pkg + "HardenVmBridge$" + bridgeTag)
        }
    }

    /**
     * Generated bridge classes (internal name -> class bytes) for every package whose protected
     * classes contain at least one static field/method site. The hardener stores these in the
     * container next to the protected classes.
     */
    fun bridgeClasses(): Map<String, ByteArray> {
        val out = LinkedHashMap<String, ByteArray>()
        for (bridge in packageBridges.values) {
            if (bridge.sites.isEmpty()) continue
            out[bridge.internalName] = buildBridgeClass(bridge)
        }
        return out
    }

    private fun isAutoCandidate(method: MethodNode): Boolean {
        val access = method.access
        if (access and Opcodes.ACC_STATIC == 0) return false
        if (access and (Opcodes.ACC_ABSTRACT or Opcodes.ACC_NATIVE or Opcodes.ACC_SYNCHRONIZED or
                Opcodes.ACC_BRIDGE or Opcodes.ACC_SYNTHETIC) != 0) return false
        if (method.name == "<init>" || method.name == "<clinit>") return false
        return runCatching {
            shapeOf(method.desc)
            true
        }.getOrDefault(false)
    }

    private fun isIntLike(t: Type): Boolean =
        t.sort == Type.INT || t.sort == Type.BOOLEAN || t.sort == Type.BYTE ||
            t.sort == Type.SHORT || t.sort == Type.CHAR

    private fun kindOf(t: Type): Char = when {
        isIntLike(t) -> 'I'
        t.sort == Type.LONG -> 'J'
        t.sort == Type.FLOAT -> 'F'
        t.sort == Type.DOUBLE -> 'D'
        t.sort == Type.OBJECT || t.sort == Type.ARRAY -> 'L'
        else -> fail()
    }

    private fun shapeOf(desc: String): Shape {
        val args = Type.getArgumentTypes(desc)
        val kinds = ArrayList<Char>(args.size)
        val slots = IntArray(args.size)
        var slot = 0
        for (i in args.indices) {
            val t = args[i]
            slots[i] = slot
            kinds.add(kindOf(t))
            slot += typeSlots(t)
        }
        val rt = Type.getReturnType(desc)
        val rk = if (rt == Type.VOID_TYPE) 'V' else kindOf(rt)
        return Shape(kinds, slots, slot, rk, rt)
    }

    /** JVM slot width of a value type (long/double = 2, everything else = 1; void = 0). */
    private fun typeSlots(t: Type): Int = when {
        t == Type.VOID_TYPE -> 0
        t.sort == Type.LONG || t.sort == Type.DOUBLE -> 2
        t.sort == Type.METHOD -> fail()
        else -> 1
    }

    private fun argSlots(desc: String): Int = Type.getArgumentTypes(desc).sumOf { typeSlots(it) }

    private fun retSlots(desc: String): Int = typeSlots(Type.getReturnType(desc))

    private fun stackEffect(insn: AbstractInsnNode): Pair<Int, Int> {
        val op = insn.opcode
        return when {
            op == Opcodes.NOP -> 0 to 0
            op == Opcodes.ACONST_NULL -> 0 to 1
            op in Opcodes.ICONST_M1..Opcodes.ICONST_5 -> 0 to 1
            op == Opcodes.LCONST_0 || op == Opcodes.LCONST_1 -> 0 to 2
            op == Opcodes.FCONST_0 || op == Opcodes.FCONST_1 || op == Opcodes.FCONST_2 -> 0 to 1
            op == Opcodes.DCONST_0 || op == Opcodes.DCONST_1 -> 0 to 2
            op == Opcodes.BIPUSH || op == Opcodes.SIPUSH -> 0 to 1
            op == Opcodes.LDC -> {
                val cst = (insn as LdcInsnNode).cst
                when (cst) {
                    is Int, is Float, is String -> 0 to 1
                    is Long, is Double -> 0 to 2
                    else -> fail()
                }
            }
            op == Opcodes.ILOAD || op == Opcodes.FLOAD || op == Opcodes.ALOAD -> 0 to 1
            op == Opcodes.LLOAD || op == Opcodes.DLOAD -> 0 to 2
            op == Opcodes.ISTORE || op == Opcodes.FSTORE || op == Opcodes.ASTORE -> 1 to 0
            op == Opcodes.LSTORE || op == Opcodes.DSTORE -> 2 to 0
            op == Opcodes.IINC -> 0 to 0
            op == Opcodes.POP -> 1 to 0
            op == Opcodes.POP2 -> 2 to 0
            op == Opcodes.DUP -> 1 to 2
            op == Opcodes.DUP2 -> 2 to 4
            op == Opcodes.IADD || op == Opcodes.ISUB || op == Opcodes.IMUL ||
                op == Opcodes.IDIV || op == Opcodes.IREM ||
                op == Opcodes.IAND || op == Opcodes.IOR || op == Opcodes.IXOR ||
                op == Opcodes.ISHL || op == Opcodes.ISHR || op == Opcodes.IUSHR -> 2 to 1
            op == Opcodes.INEG -> 1 to 1
            op == Opcodes.I2B || op == Opcodes.I2C || op == Opcodes.I2S -> 1 to 1
            op == Opcodes.I2L -> 1 to 2
            op == Opcodes.I2F -> 1 to 1
            op == Opcodes.I2D -> 1 to 2
            op == Opcodes.L2I -> 2 to 1
            op == Opcodes.L2F -> 2 to 1
            op == Opcodes.L2D -> 2 to 2
            op == Opcodes.F2I -> 1 to 1
            op == Opcodes.F2L -> 1 to 2
            op == Opcodes.F2D -> 1 to 2
            op == Opcodes.D2I -> 2 to 1
            op == Opcodes.D2L -> 2 to 2
            op == Opcodes.D2F -> 2 to 1
            op == Opcodes.LADD || op == Opcodes.LSUB || op == Opcodes.LMUL ||
                op == Opcodes.LDIV || op == Opcodes.LREM ||
                op == Opcodes.LAND || op == Opcodes.LOR || op == Opcodes.LXOR -> 4 to 2
            op == Opcodes.LSHL || op == Opcodes.LSHR || op == Opcodes.LUSHR -> 3 to 2
            op == Opcodes.LNEG -> 2 to 2
            op == Opcodes.LCMP -> 4 to 1
            op == Opcodes.FADD || op == Opcodes.FSUB || op == Opcodes.FMUL ||
                op == Opcodes.FDIV || op == Opcodes.FREM -> 2 to 1
            op == Opcodes.FNEG -> 1 to 1
            op == Opcodes.FCMPL || op == Opcodes.FCMPG -> 2 to 1
            op == Opcodes.DADD || op == Opcodes.DSUB || op == Opcodes.DMUL ||
                op == Opcodes.DDIV || op == Opcodes.DREM -> 4 to 2
            op == Opcodes.DNEG -> 2 to 2
            op == Opcodes.DCMPL || op == Opcodes.DCMPG -> 4 to 1
            op == Opcodes.IFEQ || op == Opcodes.IFNE || op == Opcodes.IFLT ||
                op == Opcodes.IFGE || op == Opcodes.IFGT || op == Opcodes.IFLE ||
                op == Opcodes.IFNULL || op == Opcodes.IFNONNULL -> 1 to 0
            op == Opcodes.IF_ICMPEQ || op == Opcodes.IF_ICMPNE || op == Opcodes.IF_ICMPLT ||
                op == Opcodes.IF_ICMPGE || op == Opcodes.IF_ICMPGT || op == Opcodes.IF_ICMPLE ||
                op == Opcodes.IF_ACMPEQ || op == Opcodes.IF_ACMPNE -> 2 to 0
            op == Opcodes.GOTO -> 0 to 0
            op == Opcodes.TABLESWITCH || op == Opcodes.LOOKUPSWITCH -> 1 to 0
            op == Opcodes.RETURN -> 0 to 0
            op == Opcodes.IRETURN || op == Opcodes.FRETURN || op == Opcodes.ARETURN -> 1 to 0
            op == Opcodes.LRETURN || op == Opcodes.DRETURN -> 2 to 0
            op == Opcodes.GETSTATIC -> 0 to typeSlots(Type.getType((insn as FieldInsnNode).desc))
            op == Opcodes.PUTSTATIC -> typeSlots(Type.getType((insn as FieldInsnNode).desc)) to 0
            op == Opcodes.INVOKESTATIC -> {
                val m = insn as MethodInsnNode
                if (m.name.startsWith("<")) fail()
                argSlots(m.desc) to retSlots(m.desc)
            }
            else -> fail()
        }
    }

    private fun translate(method: MethodNode, shape: Shape, ctx: ClassContext): ByteArray {
        val access = method.access
        if (access and Opcodes.ACC_STATIC == 0) fail()
        if (access and (Opcodes.ACC_ABSTRACT or Opcodes.ACC_NATIVE or Opcodes.ACC_SYNCHRONIZED or
                Opcodes.ACC_BRIDGE or Opcodes.ACC_SYNTHETIC) != 0) fail()
        if (method.name == "<init>" || method.name == "<clinit>") fail()
        if (!method.tryCatchBlocks.isNullOrEmpty()) fail()
        if (!method.attrs.isNullOrEmpty()) fail()

        val retKind = shape.returnKind
        val maxLocals = method.maxLocals
        if (maxLocals < shape.paramSlotCount || maxLocals > MAX_LOCALS) fail()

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

        // 1) JVM slot-depth simulation across the whole control-flow graph (fail-closed on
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
                op == Opcodes.RETURN || op == Opcodes.IRETURN || op == Opcodes.ARETURN ||
                    op == Opcodes.LRETURN || op == Opcodes.FRETURN || op == Opcodes.DRETURN -> {}
                op == Opcodes.GOTO -> push(labelsAt[(insn as JumpInsnNode).label], after)
                insn is TableSwitchInsnNode -> {
                    push(labelsAt[insn.dflt], after)
                    for (l in insn.labels) push(labelsAt[l], after)
                }
                insn is LookupSwitchInsnNode -> {
                    push(labelsAt[insn.dflt], after)
                    for (l in insn.labels) push(labelsAt[l], after)
                }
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
        fun wideReg(v: Int): Int {
            if (v < 0 || v + 1 >= maxLocals) fail()
            return v
        }
        fun poolRef(text: String): Int = pool.getOrPut(text) { poolList.add(text); poolList.size - 1 }

        var idx = 0
        for (insn in all) {
            when (insn) {
                is LabelNode -> labelPos[insn] = out.size
                is LineNumberNode, is FrameNode -> {}
                else -> {
                    val d = depths[idx]
                    val op = insn.opcode
                    fun binInt(vmOp: Int) {
                        if (d < 2) fail()
                        out.add(Raw(vmOp, a = s(d - 2), b = s(d - 2), c = s(d - 1)))
                    }
                    fun binWide(vmOp: Int) {
                        // long/double binary: two category-2 values (4 slots) -> one category-2 (2 slots)
                        if (d < 4) fail()
                        out.add(Raw(vmOp, a = s(d - 4), b = s(d - 4), c = s(d - 2)))
                    }
                    fun unary(vmOp: Int, pop: Int) {
                        if (d < pop) fail()
                        out.add(Raw(vmOp, a = s(d - pop)))
                    }
                    when {
                        op == Opcodes.NOP -> {}
                        op == Opcodes.ACONST_NULL -> out.add(Raw(OP_CONST_NULL, a = s(d)))
                        op in Opcodes.ICONST_M1..Opcodes.ICONST_5 ->
                            out.add(Raw(OP_CONST, a = s(d), b = op - Opcodes.ICONST_0))
                        op == Opcodes.LCONST_0 || op == Opcodes.LCONST_1 -> {
                            val v = (op - Opcodes.LCONST_0).toLong()
                            out.add(Raw(OP_CONST_LONG, a = s(d), b = (v ushr 32).toInt(), c = v.toInt()))
                        }
                        op == Opcodes.FCONST_0 || op == Opcodes.FCONST_1 || op == Opcodes.FCONST_2 -> {
                            val v = (op - Opcodes.FCONST_0).toFloat()
                            out.add(Raw(OP_CONST_FLOAT, a = s(d), b = java.lang.Float.floatToRawIntBits(v)))
                        }
                        op == Opcodes.DCONST_0 || op == Opcodes.DCONST_1 -> {
                            val v = (op - Opcodes.DCONST_0).toDouble()
                            val bits = java.lang.Double.doubleToRawLongBits(v)
                            out.add(
                                Raw(
                                    OP_CONST_DOUBLE, a = s(d),
                                    b = (bits ushr 32).toInt(), c = bits.toInt(),
                                )
                            )
                        }
                        op == Opcodes.BIPUSH || op == Opcodes.SIPUSH ->
                            out.add(Raw(OP_CONST, a = s(d), b = (insn as IntInsnNode).operand))
                        op == Opcodes.LDC -> {
                            when (val cst = (insn as LdcInsnNode).cst) {
                                is Int -> out.add(Raw(OP_CONST, a = s(d), b = cst))
                                is String -> out.add(Raw(OP_CONST_STR, a = s(d), b = poolRef(cst)))
                                is Long -> out.add(
                                    Raw(
                                        OP_CONST_LONG, a = s(d),
                                        b = (cst ushr 32).toInt(), c = cst.toInt(),
                                    )
                                )
                                is Float -> out.add(
                                    Raw(OP_CONST_FLOAT, a = s(d), b = java.lang.Float.floatToRawIntBits(cst))
                                )
                                is Double -> {
                                    val bits = java.lang.Double.doubleToRawLongBits(cst)
                                    out.add(
                                        Raw(
                                            OP_CONST_DOUBLE, a = s(d),
                                            b = (bits ushr 32).toInt(), c = bits.toInt(),
                                        )
                                    )
                                }
                                else -> fail()
                            }
                        }
                        op == Opcodes.ILOAD || op == Opcodes.FLOAD || op == Opcodes.ALOAD ->
                            out.add(Raw(OP_MOVE, a = s(d), b = reg((insn as VarInsnNode).`var`)))
                        op == Opcodes.LLOAD || op == Opcodes.DLOAD ->
                            out.add(Raw(OP_MOVE, a = s(d), b = wideReg((insn as VarInsnNode).`var`)))
                        op == Opcodes.ISTORE || op == Opcodes.FSTORE || op == Opcodes.ASTORE ->
                            out.add(Raw(OP_MOVE, a = reg((insn as VarInsnNode).`var`), b = s(d - 1)))
                        op == Opcodes.LSTORE || op == Opcodes.DSTORE ->
                            out.add(Raw(OP_MOVE, a = wideReg((insn as VarInsnNode).`var`), b = s(d - 2)))
                        op == Opcodes.IINC -> {
                            val v = insn as IincInsnNode
                            val r = reg(v.`var`)
                            out.add(Raw(OP_ADD_LIT, a = r, b = r, c = v.incr))
                        }
                        op == Opcodes.POP || op == Opcodes.POP2 -> {}
                        op == Opcodes.DUP -> {
                            if (d < 1) fail()
                            out.add(Raw(OP_MOVE, a = s(d), b = s(d - 1)))
                        }
                        op == Opcodes.DUP2 -> {
                            if (d < 2) fail()
                            out.add(Raw(OP_MOVE, a = s(d), b = s(d - 2)))
                            out.add(Raw(OP_MOVE, a = s(d + 1), b = s(d - 1)))
                        }
                        op == Opcodes.IADD -> binInt(OP_ADD)
                        op == Opcodes.ISUB -> binInt(OP_SUB)
                        op == Opcodes.IMUL -> binInt(OP_MUL)
                        op == Opcodes.IDIV -> binInt(OP_DIV)
                        op == Opcodes.IREM -> binInt(OP_REM)
                        op == Opcodes.IAND -> binInt(OP_AND)
                        op == Opcodes.IOR -> binInt(OP_OR)
                        op == Opcodes.IXOR -> binInt(OP_XOR)
                        op == Opcodes.ISHL -> binInt(OP_SHL)
                        op == Opcodes.ISHR -> binInt(OP_SHR)
                        op == Opcodes.IUSHR -> binInt(OP_USHR)
                        op == Opcodes.INEG -> {
                            if (d < 1) fail()
                            out.add(Raw(OP_MUL_LIT, a = s(d - 1), b = s(d - 1), c = -1))
                        }
                        op == Opcodes.I2B -> unary(OP_I2B, 1)
                        op == Opcodes.I2C -> unary(OP_I2C, 1)
                        op == Opcodes.I2S -> unary(OP_I2S, 1)
                        op == Opcodes.I2L -> unary(OP_I2L, 1)
                        op == Opcodes.I2F -> unary(OP_I2F, 1)
                        op == Opcodes.I2D -> unary(OP_I2D, 1)
                        op == Opcodes.L2I -> unary(OP_L2I, 2)
                        op == Opcodes.L2F -> unary(OP_L2F, 2)
                        op == Opcodes.L2D -> unary(OP_L2D, 2)
                        op == Opcodes.F2I -> unary(OP_F2I, 1)
                        op == Opcodes.F2L -> unary(OP_F2L, 1)
                        op == Opcodes.F2D -> unary(OP_F2D, 1)
                        op == Opcodes.D2I -> unary(OP_D2I, 2)
                        op == Opcodes.D2L -> unary(OP_D2L, 2)
                        op == Opcodes.D2F -> unary(OP_D2F, 2)
                        op == Opcodes.LADD -> binWide(OP_LADD)
                        op == Opcodes.LSUB -> binWide(OP_LSUB)
                        op == Opcodes.LMUL -> binWide(OP_LMUL)
                        op == Opcodes.LDIV -> binWide(OP_LDIV)
                        op == Opcodes.LREM -> binWide(OP_LREM)
                        op == Opcodes.LAND -> binWide(OP_LAND)
                        op == Opcodes.LOR -> binWide(OP_LOR)
                        op == Opcodes.LXOR -> binWide(OP_LXOR)
                        op == Opcodes.LSHL || op == Opcodes.LSHR || op == Opcodes.LUSHR -> {
                            if (d < 3) fail()
                            val vmOp = when (op) {
                                Opcodes.LSHL -> OP_LSHL
                                Opcodes.LSHR -> OP_LSHR
                                else -> OP_LUSHR
                            }
                            out.add(Raw(vmOp, a = s(d - 3), b = s(d - 3), c = s(d - 1)))
                        }
                        op == Opcodes.LNEG -> unary(OP_LNEG, 2)
                        op == Opcodes.LCMP -> {
                            if (d < 4) fail()
                            out.add(Raw(OP_LCMP, a = s(d - 4), b = s(d - 4), c = s(d - 2)))
                        }
                        op == Opcodes.FADD -> {
                            if (d < 2) fail()
                            out.add(Raw(OP_FADD, a = s(d - 2), b = s(d - 2), c = s(d - 1)))
                        }
                        op == Opcodes.FSUB -> {
                            if (d < 2) fail()
                            out.add(Raw(OP_FSUB, a = s(d - 2), b = s(d - 2), c = s(d - 1)))
                        }
                        op == Opcodes.FMUL -> {
                            if (d < 2) fail()
                            out.add(Raw(OP_FMUL, a = s(d - 2), b = s(d - 2), c = s(d - 1)))
                        }
                        op == Opcodes.FDIV -> {
                            if (d < 2) fail()
                            out.add(Raw(OP_FDIV, a = s(d - 2), b = s(d - 2), c = s(d - 1)))
                        }
                        op == Opcodes.FREM -> {
                            if (d < 2) fail()
                            out.add(Raw(OP_FREM, a = s(d - 2), b = s(d - 2), c = s(d - 1)))
                        }
                        op == Opcodes.FNEG -> unary(OP_FNEG, 1)
                        op == Opcodes.FCMPL -> {
                            if (d < 2) fail()
                            out.add(Raw(OP_FCMPL, a = s(d - 2), b = s(d - 2), c = s(d - 1)))
                        }
                        op == Opcodes.FCMPG -> {
                            if (d < 2) fail()
                            out.add(Raw(OP_FCMPG, a = s(d - 2), b = s(d - 2), c = s(d - 1)))
                        }
                        op == Opcodes.DADD -> binWide(OP_DADD)
                        op == Opcodes.DSUB -> binWide(OP_DSUB)
                        op == Opcodes.DMUL -> binWide(OP_DMUL)
                        op == Opcodes.DDIV -> binWide(OP_DDIV)
                        op == Opcodes.DREM -> binWide(OP_DREM)
                        op == Opcodes.DNEG -> unary(OP_DNEG, 2)
                        op == Opcodes.DCMPL -> {
                            if (d < 4) fail()
                            out.add(Raw(OP_DCMPL, a = s(d - 4), b = s(d - 4), c = s(d - 2)))
                        }
                        op == Opcodes.DCMPG -> {
                            if (d < 4) fail()
                            out.add(Raw(OP_DCMPG, a = s(d - 4), b = s(d - 4), c = s(d - 2)))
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
                        op == Opcodes.IFNULL || op == Opcodes.IFNONNULL -> {
                            if (d < 1) fail()
                            val vmOp = if (op == Opcodes.IFNULL) OP_IF_NULL else OP_IF_NONNULL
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
                        op == Opcodes.IF_ACMPEQ || op == Opcodes.IF_ACMPNE -> {
                            if (d < 2) fail()
                            val vmOp = if (op == Opcodes.IF_ACMPEQ) OP_IF_ACMP_EQ else OP_IF_ACMP_NE
                            out.add(Raw(vmOp, a = s(d - 2), b = s(d - 1), target = (insn as JumpInsnNode).label))
                        }
                        op == Opcodes.GOTO -> out.add(Raw(OP_GOTO, target = (insn as JumpInsnNode).label))
                        op == Opcodes.TABLESWITCH -> {
                            val ts = insn as TableSwitchInsnNode
                            if (ts.labels.size > SWITCH_MAX) fail()
                            val keyReg = s(d - 1)
                            for (i in ts.labels.indices) {
                                out.add(Raw(OP_IF_EQ_LIT, a = keyReg, b = ts.min + i, target = ts.labels[i]))
                            }
                            out.add(Raw(OP_GOTO, target = ts.dflt))
                        }
                        op == Opcodes.LOOKUPSWITCH -> {
                            val ls = insn as LookupSwitchInsnNode
                            if (ls.keys.size > SWITCH_MAX) fail()
                            val keyReg = s(d - 1)
                            for (i in ls.keys.indices) {
                                out.add(Raw(OP_IF_EQ_LIT, a = keyReg, b = ls.keys[i], target = ls.labels[i]))
                            }
                            out.add(Raw(OP_GOTO, target = ls.dflt))
                        }
                        op == Opcodes.GETSTATIC -> {
                            val f = insn as FieldInsnNode
                            val width = typeSlots(Type.getType(f.desc))
                            if (width < 1) fail()
                            val siteId = ctx.siteIdFor(SiteKind.GETSTATIC, f.owner, f.name, f.desc, 0)
                            val pidx = poolRef(siteRef(ctx.bridge.internalName, siteId))
                            out.add(Raw(OP_GETSTATIC, a = s(d), b = pidx))
                        }
                        op == Opcodes.PUTSTATIC -> {
                            val f = insn as FieldInsnNode
                            val width = typeSlots(Type.getType(f.desc))
                            if (width < 1 || d < width) fail()
                            val siteId = ctx.siteIdFor(SiteKind.PUTSTATIC, f.owner, f.name, f.desc, 0)
                            val pidx = poolRef(siteRef(ctx.bridge.internalName, siteId))
                            out.add(Raw(OP_PUTSTATIC, a = s(d - width), b = pidx))
                        }
                        op == Opcodes.INVOKESTATIC -> {
                            val m = insn as MethodInsnNode
                            if (m.name.startsWith("<")) fail()
                            val aSlots = argSlots(m.desc)
                            if (d < aSlots) fail()
                            val siteId = ctx.siteIdFor(SiteKind.INVOKESTATIC, m.owner, m.name, m.desc, aSlots)
                            val pidx = poolRef(siteRef(ctx.bridge.internalName, siteId))
                            out.add(Raw(OP_INVOKESTATIC, a = s(d - aSlots), b = pidx))
                        }
                        op == Opcodes.RETURN -> {
                            if (retKind != 'V') fail()
                            out.add(Raw(OP_RETURN_VOID))
                        }
                        op == Opcodes.IRETURN -> {
                            if (retKind != 'I') fail()
                            out.add(Raw(OP_RETURN, a = s(d - 1)))
                        }
                        op == Opcodes.LRETURN -> {
                            if (retKind != 'J') fail()
                            out.add(Raw(OP_RETURN_LONG, a = s(d - 2)))
                        }
                        op == Opcodes.FRETURN -> {
                            if (retKind != 'F') fail()
                            out.add(Raw(OP_RETURN_FLOAT, a = s(d - 1)))
                        }
                        op == Opcodes.DRETURN -> {
                            if (retKind != 'D') fail()
                            out.add(Raw(OP_RETURN_DOUBLE, a = s(d - 2)))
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

    private fun replaceWithStub(method: MethodNode, id: Int, shape: Shape) {
        val paramSlots = shape.paramSlotCount
        val argsSlot = paramSlots
        val list = InsnList()
        list.add(LdcInsnNode(Integer.valueOf(paramSlots)))
        list.add(TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"))
        list.add(VarInsnNode(Opcodes.ASTORE, argsSlot))
        for (i in shape.paramKinds.indices) {
            val off = shape.paramSlots[i]
            list.add(VarInsnNode(Opcodes.ALOAD, argsSlot))
            list.add(LdcInsnNode(Integer.valueOf(off)))
            when (shape.paramKinds[i]) {
                'I' -> {
                    list.add(VarInsnNode(Opcodes.ILOAD, off))
                    list.add(
                        MethodInsnNode(
                            Opcodes.INVOKESTATIC, "java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;", false,
                        )
                    )
                }
                'J' -> {
                    list.add(VarInsnNode(Opcodes.LLOAD, off))
                    list.add(
                        MethodInsnNode(
                            Opcodes.INVOKESTATIC, "java/lang/Long", "valueOf", "(J)Ljava/lang/Long;", false,
                        )
                    )
                }
                'F' -> {
                    list.add(VarInsnNode(Opcodes.FLOAD, off))
                    list.add(
                        MethodInsnNode(
                            Opcodes.INVOKESTATIC, "java/lang/Float", "valueOf", "(F)Ljava/lang/Float;", false,
                        )
                    )
                }
                'D' -> {
                    list.add(VarInsnNode(Opcodes.DLOAD, off))
                    list.add(
                        MethodInsnNode(
                            Opcodes.INVOKESTATIC, "java/lang/Double", "valueOf", "(D)Ljava/lang/Double;", false,
                        )
                    )
                }
                else -> list.add(VarInsnNode(Opcodes.ALOAD, off))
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
        when (shape.returnKind) {
            'V' -> {
                list.add(InsnNode(Opcodes.POP))
                list.add(InsnNode(Opcodes.RETURN))
            }
            'I' -> {
                list.add(TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Integer"))
                list.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Integer", "intValue", "()I", false))
                list.add(InsnNode(Opcodes.IRETURN))
            }
            'J' -> {
                list.add(TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Long"))
                list.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Long", "longValue", "()J", false))
                list.add(InsnNode(Opcodes.LRETURN))
            }
            'F' -> {
                list.add(TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Float"))
                list.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Float", "floatValue", "()F", false))
                list.add(InsnNode(Opcodes.FRETURN))
            }
            'D' -> {
                list.add(TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Double"))
                list.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Double", "doubleValue", "()D", false))
                list.add(InsnNode(Opcodes.DRETURN))
            }
            'L' -> {
                val rt = shape.returnType
                when (rt.sort) {
                    Type.OBJECT -> list.add(TypeInsnNode(Opcodes.CHECKCAST, rt.internalName))
                    Type.ARRAY -> list.add(TypeInsnNode(Opcodes.CHECKCAST, rt.descriptor))
                    else -> fail()
                }
                list.add(InsnNode(Opcodes.ARETURN))
            }
        }
        method.instructions = list
        method.tryCatchBlocks = null
        method.localVariables = null
        method.visibleLocalVariableAnnotations = null
        method.invisibleLocalVariableAnnotations = null
        method.attrs = null
        method.maxStack = 6
        method.maxLocals = argsSlot + 1
    }

    private fun siteRef(bridgeInternal: String, siteId: Int): String =
        "$REF_SEP" + "B" + REF_SEP + bridgeInternal + REF_SEP + siteId

    private fun helperName(siteId: Int): String = "harden\$vm\$$bridgeTag\$$siteId"

    /**
     * Builds the package-private helper method added to the caller class for one static member
     * site. It executes the original direct GETSTATIC/PUTSTATIC/INVOKESTATIC instruction, so
     * access checks, nest-mate access, class initialisation and exception propagation are exactly
     * those of the caller's own bytecode. The method is straight-line (no branch targets), so it
     * needs no stack map frames regardless of the caller's class file version.
     */
    private fun buildHelper(site: Site, siteId: Int): MethodNode {
        val mn = MethodNode(
            Opcodes.ACC_STATIC or Opcodes.ACC_SYNTHETIC,
            helperName(siteId),
            HELPER_DESC,
            null,
            null,
        )
        val list = InsnList()
        val fieldType = Type.getType(site.desc)
        when (site.kind) {
            SiteKind.GETSTATIC -> {
                list.add(FieldInsnNode(Opcodes.GETSTATIC, site.owner, site.name, site.desc))
                box(list, fieldType)
                list.add(InsnNode(Opcodes.ARETURN))
                mn.maxStack = 2
                mn.maxLocals = 2
            }
            SiteKind.PUTSTATIC -> {
                // Value lives in regs[base] (the first slot for long/double).
                list.add(VarInsnNode(Opcodes.ALOAD, 0))
                list.add(VarInsnNode(Opcodes.ILOAD, 1))
                list.add(InsnNode(Opcodes.AALOAD))
                unbox(list, fieldType)
                list.add(FieldInsnNode(Opcodes.PUTSTATIC, site.owner, site.name, site.desc))
                list.add(InsnNode(Opcodes.ACONST_NULL))
                list.add(InsnNode(Opcodes.ARETURN))
                mn.maxStack = 2
                mn.maxLocals = 2
            }
            SiteKind.INVOKESTATIC -> {
                // Arguments are read in place from regs[base + slot] (long/double in their first slot).
                var slot = 0
                for (t in Type.getArgumentTypes(site.desc)) {
                    list.add(VarInsnNode(Opcodes.ALOAD, 0))
                    list.add(VarInsnNode(Opcodes.ILOAD, 1))
                    list.add(LdcInsnNode(Integer.valueOf(slot)))
                    list.add(InsnNode(Opcodes.IADD))
                    list.add(InsnNode(Opcodes.AALOAD))
                    unbox(list, t)
                    slot += typeSlots(t)
                }
                list.add(MethodInsnNode(Opcodes.INVOKESTATIC, site.owner, site.name, site.desc, false))
                val ret = Type.getReturnType(site.desc)
                if (ret == Type.VOID_TYPE) {
                    list.add(InsnNode(Opcodes.ACONST_NULL))
                } else {
                    box(list, ret)
                }
                list.add(InsnNode(Opcodes.ARETURN))
                mn.maxStack = maxOf(4, site.argSlots + 4)
                mn.maxLocals = 2
            }
        }
        mn.instructions = list
        return mn
    }

    /** Converts a VM register value (int-like = Integer) to the JVM stack type of [t]. */
    private fun unbox(list: InsnList, t: Type) {
        when {
            isIntLike(t) -> {
                list.add(TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Integer"))
                list.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Integer", "intValue", "()I", false))
            }
            t.sort == Type.LONG -> {
                list.add(TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Long"))
                list.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Long", "longValue", "()J", false))
            }
            t.sort == Type.FLOAT -> {
                list.add(TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Float"))
                list.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Float", "floatValue", "()F", false))
            }
            t.sort == Type.DOUBLE -> {
                list.add(TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Double"))
                list.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Double", "doubleValue", "()D", false))
            }
            t.sort == Type.OBJECT -> list.add(TypeInsnNode(Opcodes.CHECKCAST, t.internalName))
            t.sort == Type.ARRAY -> list.add(TypeInsnNode(Opcodes.CHECKCAST, t.descriptor))
            else -> fail()
        }
    }

    /** Converts a JVM value of type [t] (int-like stays int on the stack) to its VM register form. */
    private fun box(list: InsnList, t: Type) {
        when {
            isIntLike(t) -> list.add(
                MethodInsnNode(
                    Opcodes.INVOKESTATIC, "java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;", false,
                )
            )
            t.sort == Type.LONG -> list.add(
                MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Long", "valueOf", "(J)Ljava/lang/Long;", false)
            )
            t.sort == Type.FLOAT -> list.add(
                MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Float", "valueOf", "(F)Ljava/lang/Float;", false)
            )
            t.sort == Type.DOUBLE -> list.add(
                MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Double", "valueOf", "(D)Ljava/lang/Double;", false)
            )
            t.sort == Type.OBJECT || t.sort == Type.ARRAY -> {}
            else -> fail()
        }
    }

    /**
     * Emits the `VmBridge` implementation for one package: a final synthetic class with a static
     * `INSTANCE` and a `call(int, Object[], int)` method that dispatches each site index to the caller's
     * generated helper via a plain tableswitch + static call. The VM invokes `call` through the
     * `harden.jvm.VmBridge` interface, which the JIT inlines / devirtualises like any other
     * interface call.
     */
    private fun buildBridgeClass(bridge: PackageBridge): ByteArray {
        val internal = bridge.internalName
        val cw = object : ClassWriter(ClassWriter.COMPUTE_FRAMES) {
            override fun getCommonSuperClass(type1: String, type2: String): String = "java/lang/Object"
        }
        cw.visit(
            Opcodes.V1_8,
            Opcodes.ACC_PUBLIC or Opcodes.ACC_FINAL or Opcodes.ACC_SUPER or Opcodes.ACC_SYNTHETIC,
            internal, null, "java/lang/Object", arrayOf(VM_BRIDGE),
        )
        cw.visitField(
            Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL,
            "INSTANCE", "L$VM_BRIDGE;", null, null,
        ).visitEnd()
        val init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null)
        init.visitCode()
        init.visitVarInsn(Opcodes.ALOAD, 0)
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false)
        init.visitInsn(Opcodes.RETURN)
        init.visitMaxs(1, 1)
        init.visitEnd()
        val clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null)
        clinit.visitCode()
        clinit.visitTypeInsn(Opcodes.NEW, internal)
        clinit.visitInsn(Opcodes.DUP)
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, internal, "<init>", "()V", false)
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internal, "INSTANCE", "L$VM_BRIDGE;")
        clinit.visitInsn(Opcodes.RETURN)
        clinit.visitMaxs(2, 0)
        clinit.visitEnd()
        val call = cw.visitMethod(
            Opcodes.ACC_PUBLIC, "call", "(I[Ljava/lang/Object;I)Ljava/lang/Object;", null, null,
        )
        call.visitCode()
        val n = bridge.sites.size
        val labels = Array(n) { Label() }
        val dflt = Label()
        call.visitVarInsn(Opcodes.ILOAD, 1)
        call.visitTableSwitchInsn(0, n - 1, dflt, *labels)
        for (i in 0 until n) {
            call.visitLabel(labels[i])
            call.visitVarInsn(Opcodes.ALOAD, 2)
            call.visitVarInsn(Opcodes.ILOAD, 3)
            call.visitMethodInsn(Opcodes.INVOKESTATIC, bridge.sites[i].caller, helperName(i), HELPER_DESC, false)
            call.visitInsn(Opcodes.ARETURN)
        }
        call.visitLabel(dflt)
        call.visitTypeInsn(Opcodes.NEW, "java/lang/IllegalStateException")
        call.visitInsn(Opcodes.DUP)
        call.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/IllegalStateException", "<init>", "()V", false)
        call.visitInsn(Opcodes.ATHROW)
        call.visitMaxs(2, 4)
        call.visitEnd()
        cw.visitEnd()
        return cw.toByteArray()
    }

    companion object {
        // LMBV opcodes: 1–50 are shared with harden.android.Vm / harden.jvm.Vm; 60+ are the
        // desktop T3 extension (int completeness, long/float/double, static members).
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

        // ① int completeness
        private const val OP_DIV = 60
        private const val OP_REM = 61
        private const val OP_I2B = 62
        private const val OP_I2C = 63
        private const val OP_I2S = 64
        private const val OP_IF_EQ_LIT = 70
        private const val OP_IF_NE_LIT = 71
        private const val OP_IF_LT_LIT = 72
        private const val OP_IF_GE_LIT = 73
        private const val OP_IF_GT_LIT = 74
        private const val OP_IF_LE_LIT = 75
        private const val OP_IF_ACMP_EQ = 76
        private const val OP_IF_ACMP_NE = 77
        private const val OP_IF_NULL = 78
        private const val OP_IF_NONNULL = 79

        // ② long / float / double
        private const val OP_CONST_LONG = 80
        private const val OP_CONST_FLOAT = 81
        private const val OP_CONST_DOUBLE = 82
        private const val OP_I2L = 83
        private const val OP_I2F = 84
        private const val OP_I2D = 85
        private const val OP_L2I = 86
        private const val OP_L2F = 87
        private const val OP_L2D = 88
        private const val OP_F2I = 89
        private const val OP_F2L = 90
        private const val OP_F2D = 91
        private const val OP_D2I = 92
        private const val OP_D2L = 93
        private const val OP_D2F = 94
        private const val OP_LADD = 100
        private const val OP_LSUB = 101
        private const val OP_LMUL = 102
        private const val OP_LDIV = 103
        private const val OP_LREM = 104
        private const val OP_LNEG = 105
        private const val OP_LAND = 106
        private const val OP_LOR = 107
        private const val OP_LXOR = 108
        private const val OP_LSHL = 109
        private const val OP_LSHR = 110
        private const val OP_LUSHR = 111
        private const val OP_LCMP = 112
        private const val OP_FADD = 113
        private const val OP_FSUB = 114
        private const val OP_FMUL = 115
        private const val OP_FDIV = 116
        private const val OP_FREM = 117
        private const val OP_FNEG = 118
        private const val OP_FCMPL = 119
        private const val OP_FCMPG = 120
        private const val OP_DADD = 121
        private const val OP_DSUB = 122
        private const val OP_DMUL = 123
        private const val OP_DDIV = 124
        private const val OP_DREM = 125
        private const val OP_DNEG = 126
        private const val OP_DCMPL = 127
        private const val OP_DCMPG = 128
        private const val OP_RETURN_LONG = 129
        private const val OP_RETURN_FLOAT = 130
        private const val OP_RETURN_DOUBLE = 131

        // ③ static fields / static calls
        private const val OP_GETSTATIC = 140
        private const val OP_PUTSTATIC = 141
        private const val OP_INVOKESTATIC = 142

        private const val REF_SEP = "\u0001"
        private const val HELPER_DESC = "([Ljava/lang/Object;I)Ljava/lang/Object;"
        private const val VM_BRIDGE = "harden/jvm/VmBridge"
        private const val MAX_LOCALS = 48
        private const val MAX_STACK = 16
        private const val MAX_REGS = 64
        private const val MAX_INSNS = 1024
        private const val MAX_POOL = 256
        private const val SWITCH_MAX = 200
    }
}
