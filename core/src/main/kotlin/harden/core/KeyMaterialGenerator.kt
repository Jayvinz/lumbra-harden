package harden.core

import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes

/**
 * Generates the per-build `KeyMaterial` class (harden.jvm.KeyMaterial or harden.android.KeyMaterial).
 *
 * The runtime modules only ship a placeholder; the hardener writes a fresh generated class into
 * every hardened artifact. It embeds the 32-byte master key (and, on desktop, the manifest's
 * Ed25519 public key) as immediate constants that are XOR-masked with a per-byte random mask.
 *
 * Honest framing: this is obfuscation-grade, not cryptography. Anyone willing to read bytecode can
 * recompute the constants. Its job is to make each build's key material unique and non-searchable,
 * while the actual cost for an attacker stays the dynamic dump / analysis path. docs/engineering/
 * HARDENING-INHOUSE.md §4.2 (T4 native core) is the planned upgrade.
 */
object KeyMaterialGenerator {
    fun generate(
        packageName: String,
        master: ByteArray,
        verifyKey: ByteArray? = null,
        classVersion: Int = Opcodes.V17,
        route: String? = null,
        signingCertSha256: ByteArray? = null,
        enforce: Boolean = false,
        reportUrl: String? = null,
        reportSecret: String? = null,
        eventLog: String? = null,
    ): ByteArray {
        require(master.size == 32) { "master key must be 32 bytes" }
        require(verifyKey == null || verifyKey.size == 32) { "verify key must be 32 bytes" }
        require(signingCertSha256 == null || signingCertSha256.size == 32) { "certificate digest must be 32 bytes" }
        val internalName = packageName.replace('.', '/') + "/KeyMaterial"
        val cw = ClassWriter(ClassWriter.COMPUTE_MAXS)
        cw.visit(classVersion, Opcodes.ACC_PUBLIC or Opcodes.ACC_FINAL or Opcodes.ACC_SUPER, internalName, null, "java/lang/Object", null)

        val ctor = cw.visitMethod(Opcodes.ACC_PRIVATE, "<init>", "()V", null, null)
        ctor.visitCode()
        ctor.visitVarInsn(Opcodes.ALOAD, 0)
        ctor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false)
        ctor.visitInsn(Opcodes.RETURN)
        ctor.visitMaxs(0, 0)
        ctor.visitEnd()

        // The AES-256 master key is embedded in the T4 native library (patched per build by
        // MasterKeyPatch), not in KeyMaterial bytecode.
        if (verifyKey != null) {
            emitKeyMethod(cw, "verifyKey", verifyKey)
        }
        if (route != null) {
            // Android only: preferred loader route ("auto" | "b1" | "b2" | "disk").
            val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "route", "()Ljava/lang/String;", null, null)
            mv.visitCode()
            mv.visitLdcInsn(route)
            mv.visitInsn(Opcodes.ARETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
            // Android only: APK signing certificate pin; empty array means "not pinned".
            if (signingCertSha256 != null) {
                emitKeyMethod(cw, "signingCertSha256", signingCertSha256)
            } else {
                val empty = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "signingCertSha256", "()[B", null, null)
                empty.visitCode()
                empty.visitInsn(Opcodes.ICONST_0)
                empty.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_BYTE)
                empty.visitInsn(Opcodes.ARETURN)
                empty.visitMaxs(0, 0)
                empty.visitEnd()
            }
        }
        // Release-policy flags:
        //  enforce()     -> record/report a self-check signal and halt (false = report-only)
        //  reportUrl()   -> optional HTTP(S) endpoint; empty = local event log only
        //  reportSecret()-> optional HMAC-SHA256 key for X-Harden-Signature headers; empty = unsigned
        //  eventLog()    -> desktop only: event log path/template; empty = runtime default
        emitBoolean(cw, "enforce", enforce)
        emitString(cw, "reportUrl", reportUrl ?: "")
        emitMaskedString(cw, "reportSecret", reportSecret ?: "")
        if (route == null) {
            emitString(cw, "eventLog", eventLog ?: "")
        }
        cw.visitEnd()
        return cw.toByteArray()
    }

    private fun emitBoolean(cw: ClassWriter, name: String, value: Boolean) {
        val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, "()Z", null, null)
        mv.visitCode()
        mv.visitInsn(if (value) Opcodes.ICONST_1 else Opcodes.ICONST_0)
        mv.visitInsn(Opcodes.IRETURN)
        mv.visitMaxs(0, 0)
        mv.visitEnd()
    }

    private fun emitString(cw: ClassWriter, name: String, value: String) {
        val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, "()Ljava/lang/String;", null, null)
        mv.visitCode()
        mv.visitLdcInsn(value)
        mv.visitInsn(Opcodes.ARETURN)
        mv.visitMaxs(0, 0)
        mv.visitEnd()
    }

    /** Like emitString but rebuilds the string from XOR-masked chars (not visible to `strings`). */
    private fun emitMaskedString(cw: ClassWriter, name: String, value: String) {
        val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, "()Ljava/lang/String;", null, null)
        mv.visitCode()
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/String")
        mv.visitInsn(Opcodes.DUP)
        mv.visitLdcInsn(Integer.valueOf(value.length))
        mv.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_CHAR)
        val random = java.security.SecureRandom()
        for (i in value.indices) {
            val mask = 1 + random.nextInt(0x7fff)
            val obf = (value[i].code xor mask) and 0xffff
            mv.visitInsn(Opcodes.DUP)
            mv.visitIntInsn(Opcodes.SIPUSH, i)
            mv.visitLdcInsn(Integer.valueOf(obf))
            mv.visitLdcInsn(Integer.valueOf(mask))
            mv.visitInsn(Opcodes.IXOR)
            mv.visitInsn(Opcodes.I2C)
            mv.visitInsn(Opcodes.CASTORE)
        }
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/String", "<init>", "([C)V", false)
        mv.visitInsn(Opcodes.ARETURN)
        mv.visitMaxs(0, 0)
        mv.visitEnd()
    }

    private fun emitKeyMethod(cw: ClassWriter, name: String, key: ByteArray) {
        val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, "()[B", null, null)
        mv.visitCode()
        mv.visitIntInsn(Opcodes.BIPUSH, key.size)
        mv.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_BYTE)
        val random = java.security.SecureRandom()
        for (j in key.indices) {
            val actual = key[j].toInt() // -128..127
            val mask = 1 + random.nextInt(127)
            val obf = (actual xor mask).toByte().toInt()
            mv.visitInsn(Opcodes.DUP)
            mv.visitIntInsn(Opcodes.BIPUSH, j)
            mv.visitLdcInsn(Integer.valueOf(obf))
            mv.visitLdcInsn(Integer.valueOf(mask))
            mv.visitInsn(Opcodes.IXOR)
            mv.visitInsn(Opcodes.I2B)
            mv.visitInsn(Opcodes.BASTORE)
        }
        mv.visitInsn(Opcodes.ARETURN)
        mv.visitMaxs(0, 0)
        mv.visitEnd()
    }
}
