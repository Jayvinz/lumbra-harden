package harden.core

import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Label
import org.objectweb.asm.Opcodes
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.Base64
import java.util.Random
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Shell-level static-analysis traps ("decompiler harassment").
 *
 * Generates unreferenced trap classes into `shell-traps.jar`, which the Android hardener feeds to
 * D8 together with the (B1-obfuscated) runtime + generated KeyMaterial so they live inside the
 * bootstrap dex. ART never loads these classes (nothing references them; a class is not verified
 * until first use), so runtime behaviour is unchanged — they exist only to waste an analyst's
 * time and to carry the proprietary notice + build watermark:
 *
 *  - 20 decoy "key material / licence / verifier" classes whose class/method/field names and
 *    constants are drawn per build (fake master keys, fake key-box values) so any values copied
 *    out of them are wrong and no fixed signature identifies them across builds;
 *  - 4 loader/JNI-bridge/guard/reporter mimics that look like the real bootstrap runtime
 *    (payload path, container magic, native method declarations, maps tokens, event reporter)
 *    so "which classes are the real loader" is not obvious from names alone;
 *  - a proprietary-notice class carrying a truthful copyright / no-reverse-engineering statement
 *    plus the per-build watermark (`LUMBRA-WM-<16 hex>`), and the same watermark as a constant in
 *    every decoy/noise class so it is visible wherever an analyst looks and can be traced back to
 *    a leaked build. The notice is neutral (no offensive terms, no fake credentials, no
 *    third-party names) so store content scans treat it as an ordinary copyright statement;
 *  - a plausible "telemetry codec" class whose methods bloat decompilers: a per-build-length
 *    condition chain and two per-build-length table switches; every decoy also carries its own
 *    table switch, so the decompiled noise is spread over all classes instead of one obviously
 *    named Noise.java.
 *
 * Traps must stay valid dex: ART's DexFileVerifier runs at class-loader creation and rejects a
 * bad checksum, unsorted string_ids or malformed type descriptors outright (tested: rewriting a
 * decoy descriptor L->X made ART refuse the whole bootstrap dex, "Out-of-order string_ids"), so
 * dex-level corruption is not an option. What remains is valid-but-hostile content above.
 *
 * Honest limits (see evidence/harden/shell-traps-2026-12-19.md and
 * evidence/harden/trap-scale-remap-2026-12-19.md): a speed-bump, not a barrier. The obfuscated
 * runtime logic is still decompilable; jadx/other tools will improve. The primary protection
 * remains T1/T2/T3/T4 + the native key.
 */
object ShellTraps {
    /** Fixed marker string so tests can assert the decoys landed in the bootstrap dex. */
    const val MARKER = "LUMBRA-HARDEN-DECOY"

    /** Marker inside the proprietary-notice class (asserts the notice landed in the dex). */
    const val NOTICE_MARKER = "LUMBRA-PROPRIETARY-NOTICE"

    /** Prefix of the per-build watermark repeated in every trap class. */
    const val WATERMARK_PREFIX = "LUMBRA-WM-"

    /** Default copyright holder written into the notice class. */
    const val DEFAULT_HOLDER = "Lumbra"

    data class Stats(val classes: Int, val methods: Int, val bytes: Int, val tag: String, val watermark: String)

    /**
     * Truthful, neutral proprietary notice. Deliberately contains no offensive terms, no fake
     * credentials and no third-party names: a store compliance scan sees an ordinary copyright
     * statement, while a law-abiding reader (human or AI) sees an unambiguous
     * no-reverse-engineering declaration attached to the proprietary shell.
     */
    fun copyrightLine(holder: String): String = "Copyright (c) 2026 $holder. All rights reserved."

    fun noticeText(holder: String): String =
        copyrightLine(holder) + "\n" +
            "This software and its bytecode are proprietary and confidential.\n" +
            "Reverse engineering, decompilation, disassembly, modification or\n" +
            "redistribution without prior written permission from the copyright\n" +
            "holder is prohibited."

    private const val KEY_DECOY_CLASSES = 20
    private const val BULK_MIN = 360
    private const val BULK_VAR = 240
    private const val NOISE_SWITCH_MIN = 1200
    private const val NOISE_SWITCH_VAR = 600

    private val KEY_DECOY_NAMES = arrayOf(
        "KeyMaterial", "KeyVault", "Guard", "LicenseCheck", "Decryptor",
        "Integrity", "CipherBox", "Gate", "ShadowKey", "PayloadCodec",
        "Keyring", "SecretBox", "Envelope", "SealedKey", "Keystore",
        "TokenSigner", "Digest", "Signer", "Verifier", "CipherSuite",
        "HashBox", "ObfKey", "GuardPolicy", "RuntimeCheck", "Attestation",
        "CertPin", "SessionKey", "DeviceKey", "LicenseStore", "VaultStore",
    )

    private val PACKAGE_ROOTS = arrayOf(
        "harden/android/d", "harden/codec/c", "harden/util/u", "harden/core/k",
    )

    private val MASTER_FIELDS = arrayOf("MASTER", "ROOT_KEY", "KEY_A", "SEED", "KEY", "WRAP_KEY")
    private val VERIFY_FIELDS = arrayOf("VERIFY_KEY", "PIN_KEY", "SIGN_KEY", "PUB_KEY", "CHECK_KEY")
    private val SECRET_FIELDS = arrayOf("REPORT_SECRET", "HMAC_KEY", "REPORT_KEY", "TOKEN_KEY", "AUTH_KEY")
    private val WATERMARK_FIELDS = arrayOf("WATERMARK", "BUILD_ID", "BUILD_TAG", "STAMP", "MARK")
    private val MARKER_FIELDS = arrayOf("DECOY_MARKER", "MARKER", "TAG", "ID")
    private val MASTER_METHODS = arrayOf("master", "rootKey", "seedKey", "key")
    private val VERIFY_METHODS = arrayOf("verifyKey", "pinKey", "signKey", "publicKey")
    private val OPEN_METHODS = arrayOf("open", "decrypt", "unseal", "unwrap")
    private val CHECK_METHODS = arrayOf("check", "verify", "validate", "isLicensed")
    private val MIX_METHODS = arrayOf("mix", "fold", "hash", "turn", "rot", "step")
    private val BULK_METHODS = arrayOf("dispatch", "select", "lookup", "route", "resolve", "table")
    private val NOISE_METHODS = arrayOf("encode", "decode", "transform", "digest", "compress", "parse", "scan", "fold")

    private val LOADER_NAMES = arrayOf("PayloadLoader", "DexLoader", "AssetLoader")
    private val BRIDGE_NAMES = arrayOf("NativeBridge", "JniBridge", "NativeCore")
    private val GUARD_NAMES = arrayOf("GuardCheck", "IntegrityCheck", "RuntimeGuard")
    private val REPORTER_NAMES = arrayOf("EventSink", "EventReporter", "TelemetryUploader")
    private val NOISE_NAMES = arrayOf("TelemetryEncoder", "ProfileCodec", "MetricsCodec")

    // Desktop (host jar) trap names: reuse the old runtime class names (freed by the B1-desktop
    // rename) plus plausible guard names, so `harden.jvm.SelfCheck` etc. look like the real thing
    // but are unreferenced decoys. Real runtime names still present (contracts or when
    // obfuscation is off) are passed in avoidNames and filtered out.
    private val DESKTOP_DECOY_NAMES = arrayOf(
        "SelfCheck", "Container", "Enforcer", "EventReporter", "NativeProbe", "JnaProbe", "AesGcm", "Hkdf",
    )
    private val DESKTOP_EXTRA_DECOY_NAMES = arrayOf(
        "AntiDebug", "DeviceBind", "IntegrityProbe", "SignatureCheck", "AgentDetect", "KeyStoreBridge",
    )
    private val RESERVED_DESKTOP_NAMES = setOf(
        "ProprietaryNotice", "BootClassLoader", "KeyMaterial", "T4", "StringVault",
        "PayloadLoader", "DexLoader", "AssetLoader",
        "NativeBridge", "JniBridge", "NativeCore",
        "GuardCheck", "IntegrityCheck", "RuntimeGuard",
        "EventSink", "EventReporter", "TelemetryUploader",
        "TelemetryEncoder", "ProfileCodec", "MetricsCodec",
    )

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    private fun hex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            sb.append(Character.forDigit((b.toInt() ushr 4) and 0xF, 16))
            sb.append(Character.forDigit(b.toInt() and 0xF, 16))
        }
        return sb.toString()
    }

    private fun fakeKey(rnd: Random): String {
        val bytes = ByteArray(32)
        rnd.nextBytes(bytes)
        return Base64.getEncoder().encodeToString(bytes)
    }

    private fun shuffledCopy(rnd: Random, pool: Array<String>): MutableList<String> {
        val list = pool.toMutableList()
        for (i in list.size - 1 downTo 1) {
            val j = rnd.nextInt(i + 1)
            val tmp = list[i]
            list[i] = list[j]
            list[j] = tmp
        }
        return list
    }

    private fun pickUnique(rnd: Random, pool: Array<String>, used: MutableSet<String>): String {
        val start = rnd.nextInt(pool.size)
        for (k in pool.indices) {
            val cand = pool[(start + k) % pool.size]
            if (used.add(cand)) return cand
        }
        while (true) {
            val cand = pool[rnd.nextInt(pool.size)] + Integer.toHexString(rnd.nextInt(0x1000)).padStart(3, '0')
            if (used.add(cand)) return cand
        }
    }

    // V1_5 class files need no StackMapTable, so COMPUTE_MAXS alone is enough: computing frames
    // recursively for long label chains trips ASM's Frame.merge.
    private fun newWriter(): ClassWriter = ClassWriter(ClassWriter.COMPUTE_MAXS)

    private fun addStringField(cw: ClassWriter, access: Int, name: String, value: String) {
        cw.visitField(access, name, "Ljava/lang/String;", null, value).visitEnd()
    }

    private fun addStringGetter(cw: ClassWriter, internal: String, method: String, field: String): Int {
        val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, method, "()Ljava/lang/String;", null, null)
        mv.visitCode()
        mv.visitFieldInsn(Opcodes.GETSTATIC, internal, field, "Ljava/lang/String;")
        mv.visitInsn(Opcodes.ARETURN)
        mv.visitMaxs(0, 0)
        mv.visitEnd()
        return 1
    }

    /** Adds a table-switch method; [cases] per-build makes the decompiled output shape vary. */
    private fun addBulkSwitch(cw: ClassWriter, name: String, cases: Int, mult: Int): Int {
        val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, "(I)I", null, null)
        mv.visitCode()
        val defaultLabel = Label()
        val labels = Array(cases) { Label() }
        mv.visitVarInsn(Opcodes.ILOAD, 0)
        mv.visitTableSwitchInsn(0, cases - 1, defaultLabel, *labels)
        for (i in 0 until cases) {
            mv.visitLabel(labels[i])
            mv.visitLdcInsn(((i * mult + 11) and 0x7FFFFFFF).toLong())
            mv.visitInsn(Opcodes.L2I)
            mv.visitInsn(Opcodes.IRETURN)
        }
        mv.visitLabel(defaultLabel)
        mv.visitInsn(Opcodes.ICONST_M1)
        mv.visitInsn(Opcodes.IRETURN)
        mv.visitMaxs(0, 0)
        mv.visitEnd()
        return 1
    }

    /** Emits every trap class as a .class entry inside [outJar]; deterministic per [seed]. */
    fun generate(
        outJar: File,
        seed: ByteArray,
        holder: String = DEFAULT_HOLDER,
        desktop: Boolean = false,
        avoidNames: Set<String> = emptySet(),
    ): Stats {
        val (stats, entries) = generateEntries(seed, holder, desktop, avoidNames)
        outJar.parentFile?.mkdirs()
        ZipOutputStream(FileOutputStream(outJar)).use { zip ->
            for ((name, bytes) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return stats
    }

    /**
     * Builds the trap classes in memory (entry name -> class bytes). [desktop] switches the
     * layout to the desktop host jar (`harden/jvm/<name>`, container/native mimics); [avoidNames]
     * lists simple class names already present in `harden/jvm` that decoys must not collide with.
     */
    fun generateEntries(
        seed: ByteArray,
        holder: String = DEFAULT_HOLDER,
        desktop: Boolean = false,
        avoidNames: Set<String> = emptySet(),
    ): Pair<Stats, List<Pair<String, ByteArray>>> {
        val domain = if (desktop) "jvm-shell-traps" else "shell-traps"
        val tag = hex(sha256(seed + "$domain/v1".toByteArray())).substring(0, 10)
        val watermark = WATERMARK_PREFIX +
            hex(sha256(seed + "$domain/watermark/v1".toByteArray())).substring(0, 16)
        val rngSeed = sha256(seed + "$domain/rng".toByteArray()).fold(0L) { acc, b -> acc * 31 + b }
        val rnd = Random(rngSeed)
        var classes = 0
        var methods = 0
        var rawBytes = 0
        val entries = ArrayList<Pair<String, ByteArray>>()

        fun add(internal: String, bytes: ByteArray, mCount: Int) {
            entries.add("$internal.class" to bytes)
            classes++
            methods += mCount
            rawBytes += bytes.size
        }

        // 20 fake key/licence decoys with per-build class/method/field names.
        val decoyPool: Array<String> = if (desktop) {
            (DESKTOP_DECOY_NAMES + KEY_DECOY_NAMES + DESKTOP_EXTRA_DECOY_NAMES)
                .distinct()
                .filter { it !in avoidNames && it !in RESERVED_DESKTOP_NAMES }
                .toTypedArray()
        } else {
            KEY_DECOY_NAMES
        }
        val keyNames = shuffledCopy(rnd, decoyPool)
        for (i in 0 until KEY_DECOY_CLASSES) {
            val pkg = if (desktop) "harden/jvm" else PACKAGE_ROOTS[rnd.nextInt(PACKAGE_ROOTS.size)] + tag
            val simple = keyNames[i]
            val (bytes, mCount) = decoyClass("$pkg/$simple", i, rnd, watermark)
            add("$pkg/$simple", bytes, mCount)
        }

        // 4 mimics of the real bootstrap runtime (loader / JNI bridge / guard / reporter).
        for (kind in 0 until 4) {
            val pkg = if (desktop) "harden/jvm" else PACKAGE_ROOTS[rnd.nextInt(PACKAGE_ROOTS.size)] + tag
            val simple = when (kind) {
                0 -> LOADER_NAMES[rnd.nextInt(LOADER_NAMES.size)]
                1 -> BRIDGE_NAMES[rnd.nextInt(BRIDGE_NAMES.size)]
                2 -> GUARD_NAMES[rnd.nextInt(GUARD_NAMES.size)]
                else -> REPORTER_NAMES[rnd.nextInt(REPORTER_NAMES.size)]
            }
            val internal = "$pkg/$simple"
            val (bytes, mCount) = when (kind) {
                0 -> loaderMimic(internal, 0, rnd, watermark, desktop)
                1 -> bridgeMimic(internal, 1, rnd, watermark, desktop)
                2 -> guardMimic(internal, 2, rnd, watermark)
                else -> reporterMimic(internal, 3, rnd, watermark)
            }
            add(internal, bytes, mCount)
        }

        // Proprietary notice class (stable path for visibility + tests).
        val noticeInternal = if (desktop) {
            "harden/jvm/ProprietaryNotice"
        } else {
            "harden/android/d$tag/ProprietaryNotice"
        }
        val (noticeBytes, noticeMethods) = noticeClass(noticeInternal, holder, watermark)
        add(noticeInternal, noticeBytes, noticeMethods)

        // Noise class with a plausible name and per-build switch sizes.
        val noiseInternal = if (desktop) {
            "harden/jvm/" + NOISE_NAMES[rnd.nextInt(NOISE_NAMES.size)]
        } else {
            "harden/analytics/t$tag/${NOISE_NAMES[rnd.nextInt(NOISE_NAMES.size)]}"
        }
        val (noiseBytes, noiseMethods) = noiseClass(noiseInternal, watermark, rnd)
        add(noiseInternal, noiseBytes, noiseMethods)

        return Stats(classes, methods, rawBytes, tag, watermark) to entries
    }

    /**
     * Proprietary-notice class: copyright + no-reverse-engineering statement and the per-build
     * watermark as public constants, so decompiled output shows them immediately and a single
     * copied string identifies the build it leaked from. Never referenced by the runtime.
     */
    private fun noticeClass(internal: String, holder: String, watermark: String): Pair<ByteArray, Int> {
        val cw = newWriter()
        cw.visit(Opcodes.V1_5, Opcodes.ACC_PUBLIC or Opcodes.ACC_FINAL, internal, null, "java/lang/Object", null)
        cw.visitSource("ProprietaryNotice.java", null)
        val fields = listOf(
            "COPYRIGHT" to copyrightLine(holder),
            "NOTICE" to noticeText(holder),
            "WATERMARK" to watermark,
            "NOTICE_MARKER" to NOTICE_MARKER,
        )
        for ((name, value) in fields) {
            addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, name, value)
        }
        var methods = 0
        for ((name, field) in listOf("copyright" to "COPYRIGHT", "notice" to "NOTICE", "watermark" to "WATERMARK")) {
            methods += addStringGetter(cw, internal, name, field)
        }
        // all(): NOTICE + "\nBuild watermark: " + WATERMARK, so one string carries both.
        run {
            val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "all", "()Ljava/lang/String;", null, null)
            mv.visitCode()
            mv.visitFieldInsn(Opcodes.GETSTATIC, internal, "NOTICE", "Ljava/lang/String;")
            mv.visitLdcInsn("\nBuild watermark: ")
            mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "concat", "(Ljava/lang/String;)Ljava/lang/String;", false)
            mv.visitFieldInsn(Opcodes.GETSTATIC, internal, "WATERMARK", "Ljava/lang/String;")
            mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "concat", "(Ljava/lang/String;)Ljava/lang/String;", false)
            mv.visitInsn(Opcodes.ARETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
            methods++
        }
        cw.visitEnd()
        return cw.toByteArray() to methods
    }

    /** Decoy key/licence-like class: per-build names/constants, harmless logic, own bulk switch. */
    private fun decoyClass(internal: String, index: Int, rnd: Random, watermark: String): Pair<ByteArray, Int> {
        val cw = newWriter()
        cw.visit(Opcodes.V1_5, Opcodes.ACC_PUBLIC or Opcodes.ACC_FINAL, internal, null, "java/lang/Object", null)
        val usedFields = HashSet<String>()
        val usedMethods = HashSet<String>()
        val fMaster = pickUnique(rnd, MASTER_FIELDS, usedFields)
        val fVerify = pickUnique(rnd, VERIFY_FIELDS, usedFields)
        val fSecret = pickUnique(rnd, SECRET_FIELDS, usedFields)
        val fWatermark = pickUnique(rnd, WATERMARK_FIELDS, usedFields)
        val fMarker = pickUnique(rnd, MARKER_FIELDS, usedFields)
        addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, fMaster, fakeKey(rnd))
        addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, fVerify, fakeKey(rnd))
        addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, fSecret, fakeKey(rnd))
        addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, fWatermark, watermark)
        addStringField(cw, Opcodes.ACC_PRIVATE or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, fMarker, "$MARKER-$index")

        var methods = 0
        // master getter -> the planted (wrong) fake key
        methods += addStringGetter(cw, internal, pickUnique(rnd, MASTER_METHODS, usedMethods), fMaster)
        // verifyKey getter
        methods += addStringGetter(cw, internal, pickUnique(rnd, VERIFY_METHODS, usedMethods), fVerify)
        // open(long): byte[] - fake "decrypt": 32-byte buffer mixed with (seed ^ salt) + index
        run {
            val mv = cw.visitMethod(
                Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC,
                pickUnique(rnd, OPEN_METHODS, usedMethods), "(J)[B", null, null,
            )
            mv.visitCode()
            val salt = rnd.nextLong()
            val loop = Label()
            val end = Label()
            mv.visitIntInsn(Opcodes.BIPUSH, 32)
            mv.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_BYTE)
            mv.visitVarInsn(Opcodes.ASTORE, 2) // slots 0..1 hold the long seed
            mv.visitInsn(Opcodes.ICONST_0)
            mv.visitVarInsn(Opcodes.ISTORE, 3)
            mv.visitLabel(loop)
            mv.visitVarInsn(Opcodes.ILOAD, 3)
            mv.visitIntInsn(Opcodes.BIPUSH, 32)
            mv.visitJumpInsn(Opcodes.IF_ICMPGE, end)
            mv.visitVarInsn(Opcodes.ALOAD, 2)
            mv.visitVarInsn(Opcodes.ILOAD, 3)
            mv.visitVarInsn(Opcodes.LLOAD, 0)
            mv.visitLdcInsn(salt)
            mv.visitInsn(Opcodes.LXOR)
            mv.visitInsn(Opcodes.L2I)
            mv.visitVarInsn(Opcodes.ILOAD, 3)
            mv.visitInsn(Opcodes.IADD)
            mv.visitInsn(Opcodes.I2B)
            mv.visitInsn(Opcodes.BASTORE)
            mv.visitIincInsn(3, 1)
            mv.visitJumpInsn(Opcodes.GOTO, loop)
            mv.visitLabel(end)
            mv.visitVarInsn(Opcodes.ALOAD, 2)
            mv.visitInsn(Opcodes.ARETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
            methods++
        }
        // check(String): Z - looks like a licence check
        run {
            val mv = cw.visitMethod(
                Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC,
                pickUnique(rnd, CHECK_METHODS, usedMethods), "(Ljava/lang/String;)Z", null, null,
            )
            mv.visitCode()
            val bad = Label()
            mv.visitVarInsn(Opcodes.ALOAD, 0)
            mv.visitJumpInsn(Opcodes.IFNULL, bad)
            mv.visitVarInsn(Opcodes.ALOAD, 0)
            mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "length", "()I", false)
            mv.visitIntInsn(Opcodes.BIPUSH, 44)
            mv.visitJumpInsn(Opcodes.IF_ICMPNE, bad)
            mv.visitInsn(Opcodes.ICONST_1)
            mv.visitInsn(Opcodes.IRETURN)
            mv.visitLabel(bad)
            mv.visitInsn(Opcodes.ICONST_0)
            mv.visitInsn(Opcodes.IRETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
            methods++
        }
        // A few tiny numeric decoys so the class does not look obviously empty.
        for (k in 0 until 2) {
            val name = pickUnique(rnd, MIX_METHODS, usedMethods)
            val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, "(I)I", null, null)
            mv.visitCode()
            mv.visitVarInsn(Opcodes.ILOAD, 0)
            mv.visitInsn(Opcodes.I2L)
            mv.visitLdcInsn(rnd.nextInt(0xFFFF).toLong())
            mv.visitInsn(Opcodes.LXOR)
            mv.visitInsn(Opcodes.L2I)
            mv.visitInsn(Opcodes.IRETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
            methods++
        }
        // Per-build bulk switch so the noise is spread across every decoy.
        methods += addBulkSwitch(
            cw,
            pickUnique(rnd, BULK_METHODS, usedMethods),
            BULK_MIN + rnd.nextInt(BULK_VAR),
            37 + rnd.nextInt(200),
        )
        cw.visitEnd()
        return cw.toByteArray() to methods
    }

    /** Mimics the real payload loader: payload path, container magic, fake key and decode loop. */
    private fun loaderMimic(
        internal: String,
        index: Int,
        rnd: Random,
        watermark: String,
        desktop: Boolean = false,
    ): Pair<ByteArray, Int> {
        val cw = newWriter()
        cw.visit(Opcodes.V1_5, Opcodes.ACC_PUBLIC or Opcodes.ACC_FINAL, internal, null, "java/lang/Object", null)
        addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "MAGIC", "LMBHARD1")
        addStringField(
            cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "PAYLOAD",
            if (desktop) "harden/container.bin" else "assets/harden/payload.bin",
        )
        addStringField(
            cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "ENTRY",
            if (desktop) "lumbra-harden/v1/c/" else "lumbra-harden/v1/d/0",
        )
        addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "MASTER", fakeKey(rnd))
        addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "WATERMARK", watermark)
        addStringField(cw, Opcodes.ACC_PRIVATE or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "DECOY_MARKER", "$MARKER-r$index")
        val used = HashSet<String>()
        var methods = 0

        // open(String): byte[] -> fake "decrypt" mixing path hash with a random constant.
        run {
            val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "open", "(Ljava/lang/String;)[B", null, null)
            mv.visitCode()
            val loop = Label()
            val end = Label()
            mv.visitIntInsn(Opcodes.BIPUSH, 32)
            mv.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_BYTE)
            mv.visitVarInsn(Opcodes.ASTORE, 1)
            mv.visitInsn(Opcodes.ICONST_0)
            mv.visitVarInsn(Opcodes.ISTORE, 2)
            mv.visitLabel(loop)
            mv.visitVarInsn(Opcodes.ILOAD, 2)
            mv.visitIntInsn(Opcodes.BIPUSH, 32)
            mv.visitJumpInsn(Opcodes.IF_ICMPGE, end)
            mv.visitVarInsn(Opcodes.ALOAD, 1)
            mv.visitVarInsn(Opcodes.ILOAD, 2)
            mv.visitVarInsn(Opcodes.ALOAD, 0)
            mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "hashCode", "()I", false)
            mv.visitVarInsn(Opcodes.ILOAD, 2)
            mv.visitInsn(Opcodes.IADD)
            mv.visitLdcInsn(rnd.nextInt(0x7FFFFFFF))
            mv.visitInsn(Opcodes.IXOR)
            mv.visitInsn(Opcodes.I2B)
            mv.visitInsn(Opcodes.BASTORE)
            mv.visitIincInsn(2, 1)
            mv.visitJumpInsn(Opcodes.GOTO, loop)
            mv.visitLabel(end)
            mv.visitVarInsn(Opcodes.ALOAD, 1)
            mv.visitInsn(Opcodes.ARETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
            methods++
        }
        // decode(byte[], int): byte[] -> in-place byte mixing loop.
        run {
            val mv = cw.visitMethod(Opcodes.ACC_PRIVATE or Opcodes.ACC_STATIC, "decode", "([BI)[B", null, null)
            mv.visitCode()
            val loop = Label()
            val end = Label()
            mv.visitVarInsn(Opcodes.ILOAD, 1)
            mv.visitVarInsn(Opcodes.ISTORE, 2)
            mv.visitLabel(loop)
            mv.visitVarInsn(Opcodes.ILOAD, 2)
            mv.visitVarInsn(Opcodes.ALOAD, 0)
            mv.visitInsn(Opcodes.ARRAYLENGTH)
            mv.visitJumpInsn(Opcodes.IF_ICMPGE, end)
            mv.visitVarInsn(Opcodes.ALOAD, 0)
            mv.visitVarInsn(Opcodes.ILOAD, 2)
            mv.visitVarInsn(Opcodes.ALOAD, 0)
            mv.visitVarInsn(Opcodes.ILOAD, 2)
            mv.visitInsn(Opcodes.BALOAD)
            mv.visitVarInsn(Opcodes.ILOAD, 2)
            mv.visitInsn(Opcodes.IXOR)
            mv.visitInsn(Opcodes.I2B)
            mv.visitInsn(Opcodes.BASTORE)
            mv.visitIincInsn(2, 1)
            mv.visitJumpInsn(Opcodes.GOTO, loop)
            mv.visitLabel(end)
            mv.visitVarInsn(Opcodes.ALOAD, 0)
            mv.visitInsn(Opcodes.ARETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
            methods++
        }
        methods += addBulkSwitch(
            cw, pickUnique(rnd, BULK_METHODS, used), BULK_MIN + rnd.nextInt(BULK_VAR), 41 + rnd.nextInt(200),
        )
        cw.visitEnd()
        return cw.toByteArray() to methods
    }

    /** Mimics the real T4 JNI wrapper: native declarations, loadLibrary, wrapper method. */
    private fun bridgeMimic(
        internal: String,
        index: Int,
        rnd: Random,
        watermark: String,
        desktop: Boolean = false,
    ): Pair<ByteArray, Int> {
        val cw = newWriter()
        cw.visit(Opcodes.V1_5, Opcodes.ACC_PUBLIC or Opcodes.ACC_FINAL, internal, null, "java/lang/Object", null)
        addStringField(
            cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "LIB",
            if (desktop) "harden_t4" else "harden",
        )
        if (desktop) {
            addStringField(
                cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "RESOURCE",
                "harden/jvm/native/windows-x64/harden_t4.dll",
            )
        }
        addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "WATERMARK", watermark)
        addStringField(cw, Opcodes.ACC_PRIVATE or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "DECOY_MARKER", "$MARKER-r$index")
        val used = HashSet<String>()
        var methods = 0

        // static { System.loadLibrary("harden"); } (desktop mimic: harden_t4)
        run {
            val mv = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null)
            mv.visitCode()
            mv.visitLdcInsn(if (desktop) "harden_t4" else "harden")
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "loadLibrary", "(Ljava/lang/String;)V", false)
            mv.visitInsn(Opcodes.RETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
        }
        if (desktop) {
            // Same native method names/signatures as the real harden.jvm.T4.
            cw.visitMethod(
                Opcodes.ACC_PRIVATE or Opcodes.ACC_STATIC or Opcodes.ACC_NATIVE,
                "open", "(Ljava/lang/String;Ljava/lang/String;[B[B)[B", null, null,
            ).visitEnd()
            cw.visitMethod(
                Opcodes.ACC_PRIVATE or Opcodes.ACC_STATIC or Opcodes.ACC_NATIVE,
                "probe", "()[Ljava/lang/String;", null, null,
            ).visitEnd()
            run {
                val mv = cw.visitMethod(
                    Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "openContainer",
                    "(Ljava/lang/String;Ljava/lang/String;[B[B)[B", null, null,
                )
                mv.visitCode()
                mv.visitVarInsn(Opcodes.ALOAD, 0)
                mv.visitVarInsn(Opcodes.ALOAD, 1)
                mv.visitVarInsn(Opcodes.ALOAD, 2)
                mv.visitVarInsn(Opcodes.ALOAD, 3)
                mv.visitMethodInsn(
                    Opcodes.INVOKESTATIC, internal, "open", "(Ljava/lang/String;Ljava/lang/String;[B[B)[B", false,
                )
                mv.visitInsn(Opcodes.ARETURN)
                mv.visitMaxs(0, 0)
                mv.visitEnd()
                methods++
            }
        } else {
            // native byte[] decrypt(int, byte[], byte[])
            cw.visitMethod(
                Opcodes.ACC_PRIVATE or Opcodes.ACC_STATIC or Opcodes.ACC_NATIVE,
                "decrypt", "(I[B[B)[B", null, null,
            ).visitEnd()
            cw.visitMethod(
                Opcodes.ACC_PRIVATE or Opcodes.ACC_STATIC or Opcodes.ACC_NATIVE,
                "openStrings", "([B[B)[B", null, null,
            ).visitEnd()
            // static byte[] openDex(int, byte[], byte[]) -> decrypt(...)
            run {
                val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "openDex", "(I[B[B)[B", null, null)
                mv.visitCode()
                mv.visitVarInsn(Opcodes.ILOAD, 0)
                mv.visitVarInsn(Opcodes.ALOAD, 1)
                mv.visitVarInsn(Opcodes.ALOAD, 2)
                mv.visitMethodInsn(Opcodes.INVOKESTATIC, internal, "decrypt", "(I[B[B)[B", false)
                mv.visitInsn(Opcodes.ARETURN)
                mv.visitMaxs(0, 0)
                mv.visitEnd()
                methods++
            }
        }
        methods += addBulkSwitch(
            cw, pickUnique(rnd, BULK_METHODS, used), BULK_MIN + rnd.nextInt(BULK_VAR), 53 + rnd.nextInt(200),
        )
        cw.visitEnd()
        return cw.toByteArray() to methods
    }

    /** Mimics the runtime guard: maps tokens, tracer check, event-log name. */
    private fun guardMimic(internal: String, index: Int, rnd: Random, watermark: String): Pair<ByteArray, Int> {
        val cw = newWriter()
        cw.visit(Opcodes.V1_5, Opcodes.ACC_PUBLIC or Opcodes.ACC_FINAL, internal, null, "java/lang/Object", null)
        addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "MAPS", "/proc/self/maps")
        addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "EVENT_LOG", "harden-events.log")
        addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "WATERMARK", watermark)
        addStringField(cw, Opcodes.ACC_PRIVATE or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "DECOY_MARKER", "$MARKER-r$index")
        val used = HashSet<String>()
        var methods = 0

        // scan(String maps): String -> first matching token or null
        run {
            val tokens = arrayOf("frida", "gadget", "lsposed", "xposed")
            val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "scan", "(Ljava/lang/String;)Ljava/lang/String;", null, null)
            mv.visitCode()
            val clean = Label()
            mv.visitVarInsn(Opcodes.ALOAD, 0)
            mv.visitJumpInsn(Opcodes.IFNULL, clean)
            for (token in tokens) {
                val miss = Label()
                mv.visitVarInsn(Opcodes.ALOAD, 0)
                mv.visitLdcInsn(token)
                mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "contains", "(Ljava/lang/CharSequence;)Z", false)
                mv.visitJumpInsn(Opcodes.IFEQ, miss)
                mv.visitLdcInsn(token)
                mv.visitInsn(Opcodes.ARETURN)
                mv.visitLabel(miss)
            }
            mv.visitLabel(clean)
            mv.visitInsn(Opcodes.ACONST_NULL)
            mv.visitInsn(Opcodes.ARETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
            methods++
        }
        // traced(int pid): Z
        run {
            val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "traced", "(I)Z", null, null)
            mv.visitCode()
            val no = Label()
            mv.visitVarInsn(Opcodes.ILOAD, 0)
            mv.visitJumpInsn(Opcodes.IFLE, no)
            mv.visitInsn(Opcodes.ICONST_1)
            mv.visitInsn(Opcodes.IRETURN)
            mv.visitLabel(no)
            mv.visitInsn(Opcodes.ICONST_0)
            mv.visitInsn(Opcodes.IRETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
            methods++
        }
        methods += addBulkSwitch(
            cw, pickUnique(rnd, BULK_METHODS, used), BULK_MIN + rnd.nextInt(BULK_VAR), 67 + rnd.nextInt(200),
        )
        cw.visitEnd()
        return cw.toByteArray() to methods
    }

    /** Mimics the event reporter: reserved `.invalid` URL, JSON builder, key-mix loop. */
    private fun reporterMimic(internal: String, index: Int, rnd: Random, watermark: String): Pair<ByteArray, Int> {
        val cw = newWriter()
        cw.visit(Opcodes.V1_5, Opcodes.ACC_PUBLIC or Opcodes.ACC_FINAL, internal, null, "java/lang/Object", null)
        addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "ENDPOINT", "https://example.invalid/harden/event")
        addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "LOG_NAME", "harden-events.log")
        addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "HEADER", "X-Harden-Signature")
        addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "WATERMARK", watermark)
        addStringField(cw, Opcodes.ACC_PRIVATE or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "DECOY_MARKER", "$MARKER-r$index")
        val used = HashSet<String>()
        var methods = 0

        // build(String signal, String device): String -> {"signal":"...","device":"..."}
        run {
            val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "build", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", null, null)
            mv.visitCode()
            mv.visitLdcInsn("{\"signal\":\"")
            mv.visitVarInsn(Opcodes.ALOAD, 0)
            mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "concat", "(Ljava/lang/String;)Ljava/lang/String;", false)
            mv.visitLdcInsn("\",\"device\":\"")
            mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "concat", "(Ljava/lang/String;)Ljava/lang/String;", false)
            mv.visitVarInsn(Opcodes.ALOAD, 1)
            mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "concat", "(Ljava/lang/String;)Ljava/lang/String;", false)
            mv.visitLdcInsn("\"}")
            mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "concat", "(Ljava/lang/String;)Ljava/lang/String;", false)
            mv.visitInsn(Opcodes.ARETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
            methods++
        }
        // mac(int a, int b): int -> key-mix loop
        run {
            val mv = cw.visitMethod(Opcodes.ACC_PRIVATE or Opcodes.ACC_STATIC, "mac", "(II)I", null, null)
            mv.visitCode()
            val loop = Label()
            val end = Label()
            mv.visitVarInsn(Opcodes.ILOAD, 0)
            mv.visitVarInsn(Opcodes.ISTORE, 2)
            mv.visitInsn(Opcodes.ICONST_0)
            mv.visitVarInsn(Opcodes.ISTORE, 3)
            mv.visitLabel(loop)
            mv.visitVarInsn(Opcodes.ILOAD, 3)
            mv.visitIntInsn(Opcodes.BIPUSH, 16)
            mv.visitJumpInsn(Opcodes.IF_ICMPGE, end)
            mv.visitVarInsn(Opcodes.ILOAD, 2)
            mv.visitVarInsn(Opcodes.ILOAD, 1)
            mv.visitInsn(Opcodes.IXOR)
            mv.visitVarInsn(Opcodes.ILOAD, 3)
            mv.visitInsn(Opcodes.IADD)
            mv.visitLdcInsn(rnd.nextInt(0x7FFF) + 1)
            mv.visitInsn(Opcodes.IMUL)
            mv.visitVarInsn(Opcodes.ISTORE, 2)
            mv.visitIincInsn(3, 1)
            mv.visitJumpInsn(Opcodes.GOTO, loop)
            mv.visitLabel(end)
            mv.visitVarInsn(Opcodes.ILOAD, 2)
            mv.visitInsn(Opcodes.IRETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
            methods++
        }
        methods += addBulkSwitch(
            cw, pickUnique(rnd, BULK_METHODS, used), BULK_MIN + rnd.nextInt(BULK_VAR), 73 + rnd.nextInt(200),
        )
        cw.visitEnd()
        return cw.toByteArray() to methods
    }

    private fun noiseClass(internal: String, watermark: String, rnd: Random): Pair<ByteArray, Int> {
        val cw = newWriter()
        cw.visit(Opcodes.V1_5, Opcodes.ACC_PUBLIC or Opcodes.ACC_FINAL, internal, null, "java/lang/Object", null)
        addStringField(cw, Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL, "WATERMARK", watermark)
        val used = HashSet<String>()
        var methods = 0
        val depth = 420 + rnd.nextInt(260)

        // (II)I: per-build-length distinct-operand checks over two reused local slots. jadx turns
        // this into hundreds/thousands of lines of sequential early-return ifs.
        run {
            val name = pickUnique(rnd, NOISE_METHODS, used)
            val mv = cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, "(II)I", null, null)
            mv.visitCode()
            mv.visitInsn(Opcodes.ICONST_0)
            mv.visitVarInsn(Opcodes.ISTORE, 3)
            val labels = Array(depth) { Label() }
            for (i in 0 until depth) {
                mv.visitVarInsn(Opcodes.ILOAD, 0)
                mv.visitLdcInsn(i and 0xFF)
                mv.visitInsn(Opcodes.IXOR)
                mv.visitVarInsn(Opcodes.ISTORE, 2)
                mv.visitVarInsn(Opcodes.ILOAD, 2)
                mv.visitVarInsn(Opcodes.ILOAD, 1)
                mv.visitJumpInsn(Opcodes.IF_ICMPEQ, labels[i])
                mv.visitLdcInsn(i and 1)
                mv.visitVarInsn(Opcodes.ISTORE, 3)
            }
            for (i in depth - 1 downTo 0) {
                mv.visitLabel(labels[i])
            }
            mv.visitVarInsn(Opcodes.ILOAD, 3)
            mv.visitInsn(Opcodes.IRETURN)
            mv.visitMaxs(0, 0)
            mv.visitEnd()
            methods++
        }

        // Two table switches with per-build case counts.
        for (k in 0 until 2) {
            val name = pickUnique(rnd, NOISE_METHODS, used)
            methods += addBulkSwitch(
                cw, name, NOISE_SWITCH_MIN + rnd.nextInt(NOISE_SWITCH_VAR), 37 + rnd.nextInt(300),
            )
        }

        cw.visitEnd()
        return cw.toByteArray() to methods
    }
}
