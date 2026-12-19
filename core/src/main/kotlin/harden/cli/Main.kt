package harden.cli

import harden.core.AndroidHardenConfig
import harden.core.AndroidHardener
import harden.core.AndroidTools
import harden.core.AppImageHardener
import harden.core.HardenMapping
import harden.core.JvmHardenConfig
import harden.core.JvmHardener
import harden.core.JvmImageHardenConfig
import harden.core.JvmImageHardenResult
import harden.core.ShellTraps
import harden.core.SplitApkHardener
import harden.core.parsePatterns
import java.io.File
import java.time.Instant
import kotlin.system.exitProcess

private const val USAGE = """lumbra harden — in-house hardening toolkit (desktop JVM + Android)

Usage:
  harden jvm --input <app.jar> --output <app-hardened.jar> --include <glob>[,<glob>...]
             [--exclude <glob>[,<glob>...]] [--no-strings]
             [--vm-auto] [--vm-method <class#method> ...] [--vm-include <prefix>[,<prefix>...]]
             [--vm-max <n>] [--no-vm]
             [--enforce] [--report-url <url>] [--report-secret <secret>] [--event-log <path>]
             [--no-shell-traps] [--copyright-holder <name>] [--no-runtime-obfuscation]
             [--mapping-out <file>]

    Removes every matching class from the jar, encrypts it into harden/container.bin, rewrites
    string literals to the runtime vault (unless --no-strings), injects harden-jvm runtime classes
    and a per-build KeyMaterial, and signs the manifest. Launch the result with
        -Djava.system.class.loader=harden.jvm.BootClassLoader
    (plus -XX:+DisableAttachMechanism to quiet the self-check).
    --enforce turns self-check signals into local event log (+ optional HTTP POST to --report-url)
    followed by an immediate halt (exit code 87); without it signals are report-only (stderr).
    --event-log overrides the log path (absolute, or relative to the platform app-data root).
    B1-desktop runtime obfuscation (default on; --no-runtime-obfuscation disables): every
    non-contract runtime class/method/field is renamed to short per-build names (contracts kept:
    BootClassLoader, KeyMaterial, T4, StringVault) and runtime debug info is stripped; the signed
    manifest also carries runtime class + native library SHA-256 hashes so patching them is
    reported as runtime-class-modified / native integrity failure. A5-desktop shell traps (default
    on; --no-shell-traps disables): 20 decoy classes + 4 runtime mimics (named after the old
    runtime classes, e.g. harden.jvm.SelfCheck), a ProprietaryNotice class (truthful copyright +
    no-reverse-engineering statement, holder from --copyright-holder, default "Lumbra") and a
    per-build watermark LUMBRA-WM-<16 hex> repeated in every trap class.
    T3 (opt-in): --vm-auto selects eligible static methods (int-like/long/float/double and any
    reference/array params and returns; constants, locals, POP/POP2/DUP/DUP2, int arithmetic
    incl. IDIV/IREM and narrowing conversions, long/float/double arithmetic, conversions and
    comparisons, simple branches, TABLESWITCH/LOOKUPSWITCH, GETSTATIC/PUTSTATIC and
    INVOKESTATIC; no instance members, new, array creation/access, try-catch, monitors or
    invokedynamic) within --vm-max (default 15), filtered by --vm-include, or list explicit
    methods with --vm-method class#method; their bytecode is compiled to LMBV programs stored
    encrypted as @vm/<n> in the container and run by harden.jvm.Vm (--no-vm disables T3).

  harden jvm-image --image <app-image-dir> --include <glob>[,<glob>...]
             [--source-image <raw-image-dir>] [--exclude <glob>[,<glob>...]] [--no-strings]
             [--vm-auto] [--vm-method <class#method> ...] [--vm-include <prefix>[,<prefix>...]]
             [--vm-max <n>] [--no-vm]
             [--enforce] [--report-url <url>] [--report-secret <secret>] [--event-log <path>]
             [--no-shell-traps] [--copyright-holder <name>] [--no-runtime-obfuscation]
             [--mapping-out <file>] [--build-info-out <file>]

    In-place hardening of a packaged jpackage/Compose Desktop app image: locates the jar named by
    the launcher cfg's app.mainclass (the host jar), scans EVERY jar under app/, moves all
    matching classes from all of them into ONE shared container inside the host jar, and appends
    -Djava.system.class.loader=harden.jvm.BootClassLoader and -XX:+DisableAttachMechanism to the
    cfg [JavaOptions] block. With --source-image the target dir is wiped and rebuilt from the raw
    createDistributable image first (safe to re-run). Same desktop B1/A5 options as `harden jvm`.
    --mapping-out archives protected class -> source jar attribution; --build-info-out writes a
    release metadata JSON for archiving (both belong outside the shipped package).

  harden retrace --mapping <harden-mapping.txt> [--trace <stacktrace.txt>]

    Annotates Java stack trace frames with the source jar recorded in the harden mapping file
    (reads stdin when --trace is omitted). Class names are not renamed by the container pass.

  harden android --input <app.apk> --output <out.apk> [--split-apk <split.apk> ...]
             [--android-sdk <dir>] [--build-tools <dir>] [--platform-jar <android.jar>]
             [--factory <class>] [--min-api <n>] [--route auto|b1|b2|disk]
             [--cert-sha256 <hex>] [--enforce] [--report-url <url>] [--report-secret <secret>]
             [--no-strings] [--vm-auto] [--vm-method <class#method> ...]
             [--vm-include <prefix>[,<prefix>...]] [--vm-max <n>] [--no-vm]
             [--no-shell-traps] [--copyright-holder <name>] [--no-runtime-obfuscation]
             [--ks <keystore> --ks-alias <alias> --ks-pass <pass> --key-pass <pass>]

    Packs all classes*.dex into an encrypted payload asset, replaces the APK dex with a bootstrap
    dex (runtime + KeyMaterial via D8), points android:appComponentFactory at HardenAppComponentFactory,
    and adds libharden.so per ABI. Loader routes at runtime: b1 = InMemoryDexClassLoader (API 29+),
    b2 = memfd + /proc/self/fd (any API, needs libharden.so), disk = last-resort fallback.
    --route only sets the preferred route (auto = b2 -> b1 -> disk; b1 = b1 -> b2 -> disk).
    With --ks the output is zipaligned and signed by apksigner and the keystore's certificate
    SHA-256 is pinned into the runtime signature check (override with --cert-sha256); without
    --ks the output is unsigned and must be aligned+signed before installing.
    --enforce makes runtime signals (debugger/tracer/maps/signature pin) write the app-private
    harden-events.log, optionally POST to --report-url, and kill the process. Non-debuggable
    (release) APKs enforce automatically even without --enforce (API 29+ reads
    ApplicationInfo.FLAG_DEBUGGABLE; API 28 reads android:debuggable from the binary manifest).
    --report-secret HMAC-signs report POSTs (X-Harden-Signature); env HARDEN_REPORT_SECRET is the
    fallback. T4: the per-build AES-256 master key is patched only into libharden.so (placeholder),
    never carried by Java KeyMaterial; JNI uses dynamic registration (JNI_OnLoad).
    T2: string literals are rewritten to StringVault.get(id) and encrypted in @strings
    (default on; --no-strings disables). T3: --vm-auto selects eligible tiny static methods within
    --vm-max (default 15), filtered by --vm-include, or list explicit ones with --vm-method
    class#method; their bytecode is virtualised into @vm/<n> programs run by harden.android.Vm
    (--no-vm disables). B1 bootstrap obfuscation (default on; --no-runtime-obfuscation disables):
    every non-contract bootstrap runtime class/method/field is renamed to short per-build names
    (contracts kept: manifest factory, JNI T4/AnonFd/NativeProbe, StringVault.get, Vm.invoke,
    KeyMaterial). A5 shell traps (default on; --no-shell-traps disables): 24 unreferenced decoy
    classes (20 fake key/licence classes + 4 loader/JNI-bridge/guard/reporter mimics, per-build
    class/method/field names and fake constants), a ProprietaryNotice class (truthful copyright +
    no-reverse-engineering statement, holder from --copyright-holder, default "Lumbra") and a
    per-build watermark LUMBRA-WM-<16 hex> repeated in every trap class, plus a noise class with
    per-build switch sizes (table switches and a condition chain spread across all decoys ->
    jadx output grows from ~85 KB to >1 MB) are compiled into the bootstrap dex; the app never
    loads them and ART accepts them (dex stays valid; descriptor/checksum tampering is rejected
    by ART). Split APKs: pass each split as
    --split-apk <split.apk>; it is written next to the input as <split>.hardened.apk with
    libharden.so for its ABI(s), re-signed with --ks.
    AAB input is rejected: convert with bundletool to a universal APK or split APKs.
"""

private fun parseOptions(args: List<String>): Pair<Map<String, String>, Set<String>> {
    val opts = LinkedHashMap<String, String>()
    val flags = LinkedHashSet<String>()
    var i = 0
    while (i < args.size) {
        val a = args[i]
        require(a.startsWith("--")) { "unexpected argument: $a" }
        val key = a.removePrefix("--")
        if (key in setOf("no-strings", "enforce", "help", "vm-auto", "no-vm", "no-shell-traps", "no-runtime-obfuscation")) {
            // Flags are shared across subcommands (jvm/jvm-image/android/retrace); unused ones are ignored.
            flags.add(key); i++; continue
        }
        require(i + 1 < args.size) { "missing value for $a" }
        // Repeatable options collect values under the same key joined by '\n'.
        if (key == "split-apk" || key == "vm-method") {
            val prev = opts[key]
            opts[key] = if (prev.isNullOrEmpty()) args[i + 1] else prev + "\n" + args[i + 1]
            i += 2
            continue
        }
        opts[key] = args[i + 1]
        i += 2
    }
    return opts to flags
}

private fun reportSecret(opts: Map<String, String>): String? =
    (opts["report-secret"] ?: System.getenv("HARDEN_REPORT_SECRET"))?.takeIf { it.isNotEmpty() }

private fun required(opts: Map<String, String>, key: String): String =
    opts[key] ?: error("missing required option --$key")

private fun parseHexBytes(raw: String, expectedSize: Int): ByteArray {
    val clean = raw.trim().removePrefix("0x").replace(":", "").replace(" ", "")
    require(clean.length == expectedSize * 2 && clean.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) {
        "expected $expectedSize hex bytes, got: $raw"
    }
    return ByteArray(expectedSize) { i -> clean.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
}

private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

private fun certSha256FromKeystore(ks: File, alias: String, storePass: String): ByteArray {
    val store = java.security.KeyStore.getInstance(ks, storePass.toCharArray())
    val cert = store.getCertificate(alias) ?: error("keystore alias not found: $alias")
    return java.security.MessageDigest.getInstance("SHA-256").digest(cert.encoded)
}

fun main(argv: Array<String>) {
    try {
        if (argv.isEmpty() || argv[0] == "--help" || argv[0] == "help") {
            println(USAGE)
            return
        }
        val sub = argv[0]
        val (opts, flags) = parseOptions(argv.drop(1))
        when (sub) {
            "jvm" -> runJvm(opts, flags)
            "jvm-image" -> runJvmImage(opts, flags)
            "android" -> runAndroid(opts, flags)
            "retrace" -> runRetrace(opts)
            else -> error("unknown command: $sub (expected jvm | jvm-image | android | retrace)")
        }
    } catch (e: Exception) {
        System.err.println("harden: ${e.message}")
        e.printStackTrace()
        exitProcess(1)
    }
}

private fun runJvm(opts: Map<String, String>, flags: Set<String>) {
    val input = File(required(opts, "input"))
    val output = File(required(opts, "output"))
    val config = JvmHardenConfig(
        includes = parsePatterns(required(opts, "include")),
        excludes = parsePatterns(opts["exclude"]),
        encryptStrings = "no-strings" !in flags,
        enforce = "enforce" in flags,
        reportUrl = opts["report-url"],
        reportSecret = reportSecret(opts),
        eventLog = opts["event-log"],
        obfuscateRuntime = "no-runtime-obfuscation" !in flags,
        shellTraps = "no-shell-traps" !in flags,
        copyrightHolder = opts["copyright-holder"] ?: ShellTraps.DEFAULT_HOLDER,
        vmAuto = "vm-auto" in flags && "no-vm" !in flags,
        vmMethods = if ("no-vm" !in flags) {
            opts["vm-method"]?.split('\n')?.filter { it.isNotBlank() }.orEmpty()
        } else {
            emptyList()
        },
        vmInclude = parsePatterns(opts["vm-include"]),
        vmMax = opts["vm-max"]?.toIntOrNull() ?: 15,
    )
    val r = JvmHardener.harden(input, output, config)
    opts["mapping-out"]?.let { path ->
        HardenMapping.writeMapping(File(path), r.protectedOrigins)
    }
    println("harden jvm: ok")
    println("  protected classes : ${r.protectedClasses}")
    println("  encrypted strings : ${r.encryptedStrings} (skipped ${r.skippedStrings} over-long literals)")
    println("  vm methods        : ${r.virtualizedMethods} (programs ${r.vmPrograms})")
    println("  container entries : ${r.containerBytes}")
    println("  runtime obfuscation: ${if (r.runtimeObfuscatedClasses > 0) "${r.runtimeObfuscatedClasses} classes renamed" else "(off)"}")
    println("  shell traps       : ${r.shellTrapClasses} classes / ${r.shellTrapMethods} methods / ${r.shellTrapBytes} class bytes")
    if (r.shellTrapWatermark.isNotEmpty()) {
        println("  shell trap notice : ${r.shellTrapWatermark} (proprietary notice, holder ${config.copyrightHolder})")
    }
    println("  enforcement       : ${enforcementLabel(config.enforce, config.reportUrl)}")
    println("  output            : ${output.absolutePath} (${r.outputBytes} bytes)")
    println("  launch with       : -Djava.system.class.loader=harden.jvm.BootClassLoader")
}

private fun jsonString(value: String): String = buildString {
    append('"')
    for (c in value) {
        when (c) {
            '"' -> append("\\\"")
            '\\' -> append("\\\\")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> if (c < ' ') append("\\u%04x".format(c.code)) else append(c)
        }
    }
    append('"')
}

private fun writeBuildInfo(file: File, r: JvmImageHardenResult, config: JvmImageHardenConfig) {
    file.parentFile?.mkdirs()
    val changed = r.harden.jars.filter { it.rewritten }
    val sb = StringBuilder()
    sb.append("{\n")
    sb.append("  \"format\": 1,\n")
    sb.append("  \"kind\": \"desktop-jvm-image\",\n")
    sb.append("  \"created\": ${jsonString(Instant.now().toString())},\n")
    sb.append("  \"mainJar\": ${jsonString(r.mainJar.name)},\n")
    sb.append("  \"jarsTotal\": ${r.harden.jars.size},\n")
    sb.append("  \"jarsHardened\": ${changed.size},\n")
    sb.append("  \"protectedClasses\": ${r.harden.protectedClasses},\n")
    sb.append("  \"encryptedStrings\": ${r.harden.encryptedStrings},\n")
    sb.append("  \"skippedStrings\": ${r.harden.skippedStrings},\n")
    sb.append("  \"virtualizedMethods\": ${r.harden.virtualizedMethods},\n")
    sb.append("  \"vmPrograms\": ${r.harden.vmPrograms},\n")
    sb.append("  \"enforce\": ${config.enforce},\n")
    sb.append("  \"runtimeObfuscatedClasses\": ${r.harden.runtimeObfuscatedClasses},\n")
    sb.append("  \"shellTrapClasses\": ${r.harden.shellTrapClasses},\n")
    sb.append("  \"shellTrapWatermark\": ${jsonString(r.harden.shellTrapWatermark)},\n")
    sb.append("  \"reportUrl\": ${jsonString(config.reportUrl ?: "")},\n")
    sb.append("  \"reportSecretConfigured\": ${!config.reportSecret.isNullOrEmpty()},\n")
    sb.append("  \"eventLog\": ${jsonString(config.eventLog ?: "")},\n")
    sb.append("  \"manifestSha256\": ${jsonString(r.harden.manifestSha256)},\n")
    sb.append("  \"options\": [")
    sb.append(r.addedOptions.joinToString(", ") { jsonString(it) })
    sb.append("]\n")
    sb.append("}\n")
    file.writeText(sb.toString(), Charsets.UTF_8)
}

private fun runRetrace(opts: Map<String, String>) {
    val mappingFile = File(required(opts, "mapping"))
    val origins = HardenMapping.parse(mappingFile.readText(Charsets.UTF_8))
    val trace = opts["trace"]?.let { File(it).readText(Charsets.UTF_8) } ?: System.`in`.reader().readText()
    print(HardenMapping.annotateTrace(trace, origins))
    if (!trace.endsWith("\n")) println()
}

private fun enforcementLabel(enforce: Boolean, reportUrl: String?): String =
    if (enforce) {
        "on (local log + ${reportUrl?.takeIf { it.isNotBlank() } ?: "no remote"} + exit 87 on signal)"
    } else {
        "off (report-only)"
    }

private fun runJvmImage(opts: Map<String, String>, flags: Set<String>) {
    val imageDir = File(required(opts, "image"))
    val sourceDir = opts["source-image"]?.let { File(it) }
    val config = JvmImageHardenConfig(
        includes = parsePatterns(required(opts, "include")),
        excludes = parsePatterns(opts["exclude"]),
        encryptStrings = "no-strings" !in flags,
        enforce = "enforce" in flags,
        reportUrl = opts["report-url"],
        reportSecret = reportSecret(opts),
        eventLog = opts["event-log"],
        obfuscateRuntime = "no-runtime-obfuscation" !in flags,
        shellTraps = "no-shell-traps" !in flags,
        copyrightHolder = opts["copyright-holder"] ?: ShellTraps.DEFAULT_HOLDER,
        vmAuto = "vm-auto" in flags && "no-vm" !in flags,
        vmMethods = if ("no-vm" !in flags) {
            opts["vm-method"]?.split('\n')?.filter { it.isNotBlank() }.orEmpty()
        } else {
            emptyList()
        },
        vmInclude = parsePatterns(opts["vm-include"]),
        vmMax = opts["vm-max"]?.toIntOrNull() ?: 15,
    )
    val r = AppImageHardener.harden(imageDir, config, sourceImageDir = sourceDir)
    opts["mapping-out"]?.let { path ->
        HardenMapping.writeMapping(File(path), r.harden.protectedOrigins)
    }
    opts["build-info-out"]?.let { path ->
        writeBuildInfo(File(path), r, config)
    }
    val changed = r.harden.jars.filter { it.rewritten }
    println("harden jvm-image: ok")
    println("  app dir           : ${r.appDir.absolutePath}")
    println("  main jar          : ${r.mainJar.name}")
    println("  jars hardened     : ${changed.size} / ${r.harden.jars.size}")
    for (j in changed) {
        println("  - ${j.jar.name} : ${j.protectedClasses} classes")
    }
    println("  protected classes : ${r.harden.protectedClasses}")
    println("  encrypted strings : ${r.harden.encryptedStrings} (skipped ${r.harden.skippedStrings} over-long literals)")
    println("  vm methods        : ${r.harden.virtualizedMethods} (programs ${r.harden.vmPrograms})")
    println("  runtime obfuscation: ${if (r.harden.runtimeObfuscatedClasses > 0) "${r.harden.runtimeObfuscatedClasses} classes renamed" else "(off)"}")
    println("  shell traps       : ${r.harden.shellTrapClasses} classes / ${r.harden.shellTrapMethods} methods / ${r.harden.shellTrapBytes} class bytes")
    if (r.harden.shellTrapWatermark.isNotEmpty()) {
        println("  shell trap notice : ${r.harden.shellTrapWatermark} (proprietary notice, holder ${config.copyrightHolder})")
    }
    println("  enforcement       : ${enforcementLabel(config.enforce, config.reportUrl)}")
    println("  launcher cfg      : ${r.configFile.name}")
    println("  options added     : ${r.addedOptions.joinToString(" | ").ifEmpty { "(already present)" }}")
    println("  launch with       : -Djava.system.class.loader=harden.jvm.BootClassLoader -XX:+DisableAttachMechanism (written to cfg)")
}

private fun runAndroid(opts: Map<String, String>, flags: Set<String>) {
    val input = File(required(opts, "input"))
    require(!input.name.endsWith(".aab")) {
        "Android App Bundles (.aab) cannot be hardened directly: build a universal APK with " +
            "bundletool (build-apks --mode=universal) or pass the base APK with --split-apk for each split APK"
    }
    val output = File(required(opts, "output"))
    val sdkRoot = opts["android-sdk"]?.let { File(it) }
    val sdk = AndroidTools.locate(
        buildToolsDir = opts["build-tools"]?.let { File(it) },
        platformJar = opts["platform-jar"]?.let { File(it) },
        sdkRoot = sdkRoot,
    )
    val workDir = File(opts["work-dir"] ?: (output.parentFile ?: File(".")).resolve("harden-work-${System.nanoTime()}").absolutePath)
    val ks = opts["ks"]?.let { File(it) }
    val certSha256 = when {
        opts["cert-sha256"] != null -> parseHexBytes(opts.getValue("cert-sha256"), 32)
        ks != null -> certSha256FromKeystore(ks, required(opts, "ks-alias"), required(opts, "ks-pass"))
        else -> null
    }
    val unsigned = if (ks != null) File(workDir, "unsigned.apk") else output
    val splits = opts["split-apk"]?.split('\n')?.filter { it.isNotBlank() }.orEmpty()
    // Only when this run will actually harden the splits (--ks present) do they cover their
    // ABIs' libharden.so; otherwise the base must keep libharden.so for standalone use.
    val splitCoveredAbis = if (ks != null) {
        splits.flatMap { SplitApkHardener.nativeAbis(File(it)) }.toSet()
    } else {
        emptySet()
    }
    val result = AndroidHardener.harden(
        input, unsigned,
        AndroidHardenConfig(
            sdk = sdk,
            factoryClass = opts["factory"] ?: "harden.android.HardenAppComponentFactory",
            minApi = opts["min-api"]?.toIntOrNull() ?: 28,
            workDir = workDir,
            route = opts["route"] ?: "auto",
            signingCertSha256 = certSha256,
            enforce = "enforce" in flags,
            reportUrl = opts["report-url"],
            reportSecret = reportSecret(opts),
            encryptStrings = "no-strings" !in flags,
            vmMethods = opts["vm-method"]?.split('\n')?.filter { it.isNotBlank() }.orEmpty(),
            vmAuto = "vm-auto" in flags && "no-vm" !in flags,
            vmInclude = parsePatterns(opts["vm-include"]),
            vmMax = opts["vm-max"]?.toIntOrNull() ?: 15,
            splitCoveredAbis = splitCoveredAbis,
            shellTraps = "no-shell-traps" !in flags,
            copyrightHolder = opts["copyright-holder"] ?: ShellTraps.DEFAULT_HOLDER,
            obfuscateRuntime = "no-runtime-obfuscation" !in flags,
        ),
    )
    println("harden android: payload written (route preference: ${opts["route"] ?: "auto"})")
    println("  original dex moved: ${result.originalDexCount} (${result.dexNames.joinToString(", ")})")
    println("  encrypted strings : ${result.encryptedStrings} (skipped ${result.skippedStrings} over-long literals)")
    println("  vm methods        : ${result.virtualizedMethods} (programs ${result.vmPrograms})")
    println("  payload bytes     : ${result.payloadBytes}")
    println("  bootstrap dex     : ${result.bootstrapDexBytes} bytes (shell traps: ${result.shellTrapClasses} classes / ${result.shellTrapMethods} methods / ${result.shellTrapBytes} class bytes)")
    if (result.shellTrapWatermark.isNotEmpty()) {
        println("  shell trap notice : ${result.shellTrapWatermark} (proprietary notice, holder ${opts["copyright-holder"] ?: ShellTraps.DEFAULT_HOLDER})")
    }
    println("  runtime obfuscation: ${if (result.runtimeObfuscatedClasses > 0) "${result.runtimeObfuscatedClasses} classes renamed" else "(off)"}")
    println("  libharden.so abis : ${result.nativeAbis.joinToString(", ").ifEmpty { "(none: no lib/ entries or resources missing)" }}")
    println("  signing cert pin  : ${certSha256?.let { hex(it) } ?: "(none)"}")
    println("  enforcement       : ${enforcementLabel("enforce" in flags, opts["report-url"])}")
    if (ks != null) {
        val aligned = File(workDir, "aligned.apk")
        AndroidTools.zipalign(sdk, unsigned, aligned)
        AndroidTools.sign(
            sdk, aligned, output, ks,
            keyAlias = required(opts, "ks-alias"),
            storePassword = required(opts, "ks-pass"),
            keyPassword = opts["key-pass"] ?: required(opts, "ks-pass"),
        )
        println("  signed output     : ${output.absolutePath}")
    } else {
        println("  unsigned output   : ${output.absolutePath}")
        println("  next              : zipalign -p 4 <in> <aligned> && apksigner sign --ks ... --out final.apk <aligned>")
    }
    if (splits.isNotEmpty()) {
        if (ks == null) {
            println("  split apks        : WARNING: --split-apk given without --ks; splits left untouched (re-sign yourself)")
        } else {
            require(splits.size <= 32) { "too many --split-apk entries" }
            for ((i, splitPath) in splits.withIndex()) {
                val splitIn = File(splitPath)
                val splitOut = File(splitPath.removeSuffix(".apk") + ".hardened.apk")
                val added = SplitApkHardener.hardenSplit(splitIn, splitOut, sdk, result.masterKey)
                println("  split ${splitIn.name} : libharden.so added for ${added.abis.joinToString(", ").ifEmpty { "(no lib/ abi; copied)" }} -> ${splitOut.name}")
                val aligned = File(workDir, "split-$i-aligned.apk")
                AndroidTools.zipalign(sdk, splitOut, aligned)
                AndroidTools.sign(
                    sdk, aligned, splitOut, ks,
                    keyAlias = required(opts, "ks-alias"),
                    storePassword = required(opts, "ks-pass"),
                    keyPassword = opts["key-pass"] ?: required(opts, "ks-pass"),
                )
            }
        }
    }
}
