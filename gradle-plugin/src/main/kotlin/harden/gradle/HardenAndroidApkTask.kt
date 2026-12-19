package harden.gradle

import harden.core.AndroidHardenConfig
import harden.core.AndroidHardener
import harden.core.AndroidTools
import harden.core.SplitApkHardener
import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.io.File

/**
 * Hardens an Android APK: all classes*.dex move into `assets/harden/payload.bin`, a bootstrap dex
 * (runtime + KeyMaterial + shell traps) replaces them, `appComponentFactory` is redirected, and
 * `libharden.so` is added per ABI. Optional signing produces a zipaligned + v2/v3-signed APK with
 * the signing certificate pinned into the runtime check. Optional split APKs are hardened and
 * re-signed next to their inputs as `<name>.hardened.apk` (requires signing).
 */
abstract class HardenAndroidApkTask : DefaultTask() {
    @get:Optional
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val inputApk: RegularFileProperty

    @get:OutputFile
    abstract val outputApk: RegularFileProperty

    // Split outputs are written next to each input as <name>.hardened.apk; the plugin also
    // declares them as task outputs via `outputs.files(...)`.
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val splitApks: ConfigurableFileCollection

    @get:Internal
    abstract val androidSdk: DirectoryProperty

    @get:Internal
    abstract val buildToolsDir: DirectoryProperty

    @get:Internal
    abstract val platformJar: RegularFileProperty

    @get:Internal
    abstract val workDir: DirectoryProperty

    @get:Input
    abstract val factoryClass: Property<String>

    @get:Input
    abstract val minApi: Property<Int>

    @get:Input
    abstract val route: Property<String>

    @get:Optional
    @get:Input
    abstract val certSha256: Property<String>

    @get:Optional
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val keystoreFile: RegularFileProperty

    @get:Optional
    @get:Input
    abstract val keyAlias: Property<String>

    @get:Internal
    abstract val storePassword: Property<String>

    @get:Internal
    abstract val keyPassword: Property<String>

    @get:Input
    abstract val enforce: Property<Boolean>

    @get:Optional
    @get:Input
    abstract val reportUrl: Property<String>

    @get:Optional
    @get:Input
    abstract val reportSecret: Property<String>

    @get:Input
    abstract val encryptStrings: Property<Boolean>

    @get:Input
    abstract val vmAuto: Property<Boolean>

    @get:Input
    abstract val vmMethods: ListProperty<String>

    @get:Input
    abstract val vmInclude: ListProperty<String>

    @get:Input
    abstract val vmMax: Property<Int>

    @get:Input
    abstract val shellTraps: Property<Boolean>

    @get:Input
    abstract val copyrightHolder: Property<String>

    @get:Input
    abstract val obfuscateRuntime: Property<Boolean>

    @TaskAction
    fun harden() {
        val input = inputApk.get().asFile
        require(input.isFile) { "input APK not found: $input" }
        require(!input.name.endsWith(".aab")) {
            "Android App Bundles (.aab) cannot be hardened directly: build a universal APK " +
                "(bundletool build-apks --mode=universal) or pass the base APK plus splits"
        }
        val output = outputApk.get().asFile
        val sdk = AndroidTools.locate(
            buildToolsDir = buildToolsDir.orNull?.asFile,
            platformJar = platformJar.orNull?.asFile,
            sdkRoot = androidSdk.orNull?.asFile,
        )
        val scratch = workDir.orNull?.asFile
            ?: File(output.parentFile ?: File("."), "harden-work-${System.nanoTime()}")
        scratch.deleteRecursively()
        scratch.mkdirs()

        val splits = splitApks.files.filter { it.isFile }.sortedBy { it.absolutePath }
        val ks = keystoreFile.orNull?.asFile
        val alias = keyAlias.orNull?.takeIf { it.isNotBlank() }
        val storePass = storePassword.orNull?.takeIf { it.isNotEmpty() }
        val keyPass = keyPassword.orNull?.takeIf { it.isNotEmpty() } ?: storePass
        if (ks != null) {
            require(alias != null && storePass != null) {
                "harden.android: keyAlias and storePassword are required when keystoreFile is set"
            }
        }
        val certPin = when {
            certSha256.isPresent && certSha256.get().isNotBlank() ->
                HardenSupport.parseHexBytes(certSha256.get(), 32)
            ks != null -> HardenSupport.certSha256FromKeystore(ks, alias!!, storePass!!)
            else -> null
        }
        val unsigned = if (ks != null) File(scratch, "unsigned.apk") else output
        val splitCoveredAbis = if (ks != null) {
            splits.flatMap { SplitApkHardener.nativeAbis(it) }.toSet()
        } else {
            emptySet()
        }
        val result = AndroidHardener.harden(
            input,
            unsigned,
            AndroidHardenConfig(
                sdk = sdk,
                factoryClass = factoryClass.get(),
                minApi = minApi.get(),
                workDir = scratch,
                route = route.get(),
                signingCertSha256 = certPin,
                enforce = enforce.get(),
                reportUrl = reportUrl.orNull?.takeIf { it.isNotBlank() },
                reportSecret = reportSecret.orNull?.takeIf { it.isNotBlank() },
                encryptStrings = encryptStrings.get(),
                vmMethods = vmMethods.get().flatMap { it.split('\n') }.map { it.trim() }.filter { it.isNotEmpty() },
                vmAuto = vmAuto.get(),
                vmInclude = HardenSupport.normalizePatterns(vmInclude.get()),
                vmMax = vmMax.get(),
                splitCoveredAbis = splitCoveredAbis,
                shellTraps = shellTraps.get(),
                copyrightHolder = copyrightHolder.get(),
                obfuscateRuntime = obfuscateRuntime.get(),
            ),
        )

        logger.lifecycle("harden android: payload written (route preference: ${route.get()})")
        logger.lifecycle("  original dex moved: ${result.originalDexCount} (${result.dexNames.joinToString(", ")})")
        logger.lifecycle("  encrypted strings : ${result.encryptedStrings} (skipped ${result.skippedStrings} over-long literals)")
        logger.lifecycle("  vm methods        : ${result.virtualizedMethods} (programs ${result.vmPrograms})")
        logger.lifecycle("  payload bytes     : ${result.payloadBytes}")
        logger.lifecycle(
            "  bootstrap dex     : ${result.bootstrapDexBytes} bytes " +
                "(shell traps: ${result.shellTrapClasses} classes / ${result.shellTrapMethods} methods / ${result.shellTrapBytes} class bytes)"
        )
        if (result.shellTrapWatermark.isNotEmpty()) {
            logger.lifecycle("  shell trap notice : ${result.shellTrapWatermark} (proprietary notice)")
        }
        logger.lifecycle(
            "  runtime obfuscation: " +
                if (result.runtimeObfuscatedClasses > 0) "${result.runtimeObfuscatedClasses} classes renamed" else "(off)"
        )
        logger.lifecycle("  libharden.so abis : ${result.nativeAbis.joinToString(", ").ifEmpty { "(none: no lib/ entries or resources missing)" }}")
        logger.lifecycle("  signing cert pin  : ${certPin?.let { HardenSupport.hex(it) } ?: "(none)"}")

        if (ks != null) {
            val aligned = File(scratch, "aligned.apk")
            AndroidTools.zipalign(sdk, unsigned, aligned)
            AndroidTools.sign(sdk, aligned, output, ks, alias!!, storePass!!, keyPass!!)
            logger.lifecycle("  signed output     : ${output.absolutePath}")
        } else {
            logger.lifecycle("  unsigned output   : ${output.absolutePath}")
            logger.lifecycle("  next              : zipalign -p 4 <in> <aligned> && apksigner sign --ks ... --out final.apk <aligned>")
        }

        if (splits.isNotEmpty()) {
            if (ks == null) {
                logger.warn("  split apks        : splitApks given without keystoreFile; splits left untouched (re-sign yourself)")
            } else {
                require(splits.size <= 32) { "too many splitApks entries (max 32)" }
                for ((i, splitIn) in splits.withIndex()) {
                    val splitOut = File(splitIn.path.removeSuffix(".apk") + ".hardened.apk")
                    val added = SplitApkHardener.hardenSplit(splitIn, splitOut, sdk, result.masterKey)
                    logger.lifecycle(
                        "  split ${splitIn.name} : libharden.so added for " +
                            "${added.abis.joinToString(", ").ifEmpty { "(no lib/ abi; copied)" }} -> ${splitOut.name}"
                    )
                    val aligned = File(scratch, "split-$i-aligned.apk")
                    AndroidTools.zipalign(sdk, splitOut, aligned)
                    AndroidTools.sign(sdk, aligned, splitOut, ks, alias!!, storePass!!, keyPass!!)
                }
            }
        }
    }
}
