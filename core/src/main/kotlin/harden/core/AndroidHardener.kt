package harden.core

import org.objectweb.asm.Opcodes
import java.io.File
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

/**
 * Android hardening (A2 "dex container", v2):
 *
 *  - every original classes*.dex is packed into one blob and AES-GCM encrypted into
 *    assets/harden/payload.bin (one container entry "@dex/<n>" per dex);
 *  - the APK's dex is replaced by one bootstrap classes.dex built with D8 from the Android
 *    runtime jar + a per-build generated harden.android.KeyMaterial (master + route preference);
 *  - AndroidManifest.xml gets android:appComponentFactory pointed at
 *    harden.android.HardenAppComponentFactory;
 *  - libharden.so (memfd JNI bridge, built from harden/native/android/harden.c with the NDK) is
 *    added under lib/<abi>/ for every ABI the input APK already ships;
 *  - old META-INF signature files are dropped; the caller (or AndroidTools.sign) re-signs.
 *
 * At runtime the factory never needs to write plaintext dex to disk: route B1 loads them from
 * direct ByteBuffers via InMemoryDexClassLoader (API 29+), route B2 loads them from anonymous
 * memfds via /proc/self/fd/<fd> (libharden.so). The v1 file route ("disk") remains only as a
 * last-resort fallback. See runtime-android HardenAppComponentFactory for the route chain.
 */
data class AndroidHardenConfig(
    val sdk: AndroidTools.Sdk,
    val factoryClass: String = "harden.android.HardenAppComponentFactory",
    val minApi: Int = 28,
    val workDir: File,
    /** "auto" | "b1" | "b2" | "disk": preferred loader route baked into the generated KeyMaterial. */
    val route: String = "auto",
    /**
     * SHA-256 of the APK signing certificate (DER). When set it is baked into the generated
     * KeyMaterial and compared at runtime against the APK Signing Block (v3/v2); null = no pin.
     */
    val signingCertSha256: ByteArray? = null,
    /**
     * Release policy: when true (or when the installed APK is not debuggable, API 29+), a runtime
     * signal is written to the app-private event log, optionally POSTed to [reportUrl], and the
     * process is killed before any app class runs.
     */
    val enforce: Boolean = false,
    /** Optional HTTP(S) endpoint that receives a JSON event before the process exits. */
    val reportUrl: String? = null,
    /** Optional shared secret used to HMAC-sign report POSTs (X-Harden-Signature); empty = unsigned. */
    val reportSecret: String? = null,
    /** T2: rewrite dex `const-string` literals to StringVault.get(id) (default on). */
    val encryptStrings: Boolean = true,
    /** T3 explicit methods to virtualise: "internal/ClassName#methodName" (dot or slash className). */
    val vmMethods: List<String> = emptyList(),
    /** T3 auto-select eligible tiny static methods (bounded by [vmMax], filtered by [vmInclude]). */
    val vmAuto: Boolean = false,
    /** Class-name prefixes eligible for T3 auto-selection (empty = all classes except harden.*). */
    val vmInclude: List<String> = emptyList(),
    /** Upper bound on virtualised methods (T3 roadmap: 5-15). */
    val vmMax: Int = 15,
    /**
     * ABIs whose native libraries live in split APKs that will be installed alongside this base
     * (from `--split-apk`). Only consulted when the base APK itself carries no `lib/` entries:
     * those splits bring their own patched libharden.so, so the base must not duplicate it.
     */
    val splitCoveredAbis: Set<String> = emptySet(),
    /**
     * A5 shell traps: add unreferenced decoy/noise classes to the bootstrap dex so static
     * analysis of the shell (jadx) is slow, error-prone and misleading (see [ShellTraps]).
     */
    val shellTraps: Boolean = true,
    /**
     * A5 notice: copyright holder written into the proprietary-notice class that shell traps add
     * to the bootstrap dex (a truthful copyright / no-reverse-engineering statement plus the
     * per-build watermark). Only used when [shellTraps] is true.
     */
    val copyrightHolder: String = ShellTraps.DEFAULT_HOLDER,
    /**
     * B1: rename the non-contract bootstrap runtime classes/methods/fields to short per-build
     * names before D8 ([BootstrapRemap]); contract names (manifest factory, JNI classes,
     * StringVault.get, Vm.invoke, KeyMaterial) are kept.
     */
    val obfuscateRuntime: Boolean = true,
) {
    init {
        require(route in setOf("auto", "b1", "b2", "disk")) { "route must be auto|b1|b2|disk: $route" }
        require(copyrightHolder.isNotBlank()) { "copyrightHolder must not be blank" }
    }
}

data class AndroidHardenResult(
    val originalDexCount: Int,
    val payloadBytes: Int,
    val bootstrapDexBytes: Int,
    val dexNames: List<String>,
    val nativeAbis: List<String> = emptyList(),
    val encryptedStrings: Int = 0,
    val skippedStrings: Int = 0,
    val virtualizedMethods: Int = 0,
    val vmPrograms: Int = 0,
    /** A5: shell-trap decoy/noise classes embedded in the bootstrap dex (0 when disabled). */
    val shellTrapClasses: Int = 0,
    val shellTrapMethods: Int = 0,
    val shellTrapBytes: Int = 0,
    /** A5: per-build watermark (`LUMBRA-WM-<16 hex>`) repeated in every trap class; empty when disabled. */
    val shellTrapWatermark: String = "",
    /** B1: number of bootstrap runtime classes renamed to opaque per-build names (0 when disabled). */
    val runtimeObfuscatedClasses: Int = 0,
    /**
     * Per-build 32-byte master key (also patched into libharden.so). Kept on the result so split
     * APKs can be given a libharden.so carrying the same master; never print or log this value.
     */
    val masterKey: ByteArray = ByteArray(0),
)

object AndroidHardener {
    private val SIGNATURE_ENTRY = Regex("^META-INF/([^/]+\\.(SF|RSA|DSA|EC)|SIG-[^/]+)$", RegexOption.IGNORE_CASE)
    private val DEX_ENTRY = Regex("^classes(\\d*)\\.dex$")
    private val LIB_ENTRY = Regex("^lib/([^/]+)/.+$")
    private const val HARDEN_SO_NAME = "libharden.so"
    const val PAYLOAD_ENTRY = "assets/harden/payload.bin"

    private class Item(val name: String, val method: Int, val time: Long, val bytes: ByteArray)

    fun harden(inputApk: File, outputApk: File, config: AndroidHardenConfig): AndroidHardenResult {
        val items = ArrayList<Item>()
        ZipFile(inputApk).use { zip ->
            for (e in zip.entries()) {
                if (e.isDirectory) continue
                items.add(Item(e.name, e.method, e.time, zip.getInputStream(e).use { it.readBytes() }))
            }
        }
        val dexItems = items.filter { DEX_ENTRY.matches(it.name) }
            .sortedBy { it.name.removePrefix("classes").removeSuffix(".dex").toIntOrNull() ?: 1 }
        check(dexItems.isNotEmpty()) { "APK has no classes*.dex entries" }
        check(dexItems.size <= 256) { "too many dex files: ${dexItems.size}" }
        val manifestItem = items.firstOrNull { it.name == "AndroidManifest.xml" }
            ?: error("APK has no AndroidManifest.xml")

        // 1) Optionally T2-transform every dex (const-string -> StringVault.get), then encrypt all
        //    dex as individual container entries (@dex/0 .. @dex/n-1) plus the encrypted "@strings"
        //    table, so the runtime can decrypt + write one dex at a time.
        config.workDir.mkdirs()
        val master = Crypto.randomBytes(32)
        val writer = ContainerWriter(master)
        val strings = StringTable()
        val stringStats = DexStringEncryptor.Stats()
        val vmTable = VmProgramTable()
        val vmSelectors = config.vmMethods.map { it.trim().replace('.', '/').trimStart('L').trimEnd(';') }
            .filter { it.contains('#') }.toSet()
        val vmVirtualizer = if (config.vmAuto || vmSelectors.isNotEmpty()) {
            VmVirtualizer(
                table = vmTable,
                explicit = vmSelectors,
                auto = config.vmAuto,
                includePrefixes = config.vmInclude.map { it.trim().trimEnd('*').trimEnd('.') }.filter { it.isNotEmpty() },
                maxMethods = config.vmMax.coerceIn(0, 64),
            )
        } else {
            null
        }
        dexItems.forEachIndexed { i, item ->
            val body = if (config.encryptStrings || vmVirtualizer != null) {
                DexStringEncryptor.transform(
                    item.bytes, strings, config.minApi, config.workDir.resolve("smali-$i"), stringStats,
                    vmVirtualizer, config.encryptStrings,
                )
            } else {
                item.bytes
            }
            writer.put(
                "@dex/$i", body,
                "lumbra-harden/v1/d/$i", "lumbra-harden/v1/ad/$i",
            )
        }
        if (strings.size > 0) {
            writer.putStrings(strings.serialize())
        }
        vmTable.entries().forEachIndexed { i, bytes ->
            writer.put("@vm/$i", bytes, "lumbra-harden/v1/v/$i", "lumbra-harden/v1/av/$i")
        }
        val payload = writer.toByteArray()
        val runtimeJar = config.workDir.resolve("runtime-filtered.jar")
        filterRuntimeJar(runtimeJar)
        var obfuscatedRuntimeClasses = 0
        val bootstrapRuntimeJar = if (config.obfuscateRuntime) {
            val obfuscated = config.workDir.resolve("runtime-obfuscated.jar")
            obfuscatedRuntimeClasses = BootstrapRemap.transform(runtimeJar, obfuscated, master).renamedClasses
            obfuscated
        } else {
            runtimeJar
        }
        val keyMaterialClass = config.workDir.resolve("KeyMaterial.class")
        keyMaterialClass.writeBytes(
            KeyMaterialGenerator.generate(
                "harden.android", master, verifyKey = null,
                classVersion = Opcodes.V1_8, route = config.route,
                signingCertSha256 = config.signingCertSha256,
                enforce = config.enforce,
                reportUrl = config.reportUrl,
                reportSecret = config.reportSecret,
            )
        )
        val trapStats = if (config.shellTraps) {
            val trapJar = config.workDir.resolve("shell-traps.jar")
            val stats = ShellTraps.generate(trapJar, master, config.copyrightHolder)
            stats to trapJar
        } else {
            null
        }
        val bootstrapInputs = ArrayList<File>().apply {
            add(bootstrapRuntimeJar)
            add(keyMaterialClass)
            trapStats?.let { add(it.second) }
        }
        val bootstrapDex = AndroidTools.dex(
            bootstrapInputs,
            config.workDir.resolve("d8out"),
            config.minApi,
            config.sdk,
        )
        require(bootstrapDex.isNotEmpty()) { "empty bootstrap dex" }

        // 3) Manifest: repoint android:appComponentFactory at our factory.
        val patchedManifest = AxmlPatcher.setApplicationComponentFactory(manifestItem.bytes, config.factoryClass)

        // 4) Rebuild the APK.
        outputApk.parentFile?.mkdirs()
        // ABIs the input already ships native code for; libharden.so is added for exactly those.
        // An APK with no native libs gets all supported ABIs: T4 (native key/decrypt core) lives in
        // libharden.so and is required to decrypt the payload on every route. When split APKs are
        // installed alongside, ABIs covered by those splits are skipped here so libharden.so is
        // not duplicated across base and ABI split (split APKs cannot ship a duplicate native lib).
        val apkAbis = baseNativeAbis(
            items.mapNotNull { LIB_ENTRY.find(it.name)?.groupValues?.get(1) },
            config.splitCoveredAbis,
        )
        // Keep the packaging convention of the app's own native libs (extractNativeLibs=false
        // needs STORED; a legacy APK that stores its libs compressed gets ours compressed too).
        val libMethod = if (items.any { LIB_ENTRY.matches(it.name) && it.method == ZipEntry.STORED }) {
            ZipEntry.STORED
        } else {
            ZipEntry.DEFLATED
        }
        val written = LinkedHashSet<String>()
        val nativeAbis = ArrayList<String>()
        ZipOutputStream(outputApk.outputStream().buffered()).use { zip ->
            for (it in items) {
                if (DEX_ENTRY.matches(it.name)) continue
                if (SIGNATURE_ENTRY.matches(it.name)) continue
                if (it.name == PAYLOAD_ENTRY) continue
                if (LIB_ENTRY.matches(it.name) && it.name.endsWith("/$HARDEN_SO_NAME")) continue
                val data = if (it.name == "AndroidManifest.xml") patchedManifest else it.bytes
                writeEntry(zip, it.name, it.method, it.time, data)
                written.add(it.name)
            }
            writeEntry(zip, "classes.dex", ZipEntry.DEFLATED, 0L, bootstrapDex)
            writeEntry(zip, PAYLOAD_ENTRY, ZipEntry.DEFLATED, 0L, payload)
            for (abi in apkAbis) {
                val rawSo = AndroidHardener::class.java.getResourceAsStream("/native/android/$abi/$HARDEN_SO_NAME")
                    ?.use { it.readBytes() } ?: continue
                val so = MasterKeyPatch.patch(rawSo, master, MasterKeyPatch.ANDROID_PLACEHOLDER)
                writeEntry(zip, "lib/$abi/$HARDEN_SO_NAME", libMethod, 0L, so)
                nativeAbis.add(abi)
            }
            written.add("AndroidManifest.xml")
        }
        check(written.contains("AndroidManifest.xml"))

        return AndroidHardenResult(
            originalDexCount = dexItems.size,
            payloadBytes = payload.size,
            bootstrapDexBytes = bootstrapDex.size,
            dexNames = dexItems.map { it.name },
            nativeAbis = nativeAbis,
            encryptedStrings = stringStats.replaced,
            skippedStrings = stringStats.skipped,
            virtualizedMethods = vmTable.size,
            vmPrograms = vmTable.size,
            shellTrapClasses = trapStats?.first?.classes ?: 0,
            shellTrapMethods = trapStats?.first?.methods ?: 0,
            shellTrapBytes = trapStats?.first?.bytes ?: 0,
            shellTrapWatermark = trapStats?.first?.watermark ?: "",
            runtimeObfuscatedClasses = obfuscatedRuntimeClasses,
            masterKey = master,
        )
    }

    /**
     * ABIs that receive libharden.so in the base APK. If the base already ships native libs for
     * some ABIs, those are kept as-is (unless the same ABI is also provided by a split, which
     * would duplicate libharden.so). If the base has no native libs at all, all supported ABIs
     * except those covered by splits are filled in so a standalone base still has T4.
     */
    fun baseNativeAbis(apkLibAbis: Collection<String>, splitCoveredAbis: Set<String>): List<String> {
        val own = apkLibAbis.distinct().sorted()
        if (own.isNotEmpty()) return own.filter { it !in splitCoveredAbis }
        return SUPPORTED_ABIS.filter { it !in splitCoveredAbis }
    }

    val SUPPORTED_ABIS: List<String> = listOf("arm64-v8a", "armeabi-v7a", "x86", "x86_64")

    private fun filterRuntimeJar(dest: File) {
        val raw = AndroidHardener::class.java.getResourceAsStream("/harden/runtime/runtime-android.jar")?.use { it.readBytes() }
            ?: error("runtime-android.jar is missing from the harden-core resources (run via Gradle so processResources ships it)")
        // Copy everything except the placeholder KeyMaterial and any jar metadata D8 does not need.
        ZipInputStream(raw.inputStream()).use { zin ->
            ZipOutputStream(dest.outputStream().buffered()).use { zout ->
                while (true) {
                    val e = zin.nextEntry ?: break
                    if (e.isDirectory) continue
                    if (e.name == "harden/android/KeyMaterial.class") continue
                    if (e.name.startsWith("META-INF/")) continue
                    zout.putNextEntry(ZipEntry(e.name))
                    zin.copyTo(zout)
                    zout.closeEntry()
                }
            }
        }
    }

    private fun writeEntry(zip: ZipOutputStream, name: String, method: Int, time: Long, data: ByteArray) {
        val entry = ZipEntry(name)
        if (time > 0) entry.time = time
        if (method == ZipEntry.STORED) {
            entry.method = ZipEntry.STORED
            entry.size = data.size.toLong()
            entry.compressedSize = data.size.toLong()
            val crc = CRC32()
            crc.update(data)
            entry.crc = crc.value
        } else {
            entry.method = ZipEntry.DEFLATED
        }
        zip.putNextEntry(entry)
        zip.write(data)
        zip.closeEntry()
    }
}
