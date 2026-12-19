package harden.core

import java.io.File
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * Split-APK support for App Bundles: config splits (e.g. split_config.arm64_v8a.apk) carry the
 * native libraries of an install set, so the runtime's libharden.so must be added to every split
 * that contains `lib/<abi>/`. The base APK is hardened by [AndroidHardener] (payload, bootstrap
 * dex, manifest factory); this helper only augments a split and drops its old signature so the
 * caller can zipalign + sign it with the same key as the base APK.
 */
object SplitApkHardener {
    private val SIGNATURE_ENTRY = Regex("^META-INF/([^/]+\\.(SF|RSA|DSA|EC)|SIG-[^/]+)$", RegexOption.IGNORE_CASE)
    private val LIB_ENTRY = Regex("^lib/([^/]+)/.+$")
    private const val HARDEN_SO_NAME = "libharden.so"

    data class Result(val abis: List<String>, val rewritten: Boolean)

    /** ABIs that actually ship at least one `.so` under `lib/<abi>/` in [apk]. */
    fun nativeAbis(apk: File): Set<String> {
        if (!apk.isFile) return emptySet()
        val abis = LinkedHashSet<String>()
        ZipFile(apk).use { zip ->
            for (e in zip.entries()) {
                if (e.isDirectory || !e.name.endsWith(".so")) continue
                val abi = LIB_ENTRY.find(e.name)?.groupValues?.get(1) ?: continue
                abis.add(abi)
            }
        }
        return abis
    }

    fun hardenSplit(
        inputApk: File,
        outputApk: File,
        sdk: AndroidTools.Sdk? = null,
        /** Same 32-byte master as the base APK (see AndroidHardenResult.masterKey); random if null. */
        masterKey: ByteArray = Crypto.randomBytes(32),
    ): Result {
        require(inputApk.isFile) { "split APK not found: $inputApk" }
        require(masterKey.size == 32) { "master key must be 32 bytes" }
        val items = ArrayList<Triple<String, Int, ByteArray>>()
        val times = HashMap<String, Long>()
        ZipFile(inputApk).use { zip ->
            for (e in zip.entries()) {
                if (e.isDirectory) continue
                items.add(Triple(e.name, e.method, zip.getInputStream(e).use { it.readBytes() }))
                times[e.name] = e.time
            }
        }
        // Only ABIs that actually have native libraries in this split get libharden.so.
        val abis = items.mapNotNull { LIB_ENTRY.find(it.first)?.groupValues?.get(1) }
            .filter { abi -> items.any { it.first.startsWith("lib/$abi/") && it.first.endsWith(".so") } }
            .distinct().sorted()
        outputApk.parentFile?.mkdirs()
        ZipOutputStream(outputApk.outputStream().buffered()).use { zip ->
            for ((name, method, bytes) in items) {
                if (SIGNATURE_ENTRY.matches(name)) continue
                if (LIB_ENTRY.matches(name) && name.endsWith("/$HARDEN_SO_NAME")) continue
                writeEntry(zip, name, method, times[name] ?: 0L, bytes)
            }
            for (abi in abis) {
                val rawSo = AndroidHardener::class.java.getResourceAsStream("/native/android/$abi/$HARDEN_SO_NAME")
                    ?.use { it.readBytes() } ?: continue
                // T4: the split's libharden.so must carry the same patched master as the base APK.
                val so = MasterKeyPatch.patch(rawSo, masterKey, MasterKeyPatch.ANDROID_PLACEHOLDER)
                // Match the packaging convention of the split's own libs (STORED for extractNativeLibs=false).
                val stored = items.any { LIB_ENTRY.matches(it.first) && it.second == ZipEntry.STORED }
                writeEntry(zip, "lib/$abi/$HARDEN_SO_NAME", if (stored) ZipEntry.STORED else ZipEntry.DEFLATED, 0L, so)
            }
        }
        return Result(abis, abis.isNotEmpty())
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
