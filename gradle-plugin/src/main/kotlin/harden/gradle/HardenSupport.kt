package harden.gradle

import harden.core.JvmImageHardenConfig
import harden.core.JvmImageHardenResult
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import java.time.Instant

/** Small helpers shared by the plugin tasks (parity with the CLI option handling). */
internal object HardenSupport {
    fun normalizePatterns(values: List<String>): List<String> =
        values.flatMap { it.split(',') }.map { it.trim() }.filter { it.isNotEmpty() }

    fun parseHexBytes(raw: String, expectedSize: Int): ByteArray {
        val clean = raw.trim().removePrefix("0x").replace(":", "").replace(" ", "")
        require(clean.length == expectedSize * 2 && clean.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) {
            "expected $expectedSize hex bytes, got: $raw"
        }
        return ByteArray(expectedSize) { i -> clean.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }

    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    fun certSha256FromKeystore(ks: File, alias: String, storePass: String): ByteArray {
        val store = KeyStore.getInstance(ks, storePass.toCharArray())
        val cert = store.getCertificate(alias) ?: error("keystore alias not found: $alias")
        return MessageDigest.getInstance("SHA-256").digest(cert.encoded)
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

    /** Release metadata JSON archived outside the shipped package; never contains secrets. */
    fun writeBuildInfo(file: File, r: JvmImageHardenResult, config: JvmImageHardenConfig) {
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
}
