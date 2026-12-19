package harden.core

import java.io.File

/**
 * Thin wrappers around the Android SDK build-tools the Android hardener needs:
 * D8 (runtime + generated KeyMaterial -> bootstrap classes.dex), zipalign and apksigner.
 * Tools are located from an explicit directory or ANDROID_HOME / ANDROID_SDK_ROOT; nothing is
 * downloaded and no machine-wide configuration is written.
 */
object AndroidTools {
    class Sdk(val buildTools: File, val platformJar: File) {
        val d8Jar: File get() = File(buildTools, "lib/d8.jar")
        val apksignerJar: File get() = File(buildTools, "lib/apksigner.jar")
        val zipalign: File
            get() = listOf("zipalign.exe", "zipalign").map { File(buildTools, it) }.firstOrNull { it.isFile }
                ?: throw IllegalStateException("zipalign not found in $buildTools")
    }

    fun locate(
        buildToolsDir: File? = null,
        platformJar: File? = null,
        sdkRoot: File? = null,
    ): Sdk {
        val sdk = sdkRoot
            ?: System.getenv("ANDROID_HOME")?.let { File(it) }
            ?: System.getenv("ANDROID_SDK_ROOT")?.let { File(it) }
            ?: throw IllegalStateException("Android SDK not found: pass --android-sdk or set ANDROID_HOME")

        val bt = buildToolsDir ?: run {
            val dirs = File(sdk, "build-tools").listFiles { f -> f.isDirectory && File(f, "lib/d8.jar").isFile }
                ?.sortedByDescending { parseVersion(it.name) }
            dirs?.firstOrNull() ?: throw IllegalStateException("no build-tools with lib/d8.jar under ${sdk}/build-tools")
        }
        require(File(bt, "lib/d8.jar").isFile) { "d8.jar not found in $bt/lib" }
        val pj = platformJar ?: run {
            val dirs = File(sdk, "platforms").listFiles { f -> f.isDirectory && File(f, "android.jar").isFile }
                ?.sortedByDescending { parseVersion(it.name) }
            dirs?.firstOrNull()?.let { File(it, "android.jar") }
                ?: throw IllegalStateException("no platforms/*/android.jar under ${sdk}/platforms")
        }
        require(pj.isFile) { "android.jar not found: $pj" }
        return Sdk(bt, pj)
    }

    private fun parseVersion(name: String): Long = Regex("(\\d+)(?:\\.(\\d+))?(?:\\.(\\d+))?")
        .find(name)?.groupValues?.drop(1)?.let { v ->
            val n = v.map { it.toLongOrNull() ?: 0L }
            val major = n[0].coerceIn(0, 99)
            val minor = n[1].coerceIn(0, 99)
            major * 10000 + minor * 100 + n.getOrElse(2) { 0 }
        } ?: 0L

    private fun javaBinary(): String =
        File(System.getProperty("java.home"), "bin/java" + (if (File.separatorChar == '\\') ".exe" else "")).absolutePath

    private fun run(cmd: List<String>, workDir: File? = null): String {
        val pb = ProcessBuilder(cmd).redirectErrorStream(true)
        if (workDir != null) pb.directory(workDir)
        val p = pb.start()
        val out = p.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
        val code = p.waitFor()
        if (code != 0) {
            throw IllegalStateException("command failed ($code): ${cmd.joinToString(" ")}\n$out")
        }
        return out
    }

    /** Runs D8 over the given inputs and returns the hex of the produced classes.dex bytes. */
    fun dex(inputs: List<File>, outDir: File, minApi: Int, sdk: Sdk): ByteArray {
        outDir.deleteRecursively()
        outDir.mkdirs()
        val cmd = mutableListOf(
            javaBinary(), "-cp", sdk.d8Jar.absolutePath, "com.android.tools.r8.D8",
            "--release", "--min-api", minApi.toString(), "--lib", sdk.platformJar.absolutePath,
            "--output", outDir.absolutePath,
        )
        cmd += inputs.map { it.absolutePath }
        run(cmd)
        val dex = File(outDir, "classes.dex")
        require(dex.isFile) { "D8 produced no classes.dex" }
        return dex.readBytes()
    }

    fun zipalign(sdk: Sdk, input: File, output: File) {
        output.parentFile?.mkdirs()
        run(listOf(sdk.zipalign.absolutePath, "-f", "-p", "4", input.absolutePath, output.absolutePath))
    }

    fun sign(
        sdk: Sdk,
        input: File,
        output: File,
        keystore: File,
        keyAlias: String,
        storePassword: String,
        keyPassword: String,
    ) {
        output.parentFile?.mkdirs()
        val cmd = mutableListOf(
            javaBinary(), "-jar", sdk.apksignerJar.absolutePath, "sign",
            "--v2-signing-enabled", "true",
            "--v3-signing-enabled", "true",
            "--ks", keystore.absolutePath,
            "--ks-key-alias", keyAlias,
            "--ks-pass", "pass:$storePassword",
            "--key-pass", "pass:$keyPassword",
            "--out", output.absolutePath,
            input.absolutePath,
        )
        run(cmd)
    }
}
