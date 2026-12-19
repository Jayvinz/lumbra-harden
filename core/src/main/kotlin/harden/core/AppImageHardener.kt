package harden.core

import java.io.File
import java.util.zip.ZipFile

/**
 * Hardens a packaged Compose Desktop / jpackage app image in place.
 *
 * Why a separate entry point instead of [JvmHardener] alone: a jpackage app image is a directory
 * (`app/` with jars + `<Name>.cfg` + `runtime/`) and the main class is named in the cfg, not in the
 * main jar's manifest. This helper:
 *
 *  1. locates the launcher cfg and the jar that contains `app.mainclass` (the host jar);
 *  2. runs [JvmHardener.hardenJars] across that host jar AND every other jar under `app/`:
 *     all classes matching `includes` from any jar go into ONE shared container (written to the
 *     host jar with the runtime, per-build KeyMaterial and signed manifest); jars with no matching
 *     class are left untouched;
 *  3. appends `-Djava.system.class.loader=harden.jvm.BootClassLoader` and
 *     `-XX:+DisableAttachMechanism` to the cfg's `[JavaOptions]` section so the launcher always
 *     passes them to the app JVM.
 *
 * Shared/third-party jars stay untouched when their classes do not match the include patterns and
 * keep loading through BootClassLoader's URLClassLoader fallback. The caller is expected to run
 * this on a *copy* of the image (the Gradle `syncHardenedImage` task does), never on the
 * `createDistributable` output that IDE / dev `run` tasks share.
 */
data class JvmImageHardenConfig(
    val includes: List<String>,
    val excludes: List<String> = emptyList(),
    val encryptStrings: Boolean = true,
    val loaderClass: String = "harden.jvm.BootClassLoader",
    val attachFlag: String = "-XX:+DisableAttachMechanism",
    /** Shipping policy: record/report a self-check signal and halt instead of report-only. */
    val enforce: Boolean = false,
    val reportUrl: String? = null,
    val reportSecret: String? = null,
    val eventLog: String? = null,
    /** B1-desktop: rename non-contract runtime classes per build + strip runtime debug info. */
    val obfuscateRuntime: Boolean = true,
    /** A5-desktop: decoy classes + ProprietaryNotice + per-build watermark in the host jar. */
    val shellTraps: Boolean = true,
    val copyrightHolder: String = ShellTraps.DEFAULT_HOLDER,
    /** T3-desktop: auto-select eligible tiny static methods across every hardened jar. */
    val vmAuto: Boolean = false,
    val vmMethods: List<String> = emptyList(),
    val vmInclude: List<String> = emptyList(),
    val vmMax: Int = 15,
)

data class JvmImageHardenResult(
    val appDir: File,
    val configFile: File,
    val mainJar: File,
    val harden: JvmHardenResult,
    val addedOptions: List<String>,
)

object AppImageHardener {
    /**
     * @param imageDir destination app image root (e.g. `.../app-hardened/Lumbra`)
     * @param sourceImageDir when non-null, [imageDir] is wiped and recreated from this raw
     *   `createDistributable` image first, so repeat builds never run on an already-hardened copy
     * @return summary of what was hardened
     */
    fun harden(imageDir: File, config: JvmImageHardenConfig, sourceImageDir: File? = null): JvmImageHardenResult {
        if (sourceImageDir != null) {
            require(sourceImageDir.isDirectory) { "source app image directory not found: $sourceImageDir" }
            imageDir.deleteRecursively()
            copyTree(sourceImageDir.toPath(), imageDir.toPath())
        }
        require(imageDir.isDirectory) { "app image directory not found: $imageDir" }
        require(config.includes.isNotEmpty()) { "at least one --include pattern is required" }

        val appDir = locateAppDir(imageDir)
        val cfgs = appDir.listFiles { f -> f.isFile && f.name.endsWith(".cfg") }?.sortedBy { it.name }.orEmpty()
        check(cfgs.size == 1) { "expected exactly one .cfg under $appDir, found ${cfgs.map { it.name }}" }
        val cfg = cfgs.single()
        val lines = cfg.readText(Charsets.UTF_8).split(Regex("\\r?\\n")).toMutableList()
        val mainClass = lines.firstOrNull { it.trim().startsWith("app.mainclass=") }
            ?.substringAfter("=")?.trim()
            ?: error("app.mainclass missing in $cfg")
        val mainEntry = mainClass.replace('.', '/') + ".class"

        val jars = appDir.listFiles { f -> f.isFile && f.name.endsWith(".jar") }?.sortedBy { it.name }.orEmpty()
        val mainJar = jars.firstOrNull { jar ->
            runCatching { ZipFile(jar).use { it.getEntry(mainEntry) != null } }.getOrDefault(false)
        } ?: error("no jar under $appDir contains $mainEntry (main class $mainClass)")

        // Host jar first (it receives the single shared container + runtime), then the rest sorted.
        val ordered = listOf(mainJar) + jars.filter { it != mainJar }
        for (jar in ordered) {
            ZipFile(jar).use { z ->
                check(z.getEntry("harden/container.bin") == null) {
                    "$jar is already hardened; run on a fresh createDistributable image copy"
                }
            }
        }

        val tmpOutputs = ordered.associateWith { File(it.parentFile, it.name + ".harden-tmp") }
        val result = try {
            JvmHardener.hardenJars(
                ordered.map { JvmJarInput(it, tmpOutputs.getValue(it)) },
                JvmHardenConfig(
                    includes = config.includes,
                    excludes = config.excludes,
                    encryptStrings = config.encryptStrings,
                    enforce = config.enforce,
                    reportUrl = config.reportUrl,
                    reportSecret = config.reportSecret,
                    eventLog = config.eventLog,
                    obfuscateRuntime = config.obfuscateRuntime,
                    shellTraps = config.shellTraps,
                    copyrightHolder = config.copyrightHolder,
                    vmAuto = config.vmAuto,
                    vmMethods = config.vmMethods,
                    vmInclude = config.vmInclude,
                    vmMax = config.vmMax,
                ),
            )
        } catch (t: Throwable) {
            tmpOutputs.values.forEach { runCatching { it.delete() } }
            throw t
        }

        // Replace every rewritten jar (host + every non-host jar whose classes moved to the container).
        for (outcome in result.jars) {
            if (!outcome.rewritten) continue
            val tmp = outcome.output ?: continue
            val target = outcome.jar
            if (!tmp.renameTo(target)) {
                check(target.delete()) { "cannot replace $target" }
                check(tmp.renameTo(target)) { "cannot move hardened jar into place: $target" }
            }
        }

        val loaderOption = "java-options=-Djava.system.class.loader=${config.loaderClass}"
        val attachOption = "java-options=${config.attachFlag}"
        val added = addJavaOptions(lines, listOf(loaderOption, attachOption))
        cfg.writeText(lines.joinToString("\n") + "\n", Charsets.UTF_8)

        return JvmImageHardenResult(
            appDir = appDir,
            configFile = cfg,
            mainJar = mainJar,
            harden = result,
            addedOptions = added,
        )
    }

    private fun locateAppDir(imageDir: File): File {
        val candidates = listOf(
            File(imageDir, "app"),
            File(imageDir, "lib/app"),
            File(imageDir, "Contents/app"),
        )
        return candidates.firstOrNull { dir ->
            dir.isDirectory && dir.listFiles { f -> f.isFile && f.name.endsWith(".cfg") }?.isNotEmpty() == true
        } ?: error("no jpackage app dir with a .cfg found under $imageDir (tried ${candidates.joinToString { it.path }})")
    }

    private fun copyTree(source: java.nio.file.Path, target: java.nio.file.Path) {
        java.nio.file.Files.walk(source).use { stream ->
            stream.forEach { src ->
                val rel = source.relativize(src)
                val dst = target.resolve(rel.toString())
                if (java.nio.file.Files.isDirectory(src)) {
                    java.nio.file.Files.createDirectories(dst)
                } else if (java.nio.file.Files.isSymbolicLink(src)) {
                    dst.parent?.let { java.nio.file.Files.createDirectories(it) }
                    java.nio.file.Files.deleteIfExists(dst)
                    java.nio.file.Files.createSymbolicLink(dst, java.nio.file.Files.readSymbolicLink(src))
                } else {
                    dst.parent?.let { java.nio.file.Files.createDirectories(it) }
                    java.nio.file.Files.copy(
                        src, dst,
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                        java.nio.file.StandardCopyOption.COPY_ATTRIBUTES,
                    )
                }
            }
        }
    }

    /** Inserts missing options at the end of [JavaOptions]; returns the options that were added. */
    internal fun addJavaOptions(lines: MutableList<String>, options: List<String>): List<String> {
        val existing = lines.map { it.trimEnd('\r') }.toSet()
        val toAdd = options.filter { it !in existing }
        if (toAdd.isEmpty()) return emptyList()

        var sectionStart = lines.indexOfFirst { it.trim() == "[JavaOptions]" }
        if (sectionStart < 0) {
            lines.add("[JavaOptions]")
            sectionStart = lines.size - 1
        }
        var insertAt = lines.size
        for (i in sectionStart + 1 until lines.size) {
            if (lines[i].trim().startsWith("[") && lines[i].trim().endsWith("]")) {
                insertAt = i
                break
            }
        }
        // Keep the new options inside the [JavaOptions] block (before the next section / trailing blanks).
        while (insertAt > sectionStart + 1 && lines[insertAt - 1].isBlank()) {
            insertAt--
        }
        lines.addAll(insertAt, toAdd)
        return toAdd
    }
}
