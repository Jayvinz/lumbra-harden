package harden.gradle

import harden.core.AppImageHardener
import harden.core.HardenMapping
import harden.core.JvmImageHardenConfig
import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction

/**
 * Hardens a packaged jpackage / Compose Desktop app image (the directory containing `app/` and
 * the launcher `.cfg`). With [sourceImage] set the target is wiped and rebuilt from the raw image
 * first, so repeated runs never double-harden.
 */
abstract class HardenJvmImageTask : DefaultTask() {
    @get:Optional
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sourceImage: DirectoryProperty

    @get:OutputDirectory
    abstract val image: DirectoryProperty

    @get:Input
    abstract val includes: ListProperty<String>

    @get:Input
    abstract val excludes: ListProperty<String>

    @get:Input
    abstract val encryptStrings: Property<Boolean>

    @get:Input
    abstract val enforce: Property<Boolean>

    @get:Optional
    @get:Input
    abstract val reportUrl: Property<String>

    @get:Optional
    @get:Input
    abstract val reportSecret: Property<String>

    @get:Optional
    @get:Input
    abstract val eventLog: Property<String>

    @get:Input
    abstract val obfuscateRuntime: Property<Boolean>

    @get:Input
    abstract val shellTraps: Property<Boolean>

    @get:Input
    abstract val copyrightHolder: Property<String>

    @get:Input
    abstract val vmAuto: Property<Boolean>

    @get:Input
    abstract val vmMethods: ListProperty<String>

    @get:Input
    abstract val vmInclude: ListProperty<String>

    @get:Input
    abstract val vmMax: Property<Int>

    @get:Optional
    @get:OutputFile
    abstract val mappingOut: RegularFileProperty

    @get:Optional
    @get:OutputFile
    abstract val buildInfoOut: RegularFileProperty

    @TaskAction
    fun harden() {
        val imageDir = image.get().asFile
        val sourceDir = sourceImage.orNull?.asFile
        val patterns = HardenSupport.normalizePatterns(includes.get())
        require(patterns.isNotEmpty()) { "harden.jvmImage.includes must contain at least one class pattern" }
        val config = JvmImageHardenConfig(
            includes = patterns,
            excludes = HardenSupport.normalizePatterns(excludes.get()),
            encryptStrings = encryptStrings.get(),
            enforce = enforce.get(),
            reportUrl = reportUrl.orNull?.takeIf { it.isNotBlank() },
            reportSecret = reportSecret.orNull?.takeIf { it.isNotBlank() },
            eventLog = eventLog.orNull?.takeIf { it.isNotBlank() },
            obfuscateRuntime = obfuscateRuntime.get(),
            shellTraps = shellTraps.get(),
            copyrightHolder = copyrightHolder.get(),
            vmAuto = vmAuto.get(),
            vmMethods = vmMethods.get().flatMap { it.split('\n') }.map { it.trim() }.filter { it.isNotEmpty() },
            vmInclude = HardenSupport.normalizePatterns(vmInclude.get()),
            vmMax = vmMax.get(),
        )
        val result = AppImageHardener.harden(imageDir, config, sourceImageDir = sourceDir)
        if (mappingOut.isPresent) {
            val mappingFile = mappingOut.get().asFile
            mappingFile.parentFile?.mkdirs()
            HardenMapping.writeMapping(mappingFile, result.harden.protectedOrigins)
        }
        if (buildInfoOut.isPresent) {
            HardenSupport.writeBuildInfo(buildInfoOut.get().asFile, result, config)
        }
        val changed = result.harden.jars.filter { it.rewritten }
        logger.lifecycle(
            "harden jvm-image: ok (${changed.size}/${result.harden.jars.size} jars, " +
                "${result.harden.protectedClasses} classes, ${result.harden.encryptedStrings} strings, " +
                "${result.harden.virtualizedMethods} vm methods) -> ${result.appDir.absolutePath}"
        )
    }
}
