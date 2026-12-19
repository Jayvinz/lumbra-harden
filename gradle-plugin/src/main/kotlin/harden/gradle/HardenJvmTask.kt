package harden.gradle

import harden.core.HardenMapping
import harden.core.JvmHardenConfig
import harden.core.JvmHardener
import org.gradle.api.DefaultTask
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction

/**
 * Hardens a single desktop JVM jar: matching classes move into one encrypted container,
 * string literals are rewritten to the runtime vault, and the runtime + signed manifest are
 * injected. Launch the result with `-Djava.system.class.loader=harden.jvm.BootClassLoader`.
 */
abstract class HardenJvmTask : DefaultTask() {
    @get:Optional
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val inputJar: RegularFileProperty

    @get:OutputFile
    abstract val outputJar: RegularFileProperty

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

    @TaskAction
    fun harden() {
        val input = inputJar.get().asFile
        val output = outputJar.get().asFile
        val patterns = HardenSupport.normalizePatterns(includes.get())
        require(patterns.isNotEmpty()) { "harden.jvm.includes must contain at least one class pattern" }
        val config = JvmHardenConfig(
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
        val result = JvmHardener.harden(input, output, config)
        if (mappingOut.isPresent) {
            val mappingFile = mappingOut.get().asFile
            mappingFile.parentFile?.mkdirs()
            HardenMapping.writeMapping(mappingFile, result.protectedOrigins)
        }
        logger.lifecycle(
            "harden jvm: ok (${result.protectedClasses} classes, ${result.encryptedStrings} strings, " +
                "${result.virtualizedMethods} vm methods, " +
                "${result.runtimeObfuscatedClasses} runtime classes renamed, " +
                "${result.shellTrapClasses} trap classes, ${result.outputBytes} bytes) -> ${output.absolutePath}"
        )
    }
}
