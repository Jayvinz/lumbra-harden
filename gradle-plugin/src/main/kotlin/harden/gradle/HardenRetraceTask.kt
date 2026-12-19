package harden.gradle

import harden.core.HardenMapping
import org.gradle.api.DefaultTask
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction

/** Annotates Java stack trace frames with the source jar recorded in a harden mapping file. */
abstract class HardenRetraceTask : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val mappingFile: RegularFileProperty

    /** Stack trace file; when omitted the task reads stdin (prefer setting this in Gradle). */
    @get:Optional
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val traceFile: RegularFileProperty

    /** Annotated output file; when omitted the result is printed to standard output. */
    @get:Optional
    @get:OutputFile
    abstract val outputFile: RegularFileProperty

    @TaskAction
    fun retrace() {
        val origins = HardenMapping.parse(mappingFile.get().asFile.readText(Charsets.UTF_8))
        val trace = traceFile.orNull?.asFile?.readText(Charsets.UTF_8) ?: System.`in`.reader().readText()
        var annotated = HardenMapping.annotateTrace(trace, origins)
        if (!annotated.endsWith("\n")) annotated += "\n"
        val out = outputFile.orNull?.asFile
        if (out != null) {
            out.parentFile?.mkdirs()
            out.writeText(annotated, Charsets.UTF_8)
            logger.lifecycle("harden retrace: wrote ${out.absolutePath}")
        } else {
            print(annotated)
        }
    }
}
