package harden.core

import java.io.File

/**
 * Build-side mapping/retrace helper for the container hardening scheme.
 *
 * Protected classes keep their source names in the container (only their storage is encrypted),
 * so the "mapping" is a class -> source jar attribution map rather than a rename map. It lets
 * crash stack traces be annotated with the module jar they came from (and archived per release).
 * If a future pass adds real renaming (ProGuard/R8), its own retrace output stays the authority
 * for renamed symbols; this file remains the container-origin map.
 */
object HardenMapping {
    fun serialize(origins: Map<String, String>): String = buildString {
        append("# harden-mapping v1 (protected class -> source jar; class names are not renamed)\n")
        for ((cls, jar) in origins.toSortedMap()) {
            append(cls).append(" -> ").append(jar).append('\n')
        }
    }

    fun parse(text: String): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for (line in text.lineSequence()) {
            val t = line.trim()
            if (t.isEmpty() || t.startsWith("#")) continue
            val idx = t.indexOf(" -> ")
            if (idx <= 0) continue
            out[t.substring(0, idx).trim()] = t.substring(idx + 4).trim()
        }
        return out
    }

    /** Annotates frames of a Java stack trace with the originating jar; unknown lines stay as-is. */
    fun annotateTrace(trace: String, origins: Map<String, String>): String {
        val classRegex = Regex("""([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+)\.""")
        return trace.lineSequence().joinToString("\n") { line ->
            val trimmed = line.trim()
            if (!trimmed.startsWith("at ") && !trimmed.contains("Exception") && !trimmed.contains("\tat ")) {
                return@joinToString line
            }
            val m = classRegex.find(line)
            val cls = m?.groupValues?.get(1)
            val jar = cls?.let { origins[it] }
            if (jar != null) "$line    # harden: $cls from $jar" else line
        }
    }

    fun writeMapping(file: File, origins: Map<String, String>) {
        file.parentFile?.mkdirs()
        file.writeText(serialize(origins), Charsets.UTF_8)
    }
}
