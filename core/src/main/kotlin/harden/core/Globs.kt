package harden.core

/** Dot-separated name globs: `*` matches within one segment, `**` matches across segments. */
object Globs {
    fun toRegex(pattern: String): Regex {
        val sb = StringBuilder("^")
        var i = 0
        while (i < pattern.length) {
            val c = pattern[i]
            when {
                pattern.startsWith("**", i) -> { sb.append(".*"); i += 2 }
                c == '*' -> { sb.append("[^.]*"); i++ }
                c == '?' -> { sb.append("[^.]"); i++ }
                else -> { sb.append(Regex.escape(c.toString())); i++ }
            }
        }
        sb.append('$')
        return Regex(sb.toString())
    }

    fun compile(patterns: List<String>): List<Regex> = patterns.map { toRegex(it.trim()) }.filter { it.pattern.length > 2 }

    fun matchesAny(name: String, compiled: List<Regex>): Boolean = compiled.any { it.matches(name) }
}

/** Shared helper for reporting and CLI parsing of comma-separated pattern lists. */
fun parsePatterns(raw: String?): List<String> =
    raw?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() } ?: emptyList()
