package harden.core

import java.io.File
import java.util.jar.JarFile

/**
 * Locates the compiled harden-runtime-jvm classes and native T4 resource to inject into hardened
 * jars. Works both when the tool runs from classes/resources directories (Gradle test / run) and
 * from jars (distribution).
 */
object RuntimeJvm {
    fun classEntries(): Map<String, ByteArray> {
        val location = harden.jvm.Hkdf::class.java.protectionDomain?.codeSource?.location
            ?: error("cannot locate harden-runtime-jvm on the classpath")
        val file = File(location.toURI())
        val out = LinkedHashMap<String, ByteArray>()
        if (file.isFile) {
            JarFile(file).use { jar ->
                val entries = jar.entries()
                while (entries.hasMoreElements()) {
                    val e = entries.nextElement()
                    val n = e.name
                    if (e.isDirectory || !n.startsWith("harden/jvm/") || !n.endsWith(".class")) continue
                    if (n == "harden/jvm/KeyMaterial.class") continue // placeholder; replaced per build
                    out[n] = jar.getInputStream(e).use { it.readBytes() }
                }
            }
        } else if (file.isDirectory) {
            val root = File(file, "harden/jvm")
            root.listFiles { f -> f.isFile && f.name.endsWith(".class") && f.name != "KeyMaterial.class" }
                ?.sortedBy { it.name }
                ?.forEach { out["harden/jvm/${it.name}"] = it.readBytes() }
        } else {
            error("unsupported harden-runtime-jvm location: $file")
        }
        // T4 native library (host platform only) packaged as a classpath resource.
        val os = System.getProperty("os.name", "").lowercase()
        val arch = System.getProperty("os.arch", "").lowercase()
        val arm = arch.contains("aarch64") || arch.contains("arm64")
        val (tag, libName) = when {
            os.contains("win") -> "windows-x64" to "harden_t4.dll"
            os.contains("mac") || os.contains("darwin") ->
                (if (arm) "macos-arm64" else "macos-x64") to "libharden_t4.dylib"
            else -> (if (arm) "linux-arm64" else "linux-x64") to "libharden_t4.so"
        }
        val resource = "harden/jvm/native/$tag/$libName"
        val stream = RuntimeJvm::class.java.classLoader.getResourceAsStream(resource)
            ?: error("harden T4 native resource missing: $resource (run via Gradle so buildT4Native ships it)")
        out[resource] = stream.use { it.readBytes() }
        check(out.isNotEmpty()) { "harden-runtime-jvm classes not found near $file" }
        return out
    }
}
