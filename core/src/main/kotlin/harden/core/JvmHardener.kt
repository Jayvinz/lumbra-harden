package harden.core

import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassWriter
import java.io.File
import java.util.jar.JarFile
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Desktop (JVM) hardening: T1 class-encryption container + T2 string encryption + A1/A3/A5/B1
 * desktop equivalents (JNI dynamic registration is native side; traps/notice/watermark; runtime
 * class renaming + debug stripping; runtime/native integrity hashes in the signed manifest).
 *
 * Input: one or more runnable jars (the app jar built by Compose Desktop plus the app's own
 * module jars, or any jars for tests). The FIRST entry is the host jar.
 *
 * Output:
 *  - every class matching `includes` (and not `excludes`), from ANY of the input jars, has been
 *    removed from its jar and stored AES-GCM-encrypted in ONE shared `harden/container.bin` (T1);
 *  - when [JvmHardenConfig.encryptStrings] is on, its LDC string literals were rewritten to
 *    `StringVault.get(id)` and the table lives encrypted in the same container (T2);
 *  - the runtime classes (harden-jvm) + a per-build generated `harden.jvm.KeyMaterial` are in the
 *    HOST jar only; non-contract runtime classes are renamed per build (B1-desktop) and all
 *    runtime classes lose debug info;
 *  - `harden/manifest.txt` (Ed25519-signed) covers the container hash, every runtime class hash
 *    and the patched T4 native library hash, so patching a runtime class or the native library
 *    is reported as a self-check signal;
 *  - when [JvmHardenConfig.shellTraps] is on, decoy classes, a `ProprietaryNotice` class and a
 *    per-build watermark are added to the host jar (A2/A3/A5-desktop).
 *
 * Non-host jars that had no protected classes are not rewritten.
 *
 * The app must be launched with `-Djava.system.class.loader=harden.jvm.BootClassLoader`.
 */
data class JvmHardenConfig(
    val includes: List<String>,
    val excludes: List<String> = emptyList(),
    val encryptStrings: Boolean = true,
    /** Release policy: when true, a self-check signal is recorded/reported and the JVM halts. */
    val enforce: Boolean = false,
    /** Optional HTTP(S) endpoint that receives a JSON event before halting; null/empty = local only. */
    val reportUrl: String? = null,
    /** Optional shared secret used to HMAC-sign report POSTs (X-Harden-Signature); empty = unsigned. */
    val reportSecret: String? = null,
    /**
     * Event log path, baked into KeyMaterial. An absolute path is used as-is; a relative path is
     * resolved against the platform app-data root at runtime; null/empty falls back to the
     * runtime default (~/.harden/harden-events.log).
     */
    val eventLog: String? = null,
    /** B1-desktop: rename non-contract runtime classes per build and strip runtime debug info. */
    val obfuscateRuntime: Boolean = true,
    /** A5-desktop: add decoy classes + ProprietaryNotice + per-build watermark to the host jar. */
    val shellTraps: Boolean = true,
    /** Copyright holder written into the desktop ProprietaryNotice class. */
    val copyrightHolder: String = ShellTraps.DEFAULT_HOLDER,
    /** T3-desktop: auto-select eligible static methods (bounded by [vmMax], filtered by [vmInclude]). */
    val vmAuto: Boolean = false,
    /** T3-desktop explicit method selectors (`class#method`), same format as Android. */
    val vmMethods: List<String> = emptyList(),
    /** T3-desktop auto-selection class prefixes (empty = every protected class outside `harden.**`). */
    val vmInclude: List<String> = emptyList(),
    /** T3-desktop maximum number of virtualised methods (0 disables T3). */
    val vmMax: Int = 15,
)

/** One input jar and where the hardened copy should be written. Must differ from [jar]. */
data class JvmJarInput(val jar: File, val output: File)

/** Per-jar outcome of [JvmHardener.hardenJars]. `rewritten=false` means the jar was untouched. */
data class JvmJarOutcome(
    val jar: File,
    val output: File?,
    val protectedClasses: Int,
    val rewritten: Boolean,
)

data class JvmHardenResult(
    val protectedClasses: Int,
    val encryptedStrings: Int,
    val skippedStrings: Int,
    val containerBytes: Int,
    val manifestSha256: String,
    val outputBytes: Long,
    val hostJar: File,
    val jars: List<JvmJarOutcome>,
    /** Protected class (dot name) -> source jar file name; archived as the harden mapping file. */
    val protectedOrigins: Map<String, String> = emptyMap(),
    val shellTrapClasses: Int = 0,
    val shellTrapMethods: Int = 0,
    val shellTrapBytes: Int = 0,
    val shellTrapWatermark: String = "",
    val runtimeObfuscatedClasses: Int = 0,
    /** T3-desktop: number of methods rewritten to `Vm.invoke` stubs. */
    val virtualizedMethods: Int = 0,
    /** T3-desktop: number of `@vm/<id>` programs stored in the container (same as virtualized methods). */
    val vmPrograms: Int = 0,
)

object JvmHardener {
    private val SIGNATURE_ENTRY = Regex("^META-INF/([^/]+\\.(SF|RSA|DSA|EC)|SIG-[^/]+)$", RegexOption.IGNORE_CASE)

    /** Single-jar convenience wrapper: host = input, all runtime/container entries go there. */
    fun harden(inputJar: File, outputJar: File, config: JvmHardenConfig): JvmHardenResult =
        hardenJars(listOf(JvmJarInput(inputJar, outputJar)), config)

    /**
     * Hardens several jars into ONE shared container. `inputs[0]` is the host jar: it always gets
     * the runtime classes, generated KeyMaterial, container and signed manifest. Every other jar
     * only gets its matching classes removed (and is left byte-for-byte alone when nothing matched).
     */
    fun hardenJars(inputs: List<JvmJarInput>, config: JvmHardenConfig): JvmHardenResult {
        require(inputs.isNotEmpty()) { "at least one input jar is required" }
        require(config.includes.isNotEmpty()) { "at least one --include pattern is required" }
        val includeRegex = Globs.compile(config.includes)
        val excludeRegex = Globs.compile(config.excludes + listOf("harden.**", "module-info"))

        val master = Crypto.randomBytes(32)
        val keyPair = Crypto.ed25519KeyPair()
        val verifyKeyRaw = Crypto.ed25519RawPublic(keyPair.public)
        val writer = ContainerWriter(master)
        val strings = StringTable()
        val stats = StringEncryptingVisitor.Stats()
        val vmTable = VmProgramTable()
        val vmSelectors = config.vmMethods.map { it.trim().replace('.', '/').trimStart('L').trimEnd(';') }
            .filter { it.contains('#') }.toSet()
        val vmVirtualizer = if ((config.vmAuto || vmSelectors.isNotEmpty()) && config.vmMax > 0) {
            JvmVmVirtualizer(
                table = vmTable,
                explicit = vmSelectors,
                auto = config.vmAuto,
                includePrefixes = config.vmInclude,
                maxMethods = config.vmMax.coerceIn(0, 64),
            )
        } else {
            null
        }
        val seenProtected = HashMap<String, String>()
        val origins = LinkedHashMap<String, String>()
        val outcomes = arrayOfNulls<JvmJarOutcome>(inputs.size)
        var totalProtected = 0

        // Runtime classes (B1-desktop remap when enabled) + patched native libraries + per-build
        // KeyMaterial. These bytes are written to the host jar and hashed into the signed manifest.
        val runtimeRaw = RuntimeJvm.classEntries()
        val runtimeClasses = LinkedHashMap<String, ByteArray>()
        val nativeLibs = LinkedHashMap<String, ByteArray>()
        for ((name, bytes) in runtimeRaw) {
            if (name.startsWith("harden/jvm/native/")) {
                nativeLibs[name] = MasterKeyPatch.patch(bytes, master, MasterKeyPatch.DESKTOP_PLACEHOLDER)
            } else {
                runtimeClasses[name] = bytes
            }
        }
        val remap = if (config.obfuscateRuntime) {
            JvmRuntimeRemap.remap(runtimeClasses, master)
        } else {
            JvmRuntimeRemap.Result(runtimeClasses, 0, emptyMap())
        }
        val finalRuntime: LinkedHashMap<String, ByteArray> = LinkedHashMap(remap.entries)
        finalRuntime["harden/jvm/KeyMaterial.class"] = KeyMaterialGenerator.generate(
            packageName = "harden.jvm",
            master = master,
            verifyKey = verifyKeyRaw,
            classVersion = DEFAULT_CLASS_VERSION,
            enforce = config.enforce,
            reportUrl = config.reportUrl,
            reportSecret = config.reportSecret,
            eventLog = config.eventLog,
        )
        val runtimeNames = finalRuntime.keys
            .filter { it.startsWith("harden/jvm/") && it.endsWith(".class") }
            .map { it.removePrefix("harden/jvm/").removeSuffix(".class") }
            .toSet()

        // A5-desktop traps (decoy classes + ProprietaryNotice + per-build watermark).
        var trapStats: ShellTraps.Stats? = null
        val trapEntries: List<Pair<String, ByteArray>> = if (config.shellTraps) {
            val tmp = File.createTempFile("harden-jvm-traps", ".jar")
            try {
                trapStats = ShellTraps.generate(
                    tmp, master, config.copyrightHolder, desktop = true, avoidNames = runtimeNames,
                )
                readEntries(tmp)
            } finally {
                tmp.delete()
            }
        } else {
            emptyList()
        }

        // Process every non-host jar BEFORE the host: the host writes the shared container at the
        // end of its pass, so all classes/strings from all jars must already be in the writer.
        val order = (1 until inputs.size) + 0
        for (index in order) {
            val spec = inputs[index]
            val host = index == 0
            val input = spec.jar
            val output = spec.output
            require(input.isFile) { "input jar not found: $input" }
            require(output.absoluteFile != input.absoluteFile) {
                "output jar must differ from input jar (write a temp file, then rename): $input"
            }

            var jarProtected = 0
            output.parentFile?.mkdirs()
            try {
                ZipOutputStream(output.outputStream().buffered()).use { zip ->
                    if (host) {
                        val manifestBytes = sanitizeManifest(readManifest(input))
                        zip.putNextEntry(ZipEntry("META-INF/MANIFEST.MF"))
                        zip.write(manifestBytes)
                        zip.closeEntry()
                    }
                    JarFile(input).use { jar ->
                        check(jar.getEntry("harden/container.bin") == null) {
                            "$input is already hardened; run on a fresh image copy"
                        }
                        val enumeration = jar.entries()
                        while (enumeration.hasMoreElements()) {
                            val entry = enumeration.nextElement()
                            val name = entry.name
                            if (entry.isDirectory) continue
                            if (name.equals("META-INF/MANIFEST.MF", ignoreCase = true)) {
                                if (host) continue
                            }
                            if (SIGNATURE_ENTRY.matches(name)) continue // re-signing is the caller's job

                            val isClass = name.endsWith(".class") && !name.startsWith("META-INF/versions/")
                            val internalName = if (isClass) name.removeSuffix(".class") else null
                            if (internalName != null) {
                                val dotName = internalName.replace('/', '.')
                                if (Globs.matchesAny(dotName, includeRegex) && !Globs.matchesAny(dotName, excludeRegex)) {
                                    val owner = seenProtected.putIfAbsent(dotName, input.name)
                                    check(owner == null) {
                                        "class $dotName appears in both $owner and ${input.name}; refusing an ambiguous container"
                                    }
                                    origins[dotName] = input.name
                                    var bytes = jar.getInputStream(entry).use { it.readBytes() }
                                    // T3 runs before T2: virtualised bodies are replaced by a
                                    // Vm.invoke stub, and the VM program's string pool lives in
                                    // the encrypted @vm entry (no plaintext LDC left to rewrite).
                                    if (vmVirtualizer != null) {
                                        bytes = vmVirtualizer.transform(bytes)
                                    }
                                    if (config.encryptStrings) {
                                        bytes = encryptStrings(bytes, strings, stats)
                                    }
                                    writer.putClass(internalName, bytes)
                                    jarProtected++
                                    totalProtected++
                                    continue
                                }
                            }
                            zip.putNextEntry(ZipEntry(name).also { it.time = entry.time })
                            jar.getInputStream(entry).use { it.copyTo(zip) }
                            zip.closeEntry()
                        }
                    }

                    if (host) {
                        // Runtime classes (already remapped when B1-desktop is on), patched native
                        // library, per-build KeyMaterial and the trap classes go into the host jar.
                        for ((entryName, bytes) in finalRuntime.entries) {
                            zip.putNextEntry(ZipEntry(entryName))
                            zip.write(bytes)
                            zip.closeEntry()
                        }
                        for ((entryName, bytes) in nativeLibs.entries) {
                            zip.putNextEntry(ZipEntry(entryName))
                            zip.write(bytes)
                            zip.closeEntry()
                        }
                        for ((entryName, bytes) in trapEntries) {
                            zip.putNextEntry(ZipEntry(entryName))
                            zip.write(bytes)
                            zip.closeEntry()
                        }

                        // T3 generated bridges: one VmBridge implementation per package that
                        // has static-member sites, stored as protected container classes.
                        if (vmVirtualizer != null) {
                            for ((bridgeName, bridgeBytes) in vmVirtualizer.bridgeClasses()) {
                                writer.putClass(bridgeName, bridgeBytes)
                            }
                        }
                        vmTable.entries().forEachIndexed { i, bytes ->
                            writer.put(
                                ContainerFormat.VM_PREFIX + i,
                                bytes,
                                ContainerFormat.VM_INFO_PREFIX + i,
                                ContainerFormat.VM_AAD_PREFIX + i,
                            )
                        }
                        if (strings.size > 0) {
                            writer.putStrings(strings.serialize())
                        }
                        val container = writer.toByteArray()
                        val containerSha = Crypto.hex(Crypto.sha256(container))
                        val manifestText = buildManifest(
                            containerSha256 = containerSha,
                            runtimeHashes = finalRuntime.mapValues { Crypto.hex(Crypto.sha256(it.value)) },
                            nativeHashes = nativeLibs.mapValues { Crypto.hex(Crypto.sha256(it.value)) },
                            watermark = trapStats?.watermark ?: "",
                        )
                        val signature = Crypto.ed25519Sign(keyPair.private, manifestText)

                        zip.putNextEntry(ZipEntry("harden/container.bin"))
                        zip.write(container)
                        zip.closeEntry()
                        zip.putNextEntry(ZipEntry("harden/manifest.txt"))
                        zip.write(manifestText)
                        zip.closeEntry()
                        zip.putNextEntry(ZipEntry("harden/manifest.sig"))
                        zip.write(signature)
                        zip.closeEntry()
                    }
                }
            } catch (t: Throwable) {
                runCatching { output.delete() }
                throw t
            }

            if (!host && jarProtected == 0) {
                // Nothing matched here: leave the original jar untouched and drop the copy.
                runCatching { output.delete() }
                outcomes[index] = JvmJarOutcome(input, null, 0, false)
                continue
            }
            outcomes[index] = JvmJarOutcome(input, output, jarProtected, true)
        }

        val finalOutcomes = outcomes.map { it ?: error("internal error: jar outcome missing") }
        val hostOutcome = finalOutcomes.first()
        val hostOutput = hostOutcome.output ?: error("host jar output was not written")
        return JvmHardenResult(
            protectedClasses = totalProtected,
            encryptedStrings = stats.replaced,
            skippedStrings = stats.skipped,
            containerBytes = writer.entryCount,
            manifestSha256 = Crypto.hex(Crypto.sha256(hostOutput.readBytes())),
            outputBytes = hostOutput.length(),
            hostJar = inputs.first().jar,
            jars = finalOutcomes,
            protectedOrigins = origins,
            shellTrapClasses = trapStats?.classes ?: 0,
            shellTrapMethods = trapStats?.methods ?: 0,
            shellTrapBytes = trapStats?.bytes ?: 0,
            shellTrapWatermark = trapStats?.watermark ?: "",
            runtimeObfuscatedClasses = remap.renamedClasses,
            virtualizedMethods = vmTable.size,
            vmPrograms = vmTable.size,
        )
    }

    private const val DEFAULT_CLASS_VERSION = 61 // Java 17

    private fun readManifest(jar: File): ByteArray? = JarFile(jar).use { z ->
        z.getEntry("META-INF/MANIFEST.MF")?.let { e -> z.getInputStream(e).use { it.readBytes() } }
    }

    private fun readEntries(jar: File): List<Pair<String, ByteArray>> = JarFile(jar).use { z ->
        val out = ArrayList<Pair<String, ByteArray>>()
        val en = z.entries()
        while (en.hasMoreElements()) {
            val e = en.nextElement()
            if (!e.isDirectory) out.add(e.name to z.getInputStream(e).use { it.readBytes() })
        }
        out
    }

    private fun buildManifest(
        containerSha256: String,
        runtimeHashes: Map<String, String>,
        nativeHashes: Map<String, String>,
        watermark: String,
    ): ByteArray = buildString {
        append("format=1\n")
        append("container=sha256=").append(containerSha256).append('\n')
        for ((name, sha) in runtimeHashes) {
            append("runtime=").append(name).append('=').append(sha).append('\n')
        }
        for ((name, sha) in nativeHashes) {
            append("native=").append(name).append('=').append(sha).append('\n')
        }
        if (watermark.isNotEmpty()) {
            append("watermark=").append(watermark).append('\n')
        }
        append("build=").append(Crypto.hex(Crypto.randomBytes(8))).append('\n')
    }.toByteArray(Charsets.UTF_8)

    private fun encryptStrings(classBytes: ByteArray, table: StringTable, stats: StringEncryptingVisitor.Stats): ByteArray {
        val reader = ClassReader(classBytes)
        val writer = ClassWriter(0)
        reader.accept(StringEncryptingVisitor(writer, table, stats), 0)
        return writer.toByteArray()
    }

    /** Keeps only the main attributes section; drops per-entry digest blocks left by jarsigner. */
    internal fun sanitizeManifest(raw: ByteArray?): ByteArray {
        if (raw == null || raw.isEmpty()) {
            return "Manifest-Version: 1.0\r\n".toByteArray(Charsets.UTF_8)
        }
        val text = String(raw, Charsets.UTF_8).replace("\r\n", "\n").replace('\r', '\n')
        val main = text.substringBefore("\n\n").trimEnd('\n')
        val normalized = main + "\n\n"
        return normalized.replace("\n", "\r\n").toByteArray(Charsets.UTF_8)
    }
}
