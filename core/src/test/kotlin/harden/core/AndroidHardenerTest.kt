package harden.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider

/**
 * Integration test for the Android path: builds a synthetic APK (real AXML manifest fixture from
 * the app + a real D8-produced classes.dex), hardens it, and checks the produced APK layout.
 *
 * Needs an Android SDK (D8 + android.jar). Skipped when none is available, so desktop-only
 * checkouts still get a green test run.
 */
class AndroidHardenerTest {
    private val work: File = Files.createTempDirectory("harden-android-test").toFile()

    private fun sdkOrNull(): AndroidTools.Sdk? {
        val candidates = listOfNotNull(
            System.getProperty("harden.test.androidSdk"),
            System.getenv("ANDROID_HOME"),
            System.getenv("ANDROID_SDK_ROOT"),
        ).map { File(it) }.filter { it.isDirectory }
        for (root in candidates) {
            try {
                return AndroidTools.locate(sdkRoot = root)
            } catch (_: Exception) {
            }
        }
        return null
    }

    private fun buildDummyDex(sdk: AndroidTools.Sdk): ByteArray {
        val src = File(work, "Dummy.java")
        src.writeText(
            """
            public class Dummy {
                public static int x() { return 1; }
                public static int calc(int a, int b) {
                    int x = a + b * 2;
                    if (x > 10) {
                        x = x - 3;
                    }
                    return x;
                }
                public static String label(int n) {
                    if (n > 0) {
                        return "pos-harden-secret-秘密";
                    }
                    return "neg";
                }
                public static String other(String s) {
                    return s + "-other-secret";
                }
            }
            """.trimIndent(),
        )
        val rc = ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", work.absolutePath, src.absolutePath)
        assertEquals("javac failed", 0, rc)
        assumeTrue("Dummy.class not produced", File(work, "Dummy.class").isFile)
        return AndroidTools.dex(listOf(File(work, "Dummy.class")), File(work, "dummy-dex"), 28, sdk)
    }

    private fun contains(haystack: ByteArray, needle: ByteArray): Boolean {
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
            return true
        }
        return false
    }

    @Test
    fun `hardening moves all dex into payload and replaces the apk dex with the bootstrap`() {
        val found = sdkOrNull()
        assumeTrue("Android SDK not available; skipping Android hardener integration test", found != null)
        val sdk = found!!

        val dex = buildDummyDex(sdk)
        assertEquals('d'.code.toByte(), dex[0])
        val manifest = javaClass.getResourceAsStream("/fixtures/AndroidManifest.binary.xml")!!.use { it.readBytes() }
        val input = File(work, "input.apk")
        ZipOutputStream(input.outputStream()).use { z ->
            fun put(name: String, data: ByteArray) {
                z.putNextEntry(ZipEntry(name)); z.write(data); z.closeEntry()
            }
            put("AndroidManifest.xml", manifest)
            put("classes.dex", dex)
            put("classes2.dex", dex)
            put("resources.arsc", ByteArray(16))
            put("res/raw/keep.txt", "keep".toByteArray())
            put("lib/arm64-v8a/libdummy.so", "not-a-so".toByteArray())
            put("META-INF/CERT.SF", "stale signature".toByteArray())
        }

        val output = File(work, "out.apk")
        val result = AndroidHardener.harden(
            input, output,
            AndroidHardenConfig(
                sdk = sdk, workDir = File(work, "hardener-work"),
                vmAuto = true, vmInclude = listOf("Dummy"), vmMax = 15,
            ),
        )

        assertEquals(2, result.originalDexCount)
        assertEquals(listOf("classes.dex", "classes2.dex"), result.dexNames)
        assertTrue(result.bootstrapDexBytes > 1000)
        assertTrue(result.payloadBytes > dex.size * 2)
        assertTrue("T2 must encrypt string literals", result.encryptedStrings > 0)
        assertTrue("T3 must virtualise eligible methods", result.virtualizedMethods >= 1)
        assertEquals("A5: 20 key decoys + 4 mimics + notice + noise", 26, result.shellTrapClasses)
        assertTrue("A5 shell traps must be on by default", result.shellTrapBytes > 0)
        assertTrue(
            "A5 must emit a per-build watermark",
            result.shellTrapWatermark.startsWith(ShellTraps.WATERMARK_PREFIX) &&
                result.shellTrapWatermark.length == ShellTraps.WATERMARK_PREFIX.length + 16,
        )
        assertTrue("B1 must rename non-contract bootstrap runtime classes", result.runtimeObfuscatedClasses >= 10)

        val entries = LinkedHashMap<String, ByteArray>()
        ZipFile(output).use { z ->
            val en = z.entries()
            while (en.hasMoreElements()) {
                val e = en.nextElement()
                if (!e.isDirectory) entries[e.name] = z.getInputStream(e).use { it.readBytes() }
            }
        }
        // only the bootstrap dex remains at the top level; old signatures are gone
        assertTrue(entries.containsKey("classes.dex"))
        assertFalse(entries.containsKey("classes2.dex"))
        assertFalse(entries.containsKey("META-INF/CERT.SF"))
        assertTrue(entries.values.any { String(it, Charsets.ISO_8859_1).contains("harden/android/HardenAppComponentFactory") })
        assertEquals("harden.android.HardenAppComponentFactory", AxmlPatcher.readApplicationComponentFactory(entries["AndroidManifest.xml"]!!))
        assertTrue(entries.containsKey("res/raw/keep.txt"))
        // libharden.so is added for the ABI the APK already ships (and only for that ABI)
        assertEquals(listOf("arm64-v8a"), result.nativeAbis)
        assertTrue("libharden.so missing", entries.containsKey("lib/arm64-v8a/libharden.so"))
        assertFalse(entries.containsKey("lib/x86_64/libharden.so"))

        // payload is one container with @dex/0 + @dex/1 entries (+ @strings / @vm/* protection entries)
        val payload = entries[AndroidHardener.PAYLOAD_ENTRY]
        assertNotNull(payload)
        val (_, containerEntries) = ContainerReader.parse(payload!!)
        val names = containerEntries.map { it.name }
        assertEquals(listOf("@dex/0", "@dex/1"), names.filter { it.startsWith("@dex/") }.sorted())
        assertTrue("@strings entry missing", names.contains("@strings"))
        assertTrue("@vm program entry missing", names.any { it.startsWith("@vm/") })
        // blob = nonce(12) + transformed dex + tag(16); transformed size differs from the input dex
        for (entry in containerEntries) {
            assertTrue("blob for ${entry.name} must at least carry nonce+tag", entry.blob.size > 28)
        }
        // T2: plaintext literals must not survive anywhere in the payload or bootstrap dex.
        assertFalse(
            "plaintext string literal leaked into payload",
            contains(payload, "pos-harden-secret".toByteArray(Charsets.UTF_8)),
        )
        assertFalse(
            "plaintext T2 string literal leaked into payload",
            contains(payload, "other-secret".toByteArray(Charsets.UTF_8)),
        )
        val bootstrap = entries["classes.dex"]!!
        assertTrue(
            "bootstrap dex must carry StringVault / Vm runtime classes",
            contains(bootstrap, "harden/android/StringVault".toByteArray()) &&
                contains(bootstrap, "harden/android/Vm".toByteArray()),
        )
        // B1: non-contract runtime classes are renamed per build; their readable names must be gone
        // while the contract classes (manifest factory, JNI, StringVault/Vm, KeyMaterial) stay.
        for (hidden in listOf(
            "harden/android/XposedDetect", "harden/android/HardenChecks",
            "harden/android/EventLogWriter", "harden/android/ApkSigningBlock",
            "harden/android/Container", "harden/android/HardenClassLoader",
        )) {
            assertFalse("B1 must rename $hidden", contains(bootstrap, hidden.toByteArray()))
        }
        for (kept in listOf(
            "harden/android/HardenAppComponentFactory", "harden/android/T4",
            "harden/android/AnonFd", "harden/android/NativeProbe",
            "harden/android/StringVault", "harden/android/Vm", "harden/android/KeyMaterial",
        )) {
            assertTrue("contract class $kept must stay readable", contains(bootstrap, kept.toByteArray()))
        }
        assertTrue("Xposed probe strings must survive the rename", contains(bootstrap, "xposed-class".toByteArray()))
        assertTrue(
            "bootstrap dex must carry the A5 shell trap decoys",
            contains(bootstrap, ShellTraps.MARKER.toByteArray()) &&
                contains(bootstrap, "harden/analytics/".toByteArray()) &&
                contains(bootstrap, "harden/android/d".toByteArray()),
        )
        assertTrue(
            "bootstrap dex must carry the A3 runtime mimics",
            contains(bootstrap, "LMBHARD1".toByteArray()) &&
                contains(bootstrap, "assets/harden/payload.bin".toByteArray()) &&
                contains(bootstrap, "/proc/self/maps".toByteArray()) &&
                contains(bootstrap, "openDex".toByteArray()) &&
                contains(bootstrap, "https://example.invalid/harden/event".toByteArray()),
        )
        assertTrue(
            "bootstrap dex must carry the proprietary notice class, copyright text and watermark",
            contains(bootstrap, "ProprietaryNotice".toByteArray()) &&
                contains(bootstrap, ShellTraps.NOTICE_MARKER.toByteArray()) &&
                contains(bootstrap, ShellTraps.copyrightLine(ShellTraps.DEFAULT_HOLDER).toByteArray()) &&
                contains(bootstrap, "proprietary and confidential".toByteArray()) &&
                contains(bootstrap, result.shellTrapWatermark.toByteArray()),
        )
        // T4/A1: master key is embedded in the native library (placeholder patched), no JNI exports.
        val so = entries["lib/arm64-v8a/libharden.so"]!!
        assertEquals(32, result.masterKey.size)
        assertTrue("libharden.so must embed the build master key", contains(so, result.masterKey))
        assertFalse("libharden.so still contains the unpatched master placeholder", contains(so, MasterKeyPatch.ANDROID_PLACEHOLDER))
        assertFalse(
            "A1 dynamic registration must not export Java_harden_android_* symbols",
            contains(so, "Java_harden_android_".toByteArray()),
        )
        assertTrue("JNI_OnLoad symbol missing", contains(so, "JNI_OnLoad".toByteArray()))
        assertTrue(
            "native probe must carry the JNI FindClass Xposed check and LSPosed maps tokens",
            contains(so, "de/robv/android/xposed/XposedBridge".toByteArray()) &&
                contains(so, "lsposed".toByteArray()) &&
                contains(so, "zygisk".toByteArray()),
        )
    }

    @Test
    fun `shell traps can be disabled and leave the bootstrap dex clean`() {
        val sdk = sdkOrNull()
        assumeTrue("Android SDK not available; skipping shell-traps toggle test", sdk != null)
        val sdkReal = sdk!!
        // One simple dex is enough; traps are generated client-side by ShellTraps.
        val src = File(work, "Tiny.java")
        src.writeText("public class Tiny { public static int x() { return 2; } }\n")
        val rc = ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", work.absolutePath, src.absolutePath)
        assertEquals("javac failed", 0, rc)
        val dex = AndroidTools.dex(listOf(File(work, "Tiny.class")), File(work, "tiny-dex"), 28, sdkReal)
        val manifest = javaClass.getResourceAsStream("/fixtures/AndroidManifest.binary.xml")!!.use { it.readBytes() }
        val input = File(work, "tiny-input.apk")
        ZipOutputStream(input.outputStream()).use { z ->
            fun put(name: String, data: ByteArray) {
                z.putNextEntry(ZipEntry(name)); z.write(data); z.closeEntry()
            }
            put("AndroidManifest.xml", manifest)
            put("classes.dex", dex)
            put("lib/arm64-v8a/libdummy.so", "not-a-so".toByteArray())
        }
        val out = File(work, "tiny-plain.apk")
        val result = AndroidHardener.harden(
            input, out,
            AndroidHardenConfig(
                sdk = sdkReal, workDir = File(work, "tiny-work"),
                encryptStrings = false, vmAuto = false, shellTraps = false,
            ),
        )
        assertEquals(0, result.shellTrapClasses)
        assertEquals(0, result.shellTrapMethods)
        val bootstrap = ZipFile(out).use { z -> z.getInputStream(z.getEntry("classes.dex")).readBytes() }
        assertFalse(
            "disabled shell traps must not appear in the bootstrap dex",
            contains(bootstrap, ShellTraps.MARKER.toByteArray()),
        )
        assertFalse(
            "disabled shell traps must not carry the proprietary notice or watermark",
            contains(bootstrap, "ProprietaryNotice".toByteArray()) ||
                contains(bootstrap, "proprietary and confidential".toByteArray()) ||
                contains(bootstrap, ShellTraps.WATERMARK_PREFIX.toByteArray()),
        )
        assertEquals("", result.shellTrapWatermark)
        assertTrue("bootstrap still carries the runtime", contains(bootstrap, "harden/android/HardenAppComponentFactory".toByteArray()))
    }

    @Test
    fun `base native abi selection excludes abis supplied by split apks`() {
        assertEquals(
            AndroidHardener.SUPPORTED_ABIS,
            AndroidHardener.baseNativeAbis(emptyList(), emptySet()),
        )
        assertEquals(
            listOf("x86"),
            AndroidHardener.baseNativeAbis(emptyList(), setOf("arm64-v8a", "armeabi-v7a", "x86_64")),
        )
        assertTrue(
            "all ABIs covered by splits must not get a duplicate libharden.so in base",
            AndroidHardener.baseNativeAbis(emptyList(), AndroidHardener.SUPPORTED_ABIS.toSet()).isEmpty(),
        )
        // An APK that ships its own native libs keeps its ABIs (minus split-provided duplicates).
        assertEquals(listOf("arm64-v8a"), AndroidHardener.baseNativeAbis(listOf("arm64-v8a"), setOf("x86")))
        assertEquals(emptyList<String>(), AndroidHardener.baseNativeAbis(listOf("arm64-v8a"), setOf("arm64-v8a")))
    }

    @Test
    fun `split apk hardener adds libharden so for its abi and drops old signatures`() {
        val sdk = sdkOrNull()
        assumeTrue("Android SDK not available; skipping split APK test", sdk != null)
        val split = File(work, "split_config.arm64_v8a.apk")
        ZipOutputStream(split.outputStream()).use { z ->
            fun put(name: String, data: ByteArray) {
                z.putNextEntry(ZipEntry(name)); z.write(data); z.closeEntry()
            }
            put("AndroidManifest.xml", ByteArray(8))
            put("lib/arm64-v8a/libdummy.so", "dummy-native".toByteArray())
            put("META-INF/CERT.SF", "stale".toByteArray())
            put("META-INF/CERT.RSA", "stale".toByteArray())
        }
        val splitOut = File(work, "split_config.arm64_v8a.hardened.apk")
        assertEquals(setOf("arm64-v8a"), SplitApkHardener.nativeAbis(split))
        val master = ByteArray(32) { (it + 1).toByte() }
        val result = SplitApkHardener.hardenSplit(split, splitOut, masterKey = master)
        assertEquals(listOf("arm64-v8a"), result.abis)
        assertTrue(result.rewritten)
        val entries = LinkedHashMap<String, ByteArray>()
        ZipFile(splitOut).use { z ->
            val en = z.entries()
            while (en.hasMoreElements()) {
                val e = en.nextElement()
                if (!e.isDirectory) entries[e.name] = z.getInputStream(e).use { it.readBytes() }
            }
        }
        assertTrue(entries.containsKey("lib/arm64-v8a/libdummy.so"))
        assertTrue(entries.containsKey("lib/arm64-v8a/libharden.so"))
        assertFalse(entries.containsKey("lib/x86_64/libharden.so"))
        assertFalse(entries.containsKey("META-INF/CERT.SF"))
        assertTrue("split libharden.so must embed the base APK master key", contains(entries["lib/arm64-v8a/libharden.so"]!!, master))
        assertFalse(contains(entries["lib/arm64-v8a/libharden.so"]!!, MasterKeyPatch.ANDROID_PLACEHOLDER))

        // A config split without native libs is copied through unchanged apart from signatures.
        val noLib = File(work, "split_config.xxhdpi.apk")
        ZipOutputStream(noLib.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml")); z.write(ByteArray(8)); z.closeEntry()
            z.putNextEntry(ZipEntry("res/raw/keep.txt")); z.write("keep".toByteArray()); z.closeEntry()
        }
        val noLibOut = File(work, "split_config.xxhdpi.hardened.apk")
        val noLibResult = SplitApkHardener.hardenSplit(noLib, noLibOut)
        assertFalse(noLibResult.rewritten)
        assertTrue(noLibOut.isFile)
    }
}
