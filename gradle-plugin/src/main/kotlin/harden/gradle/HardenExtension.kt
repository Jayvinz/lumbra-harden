package harden.gradle

import harden.core.ShellTraps
import org.gradle.api.Action
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.model.ObjectFactory
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import javax.inject.Inject

/**
 * `harden { ... }` DSL registered by [HardenPlugin].
 *
 * The plugin registers four tasks up front (`hardenJvm`, `hardenJvmImage`, `hardenAndroidApk`,
 * `hardenRetrace`). Each task is wired to its matching block below and is skipped when the block
 * has no input configured, so adding the plugin to a project has no effect until a block is set.
 */
open class HardenExtension @Inject constructor(objects: ObjectFactory) {
    /** Shared defaults for report POSTs; a spec block may override them. */
    val reportUrl: Property<String> = objects.property(String::class.java)
    val reportSecret: Property<String> = objects.property(String::class.java)

    val jvm: JvmHardenSpec = objects.newInstance(JvmHardenSpec::class.java)
    val jvmImage: JvmImageHardenSpec = objects.newInstance(JvmImageHardenSpec::class.java)
    val android: AndroidHardenSpec = objects.newInstance(AndroidHardenSpec::class.java)
    val retrace: RetraceSpec = objects.newInstance(RetraceSpec::class.java)

    // SAM-converted block helpers so client build scripts can write `jvm { ... }`, `android { ... }`.
    fun jvm(action: Action<in JvmHardenSpec>) = action.execute(jvm)
    fun jvmImage(action: Action<in JvmImageHardenSpec>) = action.execute(jvmImage)
    fun android(action: Action<in AndroidHardenSpec>) = action.execute(android)
    fun retrace(action: Action<in RetraceSpec>) = action.execute(retrace)
}

/** Configuration for `hardenJvm` (single jar; use `hardenJvmImage` for a jpackage app image). */
open class JvmHardenSpec @Inject constructor(objects: ObjectFactory) {
    val inputJar: RegularFileProperty = objects.fileProperty()

    /** Defaults to `build/harden/<project>-hardened.jar`. Must differ from [inputJar]. */
    val outputJar: RegularFileProperty = objects.fileProperty()

    /** Dot-separated class name globs, e.g. `com.example.app.**` (required). */
    val includes: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())
    val excludes: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())

    /** T2 string-literal encryption (default true). */
    val encryptStrings: Property<Boolean> = objects.property(Boolean::class.java).convention(true)

    /** Release policy: self-check signals are logged/reported and the JVM halts with exit 87. */
    val enforce: Property<Boolean> = objects.property(Boolean::class.java).convention(false)
    val reportUrl: Property<String> = objects.property(String::class.java)
    val reportSecret: Property<String> = objects.property(String::class.java)

    /** Event log path baked into KeyMaterial (absolute, or relative to the platform app-data root). */
    val eventLog: Property<String> = objects.property(String::class.java)

    /** B1-desktop: rename non-contract runtime classes per build + strip runtime debug info (default true). */
    val obfuscateRuntime: Property<Boolean> = objects.property(Boolean::class.java).convention(true)

    /** A5-desktop: decoy classes + ProprietaryNotice + per-build watermark in the host jar (default true). */
    val shellTraps: Property<Boolean> = objects.property(Boolean::class.java).convention(true)

    /** Copyright holder written into the desktop ProprietaryNotice class. */
    val copyrightHolder: Property<String> =
        objects.property(String::class.java).convention(ShellTraps.DEFAULT_HOLDER)

    /** T3-desktop: auto-select eligible tiny static methods (default false, opt-in like Android). */
    val vmAuto: Property<Boolean> = objects.property(Boolean::class.java).convention(false)
    /** T3-desktop explicit methods (`class#method`), same format as Android. */
    val vmMethods: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())
    /** T3-desktop auto-selection class prefixes (empty = every protected class outside `harden.**`). */
    val vmInclude: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())
    /** T3-desktop maximum number of virtualised methods (0 disables T3). */
    val vmMax: Property<Int> = objects.property(Int::class.java).convention(15)

    /** Optional `harden-mapping.txt` output (class -> source jar; useful for `hardenRetrace`). */
    val mappingOut: RegularFileProperty = objects.fileProperty()

    /** Optional task names/paths this task depends on (e.g. `jar`, `shadowJar`). */
    val dependsOn: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())
}

/** Configuration for `hardenJvmImage` (jpackage / Compose Desktop app image, in place or staged). */
open class JvmImageHardenSpec @Inject constructor(objects: ObjectFactory) {
    /**
     * Raw (never hardened) app image root to copy into [image] before hardening. When set the
     * target directory is wiped and rebuilt on every run, so re-running never double-hardens.
     */
    val sourceImage: DirectoryProperty = objects.directoryProperty()

    /** Target app image root (the directory containing `app/` and the launcher `.cfg`). Required. */
    val image: DirectoryProperty = objects.directoryProperty()

    val includes: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())
    val excludes: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())
    val encryptStrings: Property<Boolean> = objects.property(Boolean::class.java).convention(true)
    val enforce: Property<Boolean> = objects.property(Boolean::class.java).convention(false)
    val reportUrl: Property<String> = objects.property(String::class.java)
    val reportSecret: Property<String> = objects.property(String::class.java)
    val eventLog: Property<String> = objects.property(String::class.java)
    val obfuscateRuntime: Property<Boolean> = objects.property(Boolean::class.java).convention(true)
    val shellTraps: Property<Boolean> = objects.property(Boolean::class.java).convention(true)
    val copyrightHolder: Property<String> =
        objects.property(String::class.java).convention(ShellTraps.DEFAULT_HOLDER)
    /** T3-desktop: auto-select eligible tiny static methods across every hardened jar. */
    val vmAuto: Property<Boolean> = objects.property(Boolean::class.java).convention(false)
    val vmMethods: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())
    val vmInclude: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())
    val vmMax: Property<Int> = objects.property(Int::class.java).convention(15)
    val mappingOut: RegularFileProperty = objects.fileProperty()

    /** Optional release metadata JSON (jar / class / string counts, options; never contains secrets). */
    val buildInfoOut: RegularFileProperty = objects.fileProperty()
    val dependsOn: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())
}

/** Configuration for `hardenAndroidApk` (APK + optional splits, signing, T2/T3/A5/B1). */
open class AndroidHardenSpec @Inject constructor(objects: ObjectFactory) {
    val inputApk: RegularFileProperty = objects.fileProperty()

    /** Defaults to `build/harden/<project>-hardened.apk`. */
    val outputApk: RegularFileProperty = objects.fileProperty()

    /** Split APKs installed alongside the base; hardened in place next to each input as `<name>.hardened.apk`. */
    val splitApks: ConfigurableFileCollection = objects.fileCollection()

    // Android SDK lookup: explicit values first, then ANDROID_HOME / ANDROID_SDK_ROOT.
    val androidSdk: DirectoryProperty = objects.directoryProperty()
    val buildToolsDir: DirectoryProperty = objects.directoryProperty()
    val platformJar: RegularFileProperty = objects.fileProperty()

    /** Scratch directory; wiped at task start. Defaults to `build/harden/android-work`. */
    val workDir: DirectoryProperty = objects.directoryProperty()

    val factoryClass: Property<String> =
        objects.property(String::class.java).convention("harden.android.HardenAppComponentFactory")
    val minApi: Property<Int> = objects.property(Int::class.java).convention(28)

    /** Preferred loader route: `auto` (b2 -> b1 -> disk), `b1`, `b2`, or `disk`. */
    val route: Property<String> = objects.property(String::class.java).convention("auto")

    /** Hex SHA-256 of the signing certificate DER; overrides the keystore-derived pin. */
    val certSha256: Property<String> = objects.property(String::class.java)

    // Optional signing (omit -> unsigned hardened APK, align/sign yourself).
    val keystoreFile: RegularFileProperty = objects.fileProperty()
    val keyAlias: Property<String> = objects.property(String::class.java)
    val storePassword: Property<String> = objects.property(String::class.java)
    val keyPassword: Property<String> = objects.property(String::class.java)

    val enforce: Property<Boolean> = objects.property(Boolean::class.java).convention(false)
    val reportUrl: Property<String> = objects.property(String::class.java)
    val reportSecret: Property<String> = objects.property(String::class.java)

    val encryptStrings: Property<Boolean> = objects.property(Boolean::class.java).convention(true)
    val vmAuto: Property<Boolean> = objects.property(Boolean::class.java).convention(false)
    val vmMethods: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())
    val vmInclude: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())
    val vmMax: Property<Int> = objects.property(Int::class.java).convention(15)

    val shellTraps: Property<Boolean> = objects.property(Boolean::class.java).convention(true)
    val copyrightHolder: Property<String> =
        objects.property(String::class.java).convention(ShellTraps.DEFAULT_HOLDER)
    val obfuscateRuntime: Property<Boolean> = objects.property(Boolean::class.java).convention(true)

    /** Optional task names/paths this task depends on (e.g. `assembleRelease`). */
    val dependsOn: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())
}

/** Configuration for `hardenRetrace` (annotate stack traces with source jar from the mapping). */
open class RetraceSpec @Inject constructor(objects: ObjectFactory) {
    val mappingFile: RegularFileProperty = objects.fileProperty()

    /** Stack trace file; when omitted, stdin is read. */
    val traceFile: RegularFileProperty = objects.fileProperty()

    /** Annotated output; when omitted, the result is printed to standard output. */
    val outputFile: RegularFileProperty = objects.fileProperty()
}
