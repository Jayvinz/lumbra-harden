import java.io.File
import java.util.Properties
import org.gradle.api.publish.maven.MavenPublication

plugins {
    id("org.jetbrains.kotlin.jvm")
    application
    `maven-publish`
}

/** Resolves the Android SDK dir from -PandroidSdk, env vars, or local.properties (lazy). */
fun androidSdkDir(): File {
    providers.gradleProperty("androidSdk").orNull?.takeIf { it.isNotBlank() }?.let { return File(it) }
    System.getenv("ANDROID_HOME")?.takeIf { it.isNotBlank() }?.let { return File(it) }
    System.getenv("ANDROID_SDK_ROOT")?.takeIf { it.isNotBlank() }?.let { return File(it) }
    val local = rootProject.file("local.properties")
    if (local.isFile) {
        val props = Properties().apply { local.inputStream().use { load(it) } }
        props.getProperty("sdk.dir")?.takeIf { it.isNotBlank() }?.let { return File(it.replace("\\\\", "\\")) }
    }
    throw GradleException(
        "Android SDK not found: set ANDROID_HOME / ANDROID_SDK_ROOT, add sdk.dir to local.properties, " +
            "or pass -PandroidSdk=<dir>"
    )
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation("org.ow2.asm:asm:9.7")
    // T3-desktop: ClassNode/MethodNode tree API for the JVM bytecode mini-VM translator.
    implementation("org.ow2.asm:asm-tree:9.7")
    // B1: ClassRemapper/Remapper to rename non-contract bootstrap runtime classes per build.
    implementation("org.ow2.asm:asm-commons:9.7")
    // Android T2: smali/baksmali round-trip to rewrite const-string instructions inside dex files.
    implementation("org.smali:smali:2.5.2")
    implementation("org.smali:baksmali:2.5.2")
    // Compile-time reference to the runtime (crypto/container format kept in one place at the
    // binary level); the runtime jar is also what gets copied into hardened artifacts.
    implementation(project(":runtime-jvm"))

    testImplementation("junit:junit:4.13.2")
    testImplementation(kotlin("test"))
    // Policy / binary-manifest parsing live in runtime-android (pure Java, no android.* in those
    // two classes) so the JVM test can cover them without a device.
    testImplementation(project(":runtime-android"))
    // Only for the native-probe E2E test: appends JNA 5.14.0 to the child classpath so JnaProbe
    // actually loads on the test host (the runtime jar itself has no JNA dependency).
    testImplementation("net.java.dev.jna:jna:5.14.0")
}

application {
    mainClass.set("harden.cli.MainKt")
    applicationName = "harden"
}

// Ship the prebuilt Android runtime jar inside the tool, so `harden android` is a single command
// with no second Gradle build against the Android SDK.
evaluationDependsOn(":runtime-android")
tasks.processResources {
    from(project(":runtime-android").tasks.named<Jar>("jar").map { it.archiveFile }) {
        into("harden/runtime")
        rename { "runtime-android.jar" }
    }
}

// Build libharden.so (memfd helper for Android loader route B2) with the NDK for every ABI and
// pack it into harden-core resources as /native/android/<abi>/libharden.so. The Android hardener
// copies it into the APK under lib/<abi>/ for the ABIs the APK already ships.
val nativeAndroidOut = layout.buildDirectory.dir("generated/native/android")
val buildAndroidNative by tasks.registering {
    val src = rootProject.file("native/android/harden.c")
    inputs.file(src)
    outputs.dir(nativeAndroidOut)
    doLast {
        val sdkDir = androidSdkDir()
        val ndk = project.findProperty("ndkDir")?.toString()?.let { File(it) }
            ?: File(sdkDir, "ndk").listFiles()?.filter { it.isDirectory }?.maxByOrNull { it.name }
            ?: throw GradleException("Android NDK not found: install one under ${sdkDir}/ndk or pass -PndkDir=")
        val osName = System.getProperty("os.name").lowercase()
        val hostTag = when {
            osName.contains("win") -> "windows-x86_64"
            osName.contains("mac") -> "darwin-x86_64"
            else -> "linux-x86_64"
        }
        val binDir = File(ndk, "toolchains/llvm/prebuilt/$hostTag/bin")
        val clang = File(binDir, if (hostTag.startsWith("windows")) "clang.exe" else "clang")
        if (!clang.isFile) throw GradleException("NDK clang not found: $clang")
        val targets = linkedMapOf(
            "arm64-v8a" to "aarch64-linux-android28",
            "armeabi-v7a" to "armv7a-linux-androideabi28",
            "x86" to "i686-linux-android28",
            "x86_64" to "x86_64-linux-android28",
        )
        val outRoot = nativeAndroidOut.get().asFile
        outRoot.deleteRecursively()
        for ((abi, triple) in targets) {
            val abiDir = File(outRoot, abi).apply { mkdirs() }
            val cmd = listOf(
                clang.absolutePath, "--target=$triple", "-shared", "-fPIC", "-O2",
                "-fvisibility=hidden", "-Wl,--strip-all",
                "-o", File(abiDir, "libharden.so").absolutePath, src.absolutePath,
            )
            val p = ProcessBuilder(cmd).redirectErrorStream(true).start()
            val out = p.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
            if (p.waitFor() != 0) throw GradleException("libharden.so build failed for $abi:\n$out")
        }
    }
}
tasks.processResources {
    dependsOn(buildAndroidNative)
    from(nativeAndroidOut) { into("native/android") }
}

tasks.test {
    // End-to-end tests spawn a child JVM and invoke D8; the SDK path is passed through lazily so
    // configuration still works on machines without an Android SDK for JVM-only tasks.
    doFirst {
        val sdk = providers.gradleProperty("androidSdk").orNull
            ?: System.getenv("ANDROID_HOME")
            ?: System.getenv("ANDROID_SDK_ROOT")
            ?: rootProject.file("local.properties").takeIf { it.isFile }?.let { f ->
                Properties().apply { f.inputStream().use { load(it) } }
                    .getProperty("sdk.dir")?.replace("\\\\", "\\")
            }
        if (!sdk.isNullOrBlank()) systemProperty("harden.test.androidSdk", sdk)
    }
    testLogging {
        events("passed", "skipped", "failed")
        showStandardStreams = false
    }
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            from(components["java"])
            artifactId = "lumbra-harden-core"
        }
    }
}
