plugins {
    `java-library`
    `maven-publish`
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(17)
    options.encoding = "UTF-8"
}

dependencies {
    // Optional: JNA is NOT shipped in the runtime jar and is not required. NativeProbe only loads
    // JnaProbe when the host application already has JNA on its classpath (the desktop app image
    // does, via libs.jna 5.14.0); otherwise native probes degrade to no-ops.
    compileOnly("net.java.dev.jna:jna:5.14.0")
    testImplementation("junit:junit:4.13.2")
}

// T4 native security core (Rust cdylib): carries the per-build AES-256 master key placeholder and
// performs HKDF-SHA256 + AES-256-GCM decryption under JNI. Built for the host platform with cargo
// and packaged as a classpath resource so the hardener can patch the key into each host jar.
val t4Manifest = rootProject.file("native/t4/Cargo.toml")
val t4SrcDir = rootProject.file("native/t4/src")
val t4ResourcesDir = layout.buildDirectory.dir("generated/t4-resources")
val t4TargetDir = layout.buildDirectory.dir("t4-target")

val hostOs = System.getProperty("os.name").lowercase()
val hostArch = System.getProperty("os.arch").lowercase()
val t4PlatformTag = when {
    hostOs.contains("win") -> "windows-x64"
    hostOs.contains("mac") || hostOs.contains("darwin") ->
        if (hostArch.contains("aarch64") || hostArch.contains("arm64")) "macos-arm64" else "macos-x64"
    else -> if (hostArch.contains("aarch64") || hostArch.contains("arm64")) "linux-arm64" else "linux-x64"
}
val t4LibName = when {
    hostOs.contains("win") -> "harden_t4.dll"
    hostOs.contains("mac") || hostOs.contains("darwin") -> "libharden_t4.dylib"
    else -> "libharden_t4.so"
}

val buildT4Native by tasks.registering {
    group = "build"
    description = "Builds the Rust T4 native security core for the host platform (cargo)."
    inputs.file(t4Manifest)
    inputs.dir(t4SrcDir)
    outputs.dir(t4ResourcesDir)
    doLast {
        val cargo = System.getenv("CARGO") ?: "cargo"
        val outDir = t4ResourcesDir.get().asFile
        outDir.deleteRecursively()
        val cmd = listOf(
            cargo, "build", "--release",
            "--manifest-path", t4Manifest.absolutePath,
            "--target-dir", t4TargetDir.get().asFile.absolutePath,
        )
        val pb = ProcessBuilder(cmd).redirectErrorStream(true)
        if (hostOs.contains("win")) {
            // Git Bash / MSYS puts GNU coreutils' link.exe first in PATH; rustc needs MSVC's.
            // Locate MSVC link.exe by scanning Visual Studio installs (works even in a stripped env
            // where vswhere cannot run because SystemRoot/ProgramFiles are absent).
            var linkPath: String? = null
            val vsRoots = listOf(
                File("C:/Program Files (x86)/Microsoft Visual Studio"),
                File("C:/Program Files/Microsoft Visual Studio"),
            )
            outer@ for (root in vsRoots) {
                for (year in root.listFiles()?.filter { it.isDirectory }.orEmpty()) {
                    for (edition in year.listFiles()?.filter { it.isDirectory }.orEmpty()) {
                        for (msvc in File(edition, "VC/Tools/MSVC").listFiles()?.filter { it.isDirectory }.orEmpty()) {
                            val cand = File(msvc, "bin/Hostx64/x64/link.exe")
                            if (cand.isFile) {
                                linkPath = cand.absolutePath
                                break@outer
                            }
                        }
                    }
                }
            }
            if (linkPath != null) {
                val env = pb.environment()
                // Explicit linker override: rustc resolves bare "link.exe" through PATH, which in
                // Git Bash environments hits GNU coreutils' link.exe instead of MSVC's.
                env["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER"] = linkPath
                val pathKey = env.keys.firstOrNull { it.equals("Path", ignoreCase = true) } ?: "PATH"
                env[pathKey] = File(linkPath).parentFile.absolutePath + File.pathSeparator + (env[pathKey] ?: "")
                // Windows SDK + MSVC CRT libs for link.exe.
                val libDirs = ArrayList<String>()
                val sdkRoot = File("C:/Program Files (x86)/Windows Kits/10/Lib")
                val sdkVer = sdkRoot.listFiles()?.filter { it.isDirectory }?.maxByOrNull { it.name }
                if (sdkVer != null) {
                    libDirs.add(File(sdkVer, "um/x64").absolutePath)
                    libDirs.add(File(sdkVer, "ucrt/x64").absolutePath)
                }
                // link.exe is <MSVC version>/bin/Hostx64/x64/link.exe; libs live in <version>/lib/x64.
                val msvcVersionDir = File(linkPath).parentFile.parentFile.parentFile.parentFile
                val msvcLib = File(msvcVersionDir, "lib/x64")
                if (msvcLib.isDirectory) libDirs.add(msvcLib.absolutePath)
                if (libDirs.isNotEmpty()) {
                    val libKey = env.keys.firstOrNull { it.equals("Lib", ignoreCase = true) } ?: "LIB"
                    env[libKey] = libDirs.joinToString(";") + ";" + (env[libKey] ?: "")
                }
                logger.info("harden T4 linker: {}", linkPath)
            } else {
                logger.warn("harden T4: no MSVC link.exe found; relying on PATH")
            }
        }
        val p = pb.start()
        val out = p.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
        if (p.waitFor() != 0) {
            throw GradleException("harden T4 native build failed (cargo required):\n$out")
        }
        val produced = File(t4TargetDir.get().asFile, "release/$t4LibName")
        if (!produced.isFile) throw GradleException("cargo did not produce $produced")
        val dest = File(outDir, "harden/jvm/native/$t4PlatformTag/$t4LibName")
        dest.parentFile.mkdirs()
        produced.copyTo(dest, overwrite = true)
    }
}

sourceSets {
    main {
        resources.srcDir(t4ResourcesDir)
    }
}

tasks.named("processResources") {
    dependsOn(buildT4Native)
}

// The runtime jar is the exact artifact that the hardener copies into hardened jars
// (minus the KeyMaterial placeholder, which is replaced by a build-time generated class).
// No bundled third-party dependencies: it must run inside any consumer's jlink image.
publishing {
    publications {
        create<MavenPublication>("maven") {
            from(components["java"])
            artifactId = "lumbra-harden-runtime-jvm"
        }
    }
}
