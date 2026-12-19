import java.io.File
import java.util.Properties

plugins {
    `java-library`
}

// Android runtime is compiled against the Android SDK stubs only, using the plain Java
// plugin (no AGP). That keeps the toolchain project buildable on a machine without an
// Android Gradle Plugin setup as long as an android.jar is available.
//
// android.jar resolution order:
//   1. -PandroidJar=/path/to/android.jar
//   2. <sdk>/platforms/android-35/android.jar
//   3. $ANDROID_HOME / $ANDROID_SDK_ROOT
//   4. sdk.dir from local.properties next to this project
val androidJar: String = run {
    fun sdkFromEnv(): String? = System.getenv("ANDROID_HOME") ?: System.getenv("ANDROID_SDK_ROOT")
    fun sdkFromLocalProps(): String? {
        val f = rootProject.file("local.properties")
        if (!f.isFile) return null
        return Properties().apply { f.inputStream().use { load(it) } }
            .getProperty("sdk.dir")?.replace("\\\\", "\\")
    }
    providers.gradleProperty("androidJar").orNull
        ?: (sdkFromEnv() ?: sdkFromLocalProps())?.let {
            val direct = File(it, "platforms/android-35/android.jar")
            if (direct.isFile) direct.absolutePath else null
        }
        ?: throw GradleException(
            "android.jar not found. Pass -PandroidJar=<path to android-XX/android.jar> " +
                "or set ANDROID_HOME / ANDROID_SDK_ROOT."
        )
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

tasks.withType<JavaCompile>().configureEach {
    // Java 8 bytecode: everything D8 has to accept for a minSdk 28 app, no desugaring surprises.
    options.release.set(8)
    options.encoding = "UTF-8"
    options.compilerArgs.add("-Xlint:-options")
    classpath = classpath + files(androidJar)
}

dependencies {
    compileOnly(files(androidJar))
}
