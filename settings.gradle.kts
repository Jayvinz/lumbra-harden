pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
        google()
    }
}

dependencyResolutionManagement {
    repositories {
        mavenCentral()
        google()
    }
}

rootProject.name = "lumbra-harden"

// Standalone hardening toolchain: build-side library + CLI (:core), the two runtime jars
// (:runtime-jvm, :runtime-android), and the client-facing Gradle plugin (:gradle-plugin).
include(":core")
include(":runtime-jvm")
include(":runtime-android")
include(":gradle-plugin")
