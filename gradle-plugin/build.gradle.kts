import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("org.jetbrains.kotlin.jvm")
    `java-gradle-plugin`
    `maven-publish`
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    // The plugin calls the build-side library directly (JvmHardener, AppImageHardener,
    // AndroidHardener, SplitApkHardener, HardenMapping); runtime-jvm comes transitively.
    implementation(project(":core"))

    testImplementation("junit:junit:4.13.2")
    testImplementation(kotlin("test"))
}

gradlePlugin {
    plugins {
        create("lumbraHarden") {
            id = "top.jayvin.lumbra.harden"
            implementationClass = "harden.gradle.HardenPlugin"
            displayName = "Lumbra Harden"
            description =
                "Hardening tasks for desktop JVM jars / jpackage app images and Android APKs " +
                    "(encrypted class container, string vault, tiny VM, anti-debug checks)."
        }
    }
}

tasks.test {
    testLogging {
        events("passed", "skipped", "failed")
        showStandardStreams = false
    }
}
