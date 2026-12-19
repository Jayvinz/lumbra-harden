import org.gradle.api.tasks.bundling.Jar

plugins {
    java
    application
    // With `includeBuild("../..")` no version is needed; when resolved from mavenLocal use
    // `id("top.jayvin.lumbra.harden") version "1.0.0"`.
    id("top.jayvin.lumbra.harden")
}

group = "com.example.demo"
version = "1.0.0"

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

application {
    mainClass.set("com.example.demo.Main")
}

harden {
    jvm {
        // `jar` produces the input; the provider carries the task dependency automatically.
        inputJar.set(tasks.named<Jar>("jar").flatMap { it.archiveFile })
        outputJar.set(layout.buildDirectory.file("harden/jvm-client-hardened.jar"))
        // Protect the entry point + internals; `internal.keep.**` is excluded on purpose so the
        // example also shows that excluded classes stay readable in the jar.
        includes.set(listOf("com.example.demo.Main", "com.example.demo.internal.**"))
        excludes.set(listOf("com.example.demo.internal.keep.**"))
        encryptStrings.set(true)
        enforce.set(false)
        // T3-desktop (opt-in, same switches as Android): eligible tiny static methods in
        // Greeting (message / checksum) are compiled to LMBV programs stored as @vm/<n>.
        vmAuto.set(true)
        vmMax.set(15)
        mappingOut.set(layout.buildDirectory.file("harden/harden-mapping.txt"))
    }
}

tasks.register<JavaExec>("runHardened") {
    group = "application"
    description = "Runs the hardened jar with the harden boot class loader."
    dependsOn("hardenJvm")
    mainClass.set("com.example.demo.Main")
    classpath = files(layout.buildDirectory.file("harden/jvm-client-hardened.jar"))
    jvmArgs("-Djava.system.class.loader=harden.jvm.BootClassLoader", "-XX:+DisableAttachMechanism")
}
