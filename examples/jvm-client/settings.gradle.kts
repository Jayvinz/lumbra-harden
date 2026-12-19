pluginManagement {
    // Local composite build: the plugin (and its :core dependency) comes from the repo root.
    // For a published workflow replace this with:
    //   repositories { mavenLocal(); gradlePluginPortal(); mavenCentral() }
    includeBuild("../..")
}

dependencyResolutionManagement {
    repositories {
        mavenCentral()
    }
}

rootProject.name = "jvm-client-example"
