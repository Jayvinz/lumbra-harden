package harden.gradle

import org.gradle.api.Plugin
import org.gradle.api.Project
import java.io.File

/**
 * Gradle plugin `top.jayvin.lumbra.harden`.
 *
 * Registers `hardenJvm`, `hardenJvmImage`, `hardenAndroidApk` and `hardenRetrace`, each wired to
 * its block in the `harden { ... }` extension. A task is skipped when its block has no input
 * configured, so applying the plugin does not affect a project until the client opts in.
 */
class HardenPlugin : Plugin<Project> {
    override fun apply(project: Project) {
        val ext = project.extensions.create("harden", HardenExtension::class.java, project.objects)
        val envSecret = project.providers.environmentVariable("HARDEN_REPORT_SECRET")

        project.tasks.register("hardenJvm", HardenJvmTask::class.java) { t ->
            t.group = "harden"
            t.description = "Hardens a desktop JVM jar (encrypted container + string vault + signed manifest)."
            t.inputJar.convention(ext.jvm.inputJar)
            t.outputJar.convention(
                ext.jvm.outputJar.orElse(project.layout.buildDirectory.file("harden/${project.name}-hardened.jar"))
            )
            t.includes.convention(ext.jvm.includes)
            t.excludes.convention(ext.jvm.excludes)
            t.encryptStrings.convention(ext.jvm.encryptStrings)
            t.enforce.convention(ext.jvm.enforce)
            t.reportUrl.convention(ext.jvm.reportUrl.orElse(ext.reportUrl))
            t.reportSecret.convention(ext.jvm.reportSecret.orElse(ext.reportSecret).orElse(envSecret))
            t.eventLog.convention(ext.jvm.eventLog)
            t.obfuscateRuntime.convention(ext.jvm.obfuscateRuntime)
            t.shellTraps.convention(ext.jvm.shellTraps)
            t.copyrightHolder.convention(ext.jvm.copyrightHolder)
            t.vmAuto.convention(ext.jvm.vmAuto)
            t.vmMethods.convention(ext.jvm.vmMethods)
            t.vmInclude.convention(ext.jvm.vmInclude)
            t.vmMax.convention(ext.jvm.vmMax)
            t.mappingOut.convention(ext.jvm.mappingOut)
            t.onlyIf { ext.jvm.inputJar.isPresent }
            t.dependsOn(ext.jvm.dependsOn)
        }

        project.tasks.register("hardenJvmImage", HardenJvmImageTask::class.java) { t ->
            t.group = "harden"
            t.description = "Hardens a jpackage / Compose Desktop app image (multi-jar container + launcher flags)."
            t.sourceImage.convention(ext.jvmImage.sourceImage)
            t.image.convention(ext.jvmImage.image)
            t.includes.convention(ext.jvmImage.includes)
            t.excludes.convention(ext.jvmImage.excludes)
            t.encryptStrings.convention(ext.jvmImage.encryptStrings)
            t.enforce.convention(ext.jvmImage.enforce)
            t.reportUrl.convention(ext.jvmImage.reportUrl.orElse(ext.reportUrl))
            t.reportSecret.convention(ext.jvmImage.reportSecret.orElse(ext.reportSecret).orElse(envSecret))
            t.eventLog.convention(ext.jvmImage.eventLog)
            t.obfuscateRuntime.convention(ext.jvmImage.obfuscateRuntime)
            t.shellTraps.convention(ext.jvmImage.shellTraps)
            t.copyrightHolder.convention(ext.jvmImage.copyrightHolder)
            t.vmAuto.convention(ext.jvmImage.vmAuto)
            t.vmMethods.convention(ext.jvmImage.vmMethods)
            t.vmInclude.convention(ext.jvmImage.vmInclude)
            t.vmMax.convention(ext.jvmImage.vmMax)
            t.mappingOut.convention(ext.jvmImage.mappingOut)
            t.buildInfoOut.convention(ext.jvmImage.buildInfoOut)
            t.onlyIf { ext.jvmImage.image.isPresent }
            t.dependsOn(ext.jvmImage.dependsOn)
        }

        project.tasks.register("hardenAndroidApk", HardenAndroidApkTask::class.java) { t ->
            t.group = "harden"
            t.description = "Hardens an Android APK (payload container + bootstrap dex + libharden.so + optional signing)."
            t.inputApk.convention(ext.android.inputApk)
            t.outputApk.convention(
                ext.android.outputApk.orElse(project.layout.buildDirectory.file("harden/${project.name}-hardened.apk"))
            )
            t.splitApks.from(ext.android.splitApks)
            t.androidSdk.convention(ext.android.androidSdk)
            t.buildToolsDir.convention(ext.android.buildToolsDir)
            t.platformJar.convention(ext.android.platformJar)
            t.workDir.convention(
                ext.android.workDir.orElse(project.layout.buildDirectory.dir("harden/android-work"))
            )
            t.factoryClass.convention(ext.android.factoryClass)
            t.minApi.convention(ext.android.minApi)
            t.route.convention(ext.android.route)
            t.certSha256.convention(ext.android.certSha256)
            t.keystoreFile.convention(ext.android.keystoreFile)
            t.keyAlias.convention(ext.android.keyAlias)
            t.storePassword.convention(ext.android.storePassword)
            t.keyPassword.convention(ext.android.keyPassword)
            t.enforce.convention(ext.android.enforce)
            t.reportUrl.convention(ext.android.reportUrl.orElse(ext.reportUrl))
            t.reportSecret.convention(ext.android.reportSecret.orElse(ext.reportSecret).orElse(envSecret))
            t.encryptStrings.convention(ext.android.encryptStrings)
            t.vmAuto.convention(ext.android.vmAuto)
            t.vmMethods.convention(ext.android.vmMethods)
            t.vmInclude.convention(ext.android.vmInclude)
            t.vmMax.convention(ext.android.vmMax)
            t.shellTraps.convention(ext.android.shellTraps)
            t.copyrightHolder.convention(ext.android.copyrightHolder)
            t.obfuscateRuntime.convention(ext.android.obfuscateRuntime)
            t.dependsOn(ext.android.dependsOn)
            t.onlyIf { ext.android.inputApk.isPresent }
            // Split outputs sit next to their inputs (<name>.hardened.apk); declare them so the
            // task's up-to-date check covers them too.
            t.outputs.files(
                ext.android.splitApks.elements.map { locations ->
                    locations.map { loc ->
                        val f = loc.asFile
                        File(f.parentFile, f.name.removeSuffix(".apk") + ".hardened.apk")
                    }
                }
            )
        }

        project.tasks.register("hardenRetrace", HardenRetraceTask::class.java) { t ->
            t.group = "harden"
            t.description = "Annotates a Java stack trace with source jar attribution from a harden mapping."
            t.mappingFile.convention(ext.retrace.mappingFile)
            t.traceFile.convention(ext.retrace.traceFile)
            t.outputFile.convention(ext.retrace.outputFile)
            t.onlyIf { ext.retrace.mappingFile.isPresent }
        }
    }
}
