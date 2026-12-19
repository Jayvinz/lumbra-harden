package harden.gradle

import org.gradle.testfixtures.ProjectBuilder
import org.junit.Test
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class HardenPluginTest {
    @Test
    fun `registers extension and four hardening tasks`() {
        val project = ProjectBuilder.builder().build()
        project.plugins.apply("top.jayvin.lumbra.harden")

        val ext = project.extensions.getByType(HardenExtension::class.java)
        assertNotNull(ext)
        for (name in listOf("hardenJvm", "hardenJvmImage", "hardenAndroidApk", "hardenRetrace")) {
            val task = project.tasks.findByName(name)
            assertNotNull(task, "expected task $name")
            assertEquals("harden", task.group)
        }
    }

    @Test
    fun `block helpers configure nested specs`() {
        val project = ProjectBuilder.builder().build()
        project.plugins.apply("top.jayvin.lumbra.harden")
        val ext = project.extensions.getByType(HardenExtension::class.java)
        ext.jvm { it.includes.add("com.example.dsl.**") }
        ext.jvmImage { it.enforce.set(true) }
        ext.android { it.vmAuto.set(true) }
        ext.retrace { it.mappingFile.set(File(project.projectDir, "harden-mapping.txt")) }

        assertEquals(listOf("com.example.dsl.**"), ext.jvm.includes.get())
        assertTrue(ext.jvmImage.enforce.get())
        assertTrue(ext.android.vmAuto.get())
        assertNotNull(ext.retrace.mappingFile.orNull)
    }

    @Test
    fun `extension values flow into task conventions`() {
        val project = ProjectBuilder.builder().build()
        project.plugins.apply("top.jayvin.lumbra.harden")
        val ext = project.extensions.getByType(HardenExtension::class.java)
        val input = File(project.projectDir, "app.jar").apply { writeText("placeholder") }
        ext.jvm.inputJar.set(input)
        ext.jvm.includes.add("com.example.app.**")
        ext.reportUrl.set("https://example.invalid/events")
        ext.android.inputApk.set(File(project.projectDir, "app.apk"))
        ext.android.splitApks.from(File(project.projectDir, "split-x86_64.apk"))

        val jvm = project.tasks.getByName("hardenJvm") as HardenJvmTask
        assertEquals(input, jvm.inputJar.get().asFile)
        assertEquals(listOf("com.example.app.**"), jvm.includes.get())
        assertEquals("https://example.invalid/events", jvm.reportUrl.orNull)
        assertTrue(jvm.outputJar.get().asFile.path.replace('\\', '/').endsWith("harden/${project.name}-hardened.jar"))

        val android = project.tasks.getByName("hardenAndroidApk") as HardenAndroidApkTask
        assertEquals(1, android.splitApks.files.size)
        assertEquals("https://example.invalid/events", android.reportUrl.orNull)
    }
}
