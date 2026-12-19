package harden.gradle

import harden.core.ContainerReader
import org.gradle.testfixtures.ProjectBuilder
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.jar.JarOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class HardenJvmTaskTest {
    @Test
    fun `hardenJvm task produces container runtime and mapping`() {
        val tmp = Files.createTempDirectory("harden-plugin-jvm").toFile()
        try {
            val src = File(tmp, "src/com/example/demo/internal/Greeting.java")
            src.parentFile.mkdirs()
            src.writeText(
                """
                package com.example.demo.internal;
                public final class Greeting {
                    public static String message() { return "hello from the vault"; }
                    public static int calc(int n) {
                        int s = 0;
                        for (int i = 1; i <= n; i++) s += i;
                        return s;
                    }
                }
                """.trimIndent()
            )
            val classesDir = File(tmp, "classes").apply { mkdirs() }
            val compiler = ToolProvider.getSystemJavaCompiler()
            assertNotNull(compiler, "tests require a JDK")
            val rc = compiler.run(null, null, null, "-d", classesDir.absolutePath, src.absolutePath)
            assertEquals(0, rc)

            val inJar = File(tmp, "demo.jar")
            JarOutputStream(inJar.outputStream()).use { out ->
                out.putNextEntry(ZipEntry("com/example/demo/internal/Greeting.class"))
                out.write(File(classesDir, "com/example/demo/internal/Greeting.class").readBytes())
                out.closeEntry()
            }

            val project = ProjectBuilder.builder().withProjectDir(tmp).build()
            project.plugins.apply("top.jayvin.lumbra.harden")
            val ext = project.extensions.getByType(HardenExtension::class.java)
            val outDir = File(tmp, "out")
            ext.jvm.inputJar.set(inJar)
            ext.jvm.outputJar.set(File(outDir, "demo-hardened.jar"))
            ext.jvm.includes.add("com.example.demo.**")
            ext.jvm.vmAuto.set(true)
            ext.jvm.mappingOut.set(File(outDir, "harden-mapping.txt"))

            val task = project.tasks.getByName("hardenJvm") as HardenJvmTask
            task.harden()

            val outJar = File(outDir, "demo-hardened.jar")
            assertTrue(outJar.isFile)
            val entries = ZipFile(outJar).use { zip ->
                zip.entries().asSequence().map { it.name }.toList()
            }
            assertTrue("harden/container.bin" in entries, "container entry expected, got $entries")
            assertTrue("harden/manifest.txt" in entries)
            assertTrue("harden/jvm/BootClassLoader.class" in entries)
            assertTrue("harden/jvm/Vm.class" in entries)
            assertFalse("com/example/demo/internal/Greeting.class" in entries)

            val container = ZipFile(outJar).use { zip ->
                zip.getInputStream(zip.getEntry("harden/container.bin")).use { it.readBytes() }
            }
            val containerEntries = ContainerReader.parse(container).second.map { it.name }
            assertTrue("@vm/0" in containerEntries, "T3 program entry expected, got $containerEntries")

            val mapping = File(outDir, "harden-mapping.txt").readText()
            assertTrue(mapping.contains("com.example.demo.internal.Greeting"), mapping)
            assertTrue(mapping.contains("demo.jar"), mapping)
        } finally {
            tmp.deleteRecursively()
        }
    }
}
