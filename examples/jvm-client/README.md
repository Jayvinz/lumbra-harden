# jvm-client —— 可运行的客户工程接入示例

最小 Java 工程，演示如何把 `top.jayvin.lumbra.harden` 插件接到自己的 jar 构建上：

1. `settings.gradle.kts` 用 `pluginManagement { includeBuild("../..") }` 直接引用本仓库（本地联调）；
2. `build.gradle.kts` 的 `harden { jvm { ... } }` 把 `tasks.jar` 的产物接到 `hardenJvm`；
3. `hardenJvm` 产出 `build/harden/jvm-client-hardened.jar` 与 `build/harden/harden-mapping.txt`；
4. `runHardened` 带 `-Djava.system.class.loader=harden.jvm.BootClassLoader -XX:+DisableAttachMechanism` 运行加固产物。

在本仓库根目录执行（构建插件/核心需要 JDK 17 + Rust + Android SDK/NDK，与主构建相同）：

```bash
./gradlew -p examples/jvm-client run
./gradlew -p examples/jvm-client runHardened
```

两次输出一致（`hello from inside the encrypted container` / `checksum=...` / `open api stays readable`）。检查产物：

```bash
unzip -l examples/jvm-client/build/harden/jvm-client-hardened.jar
# 应有：harden/container.bin、harden/manifest.txt、harden/manifest.sig
#      harden/jvm/BootClassLoader.class、KeyMaterial.class、T4.class、StringVault.class、
#      Vm.class、Vm$Program.class（契约保留）
#      harden/jvm/<单字母>.class（B1-desktop 改名的 runtime 类）、ProprietaryNotice.class 与 26 个陷阱类
#      com/example/demo/internal/keep/PublicApi.class（excludes 保留）
# 不应有：com/example/demo/Main.class、com/example/demo/internal/Greeting.class
# 默认开启 B1-desktop（13 个 runtime 类改名）与 A5-desktop（26 陷阱类 + 声明 + 水印）；
# 需要对照时可设 obfuscateRuntime.set(false) / shellTraps.set(false)
```

示例在 `harden { jvm { ... } }` 里打开了 `vmAuto.set(true)`：`Greeting.message()`（String 常量）与
`Greeting.checksum(int)`（int 算术 + 循环）会被 T3-desktop 改写为 `harden.jvm.Vm.invoke` stub，原始方法体编译为
LMBV 程序存进容器的 `@vm/0`、`@vm/1`（加密条目），任务日志会打印 `2 vm methods`。

接入真实工程时把 `includeBuild("../..")` 换成：

```kotlin
pluginManagement {
    repositories {
        mavenLocal()
        gradlePluginPortal()
        mavenCentral()
    }
}
```

先在本仓库执行 `./gradlew publishToMavenLocal`，再在插件声明上写版本 `version "1.0.0"`。
