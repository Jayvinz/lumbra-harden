# Gradle 插件参考（`top.jayvin.lumbra.harden`）

插件模块 `:gradle-plugin` 直接依赖 `:core`，把四个加固入口注册为 Gradle 任务，并把配置集中在
`harden { ... }` 扩展里。适合“待加固客户工程”在自己的构建里就地接入（不需要单独装 CLI）。

## 1. 引入插件

### 方式 A：本地联调（composite build，免发布）

```kotlin
// settings.gradle.kts
pluginManagement {
    includeBuild("../lumbra-harden")          // 指向本仓库根目录
    repositories {
        gradlePluginPortal()
        mavenCentral()
        google()
    }
}
```

```kotlin
// 需要应用插件的模块 build.gradle.kts（如 app / app-desktop）
plugins {
    id("top.jayvin.lumbra.harden")            // includeBuild 时不要写 version
}
```

### 方式 B：从 mavenLocal 解析（已发布）

在本仓库先执行 `./gradlew publishToMavenLocal`（发布 `:gradle-plugin` 及其依赖 `:core`、`:runtime-jvm`，
版本由根 `build.gradle.kts` 的 `version` 决定，当前 `1.0.0`，group `top.jayvin.lumbra`）。

```kotlin
// settings.gradle.kts
pluginManagement {
    repositories {
        mavenLocal()
        gradlePluginPortal()
        mavenCentral()
        google()
    }
}
```

```kotlin
plugins {
    id("top.jayvin.lumbra.harden") version "1.0.0"
}
```

> 插件运行时会解析传递依赖：`:core`（ASM 9.7、smali/baksmali 2.5.2）、`:runtime-jvm`、Kotlin stdlib。
> 这些来自 `mavenCentral()` / Gradle 缓存；需要联网时请配置好代理环境变量（只注入单次构建，不要写进构建配置）。

## 2. 任务总览

插件注册以下四个任务（`group = "harden"`）。**每个任务只在对应配置块有输入时执行**，未配置的块会让任务被跳过，
所以给工程加插件本身没有副作用。

| 任务 | 对应配置块 | 作用 | 何时被跳过 |
|---|---|---|---|
| `hardenJvm` | `harden { jvm { ... } }` | 单个可执行/普通 jar 的容器 + 字符串加密 + 运行时注入 | `inputJar` 未设置 |
| `hardenJvmImage` | `harden { jvmImage { ... } }` | jpackage / Compose Desktop 应用镜像原地或从暂存副本加固 | `image` 未设置 |
| `hardenAndroidApk` | `harden { android { ... } }` | APK 加固（payload、bootstrap dex、壳陷阱、B1、可选签名/splits） | `inputApk` 未设置 |
| `hardenRetrace` | `harden { retrace { ... } }` | 用 mapping 给堆栈帧标注来源 jar | `mappingFile` 未设置 |

所有任务都是标准 Gradle 任务：支持 `--rerun-tasks`、增量/最新检查（输入/输出已声明；修改配置或输入会重跑）、
`-x`、以及 `dependsOn` 属性。`hardenJvm` / `hardenJvmImage` / `hardenAndroidApk` 的每个属性也可直接在任务上覆盖
（例如 `tasks.named<HardenAndroidApkTask>("hardenAndroidApk") { ... }`，仅当你在构建脚本里能访问插件类时）。

## 3. `harden { }` 扩展

```kotlin
harden {
    reportUrl.set("https://harden-events.example.com/event")   // 默认上报地址（各块可覆盖）
    reportSecret.set(providers.environmentVariable("HARDEN_REPORT_SECRET")) // 也可只设这个环境变量

    jvm { ... }
    jvmImage { ... }
    android { ... }
    retrace { ... }
}
```

### 3.1 `jvm { }`

| 属性 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `inputJar` | `RegularFileProperty` | — | 待加固 jar（必需） |
| `outputJar` | `RegularFileProperty` | `build/harden/<project>-hardened.jar` | 必须与输入不同 |
| `includes` | `ListProperty<String>` | `[]` | 必需；点分类名 glob（列表项内也可逗号分隔） |
| `excludes` | `ListProperty<String>` | `[]` | 排除的类名 glob |
| `encryptStrings` | `Property<Boolean>` | `true` | T2 字符串加密 |
| `enforce` | `Property<Boolean>` | `false` | 命中信号写日志/上报并 halt(87) |
| `reportUrl` | `Property<String>` | 扩展级 `reportUrl` | 上报地址 |
| `reportSecret` | `Property<String>` | 扩展级 / `HARDEN_REPORT_SECRET` | 上报 HMAC 密钥 |
| `eventLog` | `Property<String>` | 运行时默认 | 事件日志路径（baked 进 KeyMaterial） |
| `obfuscateRuntime` | `Property<Boolean>` | `true` | B1-desktop：非契约 runtime 类改名 + 剥 debug |
| `shellTraps` | `Property<Boolean>` | `true` | A5-desktop：26 个陷阱类 + `ProprietaryNotice` + 水印 |
| `copyrightHolder` | `Property<String>` | `Lumbra` | 桌面声明类的版权持有人 |
| `vmAuto` | `Property<Boolean>` | `false` | T3-desktop 自动挑选白名单内的静态方法（int 补全 / long/float/double / `GETSTATIC`/`PUTSTATIC`/`INVOKESTATIC`，详见 `docs/cli.md`） |
| `vmMethods` | `ListProperty<String>` | `[]` | T3-desktop 显式方法 `class#method`（与 Android 同格式） |
| `vmInclude` | `ListProperty<String>` | `[]` | T3-desktop 自动挑选的类名前缀（空 = 全部受保护类） |
| `vmMax` | `Property<Int>` | `15` | T3-desktop 虚拟化方法上限（0 关闭） |
| `mappingOut` | `RegularFileProperty` | — | 写 `harden-mapping.txt` |
| `dependsOn` | `ListProperty<String>` | `[]` | 追加任务依赖（用 provider 绑定输入时通常不必设） |

### 3.2 `jvmImage { }`

| 属性 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `sourceImage` | `DirectoryProperty` | — | 未加固的原始 app 镜像；设置后每次先清空 `image` 再复制 |
| `image` | `DirectoryProperty` | — | 目标 app 镜像根（必需；其下有 `app/` 和 `<Name>.cfg`） |
| `includes` / `excludes` | `ListProperty<String>` | `[]` | 同 `jvm`；跨 `app/` 全部 jar 匹配 |
| `encryptStrings` / `enforce` | `Property<Boolean>` | `true` / `false` | 同 `jvm` |
| `reportUrl` / `reportSecret` | `Property<String>` | 扩展级 / env | 同 `jvm` |
| `eventLog` | `Property<String>` | 运行时默认 | 建议写 `<AppName>/harden-events.log`（相对平台 app-data 根） |
| `obfuscateRuntime` / `shellTraps` | `Property<Boolean>` | `true` / `true` | 同 `jvm`（B1-desktop / A5-desktop） |
| `copyrightHolder` | `Property<String>` | `Lumbra` | 同 `jvm` |
| `vmAuto` / `vmMethods` / `vmInclude` / `vmMax` | 同 `jvm` | `false` / `[]` / `[]` / `15` | T3-desktop（跨 `app/` 全部命中类，`@vm/<n>` 汇入同一容器） |
| `mappingOut` | `RegularFileProperty` | — | 映射文件归档（随包产物之外） |
| `buildInfoOut` | `RegularFileProperty` | — | 发布元数据 JSON 归档（不含密钥） |
| `dependsOn` | `ListProperty<String>` | `[]` | 例如暂存任务名 |

### 3.3 `android { }`

| 属性 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `inputApk` | `RegularFileProperty` | — | 输入 APK（必需；`.aab` 会被拒绝） |
| `outputApk` | `RegularFileProperty` | `build/harden/<project>-hardened.apk` | 加固输出 APK |
| `splitApks` | `ConfigurableFileCollection` | 空 | split APK 集合；输出为各输入同目录 `<name>.hardened.apk` |
| `androidSdk` | `DirectoryProperty` | env `ANDROID_HOME`/`ANDROID_SDK_ROOT` | Android SDK 根 |
| `buildToolsDir` | `DirectoryProperty` | SDK 下最新 build-tools | 含 `lib/d8.jar` 的 build-tools |
| `platformJar` | `RegularFileProperty` | SDK 下最新 `platforms/*/android.jar` | 平台 jar |
| `workDir` | `DirectoryProperty` | `build/harden/android-work` | 中间目录，任务开始时清空 |
| `factoryClass` | `Property<String>` | `harden.android.HardenAppComponentFactory` | 写入 manifest 的 factory |
| `minApi` | `Property<Int>` | `28` | D8 `--min-api` |
| `route` | `Property<String>` | `auto` | `auto`/`b1`/`b2`/`disk` |
| `certSha256` | `Property<String>` | — | 显式证书 DER SHA-256 hex；覆盖 keystore 自动值 |
| `keystoreFile` | `RegularFileProperty` | — | 签名 keystore；不设则输出未签名 APK |
| `keyAlias` | `Property<String>` | — | 设置了 keystore 时必需 |
| `storePassword` | `Property<String>` | — | 设置了 keystore 时必需（建议读 env/gradle property，不要硬编码） |
| `keyPassword` | `Property<String>` | 同 `storePassword` | key 密码 |
| `enforce` | `Property<Boolean>` | `false` | 强制策略（release 非 debuggable APK 即使 false 也自动 enforce） |
| `reportUrl` / `reportSecret` | `Property<String>` | 扩展级 / env | 事件上报 |
| `encryptStrings` | `Property<Boolean>` | `true` | T2 |
| `vmAuto` | `Property<Boolean>` | `false` | T3 自动挑选 |
| `vmMethods` | `ListProperty<String>` | `[]` | 显式 T3 方法 `class#method` |
| `vmInclude` | `ListProperty<String>` | `[]` | T3 自动挑选的类名前缀 |
| `vmMax` | `Property<Int>` | `15` | T3 方法上限（0–64） |
| `shellTraps` | `Property<Boolean>` | `true` | A2/A3/A5 陷阱/声明/水印 |
| `copyrightHolder` | `Property<String>` | `Lumbra` | 声明中的版权方 |
| `obfuscateRuntime` | `Property<Boolean>` | `true` | B1 运行时改名/去 debug |
| `dependsOn` | `ListProperty<String>` | `[]` | 例如 `assembleRelease` |

> `keystoreFile` 同时启用 `zipalign` + `apksigner`（v2/v3）并用该证书自动做运行时签名 pin；
> `splitApks` 的重加固与重签也依赖 keystore，无 keystore 时 split 原样不动。
> 任务会把 split 的输出文件 `<name>.hardened.apk` 声明为输出，便于最新检查。

### 3.4 `retrace { }`

| 属性 | 类型 | 说明 |
|---|---|---|
| `mappingFile` | `RegularFileProperty` | `harden-mapping.txt`（必需） |
| `traceFile` | `RegularFileProperty` | 堆栈文本；不设则读 stdin（Gradle 下建议设置） |
| `outputFile` | `RegularFileProperty` | 输出文件；不设则打印到标准输出 |

## 4. 完整示例

### 4.1 单 jar（对应 `examples/jvm-client`）

```kotlin
import org.gradle.api.tasks.bundling.Jar

plugins {
    java
    application
    id("top.jayvin.lumbra.harden")
}

harden {
    jvm {
        inputJar.set(tasks.named<Jar>("jar").flatMap { it.archiveFile })
        outputJar.set(layout.buildDirectory.file("harden/app-hardened.jar"))
        includes.set(listOf("com.example.app.Main", "com.example.app.internal.**"))
        excludes.set(listOf("com.example.app.internal.keep.**"))
        encryptStrings.set(true)
        enforce.set(false)
        vmAuto.set(true)                  // T3-desktop（可选，默认关）
        vmMax.set(15)
        mappingOut.set(layout.buildDirectory.file("harden/harden-mapping.txt"))
    }
}
```

启动加固产物（例如 `application` 插件的 `applicationDefaultJvmArgs`）：

```kotlin
application {
    mainClass.set("com.example.app.Main")
    applicationDefaultJvmArgs = listOf(
        "-Djava.system.class.loader=harden.jvm.BootClassLoader",
        "-XX:+DisableAttachMechanism",
    )
}
```

### 4.2 Compose Desktop / jpackage 镜像

```kotlin
// 1) 暂存未加固的 release 镜像（ProGuard 已在之前执行）
val stageImage = tasks.register<Sync>("stageAppImage") {
    dependsOn("createReleaseDistributable")
    from(layout.buildDirectory.dir("compose/binaries/main-release/app"))
    into(layout.buildDirectory.dir("app-staging"))
}

// 2) 加固：从暂存副本重建到 app-hardened
harden {
    jvmImage {
        sourceImage.set(layout.buildDirectory.dir("app-staging/App"))
        image.set(layout.buildDirectory.dir("app-hardened/App"))
        includes.set(listOf("com.example.desktop.**"))
        enforce.set(true)
        eventLog.set("App/harden-events.log")
        mappingOut.set(layout.buildDirectory.file("harden-out/harden-mapping.txt"))
        buildInfoOut.set(layout.buildDirectory.file("harden-out/harden-build.json"))
        dependsOn.add("stageAppImage")
    }
}

// 3) 让安装包任务消费加固后的镜像（按所用打包插件调整）
tasks.matching { it.name == "packageReleaseMsi" || it.name == "packageMsi" }.configureEach {
    dependsOn("hardenJvmImage")
}
```

> 前提：`nativeDistributions { modules("java.management") }`（`SelfCheck` 需要读取 JVM 输入参数）。

### 4.3 Android APK + 签名 + splits

```kotlin
plugins {
    id("com.android.application")
    id("top.jayvin.lumbra.harden")
}

harden {
    android {
        inputApk.set(layout.buildDirectory.file("outputs/apk/release/app-release.apk"))
        outputApk.set(layout.buildDirectory.file("harden/app-hardened.apk"))
        dependsOn.add("assembleRelease")

        // 可选：bundletool 产出的 split APK
        // splitApks.from(layout.buildDirectory.dir("outputs/splits"))

        // 签名信息从环境变量读取
        keystoreFile.set(file(providers.environmentVariable("HARDEN_KS_FILE").get()))
        keyAlias.set(providers.environmentVariable("HARDEN_KS_ALIAS"))
        storePassword.set(providers.environmentVariable("HARDEN_KS_PASS"))
        keyPassword.set(providers.environmentVariable("HARDEN_KEY_PASS"))

        route.set("auto")
        enforce.set(true)
        vmAuto.set(true)
        vmInclude.set(listOf("com.example.app."))
        vmMax.set(15)
        copyrightHolder.set("Example Studio")
    }
}
```

执行 `./gradlew :app:hardenAndroidApk`（或在聚合构建里 `./gradlew hardenAndroidApk`）。
更完整的 Android 接入步骤见 [`integration.md`](integration.md#3-android-客户工程接入) 与
[`examples/android-client`](../examples/android-client)。

### 4.4 retrace

```kotlin
harden {
    retrace {
        mappingFile.set(layout.buildDirectory.file("harden-out/harden-mapping.txt"))
        traceFile.set(layout.projectDirectory.file("crash.txt"))
        outputFile.set(layout.buildDirectory.file("harden-out/crash-annotated.txt"))
    }
}
```

## 5. 发布与版本

- 根 `build.gradle.kts` 设置 `group = "top.jayvin.lumbra"`、`version = "1.0.0"`（所有模块共享）。
- `./gradlew publishToMavenLocal` 发布：
  - `top.jayvin.lumbra:gradle-plugin:1.0.0`（插件实现与 marker `top.jayvin.lumbra.harden:top.jayvin.lumbra.harden.gradle.plugin:1.0.0`）；
  - `top.jayvin.lumbra:lumbra-harden-core:1.0.0`；
  - `top.jayvin.lumbra:lumbra-harden-runtime-jvm:1.0.0`。
- 发到私有/内部 Maven 仓库时，在 `:core`、`:runtime-jvm`、`:gradle-plugin` 增加 `publishing.repositories` 即可；
  插件 POM 已包含对 `:core` 的依赖。
- 插件与 CLI 共用同一 `:core` 版本；升级时一起发版。

## 6. 常见问题

- **`includeBuild` 下插件找不到类**：确认 `includeBuild` 指向的是本仓库根（含 `settings.gradle.kts`），且客户端
  Gradle 版本 ≥ 8.x（本仓库用 8.9 开发）。
- **构建插件工程时报 Android NDK / cargo 缺失**：从源码构建本仓库需要 Rust 与 Android NDK（编 `harden_t4` 与
  `libharden.so`，打进 `:core` 资源）；只消费 `publishToMavenLocal` 产物不需要这些。
- **任务被跳过（SKIPPED）**：说明对应配置块没设输入（`inputJar` / `image` / `inputApk` / `mappingFile`）。
- **密码/密钥出现在构建日志**：`storePassword`/`keyPassword` 标为 `@Internal`，不会进入任务输出或配置缓存键；
  `reportSecret` 只作为输入指纹参与最新检查、不会打印到输出。仍建议只从环境变量或 `~/.gradle/gradle.properties`
  注入，避免写进仓库。
