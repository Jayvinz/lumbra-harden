# lumbra-harden

桌面 JVM 与 Android 的自研加固 / 反调试工具链，独立 Gradle 工程，可作为：

- **独立 CLI**（`harden jvm` / `jvm-image` / `android` / `retrace`）；
- **Gradle 插件**（`top.jayvin.lumbra.harden`，给待加固的客户工程直接接入）；
- **库**（`:core`：`JvmHardener` / `AppImageHardener` / `AndroidHardener` / `SplitApkHardener` / `HardenMapping` 等）。

> 仓库初始为**私有**。工具从 Lumbra 应用仓库中拆出独立演进；应用侧如何接入见
> [`docs/integration.md`](docs/integration.md)。

## 能力一览

| 能力 | 桌面 JVM（jar / jpackage 镜像） | Android APK |
|---|---|---|
| 类/字节码容器 | T1：命中类移出 jar，AES-256-GCM 加密进 `harden/container.bin`，Ed25519 签名清单 | 所有 `classes*.dex` 加密进 `assets/harden/payload.bin` |
| 字符串加密 | T2：`LDC "..."` → `StringVault.get(id)`（默认开） | T2：smali 往返把 `const-string` 改为 `StringVault.get(id)`（默认开） |
| 小 VM 虚拟化 | T3（可选，默认关）：`JvmVmVirtualizer` 把白名单内的静态方法（int-like/long/float/double 与引用/数组参数和返回；常量、局部变量、`POP/POP2/DUP/DUP2`、int 算术含 `IDIV/IREM` 与窄化转换、long/float/double 算术/转换/比较、分支、`TABLESWITCH/LOOKUPSWITCH`、`GETSTATIC/PUTSTATIC`、`INVOKESTATIC`；拒绝实例成员、`new`、数组创建/访问、try-catch、monitor、invokedynamic）编译为 `LMBV` 程序存容器加密条目 `@vm/<n>`，原方法替换为 `harden.jvm.Vm.invoke` stub（`--vm-auto` / `--vm-method` / `--vm-include` / `--vm-max`；在 T2 之前执行）。静态成员不走反射：每包生成一个 `VmBridge` 实现，调用方类内生成直调 helper（原始 `GETSTATIC/PUTSTATIC/INVOKESTATIC` 指令），VM 直接传寄存器数组+基址，无逐次分配/拷贝 | T3：极小静态方法翻译为 `LMBV` 字节码，`Vm.invoke` 解释执行（`--vm-auto` / `--vm-method`） |
| 原生解密核 | T4：Rust `harden_t4`，HKDF + AES-GCM + 全平台原生调试探测；每构建 master patch 进 `.rodata`；加载前校验 jar 内哈希 | T4：`libharden.so`（C，自带 SHA-256/HMAC/HKDF/AES-GCM），master patch 进 `.harden_master` |
| 动态注册 / 隐藏导出 | A1：`JNI_OnLoad` + `RegisterNatives`（导出表仅 `JNI_OnLoad`，无 `Java_harden_jvm_T4_*` 符号）；原生库以 0700/0600 私有临时文件加载，POSIX 上加载后立即 unlink | A1：`JNI_OnLoad` + `RegisterNatives`，库内无 `Java_harden_android_*` 符号 |
| 运行时保护 | 自定义 `BootClassLoader`、启动参数/环境变量/类加载器自检、签名清单（容器 + 每个 runtime 类 + native 库哈希）、4 秒首检 + 每 10 秒周期复检、强制策略（exit 87） | 全屏 `AppComponentFactory` 接管；b2（unlinked fd，`/proc/self/fd/N`）/ b1（`InMemoryDexClassLoader`）/ disk 三级路由，失败自动降级并双重校验 |
| 反调试 / 环境检测 | 启动参数、`JAVA_TOOL_OPTIONS`/`_JAVA_OPTIONS`/`JDK_JAVA_OPTIONS` 隐藏 agent、类加载器替换；T4 原生探测 Windows（IsDebuggerPresent / NtQueryInformationProcess / 硬件断点 / 已加载模块 token 扫描）、Linux（TracerPid / `/proc/self/maps` token / `LD_PRELOAD`）、macOS（`P_TRACED` / dyld 镜像 token / `DYLD_INSERT_LIBRARIES`）；JNA 仅作 T4 不可用时的回退 | `Debug.isDebuggerConnected`、`TracerPid`、`/proc/self/maps` 扫描（frida/gadget/liblief/riru/xposed/lsposed/liblsp/libzygisk/zygisk）、签名证书 pin、Xposed/LSPosed class + 堆栈 + native `FindClass` 信号、4 秒延迟复检 |
| 壳陷阱 / 水印 / 声明 | A2/A3/A5：host jar `harden.jvm` 下 26 个无人引用陷阱类（20 诱饵 + 4 拟真，诱饵优先复用被改名的旧 runtime 类名如 `SelfCheck`/`Container`/`Enforcer`，拟真 loader/bridge 指向 `harden/container.bin` 与 `harden_t4`）+ `ProprietaryNotice` + 噪声；每构建随机命名/switch 规模；每构建水印 `LUMBRA-WM-<16 hex>` 写进全部 26 类与清单；真实版权/禁止逆向声明（默认 holder `Lumbra`，可配） | A2/A3/A5：26 个无人引用陷阱类（20 假 key 诱饵 + 4 拟真 + `ProprietaryNotice` + 噪声），每构建随机命名/switch 规模；每构建水印 `LUMBRA-WM-<16 hex>`；真实版权/禁止逆向声明（默认 holder `Lumbra`，可配） |
| bootstrap 运行时混淆 | B1：13 个非契约 runtime 类/方法/字段改名为同包每构建随机短名（`harden.jvm.<字母>`）并剥 debug 信息；契约 `BootClassLoader`/`KeyMaterial`/`T4`/`StringVault`/`Vm`/`VmBridge` 保留 | B1：13 个非契约 runtime 类/方法/字段改名为每构建随机短名并剥 debug 信息；契约名保留 |
| 上报与强制策略 | 本地 JSONL + 可选 HMAC 签名 HTTP POST + `halt(87)` | 本地 JSONL + 可选签名 POST + 杀进程；release（非 debuggable）自动 enforce |
| 签名 | — | 可选 `zipalign` + `apksigner`（v2/v3），keystore 证书 SHA-256 自动 pin；split APK 补 `libharden.so` 并同钥重签 |
| 多 jar / 镜像 | `jvm-image`：扫描 `app/` 下全部 jar，命中类汇入 host jar 的单一容器，并追加 launcher 参数 | — |
| 上报服务端 | `report-server/`：Python 标准库 + SQLite，`/event` HMAC + 时间窗 + nonce 防重放 + 聚合 CLI | 同左 |
| 接入方式 | CLI + Gradle 插件（`hardenJvm` / `hardenJvmImage`）+ 示例工程 | CLI + Gradle 插件（`hardenAndroidApk`，含 splits）+ 接入模板 |

**实测基线（来自 Lumbra 工程，详见 `docs/architecture.md` 与 `docs/build-and-test.md`）**：26 dex 真实 debug APK →
T2 改写 92,805 条字符串、T3 选中 6 个方法、payload 49,117,865 字节；jadx 1.5.3 反编译 bootstrap dex 从 17 类 / ~84 KB
变为 43 类 / ~942 KB（exit 0）；API 33 小米真机（Android 13）与 API 28 模拟器 `loader route: b2` 启动正常；LSPosed / Frida
spawn 均正向触发并写事件日志后杀进程；桌面 release 镜像（ProGuard 后）15/64 jar、934 类、17,688 条字符串进同一容器，
`packageZip` / `packageMsi` 干净启动。桌面加固 v2（2026-12-19）：示例客户工程 `hardenJvm` 输出
「13 runtime classes renamed / 26 trap classes」并 `runHardened` 输出一致；篡改任一 runtime 类触发
`runtime-class-modified`，enforce 构建 exit 87 且事件日志落盘；`JAVA_TOOL_OPTIONS` 隐藏 JDWP 触发
`env-agent-option`；`llvm-objdump -p` 确认 `harden_t4.dll` 导出表仅 `JNI_OnLoad`。桌面 T3（2026-12-19）：示例
`hardenJvm` 日志 `2 vm methods`（`Greeting.message` / `checksum` 改写为 `Vm.invoke` stub，原方法体进入 `@vm/0`/`@vm/1`），
`run` 与 `runHardened` 输出一致；CLI `--vm-auto` 冒烟 3 个方法（含被 includes 命中的 `PublicApi`），加固产物同样可运行。
桌面 T3 扩展（2026-12-19）：补齐 int 语义（`IDIV/IREM`、`I2B/I2C/I2S`、`TABLESWITCH/LOOKUPSWITCH`）、
long/float/double（算术、转换、`LCMP/FCMPL/FCMPG/DCMPL/DCMPG`、NaN/±∞）与静态字段 + `INVOKESTATIC`
（每包生成 `VmBridge` + 调用方类内直调 helper，无逐次反射；类初始化、访问控制、包装器适配、原异常透传
均按调用方字节码语义）；`:core:test` 59 例（新增 `JvmVmExtendedOpsTest` 3 例）。实测同一 800 万次
循环调用静态 helper 的虚拟化方法：静态调用边际开销从约 21 ns/次（反射）降到约 3 ns/次（与一条 VM 指令
同量级），整个循环从约 57–59 ns/次降到约 26 ns/次（约 2.2×；无静态调用的同构循环约 23 ns/次）。

## 仓库结构

```
lumbra-harden/
├── core/                构建侧库 + CLI（Kotlin 17，application 插件；`:core:installDist` 产出 bin/harden）
├── gradle-plugin/       客户工程 Gradle 插件 `top.jayvin.lumbra.harden`（:hardenJvm/:hardenJvmImage/:hardenAndroidApk/:hardenRetrace）
├── runtime-jvm/         桌面运行时（Java 17，零第三方依赖；BootClassLoader / Container / StringVault / Vm / SelfCheck / T4 ...）
├── runtime-android/     Android 运行时（Java 8 字节码，仅依赖 android.jar 编译：HardenAppComponentFactory / T4 / StringVault / Vm ...）
├── native/
│   ├── android/harden.c libharden.so 源码：T4 原生加密核 + JNI OnLoad 注册 + 反调试探测
│   └── t4/              Rust crate `harden-t4`：桌面 T4（HKDF + AES-GCM + Windows 原生探测）
├── report-server/       Python 标准库上报服务端 + 聚合 CLI + unittest（8 例）
├── examples/
│   ├── jvm-client/      可运行的客户工程示例（应用 Gradle 插件 → hardenJvm → 运行加固 jar）
│   └── android-client/  待加固 Android 工程的接入模板（build.gradle.kts 片段 + 说明）
├── docs/                详细文档（见下）
├── gradlew / gradle/    Gradle 8.9 wrapper（Gradle 工程根即本仓库根）
└── README.md
```

Lumbra 主仓库把本仓库作为 git submodule 挂在 `harden/`（`git submodule update --init` 拉取；CI 需只读 PAT
`HARDEN_REPO_TOKEN` 检出私有子模块），单一源改动流程见 [`docs/integration.md` §1.1](docs/integration.md#11-作为-git-submodule-接入主工程自用)。

## 快速开始

环境要求：**JDK 17**；从源码构建还需要 **Rust（cargo）** 与 **Android SDK（含 NDK、build-tools、platform）**。
设置 `ANDROID_HOME`（或仓库根 `local.properties` 的 `sdk.dir`，或 `-PandroidSdk=...`）。

```bash
# 1) 构建独立 CLI（产物 core/build/install/harden/）
./gradlew :core:installDist
./gradlew :core:installDist   # 或 :core:distZip 打 zip
core/build/install/harden/bin/harden --help

# 2) 跑测试（core 59 例 + 插件 4 例；report-server 另有 8 例）
./gradlew :core:test :gradle-plugin:test
python -m unittest -v test_report_server        # 在 report-server/ 目录

# 3) 发布 Gradle 插件与库到 mavenLocal（供其他工程通过 mavenLocal() 接入）
./gradlew publishToMavenLocal
```

**命令行（Android 示例）**

```bash
harden android \
  --input app-release-unsigned.apk --output app-hardened.apk \
  --route auto --enforce \
  --vm-auto --vm-include "com.example.app." --vm-max 15 \
  --copyright-holder "Example Studio" \
  --ks release.jks --ks-alias release \
  --ks-pass "pass:..." --key-pass "pass:..."
```

完整参数见 [`docs/cli.md`](docs/cli.md)。

**Gradle 插件（客户工程接入最小示例）**

```kotlin
// settings.gradle.kts（本地联调：直接 include 本仓库；或先 publishToMavenLocal 后用 mavenLocal()）
pluginManagement { includeBuild("../lumbra-harden") }

// build.gradle.kts
plugins {
    java
    id("top.jayvin.lumbra.harden")   // 发布到 mavenLocal 时写 version "1.0.0"
}

harden {
    jvm {
        inputJar.set(tasks.named<Jar>("jar").flatMap { it.archiveFile })
        outputJar.set(layout.buildDirectory.file("harden/app-hardened.jar"))
        includes.set(listOf("com.example.app.**"))
        mappingOut.set(layout.buildDirectory.file("harden/harden-mapping.txt"))
    }
}
```

可运行示例：[`examples/jvm-client`](examples/jvm-client)（`./gradlew runHardened`）。Android 接入模板见
[`examples/android-client`](examples/android-client)。插件 DSL 全量说明见 [`docs/gradle-plugin.md`](docs/gradle-plugin.md)。

## 详细文档

| 文档 | 内容 |
|---|---|
| [`docs/architecture.md`](docs/architecture.md) | 设计架构、容器二进制格式、桌面/Android 运行时路由、反调试信号、壳陷阱与混淆、上报协议 |
| [`docs/cli.md`](docs/cli.md) | 独立 CLI 全部子命令与参数、环境变量、输出字段、退出行为 |
| [`docs/gradle-plugin.md`](docs/gradle-plugin.md) | Gradle 插件接入方式、四个任务与 `harden { }` DSL 完整参考、示例 |
| [`docs/integration.md`](docs/integration.md) | **待加固客户工程接入指南**：前置条件、Android/桌面接入步骤、签名与 CI、验证与排障 |
| [`docs/security-boundaries.md`](docs/security-boundaries.md) | 诚实边界清单、威胁模型、下一阶段重点 C1 设备包装密钥（尚未实施） |
| [`docs/build-and-test.md`](docs/build-and-test.md) | 源码构建、测试清单、实测记录、发布到 mavenLocal、常见环境问题 |
| [`docs/report-server.md`](docs/report-server.md) | 事件上报服务端部署、签名协议、聚合 CLI |
| [`CHANGELOG.md`](CHANGELOG.md) | 版本记录（1.0.0 初始独立版本交付清单） |

## 当前状态与下一阶段重点

- 当前版本 **1.0.0**（从 Lumbra 应用仓库拆出后的首个独立版本）+ 未发布变更：桌面加固 v2、桌面 T3 小 VM
  与其扩展（int 补全 / long/float/double / 静态成员直调桥），见 `CHANGELOG.md`。
- **2026-12-19 桌面阶段已收尾**：桌面端 v2（B1/A5/声明与每构建水印/清单完整性/跨平台原生探测）、桌面 T3 小 VM
  及其三档扩展（静态成员走生成的直调桥，无逐次反射）定稿为当前基线并冻结。已知性能边界经确认接受：静态调用
  边际开销约 3 ns/次（与一条 VM 指令同量级）；虚拟化方法整体仍是解释执行（同构空循环约 23 ns/次 vs 原生
  <1 ns/次），T3 定位为可选的小工具方法方案（默认关），热路径慎用。本阶段不再继续扩 T3 范围。
- 保护链条里**唯一的治本项**已立项为下一阶段重点 **C1 设备包装密钥**：master 不再随包，首启由密钥服务用
  设备硬件密钥（Android Keystore 不可导出公钥）包装后下发，解出的 M 只驻内存。当前 master 仍 patch 在 native 库
  的 `.rodata`/`.harden_master` 中，静态提取后仍可离线解密容器，且同一构建所有安装共用一把。方案、代价、开工与验收
  清单见 [`docs/security-boundaries.md`](docs/security-boundaries.md) 的 C1 章节。
- 当前明确未做：Linux/macOS 实机验证；GitHub Actions 远端实跑（本仓库含工具，不含应用的发布流水线）；iOS / 其他平台。

## 使用边界提醒

本工具用于**自有软件**的防逆向与完整性加固，不应用于规避第三方许可、绕过安全机制或未授权分析他人软件。
壳内声明/水印是合规信号与溯源手段，不是技术阻断；加固不改变软件本身的安全漏洞，发布前仍应完成常规安全审计。
