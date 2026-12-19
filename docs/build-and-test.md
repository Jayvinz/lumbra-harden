# 构建、测试与实测记录

## 1. 环境要求

| 工具 | 用途 | 说明 |
|---|---|---|
| JDK 17 | Gradle / Kotlin 工具链、桌面运行时（release 17） | `java -version` 17 |
| Rust（cargo） | 编译 `native/t4` → `harden_t4`（桌面 T4 原生核） | Windows 自动定位 MSVC `link.exe` 与 Windows SDK/CRT 的 `LIB`；Linux/macOS 需对应工具链 |
| Android SDK | build-tools（`lib/d8.jar`、`apksigner`、`zipalign`）、platforms（`android.jar`） | 编译 `:runtime-android` 时默认找 `platforms/android-35/android.jar`（其它版本用 `-PandroidJar=<android.jar>`）；`harden android` / 插件任务自动选最新 build-tools 与 platform |
| Android NDK | 编译 `native/android/harden.c` → 4 个 ABI 的 `libharden.so` | `$ANDROID_HOME/ndk/<最新>` 或 `-PndkDir=<dir>`；用 NDK clang（`aarch64-linux-android28` 等 target） |
| Python 3 | 仅 `report-server/` 测试与运行 | 只用标准库 |
| Gradle 8.9 | wrapper 自带 | `./gradlew` |

SDK 解析顺序（`core/build.gradle.kts`）：`-PandroidSdk=<dir>` → `ANDROID_HOME` → `ANDROID_SDK_ROOT` →
仓库根 `local.properties` 的 `sdk.dir`。Android runtime 模块的 `android.jar` 解析顺序：`-PandroidJar=<path>` →
`<sdk>/platforms/android-35/android.jar` → 同上的 SDK 路径；找不到会给出明确报错。

> 只有**从源码构建本仓库**才需要 Rust 与 NDK（native 资源会打进 `:core` / `:runtime-jvm` 的 jar）。
> 客户端通过 `publishToMavenLocal` 或内部仓库消费插件时不需要这些工具链。

## 2. 常用命令

```bash
# CLI 分发（core/build/install/harden/bin/harden 或 bin/harden.bat）
./gradlew :core:installDist
./gradlew :core:distZip

# 全量测试（core 59 例 + gradle 插件 4 例）
./gradlew :core:test :gradle-plugin:test

# 只跑某一组
./gradlew :core:test --tests "*ShellTrapsTest*"
./gradlew :gradle-plugin:test --tests "*HardenPluginTest*"

# 上报服务端测试（8 例）
cd report-server && python -m unittest -v test_report_server

# 发布插件与库到 mavenLocal（group top.jayvin.lumbra，version 1.0.0）
./gradlew publishToMavenLocal

# 客户工程示例（实际构建 + 加固 + 运行加固 jar）
./gradlew -p examples/jvm-client run
./gradlew -p examples/jvm-client runHardened
```

### Windows 环境变量过大时

`gradlew` 用 `xargs` 解析 JVM 参数，环境块超过 Win32 上限会报 `xargs: environment is too large for exec`。
可清空非必要环境变量后再跑（保留必需项）：

```bash
WIN_TMP="$(cygpath -w "$(mktemp -d)")"
env -i PATH="$PATH" HOME="$HOME" GRADLE_USER_HOME="G:\.gradle" \
  ANDROID_HOME="D:\Android\Sdk" TMP="$WIN_TMP" TEMP="$WIN_TMP" \
  HTTP_PROXY="$HTTP_PROXY" HTTPS_PROXY="$HTTPS_PROXY" \
  ./gradlew :core:test :gradle-plugin:test
```

- `TMP` / `TEMP` 必须是 Windows 路径（`cygpath -w`），否则 Kotlin 编译器可能写 `C:\Windows\kotlin-compiler-*.alive` 失败；
- `GRADLE_USER_HOME` 缺失时 Gradle 会静默回退 `~/.gradle`，导致“依赖明明有缓存却找不到”；
- **代理只注入单次命令的环境变量，不要写进 `gradle.properties` 或任何全局配置**（代理一关所有下载全挂）。
  在 CI/公司网络下按需导出 `HTTP_PROXY` / `HTTPS_PROXY` 即可。

## 3. 测试清单

### `:core:test`（59 例）

- 容器往返 / AAD 绑定 / 篡改拒绝、Ed25519 raw key、`KeyMaterial` 生成（`route()` 按需生成、`enforce()/reportUrl()/`
  `reportSecret()` 两端值、Android 不生成 `eventLog()`、**master 不在 KeyMaterial 中**、`reportSecret` 明文常量不出现）、
  映射文件往返与堆栈帧来源注释；
- Android 强制策略 `EnforcePolicy`、二进制 manifest `debuggable` 解析、事件日志 30 秒去重与 64 KB 封顶裁剪；
- 字符串表编码、glob 语义、AXML 补丁（真实二进制 manifest fixture）；
- T3 字节码解释器 `VmRuntimeTest`（`calc/label` 翻译后由 `Vm.executeProgram` 执行：分支/算术/UTF-8 字符串）；
- Xposed 探测 `XposedDetectTest`（4 例：干净 classloader 无信号、合成 `XposedBridge` 类 → `xposed-class`、无关合成类
  不触发、`XposedBridge`/`org.lsposed.*`/`LSPHooker_`/`EdHooker_` 堆栈帧 → `xposed-stack:<token>`）；
- 壳陷阱 `ShellTrapsTest`（2 例：26 类 = 20 诱饵 + 4 拟真 + `ProprietaryNotice` + 噪声；自定义 holder 声明/水印；
  同 seed 可复现、异 seed 变化；`--no-shell-traps` 关闭后无陷阱/声明/水印但保留 runtime）；
- B1 `BootstrapRemapTest`（1 例：4 个 ASM 合成类含 package-private 内部类；只改名非契约类与方法、保留契约名、
  输出同包、旧名 0 残留、改名字节码在真实 JVM `URLClassLoader` 里链接执行成功、同 seed 稳定/异 seed 不同）；
- JVM 端到端（javac 编译 demo → 加固 → 子 JVM 真实运行：缺 `-D` 起不来、缺 attach 开关只报 stderr、`-agentlib:jdwp`
  只报信号、改容器/换容器拒绝加载、改 manifest.sig 只报信号仍可运行、jar 内无明文类与 LDC 字符串、带 JNA 5.14.0
  子 JVM 无误报、host jar 内嵌已 patch 的 `harden_t4` 原生库）；
- 桌面 T3 `JvmVmVirtualizerTest`（3 例：白名单翻译——`mix`/`pick`/`nullOrName`/`sum`/`isEven`/`noop`/`wide`/`switchy`
  被改写为 `Vm.invoke` stub、原算术/switch 指令与字符串常量从类中消失、`complex`（`new StringBuilder`）与
  `guarded`（try-catch）原样保留，并用 `Vm.executeProgram` 与原始类逐值比对（含循环、负数、位运算、null 返回、
  long、switch）；显式 `class#method`、`vmInclude` 前缀、`vmMax` 上限与关闭态；加固 jar 端到端——`@vm/0..7` 容器
  条目、清单覆盖 `Vm`/`Vm$Program`、`vmAuto` 与 `vmMethods` 两种方式运行输出与原 jar 一致、默认关闭不产生 `@vm/` 条目）；
- 桌面 T3 扩展 `JvmVmExtendedOpsTest`（3 例：① int 补全——`IDIV/IREM` 含 `MIN_VALUE/-1` 与除零 `ArithmeticException`、
  `I2B/I2C/I2S`、`TABLESWITCH`/`LOOKUPSWITCH` 与循环内 switch、`IF_ACMP`/`IFNULL`；② long/float/double——算术、移位、
  `LCMP/FCMPL/FCMPG/DCMPL/DCMPG`（含 NaN/±∞/-0.0）、全部数值转换（含 NaN/饱和）、long/double 参数与返回值、
  多参数槽位布局；③ 静态成员——`GETSTATIC/PUTSTATIC` 全部基本类型 + String、`DUP`/`DUP2` 复合赋值、`<clinit>` 初始化、
  `INVOKESTATIC` 同类 private / 其他类 package-private / JDK `Math`/`Integer`、包装器适配（byte/short/char/boolean）、
  受检与非受检异常透传、字符串 intern 引用相等；直调桥验证——调用方类内生成 `harden$vm$<tag>$<n>` helper 且含
  `INVOKESTATIC demo/Helper.add` 直调指令、`vm.bridgeClasses()` 生成实现 `harden/jvm/VmBridge` 的桥类（`INSTANCE` +
  `call(I[Ljava/lang/Object;I)Ljava/lang/Object;`）、容器内含 `demo/HardenVmBridge*` 条目；加固 jar 端到端 34 个方法
  虚拟化后 plain 与 hardened 输出逐行一致）；
- 桌面加固 v2 `JvmDesktopHardeningTest`（5 例：B1-desktop 13 类改名 + debug 剥除、契约类保留（含 `Vm`/`Vm$Program`/
  `VmBridge`）、清单覆盖 20 个 runtime 条目 + 1 个 native 库哈希且逐一匹配、`harden_t4` 无 `Java_harden_jvm_T4_*` 导出但有 `JNI_OnLoad`、
  26 个 `harden.jvm` 陷阱类含声明/水印/container 与 native 拟真；篡改 AesGcm 条目 → report-only 报
  `runtime-class-modified` 继续运行、enforce 构建 exit 87 并落事件日志；`JAVA_TOOL_OPTIONS` 隐藏 JDWP →
  `env-agent-option`；`--no-runtime-obfuscation`/`--no-shell-traps` 关闭后保留旧 runtime 名且无陷阱；两次构建的
  runtime 改名布局与水印不同）；
- 多 jar 统一容器、伪造 jpackage 镜像、正式包强制策略（exit 87 + 本地 JSONL、本地 HTTP 收到带 nonce 与
  `X-Harden-Timestamp`/`X-Harden-Signature` 且 HMAC 一致的 POST、report-only 不写日志）、桌面延迟复检 3 例
  （首检 4 秒后每 10 秒周期复检；Windows 调试器附加的 2 例带 `assumeTrue`，Linux/macOS 跳过）；
- Android 合成 APK 集成（真实 D8 产 bootstrap dex、T2 字符串改写且 payload 无明文、T3 虚拟化 ≥1 个方法、`@strings`/
  `@vm/` 条目、`libharden.so` 无占位符且嵌入构建 master、无 `Java_harden_android_*` 导出但有 `JNI_OnLoad`、bootstrap
  dex 含契约类名不含被 B1 改名的非契约类名、含 `xposed-class` 串与 A3 拟真特征串、`libharden.so` 含 Xposed 类名与
  maps token、旧签名删除、manifest 改写、`libharden.so` 只加给已有 ABI 或空 lib 时 4 ABI；split APK 加固与
  ABI 去重单测）。

### `:gradle-plugin:test`（4 例）

- `HardenPluginTest` ×3：注册 `harden` 扩展与四个任务；`jvm { }` / `android { }` 等嵌套块辅助方法可配置；
  扩展值流动到任务 convention（`inputJar` / `includes` / `reportUrl` / `splitApks` / 默认输出路径）；
- `HardenJvmTaskTest` ×1：临时 javac 编译 + 打 jar（含可被 T3 选中的 `calc(int)`）→ 执行 `hardenJvm`（`vmAuto`）→
  断言产物含 `harden/container.bin` / `harden/manifest.txt` / `harden/jvm/BootClassLoader.class` / `harden/jvm/Vm.class`、
  容器含 `@vm/0` 条目、受保护类被移出、mapping 正确。

### `report-server/test_report_server.py`（8 例）

见 [`report-server.md`](report-server.md)。

## 4. 实测记录（来自 Lumbra 应用工程阶段，工具行为未变）

> 下列数字记录的是同一套代码在 Lumbra 应用（`omniplay/`）上做端到端验证的结果；原始证据文档位于上游
> Lumbra 仓库的 `evidence/harden/`，本仓库保留工具、测试与结论。复现时数字会随 APK/版本变化。

**Android**

- 真实 debug APK（26 dex）：T2 改写 **92,805** 条字符串、T3 选中 **6** 个方法、payload 约 49.1 MB；API 33 小米真机
  （Android 13）与 API 28 x86_64 模拟器 `--route b2` 启动正常（`loader route: b2`，PSS 176 MB vs b1 267 MB）；
- release APK（R8 单 dex，30,667 字符串）：加固后 35.4 MB；API 28 模拟器启动正常；
- AAB → bundletool splits：`adb install-multiple` 4 个 split 后启动 `loader route: b2` 正常；base 不再重复携带 split
  覆盖 ABI 的 `libharden.so`；
- jadx 1.5.3 反编译 bootstrap dex：基线 17 类 / ~84 KB → 43 类 / ~942 KB / 5s / `exit 0`；旧 runtime 名 0 出现、
  `compiled from` 0 条；水印出现在全部 26 个陷阱输出；
- 正向触发：`debugger-connected`、`tracer-pid`、`signature-mismatch`、`maps-hit:frida`（真机 spawn）、
  `maps-hit:lsposed` + `xposed-stack:LSPosed`（真机 LSPosed 模块入作用域）；命中后写 `harden-events.log`（含 nonce，
  无整行路径）并杀进程，30 秒去重；干净启动零误报；
- ART 约束实测：改 bootstrap dex checksum 或诱饵 descriptor → 启动崩（`Out-of-order string_ids` 等），故陷阱保持合法 dex。

**桌面**

- release 镜像（ProGuard + 加固）：64 个 jar 中 15 个命中，**934 类 / 17,688 条字符串**进入同一容器；
  `packageZip`（~97 MB）与 `packageMsi`（~98 MB）成功；`harden-out/` 归档映射与 `harden-build.json`；`Lumbra.exe`
  干净启动无事件日志；
- 缺 `-XX:+DisableAttachMechanism` 启动真实镜像 → exit 87 + 本地 JSONL 事件；Windows 最小调试器下 `SelfCheck.run()`
  报出 4 个 native 信号；
- 桌面 T3（2026-12-19）：`examples/jvm-client` 打开 `vmAuto` 后 `hardenJvm` 日志 `2 vm methods`（`Greeting.message` /
  `checksum`），`run` 与 `runHardened` 输出一致（`checksum=-513607657`）；CLI `--vm-auto` 冒烟 3 个方法 / 容器 6 条
  （3 类 + 3 `@vm`），加固产物运行输出一致；示例 jar 内 `Vm.class`/`Vm$Program.class` 存在且清单含其 `runtime=` 哈希；
- 桌面 T3 扩展（2026-12-19）：`JvmVmExtendedOpsTest` 覆盖 ① int 补全 / ② long/float/double / ③ 静态字段 +
  `INVOKESTATIC`（含异常透传与 intern 语义）；静态成员改走生成 `VmBridge` + 调用方类内直调 helper（无逐次反射；
  实测 800 万次循环静态调用边际开销约 21 → 约 3 ns/次，整个循环约 57–59 → 约 26 ns/次）；加固 jar 端到端把
  `Ops`/`State`/`Caller`/`Helper`/`Init` 共 34 个方法虚拟化后，plain 与 hardened 输出逐行一致；`:core:test` 56 →
  **59 例**、`:gradle-plugin:test` 4 例全过；
- Linux/macOS 原生探测与 cargo 构建未实机验证。

## 5. 发布与版本

- 版本在根 `build.gradle.kts` 统一设置（`allprojects { group = "top.jayvin.lumbra"; version = "1.0.0" }`）；
  改版本时同步更新 `README.md` 与 `CHANGELOG.md`。
- `./gradlew publishToMavenLocal` 发布前确认 `:core:jar` 内已带 `native/android/<abi>/libharden.so` 与
  `harden/runtime/runtime-android.jar`，`:runtime-jvm:jar` 内已带 `harden/jvm/native/<tag>/harden_t4.*`。
- 本仓库当前不包含 GitHub Actions 工作流；把加固接入应用发布流水线的示例见
  [`integration.md`](integration.md#6-ci-接入示例)。
