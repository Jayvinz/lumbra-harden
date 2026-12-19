# 版本记录

> **2026-12-19 阶段收尾**：下述三个「未发布」条目（桌面加固 v2 → 桌面 T3 小 VM → T3 扩展与静态成员直调桥）已定稿，
> 作为当前桌面端基线并冻结，本阶段不再继续扩 T3 范围。桌面 T3 的性能边界已确认接受：静态调用边际开销约 3 ns/次
> （与一条 VM 指令同量级），虚拟化方法整体仍是解释执行（同构空循环约 23 ns/次 vs 原生 <1 ns/次），仅适合默认关闭的
> 小工具方法。下一阶段重点为 C1 设备包装密钥（见 `docs/security-boundaries.md` §2）。

## 未发布 — 桌面 T3 扩展：int 补全 + long/float/double + 静态成员（2026-12-19）

把桌面 T3 小 VM 的白名单从「int/String 极小方法」扩到三档，仍为可选（默认关）：

- **① 补全 int 语义**：新增 `OP_DIV`/`OP_REM`（除零抛 `ArithmeticException("/ by zero")`，`MIN_VALUE/-1` 语义与 JVM
  一致）、`OP_I2B`/`OP_I2C`/`OP_I2S`；`TABLESWITCH`/`LOOKUPSWITCH` 在翻译期降级为 `OP_IF_EQ_LIT` 比较链 + `GOTO`
  （单 switch 上限 200 case）；新增 `IFNULL/IFNONNULL/IF_ACMPEQ/NE` 引用分支。
- **② long / float / double**：参数、返回、局部变量与操作数栈按 JVM 槽位映射（long/double 占 2 槽、值放第一槽）；
  新增常量（`OP_CONST_LONG/FLOAT/DOUBLE`，位模式编码）、15 条数值转换（`I2L`…`D2F`，含 NaN→0 与饱和）、
  long 算术/位运算/`LCMP`、float/double 算术/`FNEG`/`DNEG`/`FCMPL/FCMPG/DCMPL/DCMPG`（NaN 语义按 JVM）、
  `OP_RETURN_LONG/FLOAT/DOUBLE`；`POP2`/`DUP`/`DUP2` 按槽处理。
- **③ 静态字段与 `INVOKESTATIC`**：`OP_GETSTATIC`/`OP_PUTSTATIC`/`OP_INVOKESTATIC`，成员引用编码进程序常量池
  （`\u0001B\u0001<bridge>\u0001<site>`）。**静态成员不走反射**：翻译器为每个包生成一个 `harden.jvm.VmBridge`
  实现（契约接口，B1 保留；`INSTANCE` + `call(int, Object[], int)` tableswitch 分发），并在调用方类内为每个成员
  访问生成一个包私有 synthetic 直调 helper（内部就是原始 `GETSTATIC`/`PUTSTATIC`/`INVOKESTATIC` 指令，直读 VM
  寄存器数组 `regs[base + slot]`，无参数数组分配/拷贝）；VM 每个池条目解析一次 bridge 实例，之后每次访问只是一次
  接口调用。因此访问控制、nest-mate、类初始化（`<clinit>`）、包装器适配与原异常透传都按调用方字节码语义由 JVM
  直接执行，不再需要 `setAccessible`/`InvocationTargetException` 解包，也没有 JDK 强封装限制。
- **字符串常量 intern**：VM 解析常量池时 `intern()`，保持 `LDC` 字符串的引用相等（`==`）语义。
- **stub 扩展**：参数数组按局部变量槽位布局（long/double 第二槽留空），支持 long/float/double/引用返回拆箱与精确
  `CHECKCAST`（含数组描述符）；`maxStack` 6。
- **性能（实测，800 万次循环调用静态 helper 的虚拟化方法）**：静态调用边际开销从约 21 ns/次（反射）降到约 3 ns/次
  （与一条 VM 指令同量级），整个循环约 57–59 ns/次 → 约 26 ns/次（约 2.2×；无静态调用的同构循环约 23 ns/次）。
  桥接类与 helper 进入容器（`protected classes` 计数不变，`container entries` 每包 +1）。
- **测试**：新增 `JvmVmExtendedOpsTest` 3 例（int/long/float/double 语义逐值对比 + 静态字段/静态调用与异常 +
  加固 jar 端到端 34 方法）；`JvmVmVirtualizerTest` 同步 `wide`/`switchy` 改为可虚拟化；`:core:test` 56 → **59 例**，
  `:gradle-plugin:test` 4 例；示例 `examples/jvm-client` 输出不变（`2 vm methods`）；`JvmDesktopHardeningTest` 契约类
  清单加入 `VmBridge`（runtime 条目 19 → 20）。
- **边界**：实例成员、`new`、数组创建/访问、`CHECKCAST/INSTANCEOF`、try-catch、monitor、`invokedynamic` 仍拒绝；
  静态成员 helper/bridge 在解密后的调用方类里会暴露被访问的静态成员符号（控制流与参数仍在 VM 程序内）；
  虚拟化方法整体仍是解释执行（同构空循环约 23 ns/次 vs 原生 <1 ns/次），T3 仍只适合小工具方法、非热路径；
  `INVOKESTATIC` 目标本身被虚拟化时是嵌套 VM 调用；默认关闭不变。

## 未发布 — 桌面 JVM T3 小 VM（2026-12-19）

补齐桌面端与 Android 最大的能力差：JVM 字节码级小 VM 虚拟化。

- **T3-desktop（可选，默认关，`--vm-auto` / `--vm-method` / `--vm-include` / `--vm-max` / `--no-vm`）**：
  新增 `JvmVmVirtualizer`（ASM tree API），把白名单内的极小静态方法（int/String 参数与返回、常量、局部变量、
  int 算术/位运算、简单分支与循环；拒绝字段/对象/invoke/异常/switch/long/float/double/数组）翻译为与 Android 相同的
  `LMBV` 寄存器字节码，存容器加密条目 `@vm/<n>`（info `lumbra-harden/v1/v/<n>`、AAD `lumbra-harden/v1/av/<n>`）；
  原方法替换为 `Vm.invoke(id, Object[])` stub（装箱参数 → 调用 → 拆箱返回）。翻译前对整个方法做栈深度数据流模拟，
  合流不一致、栈下溢、不可达代码、越界局部变量与超限一律拒绝并保留原方法（fail-closed）。T3 在 T2 之前执行，
  虚拟化方法里的字符串进入 VM 常量池，不再留在类常量池/`@strings`。
- **运行时 `harden.jvm.Vm`**：按需经 `Container.open`（HKDF + AES-256-GCM 在 T4 native 内）解密并缓存程序，解释执行
  `LMBV`；新增 `OP_CONST_NULL=7`（Android `harden.android.Vm` 同步支持），指令集 1–50 与 Android 共用。
  `harden/jvm/Vm` 与 `harden/jvm/Vm$Program` 为契约类：B1-desktop 保留原名，签名清单 `runtime=` 哈希覆盖它们
  （runtime 条目 17 → 19）。
- **CLI / Gradle 插件**：`harden jvm` / `harden jvm-image` 与 `harden { jvm { } / jvmImage { } }` 新增 `--vm-auto`、
  `--vm-method`、`--vm-include`、`--vm-max`、`--no-vm` 与对应 DSL 属性（`vmAuto`/`vmMethods`/`vmInclude`/`vmMax`）；
  输出与 `harden-build.json` 增加 `virtualizedMethods` / `vmPrograms`。
- **示例**：`examples/jvm-client` 打开 `vmAuto`，`Greeting.message()` 与 `Greeting.checksum(int)` 走 T3
  （任务日志 `2 vm methods`，`run` 与 `runHardened` 输出一致）。
- **测试**：新增 `JvmVmVirtualizerTest` 3 例（白名单翻译与复杂方法拒绝 + 与原始类逐值比对；显式/前缀/上限/关闭；
  加固 jar 端到端 `@vm/` 条目与输出一致）；`:core:test` 53 → **56 例**，`:gradle-plugin:test` 4 例（`hardenJvm`
  任务测试覆盖 `vmAuto` 与 `@vm/0`）。
- **边界**：T3 只覆盖白名单内极小静态方法，其余方法仍是可读 JVM 字节码；默认关闭（与 Android 一致，需显式开启）；
  每次调用有装箱与解释开销；只替换方法体，不做类改名或控制流混淆。
- **文档**：`docs/integration.md` §1.1 记录 Lumbra 主仓库以 git submodule（`harden/`）方式接入本仓库的初始化、
  升级与 CI 私有子模块检出（`HARDEN_REPO_TOKEN`）流程。

## 未发布 — 桌面 JVM 加固 v2（2026-12-19）

对齐 Android 侧已有能力，补齐桌面 JVM 的静态对抗与反调试：

### 桌面 JVM

- **B1-desktop 运行时混淆（默认开，`--no-runtime-obfuscation` 关）**：`JvmRuntimeRemap` 把 13 个非契约 runtime 类
  （`SelfCheck`/`Container`/`Enforcer`/`EventReporter`/`NativeProbe`/`JnaProbe`/`AesGcm`/`Hkdf` 及其嵌套类）改名
  为同包每构建随机单字母 `harden.jvm.<a..z>`，同步改方法/字段名并剥除全部 runtime 类的 `SourceFile`/行号/局部变量表；
  契约 `BootClassLoader`/`KeyMaterial`/`T4`/`StringVault` 保留（JNA 接口方法名、`Runnable.run` 等平台覆盖保留）。
- **签名清单扩展**：`harden/manifest.txt` 新增 `runtime=<条目>=<sha256>`（每个 runtime 类 + 生成的 KeyMaterial）、
  `native=<资源>=<sha256>`（patch 后 T4 库）与 `watermark=`；`SelfCheck` 逐条比对 jar 条目哈希，被改报
  `runtime-class-modified:<条目>`、缺失报 `runtime-class-missing:<条目>`。
- **A5-desktop 壳陷阱 / 声明 / 水印（默认开，`--no-shell-traps` 关，`--copyright-holder` 可配）**：
  `ShellTraps.generateEntries(..., desktop=true)` 在 host jar 的 `harden.jvm` 下生成 26 个无人引用类
  （20 诱饵优先复用被改名的旧 runtime 类名 + 4 拟真：loader 指向 `harden/container.bin`、bridge 指向 `harden_t4`
  并声明同签名 native 方法、guard/reporter 保留 maps token 与 `.invalid` 上报 URL；`ProprietaryNotice`；噪声），
  每构建水印 `LUMBRA-WM-<16 hex>` 写进全部 26 类与清单；新结果字段 `shellTrapClasses/Methods/Bytes/Watermark`、
  `runtimeObfuscatedClasses`。
- **A1-desktop 动态注册**：`harden_t4` 改为 `JNI_OnLoad` + `RegisterNatives` 绑定 `T4.open`/`T4.probe`，导出表只剩
  `JNI_OnLoad`（`llvm-objdump -p` 实测）；`T4` 加载前校验 jar 条目哈希（清单 `native=` 不匹配/缺失则拒绝加载），
  临时目录随机名 + POSIX 0700/0600、加载后立即 unlink（Windows `deleteOnExit`）。
- **反调试扩展**：
  - `SelfCheck` 新增 `JAVA_TOOL_OPTIONS`/`_JAVA_OPTIONS`/`JDK_JAVA_OPTIONS` 隐藏 agent/JDWP 检查
    （`env-agent-option:<变量名>`）与系统类加载器身份检查（`unexpected-system-class-loader:<实际类名>`）；
    延迟复检从「4 秒一次」改为「4 秒首检后每 10 秒周期复检」。
  - Rust `T4.probe()` 补齐 Linux（`TracerPid`、`/proc/self/maps` token、`LD_PRELOAD`）与 macOS（`P_TRACED`、
    dyld 镜像 token、`DYLD_INSERT_LIBRARIES`）；Windows 新增已加载模块名 token 扫描（`native-module-hit:<token>`）；
    JNA 探测退为 T4 不可用时的回退。
- **CLI / Gradle 插件**：`harden jvm` / `harden jvm-image` 与 `harden { jvm { } / jvmImage { } }` 新增
  `--no-shell-traps` / `--copyright-holder` / `--no-runtime-obfuscation` 与对应 DSL 属性；输出与 `harden-build.json`
  增加 `runtimeObfuscatedClasses` / `shellTrapClasses` / `shellTrapWatermark`。
- **测试**：新增 `JvmDesktopHardeningTest` 5 例；`:core:test` 48 → **53 例**、`:gradle-plugin:test` 4 例；
  `ShellTraps` Android 输出保持逐字节不变（domain 串仅桌面端加 `jvm-` 前缀）。
- **边界（详见 `docs/security-boundaries.md` 第 19 条）**：完整性校验与导出隐藏属同进程自证，可被同时改掉校验代码的
  分析者绕过；Linux/macOS 原生探测未实机验证；Windows 模块 token 扫描只验证干净路径。（T3-desktop 已在后续未发布变更补齐。）

## 1.0.0（2026-12-19）— 初始独立版本

工具链从 Lumbra 应用仓库拆出为独立私有仓库（`lumbra-harden`），并补齐客户工程接入能力。
本版本对应的加固能力全景（即上一阶段在 Lumbra 上完成并实测的全部内容）如下：

### 桌面 JVM（jar / jpackage 镜像）

- **T1 容器**：命中类移入 AES-256-GCM 加密的 `harden/container.bin`，Ed25519 签名清单，`BootClassLoader` 运行时；
- **T2 字符串加密**：`LDC` → `StringVault.get(id)`，默认开启；
- **jvm-image 多 jar**：扫描 `app/` 下全部 jar，命中类进 host jar 的同一容器，自动向 `<Name>.cfg` 追加
  `-Djava.system.class.loader=harden.jvm.BootClassLoader` 与 `-XX:+DisableAttachMechanism`；`--source-image` 从暂存副本
  重建，避免二次加固；
- **T4 原生核**：Rust `harden_t4`（HKDF + AES-GCM + Windows 原生调试探测），master 占位符 patch 进 `.rodata`，
  `KeyMaterial` 不再含 master；
- **反调试 / 自检**：启动参数、清单/容器完整性、原生调试器探测（Windows / `/proc` / macOS sysctl）、4 秒延迟复检；
  report-only 与 enforce（本地 JSONL + 可选签名上报 + `halt(87)`）两档；
- **映射与归档**：`harden-mapping.txt` + `harden-build.json`（不含密钥）+ `retrace` 堆栈标注。

### Android APK

- **T4 原生核 + A1**：`libharden.so` 内置 SHA-256/HMAC/HKDF/AES-256-GCM，`JNI_OnLoad` + `RegisterNatives` 动态注册
  （无 `Java_harden_android_*` 导出）；master 仅 patch 在 `.harden_master` 段；
- **T2 字符串加密**：smali/baksmali 往返改写 92,805 条字符串（真实 26 dex 工程）；
- **T3 小 VM**：白名单内极小静态方法翻译为 `LMBV` 字节码，`Vm` 解释执行（`--vm-auto` / `--vm-method` / `--vm-max`）；
- **bootstrap 壳**：全部 dex 加密进 `assets/harden/payload.bin`，bootstrap dex 含 runtime + `KeyMaterial`；
  manifest `appComponentFactory` 重指向；
- **加载路由**：b2（`AnonFd` unlinked fd，`/proc/self/fd/N`）→ b1（`InMemoryDexClassLoader`，API 29+）→ disk 兜底；
  每条路由双重校验、失败自动降级；
- **完整性与反调试**：`debugger-connected`、`tracer-pid`、`maps-hit:<token>`、`signature-mismatch`（`ApkSigningBlock`
  自行解析 v3/v2，不依赖 hidden API）、4 秒延迟复检、release 非 debuggable 自动 enforce；
- **Xposed / LSPosed 探测**：`xposed-class`（Java + native `FindClass`，面向旧版 Xposed/EdXposed）、
  `xposed-stack:XposedBridge / LSPosed / LSPHooker_ / EdHooker_`；真机 LSPosed 由 `maps-hit:lsposed` 与
  `xposed-stack:LSPosed` 捕获；
- **A2/A3/A5 壳对抗**：26 个无人引用陷阱类（20 假 key 诱饵 + 4 拟真 loader/JNI bridge/guard/reporter + `ProprietaryNotice`
  + 噪声），每构建随机类/方法/字段名、包与 switch 规模；每构建水印 `LUMBRA-WM-<16 hex>` 写进全部 26 类；真实中性的
  版权/禁止逆向声明（holder 可配）；jadx 反编译输出 17 类/~84 KB → 43 类/~942 KB；
- **B1 bootstrap 混淆**：13 个非契约 runtime 类改名为同包每构建随机短名并剥 `SourceFile`/行号，契约名保留；
- **签名与 splits**：可选 `zipalign` + `apksigner`（v2/v3）+ 证书 SHA-256 pin；split APK 补同 master 的 `libharden.so`、
  重签、ABI 去重；`.aab` 需外部转 universal/base+splits。

### 工具链、接入与文档

- **独立 CLI**：`harden jvm` / `jvm-image` / `android` / `retrace`（`:core:installDist` / `:core:distZip`）；
- **Gradle 插件**（新增）：`id("top.jayvin.lumbra.harden")`，`harden { jvm / jvmImage / android / retrace }` 四块配置与
  四个任务（`hardenJvm`、`hardenJvmImage`、`hardenAndroidApk`、`hardenRetrace`），未配置的块自动跳过，已接入
  `maven-publish`（`publishToMavenLocal` 发布插件 + `:core` + `:runtime-jvm`）；
- **客户工程接入**：`examples/jvm-client`（可运行的 Gradle 插件接入示例：`runHardened` 运行加固后的 jar）、
  `examples/android-client`（Android 接入模板与说明）、[`docs/integration.md`](docs/integration.md) 全步骤指南；
- **详细文档**：`docs/architecture.md`、`cli.md`、`gradle-plugin.md`、`integration.md`、`security-boundaries.md`、
  `build-and-test.md`、`report-server.md`；
- **上报服务端**：Python 标准库 `/event`（HMAC + 时间窗 + nonce 防重放）+ SQLite + 聚合 CLI + 8 例单测；
- **测试**：`:core:test` 48 例 + `:gradle-plugin:test` 4 例 + report-server 8 例；
- **构建可移植性**：去掉对开发机路径的硬编码（Android SDK 通过 `-PandroidSdk` / 环境变量 / `local.properties` 解析）。

### 已知边界与下一阶段重点

- master 目前仍随 native 库（`.harden_master` / `.rodata`）发；静态提取可离线解密容器，且同一构建共用一把。
  **下一阶段重点 C1 设备包装密钥**（尚未实施）：首启由密钥服务用设备硬件密钥公钥包装 master 后下发，M 只驻内存；
  方案、前提、治与不治、落地难点与验收清单见 [`docs/security-boundaries.md`](docs/security-boundaries.md) §2。
- 其余边界（b1 内存代价、T2 只覆盖 `LDC`/`const-string`、T3 白名单、Linux/macOS 实机未验证、A2/A3/A5 只是成本战、
  B1 不是安全边界等）同样见 [`docs/security-boundaries.md`](docs/security-boundaries.md)。
