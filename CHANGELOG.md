# 版本记录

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
