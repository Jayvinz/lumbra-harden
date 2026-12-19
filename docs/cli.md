# 独立 CLI 参考

构建产物：`./gradlew :core:installDist` → `core/build/install/harden/bin/harden`（Windows 为 `harden.bat`）；
也可用 `java -cp "core/build/install/harden/lib/*" harden.cli.MainKt <subcommand> ...` 或 `:core:distZip`。
不带参数或 `--help` 打印总览。

```
harden jvm       单 jar 加固（T1 容器 + T2 字符串 + 可选 T3 小 VM + 运行时 + 签名清单）
harden jvm-image jpackage / Compose Desktop 应用镜像加固（多 jar 合一容器 + launcher 参数）
harden android   APK 加固（payload 容器 + bootstrap dex + libharden.so + 可选签名 / splits）
harden retrace   用映射文件给 Java 堆栈帧标注来源 jar
```

通用约定：

- 选项一律 `--name value`；标志类（无值）只有：`--no-strings`、`--enforce`、`--vm-auto`、`--no-vm`、`--no-shell-traps`、
  `--no-runtime-obfuscation`、`--help`。
- `--split-apk` 与 `--vm-method` 可重复；其余选项重复时后者覆盖前者。
- `--include` / `--exclude` / `--vm-include` 是逗号分隔的点分类名 glob：`*` 匹配单个段内任意字符，`**` 跨段，
  `?` 单字符。
- 失败时向 stderr 打印 `harden: <message>` 并以退出码 `1` 结束；成功退出码 `0`。
- `--report-secret` 缺省时回退读取环境变量 `HARDEN_REPORT_SECRET`（不要把密钥写进命令行历史/脚本）。

---

## `harden jvm`

```
harden jvm --input <app.jar> --output <app-hardened.jar> --include <glob>[,<glob>...]
           [--exclude <glob>[,<glob>...]] [--no-strings]
           [--vm-auto] [--vm-method <class#method> ...] [--vm-include <prefix>[,<prefix>...]]
           [--vm-max <n>] [--no-vm]
           [--enforce] [--report-url <url>] [--report-secret <secret>] [--event-log <path>]
           [--no-shell-traps] [--copyright-holder <name>] [--no-runtime-obfuscation]
           [--mapping-out <file>]
```

- 把所有匹配 `--include` 且不匹配 `--exclude` 的类从 jar 移入 `harden/container.bin`，注入 `harden.jvm.*` 运行时、
  每构建 `KeyMaterial`、`harden/manifest.txt/.sig`（Ed25519 签名；覆盖容器哈希、每个 runtime 类哈希、native 库哈希与
  水印）；`--include` 必填，`--output` 必须不同于 `--input`。
- `--no-strings`：关闭 T2 字符串加密（默认开）。
- T3-desktop（可选，默认关，与 Android 同一组开关）：`--vm-auto` 自动挑选白名单内的静态方法，受 `--vm-include`
  （类名前缀）与 `--vm-max`（默认 15，0 关闭）限制；`--vm-method <class#method>` 可重复，显式指定方法（类名可用点
  或斜杠）；`--no-vm` 整体关闭 T3。白名单覆盖：int-like/long/float/double 与引用/数组参数和返回；常量、局部变量、
  `POP/POP2/DUP/DUP2`、int 算术（含 `IDIV/IREM`、`I2B/I2C/I2S`）、long/float/double 算术/转换/比较、分支、
  `TABLESWITCH/LOOKUPSWITCH`、`GETSTATIC/PUTSTATIC`、`INVOKESTATIC`；**拒绝**实例字段/方法、`new`、数组创建/访问、
  `CHECKCAST/INSTANCEOF`、try-catch、monitor、`invokedynamic` 等（保留原方法）。被选中的方法体编译为 `LMBV`
  程序存容器加密条目 `@vm/<n>`，原方法替换为 `harden.jvm.Vm.invoke` stub；T3 在 T2 之前执行，虚拟化方法里的
  字符串进入 VM 常量池。静态成员不走反射：每包生成一个 `VmBridge` 实现（容器内新增一条类条目），调用方类内生成
  直调 helper（原始 `GETSTATIC/PUTSTATIC/INVOKESTATIC` 指令），类初始化、访问控制、包装器适配与原异常透传按
  调用方字节码语义由 JVM 直接执行；字符串常量保持 JVM intern 语义（引用相等 `==` 与原来一致）。
- `--no-runtime-obfuscation`：关闭 B1-desktop（默认开：13 个非契约 runtime 类改短名 + 剥 debug；契约
  `BootClassLoader`/`KeyMaterial`/`T4`/`StringVault`/`Vm`/`VmBridge` 保留）。
- `--no-shell-traps`：关闭 A5-desktop 陷阱（默认开：26 个陷阱类 + `ProprietaryNotice` + 水印）；
  `--copyright-holder <name>` 覆盖声明里的版权持有人（默认 `Lumbra`）。
- 启动加固后的 jar 必须带 `-Djava.system.class.loader=harden.jvm.BootClassLoader`；正式包还应带
  `-XX:+DisableAttachMechanism`。
- `--enforce`：命中自检信号时写本地事件日志（+ 可选 POST）并 `halt(87)`；不传则 report-only（只写 stderr）。
- `--event-log <path>`：绝对路径原样使用；相对路径在运行时相对平台 app-data 根解析（Windows `%LOCALAPPDATA%`、
  macOS `~/Library/Application Support`、Linux `$XDG_DATA_HOME` 或 `~/.local/share`）；不传默认 `~/.harden/harden-events.log`。
- `--mapping-out`：写「受保护类 → 来源 jar 名」映射，供 `harden retrace` 使用。

输出字段：`protected classes`、`encrypted strings`（含因超长跳过的条数）、`vm methods`（虚拟化方法数/程序数，
关闭 T3 时为 `0 (programs 0)`）、`container entries`、`runtime obfuscation`（改名类数或 `(off)`）、`shell traps`
（类/方法/字节数）、`shell trap notice`（水印与 holder，关闭陷阱时无）、`enforcement`、`output`。

## `harden jvm-image`

```
harden jvm-image --image <app-image-dir> --include <glob>[,<glob>...]
           [--source-image <raw-image-dir>] [--exclude <glob>[,<glob>...]] [--no-strings]
           [--vm-auto] [--vm-method <class#method> ...] [--vm-include <prefix>[,<prefix>...]]
           [--vm-max <n>] [--no-vm]
           [--enforce] [--report-url <url>] [--report-secret <secret>] [--event-log <path>]
           [--no-shell-traps] [--copyright-holder <name>] [--no-runtime-obfuscation]
           [--mapping-out <file>] [--build-info-out <file>]
```

- `<app-image-dir>` 是 jpackage/Compose Desktop 镜像根目录（其下有 `app/` 与 `<Name>.cfg`）。
- 读 cfg 的 `app.mainclass` 定位 host jar，扫描 `app/` 全部 jar；所有命中类汇入 host jar 的同一个容器；
  没有命中类的 jar 不重写。B1/A5 选项与 `harden jvm` 相同（默认都开）；T3 选项（`--vm-auto` / `--vm-method` /
  `--vm-include` / `--vm-max` / `--no-vm`）同样适用于全部命中类，`@vm/<n>` 程序汇入 host jar 的同一个容器。
- 往 cfg 的 `[JavaOptions]` 追加 `java-options=-Djava.system.class.loader=harden.jvm.BootClassLoader` 与
  `java-options=-XX:+DisableAttachMechanism`（已存在则不重复）。
- `--source-image`：先清空 `--image` 再从原始镜像重建，保证从**未加固副本**开始（推荐固定使用此模式，避免二次加固）。
- `--mapping-out` 写映射；`--build-info-out` 写发布元数据 JSON（jar/类/字符串数、`virtualizedMethods`、`vmPrograms`、
  `runtimeObfuscatedClasses`、`shellTrapClasses`、`shellTrapWatermark`、enforce、reportUrl、是否配置 secret、事件日志路径、
  manifest sha256、追加的 options；**不含任何密钥**），两者都应归档在随包产物之外。
- jlink 镜像必须包含 `java.management` 模块（`SelfCheck` 读取 JVM 参数），否则运行时报 `management-api-unavailable`。

## `harden android`

```
harden android --input <app.apk> --output <out.apk> [--split-apk <split.apk> ...]
           [--android-sdk <dir>] [--build-tools <dir>] [--platform-jar <android.jar>]
           [--factory <class>] [--min-api <n>] [--route auto|b1|b2|disk]
           [--cert-sha256 <hex>] [--enforce] [--report-url <url>] [--report-secret <secret>]
           [--no-strings] [--vm-auto] [--vm-method <class#method> ...]
           [--vm-include <prefix>[,<prefix>...]] [--vm-max <n>] [--no-vm]
           [--no-shell-traps] [--copyright-holder <name>] [--no-runtime-obfuscation]
           [--ks <keystore> --ks-alias <alias> --ks-pass <pass> [--key-pass <pass>]]
```

| 选项 | 说明 |
|---|---|
| `--input` / `--output` | 输入/输出 APK；`.aab` 直接拒绝（先 bundletool 转 universal 或 base+splits） |
| `--split-apk <path>` | 可重复（≤32）。每个 split 补入同 master 的 `libharden.so`（按其 ABI）、去旧签名，输出在其同目录 `<name>.hardened.apk`；需要同时提供 `--ks`，否则 split 原样不动 |
| `--android-sdk` / `--build-tools` / `--platform-jar` | 显式指定 SDK 部件；缺省读 `ANDROID_HOME` / `ANDROID_SDK_ROOT`，自动选最新 build-tools（含 `lib/d8.jar`）与最新 `platforms/*/android.jar` |
| `--factory <class>` | 写入 manifest 的 `appComponentFactory`，默认 `harden.android.HardenAppComponentFactory` |
| `--min-api <n>` | D8 的 `--min-api`，默认 `28` |
| `--route auto\|b1\|b2\|disk` | 路由偏好，默认 `auto`（b2 → b1 → disk）；实际运行逐条验证后降级 |
| `--cert-sha256 <hex>` | 显式指定签名证书 DER 的 SHA-256 用于运行时 pin（64 位 hex，可带 `0x`/`:`/空格） |
| `--ks` `--ks-alias` `--ks-pass` `--key-pass` | 提供 keystore 时自动 `zipalign -p 4` + `apksigner`（v2+v3），并从该 alias 证书取 SHA-256 pin（缺省 `--key-pass` = `--ks-pass`）。不提供则输出未签名 APK，pin 为空 |
| `--enforce` | 命中信号写 `harden-events.log`（+ 可选 POST）并杀进程；release（非 debuggable）APK 即使不传也会自动 enforce |
| `--report-url` / `--report-secret` | 事件上报地址与 HMAC 密钥（密钥未传时读 `HARDEN_REPORT_SECRET`） |
| `--no-strings` | 关闭 T2（默认开） |
| `--vm-auto` | 自动挑选白名单内的静态方法做 T3（int 补全 / long/float/double / 静态成员，见上），受 `--vm-include` 与 `--vm-max`（默认 15，范围 0–64）限制；`--no-vm` 整体关闭 T3 |
| `--vm-method <class#method>` | 显式指定 T3 方法，可重复；类名可用点或斜杠 |
| `--vm-include <prefix>[,<prefix>...]` | T3 自动挑选的类名前缀（空前缀 = 除 `harden.*` 外全部） |
| `--no-shell-traps` | 关闭 A2/A3/A5 壳陷阱、`ProprietaryNotice` 声明与水印 |
| `--copyright-holder <name>` | 声明中的版权方，默认 `Lumbra` |
| `--no-runtime-obfuscation` | 关闭 B1 bootstrap 运行时改名/去 debug |
| `--work-dir <dir>` | 中间产物目录（未列在帮助文本中，可用；缺省在输出目录旁建唯一临时目录） |

输出字段：原始 dex 数、T2 改写条数、T3 方法/程序数、payload 字节数、bootstrap dex 字节数与陷阱统计、水印、
B1 改名类数、`libharden.so` ABI 列表、签名证书 pin、强制策略状态、输出路径（签名/未签名），以及各 split 的结果。

示例（base + split）：

```bash
harden android \
  --input base-master.apk --output base-hardened.apk \
  --split-apk base-arm64_v8a.apk --split-apk base-xxhdpi.apk \
  --route auto --enforce --vm-auto --vm-include "com.example.app." --vm-max 15 \
  --copyright-holder "Example Studio" \
  --ks release.jks --ks-alias release --ks-pass "pass:store" --key-pass "pass:key"
```

运行时日志（logcat）：`I Harden : loader route: b2`；路由失败会打 `W Harden : loader route <r> unavailable: ...`。

## `harden retrace`

```
harden retrace --mapping <harden-mapping.txt> [--trace <stacktrace.txt>]
```

读取堆栈（`--trace` 省略时读 stdin），按映射文件给帧追加来源 jar 注释后输出。容器不重命名类名（桌面 ProGuard
改名发生在加固之前，需先用 ProGuard/R8 mapping 还原类名，再用本命令标注来源 jar）。
