# 架构与实现

本文说明 `lumbra-harden` 的保护分层、构建/运行链路与二进制格式。使用方式见
[`cli.md`](cli.md) 与 [`gradle-plugin.md`](gradle-plugin.md)；边界与威胁模型见
[`security-boundaries.md`](security-boundaries.md)。

## 1. 模块与数据流

```
                 ┌──────────────────── 构建侧（Kotlin 17 + ASM 9.7 + smali/baksmali 2.5.2）────────────────────┐
 客户工程 ──►  :core (JvmHardener / AppImageHardener / AndroidHardener / SplitApkHardener / KeyMaterialGenerator)
               │        ├─ :runtime-jvm      (打进桌面 host jar 或 jpackage 镜像)
               │        ├─ :runtime-android  (打进 Android bootstrap dex)
               │        ├─ native/t4        (Rust  → harden_t4.*，随 runtime-jvm 资源)
               │        └─ native/android   (C     → libharden.so × 4 ABI，随 core 资源)
               └─────────────────────────────────────────────────────────────────────────────────────────────┘
 运行期 ──►  桌面：BootClassLoader → Container → T4(native) → 解密类/字符串/VM 程序 → SelfCheck/Enforcer
            Android：HardenAppComponentFactory → 路由 b2/b1/disk → StringVault/Vm → 应用类 → HardenChecks
 事件 ────►  本地 JSONL（harden-events.log） + 可选 POST /event → report-server (SQLite)
```

- `:core` 同时是 CLI（`application` 插件，`harden.cli.MainKt`）与库；`:gradle-plugin` 直接依赖 `:core`。
- 构建工具需要 JDK 17；客户端**消费已发布的插件/库**时不需要 Rust 与 NDK，只有从源码构建本仓库才需要。
- Android 运行时用纯 Java 8 字节码、只依赖 `android.jar` 编译（不依赖 AGP），保证 D8 一定接受。

## 2. 桌面 JVM（jar / jpackage App Image）

### 2.1 T1 类容器与清单

- 匹配 `includes` 且不匹配 `excludes` 的类从 jar 中**移除**，AES-256-GCM 加密进 `harden/container.bin`
  （每个类一条，AAD 绑定类内部名）；密钥由每构建随机 32 字节 master 经 HKDF 派生。
- 运行时类（`harden.jvm.*`，经 B1-desktop 改名并去 debug，见 2.5）、每构建生成的 `harden.jvm.KeyMaterial`、
  容器、A5 陷阱类与 Ed25519 签名清单（`harden/manifest.txt` + `harden/manifest.sig`）写进 **host jar**；
  清单覆盖：容器哈希、**每个 runtime 类条目的 SHA-256**、**patch 后 native 库的 SHA-256**、每构建水印（`watermark=`）。
- 应用必须以 `-Djava.system.class.loader=harden.jvm.BootClassLoader` 启动；`BootClassLoader` 优先从容器
  解密类，未命中的类走 `java.class.path` 的常规加载。**不放这个参数时主类会直接找不到**，不是“关闭保护”。
- 多 jar（jpackage / Compose Desktop）：`AppImageHardener` 读 `<Name>.cfg` 的 `app.mainclass` 找 host jar，
  扫描 `app/` 下所有 jar；命中类从各自 jar 移出，汇入 host jar 的**同一个**容器（一个 master/salt/字符串表/
  签名清单），没有命中类的 jar 原样保留。向 cfg 的 `[JavaOptions]` 追加：
  `-Djava.system.class.loader=harden.jvm.BootClassLoader` 与 `-XX:+DisableAttachMechanism`。
- `--source-image` 模式先把目标目录清空再从原始未加固镜像复制，重复执行不会二次加固。

### 2.2 T2 字符串加密（桌面）

方法体里的 `LDC "..."` 改写为 `LDC id; INVOKESTATIC harden.jvm.StringVault.get(I)`；字符串表加密存容器条目
`@strings`，运行时 `StringVault` 从容器取回。只覆盖 `LDC` 字符串（注解值、字段 `ConstantValue`、
编译期内联等不在范围）。

### 2.3 T4 原生安全核（桌面）

- Rust crate `native/t4`（jni + aes-gcm + sha2 + hmac + hkdf）编出宿主平台 `harden_t4` 动态库；每构建随机
  master 的占位符 `LUMBRA-HARDEN-MASTER-KEY-DESKTOP` 编译在 `.rodata`，打包时 `MasterKeyPatch` 唯一替换。
- **A1-desktop**：JNI 入口由 `JNI_OnLoad` + `RegisterNatives` 动态绑定，导出表只有 `JNI_OnLoad`（没有
  `Java_harden_jvm_T4_open` / `_probe` 符号）；`T4` 类名与方法名/signature 是唯一保留的 JNI 契约。
- 运行时 `harden.jvm.T4` 先按签名清单校验资源字节的 `native=` SHA-256，再从资源
  `harden/jvm/native/<平台>/harden_t4.*` 释放到私有临时目录（POSIX 下目录 0700 / 文件 0600，`System.load` 后
  立即 unlink，磁盘不残留可读路径；Windows 走 `deleteOnExit`）并加载；`Container` 的解密由 native 的
  HKDF + AES-256-GCM 完成。`harden.jvm.KeyMaterial` **不含 master**，只保留 manifest 验签公钥与策略常量
  （`enforce()/reportUrl()/reportSecret()/eventLog()`；`reportSecret` 以 XOR 掩码生成）。
- `T4.probe()` 在 Windows / Linux / macOS 三端都提供原生调试探测（见 2.4）；`NativeProbe` 的纯 Java `/proc`
  扫描与 JNA 探测仅作为 T4 不可用时的回退。

### 2.4 SelfCheck / Enforcer

`SelfCheck` 在首次加载受保护类时运行一次，之后由 daemon 线程先 4 秒、再每 10 秒周期复检（抓启动后附加的调试器/注入）：

- **启动参数**：缺 `DisableAttachMechanism`、缺 loader 参数、出现 `-agentlib/-agentpath/-javaagent/-Xrunjdwp/jdwp`
  → 对应信号（经 `java.lang.management` 读参数；jlink 镜像必须包含 `java.management` 模块，否则记
  `management-api-unavailable`）；
- **环境变量**：`JAVA_TOOL_OPTIONS` / `_JAVA_OPTIONS` / `JDK_JAVA_OPTIONS` 中出现上述 agent/JDWP 选项
  → `env-agent-option:<变量名>`（只报变量名，不报值）；
- **类加载器**：`ClassLoader.getSystemClassLoader()` 必须是 `harden.jvm.BootClassLoader`，否则
  `unexpected-system-class-loader:<实际类名>`；
- **完整性**：`harden/manifest.sig` 的 Ed25519 签名、容器 sha256、清单里每个 `runtime=<类条目>=<sha256>`
  （资源字节比对，被改 → `runtime-class-modified:<条目>` / 缺失 → `runtime-class-missing:<条目>`）；
- **原生探测**（`T4.probe()`，原生代码，不依赖 JNA）：
  - Windows：`IsDebuggerPresent`、`CheckRemoteDebuggerPresent`、`NtQueryInformationProcess(7/0x1f/0x1e)`、
    x64 `GetThreadContext` 的 DR0–DR3/DR7、`K32EnumProcessModules` 模块名 token 扫描
    → `native-debugger-present`、`native-remote-debugger`、`native-debug-port`、`native-debug-flags`、
    `native-debug-object`、`native-hw-breakpoints`、`native-module-hit:<token>`；
  - Linux：`/proc/self/status` 与 `/proc/self/task/*/status` 的 `TracerPid`、`/proc/self/maps` token 扫描、
    `LD_PRELOAD` → `tracer-pid:<n>`、`maps-hit:<token>`、`env-hit:<token>` / `env-preload-set`；
  - macOS：`sysctl(KERN_PROC_PID)` 的 `P_TRACED`、`_dyld_image_count/_dyld_get_image_name` 镜像 token 扫描、
    `DYLD_INSERT_LIBRARIES` → `macos-traced`、`maps-hit:<token>`、`env-hit:<token>` / `env-insert-libraries-set`。
  - token 只回传固定短名（`frida`/`gadget`/`liblief`/`xposed`/`lsposed`/`riru`/`zygisk`/`substrate`/`cycript`/
    `libinject`/`libhook`），不上传完整路径。
- **默认（report-only）**：只写 stderr `[harden] ...`，不退出、不写文件。
- **正式策略（`--enforce`）**：追加本地 JSONL 事件 →（若配置）同步签名 POST（connect/read 各 1s，失败静默）→
  `Runtime.getRuntime().halt(87)`，发生在首次受保护类 `defineClass` 之前。

### 2.5 桌面 B1 / A5（运行时混淆 + 壳陷阱 + 声明水印）

- **B1-desktop（`JvmRuntimeRemap`，默认开，`--no-runtime-obfuscation` 关）**：13 个非契约 runtime 类
  （`SelfCheck`/`Container`/`Enforcer`/`EventReporter`/`NativeProbe`/`JnaProbe`/`AesGcm`/`Hkdf` 及其嵌套类）
  按每构建 seed 改名为同包随机单字母 `harden.jvm.<a..z>`，方法/字段同步改名（`<init>/<clinit>/Object` 方法、
  `Runnable.run`、JNA 接口方法名保留），全部 runtime 类剥 `SourceFile`/行号/局部变量表；契约类
  `BootClassLoader`、`KeyMaterial`、`T4`、`StringVault`、`Vm`（含 `Vm$Program`）、`VmBridge` 保留原名与原方法名。
  同包改名保证 package-private 访问不变。
- **A5-desktop（`ShellTraps.generateEntries(..., desktop=true)`，默认开，`--no-shell-traps` 关）**：host jar
  的 `harden.jvm` 下生成 26 个无人引用类：20 个诱饵（命名池优先复用被改名的旧 runtime 类名 `SelfCheck`/
  `Container`/`Enforcer`/`EventReporter`/`NativeProbe`/`JnaProbe`/`AesGcm`/`Hkdf`，加上 `KeyVault`/`LicenseCheck` 等，
  过滤掉当前真实存在的类名以免冲突）、4 个拟真（loader 指向 `harden/container.bin` 与 `lumbra-harden/v1/c/`；
  bridge 指向 `harden_t4` 与 `harden/jvm/native/...`、声明与真实 T4 同签名的 `open`/`probe` native 方法；
  guard/reporter 保留 maps token 与 `.invalid` 上报 URL）、`harden/jvm/ProprietaryNotice`（真实版权/禁止逆向声明，
  holder 可配，默认 `Lumbra`）、以及噪声类（长条件链 + 两个大 tableswitch）；水印 `LUMBRA-WM-<16 hex>` 由 master
  派生并写进全部 26 个类与 `harden/manifest.txt`。与 Android 版同源但域串独立（`jvm-shell-traps/*`），布局按构建变化。

### 2.6 T3 小 VM（桌面）

`LMBV` 程序格式与 Android 相同，但桌面端白名单在 2026-12-19 扩了三档（int 补全、long/float/double、静态成员），
可选（默认关，`--vm-auto` / `--vm-method` / `--vm-include` / `--vm-max` / `--no-vm`；插件为 `jvm { }` /
`jvmImage { }` 的 `vmAuto` / `vmMethods` / `vmInclude` / `vmMax`）：

- **翻译（`JvmVmVirtualizer`，ASM tree API）**：只接受 `static`（非 `abstract`/`native`/`synchronized`/`bridge`/
  `synthetic`）、无 try-catch、无自定义属性 的方法；参数/返回支持 int-like（`Z/B/C/S/I`）、`long`、`float`、
  `double`、任意引用/数组（`L`/`[`）。指令白名单：
  - 常量与栈操作：int/`long`/`float`/`double`/String/`null` 常量、局部变量读写（`long`/`double` 占两个 JVM 槽，
    值放第一槽寄存器，第二槽不用）、`POP/POP2/DUP/DUP2`、`IINC`、`NOP`；
  - ① int 补全：`IADD..IUSHR`、`IDIV/IREM`（除零抛 `ArithmeticException`）、`INEG`、`I2B/I2C/I2S`、
    `IFEQ..IFLE`/`IF_ICMPxx`/`IFNULL/IFNONNULL`/`IF_ACMPEQ/NE`、`GOTO`、`TABLESWITCH/LOOKUPSWITCH`
    （翻译期降级为 `IF_EQ_LIT` 比较链 + `GOTO`，单条 switch 最多 200 个 case）；
  - ② long/float/double：`LADD..LXOR`、`LDIV/LREM`、`LNEG`、`LSHL/LSHR/LUSHR`、`LCMP`、`FADD..FREM`、`FNEG`、
    `FCMPL/FCMPG`、`DADD..DREM`、`DNEG`、`DCMPL/DCMPG`、全部 15 条数值转换（`I2L`…`D2F`，含 `NaN`/饱和语义）；
  - ③ 静态成员：`GETSTATIC`/`PUTSTATIC`（全部基本类型与引用字段）、`INVOKESTATIC`（描述符任意）——不走反射，
    见下「静态成员直调桥」；
  - 拒绝（保留原方法）：实例字段/方法、`new`、数组创建/访问、`CHECKCAST/INSTANCEOF`、`MONITOR*`、异常表、
    `DUP_X1/DUP_X2/SWAP/DUP2_X1/DUP2_X2`、`invokedynamic`、`multianewarray`、超限方法。
- **栈到寄存器映射**：JVM 局部变量槽按 1:1 映射 VM 寄存器（`static` 无 `this`），操作数栈槽 i 映射到
  `maxLocals + i` 的临时寄存器；翻译前按 JVM 槽宽度（long/double 占 2 槽）在整个方法上做栈深度数据流模拟，
  深度不一致的合流、栈下溢、不可达指令、越界局部变量、超限（局部变量 48 / 栈 16 / 寄存器 64 / 指令 1024 /
  常量池 256）一律拒绝（fail-closed）。
- **静态成员直调桥（无逐次反射）**：每个静态成员访问是一个 site，池条目编码为
  `\u0001B\u0001<bridge 内部名>\u0001<site>`。
  - 调用方类 C 内为每个 site 生成一个包私有 `synthetic static` helper（`harden$vm$<tag>$<siteId>`，
    描述符 `([Ljava/lang/Object;I)Ljava/lang/Object;`），方法体是**直线代码**（无分支，故无需 StackMapTable）：
    从 VM 寄存器数组 `regs[base + slot]` 直接读参数/待写值并拆箱，执行原始 `GETSTATIC`/`PUTSTATIC`/`INVOKESTATIC`，
    把结果装箱返回（void 返回 `null`）。helper 位于 C 内，因此访问控制、nest-mate、`<clinit>` 触发、字段窄化、
    异常传播与原始字节码完全一致（不再需要 `setAccessible` 或 `InvocationTargetException` 解包）。
  - 每个包生成一个 `public final synthetic` 桥类 `<pkg>/HardenVmBridge<tag>`，实现契约接口
    `harden/jvm/VmBridge`（`Object call(int site, Object[] regs, int base)`）：`static final INSTANCE` +
    `tableswitch(site)` 直接调用对应 helper。桥类由 hardener 写入容器（`writer.putClass`，与受保护类同级加密），
    不增加输入类计数。
  - 翻译期对同一类内相同 `(kind, owner, name, desc)` 的访问去重；方法翻译失败时 pending site 回滚，不留下 helper。
  - VM 每个池条目只解析一次 bridge（`Class.forName` 优先自身 loader、回退 TCCL；读 `INSTANCE` 字段），之后每次
    `GETSTATIC/PUTSTATIC/INVOKESTATIC` 就是一次接口调用 `bridge.call(site, regs, base)`，无逐次分配/拷贝。
    实测 800 万次循环：静态调用边际开销约 3 ns/次（反射实现约 21 ns/次），与一条 VM 指令同量级。
- **程序与 stub**：程序编码为 `LMBV`（magic/version/regCount/pool/code×4 int），以容器条目 `@vm/<n>` 存储
  （info `lumbra-harden/v1/v/<n>`、AAD `lumbra-harden/v1/av/<n>`）。原方法体替换为 stub：按**局部变量槽位**构造
  `Object[]`（int-like → `Integer`、long → `Long`、float → `Float`、double → `Double`、引用直传；long/double 的
  第二槽留 `null`，故 VM 的 `System.arraycopy(args, 0, regs, ...)` 与槽位映射天然对齐）→
  `INVOKESTATIC harden/jvm/Vm.invoke(I[Ljava/lang/Object;)Ljava/lang/Object;` → 按返回类型拆箱/`CHECKCAST`
  （引用返回按精确类型 cast，含数组描述符）。stub 无分支，无需 StackMapTable。
- **运行时（`harden.jvm.Vm`）**：`invoke(id, args)` 首次调用时经 `Container.open`（HKDF + AES-256-GCM 在 T4 native 内）
  解密 `@vm/<id>` 并解析缓存，再解释执行寄存器字节码；`executeProgram` 供测试直接执行明文程序。指令 1–50 与
  Android 共用；桌面扩展指令 60–142（`OP_DIV/REM`、`I2B/C/S`、`IF_*_LIT`、`IF_ACMP_*/IFNULL/IFNONNULL`、
  `OP_CONST_LONG/FLOAT/DOUBLE`、全部转换与 long/float/double 运算、`OP_RETURN_LONG/FLOAT/DOUBLE`、
  `OP_GETSTATIC/PUTSTATIC/INVOKESTATIC`）。`OP_CONST_STR` 的池字符串在解析时 `intern()`，保持 JVM 字符串常量
  的引用相等语义（`==`）。
- **顺序与契约**：T3 在 T2 之前执行，被虚拟化方法里的字符串常量进入 VM 程序的常量池（随 `@vm` 条目加密），不再
  出现在类常量池里（也不会再进 T2 的 `@strings`）；`harden/jvm/Vm`、`harden/jvm/Vm$Program` 与
  `harden/jvm/VmBridge` 是契约类，B1 不改名，且自动进入签名清单的 `runtime=` 哈希（runtime 条目 17 → 20）。

## 3. Android APK

### 3.1 构建链路

1. 读取 APK 的全部 `classes*.dex`；
2. **T2**（默认开）：smali/baksmali 2.5.2 往返，把 `const-string` 改为 `const/16 id; invoke-static StringVault.get(I)`
   （含 `/range` 变体），字符串表进 `@strings`；
3. **T3**（可选）：把白名单内的极小静态方法（int/String 常量、算术、分支、返回）翻译为 `LMBV` 字节码存 `@vm/<n>`，
   原方法替换为 `Vm.invoke(id, Object[])` stub；`--vm-auto` / `--vm-include` / `--vm-max` / `--vm-method`；
4. 逐 dex 加密进 `assets/harden/payload.bin`（流式读取格式，运行时一次只解一条）；
5. 生成 `harden.android.KeyMaterial`（只含 route 偏好、签名证书 pin、enforce/reportUrl/reportSecret，不含 master）；
6. runtime jar 先过 **B1**（默认开）改名，再与 `KeyMaterial`、**A5 壳陷阱**一起经 D8 编成新的 `classes.dex`
   （bootstrap dex，默认 `--min-api 28`）；
7. `AndroidManifest.xml` 的 `android:appComponentFactory` 重指向 `harden.android.HardenAppComponentFactory`
   （AXML 只改已有属性的值；同时用反射兼容原 `androidx.core.app.CoreComponentFactory$CompatWrapped` 行为）；
8. 按输入 APK 已有 ABI 写入 `lib/<abi>/libharden.so`（打包方式跟随原 APK；APK 完全没有 `lib/` 时写 4 个 ABI）；
9. 删除旧 `META-INF/*.SF|RSA|DSA|EC`；带 keystore 时 `zipalign -p 4` + `apksigner`（v2+v3），并把该 alias
   证书 DER 的 SHA-256 pin 进 `KeyMaterial.signingCertSha256()`（也可用 `--cert-sha256` 显式指定）。

**Split APK**：`--input` 为 base；每个 `--split-apk <split.apk>`（≤32 个）扫描其中 `lib/<abi>/*.so` 的 ABI，
补入带同一 master 的 `libharden.so`、去旧签名、zipalign + 同一 keystore 重签，输出为输入同目录的
`<name>.hardened.apk`。同一次运行里 split 覆盖的 ABI 不再往 base 重复放 `libharden.so`。不带签名参数时
split 原样不动。`.aab` 不能直接加固：先在外部用 bundletool 转 universal APK 或 base+splits。

### 3.2 运行时路由（`HardenAppComponentFactory`）

- API 29+ 走 `AppComponentFactory.instantiateClassLoader(cl, info)`；API 28 走 `instantiateApplication(cl, className)`
  并从 asset jar URL 解析 APK 路径与 dataDir，建好 loader 后尽力反射替换 `LoadedApk.mClassLoader/mDefaultClassLoader`
  （否则 `LayoutInflater` 的 `Class.forName` 会 `InflateException`），另覆写 4 个 `instantiate*` 兜底。
- 每条路由返回前都用 `verifyDexLoaded` 与 `verifyNativeResolution`（`loader.findLibrary`）双重验证，失败自动降级，
  **不会把坏 loader 交给框架**；生效路由在 logcat 打 `I Harden : loader route: <r>`。

| 路由 | 机制 | 前提 / 代价 |
|---|---|---|
| **b2**（`auto` 首选） | `AnonFd.createDex` 在 native 内解密每个 dex → 写 app 私有目录 0600 临时文件 → 立即 `unlink` → `PathClassLoader(dexPath=/proc/self/fd/<fd>..., nativeLibraryDir, host)` | 需要 `libharden.so`；inode 为 `app_data_file` 标签，SELinux 放行；dex 页面 file-backed 可回收，明文不进 Java 堆。不能用纯 `memfd_create`：API 33 真机 SELinux 会拒 `untrusted_app` 重开 memfd |
| **b1** | `T4.decryptDex` 在 native 内解密到 direct `ByteBuffer` → `InMemoryDexClassLoader(buffer[], nativeLibraryDir, host)`（API 29+ 公开构造器，不需 hidden API），buffer 静态保活 | 明文 dex 常驻 native 内存、不可回收；API 28 无该构造器直接跳过 |
| **disk**（最后兜底） | 解密后写 `<dataDir>/harden/p<i>.dex` | **明文落盘**，仅当 b2/b1 都不可用时保启动，正常路径不应触发 |

`auto` = `b2 → b1 → disk`；`--route b1` = `b1 → b2 → disk`；`--route disk` 仅 disk。
`StringVault` 在路由确定后、应用类加载前安装；`Vm` 解释器与字符串表缺失/越界均 fail-closed。
`AnonFd` 的 fd 与 b1 的 `ByteBuffer[]` 挂在静态 `routeKeepalive` 上保活到进程结束。
`payload.bin` 为流式读取：逐条读密文、native 内解密、交给 sink（`@dex/<n>` / `@strings` / `@vm/<n>`）后释放。

### 3.3 T4 原生安全核 + A1（Android）

- `native/android/harden.c` 自带 SHA-256 / HMAC-SHA256 / HKDF / AES-256 / GHASH / GCM；每构建随机 master 以
  占位符 `LUMBRA-HARDEN-MASTER-KEY-000000!` 编译进 `.harden_master` 段，打包时唯一匹配替换。
- `T4.openDex/openStrings/openVm` 与 `AnonFd.createDex` 均在 native 内完成解密；Java 侧 `KeyMaterial` 与
  bootstrap dex 中不出现 master 明文。
- **A1**：`-fvisibility=hidden -Wl,--strip-all` + `JNI_OnLoad` 内 `RegisterNatives` 注册 `harden/android/T4`、
  `AnonFd`、`NativeProbe`，库中不存在 `Java_harden_android_*` 导出符号。

### 3.4 检测信号与强制策略（`HardenChecks`）

- **Java 层**：`Debug.isDebuggerConnected/waitingForDebugger` → `debugger-connected`；`/proc/self/status` 的
  `TracerPid` → `tracer-pid:<n>`；`/proc/self/maps` 扫 `frida/gadget/liblief/riru/xposed/lsposed/liblsp/libzygisk/zygisk`
  → `maps-hit:<token>`（**只上报 token，不上报整行路径**）；
- **Xposed / LSPosed**（`XposedDetect`）：`Class.forName("de.robv.android.xposed.XposedBridge"/"XposedHelpers"/"XC_MethodHook")`
  命中 → `xposed-class`；线程堆栈含 `de.robv.android.xposed.*`、`org.lsposed.*`、`LSPHooker_*`、`EdHooker_*`
  → `xposed-stack:<token>`；native 侧同样有 `FindClass`（与 Java 侧互为冗余）；
- **原生层**（`NativeProbe` → `libharden.so`，经 `JNI_OnLoad` 注册）：`TracerPid`、`/proc/self/maps` 同组 token、
  `FindClass` 的 Xposed 类探测，并做一次 `prctl(PR_SET_DUMPABLE, 0)`；
- **签名 pin**（`ApkSigningBlock`）：不依赖 PackageManager / hidden API，直接解析 APK Signing Block（v3 优先 / v2 兜底），
  取第一个 signer 证书 DER 的 SHA-256 与 `KeyMaterial.signingCertSha256()` 比对；不一致 → `signature-mismatch`，
  解析失败 → `signature-check-failed:<异常类名>`；
- **时机**：路由建好、返回 loader 前跑一次；daemon 线程 4 秒后再跑一次（抓启动后附加的 tracer/debugger），
  信号用 `LinkedHashSet` 去重，只处理新信号；
- **强制策略**：`KeyMaterial.enforce()` 为真，或 APK 非 debuggable（release 自动 enforce；API 29+ 读
  `ApplicationInfo.FLAG_DEBUGGABLE`，API 28 读二进制 manifest）时：写 `<dataDir>/harden-events.log` 一行 JSONL →
  可选后台线程 POST（`join ≤ 1.5s`；事件含 `nonce`，配置 secret 时带 `X-Harden-Timestamp` 与
  `X-Harden-Signature = hex(HMAC-SHA256(secret, timestamp + "\n" + body))`）→ `Process.killProcess` + `System.exit(87)`。
  日志 64 KB 封顶裁剪为最后 50 行；同一组信号 30 秒内只记录/上报一次（仍会杀进程）。

> 实测注意：LSPosed 1.9.2-it 即使已入作用域，也不会把 `de.robv.android.xposed.XposedBridge` 暴露到 App 自己的
> classloader，因此 `xposed-class` 面向把 Xposed API 放在 boot classpath 的旧版 Xposed / EdXposed；LSPosed 由
> `maps-hit:lsposed` 与 `xposed-stack:LSPosed` 捕获。

### 3.5 A2/A3/A5 壳陷阱、声明与水印（`ShellTraps`）

把 **26 个无人引用**的陷阱类用 D8 编进 bootstrap dex：

- **20 个假 key/licence 诱饵**：类名从 30 个名字池洗牌、包从 `harden.{android/d,codec/c,util/u,core/k}<tag>` 随机、
  字段/方法名每构建随机、假 Base64 常量，每个自带 360–599 分支随机 tableswitch；
- **4 个拟真诱饵**（类名/包随机）：假 payload loader（`LMBHARD1` + `assets/harden/payload.bin` + 解码循环）、
  假 JNI bridge（`loadLibrary("harden")` / `native decrypt` / `openStrings` / `openDex`）、假 guard（`/proc/self/maps`、
  `harden-events.log`、`frida|gadget|lsposed|xposed` token）、假 reporter（`https://example.invalid/harden/event`、
  `X-Harden-Signature`、JSON 拼接）。无真实域名/假 C2/违禁词；
- **`ProprietaryNotice`**：真实中性的版权/禁止逆向文本（holder 默认 `Lumbra`，`--copyright-holder` 可配）+ 每构建水印；
- **噪声类** `harden/analytics/t<tag>/{TelemetryEncoder|ProfileCodec|MetricsCodec}`：方法名随机、420–679 层条件链
  + 两个 1200–1799 分支 tableswitch。

水印 `LUMBRA-WM-<16 hex>` 由 master 派生（同一 master 可复现，换构建必变），出现在全部 26 个陷阱类中。
**陷阱必须保持合法 dex**：改 checksum 或诱饵 descriptor 会被 ART `DexFileVerifier` 拒绝（真机实测启动即崩），
所以不使用破坏 dex 的做法；ART 从不加载这些类，运行时行为不变。jadx 1.5.3 实测 bootstrap dex 反编译从 17 类 /
~84 KB 变为 43 类 / ~942 KB（`exit 0`）。`--no-shell-traps` 可同时关闭陷阱、声明与水印。

### 3.6 B1 bootstrap 运行时混淆（`BootstrapRemap`）

D8 之前用 ASM `ClassRemapper` 重写 runtime jar：13 个非契约类（`AesGcm`、`ApkSigningBlock`、`Container`、
`Container$Sink`、`EnforcePolicy`、`EventLogWriter`、`HardenChecks`、`HardenChecks$1/$2`、`HardenClassLoader`、
`Hkdf`、`ManifestPackage`、`XposedDetect`）的类/方法/字段名改为每构建随机的同包短名（`harden.android.o<tag>a..j`），
改名类剥 `SourceFile` 与行号。**契约名保留**：`HardenAppComponentFactory`、`KeyMaterial`、`T4`/`AnonFd`/`NativeProbe`、
`StringVault.get`、`Vm.invoke`、`Vm$Program`，以及 `run`/`findLibrary`/`onDex/onStrings/onVm` 等覆盖方法名。
改名类必须留在同一个包（换子包会让 package-private 互访触发 `IllegalAccessError`，导致 b2 失效回退 b1）。
`--no-runtime-obfuscation` 可关。

## 4. 容器与条目格式（v1）

> 以下格式在 `:core`、`runtime-jvm`、`runtime-android`、`native/android/harden.c`、`native/t4` 多处必须一致。

- 容器头：`magic "LMBHARD1" (8) | version 1 (1) | flags (1) | reserved (2) | salt (16) | count u32 BE`；
  每条目：`nameLen u16 | name UTF-8 | blobLen u32 | nonce (12) | ciphertext+GCM tag (16)`。
- 密钥：`HKDF-SHA256(master(32), salt, info, 32)`，AAD = UTF-8；条目名：桌面为类内部名（含 T3 生成的
  `<pkg>/HardenVmBridge<tag>` 桥类）、`@strings`、`@vm/<n>`；Android 为 `@dex/<n>`、`@strings`、`@vm/<n>`。
  各条目 info/AAD 常量见 `harden.core.ContainerFormat` 与 `T4`。
- `@strings` 明文：`u16 count` + 每条 `u16 字节长 + UTF-8`。
- `@vm/<n>` 明文：magic `LMBV` + version + `regCount` + 常量池（UTF-8 字符串：字符串常量与静态成员 site 引用
  `\u0001B\u0001<bridge>\u0001<site>`，int 常量直接编码在指令里）+ 指令流
  （每条 4 个 int：op/a/b/c）；指令集 1–50（含 `OP_CONST_NULL=7`）由 `VmVirtualizer` / `JvmVmVirtualizer`（写入）与
  `harden.android.Vm` / `harden.jvm.Vm`（解释执行）共同定义；桌面 T3 扩展 60–142（int 补全、long/float/double、
  静态字段与 `INVOKESTATIC`）由 `JvmVmVirtualizer` 与 `harden.jvm.Vm` 定义，Android 侧不生成这些指令。
- 写入方：`harden.core.ContainerFormat`；读取方：`harden.jvm.Container`（桌面，解密经 `T4.decrypt`）与
  `harden.android.Container` + `T4`（Android，流式顺序读，不整包驻留）。

## 5. 上报协议摘要

- `POST /event`：`Content-Type: application/json`，body ≤ 64 KB；必填 `platform`，`signals` ≤ 64 条，事件含 `nonce`（UUID）。
- 配置 secret 时请求头带 `X-Harden-Timestamp`（epoch ms）与
  `X-Harden-Signature = hex(HMAC-SHA256(secret, timestamp + "\n" + body))`；服务端校验 ±300s 时间窗与 nonce 唯一。
- 响应：200 入库；400 / 401 / 409 / 413 分类拒绝。详见 [`report-server.md`](report-server.md)。
