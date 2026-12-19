# 安全边界与威胁模型（诚实清单）

本工具抬高的是**静态阅读与动态分析的成本**，并提供可观测、可强制的事件闭环；它不是密码学级的密钥保护。
以下清单如实记录当前能力上限、已排除项，以及下一阶段重点 **C1 设备包装密钥**（尚未实施）。

## 1. 当前边界清单

1. **密钥已脱离 Java/Dalvik 字节码，但仍在原生库里（抬高门槛，不是设备绑定）**
   每构建随机 32 字节 master 只存在于 patch 后的 native 库（Android `libharden.so` 的 `.harden_master` 段 /
   桌面 `harden_t4.*` 的 `.rodata`）中，`KeyMaterial` 只含 manifest 验签公钥与策略常量（`reportSecret()` 用 XOR 掩码
   字符数组运行时构造，字节码里不出现明文常量；`verifyKey` 是公钥不是秘密）。
   静态逆向者拿到 APK/安装包后仍可从 native 库定位并提取 master，再离线解开容器（容器格式与 HKDF 参数都在本仓库）；
   同一构建的所有安装共用这一把 master。要治本需要 **C1 设备包装密钥**（见 §2）。

2. **Android 明文 dex 不再落盘（b2/b1）**
   b2 的明文只在 unlinked inode 里（`/proc/self/fd/<N>`，目录里没有路径，进程结束即释放）；b1 只在 direct `ByteBuffer` 里。
   `disk` 是兜底且会明文写 `<dataDir>/harden/p<i>.dex`，正常路径不应触发（若触发会在 logcat 看到
   `W Harden : loader route ... unavailable` 与 `I Harden : loader route: disk`）。
   仍未解决：能 root/Frida 附加运行中进程的攻击者仍可 dump 内存或截获解密结果（这是所有容器级方案的共同上限）。

3. **b2 依赖 `/proc/self/fd/<N>` 被 ART 接受且可重开**
   用 app 私有临时文件 unlink 后取 fd（`app_data_file` 标签），不能用纯 `memfd_create`——实测 API 33 真机 SELinux 拒绝
   `untrusted_app` 重开 memfd inode（`Failed to open dex files from /proc/self/fd/N: Permission denied`），API 28
   模拟器的宽松策略才会放行。该路由返回前由 `verifyDexLoaded` + `verifyFdReadable` 验证，失败自动降级 b1。

4. **b1 有内存代价**
   API 29+ 的 `InMemoryDexClassLoader(ByteBuffer[], String, ClassLoader)` 是公开构造器（无需 hidden API），但
   50 MB dex 全量解密进 direct memory 且不可回收（实测总 PSS 267 MB vs b2 的 176 MB），所以 `auto` 首选 b2、b1 后备；
   API 28 没有该构造器，直接跳过 b1。

5. **API 28 走反射替换 LoadedApk（best-effort）**
   失败只记日志并降级；29+ 走官方 `instantiateClassLoader`。兼容性依赖 `ApplicationInfo.className`（manifest 的
   `android:name`）；没有自定义 Application 的 App 会跳过 `verifyDexLoaded`。

6. **AXML 仅改已有属性值**
   要求 manifest 已合并 `android:appComponentFactory`（引入 androidx.core 的 app 多有，例如 Lumbra 的值是
   `androidx.core.app.CoreComponentFactory`）；没有该属性会明确报错，不做资源映射合成 fallback。

7. **JVM T2 只覆盖 `LDC` 字符串**
   `invokedynamic` 字符串拼接 recipe（纯 Java `+` 拼接）、注解值、字段 `ConstantValue`、编译期内联的
   `static final String` 不在范围；Kotlin 默认 `StringBuilder` 拼接的常量参数是 `LDC`，可覆盖。

8. **桌面多 jar 与 release ProGuard**
   `jvm-image` 的 `--include`/`includes` 命中类才会进容器；第三方 jar 与未命中的类仍在明文 jar 中。
   容器只做类级保护（资源、`META-INF/services` 文本、`META-INF/versions/` 多版本类保持明文）。
   推荐在加固前对自家代码跑 ProGuard/R8 收缩与改名；`harden retrace` 只做「类 → 来源 jar」堆栈注释，不还原类名。
   桌面加固 v2 起签名清单还覆盖每个 runtime 类条目与 patch 后 native 库的 SHA-256：改动它们会在自检里报
   `runtime-class-modified:<条目>` 或让 `T4` 加载失败（`native library integrity check failed`）。这只是抬高
   篡改成本，不是不可绕过——攻击者若同时改掉 `SelfCheck`/`T4` 里的校验代码仍可绕过（见第 19 条）。

9. **反调试策略分两档**
   默认（debug / 未 `enforce`）只 stderr / `Log.w` 上报，不退出；正式策略（`enforce = true` / `--enforce`，Android
   非 debuggable release 自动启用）命中信号时先落本地 JSONL 事件日志（含 `nonce`；可选 HTTP POST，带签名），再立刻
   中止进程（桌面 `halt(87)`；Android `killProcess` + `exit(87)`）。
   - 桌面本地日志默认 `%LOCALAPPDATA%/Lumbra/...` 或由 `eventLog` 指定，省略时 `~/.harden/harden-events.log`；
   - Android 在 app 私有 `<dataDir>/harden-events.log`（64 KB 上限，保留最后 50 行；同信号 30 秒去重）；
   - 远端上报同步/后台线程各 1s 超时，失败静默不影响退出；Android 明文 HTTP 上报需应用允许 cleartext；
   - 被 kill 的 Android 前台 Activity 会被系统重启，因此会反复拦截，但 30 秒窗口内不会重复写日志/发 POST；
   - 隐私最小化：`maps-hit` 只上报命中 token（`frida`/`gadget`/`liblief`/`riru`/`xposed`/`lsposed`/`liblsp`/`libzygisk`/
     `zygisk`），`xposed-stack` 只报固定 token（`XposedBridge`/`LSPosed`/`LSPHooker_`/`EdHooker_`），Java 与 native
     都不上传 maps 整行路径或类名。

10. **桌面原生探测的验证范围**
    Windows 已实测（`harden_t4.dll` 原生探测；正常启动无误报 + 真实调试器下报出 `native-debugger-present` 等信号；
    JNA 仅作为 T4 不可用时的回退保留）；Linux 的 `/proc` 扫描、`maps` token 扫描、`LD_PRELOAD` 与 macOS 的
    `sysctl`/dyld 镜像扫描**尚未在那两个系统实机验证**（代码路径存在，经条件编译 + try/catch 包裹）；
    `harden_t4` 只在构建主机平台由 cargo 编出，Linux/macOS 发版需在对应平台构建
    （资源路径 `harden/jvm/native/<tag>/` 已预留 linux-x64/linux-arm64/macos-x64/macos-arm64）。
    Windows 硬件断点检查只覆盖 x64；Windows 模块名 token 扫描（`native-module-hit:<token>`）只验证了干净路径，
    未在装有 frida-agent 的 Windows 上做正向触发。`JAVA_TOOL_OPTIONS`/`_JAVA_OPTIONS`/`JDK_JAVA_OPTIONS` 检查按
    空白分词匹配 `-agentlib`/`-agentpath`/`-javaagent`/`-Xrunjdwp`/含 `jdwp=` 的 token，属启发式。

11. **Android 正向触发验证范围**
    已实测：`debugger-connected`（`am set-debug-app -w` + JDWP 附加）、`tracer-pid`（模拟器 root `PTRACE_SEIZE`）、
    `signature-mismatch`（换 key 重签但 pin 旧证书）、`maps-hit:frida`（模拟器/真机 frida spawn）、`maps-hit:lsposed` 与
    `xposed-stack:LSPosed`（真机 LSPosed 模块入作用域后）；
    **注意**：LSPosed 1.9.2-it 即使已入作用域，也不会把 `de.robv.android.xposed.XposedBridge` 暴露到 App 自己的
    classloader，所以 `xposed-class`（Java `Class.forName` 与 native `FindClass`）在 LSPosed 上不触发——该信号面向把
    Xposed API 放在 boot classpath 的旧版 Xposed / EdXposed（仅单测）；LSPosed 由 `maps-hit:lsposed` 与
    `xposed-stack:LSPosed` 捕获；LSPosed 只向处于启用模块作用域内的 App 注入，未入作用域时无痕迹、不误报。
    真机上「启动后再 attach（非 spawn）」的延迟复检正向触发未做。

12. **壳陷阱 / 声明 / 水印（A2/A3/A5）的边界**
    只是抬高阅读/token 成本（反编译输出 ~11×：26 个陷阱类，每构建随机命名/包/switch 规模，4 个拟真诱饵），
    **不阻止 jadx 反编译真实 runtime 类**（实测 jadx 1.5.3 仍 5 s 跑完、exit 0）；常量传播可能把真代码常量显示成
    诱饵类字段，属额外混乱而非阻断。诱饵密钥与真实 master 无关；不同 jadx 版本表现会变；`--no-shell-traps` 可关。
    桌面端同源实现（`harden.jvm` 下的 20 诱饵 + 4 拟真 + `ProprietaryNotice` + 噪声，诱饵优先复用被改名的旧 runtime
    类名，如 `harden.jvm.SelfCheck` 是诱饵而真 SelfCheck 已改名为单字母类）：同样只是静态阅读干扰，诱饵从未被运行时
    引用，也不改变 jar 合法性；`--no-shell-traps` 可关。
    声明与水印是**合规信号 + 溯源手段，不是技术阻断**——对无视声明的分析者无效；水印只证明「这个构建从哪里泄露」，
    不防篡改（可被移除）。声明文本为真实版权声明，不含违禁词/假凭据；拟真诱饵 URL 用 `.invalid` 保留域名。
    **不能靠破坏 dex 让 jadx 读不了壳**：实测改 checksum 或改诱饵 descriptor 会被 ART `DexFileVerifier` 拒绝
    （`Out-of-order string_ids` 等），应用无法启动。

13. **B1 bootstrap 运行时混淆的边界**
    只改名 + 剥 debug 信息，逻辑仍可读（例如 `oe0f2a.java` 里还能看懂 AES-GCM 调用），不是安全边界；契约类
    （manifest factory、`T4`/`AnonFd`/`NativeProbe`/`StringVault`/`Vm`/`KeyMaterial`）必须保留可读名；改名类必须在
    同一个包内（换子包会 package-private `IllegalAccessError`）；`--no-runtime-obfuscation` 可关。
    桌面端 B1（`JvmRuntimeRemap`）同理：13 个非契约 runtime 类改成 `harden.jvm.<单字母>` 并同步改方法/字段名、
    剥 debug；契约 `BootClassLoader`（`-Djava.system.class.loader` 指定）、`KeyMaterial`（生成类）、`T4`（JNI 绑定）、
    `StringVault`（T2 改写后的 `get(I)` 调用目标）、`Vm`（含 `Vm$Program`，T3 stub 调用目标）、`VmBridge`（T3 生成的
    静态成员桥实现接口）保留；JNA 接口方法名与 `Runnable.run` 等平台覆盖方法保留。
    逻辑仍可读（例如在单字母类里能认出 AES-GCM/清单校验调用），只抬高阅读与打补丁定位成本。

14. **T2/T3 边界与性能**
    T2 只改写方法体里的 `const-string`（Android）/ `LDC`（桌面）字符串（注解、`ConstantValue`、编译期内联、
    bootstrap/runtime 不动）；T3 只翻译白名单内的静态方法，上限默认 15（可调 0–64）。Android T3 仍是极小方法
    （int/String 常量、算术、分支、返回）；**桌面 T3（2026-12-19 扩展）**额外覆盖 int 补全（`IDIV/IREM`、`I2B/I2C/I2S`、
    `TABLESWITCH/LOOKUPSWITCH`）、long/float/double（算术/转换/`LCMP/FCMPL/FCMPG/DCMPL/DCMPG`）、`GETSTATIC/PUTSTATIC`、
    `INVOKESTATIC` 与引用分支，**仍拒绝**实例字段/方法、`new`、数组创建/访问、`CHECKCAST/INSTANCEOF`、try-catch、
    monitor、`invokedynamic`（保留原方法）。T3 只替换方法体，不做类改名或控制流混淆；虚拟化方法整体是解释执行
    （含装箱），实测同构空循环约 23 ns/次（原生 <1 ns/次），仍只适合小工具方法、热路径慎用。
    静态成员**不走反射**：每包生成一个实现 `harden.jvm.VmBridge` 的桥类（`call(int, Object[], int)` + tableswitch），
    调用方类内为每个 site 生成包私有 `synthetic static` 直调 helper（内部就是原始 `GETSTATIC/PUTSTATIC/INVOKESTATIC`，
    从 VM 寄存器数组按槽位直读参数），桥类随受保护类一起加密进容器。因此访问控制、nest-mate、`<clinit>` 触发、
    字段窄化、包装器适配与原异常透传都由 JVM 按调用方字节码语义执行（没有 `setAccessible`、JDK 强封装或
    `InvocationTargetException` 问题）。实测 800 万次循环调用静态 helper：静态调用边际开销约 3 ns/次（反射实现
    约 21 ns/次），整个循环约 57–59 → 约 26 ns/次（约 2.2×）；剩余开销是 VM 边界本身（与一条 VM 指令同量级）。
    桌面 T3 与 Android 共用 `LMBV` 格式与 1–50 指令集（`OP_CONST_NULL=7` 两端同步）；桌面扩展 60–142 只由
    `JvmVmVirtualizer` 生成、`harden.jvm.Vm` 执行。默认关闭（与 Android 一致，需 `--vm-auto` / `--vm-method` 或 DSL
    的 `vmAuto`/`vmMethods` 显式开启）；翻译前按 JVM 槽宽度做全方法栈深度模拟，任何不一致或越界都拒绝并保留原方法
    （fail-closed）；虚拟化方法内的字符串进入 `@vm/<n>` 常量池（解析时 `intern()`，保持 `==` 语义），不再出现在类
    常量池/`@strings`。**静态阅读边界**：解密后的调用方类里能看到 helper 方法及其访问的静态成员符号（`GETSTATIC`/
    `INVOKESTATIC` 目标与描述符）以及合成桥类，但控制流、参数计算与常量仍在加密的 `@vm/<n>` 程序里；异常堆栈里
    可能出现 `harden$vm$<tag>$<n>` helper 与 `<pkg>/HardenVmBridge<tag>` 帧。
    真实 26 dex debug APK 的加固耗时约 4–5 分钟（R8 release APK 单 dex 时快得多）。

15. **`.aab` 输入仍直接拒绝**
    需 bundletool universal APK 或 base + splits。split 流程已用真实 `bundleRelease` AAB 实跑（详见历史证据），
    但工具不负责自动编排 AAB → splits 发布。

16. **工具只删除旧签名，不会替你保管密钥**
    发布必须用正式 release key 重签；`--work-dir` / `build/harden/` 里的中间文件与 mapping 不要提交/随包分发。

17. **`KeyMaterial` 不再含 master**
    桌面 `-Djava.system.class.loader` 会让 HotSpot 打印一条 “Archived non-system classes are disabled” CDS 警告
    （不影响功能，GUI 不可见）。

18. **其他未做 / 不在范围**
    Linux/macOS 实机验证；iOS/其他平台；旧版 Xposed/EdXposed 实机（`xposed-class` 仅单测）；独立 API 级设备完整性
    （Play Integrity 等）与**设备包装密钥（C1，见下）**。

19. **桌面加固 v2 的边界（完整性校验可被同进程补丁绕过）**
    - **T3-desktop 是可选且白名单受限的**：默认关闭；覆盖白名单内的静态方法（int 补全 / long/float/double /
      静态字段 / `INVOKESTATIC`，见第 14 条），实例方法、`new`、数组、try-catch 等其余业务方法解密后仍是可读 JVM
      字节码；T3 只替换方法体，不改名业务类、不做控制流混淆。静态成员由生成的 `VmBridge` + 调用方类内直调 helper
      执行（无反射；边际开销约 3 ns/次，与一条 VM 指令同量级），但虚拟化方法整体仍是解释执行（空循环约 23 ns/次
      vs 原生 <1 ns/次）；解密后的调用方类会暴露 helper 访问的静态成员符号；`INVOKESTATIC` 目标若本身也被虚拟化则
      走嵌套 VM 调用（正常工作，开销叠加）；堆栈里会多出合成 helper / 桥类帧。
    - **完整性校验是同进程自证**：`runtime-class-modified` 由 `SelfCheck` 读 jar 条目哈希比对；`T4` 的
      `native=` 哈希校验只解析清单文本、不验签（签名校验在 `SelfCheck`，enforce 构建会在解密前 halt(87)）。
      能改 `SelfCheck`/`T4` 字节码或替换 launcher 参数的分析者仍可绕过；它挡的是「只改一处」的低成本补丁。
    - **A1-desktop 只隐藏导出表**：`llvm-objdump -p` 已确认导出表仅 `JNI_OnLoad`，但 DLL 字符串里仍能看到
      `harden/jvm/T4`、`open`/`probe` 等绑定名；`JNI_OnLoad` 本身也可被替换。
    - **原生库临时文件**：Windows 上加载中的 DLL 无法立即删除，`deleteOnExit` 之前仍可从临时目录找到（随机目录名 +
      清单哈希校验）；POSIX 上加载后立即 unlink，但进程内存里仍可 dump。
    - **`harden/manifest.txt` 本身**：Ed25519 签名只防伪造，不防整份删除（缺失 → `manifest-missing` 信号；
      enforce 构建 halt，report-only 构建继续）。

## 2. 下一阶段重点事项：C1 设备包装密钥

> 状态：**拟实施、尚未写代码**。这是当前保护链条里唯一的治本项；其余候选（B2 最小 stub 壳、Android 侧 T2/T3 扩展、
> Android 延迟复检扩展）暂不列为本阶段重点（桌面端 B1/A5/声明水印/原生探测对齐与 T3-desktop 小 VM 已在 2026-12-19
> 落地，桌面 T3 已扩 int 补全 / long/float/double / 静态成员并改为直调桥，见第 14、19 条；**桌面端阶段已于
> 2026-12-19 收尾**：静态调用边际开销约 3 ns/次、解释器整体约 23 ns/次已作为已知边界被接受，本阶段不再调整 T3 范围）。

### 2.1 问题

- T4 已把 HKDF/AES-GCM 下沉到 native，`KeyMaterial` 不再含 master；但每构建随机 32 字节 master 仍以明文 patch 在
  `libharden.so` 的 `.harden_master` 段（桌面在 `harden_t4` 的 `.rodata`），与 `payload.bin` 在同一个 APK 里。
- 拖出 `.so` 读 32 字节即可在任意机器离线解开容器，且同一构建的所有安装共用这一把钥匙。
- A1 / A5 / A2/A3 / B1 只是抬高静态分析与阅读成本，B2 最小 stub 壳只是把 runtime 再藏进容器，都没有改变
  「钥匙和锁放在同一个包裹里」；C1 把钥匙从包裹里拿走。

### 2.2 是什么

设备包装密钥（device-bound key wrapping，不是某个标准协议名）是一类做法的统称：功能密钥（master M）不再随包发；
首启时由密钥服务用「这台设备硬件密钥库里生成、不可导出的公钥」把 M 加密（包装）后下发，设备落盘的只有密文，
解包出的 M 只驻内存。

### 2.3 目标流程（Android 为主，桌面另行拍板）

1. 构建期：加固照常生成每构建随机 M 并加密 payload；**M 不再 patch 进 native 库**，而是登记到密钥服务
   （按 build id + 签名证书指纹索引；服务端持久化需 KMS/HSM）。
2. 首启：App 在 Android Keystore（TEE，可选 StrongBox）生成不可导出密钥对（RSA-OAEP，或 EC + ECIES：
   临时 ECDH + HKDF + AES-GCM）；公钥可公开，私钥不出硬件。
3. 上报：公钥 + Key Attestation 证书链（证明私钥在硬件内且属于本包）+ APK 签名证书指纹。
4. 服务端：验证明与签名 → 用设备公钥包装 M（`wrap(devicePub, M)`）下发；可限流、吊销、绑定构建/设备。
5. 设备：Keystore 解包得到 M，仅内存交给 T4 做 HKDF+AES-GCM 解密；解密后的 dex 仍走现有 `AnonFd`/内存加载路径。
   私有存储只缓存 `wrapped M`，后续离线启动直接取回由 Keystore 解包。

### 2.4 必须先说清的前提

- **M 必须本来就不随包**。在本地再生成一把 Keystore 密钥、把「包里自带的 M」加一层密文存盘无效——M 和解它的
  路径仍在同一台设备同一份代码里，静态提取照样成立。纯离线的白盒拆分/运行时拼装只能抬高成本，不算治本。
- 需要服务端与首启联网，属产品/运维决策，不只是代码改动。

### 2.5 治什么、不治什么

- 治：静态拖 `.so`/APK 拿不到 M；「一人提取、全员解密」变成「每台设备一份密文」；服务端可要求真实设备 + 正版签名
  （Key Attestation / Play Integrity），可限流、吊销、把异常设备与 `report-server` 的事件关联。
- 不治：运行时内存 dump（root/Frida 拿到 M 后仍可 dump dex，依旧依赖 §1.11 的探测 + 4 秒复检 + 事件上报）；
  离线首启、服务端被攻破、已换到钥的单机被离线解密。

### 2.6 落地难点 / 待拍板

1. **启动顺序冲突**：`HardenAppComponentFactory` 在加载 dex 前就要 M 解 payload，而首启换钥要联网 → 需要一次性
   引导步骤（首启先启不加密的极简页取钥，成功后写 Keystore 包装缓存并二次启动；或独立引导 dex），以及服务端
   不可达时的降级策略（fail-open 等于白做，fail-closed 挡住离线用户）——需产品决定。
2. **服务端**：`report-server/` 可扩 `/device/wrap`（Python 标准库 + SQLite + HMAC/时间窗/nonce 的现成脚手架）；
   正式用需 HTTPS、Key Attestation 校验、限流、审计、KMS/HSM 存 M；M 的登记可作为发布流水线的后处理步骤。
3. **平台差异**：Android 链路齐全；桌面 Windows 可 TPM/DPAPI、macOS Secure Enclave、Linux TPM2，但桌面用户对自己
   的机器有完全控制权，绑设备只防「拷到别的机器」而非本机分析，更现实的是「激活设备数」模型（单独决策）。
4. **设备覆盖**：无 GMS 设备/模拟器过不了 Play Integrity，需要产品策略（是否降级、白名单或仅 debug 包豁免）。
5. **隐私**：只上报必要设备/证明字段，延续现有 maps 只回传 token 的最小化原则。

### 2.7 开工清单与验收（草案）

- 构建侧：`AndroidHardenConfig` / CLI / Gradle 插件新增 C1 开关与密钥服务地址；产物 `libharden.so` 不再含明文 master
  （沿用占位符扫描断言），改为内置构建 ID / 公钥指纹；在服务端就绪前默认关闭。
- 客户端：Keystore 密钥对生成 + attestation、`/device/wrap` 请求、`wrapped M` 私有缓存与 Keystore 解包、
  与 `T4`/`AnonFd` 链路衔接（不落盘、不改 b1/b2/disk 路由语义）。
- 服务端：`/device/wrap`、attestation 验签、签名证书校验、限流，单测复用 `report-server/test_report_server.py`。
- 验收：真机首启取钥 → b2 启动正常且重启后离线可用；负向（错签包、模拟器、重放/篡改 attestation）被拒并有测试；
  解包确认 APK 内无明文 M；文档与证据补齐。
