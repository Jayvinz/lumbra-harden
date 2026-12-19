# 待加固客户工程接入指南

本文面向要把本工具接入自己工程的人：说明接入方式、前置条件、Android / 桌面两条路径的具体改法、签名与
CI、验证方法以及常见坑。工具本身怎么实现见 [`architecture.md`](architecture.md)，插件 DSL 全量字段见
[`gradle-plugin.md`](gradle-plugin.md)。

## 1. 选择接入方式

| 方式 | 适合场景 | 入口 |
|---|---|---|
| **Gradle 插件**（推荐） | 已有 Gradle 构建的 Android / JVM / Compose Desktop 工程，希望 `hardenJvm` / `hardenJvmImage` / `hardenAndroidApk` 变成普通构建任务 | `id("top.jayvin.lumbra.harden")` + `harden { ... }` |
| **独立 CLI** | 非 Gradle 构建、发布流水线、分步签名/自定义打包脚本 | `harden jvm` / `jvm-image` / `android` / `retrace` |
| **库 API** | 需要自定义多 jar 布局或嵌入其它工具（如动态生成的 jar 集合） | `JvmHardener.hardenJars(...)` 等 |

两种方式产物完全一致（共用 `:core`）。插件只是把 CLI 的参数映射成任务属性，并处理任务依赖与增量。

### 1.1 作为 git submodule 接入（主工程自用）

Lumbra 主仓库（`Jayvinz/omniplay`）把本仓库作为 git submodule 挂在仓库根 `harden/`，子模块指针固定到某个
`lumbra-harden` 提交；主仓库的 `app-desktop/build.gradle.kts` 与发布 workflow 直接使用该目录（路径与拆分前一致）。

```bash
# 克隆主仓库后初始化 / 更新子模块
git submodule update --init --recursive

# 在主仓库里升级子模块到本仓库 main 最新提交
git -C harden fetch origin && git -C harden checkout origin/main
git add harden && git commit -m "chore(harden): bump lumbra-harden submodule"
```

- **单一源**：所有加固工具改动先在本仓库提交并推送，再回主仓库提交子模块指针；不要直接改主仓库 `harden/` 里的文件。
- **CI 私有子模块**：主仓库 workflow 默认的 `GITHUB_TOKEN` 无权读取本私有仓库，需要在本仓库建一个只读
  fine-grained PAT（仅 `Jayvinz/lumbra-harden`，Contents: Read），存为主仓库 secret `HARDEN_REPO_TOKEN`；
  检出时在主仓库 checkout 之后执行：

  ```yaml
  - name: Checkout harden submodule
    env:
      HARDEN_REPO_TOKEN: ${{ secrets.HARDEN_REPO_TOKEN }}
    run: |
      git -c url."https://x-access-token:${HARDEN_REPO_TOKEN}@github.com/".insteadOf="https://github.com/" \
        submodule update --init --recursive
  ```

  若 `HARDEN_REPO_TOKEN` 未配置，子模块目录为空，`harden` 相关任务会因找不到 `gradlew` 失败（不会静默用旧代码）。
- 其它消费方式（`includeBuild` / `publishToMavenLocal` / 内部 Maven）见下文与 [`gradle-plugin.md`](gradle-plugin.md)。

## 2. 通用前置清单

- 应用自有代码可被按类名/包名匹配（`includes` 的点分 glob）；第三方代码通常不纳入。
- **JDK 17**：构建工具、插件与桌面运行时需要。
- 仅当**从源码构建本仓库**时需要：Rust（cargo，编桌面 `harden_t4`）、Android SDK + NDK（编 `libharden.so` 与 D8）。
  通过 `publishToMavenLocal` 或内部仓库消费插件时不需要这些（`:core` jar 已带编好的 native 资源）。
- 规划产物的**运行环境**：
  - 桌面：启动器必须加 `-Djava.system.class.loader=harden.jvm.BootClassLoader`（jpackage/jvm-image 会自动写进
    `<Name>.cfg`；单 jar / 自研启动器需要自己加）；正式包再加 `-XX:+DisableAttachMechanism`；jlink 镜像要包含
    `java.management` 模块。
  - Android：合并后的 manifest 必须已有 `android:appComponentFactory` 属性（`androidx.core` 应用通常已有
    `androidx.core.app.CoreComponentFactory`；AXML 补丁不合成新属性）；`minSdk >= 28`。
- 想清楚 **report-only 还是 enforce**：调试/内部包用默认（只打日志），正式发布包用 `enforce = true` /
  `--enforce`（命中信号写事件日志 + 可选上报 + 杀进程；Android release 非 debuggable 包会自动 enforce）。
- 密钥/密码只通过环境变量、Gradle 属性或 CI secret 注入，**不要提交到仓库或写进构建脚本字面量**。

## 3. Android 客户工程接入

### 3.1 接入步骤

1. **工程解析插件**：根 `settings.gradle.kts` 增加（本地联调用 `includeBuild`，或先 `./gradlew publishToMavenLocal`
   后用 `mavenLocal()` + `version "1.0.0"`）：

   ```kotlin
   pluginManagement {
       includeBuild("../lumbra-harden")
       repositories {
           gradlePluginPortal()
           mavenCentral()
           google()
       }
   }
   ```

2. **在 `app/build.gradle.kts` 应用插件并配置 `harden { android { ... } }`**：可直接复制
   [`examples/android-client/app-build.gradle.kts.template`](../examples/android-client/app-build.gradle.kts.template)，
   关键项：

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
           keystoreFile.set(file(System.getenv("HARDEN_KS_FILE")))
           keyAlias.set(providers.environmentVariable("HARDEN_KS_ALIAS"))
           storePassword.set(providers.environmentVariable("HARDEN_KS_PASS"))
           keyPassword.set(providers.environmentVariable("HARDEN_KEY_PASS"))
           route.set("auto")
           enforce.set(true)
           vmAuto.set(true)
           vmInclude.set(listOf("com.example.app."))
           shellTraps.set(true)
           copyrightHolder.set("Example Studio")
       }
   }
   ```

   - **输入 APK 文件名**：AGP 配了 release signingConfig 时是 `app-release.apk`，未配签名时是
     `app-release-unsigned.apk`；按你的变体/AGP 版本调整。未传 keystore 时输出为**未签名**加固 APK，需要你自己
     `zipalign` + `apksigner`（此时运行时不做证书 pin）。
   - **`--enforce`/`enforce`**：Android **release 非 debuggable** 包会自动 enforce，无需显式传；debug 包显式传才会。
   - **版权声明 holder**：`copyrightHolder`/`--copyright-holder` 决定 `ProprietaryNotice` 里的版权方（默认 `Lumbra`），
     对外分发前改成你的权利主体名称。
   - **上报**：`reportUrl` + `reportSecret`（或环境变量 `HARDEN_REPORT_SECRET`）；不配则只有 app 私有目录的
     `harden-events.log`（`<dataDir>/harden-events.log`，可用 `run-as <pkg> cat harden-events.log` 查看）。

3. **AAB / splits 发布**：

   - `.aab` **不能**直接作为输入。用 `bundletool build-apks --mode=default` 或 `--mode=universal` 产出 APK；
   - **universal APK**：直接作为 `inputApk`（APK 无 `lib/` 时会写入 4 个 ABI 的 `libharden.so`）；
   - **base + splits**：`inputApk` = `base-master.apk`，`splitApks.from(dir or files)` 指到各 split（≤32 个），
     并配置 keystore。工具会为含 `lib/<abi>/*.so` 的 split 补入**同一 master** 的 `libharden.so` 并重签，产物写在各
     split 同目录的 `<name>.hardened.apk`；同时 base 不再为 split 已覆盖的 ABI 重复放 `libharden.so`；
   - 把加固后的 base 与各 `<name>.hardened.apk` 一起安装：`adb install-multiple base-hardened.apk *.hardened.apk`，
     商店/分发侧同理替换对应 split。

4. **验证**（详见 §5）：

   ```bash
   ./gradlew :app:assembleRelease :app:hardenAndroidApk
   unzip -l app/build/harden/app-hardened.apk | grep -E 'assets/harden/payload.bin|lib/.*/libharden.so'
   apksigner verify --print-certs app/build/harden/app-hardened.apk
   adb install -r app/build/harden/app-hardened.apk
   adb logcat -s Harden          # 期望：I Harden : loader route: b2
   ```

### 3.2 用 CLI 做同一件事（CI / 非 Gradle）

```bash
harden android \
  --input app/build/outputs/apk/release/app-release.apk \
  --output build/harden/app-hardened.apk \
  --split-apk splits/base-x86_64.apk --split-apk splits/base-arm64_v8a.apk \
  --route auto --enforce \
  --vm-auto --vm-include "com.example.app." --vm-max 15 \
  --copyright-holder "Example Studio" \
  --ks "$HARDEN_KS_FILE" --ks-alias "$HARDEN_KS_ALIAS" \
  --ks-pass "pass:$HARDEN_KS_PASS" --key-pass "pass:$HARDEN_KEY_PASS"
```

### 3.3 已知前置与限制（Android）

- **`appComponentFactory` 属性必须已存在**：若合并后的 manifest 没有该属性会报错退出（工具不做资源合成 fallback）。
- **minSdk 28**：D8 默认 `--min-api 28`；运行时按 API 28+ 设计。API 28 通过反射替换 `LoadedApk`（best-effort）；
  API 29+ 使用公开构造器/钩子。
- **路由**：`auto` 首选 b2（`/proc/self/fd/N`，需要 `libharden.so`），失败自动降 b1（API 29+，内存占用更高）再降
  disk（明文落盘，仅兜底）。生效路由看 logcat `I Harden : loader route: ...`。
- **native 库 ABI**：输入 APK 已有 `lib/<abi>/` 时只给已有 ABI 写 `libharden.so`；完全没有 `lib/` 时写 4 个 ABI。
- **不要改 signing 配置后不更新 keystore pin**：pin 来自 `--ks` 证书或 `certSha256`；换签名证书后要重新加固。
- **壳陷阱与审核**：陷阱/声明/水印只是阅读与 token 成本 + 合规/溯源信号，不改变行为、不阻止反编译（jadx 仍能读完），
  且声明文本刻意不含违禁词/假凭据。最终以应用商店审核为准；如有顾虑可用 `shellTraps = false` / `--no-shell-traps`。
- **调试包**：debbugable APK 默认只打 `Log.w("Harden", ...)` 不退出；正式包自动 enforce。

## 4. 桌面 JVM 客户工程接入

### 4.1 单 jar（`hardenJvm` / `harden jvm`）

在 `build.gradle.kts` 接入 `harden { jvm { ... } }`（可运行示例见 [`examples/jvm-client`](../examples/jvm-client)）：

```kotlin
harden {
    jvm {
        inputJar.set(tasks.named<Jar>("jar").flatMap { it.archiveFile })
        outputJar.set(layout.buildDirectory.file("harden/app-hardened.jar"))
        includes.set(listOf("com.example.app.Main", "com.example.app.internal.**"))
        excludes.set(listOf("com.example.app.api.**"))
        mappingOut.set(layout.buildDirectory.file("harden/harden-mapping.txt"))
    }
}
```

**必须**让加固后的 jar 带上启动参数（否则主类 `ClassNotFoundException`）：

```
-Djava.system.class.loader=harden.jvm.BootClassLoader
-XX:+DisableAttachMechanism        # 正式包；不阻止调试器就少一层自检
```

- 参考：Gradle `application { applicationDefaultJvmArgs = listOf(...) }`；自研启动脚本/服务包装器手动加；
- 只有单 jar 时没有自动改 launcher cfg 的步骤（要自动改写 cfg 请用 `jvm-image`）；`--output` 必须不同于 `--input`。

### 4.2 jpackage / Compose Desktop App Image（`hardenJvmImage` / `harden jvm-image`）

推荐链路：**release ProGuard → `createReleaseDistributable` → 暂存（Sync）→ `hardenJvmImage`（从暂存重建到
`app-hardened`）→ 安装包任务消费 `app-hardened`**。

```kotlin
val stageImage = tasks.register<Sync>("stageAppImage") {
    dependsOn("createReleaseDistributable")
    from(layout.buildDirectory.dir("compose/binaries/main-release/app")) // 按插件版本确认实际目录
    into(layout.buildDirectory.dir("app-staging"))
}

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
```

要点：

- **镜像目录**：`image`/`sourceImage` 指向包含 `app/` 和 `<Name>.cfg` 的镜像根目录（不是 `app/` 本身）；
- **必须给 jlink 镜像加 `java.management` 模块**（`compose.desktop.application.nativeDistributions.modules("java.management")`
  或 jlink 参数 `--add-modules java.management`），否则 `SelfCheck` 读不到 JVM 参数并记 `management-api-unavailable`；
- `sourceImage` 每次先清空 `image` 再复制，确保永远从未加固副本出发（避免二次加固/增量误判）；
- 工具会改 `<Name>.cfg` 的 `[JavaOptions]` 追加上述两个 `java-options=`（已存在不重复）；
- 安装包任务（`packageMsi` / `packageReleaseMsi` / `packageZip` 等）要指向加固后的镜像（依赖 `hardenJvmImage`，
  并把输入目录改成 `app-hardened` 下的路径）；
- `mappingOut` / `buildInfoOut` 归档到 `harden-out/` 等**不随包分发**的位置；`harden-build.json` 不含密钥；
- **不要**把 `createReleaseDistributable` 的输出直接原地加固后又让其它任务复用（会污染 dev/未加固产物）。

CLI 等价命令：

```bash
harden jvm-image \
  --source-image build/app-staging/App \
  --image build/app-hardened/App \
  --include "com.example.desktop.**" \
  --enforce --event-log App/harden-events.log \
  --vm-auto --vm-include "com.example.desktop." --vm-max 15 \
  --mapping-out build/harden-out/harden-mapping.txt \
  --build-info-out build/harden-out/harden-build.json
```

### 4.3 多 jar / 自研布局（库 API）

需要把多份 jar 的命中类汇入一个容器、但不使用 jpackage 时，直接调用 `JvmHardener.hardenJars(inputs, config)`：
`inputs[0]` 是 host jar（得到运行时、容器、签名清单），其余 jar 只移除命中类；重复类名直接报错。输出必须写到
临时/独立文件再替换，不能与输入同路径。

### 4.4 已知限制（桌面）

- T2 只覆盖方法体 `LDC` 字符串；注解值、`ConstantValue`、编译期内联、非字符串常量不在范围；
- 第三方 jar 与未命中模式的类保持明文；
- 受保护业务类**不重命名**（只进容器 + T2）；运行时类默认经 B1-desktop 改名 + 剥 debug、host jar 默认带 A5 陷阱
  （`obfuscateRuntime = false` / `shellTraps = false` 可关）。业务类混淆请在加固前用 ProGuard/R8
  （`harden retrace` 标注来源 jar；ProGuard 的类名映射用其自身 mapping 还原）；
- T3-desktop 为可选（默认关，`--vm-auto` / `--vm-method` / `vmAuto` / `vmMethods` 开启），只翻译白名单内的静态方法：
  int-like/long/float/double 与引用参数和返回、常量、局部变量、int 算术（含 `IDIV/IREM`、`I2B/I2C/I2S`）、
  long/float/double 算术/转换/比较、分支、`TABLESWITCH/LOOKUPSWITCH`、`GETSTATIC/PUTSTATIC`、`INVOKESTATIC`；
  含实例字段/方法、`new`、数组创建/访问、`CHECKCAST/INSTANCEOF`、try-catch、monitor、`invokedynamic` 的方法原样
  保留为可读 JVM 字节码。T3 只替换方法体，不重命名类，也不做控制流混淆；静态成员不走反射（每包生成 `VmBridge`
  实现 + 调用方类内直调 helper，类初始化、访问控制、包装器适配、原异常透传按调用方字节码语义；实测静态调用边际
  开销约 3 ns/次），字符串常量保持 intern 语义；虚拟化方法整体仍是解释执行（同构空循环约 23 ns/次 vs 原生 <1 ns/次），
  每次调用有装箱与解释开销，适合小工具方法而非热路径；解密后的调用方类里会看到直调 helper 访问的静态成员符号；
- 完整性校验（runtime 类/native 库哈希）与 `JNI_OnLoad` 导出隐藏属同进程自证，能同时改掉校验代码的分析者仍可绕过；
- 非 Windows 平台（Linux/macOS）的原生探测/构建未在实机验证；`harden_t4` 需要在目标平台用 cargo 构建。

## 5. 签名、密钥与事件上报

- **keystore 密码**：`storePassword`/`keyPassword` 在插件里是 `@Internal` 输入（不参与产物）；CLI 用
  `--ks-pass`/`--key-pass`。推荐从 CI secret / 环境变量注入。
- **上报签名密钥**：`reportSecret` / `--report-secret`，或环境变量 `HARDEN_REPORT_SECRET`（CLI 与插件都会回退读取）。
  配置后事件会带 `X-Harden-Timestamp` 与 `X-Harden-Signature`（HMAC-SHA256）；服务端部署见
  [`report-server.md`](report-server.md)。
- **事件内容隐私**：`maps-hit` 只上报命中 token；`xposed-stack` 只报固定 token；不上传 maps 整行路径。
- **Android 证书 pin**：`keystoreFile` 存在时自动取 alias 证书 SHA-256 写入 `KeyMaterial`，运行时与 APK
  Signing Block（v3 优先 / v2）比对；也可用 `certSha256` / `--cert-sha256` 显式指定（分步签名场景）。

## 6. CI 接入示例

```yaml
# 伪代码示意：按你的 CI 调整路径与 secret 名称
steps:
  - name: Build harden CLI
    run: ./gradlew :core:installDist        # 或直接使用本仓库发布的 distZip / 插件产物
  - name: Build release APK
    run: ./gradlew :app:assembleRelease
  - name: Harden + sign
    env:
      HARDEN_REPORT_SECRET: ${{ secrets.HARDEN_REPORT_SECRET }}
    run: |
      ./core/build/install/harden/bin/harden android \
        --input app/build/outputs/apk/release/app-release.apk \
        --output dist/app-hardened.apk \
        --route auto --enforce --vm-auto --vm-include "com.example.app." --vm-max 15 \
        --ks "$KS_FILE" --ks-alias "$KS_ALIAS" \
        --ks-pass "pass:$KS_PASS" --key-pass "pass:$KEY_PASS"
      echo "$KS_FILE" >/dev/null # secret 以 CI 注入为准
  - name: Verify
    run: |
      apksigner verify --print-certs dist/app-hardened.apk
      unzip -l dist/app-hardened.apk | grep -q 'assets/harden/payload.bin'
      unzip -l dist/app-hardened.apk | grep -q 'lib/.*/libharden.so'
```

要点：CI 里**不要**把密钥写进仓库变量以外的地方；`HARDEN_REPORT_SECRET` 只放 env，不要出现在命令行参数（会进日志）。
Android release 签名 keystore 与加固使用的是同一把；如需在 CI 中避免二次签名，可直接传 `--cert-sha256`
跳过 keystore 读取（但仍需签名步骤）。

## 7. 验证清单

**Android**

- [ ] `unzip -l <out.apk>` 有 `assets/harden/payload.bin` 与每个目标 ABI 的 `lib/<abi>/libharden.so`；
- [ ] 原始 `classes*.dex` 只被新 bootstrap `classes.dex` 取代（无旧 dex 残留，T2/T3 后 payload 无明文串）；
- [ ] `apksigner verify --print-certs` 通过，证书与 keystore 一致；
- [ ] 真机/模拟器（API 28+）安装启动，logcat 出现 `I Harden : loader route: b2`（或 b1）；
- [ ] 干净启动无 `W Harden : signal:`、无 `harden-events.log`；
- [ ] 需要时做正向触发（`am set-debug-app -w`、frida spawn 等）确认信号 + 日志 + 进程退出；
- [ ] 需要时用 jadx 看壳：应看到 bootstrap runtime + 陷阱/声明/水印（非必需，只是成本评估）。

**桌面**

- [ ] 缺 `-Djava.system.class.loader` 启动应失败（说明运行时生效）；带齐参数正常启动；
- [ ] `<Name>.cfg` 的 `[JavaOptions]` 出现 loader 与 `DisableAttachMechanism`（jvm-image）；
- [ ] 受保护类不在 jar 目录里；`harden/container.bin`、`harden/manifest.txt`、`harden/manifest.sig` 存在，
  host jar 内有 `harden/jvm/*`（默认含单字母改名 runtime 类、契约 `Vm`/`Vm$Program`、`ProprietaryNotice` 与 26 个陷阱类）
  与 native 库资源；
- [ ] 开启 T3 时任务输出/CLI 显示 `vm methods: N (programs N)`；`ContainerReader`/构建日志可确认容器含 `@vm/<n>` 条目，
  加固产物与原 jar 输出一致；
- [ ] `harden/manifest.txt` 含 `runtime=` / `native=` / `watermark=` 行（runtime 共 19 条：17 个 runtime 类含 Vm/Vm$Program +
  KeyMaterial），且 `runtime=` 条目与 jar 内字节 SHA-256 一致；
- [ ] `--enforce` 构建下正常启动不写事件日志；附加调试器/缺 `DisableAttachMechanism`/改任一 runtime 类条目时写日志并 exit 87；
- [ ] `JAVA_TOOL_OPTIONS` 等环境变量里塞 `-agentlib:jdwp` 时 stderr 出现 `env-agent-option:<变量名>`；
- [ ] `mappingOut` / `buildInfoOut` 位于随包产物之外。

## 8. 排障

| 现象 | 可能原因 / 处理 |
|---|---|
| `Android App Bundles (.aab) cannot be hardened directly` | 先用 bundletool 转 universal APK 或 base+splits |
| `manifest has no android:appComponentFactory` / AXML 补丁失败 | 合并后的 manifest 没有该属性；在 app 引入 androidx.core 或显式声明 factory 后再试 |
| 安装后启动崩溃 `ClassNotFoundException: <App>` / 路由日志缺失 | 未走加固后的 manifest（确认 `android:appComponentFactory` 被改写、用的是 `outputApk`）；或 minSdk < 28 |
| logcat `W Harden : loader route b2 unavailable: ...` | b2 需要 `libharden.so`（检查 ABI 是否匹配 / `lib/` 是否被打包）；会自动降级 b1/disk |
| 签名校验 `signature-mismatch` | 加固后又用别的证书重签；用同一 keystore 重新加固或同步 `certSha256` |
| `keystore alias not found` | `keyAlias` / `--ks-alias` 写错 |
| 桌面启动 `ClassNotFoundException: <main>` | 没有传 `-Djava.system.class.loader=harden.jvm.BootClassLoader` |
| 事件日志出现 `management-api-unavailable` | jlink 镜像缺少 `java.management` 模块；补上（桌面 self-check 读参数用） |
| 桌面 release 镜像启动即退出 87 | `--enforce` 下检测到调试器/缺 `DisableAttachMechanism`/完整性失败；看 stderr `[harden]` 与事件日志 |
| `output jar must differ from input jar` | 输出必须写新文件，不能覆盖输入（jvm-image 用 `sourceImage` 暂存避免二次加固） |
| `Android SDK not found` / `android.jar not found` | 设置 `ANDROID_HOME` / `ANDROID_SDK_ROOT` 或 `local.properties` 的 `sdk.dir`，或 `-PandroidSdk=` / `-PandroidJar=` |
| 从源码构建报 `cargo required` / `NDK clang not found` | 源码构建需要 Rust 与 Android NDK（`sdk/ndk/<latest>` 或 `-PndkDir=`） |
| Windows 下 Gradle 报 `xargs: environment is too large for exec` | 环境变量块超过 Win32 上限；清空非必要环境变量再跑（保留 `PATH`/`HOME`/`GRADLE_USER_HOME`/`ANDROID_HOME`/`TMP`/`TEMP` 与代理变量；`TMP` 用 Windows 路径） |
| 干净启动也被杀 / 写事件 | 看事件日志里的 `signals`：常见为缺 `DisableAttachMechanism` 启动参数、debug 包被 `--enforce`、或环境里真有 frida/LSPosed 痕迹 |
| Gradle 任务被 SKIPPED | 忘记设置对应块的输入（`inputJar` / `image` / `inputApk` / `mappingFile`） |
| 客户端插件解析不到依赖 | `pluginManagement.repositories` 需要 `mavenLocal()` + `mavenCentral()` + `gradlePluginPortal()`（`:core` 的 ASM/smali 依赖在 mavenCentral） |
