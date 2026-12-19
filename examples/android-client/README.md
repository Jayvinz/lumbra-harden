# android-client —— 待加固 Android 工程的接入模板

这里给出把 `top.jayvin.lumbra.harden` 插件接入一个现有 Android 应用（AGP 工程）的完整模板；
因为本仓库不包含 Android 应用与 AGP 依赖，模板不是可直接构建的独立工程，而是按步骤复制即可用。

完整步骤、前置条件与排障见 [`docs/integration.md`](../../docs/integration.md#3-android-客户工程接入)。

## 最小步骤

1. **确认合并后的 manifest 已有 `android:appComponentFactory`**（引入 `androidx.core` 的应用通常已有
   `androidx.core.app.CoreComponentFactory`；AXML 补丁只改已有属性的值，没有该属性会直接报错）。
2. **`minSdk >= 28`**（运行时按 API 28+ 设计；默认 D8 `--min-api 28`）。
3. 根 `settings.gradle.kts` 让插件可解析——本地联调：

   ```kotlin
   pluginManagement {
       includeBuild("../lumbra-harden")
       repositories { gradlePluginPortal(); mavenCentral(); google() }
   }
   ```

   或先在本仓库 `./gradlew publishToMavenLocal`，然后：

   ```kotlin
   pluginManagement {
       repositories { mavenLocal(); gradlePluginPortal(); mavenCentral(); google() }
   }
   ```

4. 把 [`app-build.gradle.kts.template`](app-build.gradle.kts.template) 的内容合并进 `app/build.gradle.kts`。
5. 准备 release keystore，通过环境变量传入（不要写进仓库）：

   ```bash
   export HARDEN_KS_FILE=/path/to/release.jks
   export HARDEN_KS_ALIAS=release
   export HARDEN_KS_PASS='pass:...'
   export HARDEN_KEY_PASS='pass:...'   # 可选，缺省与 ks-pass 相同
   ./gradlew :app:assembleRelease :app:hardenAndroidApk
   ls app/build/harden/app-hardened.apk
   ```

6. 验证：

   ```bash
   unzip -l app/build/harden/app-hardened.apk | grep -E 'assets/harden/payload.bin|lib/.*/libharden.so'
   apksigner verify --print-certs app/build/harden/app-hardened.apk
   adb install -r app/build/harden/app-hardened.apk
   adb logcat -s Harden   # 应看到 I Harden : loader route: b2
   ```

## 接入方式二选一

| 场景 | 输入 | 说明 |
|---|---|---|
| 单 APK | `app/build/outputs/apk/release/app-release.apk`（或 `-unsigned.apk`） | 模板默认。带 keystore 时自动 `zipalign` + `apksigner` 并用同一证书做 pin |
| AAB → splits | bundletool 产出的 `base-master.apk` + 各 split | 插件里 `splitApks.from(...)` 指向 split，`inputApk` 指 base；会为含 `lib/<abi>/*.so` 的 split 补同 master 的 `libharden.so` 并重签。`.aab` 不能直接作为输入 |

> 实际运行时的路由选择、降级条件、事件日志与强制策略见 [`docs/architecture.md`](../../docs/architecture.md)；
> 已知边界与 C1 设备包装密钥见 [`docs/security-boundaries.md`](../../docs/security-boundaries.md)。
