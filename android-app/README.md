# Android 前端（Kotlin + Rust）

Android 上普通 App 无法枚举 USB 设备，也无法像 Windows 那样安装 WinUSB 驱动。
因此这里的分工是：

- **Kotlin**：向 `UsbManager` 申请权限，`openDevice()` 拿到 `UsbDeviceConnection`，
  把 `fileDescriptor` 通过 JNI 交给 Rust；随后调用 `NativeBridge.run(args)` 执行命令。
- **Rust**（仓库根目录）：持有 fd，`nusb::Device::from_fd` 打开设备，完成 BROM /
  Preloader 握手、DA 上传和分区读写。设备在 `src/usb/context.rs` 注册，连接逻辑在
  `src/connection/manager.rs` 的 `smart_init_android`。

## 一、编译 Rust 动态库

需要 Android NDK（r27 或更新）和 `cargo-ndk`：

```bash
cargo install cargo-ndk
rustup target add aarch64-linux-android

cargo ndk -t arm64-v8a -o android-app/app/src/main/jniLibs build --release
```

产物：`android-app/app/src/main/jniLibs/arm64-v8a/libmtkclient_rs.so`。

只做类型检查（不链接）：

```bash
cargo check --target aarch64-linux-android
```

## 二、编译 APK

```bash
cd android-app
./gradlew assembleDebug        # 仓库已带 gradle wrapper（8.14，需 JDK 17+）
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

也可以用 Android Studio 直接打开 `android-app/`。

## 三、使用流程

1. 手机（运行本 App 的设备）通过 OTG 连接处于 **BROM / Preloader** 模式的目标机。
2. 打开 App，点 **Connect USB**，允许 USB 权限。
   - 成功时状态栏显示 `Registered VID=0x0E8D PID=0x0003 fd=…`。
   - Kotlin **不要**调用 `claimInterface()`，接口由 Rust 侧的 nusb 声明，
     否则会出现 `interface is busy`。
3. 在输入框里输入命令（例如 `printgpt`、`r boot_a /sdcard/boot_a.img`），点 **Run**。
   命令在 Rust 的 worker 线程执行，界面不会被阻塞。

## 四、JNI 接口

`com.wunelezi.mtkclient.NativeBridge`：

| 方法 | 说明 |
|---|---|
| `setUsbFd(fd, vid, pid): Boolean` | 注册 Kotlin 传入的设备 fd，失败返回 false |
| `clearUsbFd()` | 释放注册（关闭连接前调用） |
| `run(args: Array<String>): Boolean` | 在后台线程执行一条 CLI 命令 |
| `version(): String` | Rust crate 版本 |

对应 Rust 实现：`src/android_jni.rs`。

## 四、界面设计（小屏优先）

布局固定为四段式，按 360×640dp 设计：

1. **头部一行**：标题 + 状态副标题 + 状态圆点（灰=未连接、绿=已连接、黄=执行中）；
2. **设备卡**：VID/PID/fd + 唯一的“连接 USB”按钮，常驻可见；
3. **命令卡**：单行输入 + Run/Cancel 并排；输入框 IME 的“前往”键直接执行；
4. **模板条**：`printgpt` / `read boot` / `write boot` 只**填入**输入框，避免误触直接执行；
5. **日志卡**：占据剩余全部高度（`layout_weight=1`），11sp 等宽字体、可选中、自动滚底、可清空；
6. 底部一行 10sp 工作目录提示。

小屏适配要点：
- 固定区总高约 230dp，其余全给日志；键盘弹出时 `adjustResize` 由日志区吸收压缩；
- 旋转/分屏不重建 Activity（`configChanges`），USB 会话不断；
- 运行中 Run 自动禁用、Cancel 自动启用，由 800ms 轮询 `isRunning()` 同步；
- 主题修正为 `Theme.AppCompat.DayNight.NoActionBar`：原来的 `android:Theme.Material` 不是 AppCompat 主题，`AppCompatActivity` 启动会直接崩溃。

### 本地构建记录

已在本机用 Android SDK 35 + NDK r27 完整构建并验证：

```bash
# 1. Rust 动态库
export ANDROID_NDK_HOME=/path/to/ndk/27.0.12077973
export TOOLCHAIN=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$TOOLCHAIN/bin/aarch64-linux-android29-clang
cargo build --release --target aarch64-linux-android
cp target/aarch64-linux-android/release/libmtkclient_rs.so \
   android-app/app/src/main/jniLibs/arm64-v8a/

# 2. APK
cd android-app
echo "sdk.dir=/path/to/android-sdk" > local.properties
gradle assembleDebug        # 或 ./gradlew（需能访问 gradle 发行包）
```

产物 `app/build/outputs/apk/debug/app-debug.apk`（约 14.7MB，arm64-v8a），`apksigner verify` 通过；`aapt2 badging` 确认 targetSdk 35、含 `lib/arm64-v8a/libmtkclient_rs.so`。`*.so` 与 `local.properties` 不入库，需按上面步骤本地生成。

## 五、OTG 相关实现要点

| 问题 | 处理方式 |
|---|---|
| Android 10~14 权限弹窗 | `PendingIntent` 在 API 31+ 用 `FLAG_MUTABLE`（系统要回填 `EXTRA_PERMISSION_GRANTED`），31 以下不加 |
| Android 13+ 动态广播 | `registerReceiver(..., RECEIVER_NOT_EXPORTED)`；USB attach/detach 属于系统广播，仍可收到 |
| fd 生命周期 | Rust 先 `dup` 再交给 nusb，关闭我们这份不会影响 Kotlin 的 `UsbDeviceConnection`；App 关闭连接后内核仍保留 dup |
| BROM→DA 重新枚举 | Kotlin 收到 `ACTION_USB_DEVICE_DETACHED/ATTACHED` 后重新授权并 `setUsbFd`；Rust 侧用 generation 标记，同一个 fd 只尝试一次，等新 fd 再连 |
| 接口抢占 | Kotlin 绝不调用 `claimInterface()`，由 nusb 在 Rust 里声明；否则报 `EBUSY` |
| 掉线/拔线 | detach 广播触发 `clearUsbFd()` + 关闭连接 + 释放 WakeLock |
| 长时间刷写 | 持有 `PARTIAL_WAKE_LOCK`（1 小时），避免息屏后 CPU 休眠导致超时 |
| Doze/厂商省电 | 连接设备后检查 `isIgnoringBatteryOptimizations`，未加白则弹 `ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`；MIUI/EMUI 无此页时退回电池优化列表 |
| 后台保活 | 命令开始时启动 `FlashService`（`foregroundServiceType="connectedDevice"`），轮询 `isRunning()`，结束自动停止；Android 14 需 `FOREGROUND_SERVICE_CONNECTED_DEVICE`，已声明 |
| 旋转/分屏 | Activity 声明 `configChanges="orientation|screenSize|screenLayout|keyboardHidden|uiMode|density"`，避免重建导致 `UsbDeviceConnection` 失效 |
| panic 处理 | `[profile.release] panic = "unwind"`：Rust 线程 panic 只终止该线程，不会 abort 整个 App |
| 日志 | Rust 同时写 logcat（`adb logcat -s mtkclient`）和 App 内日志视图（JNI 回调 `appendLog`），不再写 stdout |
| 工作目录 | 启动时把进程 cwd 设为 App 私有目录（`getExternalFilesDir`），相对路径的 dump 在 Android 10+ 作用域存储下可写；Rust 的临时文件（`get_tmp_path`）在 Android 上改为相对 cwd，不再尝试写 `/system/bin` |
| 并发命令 | `run()` 内部用 `RUNNING` 原子标志串行化，正在执行时返回 `false`，另一个命令不会同时抢设备 |
| 取消 | 界面 Cancel 调 `cancel()`（优雅）；双击/再次调用 `forceCancel()` 立即中止 |
| 错误处理 | Android 上参数解析失败、`help` 子命令失败、`--sim` 失败都返回 `Err`，不再 `process::exit` 杀掉 App |

## 六、依赖选择

| crate | 用途 | 说明 |
|---|---|---|
| `jni 0.21` | Kotlin ↔ Rust | fd、日志回调、命令入口 |
| `android_log-sys 0.3` | logcat | 不依赖 `log` crate，直接接项目自研日志门面 |
| `nusb 0.2` | USB | Android 上通过 `Device::from_fd` 打开 Kotlin 传入的 fd；BROM/Preloader 是 vendor bulk 设备，不是串口 |
| `flate2 1` | gzip/DEFLATE | 替代自研 `src/compress/deflate.rs`（`mature-compress` 默认开启） |
| `lzma-rs 0.3` | XZ/LZMA2 | 替代自研 `src/compress/xz.rs`，同一组 gzip/xz 固定向量测试通过 |

自研压缩实现仍保留：`cargo build --no-default-features` 可切回，便于对拍。
评估过 `android-usb-serial`：它面向 FTDI/CH340/CDC 等**USB 串口芯片**，MTK BROM 是 vendor-specific bulk 端点，接入它会破坏 BROM 握手，故未采用。

## 七、已知限制

- 日志已通过 JNI 回传到界面，同时写 logcat。
- 重连依赖 Kotlin 重新注册 fd：BROM→DA 切换后设备会重新枚举，App 需再次授权并
  调用 `setUsbFd`（`UsbDevice::open_by_vid_pid` 在 Android 上直接读注册表）。
- `run()` 没有返回值/进度回调，只表示“已开始执行”。
