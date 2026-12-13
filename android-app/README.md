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
2. 直接点任意功能卡（或输入自定义命令点“执行”）。**没有“连接设备”按钮**：
   点下的瞬间才会在 8 秒窗口内扫描 `VID=0x0E8D`，因为这个窗口正好覆盖
   “手机刚进入 BROM、还没放弃并正常开机”的时间。
   - 首次需要授权时会自动弹出系统 USB 权限框；
   - 成功后状态卡显示 `已连接 · VID 0x0E8D · PID 0x0003`；
   - Kotlin **不要**调用 `claimInterface()`，接口由 Rust 侧的 nusb 声明，
     否则会出现 `interface is busy`。
3. BROM → Preloader → DA 每次重新枚举都会触发 `ACTION_USB_DEVICE_ATTACHED`，
   App 自动重新 `openDevice()` 并把新 fd 交给 Rust，不需要人工干预。
4. 命令在 Rust 的 worker 线程执行，界面不会被阻塞；运行中“执行”变为“停止”。

## 四、JNI 接口

`com.wunelezi.mtkclient.NativeBridge`：

| 方法 | 说明 |
|---|---|
| `setUsbFd(fd, vid, pid): Boolean` | 注册 Kotlin 传入的设备 fd，失败返回 false |
| `clearUsbFd()` | 释放注册（关闭连接前调用） |
| `run(args: Array<String>): Boolean` | 在后台线程执行一条 CLI 命令 |
| `version(): String` | Rust crate 版本 |

对应 Rust 实现：`src/android_jni.rs`。

## 四、界面设计（Miuix + Compose，小屏优先）

整屏用 **Miuix 0.4.9**（`top.yukonga.miuix.kmp:miuix-android`）重写，纯 Compose，
不再有 XML 布局。结构：

1. **顶栏**：`TopAppBar`，标题“MTK 工具箱”，右侧“更多”打开关于页；
2. **状态卡**：星球图标（与启动图标同源，Canvas 绘制）+ 设备状态 + 阶段胶囊
   （空闲/检测中/运行中/已完成/未找到/失败），检测与运行时显示不确定进度条；
3. **快捷操作**：2 列 8 个磁贴，`PressFeedbackType.Sink` 按下回弹——
   读取分区表 / 读取分区 / 写入分区 / 擦除分区 / 解锁 Bootloader / 读取 FRP /
   转储 PreLoader / 重启设备；写入前可用系统文件选择器把镜像导入工作目录；
4. **自定义命令**：单行输入 + 执行/停止按钮；
5. **日志卡**：232dp 高、等宽 10.5sp、按等级着色，支持复制 / 保存到工作目录 / 清空；
6. 底部 10sp 工作目录路径。

小屏适配要点：
- 磁贴固定高度、双列权重布局，360dp 宽也不会挤压文案（描述最多 2 行省略）；
- 日志区固定高度内部滚动，避免与整屏滚动嵌套打架；
- 旋转/分屏不重建 Activity（`configChanges`），USB 会话不断；
- 运行状态由 400ms 轮询 `isRunning()` 驱动，“执行”按钮就地变为“停止”；
- 主题 `Theme.MtkClient` 继承 `android:Theme.Material.Light.NoActionBar`
  （values-night 用暗色版），Compose 自己画全部颜色，`enableEdgeToEdge()` 处理系统栏。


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
