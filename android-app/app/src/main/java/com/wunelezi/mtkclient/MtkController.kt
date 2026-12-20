package com.wunelezi.mtkclient

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.provider.MediaStore
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.annotation.Keep
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.json.JSONArray
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Coarse UI state; the controller below is the only writer. */
enum class Phase { IDLE, SCANNING, RUNNING, FINISHED, NO_DEVICE, FAILED }

data class LogLine(val level: Int, val text: String)

data class PartitionInfo(
    val index: Int,
    val name: String,
    val start: Long,
    val size: Long
)

class UiState {
    var phase by mutableStateOf(Phase.IDLE)
    var statusText by mutableStateOf("")
    var deviceLabel by mutableStateOf("")
    var deviceMode by mutableStateOf("")
    var deviceReady by mutableStateOf(false)
    var running by mutableStateOf(false)
    var countdown by mutableStateOf(0)
    var currentCommand by mutableStateOf("")
    var workDir by mutableStateOf("")
    var rustVersion by mutableStateOf("")
    var toast by mutableStateOf<String?>(null)
    val logs = mutableStateListOf<LogLine>()
    val partitions = mutableStateListOf<PartitionInfo>()
}

/**
 * Owns the OTG session.
 *
 * There is no "connect" button: a device is looked for only while a command is
 * pending, inside a short window ([AUTO_CONNECT_WINDOW_MS]) that matches how long
 * a phone stays in BROM before it gives up and boots normally. When the command
 * is started we hand the fd to Rust and immediately fail over to the next
 * enumeration (BROM -> Preloader -> DA) by re-registering on ATTACHED.
 */
class MtkController(private val activity: ComponentActivity) {

    val state = UiState()

    private val handler = Handler(Looper.getMainLooper())
    private val usb: UsbManager = activity.getSystemService(UsbManager::class.java)

    private var connection: UsbDeviceConnection? = null
    private var device: UsbDevice? = null
    private var registered = false

    private var pendingCommand: String? = null
    private var deadline = 0L
    private var askedDeviceId = -1
    private var sawError = false

    // USB permission retry bookkeeping (mirrors the reference ViewModel):
    // retry at most 3 times, 1.8 s apart, and stop prompting after a denial
    // until the device is physically re-attached.
    private val permissionAskedAt = HashMap<String, Long>()
    private val permissionAttempts = HashMap<String, Int>()
    private var permissionDeniedName: String? = null

    // After reboot/adb/unlock the old device node may linger for a moment;
    // suppress auto-connect to it for a while so we do not start a handshake
    // against a device that is on its way out.
    private var suppressDeviceName: String? = null
    private var suppressUntil = 0L

    private var wakeLock: PowerManager.WakeLock? = null
    private var receiverRegistered = false

    /**
     * Writable work directory. `Android/media/<pkg>` is reachable from the
     * system file manager on Android 11+ (Android/data is not), matching the
     * reference app's backup location change.
     */
    private val workDir: File by lazy {
        activity.getExternalMediaDirs().firstOrNull()
            ?: activity.getExternalFilesDir(null)
            ?: activity.filesDir
    }

    /** Called from Rust worker threads. */
    private val logSink = object {
        @Keep
        fun appendLog(level: Int, message: String) {
            handler.post { appendLogLine(level, message) }
        }
    }

    private val ticker = object : Runnable {
        override fun run() {
            val running = NativeBridge.isRunning()
            if (running != state.running) {
                state.running = running
                if (running) {
                    state.phase = Phase.RUNNING
                } else {
                    onRunFinished()
                }
            }
            if (state.phase == Phase.SCANNING) {
                val left = (deadline - SystemClock.uptimeMillis()).coerceAtLeast(0L)
                state.countdown = ((left + 999L) / 1000L).toInt()
            }
            // Only poll fast while a command is being scanned or is running;
            // while idle, poll USB permission/attach state every ~1.4 s like
            // the reference app so late-granted permissions are picked up.
            val active = state.phase == Phase.SCANNING ||
                state.running || state.phase == Phase.RUNNING
            if (!active) pollUsbPermission()
            handler.postDelayed(this, if (active) TICK_MS else IDLE_TICK_MS)
        }
    }

    private val scan = object : Runnable {
        override fun run() {
            if (pendingCommand == null) return
            if (registered) {
                launchPending()
                return
            }
            val dev = usb.deviceList.values.firstOrNull { it.vendorId == MTK_VID }
            if (dev != null) {
                if (usb.hasPermission(dev)) {
                    openAndRegister(dev)
                } else if (dev.deviceId != askedDeviceId && dev.deviceName != permissionDeniedName) {
                    askedDeviceId = dev.deviceId
                    requestPermission(dev)
                }
            }
            if (registered) {
                launchPending()
                return
            }
            if (SystemClock.uptimeMillis() >= deadline) {
                pendingCommand = null
                state.phase = Phase.NO_DEVICE
                state.statusText = activity.getString(R.string.usb_timeout, AUTO_CONNECT_WINDOW_MS / 1000)
                return
            }
            handler.postDelayed(this, SCAN_INTERVAL_MS)
        }
    }

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                ACTION_PERMISSION -> {
                    val granted = intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)
                    val dev = intent.usbDevice()
                    val name = dev?.deviceName
                    if (name != null) {
                        permissionAskedAt.remove(name)
                        if (granted) {
                            permissionAttempts.remove(name)
                            if (permissionDeniedName == name) permissionDeniedName = null
                        } else {
                            permissionDeniedName = name
                        }
                    }
                    if (granted && dev != null) {
                        appendLogLine(LOG_INFO, "USB 访问授权成功（${modeLabel(dev.productId)}）")
                        // Idle DA VCOM is only handed over when a command is pending.
                        if (pendingCommand != null || NativeBridge.isRunning() ||
                            state.running || dev.productId != 0x2001
                        ) {
                            openAndRegister(dev)
                        }
                        if (pendingCommand != null) launchPending()
                    } else {
                        appendLogLine(LOG_ERROR, "USB 授权被拒绝，重新插拔设备后再试")
                        state.statusText = activity.getString(R.string.usb_permission_denied)
                        if (pendingCommand != null) {
                            pendingCommand = null
                            state.phase = Phase.FAILED
                        }
                    }
                }
                UsbManager.ACTION_USB_DEVICE_ATTACHED -> {
                    val dev = intent.usbDevice()
                    val mode = dev?.let { modeLabel(it.productId) }.orEmpty()
                    appendLogLine(LOG_INFO, "检测到 USB 设备${if (mode.isNotEmpty()) "（$mode）" else ""}")
                    val name = dev?.deviceName
                    if (name != null) {
                        permissionAttempts.remove(name)
                        permissionAskedAt.remove(name)
                        if (permissionDeniedName == name) permissionDeniedName = null
                        if (suppressDeviceName == name) {
                            suppressDeviceName = null
                            suppressUntil = 0L
                        }
                    }
                    if (dev != null) {
                        // During a run this is the BROM -> Preloader -> DA hand-off
                        // and the new fd must be registered for Rust to reconnect.
                        val busy = NativeBridge.isRunning() || state.running || pendingCommand != null
                        if (busy || dev.productId != 0x2001) {
                            if (usb.hasPermission(dev)) openAndRegister(dev) else requestPermission(dev)
                        }
                    }
                    if (pendingCommand != null) handler.post(scan)
                }
                UsbManager.ACTION_USB_DEVICE_DETACHED -> {
                    appendLogLine(LOG_INFO, activity.getString(R.string.usb_detached))
                    intent.usbDevice()?.let { gone ->
                        permissionAskedAt.remove(gone.deviceName)
                        permissionAttempts.remove(gone.deviceName)
                    }
                    // DA1 -> DA2 can re-enumerate the device mid-operation. Keep
                    // the session and the Rust fd registry alive so the reconnect
                    // loop can pick up the fresh hand-off; only drop when idle.
                    if (NativeBridge.isRunning() || state.running) {
                        appendLogLine(LOG_INFO, "命令执行中，保留当前会话等待设备重新枚举")
                    } else {
                        dropDevice(keepStatus = false)
                        state.statusText = activity.getString(R.string.usb_detached)
                    }
                }
            }
        }
    }

    fun start() {
        state.deviceLabel = activity.getString(R.string.device_none)
        state.rustVersion = runCatching { NativeBridge.version() }.getOrDefault("?")
        NativeBridge.setLogCallback(logSink)
        workDir.mkdirs()
        state.workDir = workDir.absolutePath
        NativeBridge.setWorkingDir(state.workDir)
        registerReceiver()
        appendLogLine(LOG_INFO, "MTK 工具箱启动，Rust 核心 ${state.rustVersion}")
        appendLogLine(LOG_INFO, "工作目录：${state.workDir}")
        // Already-granted devices connect immediately (the Preloader handshake
        // window is only 1-2 s after plugging in).
        autoConnectReadyDevice()
        refreshPartitions()
        handler.post(ticker)
        requestNotificationPermission()
    }

    fun stop() {
        handler.removeCallbacks(ticker)
        handler.removeCallbacks(scan)
        NativeBridge.setLogCallback(null)
        if (receiverRegistered) {
            runCatching { activity.unregisterReceiver(receiver) }
            receiverRegistered = false
        }
        dropDevice(keepStatus = true)
        releaseWakeLock()
    }

    /** Entry point for every action tile / custom command. */
    fun runCommand(line: String) {
        val cmd = line.trim()
        if (cmd.isEmpty()) return
        if (NativeBridge.isRunning()) {
            toast(activity.getString(R.string.command_busy))
            return
        }
        pendingCommand = cmd
        sawError = false
        // An explicit command overrides any post-reboot auto-connect suppression.
        suppressDeviceName = null
        suppressUntil = 0L
        state.currentCommand = cmd
        appendLogLine(LOG_INFO, "执行命令：$cmd")
        state.phase = Phase.SCANNING
        state.countdown = (AUTO_CONNECT_WINDOW_MS / 1000L).toInt()
        state.statusText = activity.getString(R.string.status_scanning, state.countdown)
        deadline = SystemClock.uptimeMillis() + AUTO_CONNECT_WINDOW_MS
        // The stored fd goes stale as soon as the phone re-enumerates, and a missed
        // DETACH broadcast would otherwise make the very first command fail.
        if (registered) {
            val stillThere = usb.deviceList.values.any { it.deviceId == device?.deviceId }
            if (!stillThere) dropDevice(keepStatus = true)
        }
        if (registered) {
            launchPending()
        } else {
            handler.removeCallbacks(scan)
            handler.post(scan)
        }
    }

    fun cancel() {
        if (!NativeBridge.isRunning()) return
        appendLogLine(LOG_WARN, "请求停止：${state.currentCommand}")
        NativeBridge.cancel()
        state.statusText = activity.getString(R.string.action_stop)
        // Rust stops at the next safe point; escalate if it does not.
        handler.postDelayed({
            if (NativeBridge.isRunning()) NativeBridge.forceCancel()
        }, FORCE_CANCEL_DELAY_MS)
    }

    /**
     * Manual refresh from the home page: re-enumerate USB, reopen a known device
     * and reload the Rust runtime version. It never starts a flashing command.
     */
    fun refresh() {
        state.rustVersion = runCatching { NativeBridge.version() }.getOrDefault("?")
        suppressDeviceName = null
        suppressUntil = 0L
        appendLogLine(LOG_INFO, "手动刷新设备状态")
        // A pending scan or an active command owns the USB session; refreshing
        // would tear down the fd it is about to hand to Rust.
        if (NativeBridge.isRunning() || pendingCommand != null) {
            toast(activity.getString(R.string.command_busy))
            return
        }
        val dev = usb.deviceList.values.firstOrNull { it.vendorId == MTK_VID }
        if (dev == null) {
            dropDevice(keepStatus = false)
            state.phase = Phase.IDLE
            state.statusText = activity.getString(R.string.refresh_no_device)
            toast(activity.getString(R.string.refresh_no_device))
            return
        }
        if (registered && device?.deviceId == dev.deviceId && usb.hasPermission(dev)) {
            // Already connected: keep the fd and the Rust DA session untouched.
            appendLogLine(LOG_INFO, "设备已连接，保持现有 DA 会话")
            refreshPartitions()
            toast(activity.getString(R.string.refresh_done))
            return
        }
        state.phase = Phase.IDLE
        if (usb.hasPermission(dev)) {
            openAndRegister(dev)
        } else {
            requestPermission(dev)
        }
        refreshPartitions()
        toast(activity.getString(R.string.refresh_done))
    }

    fun clearLogs() = state.logs.clear()

    /**
     * Export the log to public Downloads via MediaStore (visible in the file
     * manager without any storage permission on Android 10+), falling back to
     * the app work directory if the media store rejects the insert.
     */
    fun saveLogs(): String? {
        val text = state.logs.joinToString("\n") { "${tag(it.level)} ${it.text}" }
        if (text.isEmpty()) return null
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        val fileName = "mtkclient-log-$stamp.txt"
        val mediaPath = runCatching {
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                put(MediaStore.Downloads.MIME_TYPE, "text/plain")
                put(
                    MediaStore.Downloads.RELATIVE_PATH,
                    Environment.DIRECTORY_DOWNLOADS + "/" + LOG_DIR
                )
            }
            val uri = activity.contentResolver
                .insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: return@runCatching null
            activity.contentResolver.openOutputStream(uri)?.use { out ->
                out.write(text.toByteArray(Charsets.UTF_8))
            } ?: return@runCatching null
            "下载/$LOG_DIR/$fileName"
        }.getOrNull()
        if (mediaPath != null) return mediaPath
        val file = File(workDir, fileName)
        return runCatching {
            file.writeText(text)
            file.absolutePath
        }.getOrNull()
    }

    fun copyLogs() {
        val text = state.logs.joinToString("\n") { "${tag(it.level)} ${it.text}" }
        val cm = activity.getSystemService(ClipboardManager::class.java)
        cm.setPrimaryClip(ClipData.newPlainText("mtkclient", text))
    }

    /** Copy a SAF document into the writable work dir so Rust can open it by name. */
    fun importFile(uri: Uri): String? {
        val name = displayName(uri) ?: "import.bin"
        val dest = File(workDir, name)
        return runCatching {
            activity.contentResolver.openInputStream(uri)?.use { input ->
                dest.outputStream().use { output -> input.copyTo(output) }
            } ?: return null
            name
        }.getOrNull()
    }

    /** Launching by plugging the cable in: warm up the permission early. */
    fun onUsbAttachedIntent() {
        val dev = usb.deviceList.values.firstOrNull { it.vendorId == MTK_VID } ?: return
        appendLogLine(LOG_INFO, "通过 USB 接入事件启动（${modeLabel(dev.productId)}）")
        if (!usb.hasPermission(dev)) requestPermission(dev) else openAndRegister(dev)
    }

    /** Read the GPT partition list parsed by Rust and publish it to the UI. */
    fun refreshPartitions() {
        Thread {
            val parsed = runCatching {
                val arr = JSONArray(NativeBridge.listPartitionsJson())
                buildList {
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        val name = o.optString("name")
                        if (name.isEmpty()) continue
                        add(
                            PartitionInfo(
                                index = o.optInt("index", size + 1),
                                name = name,
                                start = o.optLong("start", 0L),
                                size = o.optLong("size", 0L)
                            )
                        )
                    }
                }
            }.getOrDefault(emptyList())
            handler.post {
                state.partitions.clear()
                state.partitions.addAll(parsed)
            }
        }.start()
    }

    fun toast(message: String) {
        state.toast = message
    }

    fun consumeToast() {
        state.toast = null
    }

    // ------------------------------------------------------------- private ---

    private fun launchPending() {
        val cmd = pendingCommand ?: return
        pendingCommand = null
        handler.removeCallbacks(scan)
        val head = cmd.trim().split(Regex("\\s+")).firstOrNull()?.lowercase()
        if (head == "reboot" || head == "adb" || head == "unlock") {
            device?.let { suppressDeviceName = it.deviceName }
            suppressUntil = SystemClock.uptimeMillis() + REBOOT_SUPPRESS_MS
        }
        val args = buildArgs(cmd)
        if (!NativeBridge.run(args)) {
            state.phase = Phase.FAILED
            state.statusText = activity.getString(R.string.command_rejected)
            return
        }
        FlashService.start(activity)
        state.running = true
        state.phase = Phase.RUNNING
        state.currentCommand = cmd
        state.statusText = activity.getString(R.string.status_running, cmd)
        acquireWakeLock()
    }

    /**
     * Global flags must precede the command token (the parser stops at the first
     * positional). `--yes` matters on Android: dangerous commands would otherwise
     * block on a stdin confirmation that never arrives.
     */
    private fun buildArgs(cmd: String): Array<String> {
        val tokens = cmd.split(Regex("\\s+")).filter { it.isNotEmpty() }
        val head = tokens.firstOrNull()?.lowercase() ?: ""
        val out = ArrayList<String>(tokens.size + 2)
        if (head in DANGEROUS) out.add("--yes")
        out.addAll(tokens)
        return out.toTypedArray()
    }

    private fun onRunFinished() {
        FlashService.stop(activity)
        releaseWakeLock()
        state.phase = if (sawError) Phase.FAILED else Phase.FINISHED
        state.statusText = activity.getString(
            if (sawError) R.string.status_failed else R.string.status_done
        )
        appendLogLine(
            if (sawError) LOG_ERROR else LOG_INFO,
            if (sawError) "命令结束：存在错误" else "命令结束：成功"
        )
        state.currentCommand = ""
        // Drop a stale fd if the device rebooted/unplugged during the command.
        val dev = device
        if (registered && dev != null && usb.deviceList.values.none { it.deviceId == dev.deviceId }) {
            dropDevice(keepStatus = false)
        }
        // Refresh the partition list (printgpt / r / w may have parsed or reused GPT).
        refreshPartitions()
    }

    private fun openAndRegister(dev: UsbDevice): Boolean {
        val conn = runCatching { usb.openDevice(dev) }.getOrNull()
        if (conn == null) {
            appendLogLine(LOG_ERROR, "无法打开 USB 设备：${dev.deviceName}")
            state.statusText = activity.getString(R.string.usb_open_failed)
            return false
        }
        val old = connection
        if (!NativeBridge.setUsbFd(conn.fileDescriptor, dev.vendorId, dev.productId)) {
            runCatching { conn.close() }
            appendLogLine(LOG_ERROR, "USB fd 注册失败：${dev.vendorId}:${dev.productId}")
            state.statusText = activity.getString(R.string.usb_register_failed)
            dropDevice(keepStatus = true)
            return false
        }
        old?.let { runCatching { it.close() } }
        connection = conn
        device = dev
        registered = true
        permissionAttempts.remove(dev.deviceName)
        permissionAskedAt.remove(dev.deviceName)
        if (permissionDeniedName == dev.deviceName) permissionDeniedName = null
        val mode = modeLabel(dev.productId)
        state.deviceMode = mode
        state.deviceReady = true
        state.deviceLabel = activity.getString(
            R.string.device_registered, dev.vendorId, dev.productId
        ) + " · $mode"
        appendLogLine(
            LOG_INFO,
            "USB 设备已连接：${dev.productName ?: dev.deviceName} " +
                "(VID=0x%04X PID=0x%04X · $mode)".format(dev.vendorId, dev.productId)
        )
        if (state.phase == Phase.SCANNING) state.statusText = activity.getString(R.string.status_connecting)
        acquireWakeLock()
        ensureBatteryExemption()
        return true
    }

    private fun autoConnectReadyDevice() {
        if (NativeBridge.isRunning() || state.running || pendingCommand != null) return
        val dev = usb.deviceList.values.firstOrNull { it.vendorId == MTK_VID } ?: return
        // Idle DA VCOM (0x2001) is the result of the previous command; it is
        // handed to Rust when the next command starts, not auto-probed here.
        if (dev.productId == 0x2001) return
        val name = dev.deviceName
        if (name == permissionDeniedName) return
        val now = SystemClock.uptimeMillis()
        if (name == suppressDeviceName && now < suppressUntil) return
        if (registered && device?.deviceId == dev.deviceId) return
        if (usb.hasPermission(dev)) {
            appendLogLine(LOG_INFO, "检测到已授权设备（${modeLabel(dev.productId)}），自动连接")
            openAndRegister(dev)
        } else {
            requestPermission(dev)
        }
    }

    /** Polled while idle: picks up late-granted permissions and new attaches. */
    private fun pollUsbPermission() {
        autoConnectReadyDevice()
    }

    private fun modeLabel(pid: Int): String = when (pid) {
        0x0003 -> "BROM"
        0x2000 -> "Preloader"
        0x2001 -> "DA VCOM"
        else -> "未知模式"
    }

    private fun dropDevice(keepStatus: Boolean) {
        NativeBridge.clearUsbFd()
        connection?.let { runCatching { it.close() } }
        connection = null
        device = null
        registered = false
        state.deviceReady = false
        if (!keepStatus) {
            state.deviceLabel = activity.getString(R.string.device_none)
            state.deviceMode = ""
        }
    }

    private fun requestPermission(dev: UsbDevice) {
        if (usb.hasPermission(dev)) {
            openAndRegister(dev)
            return
        }
        val name = dev.deviceName
        if (name == permissionDeniedName) return
        val attempts = permissionAttempts[name] ?: 0
        if (attempts >= MAX_PERMISSION_ATTEMPTS) {
            if (attempts == MAX_PERMISSION_ATTEMPTS) {
                permissionAttempts[name] = attempts + 1
                appendLogLine(LOG_WARN, "USB 授权请求已达上限，请重新插拔设备或启用内置激活")
            }
            return
        }
        val now = SystemClock.uptimeMillis()
        val last = permissionAskedAt[name] ?: 0L
        if (last != 0L && now - last < PERMISSION_RETRY_INTERVAL_MS) return
        permissionAskedAt[name] = now
        val attempt = attempts + 1
        permissionAttempts[name] = attempt

        state.statusText = activity.getString(R.string.usb_waiting_permission)
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val pi = PendingIntent.getBroadcast(
            activity,
            name.hashCode(),
            Intent(ACTION_PERMISSION).setPackage(activity.packageName),
            flags
        )
        try {
            usb.requestPermission(dev, pi)
            appendLogLine(LOG_INFO, "请求 USB 访问授权：$name（第 $attempt 次）")
        } catch (e: Exception) {
            permissionAttempts[name] = MAX_PERMISSION_ATTEMPTS + 1
            appendLogLine(
                LOG_ERROR,
                "无法请求 USB 授权：${e.message ?: e.javaClass.simpleName}"
            )
            return
        }
        // Some OEM ROMs render the USB prompt without a tappable "allow" (or the
        // dialog is suppressed entirely). When the built-in root/ADB channel is
        // active, click it for the user; UsbManager stays the authority.
        Thread {
            if (!ActivationManager.isActivated(activity)) return@Thread
            runCatching {
                Thread.sleep(700)
                val clicked = ActivationManager.approveUsbDialog(activity)
                handler.post {
                    appendLogLine(
                        0x3,
                        activity.getString(
                            if (clicked) R.string.shell_dialog_clicked
                            else R.string.shell_dialog_missing
                        )
                    )
                }
            }
        }.start()
    }

    private fun registerReceiver() {
        val filter = IntentFilter().apply {
            addAction(ACTION_PERMISSION)
            addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
            addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            activity.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            activity.registerReceiver(receiver, filter)
        }
        receiverRegistered = true
    }

    private fun appendLogLine(level: Int, text: String) {
        if (level <= LOG_ERROR) sawError = true
        state.logs.add(LogLine(level, text))
        while (state.logs.size > MAX_LOG_LINES) state.logs.removeAt(0)
    }

    private fun acquireWakeLock() {
        if (wakeLock?.isHeld == true) return
        val pm = activity.getSystemService(PowerManager::class.java)
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "mtkclient:otg").apply {
            setReferenceCounted(false)
            acquire(WAKE_LOCK_TIMEOUT_MS)
        }
    }

    private fun releaseWakeLock() {
        wakeLock?.let { if (it.isHeld) runCatching { it.release() } }
        wakeLock = null
    }

    private fun ensureBatteryExemption() {
        val pm = activity.getSystemService(PowerManager::class.java)
        if (pm.isIgnoringBatteryOptimizations(activity.packageName)) return
        val request = Intent(android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
            .setData(Uri.parse("package:${activity.packageName}"))
        runCatching { activity.startActivity(request) }
            .onFailure {
                runCatching {
                    activity.startActivity(
                        Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                    )
                }
            }
        appendLogLine(LOG_INFO, activity.getString(R.string.battery_exemption_asked))
    }

    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val granted = activity.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) ==
            android.content.pm.PackageManager.PERMISSION_GRANTED
        if (!granted) {
            activity.requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 1)
        }
    }

    private fun displayName(uri: Uri): String? =
        runCatching {
            activity.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                if (!cursor.moveToFirst()) return@use null
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx < 0) null else cursor.getString(idx)
            }
        }.getOrNull()

    private fun Intent.usbDevice(): UsbDevice? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getParcelableExtra(UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
        } else {
            @Suppress("DEPRECATION")
            getParcelableExtra(UsbManager.EXTRA_DEVICE)
        }

    private fun tag(level: Int): String = when (level) {
        LOG_ERROR -> "E"
        LOG_WARN -> "W"
        LOG_INFO -> "I"
        LOG_DEBUG -> "D"
        else -> "V"
    }

    companion object {
        private const val MTK_VID = 0x0E8D
        private const val ACTION_PERMISSION = "com.wunelezi.mtkclient.USB_PERMISSION"
        private const val LOG_DIR = "MTK工具箱日志"

        private const val AUTO_CONNECT_WINDOW_MS = 8_000L
        // Preloader waits only 1-2 s for the host handshake: poll quickly.
        private const val SCAN_INTERVAL_MS = 100L
        private const val TICK_MS = 400L
        private const val IDLE_TICK_MS = 1_400L
        private const val PERMISSION_RETRY_INTERVAL_MS = 1_800L
        private const val MAX_PERMISSION_ATTEMPTS = 3
        private const val REBOOT_SUPPRESS_MS = 12_000L
        private const val FORCE_CANCEL_DELAY_MS = 3_000L
        private const val WAKE_LOCK_TIMEOUT_MS = 60L * 60L * 1000L
        private const val MAX_LOG_LINES = 800

        const val LOG_ERROR = 1
        const val LOG_WARN = 2
        const val LOG_INFO = 3
        const val LOG_DEBUG = 4

        private val DANGEROUS = setOf("w", "wl", "e", "unlock", "zyb", "xml", "rpmb", "genkey")
    }
}
