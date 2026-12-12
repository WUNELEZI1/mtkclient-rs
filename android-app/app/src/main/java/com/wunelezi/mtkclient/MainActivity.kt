package com.wunelezi.mtkclient

import android.app.PendingIntent
import android.content.ActivityNotFoundException
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.res.ColorStateList
import android.graphics.Color
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.EditText
import android.widget.ScrollView
import android.widget.TextView
import androidx.annotation.Keep
import androidx.appcompat.app.AppCompatActivity

/**
 * USB-host front-end for MTKClient-RS.
 *
 * OTG flow, Android 10 (API 29) .. 14 (API 34):
 *   1. target boots to BROM/Preloader and enumerates;
 *   2. we ask `UsbManager` for permission (PendingIntent must be MUTABLE on S+);
 *   3. `openDevice()` gives a `UsbDeviceConnection`; its fd is handed to Rust;
 *   4. Rust claims the interface through nusb and runs the protocol;
 *   5. BROM -> DA re-enumeration delivers ACTION_USB_DEVICE_DETACHED/ATTACHED;
 *      we drop the old fd and register the new one.
 *
 * Kotlin never calls `claimInterface()` — doing so would make nusb fail with EBUSY.
 *
 * UI is tuned for a 360x640dp phone: compact fixed header/controls, one flexible
 * log pane, and command templates that only pre-fill the input.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var statusText: TextView
    private lateinit var statusDot: View
    private lateinit var deviceText: TextView
    private lateinit var commandInput: EditText
    private lateinit var logText: TextView
    private lateinit var logScroll: ScrollView
    private lateinit var workDirText: TextView
    private lateinit var runButton: Button
    private lateinit var cancelButton: Button

    private val logLines = ArrayDeque<String>()
    private val uiHandler = Handler(Looper.getMainLooper())
    private val uiTick = object : Runnable {
        override fun run() {
            syncRunningState()
            uiHandler.postDelayed(this, UI_TICK_MS)
        }
    }

    private val logSink = object {
        /** Called from Rust worker threads; must stay in sync with `emit_to_ui`. */
        @Keep
        fun appendLog(level: Int, message: String) {
            runOnUiThread { appendLogLine("${levelTag(level)} $message") }
        }
    }

    private var connection: UsbDeviceConnection? = null
    private var device: UsbDevice? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var receiverRegistered = false

    private val permissionAction = "com.wunelezi.mtkclient.USB_PERMISSION"

    private val usbReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                permissionAction -> {
                    val granted = intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)
                    val dev = intent.usbDeviceExtra()
                    if (granted && dev != null) openAndRegister(dev)
                    else setStatus(getString(R.string.usb_permission_denied))
                }
                UsbManager.ACTION_USB_DEVICE_ATTACHED -> {
                    setStatus(getString(R.string.usb_attached))
                    requestUsbPermission()
                }
                UsbManager.ACTION_USB_DEVICE_DETACHED -> {
                    releaseDevice()
                    setStatus(getString(R.string.usb_detached))
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        statusText = findViewById(R.id.status_text)
        statusDot = findViewById(R.id.status_dot)
        deviceText = findViewById(R.id.device_text)
        commandInput = findViewById(R.id.command_input)
        logText = findViewById(R.id.log_text)
        logScroll = findViewById(R.id.log_scroll)
        workDirText = findViewById(R.id.work_dir_text)
        runButton = findViewById(R.id.btn_run)
        cancelButton = findViewById(R.id.btn_cancel)

        findViewById<Button>(R.id.btn_connect).setOnClickListener { requestUsbPermission() }
        runButton.setOnClickListener { runCommand() }
        cancelButton.setOnClickListener {
            NativeBridge.cancel()
            FlashService.stop(this)
            setStatus(getString(R.string.cancel_requested))
        }
        findViewById<TextView>(R.id.log_clear).setOnClickListener {
            logLines.clear()
            logText.text = ""
        }

        // Templates only fill the field; execution stays an explicit tap.
        findViewById<Button>(R.id.chip_gpt).setOnClickListener { fillCommand("printgpt") }
        findViewById<Button>(R.id.chip_read).setOnClickListener { fillCommand("r boot_a boot.img") }
        findViewById<Button>(R.id.chip_write).setOnClickListener { fillCommand("w boot_a boot.img") }

        commandInput.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_GO) {
                runCommand()
                true
            } else {
                false
            }
        }

        setStatus(getString(R.string.status_version, NativeBridge.version()))

        NativeBridge.setLogCallback(logSink)
        requestNotificationPermission()
        val workDir = getExternalFilesDir(null) ?: filesDir
        if (NativeBridge.setWorkingDir(workDir.absolutePath)) {
            workDirText.text = getString(R.string.work_dir, workDir.absolutePath)
        }

        val filter = IntentFilter().apply {
            addAction(permissionAction)
            addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
            addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
        }
        register(filter)
        receiverRegistered = true

        // App was launched by plugging the cable in.
        if (intent?.action == UsbManager.ACTION_USB_DEVICE_ATTACHED) requestUsbPermission()
    }

    override fun onResume() {
        super.onResume()
        uiHandler.post(uiTick)
    }

    override fun onPause() {
        uiHandler.removeCallbacks(uiTick)
        super.onPause()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.action == UsbManager.ACTION_USB_DEVICE_ATTACHED) requestUsbPermission()
    }

    override fun onDestroy() {
        NativeBridge.setLogCallback(null)
        FlashService.stop(this)
        if (receiverRegistered) {
            unregisterReceiver(usbReceiver)
            receiverRegistered = false
        }
        releaseDevice()
        super.onDestroy()
    }

    // ---------------------------------------------------------------- USB ---

    private fun requestUsbPermission() {
        val manager = getSystemService(UsbManager::class.java)
        val dev = manager.deviceList.values.firstOrNull { it.vendorId == MTK_VID }
            ?: run {
                setStatus(getString(R.string.usb_not_found))
                return
            }
        if (manager.hasPermission(dev)) {
            openAndRegister(dev)
            return
        }
        // Android 12+ requires an explicit mutability flag. The system fills in
        // EXTRA_PERMISSION_GRANTED/EXTRA_DEVICE, so MUTABLE is required here.
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val pi = PendingIntent.getBroadcast(
            this, 0, Intent(permissionAction).setPackage(packageName), flags
        )
        manager.requestPermission(dev, pi)
        setStatus(getString(R.string.usb_waiting_permission))
    }

    private fun openAndRegister(dev: UsbDevice) {
        val manager = getSystemService(UsbManager::class.java)
        val conn = manager.openDevice(dev)
        if (conn == null) {
            setStatus(getString(R.string.usb_open_failed))
            return
        }
        connection?.close()
        connection = conn
        device = dev

        val ok = NativeBridge.setUsbFd(conn.fileDescriptor, dev.vendorId, dev.productId)
        if (!ok) {
            setStatus(getString(R.string.usb_register_failed))
            releaseDevice()
            return
        }
        deviceText.text = getString(
            R.string.usb_registered, dev.vendorId, dev.productId, conn.fileDescriptor
        )
        setStatus(getString(R.string.status_ready))
        acquireWakeLock()
        ensureBatteryExemption()
    }

    private fun releaseDevice() {
        NativeBridge.clearUsbFd()
        connection?.close()
        connection = null
        device = null
        deviceText.text = getString(R.string.device_none)
        setDotColor(COLOR_IDLE)
        releaseWakeLock()
    }

    // ------------------------------------------------------------- command ---

    private fun fillCommand(template: String) {
        commandInput.setText(template)
        commandInput.setSelection(template.length)
    }

    private fun runCommand() {
        val line = commandInput.text.toString().trim()
        if (line.isEmpty()) return
        if (device == null) {
            setStatus(getString(R.string.usb_not_connected))
            return
        }
        if (NativeBridge.isRunning()) {
            setStatus(getString(R.string.command_busy))
            return
        }
        val args = line.split(Regex("\\s+")).toTypedArray()
        if (NativeBridge.run(args)) {
            FlashService.start(this)
            setStatus(getString(R.string.command_started, line))
            syncRunningState()
        } else {
            setStatus(getString(R.string.command_rejected))
        }
    }

    /** Reflect the Rust-side running flag on the two action buttons + dot. */
    private fun syncRunningState() {
        val running = NativeBridge.isRunning()
        runButton.isEnabled = !running
        cancelButton.isEnabled = running
        if (running) {
            setDotColor(COLOR_BUSY)
        } else if (device != null) {
            setDotColor(COLOR_CONNECTED)
        } else {
            setDotColor(COLOR_IDLE)
        }
    }

    /** Android 13+: without this the foreground-service notification is hidden. */
    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        if (checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) ==
            android.content.pm.PackageManager.PERMISSION_GRANTED
        ) return
        requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 1)
    }

    /**
     * Long dumps run with the screen off; Doze can freeze the process even with
     * a WakeLock. Ask for the battery-optimization exemption once per install.
     */
    private fun ensureBatteryExemption() {
        val pm = getSystemService(PowerManager::class.java)
        if (pm.isIgnoringBatteryOptimizations(packageName)) return
        val request = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
            .setData(Uri.parse("package:$packageName"))
        try {
            startActivity(request)
            appendLogLine(getString(R.string.battery_exemption_asked))
        } catch (_: ActivityNotFoundException) {
            // Some OEM ROMs (MIUI/EMUI) drop this action; open the settings list.
            startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            appendLogLine(getString(R.string.battery_exemption_manual))
        }
    }

    // --------------------------------------------------------------- misc ---

    private fun register(filter: IntentFilter) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            // System broadcasts (USB attach/detach) and our own explicit
            // PendingIntent are still delivered to a NOT_EXPORTED receiver.
            registerReceiver(usbReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(usbReceiver, filter)
        }
    }

    /** Keep the CPU (and the OTG session) alive while flashing on battery. */
    private fun acquireWakeLock() {
        if (wakeLock?.isHeld == true) return
        val pm = getSystemService(PowerManager::class.java)
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "mtkclient:otg").apply {
            setReferenceCounted(false)
            acquire(WRITE_TIMEOUT_MS)
        }
    }

    private fun releaseWakeLock() {
        wakeLock?.let { if (it.isHeld) it.release() }
        wakeLock = null
    }

    private fun setStatus(text: String) {
        statusText.text = text
        appendLogLine(text)
    }

    private fun setDotColor(color: Int) {
        statusDot.backgroundTintList = ColorStateList.valueOf(color)
    }

    /** Keep the on-screen log bounded; the full stream is in logcat. */
    private fun appendLogLine(line: String) {
        logLines.addLast(line)
        while (logLines.size > MAX_LOG_LINES) logLines.removeFirst()
        logText.text = logLines.joinToString("\n")
        logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
    }

    private fun levelTag(level: Int): String = when (level) {
        1 -> "E"
        2 -> "W"
        3 -> "I"
        4 -> "D"
        else -> "V"
    }

    private fun Intent.usbDeviceExtra(): UsbDevice? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getParcelableExtra(UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
        } else {
            @Suppress("DEPRECATION")
            getParcelableExtra(UsbManager.EXTRA_DEVICE)
        }

    companion object {
        private const val MTK_VID = 0x0E8D
        private const val WRITE_TIMEOUT_MS = 60L * 60L * 1000L
        private const val MAX_LOG_LINES = 400
        private const val UI_TICK_MS = 800L

        private val COLOR_IDLE = Color.parseColor("#9E9E9E")
        private val COLOR_CONNECTED = Color.parseColor("#2E7D32")
        private val COLOR_BUSY = Color.parseColor("#F9A825")
    }
}
