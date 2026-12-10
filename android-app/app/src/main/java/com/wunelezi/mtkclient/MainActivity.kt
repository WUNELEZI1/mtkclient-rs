package com.wunelezi.mtkclient

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

/**
 * Minimal USB host front-end.
 *
 * Flow: user plugs the phone in BROM/Preloader mode -> we ask `UsbManager` for
 * permission -> open the connection -> pass the fd to Rust -> Rust owns USB IO.
 *
 * Note: `UsbDeviceConnection` is intentionally kept alive in [connection];
 * closing it would invalidate the fd inside Rust.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var status: TextView
    private lateinit var command: EditText

    private var connection: UsbDeviceConnection? = null
    private var device: UsbDevice? = null

    private val permissionAction = "com.wunelezi.mtkclient.USB_PERMISSION"

    private val permissionReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action != permissionAction) return
            val granted = intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)
            val dev = intent.usbDeviceExtra()
            if (!granted || dev == null) {
                status.text = getString(R.string.usb_permission_denied)
                return
            }
            openAndRegister(dev)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        status = TextView(this).apply {
            text = getString(R.string.status_idle)
            setPadding(32, 32, 32, 16)
        }
        command = EditText(this).apply {
            hint = "printgpt"
            setSingleLine(true)
        }

        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row.addView(Button(this).apply {
            text = getString(R.string.action_connect)
            setOnClickListener { requestUsbPermission() }
        })
        row.addView(Button(this).apply {
            text = getString(R.string.action_run)
            setOnClickListener { runCommand() }
        })

        val log = ScrollView(this).apply {
            addView(TextView(this@MainActivity).apply { text = "" })
        }

        root.addView(status)
        root.addView(row)
        root.addView(command)
        root.addView(log)
        setContentView(root)

        status.text = getString(R.string.status_version, NativeBridge.version())

        val filter = IntentFilter(permissionAction)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(permissionReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(permissionReceiver, filter)
        }
    }

    override fun onDestroy() {
        unregisterReceiver(permissionReceiver)
        NativeBridge.clearUsbFd()
        connection?.close()
        connection = null
        super.onDestroy()
    }

    private fun requestUsbPermission() {
        val manager = getSystemService(UsbManager::class.java)
        val dev = manager.deviceList.values.firstOrNull()
        if (dev == null) {
            status.text = getString(R.string.usb_not_found)
            return
        }
        if (manager.hasPermission(dev)) {
            openAndRegister(dev)
            return
        }
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
        val pi = PendingIntent.getBroadcast(this, 0, Intent(permissionAction).setPackage(packageName), flags)
        manager.requestPermission(dev, pi)
        status.text = getString(R.string.usb_waiting_permission)
    }

    private fun openAndRegister(dev: UsbDevice) {
        val manager = getSystemService(UsbManager::class.java)
        val conn = manager.openDevice(dev)
        if (conn == null) {
            status.text = getString(R.string.usb_open_failed)
            return
        }
        // The Kotlin side must NOT claim the interface: nusb claims it in Rust.
        connection?.close()
        connection = conn
        device = dev

        val ok = NativeBridge.setUsbFd(conn.fileDescriptor, dev.vendorId, dev.productId)
        status.text = if (ok) {
            getString(R.string.usb_registered, dev.vendorId, dev.productId, conn.fileDescriptor)
        } else {
            getString(R.string.usb_register_failed)
        }
    }

    private fun runCommand() {
        val line = command.text.toString().trim()
        if (line.isEmpty()) return
        if (device == null) {
            status.text = getString(R.string.usb_not_connected)
            return
        }
        val args = line.split(Regex("\\s+")).toTypedArray()
        NativeBridge.run(args)
        status.text = getString(R.string.command_started, line)
    }

    private fun Intent.usbDeviceExtra(): UsbDevice? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getParcelableExtra(UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
        } else {
            @Suppress("DEPRECATION")
            getParcelableExtra(UsbManager.EXTRA_DEVICE)
        }
}
