package com.wunelezi.mtkclient

import android.content.Intent
import android.hardware.usb.UsbManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge

/**
 * Compose host. All OTG / command logic lives in [MtkController]; this class only
 * forwards lifecycle events and USB attach intents.
 */
class MainActivity : ComponentActivity() {

    private lateinit var controller: MtkController

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        controller = MtkController(this)
        controller.start()
        setContent { MainScreen(controller) }

        // App was launched by plugging the cable in: start the permission flow
        // right away so the first command can run without waiting for a scan.
        if (intent?.action == UsbManager.ACTION_USB_DEVICE_ATTACHED) {
            controller.onUsbAttachedIntent()
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.action == UsbManager.ACTION_USB_DEVICE_ATTACHED) {
            controller.onUsbAttachedIntent()
        }
    }

    override fun onDestroy() {
        controller.stop()
        super.onDestroy()
    }
}
