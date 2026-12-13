package com.wunelezi.mtkclient

import android.content.Context
import android.content.pm.PackageManager
import android.os.ParcelFileDescriptor
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Shizuku 通道（shell, uid=2000）。
 *
 * 只做两件事：
 *  1. `run()`：用 `Shizuku.newProcess` 跑一条 shell 命令，stdout/stderr 并发排空 + 超时；
 *  2. `approveUsbDialog()`：OEM 把「允许访问 USB 设备」弹窗做成不可点/自动拒绝时，
 *     用 uiautomator dump 找到「允许 / 确定 / OK」按钮的 bounds，`input tap` 点掉。
 *
 * 边界：shell 改不了 /dev/bus/usb 下设备节点的属主（root:usb 0664），所以 Shizuku
 * 无法像 root 那样直接把节点交给 App；它的价值在于把系统授权弹窗自动化，
 * 以及执行 `cmd usb` / `appops` 这类 shell 命令。USB 真正打开仍走 UsbManager。
 */
object ShizukuHelper {

    private const val TIMEOUT_MS = 8_000L

    fun available(): Boolean = try {
        rikka.shizuku.Shizuku.pingBinder()
    } catch (t: Throwable) {
        false
    }

    fun permissionGranted(): Boolean = try {
        rikka.shizuku.Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
    } catch (t: Throwable) {
        false
    }

    fun requestPermission(code: Int) {
        try {
            rikka.shizuku.Shizuku.requestPermission(code)
        } catch (_: Throwable) {
        }
    }

    /** Shizuku 是否已安装（不代表服务在运行）。 */
    fun installed(context: Context): Boolean = try {
        context.packageManager.getPackageInfo(SHIZUKU_PACKAGE, 0)
        true
    } catch (t: Throwable) {
        false
    }

    /** 打开 Shizuku 应用，引导用户启动 / 重启服务。 */
    fun openShizuku(context: Context): Boolean = try {
        val intent = context.packageManager.getLaunchIntentForPackage(SHIZUKU_PACKAGE)
        if (intent == null) false else {
            intent.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
            true
        }
    } catch (t: Throwable) {
        false
    }

    private val permissionListeners =
        mutableListOf<Pair<(Int, Boolean) -> Unit, rikka.shizuku.Shizuku.OnRequestPermissionResultListener>>()

    /** 注册授权结果回调；需在界面销毁时用 [removePermissionListener] 注销。 */
    fun addPermissionListener(listener: (Int, Boolean) -> Unit) {
        val raw = rikka.shizuku.Shizuku.OnRequestPermissionResultListener { code, grant ->
            listener(code, grant == PackageManager.PERMISSION_GRANTED)
        }
        permissionListeners.add(listener to raw)
        try {
            rikka.shizuku.Shizuku.addRequestPermissionResultListener(raw)
        } catch (_: Throwable) {
        }
    }

    fun removePermissionListener(listener: (Int, Boolean) -> Unit) {
        val it = permissionListeners.iterator()
        while (it.hasNext()) {
            val (fn, raw) = it.next()
            if (fn === listener) {
                try {
                    rikka.shizuku.Shizuku.removeRequestPermissionResultListener(raw)
                } catch (_: Throwable) {
                }
                it.remove()
            }
        }
    }

    /**
     * 本机是否具备 root（Magisk / KernelSU / su）。
     *
     * 只做只读探测，不尝试提权：app 的 SELinux 域通常读不到 /data/adb，
     * 因此以 su 可执行文件与 Magisk 管理器是否安装为准。
     */
    fun hasRoot(context: Context): Boolean {
        val markers = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/su/bin/su",
            "/data/adb/ksu",
            "/data/adb/ap"
        )
        if (markers.any { runCatching { File(it).exists() }.getOrDefault(false) }) return true
        val managers = listOf(
            "com.topjohnwu.magisk",
            "me.weishu.kernelsu",
            "me.bmax.apatch"
        )
        if (managers.any { pkg ->
                runCatching { context.packageManager.getPackageInfo(pkg, 0) }.isSuccess
            }
        ) {
            return true
        }
        return runCatching {
            val p = ProcessBuilder("sh", "-c", "command -v su")
                .redirectErrorStream(true)
                .start()
            val finished = p.waitFor(2, TimeUnit.SECONDS)
            val found = finished && p.inputStream.bufferedReader().readText().trim().isNotEmpty()
            if (!finished) p.destroy()
            found
        }.getOrDefault(false)
    }

    private const val SHIZUKU_PACKAGE = "moe.shizuku.privileged.api"

    fun serverUid(): Int = try {
        rikka.shizuku.Shizuku.getUid()
    } catch (t: Throwable) {
        -1
    }

    /** 跑一条 shell 命令，返回合并后的输出（失败也返回 stderr）。 */
    fun run(command: String): String {
        if (!available() || !permissionGranted()) return ""
        val out = StringBuilder()
        try {
            // Shizuku.newProcess is package-private in the public artifact, so
            // reach it reflectively; the returned object is a real Process.
            val m = rikka.shizuku.Shizuku::class.java.getDeclaredMethod(
                "newProcess",
                Array<String>::class.java,
                Array<String>::class.java,
                String::class.java
            )
            m.isAccessible = true
            @Suppress("UNCHECKED_CAST")
            val p = m.invoke(null, arrayOf("sh", "-c", command), null, null) as Process
            val reader = Thread {
                try {
                    p.inputStream.bufferedReader().forEachLine { synchronized(out) { out.append(it).append('\n') } }
                } catch (_: Throwable) {
                }
            }
            val err = Thread {
                try {
                    p.errorStream.bufferedReader().forEachLine { synchronized(out) { out.append(it).append('\n') } }
                } catch (_: Throwable) {
                }
            }
            reader.start(); err.start()
            if (!p.waitFor(TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                p.destroy()
                return out.toString()
            }
            reader.join(500); err.join(500)
        } catch (_: Throwable) {
        }
        return out.toString()
    }

    /**
     * 尝试点掉系统 USB 授权弹窗。
     *
     * 不同 OEM 文案差异很大，这里只认三类可点击控件：
     * 「允许 / 确定 / OK / 好」按钮。找不到就不动，绝不乱点。
     * 返回是否点到了按钮。
     */
    fun approveUsbDialog(): Boolean {
        val dump = run("uiautomator dump /data/local/tmp/.mtk_ui.xml >/dev/null 2>&1; cat /data/local/tmp/.mtk_ui.xml")
        if (dump.isBlank()) return false
        val node = Regex("<node[^>]*text=\"(允许|确定|OK|好|Allow)\"[^>]*bounds=\"\\[(\\d+),(\\d+)\\]\\[(\\d+),(\\d+)\\]\"")
            .find(dump) ?: return false
        val (x1, y1, x2, y2) = node.destructured
        val cx = (x1.toInt() + x2.toInt()) / 2
        val cy = (y1.toInt() + y2.toInt()) / 2
        run("input tap $cx $cy")
        return true
    }

    /** 设备节点是否存在且可读（用于状态展示，不做权限提升）。 */
    fun nodeWritable(path: String): Boolean = try {
        File(path).canRead()
    } catch (t: Throwable) {
        false
    }

    @Suppress("unused")
    private fun closeQuietly(pfd: ParcelFileDescriptor?) {
        try {
            pfd?.close()
        } catch (_: Throwable) {
        }
    }
}
