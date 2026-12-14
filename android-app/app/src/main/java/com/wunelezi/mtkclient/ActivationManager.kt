package com.wunelezi.mtkclient

import android.content.Context
import android.content.SharedPreferences
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.io.PrintWriter
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.TimeUnit

/**
 * 内置权限激活，不依赖 Shizuku。
 *
 * 两条通道：
 *  1. Root：`su -c` 直接执行命令（Magisk / KernelSU / su）。
 *  2. ADB Shell：应用在外部目录生成一个启动脚本，用户用一次
 *     `adb shell sh <脚本>` 拉起 APK 内的 [ShellServer]（app_process 以
 *     uid=2000 运行），之后通过 127.0.0.1 上的随机端口 + 随机令牌通信。
 *
 * 该能力只用于自动化系统 USB 授权弹窗、读取调试信息等辅助操作；刷写本身
 * 始终走 UsbManager + Rust，不依赖任何特权通道。
 */
object ActivationManager {

    private const val PREFS = "activation"
    private const val KEY_PORT = "helper_port"
    private const val KEY_TOKEN = "helper_token"
    private const val SCRIPT_NAME = "activate.sh"
    private const val CONNECT_TIMEOUT_MS = 1_500
    private const val COMMAND_TIMEOUT_MS = 8_000
    private const val ROOT_TIMEOUT_MS = 4L
    private const val SHELL_UID = 2000

    data class State(
        val rootAvailable: Boolean,
        val shellRunning: Boolean,
        val uid: Int,
        val command: String
    ) {
        val activated: Boolean get() = rootAvailable || shellRunning
    }

    fun snapshot(context: Context): State {
        val root = detectRoot()
        val uid = if (root) 0 else probeShellUid(context)
        return State(
            rootAvailable = root,
            shellRunning = uid == SHELL_UID,
            uid = uid,
            command = command(context)
        )
    }

    fun isActivated(context: Context): Boolean =
        detectRoot() || probeShellUid(context) == SHELL_UID

    /** 触发一次 root 授权；成功返回 true。 */
    fun activateRoot(): Boolean {
        val out = execRoot("id") ?: return false
        return out.contains("uid=0")
    }

    /** 重新生成端口与令牌，旧的内置 Shell 需要重新执行命令。 */
    fun regenerate(context: Context): String {
        val prefs = prefs(context)
        prefs.edit()
            .putInt(KEY_PORT, 38_000 + SecureRandom().nextInt(2_000))
            .putString(KEY_TOKEN, randomToken())
            .apply()
        return command(context)
    }

    /** 生成（或刷新）启动脚本，并返回给用户复制的一行命令。 */
    fun command(context: Context): String {
        val file = scriptFile(context)
        val apk = context.applicationInfo.sourceDir
        val port = prefs(context).getInt(KEY_PORT, 0).takeIf { it > 0 }
            ?: (38_000 + SecureRandom().nextInt(2_000)).also {
                prefs(context).edit().putInt(KEY_PORT, it).apply()
            }
        val token = prefs(context).getString(KEY_TOKEN, null)
            ?: randomToken().also {
                prefs(context).edit().putString(KEY_TOKEN, it).apply()
            }
        val body = """
            #!/system/bin/sh
            # MTK Toolbox 内置 Shell 启动脚本（由应用生成）
            CLASSPATH='$apk'
            export CLASSPATH
            exec /system/bin/app_process /system/bin --nice-name=mtk-shell \
                com.wunelezi.mtkclient.ShellServer '$port' '$token'
        """.trimIndent()
        runCatching {
            file.parentFile?.mkdirs()
            file.writeText(body)
            file.setReadable(true, false)
        }
        return "adb shell sh ${file.absolutePath}"
    }

    /** root 优先，其次内置 Shell；都不可用时返回空串。 */
    fun runShell(context: Context, command: String): String {
        execRoot(command)?.let { return it }
        return execHelper(context, command).orEmpty()
    }

    /**
     * 自动点击系统的「允许访问 USB 设备」弹窗。
     * 找不到按钮就放弃，绝不盲点。
     */
    fun approveUsbDialog(context: Context): Boolean {
        val dump = runShell(
            context,
            "uiautomator dump /data/local/tmp/.mtk_ui.xml >/dev/null 2>&1; " +
                "cat /data/local/tmp/.mtk_ui.xml"
        )
        if (dump.isBlank()) return false
        val node = Regex(
            "<node[^>]*text=\"(允许|确定|OK|好|Allow)\"[^>]*bounds=\"\\[(\\d+),(\\d+)\\]\\[(\\d+),(\\d+)\\]\""
        ).find(dump) ?: return false
        val (x1, y1, x2, y2) = node.destructured
        val cx = (x1.toInt() + x2.toInt()) / 2
        val cy = (y1.toInt() + y2.toInt()) / 2
        runShell(context, "input tap $cx $cy")
        return true
    }

    private fun scriptFile(context: Context): File {
        val dir = context.getExternalFilesDir(null) ?: context.filesDir
        return File(dir, SCRIPT_NAME)
    }

    private fun detectRoot(): Boolean {
        val out = execRoot("id") ?: return false
        return out.contains("uid=0")
    }

    private fun execRoot(command: String): String? = try {
        val process = ProcessBuilder("su", "-c", command)
            .redirectErrorStream(true)
            .start()
        val output = StringBuilder()
        val reader = Thread {
            runCatching {
                process.inputStream.bufferedReader().forEachLine {
                    synchronized(output) { output.append(it).append('\n') }
                }
            }
        }
        reader.start()
        if (!process.waitFor(ROOT_TIMEOUT_MS, TimeUnit.SECONDS)) {
            process.destroy()
            null
        } else {
            reader.join(500)
            output.toString()
        }
    } catch (_: Throwable) {
        null
    }

    private fun probeShellUid(context: Context): Int {
        val out = execHelper(context, "id") ?: return -1
        val match = Regex("uid=(\\d+)").find(out) ?: return -1
        return match.groupValues[1].toIntOrNull() ?: -1
    }

    private fun execHelper(context: Context, command: String): String? {
        val prefs = prefs(context)
        val port = prefs.getInt(KEY_PORT, 0)
        val token = prefs.getString(KEY_TOKEN, null)
        if (port <= 0 || token.isNullOrBlank()) return null
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress("127.0.0.1", port), CONNECT_TIMEOUT_MS)
                socket.soTimeout = COMMAND_TIMEOUT_MS
                val writer = PrintWriter(socket.getOutputStream(), true)
                val reader = BufferedReader(InputStreamReader(socket.getInputStream()))
                writer.println(token)
                if (reader.readLine() != "OK") return null
                writer.println(command)
                val output = StringBuilder()
                while (true) {
                    val line = reader.readLine() ?: break
                    if (line.startsWith("__EXIT__")) break
                    output.append(line).append('\n')
                }
                output.toString()
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun prefs(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun randomToken(): String {
        val bytes = ByteArray(24)
        SecureRandom().nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }
}
