package com.wunelezi.mtkclient

import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.InetAddress
import java.net.ServerSocket

/**
 * 以 uid=2000（shell）运行的极简命令服务。
 *
 * 由 `app_process` 启动，入口是 [main]。只监听 127.0.0.1，连接后必须先发送
 * 随机令牌；令牌由应用私有 SharedPreferences 生成，读取不到令牌的连接会被
 * 直接关闭。每条连接执行一条 `sh -c` 命令，逐行回传输出。
 */
object ShellServer {

    @JvmStatic
    fun main(args: Array<String>) {
        val port = args.getOrNull(0)?.toIntOrNull() ?: return
        val token = args.getOrNull(1) ?: return

        ServerSocket(port, 4, InetAddress.getByName("127.0.0.1")).use { server ->
            while (true) {
                val socket = runCatching { server.accept() }.getOrNull() ?: continue
                runCatching {
                    socket.use {
                        it.soTimeout = 15_000
                        val reader = BufferedReader(InputStreamReader(it.getInputStream()))
                        val writer = BufferedWriter(OutputStreamWriter(it.getOutputStream()))
                        if (reader.readLine() != token) {
                            writer.write("DENIED\n")
                            writer.flush()
                            return@use
                        }
                        writer.write("OK\n")
                        writer.flush()
                        val command = reader.readLine() ?: return@use
                        val process = ProcessBuilder("sh", "-c", command)
                            .redirectErrorStream(true)
                            .start()
                        process.inputStream.bufferedReader().forEachLine { line ->
                            writer.write(line)
                            writer.write("\n")
                            writer.flush()
                        }
                        val code = process.waitFor()
                        writer.write("__EXIT__$code\n")
                        writer.flush()
                    }
                }
            }
        }
    }
}
