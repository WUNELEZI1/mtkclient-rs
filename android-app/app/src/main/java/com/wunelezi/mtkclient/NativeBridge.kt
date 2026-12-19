package com.wunelezi.mtkclient

/**
 * Thin binding to the Rust core (`libmtkclient_rs.so`).
 *
 * The Kotlin side is only responsible for USB permissions and for handing the
 * `UsbDeviceConnection` file descriptor to Rust. All protocol work (BROM /
 * Preloader handshake, DA upload, partition IO) happens in Rust.
 */
object NativeBridge {
    init {
        System.loadLibrary("mtkclient_rs")
    }

    /** Register the fd obtained from `UsbDeviceConnection.getFileDescriptor()`. */
    @JvmStatic
    external fun setUsbFd(fd: Int, vid: Int, pid: Int): Boolean

    /** Drop the current fd (call before closing the connection). */
    @JvmStatic
    external fun clearUsbFd()

    /**
     * Set the process working directory (app-private storage). Relative dump
     * paths such as `boot.img` are then writable under Android 10+ scoped storage.
     */
    @JvmStatic
    external fun setWorkingDir(path: String): Boolean

    /**
     * Install a log sink. The object must expose
     * `@Keep fun appendLog(level: Int, message: String)`; pass null to clear.
     */
    @JvmStatic
    external fun setLogCallback(callback: Any?)

    /** Run one CLI command on a worker thread, e.g. `run(arrayOf("printgpt"))`. */
    @JvmStatic
    external fun run(args: Array<String>): Boolean

    /**
     * GPT partitions from the last `printgpt`/partition command as a JSON array:
     * `[{"index":1,"name":"boot_a","start":123,"size":456}]` (`"[]"` when none).
     */
    @JvmStatic
    external fun listPartitionsJson(): String

    /** Whether a command is still executing. */
    @JvmStatic
    external fun isRunning(): Boolean

    /** Graceful cancel (first tap): stop at the next safe point. */
    @JvmStatic
    external fun cancel()

    /** Forced cancel (double tap): abort immediately. */
    @JvmStatic
    external fun forceCancel()

    /** Rust crate version, for the status line. */
    @JvmStatic
    external fun version(): String
}
