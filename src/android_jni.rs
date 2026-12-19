//! JNI bridge for the Android front-end.
//!
//! The Kotlin layer owns USB permissions: it asks `UsbManager` for access,
//! opens a `UsbDeviceConnection`, and hands the file descriptor to us through
//! [`Java_com_wunelezi_mtkclient_NativeBridge_setUsbFd`]. Everything else
//! (BROM/Preloader handshake, DA upload, partition IO) stays in Rust and is
//! driven by the normal CLI entry point running on a worker thread.
//!
//! Kotlin counterpart: `NativeBridge.kt` in `android-app/`.

use jni::JNIEnv;
use jni::objects::{GlobalRef, JClass, JObject, JObjectArray, JString, JValue};
use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean, jint, jstring};
use std::ffi::CString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::usb::context::{AndroidUsbDevice, get_android_usb_device, set_android_usb_device};

/// Only one CLI command may own the device at a time.
static RUNNING: AtomicBool = AtomicBool::new(false);

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct LogSink {
    vm: jni::JavaVM,
    target: GlobalRef,
}

static LOG_SINK: OnceLock<Mutex<Option<LogSink>>> = OnceLock::new();

fn log_sink() -> &'static Mutex<Option<LogSink>> {
    LOG_SINK.get_or_init(|| Mutex::new(None))
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

/// Run a JNI entry point without letting a Rust panic cross the FFI boundary.
///
/// A panic escaping an `extern "system"` function aborts the whole app process,
/// which is exactly the failure mode the in-app log cannot explain.  Catch it,
/// log the payload to logcat + the UI, and return a safe fallback instead.
fn guarded<T>(entry: &str, fallback: T, body: impl FnOnce() -> T) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(value) => value,
        Err(payload) => {
            log::error!(
                "[android] panic escaped {}: {}",
                entry,
                panic_text(payload.as_ref())
            );
            fallback
        }
    }
}

/// Strip ANSI SGR escape sequences (`ESC [ ... m`) so terminal-colored log
/// lines render as plain text in the in-app log view.
fn strip_ansi(message: &str) -> String {
    if !message.contains('\x1b') {
        return message.to_string();
    }
    let mut out = String::with_capacity(message.len());
    let mut chars = message.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            // Skip until the final byte of the CSI sequence (0x40..=0x7E).
            for c in chars.by_ref() {
                if ('\x40'..='\x7e').contains(&c) {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Forward one record to the in-app log view (called from any Rust thread).
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn emit_to_ui(level: i32, message: &str) {
    let guard = match log_sink().lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    let Some(sink) = guard.as_ref() else {
        return;
    };
    let Ok(mut env) = sink.vm.attach_current_thread() else {
        return;
    };
    let plain = strip_ansi(message);
    let Ok(text) = env.new_string(plain) else {
        return;
    };
    let _ = env.call_method(
        &sink.target,
        "appendLog",
        "(ILjava/lang/String;)V",
        &[JValue::Int(level), JValue::Object(&text)],
    );
}

/// Register the fd handed over by Kotlin so the Rust side can open the device.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_wunelezi_mtkclient_NativeBridge_setUsbFd(
    _env: JNIEnv,
    _class: JClass,
    fd: jint,
    vid: jint,
    pid: jint,
) -> jboolean {
    guarded("setUsbFd", JNI_FALSE, || {
        if fd < 0 || vid < 0 || pid < 0 {
            log::warn!(
                "[android] rejected usb fd: fd={} vid={} pid={}",
                fd,
                vid,
                pid
            );
            return JNI_FALSE;
        }
        // A new hand-off means the old connection may be gone; drop any stored
        // session. While a command is running the session is out of the slot,
        // so this never disturbs an active DA session mid-operation.
        #[cfg(target_os = "android")]
        crate::android_session::clear();
        set_android_usb_device(Some(AndroidUsbDevice {
            fd,
            vid: vid as u16,
            pid: pid as u16,
            generation: 0, // assigned by the registry
        }));
        log::info!(
            "[android] usb fd registered: fd={} vid=0x{:04x} pid=0x{:04x}",
            fd,
            vid,
            pid
        );
        JNI_TRUE
    })
}

/// Forget the current device (called when Kotlin releases the connection).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_wunelezi_mtkclient_NativeBridge_clearUsbFd(
    _env: JNIEnv,
    _class: JClass,
) {
    guarded("clearUsbFd", (), || {
        #[cfg(target_os = "android")]
        crate::android_session::clear();
        set_android_usb_device(None);
        log::info!("[android] usb fd cleared");
    })
}

/// GPT partitions parsed by the last `printgpt` / partition command.
///
/// Returns a JSON array `[{"index","name","start","size"}]` (empty array when
/// no partition table has been read yet). Used by the partitions page.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_wunelezi_mtkclient_NativeBridge_listPartitionsJson<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded("listPartitionsJson", std::ptr::null_mut(), || {
        #[cfg(target_os = "android")]
        let json = crate::android_session::partitions_json();
        #[cfg(not(target_os = "android"))]
        let json = "[]".to_string();
        match env.new_string(json) {
            Ok(s) => s.into_raw(),
            Err(e) => {
                log::error!("[android] cannot allocate partition json: {}", e);
                std::ptr::null_mut()
            }
        }
    })
}

/// Point the process working directory at the app's private storage.
///
/// Android 10+ denies writes to `/` and scoped storage blocks most of
/// `/sdcard`, so relative dump paths must resolve inside the app sandbox.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_wunelezi_mtkclient_NativeBridge_setWorkingDir(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jboolean {
    guarded("setWorkingDir", JNI_FALSE, || {
        let Ok(path) = env.get_string(&path) else {
            log::error!("[android] setWorkingDir: path is not a valid JNI string");
            return JNI_FALSE;
        };
        let path = path.to_string_lossy().into_owned();
        match std::env::set_current_dir(&path) {
            Ok(()) => {
                log::info!("[android] working directory: {}", path);
                JNI_TRUE
            }
            Err(e) => {
                log::error!("[android] cannot chdir to {}: {}", path, e);
                JNI_FALSE
            }
        }
    })
}

/// Install (or clear, with `null`) the in-app log callback.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_wunelezi_mtkclient_NativeBridge_setLogCallback(
    env: JNIEnv,
    _class: JClass,
    callback: JObject,
) {
    guarded("setLogCallback", (), || {
        let mut slot = match log_sink().lock() {
            Ok(s) => s,
            Err(poisoned) => {
                // A panic while holding this lock must not disable logging forever.
                poisoned.into_inner()
            }
        };
        if callback.is_null() {
            *slot = None;
            return;
        }
        match (env.get_java_vm(), env.new_global_ref(callback)) {
            (Ok(vm), Ok(target)) => {
                *slot = Some(LogSink { vm, target });
                log::info!("[android] in-app log sink attached");
            }
            _ => {
                *slot = None;
                log::warn!("[android] failed to attach the in-app log sink");
            }
        }
    })
}

/// Library version, shown in the app's status line.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_wunelezi_mtkclient_NativeBridge_version<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded("version", std::ptr::null_mut(), || {
        let version = CString::new(env!("CARGO_PKG_VERSION")).unwrap_or_default();
        match env.new_string(version.to_string_lossy()) {
            Ok(s) => s.into_raw(),
            Err(e) => {
                log::error!("[android] cannot allocate version string: {}", e);
                std::ptr::null_mut()
            }
        }
    })
}

/// Run one CLI command (`["printgpt"]`, `["r","boot_a","boot.img"]`, …)
/// on a worker thread and return immediately.
///
/// Returns `false` when another command is still running or no device has been
/// registered yet.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_wunelezi_mtkclient_NativeBridge_run(
    mut env: JNIEnv,
    _class: JClass,
    args: JObjectArray,
) -> jboolean {
    guarded("run", JNI_FALSE, || {
        if RUNNING.swap(true, Ordering::SeqCst) {
            log::warn!("[android] a command is already running; rejecting new request");
            return JNI_FALSE;
        }
        if get_android_usb_device().is_none() {
            RUNNING.store(false, Ordering::SeqCst);
            log::error!("[android] no USB device registered; call setUsbFd first");
            return JNI_FALSE;
        }

        let len = env.get_array_length(&args).unwrap_or(0);
        let mut argv = Vec::with_capacity(len as usize + 1);
        argv.push("mtkclient-rs".to_string());
        for i in 0..len {
            match env.get_object_array_element(&args, i) {
                Ok(obj) => match env.get_string(&JString::from(obj)) {
                    Ok(s) => argv.push(s.to_string_lossy().into_owned()),
                    Err(e) => log::warn!("[android] argv[{}] is not a string: {}", i, e),
                },
                Err(e) => log::warn!("[android] argv[{}] is missing: {}", i, e),
            }
        }
        log::info!("[android] run: {}", argv.join(" "));

        crate::cancel::reset();
        std::thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                crate::run_with_args(argv)
            }));
            match outcome {
                Ok(Ok(())) => log::info!("[android] command finished"),
                Ok(Err(e)) => log::error!("[android] command failed: {}", e),
                Err(payload) => log::error!(
                    "[android] command panicked: {}",
                    panic_text(payload.as_ref())
                ),
            }
            RUNNING.store(false, Ordering::SeqCst);
        });
        JNI_TRUE
    })
}

/// Whether a command is currently running.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_wunelezi_mtkclient_NativeBridge_isRunning(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    if RUNNING.load(Ordering::SeqCst) {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

/// Ask the running command to stop at the next safe point.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_wunelezi_mtkclient_NativeBridge_cancel(
    _env: JNIEnv,
    _class: JClass,
) {
    log::warn!("[android] cancel requested");
    guarded("cancel", (), || crate::cancel::request_cancel())
}

/// Second tap: stop immediately (mirrors the desktop double Ctrl+C).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_wunelezi_mtkclient_NativeBridge_forceCancel(
    _env: JNIEnv,
    _class: JClass,
) {
    log::warn!("[android] force cancel requested");
    guarded("forceCancel", (), || crate::cancel::request_force_cancel())
}
