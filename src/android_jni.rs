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

struct LogSink {
    vm: jni::JavaVM,
    target: GlobalRef,
}

static LOG_SINK: OnceLock<Mutex<Option<LogSink>>> = OnceLock::new();

fn log_sink() -> &'static Mutex<Option<LogSink>> {
    LOG_SINK.get_or_init(|| Mutex::new(None))
}

/// Forward one record to the in-app log view (called from any Rust thread).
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
    let Ok(text) = env.new_string(message) else {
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
    if fd < 0 || vid < 0 || pid < 0 {
        return JNI_FALSE;
    }
    set_android_usb_device(Some(AndroidUsbDevice {
        fd,
        vid: vid as u16,
        pid: pid as u16,
        generation: 0, // assigned by the registry
    }));
    JNI_TRUE
}

/// Forget the current device (called when Kotlin releases the connection).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_wunelezi_mtkclient_NativeBridge_clearUsbFd(
    _env: JNIEnv,
    _class: JClass,
) {
    set_android_usb_device(None);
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
    let Ok(path) = env.get_string(&path) else {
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
}

/// Install (or clear, with `null`) the in-app log callback.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_wunelezi_mtkclient_NativeBridge_setLogCallback(
    env: JNIEnv,
    _class: JClass,
    callback: JObject,
) {
    let mut slot = match log_sink().lock() {
        Ok(s) => s,
        Err(_) => return,
    };
    if callback.is_null() {
        *slot = None;
        return;
    }
    match (env.get_java_vm(), env.new_global_ref(callback)) {
        (Ok(vm), Ok(target)) => *slot = Some(LogSink { vm, target }),
        _ => *slot = None,
    }
}

/// Library version, shown in the app's status line.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_wunelezi_mtkclient_NativeBridge_version<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    let version = CString::new(env!("CARGO_PKG_VERSION")).unwrap_or_default();
    match env.new_string(version.to_string_lossy()) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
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
    if RUNNING.swap(true, Ordering::SeqCst) {
        log::warn!("[android] a command is already running");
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
        if let Ok(obj) = env.get_object_array_element(&args, i) {
            if let Ok(s) = env.get_string(&JString::from(obj)) {
                argv.push(s.to_string_lossy().into_owned());
            }
        }
    }

    crate::cancel::reset();
    std::thread::spawn(move || {
        if let Err(e) = crate::run_with_args(argv) {
            log::error!("[android] command failed: {}", e);
        }
        RUNNING.store(false, Ordering::SeqCst);
    });
    JNI_TRUE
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
    crate::cancel::request_cancel();
}

/// Second tap: stop immediately (mirrors the desktop double Ctrl+C).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_wunelezi_mtkclient_NativeBridge_forceCancel(
    _env: JNIEnv,
    _class: JClass,
) {
    crate::cancel::request_force_cancel();
}
