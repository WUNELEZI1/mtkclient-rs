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
use jni::objects::{JClass, JObjectArray, JString};
use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean, jint, jstring};
use std::ffi::CString;

use crate::usb::context::{AndroidUsbDevice, set_android_usb_device};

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

/// Library version, shown in the app's status line.#[unsafe(no_mangle)]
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

/// Run one CLI command (`["printgpt"]`, `["r","boot_a","/sdcard/boot.img"]`, …)
/// on a worker thread and return immediately.
///
/// The device must already be registered with `setUsbFd`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_wunelezi_mtkclient_NativeBridge_run(
    mut env: JNIEnv,
    _class: JClass,
    args: JObjectArray,
) -> jboolean {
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
    });
    JNI_TRUE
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
