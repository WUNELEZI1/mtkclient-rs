//! USB context + device detection
//!
//! - `UsbContext` — nusb context wrapper (nusb needs no explicit context, kept for API compatibility)
//! - `UsbStage`   — device stage enum (BROM / Preloader / DA / Unknown)
//! - `get_first_mtk_vid_pid` — enumerate the first MediaTek BROM device via nusb (startup diagnostics +
//!   direct probing on non-Windows platforms)

use crate::system::config::DeviceType;
#[cfg(not(target_os = "android"))]
use nusb::MaybeFuture;

/// USB device stage
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum UsbStage {
    Brom,
    Preloader,
    Da,
    Unknown,
}

impl UsbStage {
    pub fn from_pid(pid: u16) -> Self {
        match pid {
            0x0003 => UsbStage::Brom,
            0x2000 => UsbStage::Preloader,
            0x2001 => UsbStage::Da,
            _ => UsbStage::Unknown,
        }
    }
}

/// USB context (nusb needs no explicit context; struct kept for API compatibility)
pub struct UsbContext {
    /// nusb uses no global context; this field is a marker only
    _valid: bool,
}

impl UsbContext {
    pub fn new() -> Result<Self, String> {
        // nusb needs no explicit initialization, return directly
        Ok(UsbContext { _valid: true })
    }
}

// ============================================================================
// Android / Linux: device handles are supplied by the host process
// ============================================================================
//
// On Android a normal app cannot enumerate USB devices. The Kotlin layer asks
// `UsbManager` for permission, then hands the `UsbDeviceConnection` file
// descriptor to Rust. The same mechanism is used on Linux so the Android path
// can be exercised locally (pass an fd opened with `usbfs`).

/// A USB device registered by the host process (Kotlin on Android).
#[cfg(any(target_os = "android", feature = "host-jni-test"))]
#[derive(Debug, Clone, Copy)]
pub struct AndroidUsbDevice {
    /// File descriptor of the opened USB device / connection.
    pub fd: i32,
    pub vid: u16,
    pub pid: u16,
    /// Monotonic registration id. The connection loop uses it to tell a fresh
    /// hand-off from a stale fd that has already failed (BROM -> DA re-enumeration).
    pub generation: u64,
}

#[cfg(any(target_os = "android", feature = "host-jni-test"))]
static ANDROID_USB_DEVICE: std::sync::Mutex<Option<AndroidUsbDevice>> = std::sync::Mutex::new(None);

/// Register (or clear, with `None`) the device handed over by the host process.
///
/// Only the most recent registration is kept: a reconnect after a BROM->DA
/// switch simply registers the new fd.
#[cfg(any(target_os = "android", feature = "host-jni-test"))]
pub fn set_android_usb_device(mut device: Option<AndroidUsbDevice>) {
    static GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if let Some(dev) = device.as_mut() {
        dev.generation = GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    }
    if let Ok(mut slot) = ANDROID_USB_DEVICE.lock() {
        *slot = device;
    }
}

/// Fetch the currently registered device, if any.
#[allow(dead_code)]
#[cfg(any(target_os = "android", feature = "host-jni-test"))]
pub fn get_android_usb_device() -> Option<AndroidUsbDevice> {
    ANDROID_USB_DEVICE.lock().ok().and_then(|slot| *slot)
}

/// Enumerate the nusb device list and find a MediaTek BROM device
#[cfg(not(target_os = "android"))]
fn scan_nusb_devices() -> Vec<(u16, u16)> {
    let mut result = Vec::new();
    let devices = match nusb::list_devices().wait() {
        Ok(d) => d,
        Err(_) => return result,
    };
    for dev in devices {
        if dev.vendor_id() == 0x0E8D && dev.product_id() == 0x0003 {
            result.push((dev.vendor_id(), dev.product_id()));
        }
    }
    result
}

/// Enumerate USB devices and return the (VID, PID, DeviceType) of the first MediaTek device
#[cfg(not(target_os = "android"))]
pub fn get_first_mtk_vid_pid() -> Option<(u16, u16, DeviceType)> {
    scan_nusb_devices()
        .into_iter()
        .map(|(vid, pid)| {
            let device_type = DeviceType::from_vid_pid(vid, pid);
            log::trace!(
                "[USB] get first MediaTek VIDPID: found BROM device VID=0x{:04X} PID=0x{:04X} type={:?}",
                vid,
                pid,
                device_type
            );
            (vid, pid, device_type)
        })
        .next()
}

/// Android has no enumeration: report the device registered by the host.
#[cfg(target_os = "android")]
pub fn get_first_mtk_vid_pid() -> Option<(u16, u16, DeviceType)> {
    get_android_usb_device().map(|d| (d.vid, d.pid, DeviceType::from_vid_pid(d.vid, d.pid)))
}
