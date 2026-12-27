//! Windows driver layer — WinUSB driver installation + admin privilege detection
//!
//! Driver switch flow (Zadig-style; no device uninstall, no replug required):
//! 1. SetupAPI confirms WinUSB service → already ready, return immediately
//! 2. SetupAPI enumerate USB bus       → find the BROM hardware ID
//! 3. In-house `winusb::inf` + `winusb::catalog` → generate WinUSB INF + signed .cat
//!    (CryptoAPI self-signed cert, WinTrust catalog, mssign32; private key destroyed)
//! 4. UpdateDriverForPlugAndPlayDevicesW(INSTALLFLAG_FORCE)
//!    → force overwrite wdm_usb
//! 5. SetupDiRestartDevices + SetupAPI verification → WinUSB bound
//!
//! No wdi-rs / libwdi static library is used: all signing uses built-in Windows APIs.

#[path = "admin.rs"]
pub(crate) mod admin;
#[path = "detect.rs"]
pub(crate) mod detect;
#[path = "setupapi.rs"]
pub(crate) mod setupapi;
// WinUSB switching via in-house Windows APIs (no external native library):
// - Windows + `winusb-driver` feature (enabled by default) → real implementation
// - otherwise → stub implementation, so the crate compiles on non-Windows targets.
#[cfg(all(target_os = "windows", feature = "winusb-driver"))]
#[path = "switch.rs"]
pub(crate) mod switch;
#[cfg(not(all(target_os = "windows", feature = "winusb-driver")))]
#[path = "switch_stub.rs"]
pub(crate) mod switch;
#[cfg(target_os = "windows")]
pub(crate) mod winusb;
// The verify module contents (old get_device_instance_id interface) are deprecated and removed; the module is kept only for documentation.
#[path = "verify.rs"]
pub(crate) mod verify;

// Public API re-exports (fully compatible with the former driver.rs)
// Re-exports are kept so external modules can call `connection::driver::xxx` directly;
// each item is cfg-gated to match its defining build condition, avoiding resolution failures on non-Windows / non-default features.

// is_admin / restart_as_admin are defined only on Windows, and their call site (main.rs) is also inside a Windows branch.
#[cfg(target_os = "windows")]
pub use admin::{is_admin, restart_as_admin};

// ComPortUsbInfo / UsbBusDetectionResult / detect_brom_driver_from_usb_bus /
// query_com_port_usb_info exist on all platforms; the latter three are called by external
// modules via this re-export, ComPortUsbInfo is exported only as a signature type and kept
// for compatibility, hence unused imports are allowed.
#[allow(unused_imports)]
pub use detect::{
    ComPortUsbInfo, UsbBusDetectionResult, detect_brom_driver_from_usb_bus, query_com_port_usb_info,
};
// BromDriverType is defined only on Windows or in test builds; the re-export is gated accordingly.
#[cfg(any(target_os = "windows", test))]
#[allow(unused_imports)]
pub use detect::BromDriverType;
// check_brom_driver_type is defined only under Windows + `winusb-driver` (used by switch.rs);
// there are no external call sites, and it is kept for compatibility so unused imports are allowed.
#[cfg(all(target_os = "windows", feature = "winusb-driver"))]
#[allow(unused_imports)]
pub use detect::check_brom_driver_type;

pub use switch::switch_to_winusb;
