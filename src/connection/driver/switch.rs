//! WinUSB driver switch core flow (in-house implementation, no libwdi).
//!
//! Flow (Zadig-style; no device uninstall, no replug required):
//! 1. SetupAPI confirms the current service is WinUSB  -> return OK immediately
//! 2. SetupAPI enumerate USB bus -> find the BROM hardware ID
//! 3. Generate the WinUSB INF (`winusb::inf`) + signed `.cat` (`winusb::catalog`)
//! 4. UpdateDriverForPlugAndPlayDevicesW(INSTALLFLAG_FORCE)
//!    -> force overwrite wdm_usb
//! 5. SetupDiRestartDevices + poll SetupAPI until WinUSB is bound
//!
//! Compiled only on Windows with the `winusb-driver` feature; `switch_stub.rs`
//! provides the same signature elsewhere.

#![cfg(all(target_os = "windows", feature = "winusb-driver"))]

use log::{info, warn};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::detect::{check_brom_driver_type, should_skip_switch_for_driver};
use super::setupapi::{
    INSTALLFLAG_FORCE, INSTALLFLAG_NONINTERACTIVE, MTK_BROM_PID, MTK_VID,
    UpdateDriverForPlugAndPlayDevicesW,
};
use super::winusb::{CAT_NAME, INF_NAME, create_signed_catalog, find_brom_hardware_id, inf};

const MTKCLIENT_TEMP_DIR: &str = "mtkclient_winusb";
const POLL_INTERVAL_MS: u64 = 500;
/// On first install the device (after closing the COM port) re-enumerates slowly; allow extra lookup attempts
const RETRY_COUNT: u32 = 5;
const RETRY_DELAY_MS: u64 = 700;
/// Wait for the device to stabilize before the first install (it may be re-enumerating after the COM port closes)
const STABILIZE_DELAY_MS: u64 = 700;
/// Verification polling duration: first WinUSB install (catalog signing + driver binding) may be slow
const POLL_TIMEOUT_SEC: u32 = 15;
/// Retry count for the whole install flow (prepare -> force install -> re-enumerate -> verify)
const INSTALL_RETRY_COUNT: u32 = 4;
/// Exponential backoff base: 800ms -> 1600ms -> 3200ms -> 6400ms
const INSTALL_BACKOFF_BASE_MS: u64 = 800;
/// Wait time after an active re-enumeration for the device to reappear
const REENUM_WAIT_MS: u64 = 2500;

/// Switch the BROM device to the WinUSB driver (Zadig-style)
pub fn switch_to_winusb() -> Result<(), String> {
    info!(
        "[DRIVER] switching BROM device (0x{:04X}:0x{:04X}) to the WinUSB driver (in-house)...",
        MTK_VID, MTK_BROM_PID
    );

    if !super::admin::is_admin() {
        return Err("Administrator privileges are required to switch the driver".to_string());
    }

    // Step 1: fast path — skip only when SetupAPI confirms the current service is WinUSB
    if current_driver_is_winusb() {
        info!("[DRIVER] SetupAPI confirms the device is already WinUSB; no switch needed");
        return Ok(());
    }

    let mut last_err = String::new();
    for attempt in 1..=INSTALL_RETRY_COUNT {
        info!(
            "[DRIVER] WinUSB install attempt {}/{}",
            attempt, INSTALL_RETRY_COUNT
        );

        // Step 2: find the BROM hardware ID via SetupAPI
        let hardware_id = match find_brom_device() {
            Ok(id) => id,
            Err(e) => {
                last_err = e;
                warn!(
                    "[DRIVER] device not found on attempt {}: {}",
                    attempt, last_err
                );
                backoff(attempt);
                continue;
            }
        };

        // Step 3: generate the WinUSB INF and its self-signed catalog
        let inf_dir = get_inf_dir();
        if let Err(e) = prepare_driver(&hardware_id, &inf_dir) {
            last_err = format!("WinUSB driver package preparation failed: {e}");
            warn!(
                "[DRIVER] prepare_driver attempt {} failed: {}",
                attempt, last_err
            );
            backoff(attempt);
            continue;
        }
        info!("[DRIVER] WinUSB INF generated, catalog signed, private key destroyed");

        // Step 4: force-install via the Windows API
        info!("[DRIVER] calling UpdateDriverForPlugAndPlayDevicesW (INSTALLFLAG_FORCE)...");
        if let Err(e) = force_install_via_api(&hardware_id, &inf_dir) {
            last_err = format!("Forced install failed: {e}");
            warn!(
                "[DRIVER] forced install attempt {} failed: {}",
                attempt, last_err
            );
            backoff(attempt);
            continue;
        }

        // Step 5: actively re-enumerate the device so the new driver takes effect immediately
        match unsafe { super::setupapi::find_and_restart_brom_device() } {
            Ok(()) => {
                info!(
                    "[DRIVER] device re-enumeration triggered; waiting for the WinUSB driver to take effect..."
                );
                std::thread::sleep(Duration::from_millis(REENUM_WAIT_MS));
            }
            Err(e) => warn!(
                "[DRIVER] proactive re-enumeration failed (relying on polling fallback): {}",
                e
            ),
        }

        // Step 6: SetupAPI verification (the driver becomes WinUSB after device re-enumeration)
        if poll_libusb_ready(POLL_TIMEOUT_SEC) {
            info!("[DRIVER] device switched to WinUSB (verified)");
            return Ok(());
        }
        last_err =
            "After forced WinUSB install the device driver did not become WinUSB (poll timeout)"
                .to_string();
        warn!(
            "[DRIVER] verification attempt {} failed: {}",
            attempt, last_err
        );
        if attempt < INSTALL_RETRY_COUNT {
            if unsafe { super::setupapi::find_and_restart_brom_device() }.is_ok() {
                std::thread::sleep(Duration::from_millis(REENUM_WAIT_MS));
            }
            backoff(attempt);
        }
    }

    Err(format!(
        "WinUSB driver install failed (after {} retries): {}\n\
         Manual fix: open Device Manager as administrator -> find the \"MTK USB Port\" / \"BROM\" device -> \
         right-click \"Update driver\" -> \"Browse my computer for drivers\" -> point to '{}' -> \
         select {} to force-install.",
        INSTALL_RETRY_COUNT,
        last_err,
        get_inf_dir().display(),
        INF_NAME
    ))
}

fn backoff(attempt: u32) {
    if attempt < INSTALL_RETRY_COUNT {
        let delay = INSTALL_BACKOFF_BASE_MS * (1u64 << (attempt - 1));
        std::thread::sleep(Duration::from_millis(delay));
    }
}

/// Find the BROM device via SetupAPI (with retries, waiting for the device to stabilize)
fn find_brom_device() -> Result<String, String> {
    info!(
        "[DRIVER] waiting for the device to stabilize ({}ms)...",
        STABILIZE_DELAY_MS
    );
    std::thread::sleep(Duration::from_millis(STABILIZE_DELAY_MS));

    let mut last_err = String::new();
    for attempt in 1..=RETRY_COUNT {
        info!(
            "[DRIVER] SetupAPI enumeration attempt {}/{}",
            attempt, RETRY_COUNT
        );
        match find_brom_hardware_id() {
            Ok(hwid) => {
                info!("[DRIVER] found BROM device: hardware_id={hwid}");
                return Ok(hwid);
            }
            Err(e) => {
                last_err = e;
                warn!("[DRIVER] {}", last_err);
            }
        }
        if attempt < RETRY_COUNT {
            std::thread::sleep(Duration::from_millis(RETRY_DELAY_MS));
        }
    }
    Err(last_err)
}

/// Generate the INF, remove stale artifacts, and sign the matching `.cat`.
fn prepare_driver(hardware_id: &str, inf_dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(inf_dir)
        .map_err(|e| format!("Failed to create the INF directory: {e}"))?;
    let inf_path = inf_dir.join(INF_NAME);
    let cat_path = inf_dir.join(CAT_NAME);

    let content = inf::generate_inf(hardware_id)?;
    // Remove stale files before writing: CryptCATOpen(CREATENEW) refuses to
    // overwrite an existing catalog, and an old .cat must never be reused.
    for path in [&inf_path, &cat_path] {
        if path.exists() {
            std::fs::remove_file(path)
                .map_err(|e| format!("Failed to remove stale {}: {e}", path.display()))?;
        }
    }
    std::fs::write(&inf_path, content.as_bytes())
        .map_err(|e| format!("Failed to write INF {}: {e}", inf_path.display()))?;
    create_signed_catalog(&inf_path, &cat_path, hardware_id)?;
    Ok(())
}

fn current_driver_is_winusb() -> bool {
    check_brom_driver_type()
        .map(|driver_type| should_skip_switch_for_driver(&driver_type))
        .unwrap_or(false)
}

/// INF output directory
fn get_inf_dir() -> PathBuf {
    std::env::temp_dir().join(MTKCLIENT_TEMP_DIR)
}

/// Force-install the driver via the Windows API.
///
/// `HardwareId` must not be NULL, otherwise the API returns ERROR_INVALID_PARAMETER (87).
fn force_install_via_api(hardware_id: &str, inf_dir: &Path) -> Result<(), String> {
    let inf_path = inf_dir.join(INF_NAME);
    if !inf_path.exists() {
        return Err(format!("INF file does not exist: {}", inf_path.display()));
    }
    let hardware_id = inf::validate_hardware_id(hardware_id)?;

    let inf_path_w: Vec<u16> = inf_path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let hardware_id_w: Vec<u16> = hardware_id
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    info!(
        "[DRIVER] calling UpdateDriverForPlugAndPlayDevicesW with the hardware ID: {}",
        hardware_id
    );

    let mut reboot_required: i32 = 0;
    let result = unsafe {
        UpdateDriverForPlugAndPlayDevicesW(
            std::ptr::null_mut(),
            hardware_id_w.as_ptr(),
            inf_path_w.as_ptr(),
            INSTALLFLAG_FORCE | INSTALLFLAG_NONINTERACTIVE,
            &mut reboot_required,
        )
    };
    if result == 0 {
        let err = std::io::Error::last_os_error();
        Err(format!(
            "UpdateDriverForPlugAndPlayDevicesW failed: {} (err={})",
            err,
            err.raw_os_error().unwrap_or(0)
        ))
    } else {
        info!(
            "[DRIVER] Windows API forced install succeeded (reboot_required={})",
            reboot_required
        );
        Ok(())
    }
}

/// Poll whether the WinUSB driver is bound
fn poll_libusb_ready(max_seconds: u32) -> bool {
    for i in 1..=(max_seconds * 2) {
        std::thread::sleep(Duration::from_millis(POLL_INTERVAL_MS));
        if current_driver_is_winusb() {
            info!(
                "[DRIVER] SetupAPI verified WinUSB ({}x{}ms)",
                i, POLL_INTERVAL_MS
            );
            return true;
        }
    }
    false
}
