//! Device-state and planning-mode probes shared by the dispatch entry points.

use crate::da::DAXFlash;
use crate::system::config::AppConfig;

/// Extract the state needed for planning from the connected device.
///
/// Security flags were handled in the initial handshake (bypassed if needed), so report them as "resolved" here;
/// when the protocol version cannot be read from the DA file, `DeviceState::is_v6` infers it from the da_code list.
pub(super) fn real_device_state(da: &DAXFlash) -> crate::core::device::DeviceState {
    let chip = da.preloader.chip.as_ref();
    crate::core::device::DeviceState {
        hw_code: chip.map(|c| c.hw_code).unwrap_or(0),
        da_code: chip.map(|c| c.da_code).unwrap_or(0),
        name: chip.map(|c| c.name.to_string()).unwrap_or_default(),
        protocol: crate::core::device::ProtocolVersion::Unknown,
        safety: crate::core::safety::SafetyFlags::NONE,
        brom_auth_required: false,
        preloader_patched: false,
        da_signature_failed: false,
        current_slot: da.active_slot,
        // CVE-2022-20069 cannot be determined out of thin air on real hardware (needs preloader version/build fingerprint comparison),
        // so default to "not affected": better to plan one path fewer than to run an exploit on a guess.
        // When the device is known to be affected, specify `--exploit cve-20069` explicitly (the apply_key path).
        cve_20069_affected: false,
        cve_20069_patched: false,
    }
}

/// `AppConfig.work_mode` → planning mode label.
pub(super) fn mode_label(cfg: &AppConfig) -> &'static str {
    match cfg.work_mode {
        crate::system::config::WorkMode::Brom => "brom",
        crate::system::config::WorkMode::Preloader => "preloader",
        crate::system::config::WorkMode::Auto => "auto",
    }
}
