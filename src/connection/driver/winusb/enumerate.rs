//! SetupAPI-based BROM hardware ID enumeration (replaces `wdi-rs::create_list`).
//!
//! Reads only the registry-backed `SPDRP_HARDWAREID` property; it never opens
//! the device, so it does not contend with the serial driver for the COM port.

#![cfg(target_os = "windows")]

use super::inf::validate_hardware_id;
use crate::connection::driver::setupapi::{
    MTK_BROM_PID, MTK_VID, SPDRP_HARDWAREID, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo,
    SpDevinfoData, enum_usb_devices, read_reg_wide,
};

/// Locate the MTK BROM device on the USB bus and return its validated
/// hardware ID for `UpdateDriverForPlugAndPlayDevicesW`.
pub(crate) fn find_brom_hardware_id() -> Result<String, String> {
    unsafe {
        let handle = enum_usb_devices()?;
        let mut dev = SpDevinfoData::new();
        let mut outcome = Err(format!(
            "BROM device not found (VID=0x{:04X}, PID=0x{:04X})",
            MTK_VID, MTK_BROM_PID
        ));

        for index in 0..256 {
            if SetupDiEnumDeviceInfo(handle, index, &mut dev) == 0 {
                break;
            }
            if let Some(raw) = read_reg_wide(handle, &dev, SPDRP_HARDWAREID)
                && let Ok(valid) = validate_hardware_id(&raw)
            {
                outcome = Ok(valid);
                break;
            }
        }

        SetupDiDestroyDeviceInfoList(handle);
        outcome
    }
}
