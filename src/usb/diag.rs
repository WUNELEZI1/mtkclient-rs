//! USB connection diagnostics and status detection
//!
//! Uses nusb device enumeration instead of libusb unsafe code

/// Classify a nusb error and return diagnostic information
pub fn classify_libusb_error(err: &str) -> &'static str {
    if err.contains("Timeout") || err.contains("timeout") {
        "Timeout (device did not respond)"
    } else if err.contains("Pipe") || err.contains("pipe") {
        "Endpoint halt/stall - needs clearing"
    } else if err.contains("NotFound") || err.contains("not_found") {
        "Device not found"
    } else if err.contains("Busy") || err.contains("busy") {
        "Device busy - possibly held by another program"
    } else if err.contains("Access") || err.contains("access") {
        "Access denied - check the driver"
    } else {
        "Unknown error"
    }
}
