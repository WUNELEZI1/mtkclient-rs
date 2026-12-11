use std::fmt;

// =============================================================================
// USB transport errors
// =============================================================================

/// USB transport errors
///
/// Note: each variant maps to a real USB failure cause (enumeration/open/interface/control/timeout).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(target_os = "android", allow(dead_code))]
pub enum UsbError {
    /// No matching device found
    NotFound,
    /// Failed to open the device
    OpenFailed(String),
    /// Single transfer timed out
    Timeout,
    /// No usable bulk/control interface found
    InterfaceNotFound,
    /// Control transfer failed
    CtrlTransferFailed,
}

impl fmt::Display for UsbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UsbError::NotFound => write!(f, "USB device not found"),
            UsbError::OpenFailed(msg) => write!(f, "Failed to open the USB device: {}", msg),
            UsbError::Timeout => write!(f, "USB transfer timeout"),
            UsbError::InterfaceNotFound => write!(f, "USB interface/endpoint not found"),
            UsbError::CtrlTransferFailed => write!(f, "USB control transfer failed"),
        }
    }
}

impl std::error::Error for UsbError {}
