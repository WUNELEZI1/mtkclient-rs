use std::fmt;

// =============================================================================
// Protocol layer errors
// =============================================================================

/// Protocol layer errors (XFlash / BROM handshake / frame parsing)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    /// Handshake still failing after N attempts
    HandshakeFailed(u32),
    /// Packet header magic mismatch
    BadMagic { got: u32, expected: u32 },
    /// Invalid packet length
    InvalidPacketLength(u32),
    /// Device status is non-zero
    StatusNonZero(u32),
    /// ACK rejected
    AckRejected(u32),
    /// Too many consecutive device message packets; protocol desync suspected
    MessageFlood { count: u32 },
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtocolError::HandshakeFailed(n) => {
                write!(f, "Handshake failed (retried {} times)", n)
            }
            ProtocolError::BadMagic { got, expected } => write!(
                f,
                "XFlash header magic error: 0x{:08X} (expected 0x{:08X})",
                got, expected
            ),
            ProtocolError::InvalidPacketLength(len) => write!(f, "Illegal packet length: {}", len),
            ProtocolError::StatusNonZero(code) => {
                write!(f, "Device status nonzero: 0x{:08X}", code)
            }
            ProtocolError::AckRejected(code) => write!(f, "ACK rejected: 0x{:08X}", code),
            ProtocolError::MessageFlood { count } => {
                write!(
                    f,
                    "Received {} consecutive device Message packets; suspected protocol desync",
                    count
                )
            }
        }
    }
}

impl std::error::Error for ProtocolError {}
