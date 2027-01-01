//! Byte-stream port abstraction implemented by the virtual device.
//!
//! Mirrors the host-side transport contract closely enough that the host state
//! machine can drive the emulated device in-process, and a TCP bridge can
//! expose the same device to an external process.

use std::fmt;

/// Transport-layer error class (timeout / disconnect).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortError {
    /// Timeout, retryable
    Timeout,
    /// Device disconnected
    Disconnected,
    /// Operation not supported by the backend
    NotSupported(&'static str),
    /// IO / driver error
    Io(String),
}

impl PortError {
    /// Whether automatic retry is worthwhile.
    pub const fn retryable(&self) -> bool {
        matches!(self, PortError::Timeout)
    }
}

impl fmt::Display for PortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PortError::Timeout => write!(f, "Transfer timeout"),
            PortError::Disconnected => write!(f, "device disconnected"),
            PortError::NotSupported(op) => write!(f, "Backend unsupported: {op}"),
            PortError::Io(e) => write!(f, "IO error: {e}"),
        }
    }
}

impl std::error::Error for PortError {}

/// Bidirectional byte stream (host writes requests, device answers).
pub trait StreamPort: Send {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, PortError>;
    fn write(&mut self, buf: &[u8]) -> Result<usize, PortError>;
    fn flush(&mut self) -> Result<(), PortError>;

    /// Discard unconsumed output (resynchronization after a truncated frame).
    fn drain(&mut self) -> Result<(), PortError> {
        Ok(())
    }

    /// Read exactly `buf`; error on timeout/disconnect.
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), PortError> {
        let mut off = 0;
        while off < buf.len() {
            let n = self.read(&mut buf[off..])?;
            if n == 0 {
                return Err(PortError::Disconnected);
            }
            off += n;
        }
        Ok(())
    }

    /// Write all of `buf`.
    fn write_all(&mut self, buf: &[u8]) -> Result<(), PortError> {
        let mut off = 0;
        while off < buf.len() {
            let n = self.write(&buf[off..])?;
            if n == 0 {
                return Err(PortError::Disconnected);
            }
            off += n;
        }
        Ok(())
    }
}
