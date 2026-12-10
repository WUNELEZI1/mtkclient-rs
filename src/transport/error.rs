use std::fmt;

/// Transport-layer error classification (retryable / non-retryable / needs user action).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortError {
    /// Timeout, retryable
    Timeout,
    /// Device disconnected, user must replug
    Disconnected,
    #[cfg(test)]
    /// Operation not supported by the backend
    NotSupported(&'static str),
    #[cfg(test)]
    /// IO / driver error
    Io(String),
}

impl PortError {
    /// Whether automatic retry is worthwhile.
    pub const fn retryable(&self) -> bool {
        matches!(self, PortError::Timeout)
    }

    #[cfg(test)]
    /// Whether user action is required (replug / install driver).
    pub const fn needs_user(&self) -> bool {
        matches!(self, PortError::Disconnected)
    }
}

impl fmt::Display for PortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PortError::Timeout => write!(f, "Transfer timeout"),
            PortError::Disconnected => write!(f, "device disconnected"),
            #[cfg(test)]
            PortError::NotSupported(op) => write!(f, "Backend unsupported: {}", op),
            #[cfg(test)]
            PortError::Io(e) => write!(f, "IO error: {}", e),
        }
    }
}

impl std::error::Error for PortError {}
