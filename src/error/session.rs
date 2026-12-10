use std::fmt;

// =============================================================================
// Session persistence errors
// =============================================================================

/// `.state` session persistence errors
///
/// Raised by the `.state` load path so a silent degradation becomes a diagnosable failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    /// State file corrupted or unparsable
    StateFileCorrupted(String),
    /// Device fingerprint mismatch (different device)
    DeviceMismatch(String),
    /// DA not loaded yet
    DaNotLoaded,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionError::StateFileCorrupted(msg) => {
                write!(f, "Session state file corrupt: {}", msg)
            }
            SessionError::DeviceMismatch(msg) => write!(f, "Device fingerprint mismatch: {}", msg),
            SessionError::DaNotLoaded => write!(f, "DA not loaded yet"),
        }
    }
}

impl std::error::Error for SessionError {}
