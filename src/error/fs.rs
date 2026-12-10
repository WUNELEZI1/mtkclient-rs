//! Structured, defense-oriented error type shared by the crypto and filesystem
//! layers.
//!
//! This type used to live under `fskit::error`, which forced the pure crypto
//! layer to depend on the filesystem-toolkit namespace even though it performs
//! no filesystem I/O. It now lives in [`mod@crate::error`] — its neutral home. The
//! `fskit::error` module keeps a re-export so the consumer-side contract stubs
//! and any existing call sites stay source-compatible.
//!
//! [`FsError`] separates "capability not wired yet" from real parse / defense
//! failures, so callers can react programmatically instead of matching strings.

/// Errors produced by byte parsing, crypto primitives and absolute-defense checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsError {
    /// A capability is declared but no real implementation is wired in yet
    /// (stub / dry-run state).
    Unsupported(&'static str),
    /// Input is structurally invalid (magic / version / field out of range).
    InvalidInput(String),
    /// Declared or actual size exceeds the defensive limit. Never trusted.
    TooLarge {
        what: &'static str,
        got: u64,
        max: u64,
    },
    /// A declared length does not match the actual byte count.
    LengthMismatch {
        what: &'static str,
        expected: u64,
        got: u64,
    },
    /// CRC32 does not match (sparse chunk / GPT table / archive member).
    CrcMismatch {
        what: &'static str,
        expected: u32,
        got: u32,
    },
    /// SHA-256 does not match (OTA payload / verified image).
    Sha256Mismatch { what: &'static str },
    /// AEAD authentication failed (GCM tag mismatch — wrong wrapping key/blob).
    /// Never returns plaintext on auth failure.
    AuthFailure { what: &'static str },
    /// Underlying I/O failure.
    Io(String),
}

impl std::fmt::Display for FsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FsError::Unsupported(cap) => write!(f, "fs capability {} not yet wired up", cap),
            FsError::InvalidInput(msg) => write!(f, "invalid fs input: {}", msg),
            FsError::TooLarge { what, got, max } => {
                write!(f, "{} abnormal size: {} bytes (limit {})", what, got, max)
            }
            FsError::LengthMismatch {
                what,
                expected,
                got,
            } => write!(
                f,
                "{} length mismatch: expected {}, got {}",
                what, expected, got
            ),
            FsError::CrcMismatch {
                what,
                expected,
                got,
            } => write!(
                f,
                "{} CRC32 mismatch: expected 0x{:08X}, got 0x{:08X}",
                what, expected, got
            ),
            FsError::Sha256Mismatch { what } => write!(f, "{} SHA256 mismatch", what),
            FsError::AuthFailure { what } => {
                write!(f, "{} authentication failed (tag mismatch)", what)
            }
            FsError::Io(msg) => write!(f, "fs IO error: {}", msg),
        }
    }
}

impl std::error::Error for FsError {}

impl From<std::io::Error> for FsError {
    fn from(err: std::io::Error) -> Self {
        FsError::Io(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_variant_has_a_distinct_message() {
        let samples = [
            FsError::Unsupported("parse_ota"),
            FsError::InvalidInput("bad magic".into()),
            FsError::TooLarge {
                what: "image",
                got: 10,
                max: 5,
            },
            FsError::LengthMismatch {
                what: "chunk",
                expected: 4,
                got: 3,
            },
            FsError::CrcMismatch {
                what: "gpt",
                expected: 1,
                got: 2,
            },
            FsError::Sha256Mismatch { what: "payload" },
            FsError::AuthFailure { what: "blob" },
            FsError::Io("disk".into()),
        ];
        let mut seen = std::collections::HashSet::new();
        for err in samples {
            assert!(
                seen.insert(err.to_string()),
                "duplicate message for {err:?}"
            );
        }
        assert_eq!(seen.len(), 8);
    }

    #[test]
    fn io_error_converts_to_fs_error() {
        let err = FsError::from(std::io::Error::new(std::io::ErrorKind::NotFound, "gone"));
        assert!(matches!(err, FsError::Io(_)));
        assert!(err.to_string().contains("gone"));
    }

    /// The canonical path and the legacy `fskit::error` re-export must be the
    /// same type, so no call site sees a semantic change during the migration.
    #[test]
    fn canonical_and_legacy_paths_are_the_same_type() {
        let legacy: crate::fskit::error::FsError = crate::error::FsError::InvalidInput("x".into());
        assert!(matches!(legacy, FsError::InvalidInput(_)));
    }
}
