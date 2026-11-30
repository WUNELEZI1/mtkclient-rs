//! Structured error type for the filesystem-toolkit (FsToolkit) consumer contract.
//!
//! New code returns [`FsError`] instead of a flat `String`, so callers can
//! distinguish "capability not wired yet" from a real parse / defense failure.
//! It converts into [`crate::error::AppError`] via `?` at existing call sites.

/// Errors produced by the filesystem-toolkit contract layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsError {
    /// The capability is declared in [`crate::fskit::capability::FsToolkit`] but
    /// no real implementation is wired in yet (stub / dry-run state).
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
            FsError::Unsupported(cap) => write!(f, "fs 能力 {} 尚未接入", cap),
            FsError::InvalidInput(msg) => write!(f, "fs 输入无效: {}", msg),
            FsError::TooLarge { what, got, max } => {
                write!(f, "{} 大小异常: {} 字节（上限 {}）", what, got, max)
            }
            FsError::LengthMismatch {
                what,
                expected,
                got,
            } => write!(f, "{} 长度不符: 期望 {}，实际 {}", what, expected, got),
            FsError::CrcMismatch {
                what,
                expected,
                got,
            } => write!(
                f,
                "{} CRC32 不符: 期望 0x{:08X}，实际 0x{:08X}",
                what, expected, got
            ),
            FsError::Sha256Mismatch { what } => write!(f, "{} SHA256 不符", what),
            FsError::AuthFailure { what } => write!(f, "{} 认证失败（tag 不符）", what),
            FsError::Io(msg) => write!(f, "fs IO 错误: {}", msg),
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
            FsError::Io("disk".into()),
        ];
        let mut seen = std::collections::HashSet::new();
        for err in samples {
            assert!(
                seen.insert(err.to_string()),
                "duplicate message for {err:?}"
            );
        }
        assert_eq!(seen.len(), 7);
    }

    #[test]
    fn io_error_converts_to_fs_error() {
        let err = FsError::from(std::io::Error::new(std::io::ErrorKind::NotFound, "gone"));
        assert!(matches!(err, FsError::Io(_)));
        assert!(err.to_string().contains("gone"));
    }
}
