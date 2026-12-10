use std::fmt;

// =============================================================================
// XML (V6) DA protocol errors
// =============================================================================

/// Error classification returned by the XML/V6 DA protocol (mirrors penumbra `XmlErrorKind`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlErrorKind {
    /// Unknown/unclassified
    Unknown,
    /// Device does not support the command (`ERR!UNSUPPORTED`)
    UnsupportedCmd,
    /// Command cancelled (`ERR!CANCEL`)
    Cancel,
    /// DA anti-rollback check failed
    AntiRollbackViolation,
    /// Expected `CMD:DOWNLOAD-FILE` but got another command
    ExpectedCmdDownloadFile,
    /// Expected `CMD:UPLOAD-FILE` but got another command
    ExpectedCmdUploadFile,
    /// Expected `CMD:PROGRESS-REPORT` but got another command
    ExpectedCmdProgressReport,
    /// Expected `CMD:FILE-SYS-OPERATION` but got another command
    ExpectedFileSysOp,
    /// DA SLA signature rejected
    SlaSignatureRejected,
    /// Unknown path separator
    UnknownPathSep,
    /// Other error carrying raw text
    Other(String),
    /// Invalid KDF output key length (Extensions)
    InvalidKeyDeriveLength,
    /// Invalid KDF label/salt length (Extensions)
    InvalidLabelOrSaltLength,
    /// SEJ AES data length exceeds the limit (Extensions)
    SejAesLengthExceeded,
    /// Unknown storage type; cannot perform RPMB operations
    StorageUnknown,
    /// Invalid RPMB key format
    InvalidRpmbKey,
    /// RPMB partition not initialized
    RpmbNotInitialized,
    /// RPMB initialization failed
    RpmbInitFailed,
    /// RPMB read failed
    RpmbReadFailed,
    /// RPMB write failed
    RpmbWriteFailed,
}

impl fmt::Display for XmlErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            XmlErrorKind::Unknown => "Unknown error",
            XmlErrorKind::UnsupportedCmd => "Device does not support this command",
            XmlErrorKind::Cancel => "Command cancelled",
            XmlErrorKind::AntiRollbackViolation => "DA anti-rollback verification failed",
            XmlErrorKind::ExpectedCmdDownloadFile => "Expected CMD:DOWNLOAD-FILE",
            XmlErrorKind::ExpectedCmdUploadFile => "Expected CMD:UPLOAD-FILE",
            XmlErrorKind::ExpectedCmdProgressReport => "Expected CMD:PROGRESS-REPORT",
            XmlErrorKind::ExpectedFileSysOp => "Expected CMD:FILE-SYS-OPERATION",
            XmlErrorKind::SlaSignatureRejected => "DA SLA signature rejected",
            XmlErrorKind::UnknownPathSep => "Unknown path separator",
            XmlErrorKind::Other(msg) => msg.as_str(),
            XmlErrorKind::InvalidKeyDeriveLength => "Invalid KDF output key length",
            XmlErrorKind::InvalidLabelOrSaltLength => "Invalid KDF label/salt length",
            XmlErrorKind::SejAesLengthExceeded => "SEJ AES data length exceeds limit",
            XmlErrorKind::StorageUnknown => "Storage type unknown; cannot perform RPMB operations",
            XmlErrorKind::InvalidRpmbKey => "Invalid RPMB key format/length",
            XmlErrorKind::RpmbNotInitialized => "RPMB partition not initialized",
            XmlErrorKind::RpmbInitFailed => "RPMB init failed",
            XmlErrorKind::RpmbReadFailed => "RPMB read failed",
            XmlErrorKind::RpmbWriteFailed => "RPMB write failed",
        };
        write!(f, "{}", s)
    }
}

/// XML/V6 DA protocol error carrying the classification and the raw device text
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlError {
    /// Raw error text from the device (trailing `\0` removed)
    pub message: String,
    /// Error classification
    pub kind: XmlErrorKind,
}

impl XmlError {
    /// Build from a classification (`Other` keeps its inner text)
    pub fn from_kind(kind: XmlErrorKind) -> Self {
        let message = match &kind {
            XmlErrorKind::Other(msg) => msg.clone(),
            other => other.to_string(),
        };
        XmlError { message, kind }
    }

    /// Parse device error text and map it to [`XmlErrorKind`]
    ///
    /// Mirrors penumbra `XmlError::from_message`: strip the trailing `\0`, then match the known
    /// error texts exactly; unmatched text becomes [`XmlErrorKind::Other`] (keeping it), and
    /// empty text becomes [`XmlErrorKind::Unknown`].
    pub fn from_message(resp: &[u8]) -> Self {
        let msg = String::from_utf8_lossy(resp);
        let msg = msg.trim_end_matches('\0');
        // Empty text (no reason from the device) maps to Unknown instead of degrading to Other("")
        if msg.is_empty() {
            return XmlError::from_kind(XmlErrorKind::Unknown);
        }
        let kind = match msg {
            "ERR!UNSUPPORTED" => XmlErrorKind::UnsupportedCmd,
            "ERR!CANCEL" => XmlErrorKind::Cancel,
            "Invalid DA Version" => XmlErrorKind::AntiRollbackViolation,
            "Server is not authenticated. Locked." => XmlErrorKind::SlaSignatureRejected,
            "Unknow path separator." => XmlErrorKind::UnknownPathSep,
            "Invalid key derive output length" => XmlErrorKind::InvalidKeyDeriveLength,
            "Invalid label or salt length" => XmlErrorKind::InvalidLabelOrSaltLength,
            "SEJ AES data length exceeds maximum allowed" => XmlErrorKind::SejAesLengthExceeded,
            "Storage type unknown, cannot initialize RPMB"
            | "Storage type unknown, cannot read RPMB"
            | "Storage type unknown, cannot write RPMB" => XmlErrorKind::StorageUnknown,
            "RPMB key must be 64 hex chars (32 bytes)" | "Invalid RPMB key format" => {
                XmlErrorKind::InvalidRpmbKey
            }
            "RPMB partition not initialized" => XmlErrorKind::RpmbNotInitialized,
            "RPMB initialization failed" => XmlErrorKind::RpmbInitFailed,
            "RPMB read failed" => XmlErrorKind::RpmbReadFailed,
            "RPMB write failed" => XmlErrorKind::RpmbWriteFailed,
            other => XmlErrorKind::Other(other.to_string()),
        };
        XmlError::from_kind(kind)
    }
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "XML DA error: {}", self.message)
    }
}

impl std::error::Error for XmlError {}
