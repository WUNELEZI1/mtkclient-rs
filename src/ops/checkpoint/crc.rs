//! Checkpoint CRC helpers.

pub use crate::util::crc32;

/// Incremental CRC32 with resume support — thin wrapper over
/// `fs_toolkit::crc32::Crc32` (`feed` + `from_crc` + `current`).
///
/// The wrapper keeps the historical `new/from_crc/update/finalize` shape and
/// adds `Clone`/`Debug` (which the toolkit type does not derive; the full state
/// is exactly recoverable from the current CRC value).
pub struct Crc32 {
    inner: fs_toolkit::crc32::Crc32,
}

impl Clone for Crc32 {
    fn clone(&self) -> Self {
        // `current()` is the finalized CRC; `from_crc` restores the exact running state.
        Self {
            inner: fs_toolkit::crc32::Crc32::from_crc(self.inner.current()),
        }
    }
}

impl std::fmt::Debug for Crc32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Crc32")
            .field("crc", &self.inner.current())
            .finish()
    }
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    pub fn new() -> Self {
        Self {
            inner: fs_toolkit::crc32::Crc32::new(),
        }
    }

    /// Continue accumulating from a completed CRC value (to keep hashing the same chunk on resume).
    pub fn from_crc(crc: u32) -> Self {
        Self {
            inner: fs_toolkit::crc32::Crc32::from_crc(crc),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.feed(data);
    }

    pub fn finalize(&self) -> u32 {
        self.inner.current()
    }
}

/// Source file "fingerprint": size + mtime in seconds.
pub fn file_signature(file: &str) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(file).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some((meta.len(), mtime))
}
