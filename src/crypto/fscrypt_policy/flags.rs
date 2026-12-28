//! Policy predicates: version check, data-unit size, filename padding, and the
//! DIRECT_KEY / IV_INO_LBLK_* flag tests.

#![allow(dead_code)]
use crate::error::FsError;

use super::consts::{FLAG_DIRECT_KEY, FLAG_IV_INO_LBLK_32, FLAG_IV_INO_LBLK_64, FLAG_PAD_MASK};
use super::parse::FscryptPolicy;

impl FscryptPolicy {
    /// True for a v2 policy (40-byte context).
    pub fn is_v2(&self) -> bool {
        self.version == 2
    }

    /// Data unit size for contents: `1 << log2_data_unit_size` for v2 (Android
    /// uses 4096); v1 is fixed at 4096.
    pub fn data_unit_size(&self) -> Result<u32, FsError> {
        if !self.is_v2() {
            return Ok(4096);
        }
        // Guard the shift: fscrypt caps log2 at 31 in practice; 12 (4096) is
        // the Android norm. Reject anything that would overflow or be absurd.
        if self.log2_data_unit_size > 20 {
            return Err(FsError::InvalidInput(format!(
                "log2_data_unit_size out of range: {}",
                self.log2_data_unit_size
            )));
        }
        Ok(1u32 << self.log2_data_unit_size)
    }

    /// Filename padding in bytes: `4 << (flags & 0x03)` (min 4, max 32).
    pub fn filename_pad(&self) -> u8 {
        4u8 << (self.flags & FLAG_PAD_MASK)
    }

    /// Whether this policy uses DIRECT_KEY key derivation.
    pub fn direct_key(&self) -> bool {
        self.flags & FLAG_DIRECT_KEY != 0
    }

    /// Whether this policy uses IV_INO_LBLK_64 (flag 0x08).
    pub fn iv_ino_lblk_64(&self) -> bool {
        self.flags & FLAG_IV_INO_LBLK_64 != 0
    }

    /// Whether this policy uses IV_INO_LBLK_32 (flag 0x10).
    pub fn iv_ino_lblk_32(&self) -> bool {
        self.flags & FLAG_IV_INO_LBLK_32 != 0
    }
}
