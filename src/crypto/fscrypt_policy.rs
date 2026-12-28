//! fscrypt policy (`fscrypt_context`) parsing — the gate-2 entry point.
//!
//! An encrypted ext4 inode carries its fscrypt policy in an xattr named `"c"`
//! (`e_name_index = 9`, `EXT4_XATTR_INDEX_ENCRYPTION`). The value is a packed
//! `struct fscrypt_context`, either v1 (28 bytes) or v2 (40 bytes). This module
//! parses that raw value into a typed [`FscryptPolicy`] and exposes the two
//! pieces gate-2 needs: the 16-byte `key_identifier` (to select the right
//! CE/DE master key) and the 16-byte `nonce` (the HKDF info / filename IV seed).
//!
//! # Wire format (from Linux `include/uapi/linux/fscrypt.h`)
//!
//! v1 (28 bytes):
//!   version(1) contents_mode(1) filenames_mode(1) flags(1)
//!   descriptor{8} nonce{16}
//! v2 (40 bytes):
//!   version(1) contents_mode(1) filenames_mode(1) flags(1)
//!   log2_data_unit_size(1) reserved{3} key_identifier{16} nonce{16}
//!
//! # Absolute Defense
//! - Value length must be exactly [`POLICY_V1_LEN`] or [`POLICY_V2_LEN`];
//!   anything else is a hard error, never guessed or zero-padded.
//! - `version` byte must agree with the length and the kernel constants
//!   (`FSCRYPT_CONTEXT_V1`=1 with 28B, `FSCRYPT_CONTEXT_V2`=2 with 40B).
//! - Only v2 policies are decryptable by the gate-2 chain: v1's 8-byte
//!   master-key descriptor is not derivable from the supplied key material.
//! - Encryption modes and flags are validated against the supported set
//!   before any consumer uses them.
//!
//! Dependency direction: pure byte parsing + `crate::error`. No crypto, no I/O.

mod compat;
mod consts;
mod flags;
mod parse;
mod xattr;

#[allow(unused_imports)]
pub use compat::ensure_supported;
#[allow(unused_imports)]
pub use consts::{
    FLAG_DIRECT_KEY, FLAG_IV_INO_LBLK_32, FLAG_IV_INO_LBLK_64, FLAG_PAD_MASK, FSCRYPT_XATTR_INDEX,
    FSCRYPT_XATTR_NAME, MODE_AES_256_CTS, MODE_AES_256_XTS, POLICY_V1_LEN, POLICY_V2_LEN,
    XATTR_IBODY_MAGIC,
};
#[allow(unused_imports)]
pub use parse::{FscryptPolicy, parse_policy};
#[allow(unused_imports)]
pub use xattr::{inode_external_xattr_block, policy_from_inode_inline, policy_from_xattr_block};

// Test-only surface: private helpers the in-module tests exercise directly.
#[cfg(test)]
#[allow(unused_imports)]
use crate::error::FsError;
#[cfg(test)]
#[allow(unused_imports)]
use xattr::{INODE_EXTRA_ISIZE_OFF, INODE_FILE_ACL_LO_OFF, XATTR_ENTRY_HDR, find_fscrypt_xattr};

#[cfg(test)]
#[path = "fscrypt_policy/tests.rs"]
mod tests;

pub(crate) fn from_toolkit(p: fs_toolkit::crypto::fscrypt_policy::FscryptPolicy) -> FscryptPolicy {
    FscryptPolicy {
        version: p.version,
        contents_mode: p.contents_mode,
        filenames_mode: p.filenames_mode,
        flags: p.flags,
        log2_data_unit_size: p.log2_data_unit_size,
        identifier: p.key_identifier,
        nonce: p.nonce,
    }
}

pub(crate) fn to_toolkit(p: &FscryptPolicy) -> fs_toolkit::crypto::fscrypt_policy::FscryptPolicy {
    fs_toolkit::crypto::fscrypt_policy::FscryptPolicy {
        version: p.version,
        contents_mode: p.contents_mode,
        filenames_mode: p.filenames_mode,
        flags: p.flags,
        log2_data_unit_size: p.log2_data_unit_size,
        key_identifier: p.identifier,
        nonce: p.nonce,
    }
}
