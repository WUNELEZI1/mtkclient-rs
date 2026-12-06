//! Gate-2 fscrypt FBE decryption orchestration (read-only, offline).
//!
//! This module wires the already-oracle-validated primitives in
//! [`crate::crypto::fscrypt`], [`crate::crypto::cts`] and [`crate::crypto::xts`]
//! into the operations gate-2 needs, following the MTK userdata spec:
//!
//! - [`select_master_key`]: pick the CE/DE master key whose `key_identifier`
//!   (HKDF ctx=1) matches the policy's 16-byte identifier.
//! - [`content_iv`] / [`filename_iv`]: build the 16-byte IV per policy flags.
//! - [`decrypt_filename`]: CTS-decrypt a raw `d_name` and strip padding.
//! - [`decrypt_content_block`]: XTS-decrypt one data unit of file contents.
//!
//! # Supported policy subset
//! v2, contents=AES-256-XTS(1), filenames=AES-256-CTS(4),
//! flags ∈ {PAD_MASK, IV_INO_LBLK_64, IV_INO_LBLK_32}. DIRECT_KEY /
//! Adiantum / HCTR2 are rejected with a clear error — never silently guessed.
//!
//! # Key derivation (kernel-faithful, `fs/crypto/keysetup.c`)
//! - normal/PAD flags: per-file key = HKDF(context 2, nonce), 64B contents /
//!   32B filenames.
//! - IV_INO_LBLK_64/32: per-mode key = HKDF(context 4/6, mode_num||fs_uuid),
//!   shared by all files; the file is distinguished only by its IV. Thus these
//!   variants REQUIRE the filesystem UUID (`s_uuid`) as an input.
//! - IV_INO_LBLK_32 additionally hashes the inode number:
//!   `hashed_ino = (u32)SipHash-2-4(ino, HKDF(context 7, ""))`, and the IV's
//!   low 32 bits become `(hashed_ino + lblk) mod 2^32`.
//!
//! # Absolute Defense
//! - Master keys must be 64 bytes; fs_uuid 16 bytes; lblk/ino checked for
//!   overflow; content slices capped at [`MAX_CONTENT_BLOCK`].
//! - An identifier mismatch is a hard error (wrong key must never produce
//!   plausible-looking garbage). A per-mode policy with a missing UUID is a
//!   hard error — never fall back to the per-file key.
//!
//! Dependency direction: only crypto primitives + policy + `fskit::error`.
//! No I/O, no device, no filesystem parsing.

mod decrypt;
mod iv;
mod key_select;

#[allow(unused_imports)]
pub use decrypt::{MAX_CONTENT_BLOCK, decrypt_content_block, decrypt_filename};
#[allow(unused_imports)]
pub use iv::{content_iv, filename_iv, inode_hash_for};
#[allow(unused_imports)]
pub use key_select::{MasterKeyCandidate, select_master_key};

// Test-only surface: names the in-module tests reach through `use super::*`.
#[cfg(test)]
#[allow(unused_imports)]
use crate::crypto::fscrypt::{
    CONTENTS_KEY_LEN, MASTER_KEY_LEN, PER_FILE_KEY_LEN, derive_mode_key, key_identifier,
};
#[cfg(test)]
#[allow(unused_imports)]
use crate::crypto::fscrypt_policy::{
    FLAG_IV_INO_LBLK_32, FLAG_IV_INO_LBLK_64, FscryptPolicy, MODE_AES_256_CTS, MODE_AES_256_XTS,
};
#[cfg(test)]
#[allow(unused_imports)]
use crate::fskit::error::FsError;

#[cfg(test)]
#[path = "fscrypt_io/tests.rs"]
mod tests;
