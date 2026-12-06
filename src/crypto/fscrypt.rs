//! fscrypt v2 key derivation + offline key unwrap for Android FBE (read-only).
//!
//! This module supplies the *key-schedule* half of offline `userdata` browsing:
//! - [`unwrap_key_blob`]: AES-256-GCM unwrap of a `encrypted_key` blob using the
//!   32-byte wrapping key embedded at offset 0x0d of a `pKMblob` AOSP Keymaster
//!   blob (the "soft keymaster" case, no TEE required).
//! - [`derive_contents_key`] / [`derive_filename_key`]: HKDF-SHA512 derivation
//!   of per-file keys from a CE/DE master key, matching fscrypt v2 KDF context
//!   byte 2. Output is 64 bytes for contents (AES-256-XTS) and 32 bytes for
//!   filenames (AES-256-CTS), per the inode's encryption mode.
//! - [`sha512`]: raw SHA-512 (used by identifier derivation).
//! - CTS (CBC-CS3) filename decryption helpers are provided in [`cts`].
//!
//! # Absolute Defense
//! - Blob sizes are checked before any slicing; a short blob is rejected, never
//!   padded or guessed.
//! - GCM authentication failure is a hard error (`FsError::AuthFailure`): no
//!   plaintext is ever returned from an unauthenticated ciphertext.
//! - Master keys must be exactly [`MASTER_KEY_LEN`] bytes; derived keys are
//!   exactly [`PER_FILE_KEY_LEN`] bytes.
//! - The wrapping-key offset is fixated at [`WRAPPING_KEY_OFFSET`]; a blob that
//!   does not contain 32 bytes from there is rejected.
//!
//! # Validation
//! Every primitive is validated against an independent oracle (Python
//! `cryptography`). The unwrap test vector is a *real device blob* dumped via
//! `od -An -tx1` from the user's MT6768 Android 12 device; the recovered 64-byte
//! key matches the recorded metadata key byte-for-byte.
//!
//! Status: staged rollout. The primitives are validated against independent
//! oracles and real device data, but are not yet wired into a CLI command
//! (that needs the KeyProvider backend + a key source). Scoped to this module.

#![allow(dead_code)]

mod consts;
mod digest;
mod kdf;
mod unwrap;

#[allow(unused_imports)]
pub use consts::{
    CONTENTS_KEY_LEN, FSCRYPT_NONCE_LEN, GCM_NONCE_LEN, GCM_TAG_LEN, MASTER_KEY_LEN,
    PER_FILE_KEY_LEN, WRAPPING_KEY_LEN, WRAPPING_KEY_OFFSET,
};
#[allow(unused_imports)]
pub use digest::sha512;
#[allow(unused_imports)]
pub use kdf::{
    context, derive_contents_key, derive_filename_key, derive_inode_hash_key, derive_mode_key,
    derive_per_file_key_v2, hash_inode_number, key_identifier,
};
#[allow(unused_imports)]
pub use unwrap::{unwrap_key_blob, wrapping_key_from_blob};

// Test-only surface: names the in-module tests reach through `use super::*`.
#[cfg(test)]
#[allow(unused_imports)]
use crate::fskit::error::FsError;
#[cfg(test)]
#[allow(unused_imports)]
use consts::MIN_ENCRYPTED_KEY_LEN;
#[cfg(test)]
#[allow(unused_imports)]
use hkdf::Hkdf;
#[cfg(test)]
#[allow(unused_imports)]
use sha2::Sha512;

#[cfg(test)]
#[path = "fscrypt/tests.rs"]
mod tests;
