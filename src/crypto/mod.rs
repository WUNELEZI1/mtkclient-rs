//! Encryption triage for Android FBE / metadata encryption (read-only, offline).
//!
//! This module answers one question only: given an image or a boot ramdisk,
//! **what encryption scheme is in use, and is an offline key recovery path viable?**
//! It never derives, unwraps, or fabricates keys — that belongs to a future
//! `KeyProvider` implementation gated on a real key source.
//!
//! Scope (all pure parsing, no device / TEE access):
//! - [`fstab`]: parse `fstab.*` entries from a boot ramdisk, classify
//!   `fileencryption` / `metadata_encryption` / legacy `forceencrypt`.
//! - [`layout`]: identify the filesystem magic and fscrypt feature flags on a
//!   raw `userdata` image (ext4 / f2fs).
//!
//! Dependency direction: `crypto` depends only on `fskit::guard` and pure byte
//! helpers. It never touches USB / DA / Session. Every entry point runs the
//! absolute-defense guards before any pointer arithmetic.

pub mod cts;
pub mod fscrypt;
pub mod fscrypt_io;
pub mod fscrypt_policy;
pub mod fstab;
pub mod hash;
pub mod layout;
pub mod metadata;
pub mod xts;
pub mod xts_io;

#[cfg(test)]
mod tests;
