//! Sizes and offsets of the fscrypt / Keymaster wire structures this module
//! parses. Fixed by the AOSP blob layout and the fscrypt KDF, never computed.

/// Maximum accepted size of a `encrypted_key` / `keymaster_key_blob` (64 KiB).
pub(crate) const MAX_BLOB_BYTES: u64 = 64 * 1024;
/// Offset of the 32-byte AES-256 wrapping key inside a `pKMblob` Keymaster blob.
/// Confirmed against a real device blob: every other tested offset fails GCM tag.
pub const WRAPPING_KEY_OFFSET: usize = 0x0d;
/// Size of the AES-256 wrapping key.
pub const WRAPPING_KEY_LEN: usize = 32;
/// GCM nonce length (standard).
pub const GCM_NONCE_LEN: usize = 12;
/// GCM tag length (standard).
pub const GCM_TAG_LEN: usize = 16;
/// fscrypt master key length (AES-256-XTS uses a 64-byte double key).
pub const MASTER_KEY_LEN: usize = 64;
/// Derived per-file key length for filenames (AES-256-CTS, 32 bytes).
pub const PER_FILE_KEY_LEN: usize = 32;
/// Derived per-file key length for file contents (AES-256-XTS, 64-byte double key).
pub const CONTENTS_KEY_LEN: usize = 64;
/// Minimum `encrypted_key` size: nonce + at least one block + tag.
pub(crate) const MIN_ENCRYPTED_KEY_LEN: usize = GCM_NONCE_LEN + 16 + GCM_TAG_LEN;
/// fscrypt per-file nonce size (16 bytes).
pub const FSCRYPT_NONCE_LEN: usize = 16;
