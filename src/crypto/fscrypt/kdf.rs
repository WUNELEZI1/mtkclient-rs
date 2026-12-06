//! fscrypt v2 HKDF-SHA512 key schedule: KDF context bytes, per-file key
//! derivation, per-mode keys (IV_INO_LBLK_64/32, DIRECT_KEY) and the
//! inode-number hash used by IV_INO_LBLK_32.

use hkdf::Hkdf;
use sha2::Sha512;

use crate::fskit::error::FsError;

use super::consts::{CONTENTS_KEY_LEN, MASTER_KEY_LEN, PER_FILE_KEY_LEN};

/// HKDF context bytes used by fscrypt (from `fs/crypto/fscrypt_private.h`).
/// The context byte is prefixed to every HKDF info string to isolate key uses.
pub mod context {
    /// key identifier for a raw (non-hardware-wrapped) master key; info = empty.
    pub const KEY_IDENTIFIER: u8 = 1;
    /// per-file encryption key; info = 16-byte file nonce.
    pub const PER_FILE_ENC_KEY: u8 = 2;
    /// DIRECT_KEY key; info = mode number.
    pub const DIRECT_KEY: u8 = 3;
    /// IV_INO_LBLK_64 key; info = mode number || fs UUID.
    pub const IV_INO_LBLK_64_KEY: u8 = 4;
    /// directory hash key; info = 16-byte file nonce.
    pub const DIRHASH_KEY: u8 = 5;
    /// IV_INO_LBLK_32 key; info = mode number || fs UUID.
    pub const IV_INO_LBLK_32_KEY: u8 = 6;
    /// inode-number hash key (for IV_INO_LBLK_32); info = empty.
    pub const INODE_HASH_KEY: u8 = 7;
}

/// The 8-byte prefix fscrypt adds to every HKDF info string (note the NUL).
const FSCRYPT_HKDF_PREFIX: &[u8; 8] = b"fscrypt\0";

/// fscrypt v2 HKDF-SHA512, matching Linux `fscrypt_hkdf_expand` exactly.
///
/// Kernel algorithm:
/// - Extract: `PRK = HMAC-SHA512(key = 64 zero bytes, data = master)`.
/// - Expand:  `T(i) = HMAC-SHA512(PRK, T(i-1) || "fscrypt\0" || context || info || i)`.
///
/// RustCrypto's `Hkdf::<Sha512>::new(Some(&[0u8;64]), master)` performs the same
/// Extract (its salt is the HMAC key), so we only need to build the info string
/// as `"fscrypt\0" || context || caller_info` and call `expand`.
fn fscrypt_hkdf(
    master: &[u8],
    context: u8,
    caller_info: &[u8],
    out: &mut [u8],
) -> Result<(), FsError> {
    if master.len() != MASTER_KEY_LEN {
        return Err(FsError::LengthMismatch {
            what: "fscrypt master key",
            expected: MASTER_KEY_LEN as u64,
            got: master.len() as u64,
        });
    }
    let mut info = Vec::with_capacity(FSCRYPT_HKDF_PREFIX.len() + 1 + caller_info.len());
    info.extend_from_slice(FSCRYPT_HKDF_PREFIX);
    info.push(context);
    info.extend_from_slice(caller_info);
    let hk = Hkdf::<Sha512>::new(Some(&[0u8; 64]), master);
    hk.expand(&info, out)
        .map_err(|_| FsError::InvalidInput("HKDF expand failed".into()))
}

/// Derive the 16-byte fscrypt key identifier for a raw master key
/// (`context = 1`, empty info). Matches the on-disk policy identifier used by
/// v2 encryption policies — a strong check that a recovered key is correct.
pub fn key_identifier(master: &[u8]) -> Result<[u8; 16], FsError> {
    let mut out = [0u8; 16];
    fscrypt_hkdf(master, context::KEY_IDENTIFIER, &[], &mut out)?;
    Ok(out)
}

// fscrypt v2 per-file key derivation (`context = 2`, info = 16-byte nonce).
// The HKDF output length is chosen by the *inode's encryption mode*, per the
// Linux kernel `fs/crypto/keysetup.c` (`fscrypt_setup_v2_file_key`):
// - regular file -> contents mode AES-256-XTS -> 64-byte derived key
// - directory / symlink -> filenames mode AES-256-CTS -> 32-byte derived key
// Both use the same HKDF context (2) and the same 16-byte nonce; only the
// output length differs. The two helpers below make that distinction explicit
// and avoid the old bug of reusing one 32-byte key for both purposes.

/// Derive the 64-byte per-file key for file *contents* (AES-256-XTS).
pub fn derive_contents_key(
    master: &[u8],
    nonce: &[u8; 16],
) -> Result<[u8; CONTENTS_KEY_LEN], FsError> {
    let mut out = [0u8; CONTENTS_KEY_LEN];
    fscrypt_hkdf(master, context::PER_FILE_ENC_KEY, nonce, &mut out)?;
    Ok(out)
}

/// Derive the 32-byte per-file key for *filenames* (AES-256-CTS).
pub fn derive_filename_key(
    master: &[u8],
    nonce: &[u8; 16],
) -> Result<[u8; PER_FILE_KEY_LEN], FsError> {
    let mut out = [0u8; PER_FILE_KEY_LEN];
    fscrypt_hkdf(master, context::PER_FILE_ENC_KEY, nonce, &mut out)?;
    Ok(out)
}

/// Backward-compatible alias for [`derive_filename_key`].
///
/// Kept because the original (incorrect) implementation produced a 32-byte key
/// under this name; callers that only decrypt filenames still get the right key.
pub fn derive_per_file_key_v2(
    master: &[u8],
    nonce: &[u8; 16],
) -> Result<[u8; PER_FILE_KEY_LEN], FsError> {
    derive_filename_key(master, nonce)
}

// ---- Per-mode keys for IV_INO_LBLK_64 / IV_INO_LBLK_32 / DIRECT_KEY -------
//
// Linux `fs/crypto/keysetup.c::setup_per_mode_enc_key()`: these policies do
// NOT derive a per-file key (context 2). Instead they derive ONE key per
// (master key, mode, [fs UUID]) and vary only the IV per file. The old code
// incorrectly reused the per-file key for IV_INO_LBLK_64.
//
// info = mode_num(1) || fs_uuid(16)  when include_fs_uuid = true
// info = mode_num(1)                 when include_fs_uuid = false (DIRECT_KEY)

/// Derive a per-mode encryption key (kernel `setup_per_mode_enc_key`).
///
/// - `context`: `DIRECT_KEY`(3) / `IV_INO_LBLK_64_KEY`(4) /
///   `IV_INO_LBLK_32_KEY`(6).
/// - `mode_num`: `MODE_AES_256_XTS`(1) for contents, `MODE_AES_256_CTS`(4)
///   for filenames (index in kernel `fscrypt_modes[]`).
/// - `fs_uuid`: the 16-byte ext4 `s_uuid`. Ignored when `include_fs_uuid`
///   is false. We REQUIRE it explicitly for the true variants so a missing
///   UUID is a hard error rather than a silently wrong key.
/// - `out_len`: mode key size (64 for XTS contents, 32 for CTS filenames).
pub fn derive_mode_key(
    master: &[u8],
    context: u8,
    mode_num: u8,
    fs_uuid: &[u8; 16],
    include_fs_uuid: bool,
    out_len: usize,
) -> Result<Vec<u8>, FsError> {
    if out_len == 0 || out_len > CONTENTS_KEY_LEN {
        return Err(FsError::InvalidInput(format!(
            "invalid per-mode key length {out_len}"
        )));
    }
    let mut info = Vec::with_capacity(17);
    info.push(mode_num);
    if include_fs_uuid {
        info.extend_from_slice(fs_uuid);
    }
    let mut out = vec![0u8; out_len];
    fscrypt_hkdf(master, context, &info, &mut out)?;
    Ok(out)
}

/// Derive the inode-number hash key for IV_INO_LBLK_32
/// (kernel `HKDF_CONTEXT_INODE_HASH_KEY` = 7, empty info, 16-byte output).
pub fn derive_inode_hash_key(master: &[u8]) -> Result<[u8; 16], FsError> {
    let mut out = [0u8; 16];
    fscrypt_hkdf(master, context::INODE_HASH_KEY, &[], &mut out)?;
    Ok(out)
}

/// Hash an inode number exactly like kernel `fscrypt_hash_inode_number()`:
/// `(u32) siphash_1u64(ino, &mk_ino_hash_key)`.
///
/// The kernel stores the 16-byte HKDF output as `siphash_key_t { u64 key[2] }`
/// after `le64_to_cpus()`, i.e. two little-endian u64s. `siphasher`'s
/// `SipHasher24::new_with_key(&[u8;16])` applies the same little-endian
/// interpretation, and `siphash_1u64(v)` hashes the LE bytes of `v`.
pub fn hash_inode_number(key: &[u8; 16], ino: u64) -> u32 {
    use siphasher::sip::SipHasher24;
    use std::hash::Hasher as _;
    let mut h = SipHasher24::new_with_key(key);
    h.write(&ino.to_le_bytes());
    h.finish() as u32
}
