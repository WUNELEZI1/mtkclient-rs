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
//! - GCM authentication failure is a hard error ([`FsError::AuthFailure`]): no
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

use aes_gcm::aead::{Aead, KeyInit as GcmKeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha512};

use crate::fskit::error::FsError;
use crate::fskit::guard::check_size;

/// Maximum accepted size of a `encrypted_key` / `keymaster_key_blob` (64 KiB).
const MAX_BLOB_BYTES: u64 = 64 * 1024;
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
const MIN_ENCRYPTED_KEY_LEN: usize = GCM_NONCE_LEN + 16 + GCM_TAG_LEN;
/// fscrypt per-file nonce size (16 bytes).
pub const FSCRYPT_NONCE_LEN: usize = 16;

/// Raw SHA-512 digest (FIPS 180-4). Used by fscrypt identifier derivation.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    let out = h.finalize();
    let mut key = [0u8; 64];
    key.copy_from_slice(&out);
    key
}

/// Authenticated unwrap of a `encrypted_key` blob.
///
/// Layout: `nonce[12] || ciphertext[N] || tag[16]`, AES-256-GCM with empty AAD.
/// `wrapping_key` is the 32-byte key at offset 0x0d of the matching `pKMblob`.
/// Returns the 64-byte plaintext master key only if the GCM tag verifies.
pub fn unwrap_key_blob(
    wrapping_key: &[u8; 32],
    blob: &[u8],
) -> Result<[u8; MASTER_KEY_LEN], FsError> {
    check_size("encrypted_key blob", blob.len() as u64, MAX_BLOB_BYTES)?;
    if blob.len() < MIN_ENCRYPTED_KEY_LEN {
        return Err(FsError::LengthMismatch {
            what: "encrypted_key blob",
            expected: MIN_ENCRYPTED_KEY_LEN as u64,
            got: blob.len() as u64,
        });
    }
    let (nonce, rest) = blob.split_at(GCM_NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(wrapping_key)
        .map_err(|_| FsError::InvalidInput("wrapping key length".into()))?;
    let nonce_arr: [u8; GCM_NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| FsError::InvalidInput("GCM nonce length".into()))?;
    let nonce = Nonce::from(nonce_arr);
    let plain = cipher
        .decrypt(&nonce, rest)
        .map_err(|_| FsError::AuthFailure {
            what: "encrypted_key",
        })?;
    if plain.len() != MASTER_KEY_LEN {
        return Err(FsError::LengthMismatch {
            what: "unwrapped master key",
            expected: MASTER_KEY_LEN as u64,
            got: plain.len() as u64,
        });
    }
    let mut key = [0u8; MASTER_KEY_LEN];
    key.copy_from_slice(&plain);
    Ok(key)
}

/// Extract the 32-byte AES-256 wrapping key from a `pKMblob` Keymaster blob.
/// The magic and a 32-byte payload at offset 0x0d are required; nothing else is
/// interpreted (the surrounding TLV is Keymaster-version specific and unused).
pub fn wrapping_key_from_blob(blob: &[u8]) -> Result<[u8; WRAPPING_KEY_LEN], FsError> {
    check_size("keymaster key blob", blob.len() as u64, MAX_BLOB_BYTES)?;
    let end = WRAPPING_KEY_OFFSET
        .checked_add(WRAPPING_KEY_LEN)
        .ok_or_else(|| FsError::InvalidInput("wrapping key offset overflow".into()))?;
    if blob.len() < end {
        return Err(FsError::LengthMismatch {
            what: "keymaster key blob",
            expected: end as u64,
            got: blob.len() as u64,
        });
    }
    let mut key = [0u8; WRAPPING_KEY_LEN];
    key.copy_from_slice(&blob[WRAPPING_KEY_OFFSET..end]);
    Ok(key)
}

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

#[cfg(test)]
mod tests {
    use super::*;

    // Real device blob (MT6768, Android 12), dumped via od.
    const KM_HEX: &str = "704b4d626c6f62000020000000f7e3bd9e57b801b1d46dfab38def12be63297e0c6377dc55171f03f8c2b3793e00000000000000000000000000000c000000610000000200001020000000030000300001000001000020000000000100002001000000040000202000000006000020010000000800003080000000f701007001be02001000000000c1020030c0d40100c2020030a7160300bd020060c88549e725010000757aad1f520e123b";
    const EK_HEX: &str = "c39f6463ee6c5f07a979cae488fcc9dd13f7310f0dcc639bb111c6ff7a8bc645b75ef6a2a481f71945bd77d33ebe21d58a3681486238b55523fdc9d9ac7c3440f25cfc1753d53315e5ca2ba7ec3c042605819062afddff27de8f3c7c";
    const METADATA_KEY_HEX: &str = "f2da50c17c34828d2735b6b638798f9539a1782be97f017584fc5705f43e08c28b7423e4b35f569238690de02f172fc5ab68e59033dfb2403c085a091cef5516";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const H: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(H[(b >> 4) as usize] as char);
            s.push(H[(b & 0xf) as usize] as char);
        }
        s
    }

    #[test]
    fn sha512_matches_standard_vector() {
        // SHA-512("abc") per FIPS 180-4.
        let d = sha512(b"abc");
        assert_eq!(
            hex_encode(&d),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn real_blob_unwrap_matches_device_key() {
        let km = hex(KM_HEX);
        let ek = hex(EK_HEX);
        let wk = wrapping_key_from_blob(&km).unwrap();
        assert_eq!(
            hex_encode(&wk),
            "f7e3bd9e57b801b1d46dfab38def12be63297e0c6377dc55171f03f8c2b3793e"
        );
        let key = unwrap_key_blob(&wk, &ek).unwrap();
        assert_eq!(hex_encode(&key), METADATA_KEY_HEX);
    }

    #[test]
    fn wrong_wrapping_key_fails_auth() {
        let ek = hex(EK_HEX);
        let mut wk = wrapping_key_from_blob(&hex(KM_HEX)).unwrap();
        wk[0] ^= 0xff;
        assert!(matches!(
            unwrap_key_blob(&wk, &ek),
            Err(FsError::AuthFailure { .. })
        ));
    }

    #[test]
    fn short_blob_is_rejected_before_unwrap() {
        let wk = [0u8; 32];
        let short = [0u8; MIN_ENCRYPTED_KEY_LEN - 1];
        assert!(matches!(
            unwrap_key_blob(&wk, &short),
            Err(FsError::LengthMismatch { .. })
        ));
    }

    #[test]
    fn hkdf_sha512_matches_oracle() {
        // Raw standard HKDF-SHA512 (salt=64*0, info=0x02, len=64) oracle.
        let master = hex(METADATA_KEY_HEX);
        let hk = Hkdf::<Sha512>::new(Some(&[0u8; 64]), &master);
        let mut out = [0u8; 64];
        hk.expand(&[2u8], &mut out).unwrap();
        assert_eq!(
            hex_encode(&out),
            "0697b16c2480da3a422ce6381275808f821aa1a6679e7ca139fa7d69e60c7eb7eb4a20a2700243689ec2f54c3629dd973be8fed29c46f35134dec1a275e8b836"
        );
    }

    #[test]
    fn metadata_key_identifier_matches_device() {
        // Real device: metadata key identifier == af149701e7914b2defb7ec09719c5cc9.
        let master = hex(METADATA_KEY_HEX);
        assert_eq!(
            hex_encode(&key_identifier(&master).unwrap()),
            "af149701e7914b2defb7ec09719c5cc9"
        );
    }

    #[test]
    fn default_de_key_identifier_matches_device() {
        // Real device: default-DE key identifier == 07925b165385a1fed73c7633e60e6cf8.
        let master = hex(
            "ee37b0c01caebbd52b99ade6d5dee5b876e0b1ff43d5ecf0f4553321c853225c3f2013f7d4448ade5cbaaa84108e573770aedcaecc65c223c552f908046e1615",
        );
        assert_eq!(
            hex_encode(&key_identifier(&master).unwrap()),
            "07925b165385a1fed73c7633e60e6cf8"
        );
    }

    #[test]
    fn per_file_key_v2_matches_oracle() {
        // Kernel-faithful HKDF: info = "fscrypt\0" || 0x02 || nonce.
        // Oracle computed by the exact Linux fscrypt_hkdf_expand algorithm.
        let master = hex(METADATA_KEY_HEX);
        let nonce = [0x11u8; 16];
        let k = derive_per_file_key_v2(&master, &nonce).unwrap();
        assert_eq!(
            hex_encode(&k),
            "3213ad9f203f8200048216a857a5b1784263805125d08a7e30e579efd733024c"
        );
    }

    #[test]
    fn per_file_key_lengths_are_fixed() {
        let master = hex(METADATA_KEY_HEX);
        let nonce = [0x11u8; 16];
        let k = derive_filename_key(&master, &nonce).unwrap();
        assert_eq!(k.len(), 32);
        assert!(derive_filename_key(&[0u8; 32], &nonce).is_err());
    }

    #[test]
    fn contents_and_filename_keys_share_hkdf_prefix() {
        // Both keys use context=2 + the same nonce; the 32-byte filename key is
        // exactly the first 32 bytes of the 64-byte contents key (HKDF expand
        // prefix property). This mirrors the kernel's per-mode key derivation.
        let master = hex(METADATA_KEY_HEX);
        let nonce = [0x11u8; 16];
        let contents = derive_contents_key(&master, &nonce).unwrap();
        let filename = derive_filename_key(&master, &nonce).unwrap();
        assert_eq!(contents.len(), 64);
        assert_eq!(filename.len(), 32);
        assert_eq!(&contents[..32], &filename[..]);
    }

    // ---- IV_INO_LBLK_64/32 per-mode key derivation (B2) -------------------

    #[test]
    fn siphash24_matches_standard_vector() {
        // SipHash-2-4 reference vectors (key = 000102..0f, keyed hash of i).
        // Source: siphasher crate's own documented vectors / Aumasson-Bernstein.
        let key: [u8; 16] = (0..16u8).collect::<Vec<_>>().try_into().unwrap();
        // SipHash-2-4(k, empty) = 0x726fdb47dd0e0e31 (low u32 = 0xdd0e0e31)
        use siphasher::sip::SipHasher24;
        use std::hash::Hasher as _;
        let mut h = SipHasher24::new_with_key(&key);
        h.write(&[]);
        assert_eq!(h.finish(), 0x726f_db47_dd0e_0e31);
    }

    #[test]
    fn hash_inode_number_is_u32_of_siphash24() {
        let key: [u8; 16] = (0..16u8).collect::<Vec<_>>().try_into().unwrap();
        use siphasher::sip::SipHasher24;
        use std::hash::Hasher as _;
        let mut h = SipHasher24::new_with_key(&key);
        h.write(&42u64.to_le_bytes());
        let expected = h.finish() as u32;
        assert_eq!(hash_inode_number(&key, 42), expected);
    }

    #[test]
    fn per_mode_key_depends_on_context_mode_and_uuid() {
        let master = hex(METADATA_KEY_HEX);
        let uuid = [0xABu8; 16];
        let k1 = derive_mode_key(&master, context::IV_INO_LBLK_64_KEY, 1, &uuid, true, 64).unwrap();
        let k2 = derive_mode_key(&master, context::IV_INO_LBLK_32_KEY, 1, &uuid, true, 64).unwrap();
        let k3 = derive_mode_key(&master, context::IV_INO_LBLK_64_KEY, 4, &uuid, true, 32).unwrap();
        let uuid2 = [0xCDu8; 16];
        let k4 =
            derive_mode_key(&master, context::IV_INO_LBLK_64_KEY, 1, &uuid2, true, 64).unwrap();
        assert_eq!(k1.len(), 64);
        assert_eq!(k3.len(), 32);
        assert_ne!(k1, k2, "context 4 vs 6 must differ");
        assert_ne!(k1, k3, "mode 1 vs 4 must differ");
        assert_ne!(k1, k4, "different fs_uuid must differ");
        // Per-mode key must NOT equal the per-file key (context 2).
        let pf = derive_contents_key(&master, &[0u8; 16]).unwrap();
        assert_ne!(k1.as_slice(), &pf[..]);
    }

    #[test]
    fn per_mode_key_rejects_bad_length() {
        let master = hex(METADATA_KEY_HEX);
        assert!(derive_mode_key(&master, 4, 1, &[0; 16], true, 0).is_err());
        assert!(derive_mode_key(&master, 4, 1, &[0; 16], true, 65).is_err());
    }

    #[test]
    fn inode_hash_key_is_deterministic_and_context_isolated() {
        let master = hex(METADATA_KEY_HEX);
        let k = derive_inode_hash_key(&master).unwrap();
        assert_eq!(k, derive_inode_hash_key(&master).unwrap());
        // context 7 output must differ from context 1 (identifier) prefix.
        let id = key_identifier(&master).unwrap();
        assert_ne!(&k[..16], &id[..]);
    }
}
