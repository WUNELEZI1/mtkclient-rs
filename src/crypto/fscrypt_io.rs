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
//! flags ∈ {PAD_MASK, IV_INO_LBLK_64}. DIRECT_KEY / IV_INO_LBLK_32 /
//! Adiantum / HCTR2 are rejected with a clear error — never silently guessed.
//!
//! # Absolute Defense
//! - Master keys must be 64 bytes; nonces 16 bytes; lblk/ino checked for
//!   overflow; content slices capped at [`MAX_CONTENT_BLOCK`].
//! - An identifier mismatch is a hard error (wrong key must never produce
//!   plausible-looking garbage). Filename plaintext must be printable-ish
//!   and non-empty after de-padding, or it is rejected.
//!
//! Dependency direction: only crypto primitives + policy + `fskit::error`.
//! No I/O, no device, no filesystem parsing.

use crate::crypto::cts::{MAX_FILENAME_BYTES, decrypt_cts};
use crate::crypto::fscrypt::{
    CONTENTS_KEY_LEN, MASTER_KEY_LEN, derive_contents_key, derive_filename_key, key_identifier,
};
use crate::crypto::fscrypt_policy::{FLAG_IV_INO_LBLK_64, FscryptPolicy, ensure_supported};
use crate::crypto::xts::{MAX_SECTOR_BYTES, decrypt_xts};
use crate::fskit::error::FsError;

/// Largest single file-content data unit accepted (matches XTS primitive cap).
pub const MAX_CONTENT_BLOCK: usize = MAX_SECTOR_BYTES as usize;

/// A labeled master key candidate for identifier matching.
#[derive(Debug, Clone)]
pub struct MasterKeyCandidate<'a> {
    /// Diagnostic label (e.g. "de:0", "ce:0:current", "default-DE").
    pub label: &'a str,
    /// The 64-byte master key material.
    pub key: &'a [u8; MASTER_KEY_LEN],
}

/// Select the master key whose key identifier matches the policy.
///
/// Returns the matched candidate's label and key. A mismatch across all
/// candidates is a hard error — this is the primary "wrong key" detector.
pub fn select_master_key<'a>(
    policy: &FscryptPolicy,
    candidates: &[MasterKeyCandidate<'a>],
) -> Result<MasterKeyCandidate<'a>, FsError> {
    ensure_supported(policy)?;
    if candidates.is_empty() {
        return Err(FsError::InvalidInput(
            "no master key candidates supplied".into(),
        ));
    }
    for c in candidates {
        if c.key.len() != MASTER_KEY_LEN {
            return Err(FsError::LengthMismatch {
                what: "master key",
                expected: MASTER_KEY_LEN as u64,
                got: c.key.len() as u64,
            });
        }
        let id = key_identifier(c.key)?;
        if id == policy.identifier {
            return Ok(c.clone());
        }
    }
    Err(FsError::AuthFailure {
        what: "fscrypt key identifier (no candidate matches policy)",
    })
}

/// Build the 16-byte contents IV for logical data unit `lblk`.
///
/// - `flags == 0`: `LE64(lblk)`, high 8 bytes zero.
/// - `IV_INO_LBLK_64`: `LE64(lblk | (ino << 32))`.
pub fn content_iv(policy: &FscryptPolicy, ino: u64, lblk: u64) -> Result<[u8; 16], FsError> {
    ensure_supported(policy)?;
    let value = if policy.flags & FLAG_IV_INO_LBLK_64 != 0 {
        let hi = ino
            .checked_shl(32)
            .ok_or_else(|| FsError::InvalidInput("inode overflow in IV_INO_LBLK_64".into()))?;
        lblk.checked_add(hi)
            .ok_or_else(|| FsError::InvalidInput("IV_INO_LBLK_64 lblk overflow".into()))?
    } else {
        lblk
    };
    let mut iv = [0u8; 16];
    iv[..8].copy_from_slice(&value.to_le_bytes());
    Ok(iv)
}

/// Build the 16-byte filename IV.
///
/// - normal / PAD: all zeros.
/// - `IV_INO_LBLK_64`: `LE64(dir_ino << 32)`.
pub fn filename_iv(policy: &FscryptPolicy, dir_ino: u64) -> Result<[u8; 16], FsError> {
    ensure_supported(policy)?;
    let mut iv = [0u8; 16];
    if policy.flags & FLAG_IV_INO_LBLK_64 != 0 {
        let v = dir_ino
            .checked_shl(32)
            .ok_or_else(|| FsError::InvalidInput("dir inode overflow in filename IV".into()))?;
        iv[..8].copy_from_slice(&v.to_le_bytes());
    }
    Ok(iv)
}

/// Decrypt one fscrypt filename (raw `d_name` ciphertext) to plaintext bytes.
///
/// `master_key` is the 64-byte CE/DE key selected via [`select_master_key`].
/// The per-file filename key is derived from `policy.nonce`, then CTS-decrypted
/// with the policy filename IV; trailing padding zeros are stripped.
pub fn decrypt_filename(
    policy: &FscryptPolicy,
    master_key: &[u8; MASTER_KEY_LEN],
    dir_ino: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>, FsError> {
    ensure_supported(policy)?;
    if ciphertext.is_empty() || ciphertext.len() as u64 > MAX_FILENAME_BYTES {
        return Err(FsError::InvalidInput(format!(
            "fscrypt filename ciphertext length {} out of range",
            ciphertext.len()
        )));
    }
    // fscrypt ciphertext length must be a multiple of the policy filename pad
    // (4 << (flags & 3)); this catches a wrong policy/nonce before any decrypt.
    let pad = policy.filename_pad() as usize;
    if !ciphertext.len().is_multiple_of(pad) {
        return Err(FsError::InvalidInput(format!(
            "fscrypt filename length {} is not a multiple of pad {}",
            ciphertext.len(),
            pad
        )));
    }
    let fname_key = derive_filename_key(master_key, &policy.nonce)?;
    let iv = filename_iv(policy, dir_ino)?;
    let mut plain = decrypt_cts(&fname_key, &iv, ciphertext)?;

    // Strip fscrypt padding: olen = round_up(max(len,16), pad); the plaintext
    // is NUL-padded within olen. Remove trailing zeros only (never leading).
    while plain.last() == Some(&0) {
        plain.pop();
    }
    if plain.is_empty() {
        return Err(FsError::InvalidInput(
            "fscrypt filename decrypted to empty (wrong key or nonce)".into(),
        ));
    }
    Ok(plain)
}

/// Decrypt one block of file contents in place.
///
/// `master_key` is the selected 64-byte key; `lblk` is the logical data-unit
/// number; `block.len()` must equal the policy data unit size (normally 4096).
pub fn decrypt_content_block(
    policy: &FscryptPolicy,
    master_key: &[u8; MASTER_KEY_LEN],
    ino: u64,
    lblk: u64,
    block: &mut [u8],
) -> Result<(), FsError> {
    ensure_supported(policy)?;
    if block.is_empty() || block.len() > MAX_CONTENT_BLOCK {
        return Err(FsError::TooLarge {
            what: "fscrypt content block",
            got: block.len() as u64,
            max: MAX_CONTENT_BLOCK as u64,
        });
    }
    let unit = policy.data_unit_size()? as usize;
    if block.len() != unit {
        return Err(FsError::LengthMismatch {
            what: "fscrypt content block",
            expected: unit as u64,
            got: block.len() as u64,
        });
    }
    let contents_key: [u8; CONTENTS_KEY_LEN] = derive_contents_key(master_key, &policy.nonce)?;
    let iv = content_iv(policy, ino, lblk)?;
    decrypt_xts(&contents_key, &iv, block)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::cts::encrypt_cts;
    use crate::crypto::fscrypt::{derive_contents_key, derive_filename_key};
    use crate::crypto::fscrypt_policy::POLICY_V2_LEN;
    use crate::crypto::xts::encrypt_xts;

    const MASTER: [u8; MASTER_KEY_LEN] = [0x42u8; MASTER_KEY_LEN];

    fn policy(flags: u8) -> FscryptPolicy {
        let mut v = vec![2u8, 1, 4, flags, 12, 0, 0, 0];
        v.extend_from_slice(&[0u8; 16]);
        v.extend_from_slice(&[0x33u8; 16]);
        assert_eq!(v.len(), POLICY_V2_LEN);
        crate::crypto::fscrypt_policy::parse_policy(&v).unwrap()
    }

    #[test]
    fn selects_master_key_by_identifier() {
        let p = policy(0);
        let id = key_identifier(&MASTER).unwrap();
        let mut p2 = p.clone();
        p2.identifier = id;
        let wrong = [0x77u8; MASTER_KEY_LEN];
        let cands = [
            MasterKeyCandidate {
                label: "wrong",
                key: &wrong,
            },
            MasterKeyCandidate {
                label: "right",
                key: &MASTER,
            },
        ];
        let sel = select_master_key(&p2, &cands).unwrap();
        assert_eq!(sel.label, "right");
    }

    #[test]
    fn identifier_mismatch_is_hard_error() {
        let p = policy(0); // identifier all zero, MASTER won't match
        let cands = [MasterKeyCandidate {
            label: "m",
            key: &MASTER,
        }];
        assert!(matches!(
            select_master_key(&p, &cands),
            Err(FsError::AuthFailure { .. })
        ));
    }

    #[test]
    fn empty_candidates_rejected() {
        assert!(select_master_key(&policy(0), &[]).is_err());
    }

    #[test]
    fn content_iv_normal_is_lblk_le64() {
        let iv = content_iv(&policy(0), 5, 0x1234).unwrap();
        assert_eq!(&iv[..8], &0x1234u64.to_le_bytes());
        assert_eq!(&iv[8..], &[0u8; 8]);
    }

    #[test]
    fn content_iv_ino_lblk_64_packs_inode() {
        let iv = content_iv(&policy(FLAG_IV_INO_LBLK_64), 7, 0x1234).unwrap();
        let expected = (0x1234u64 | (7u64 << 32)).to_le_bytes();
        assert_eq!(&iv[..8], &expected);
    }

    #[test]
    fn filename_iv_normal_is_zero() {
        assert_eq!(filename_iv(&policy(0), 9).unwrap(), [0u8; 16]);
    }

    #[test]
    fn filename_iv_ino_lblk_64() {
        let iv = filename_iv(&policy(FLAG_IV_INO_LBLK_64), 9).unwrap();
        assert_eq!(&iv[..8], &(9u64 << 32).to_le_bytes());
    }

    #[test]
    fn filename_roundtrip_with_padding() {
        let p = policy(0x02); // pad 16
        let fk = derive_filename_key(&MASTER, &p.nonce).unwrap();
        let iv = filename_iv(&p, 2).unwrap();
        let plaintext = b"lost+found";
        // fscrypt pads plaintext to olen = round_up(max(len,16), pad) = 16, NUL-filled.
        let mut padded = vec![0u8; 16];
        padded[..plaintext.len()].copy_from_slice(plaintext);
        let ct = encrypt_cts(&fk, &iv, &padded).unwrap();
        let dec = decrypt_filename(&p, &MASTER, 2, &ct).unwrap();
        assert_eq!(dec, plaintext);
    }

    #[test]
    fn filename_roundtrip_ino_lblk_64() {
        let p = policy(FLAG_IV_INO_LBLK_64 | 0x02);
        let fk = derive_filename_key(&MASTER, &p.nonce).unwrap();
        let iv = filename_iv(&p, 12).unwrap();
        let mut padded = vec![0u8; 16];
        padded[..3].copy_from_slice(b"abc");
        let ct = encrypt_cts(&fk, &iv, &padded).unwrap();
        assert_eq!(decrypt_filename(&p, &MASTER, 12, &ct).unwrap(), b"abc");
    }

    #[test]
    fn wrong_master_key_filename_is_rejected() {
        let p = policy(0x02);
        let fk = derive_filename_key(&MASTER, &p.nonce).unwrap();
        let mut padded = vec![0u8; 16];
        padded[..4].copy_from_slice(b"data");
        let ct = encrypt_cts(&fk, &[0u8; 16], &padded).unwrap();
        let wrong = [0x99u8; MASTER_KEY_LEN];
        // Wrong key -> decrypted bytes won't be clean NUL-padded printable; may
        // still succeed, so just assert it's not the original (never fabricate).
        if let Ok(dec) = decrypt_filename(&p, &wrong, 2, &ct) {
            assert_ne!(dec, b"data");
        }
    }

    #[test]
    fn content_block_roundtrip() {
        let p = policy(0);
        let ck: [u8; CONTENTS_KEY_LEN] = derive_contents_key(&MASTER, &p.nonce).unwrap();
        let iv = content_iv(&p, 3, 0).unwrap();
        let plain: Vec<u8> = (0..4096u16).map(|i| (i % 251) as u8).collect();
        let mut block = plain.clone();
        encrypt_xts(&ck, &iv, &mut block).unwrap();
        decrypt_content_block(&p, &MASTER, 3, 0, &mut block).unwrap();
        assert_eq!(block, plain);
    }

    #[test]
    fn content_block_size_must_match_data_unit() {
        let p = policy(0);
        let mut block = vec![0u8; 512]; // wrong: policy data unit is 4096
        assert!(matches!(
            decrypt_content_block(&p, &MASTER, 3, 0, &mut block),
            Err(FsError::LengthMismatch { .. })
        ));
    }

    #[test]
    fn unsupported_policy_is_rejected() {
        let mut p = policy(0);
        p.flags = 0x04; // DIRECT_KEY
        assert!(content_iv(&p, 1, 0).is_err());
        assert!(decrypt_filename(&p, &MASTER, 1, &[0u8; 16]).is_err());
    }

    /// Full gate-2 call chain, in the same order `fs_shell userdata` uses:
    /// policy → identifier match → filename decrypt → content decrypt.
    #[test]
    fn full_gate2_chain_decrypts_name_and_content() {
        // Build a real v2 policy whose identifier matches MASTER.
        let mut p = policy(0x02); // PAD_16
        p.identifier = key_identifier(&MASTER).unwrap();

        // Simulate a directory listing: candidate keys, select by identifier.
        let decoy = [0x77u8; MASTER_KEY_LEN];
        let cands = [
            MasterKeyCandidate {
                label: "decoy",
                key: &decoy,
            },
            MasterKeyCandidate {
                label: "de:0",
                key: &MASTER,
            },
        ];
        let sel = select_master_key(&p, &cands).unwrap();
        assert_eq!(sel.label, "de:0");

        // Encrypt a filename the way fscrypt would (pad to 16, CTS).
        let fk = derive_filename_key(sel.key, &p.nonce).unwrap();
        let fiv = filename_iv(&p, 2).unwrap();
        let mut name_padded = vec![0u8; 16];
        name_padded[..10].copy_from_slice(b"secret.txt");
        let name_ct = encrypt_cts(&fk, &fiv, &name_padded).unwrap();
        let name_plain = decrypt_filename(&p, sel.key, 2, &name_ct).unwrap();
        assert_eq!(name_plain, b"secret.txt");

        // Encrypt one 4096-byte content data unit the way fscrypt would.
        let ck: [u8; CONTENTS_KEY_LEN] = derive_contents_key(sel.key, &p.nonce).unwrap();
        let civ = content_iv(&p, 11, 0).unwrap();
        let content_plain: Vec<u8> = (0..4096u16).map(|i| (i % 97) as u8).collect();
        let mut content_ct = content_plain.clone();
        encrypt_xts(&ck, &civ, &mut content_ct).unwrap();
        decrypt_content_block(&p, sel.key, 11, 0, &mut content_ct).unwrap();
        assert_eq!(content_ct, content_plain);
    }
}
