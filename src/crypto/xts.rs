//! AES-256-XTS primitive (IEEE 1619 / NIST SP 800-38E) for offline Android
//! userdata decryption.
//!
//! Android uses XTS in exactly two places relevant to `fs_shell userdata`:
//! - `dm-default-key` metadata encryption: the whole block device is XTS
//!   encrypted; the 64-byte key lives in `/metadata/vold/metadata_encryption/key/`.
//! - fscrypt v2 file contents: each file's data is XTS encrypted with a
//!   per-file key derived from a CE/DE master key.
//!
//! The XTS mode itself is provided by the `xts-mode` crate (cipher 0.5 stack),
//! which is the maintained RustCrypto implementation. This module is a thin
//! adapter: it fixes the AES-256 double-key layout, the little-endian sector
//! tweak, the absolute-defense guards, and the two sector helpers used by the
//! higher layers.
//!
//! Absolute Defense: key must be 64 bytes (two AES-256 keys), tweak 16 bytes,
//! data must be non-empty, 16-byte aligned and capped at [`MAX_SECTOR_BYTES`].
//! No allocation and no I/O in the hot path - buffers are decrypted in place.
//!
//! Dependency direction: `aes`, `xts-mode` and `fskit::error`. No device / TEE
//! / Session access.

#![allow(dead_code)]

use aes::Aes256;
use aes::cipher::{Array, KeyInit, consts::U64};
use xts_mode::{Xts128, get_tweak_default};

use crate::fskit::error::FsError;

/// AES-256-XTS key size: two independent 32-byte AES keys.
pub const XTS_KEY_LEN: usize = 64;
/// XTS tweak / AES block size.
pub const TWEAK_LEN: usize = 16;
const BLOCK: usize = 16;
/// Largest buffer accepted in one call (covers 4K/8K/16K sectors with margin).
pub const MAX_SECTOR_BYTES: u64 = 64 * 1024;

fn validate(key: &[u8], tweak: &[u8], data: &mut [u8]) -> Result<(), FsError> {
    if key.len() != XTS_KEY_LEN {
        return Err(FsError::InvalidInput(format!(
            "XTS key must be {XTS_KEY_LEN} bytes, got {}",
            key.len()
        )));
    }
    if tweak.len() != TWEAK_LEN {
        return Err(FsError::InvalidInput(format!(
            "XTS tweak must be {TWEAK_LEN} bytes, got {}",
            tweak.len()
        )));
    }
    if data.is_empty() || !data.len().is_multiple_of(BLOCK) || data.len() as u64 > MAX_SECTOR_BYTES
    {
        return Err(FsError::InvalidInput(format!(
            "XTS data must be a non-zero {BLOCK}-byte multiple <= {MAX_SECTOR_BYTES}, got {}",
            data.len()
        )));
    }
    Ok(())
}

/// Build the `Xts128<Aes256>` cipher from a 64-byte double key.
///
/// Layout: `key[0..32]` is the data key, `key[32..64]` the tweak key — the same
/// convention used by dm-crypt and fscrypt, and by the original in-house XTS.
fn make_cipher(key: &[u8]) -> Xts128<Aes256> {
    let key_arr: Array<u8, U64> = Array(key.try_into().expect("XTS key length validated"));
    let (k1, k2) = key_arr.split::<aes::cipher::consts::U32>();
    Xts128::<Aes256>::new(Aes256::new(&k1), Aes256::new(&k2))
}

/// Decrypt `data` in place with AES-256-XTS.
///
/// `key` is 64 bytes: `key[0..32]` is the data key, `key[32..64]` the tweak key.
/// `tweak` is the 16-byte initial tweak; for dm-crypt / fscrypt this is the
/// little-endian sector (or logical block) number padded to 16 bytes.
pub fn decrypt_xts(key: &[u8], tweak: &[u8], data: &mut [u8]) -> Result<(), FsError> {
    validate(key, tweak, data)?;
    let cipher = make_cipher(key);
    let tweak_arr: Array<u8, aes::cipher::consts::U16> =
        Array(tweak.try_into().expect("XTS tweak length validated"));
    cipher.decrypt_sector(data, tweak_arr);
    Ok(())
}

/// Encrypt `data` in place with AES-256-XTS (symmetric counterpart, used to
/// build synthetic encrypted fixtures for the simulator and tests).
pub fn encrypt_xts(key: &[u8], tweak: &[u8], data: &mut [u8]) -> Result<(), FsError> {
    validate(key, tweak, data)?;
    let cipher = make_cipher(key);
    let tweak_arr: Array<u8, aes::cipher::consts::U16> =
        Array(tweak.try_into().expect("XTS tweak length validated"));
    cipher.encrypt_sector(data, tweak_arr);
    Ok(())
}

/// Convenience: decrypt one sector with a little-endian sector number as tweak.
pub fn decrypt_sector(key: &[u8], sector: u64, data: &mut [u8]) -> Result<(), FsError> {
    let tweak = get_tweak_default(sector as u128);
    decrypt_xts(key, tweak.as_slice(), data)
}

/// Convenience: encrypt one sector with a little-endian sector number as tweak.
pub fn encrypt_sector(key: &[u8], sector: u64, data: &mut [u8]) -> Result<(), FsError> {
    let tweak = get_tweak_default(sector as u128);
    encrypt_xts(key, tweak.as_slice(), data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| {
                let h = |c: u8| match c {
                    b'0'..=b'9' => c - b'0',
                    b'a'..=b'f' => c - b'a' + 10,
                    _ => panic!("bad hex digit"),
                };
                (h(p[0]) << 4) | h(p[1])
            })
            .collect()
    }

    fn sector_tweak(sector: u64) -> [u8; 16] {
        let mut t = [0u8; 16];
        t[..8].copy_from_slice(&sector.to_le_bytes());
        t
    }

    // The following ciphertexts were produced by Python `cryptography`
    // (AES-256-XTS, NIST SP 800-38E) - an independent oracle. They are kept as
    // a regression check that xts-mode matches the previous in-house primitive.
    #[test]
    fn decrypt_matches_oracle_sector_zero() {
        let key: Vec<u8> = (0..64u8).collect();
        let mut ct = unhex("dc8c665b97cbc0246d4f1639a9678a3e2a2dcf4a3fbf1342ebbb771234f1a1c3");
        decrypt_xts(&key, &sector_tweak(0), &mut ct).unwrap();
        assert_eq!(
            ct,
            unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        );
    }

    #[test]
    fn decrypt_matches_oracle_sector_one() {
        let key: Vec<u8> = (0..64u8).collect();
        let mut ct = unhex(
            "1174d583ea8c9aaedb845e67cedaef71cd6e6b4b5fc980b84992533f606a69a36b0b587b93866ba1e0550aa952baac7a",
        );
        decrypt_xts(&key, &sector_tweak(1), &mut ct).unwrap();
        assert_eq!(ct, vec![0xA5u8; 48]);
    }

    #[test]
    fn decrypt_matches_oracle_four_blocks() {
        let mut key = vec![0x11u8; 32];
        key.extend_from_slice(&[0x22u8; 32]);
        let mut ct = unhex(
            "ba055e756e71175141ad5d17d89df4c4513c553b4dc38a483f23140c32de50d50d51d2a075c7f43b0f3137093b5fc8164faa416a4aec60997e8f1d0a1a1f41f8",
        );
        decrypt_xts(&key, &sector_tweak(0x1234), &mut ct).unwrap();
        let expected: Vec<u8> = (0..64u8).collect();
        assert_eq!(ct, expected);
    }

    #[test]
    fn encrypt_matches_oracle() {
        let key: Vec<u8> = (0..64u8).collect();
        let mut pt = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        encrypt_xts(&key, &sector_tweak(0), &mut pt).unwrap();
        assert_eq!(
            pt,
            unhex("dc8c665b97cbc0246d4f1639a9678a3e2a2dcf4a3fbf1342ebbb771234f1a1c3")
        );
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let key: Vec<u8> = (0..64u8).collect();
        let pt: Vec<u8> = (0..80u8).map(|i| i.wrapping_mul(7)).collect();
        let mut buf = pt.clone();
        encrypt_sector(&key, 9, &mut buf).unwrap();
        assert_ne!(buf, pt);
        decrypt_sector(&key, 9, &mut buf).unwrap();
        assert_eq!(buf, pt);
    }

    #[test]
    fn absolute_defense_rejects_bad_inputs() {
        let key = vec![0u8; 64];
        let tweak = [0u8; 16];
        let mut data = [0u8; 16];
        assert!(decrypt_xts(&key[..32], &tweak, &mut data).is_err());
        assert!(decrypt_xts(&key, &tweak[..8], &mut data).is_err());
        assert!(decrypt_xts(&key, &tweak, &mut []).is_err());
        assert!(decrypt_xts(&key, &tweak, &mut [0u8; 17]).is_err());
        let mut huge = vec![0u8; MAX_SECTOR_BYTES as usize + 16];
        assert!(decrypt_xts(&key, &tweak, &mut huge).is_err());
    }
}
