//! AES-256-XTS primitive (IEEE 1619 / NIST SP 800-38E) for offline Android
//! userdata decryption.
//!
//! Android uses XTS in exactly two places relevant to `fs_shell userdata`:
//! - `dm-default-key` metadata encryption: the whole block device is XTS
//!   encrypted; the 64-byte key lives in `/metadata/vold/metadata_encryption/key/`.
//! - fscrypt v2 file contents: each file's data is XTS encrypted with a
//!   per-file key derived from a CE/DE master key.
//!
//! Implementing it here lets the whole chain be validated against published
//! test vectors before any key material or real device is available.
//!
//! Absolute Defense: key must be 64 bytes (two AES-256 keys), tweak 16 bytes,
//! data must be non-empty, 16-byte aligned and capped at [`MAX_SECTOR_BYTES`].
//! No allocation and no I/O in the hot path - buffers are decrypted in place.
//!
//! Dependency direction: only the `aes` crate and `fskit::error`. No device /
//! TEE / Session access.
//!
//! Status: staged rollout. The primitive is validated against an independent
//! oracle but is not yet wired into a command (that needs a key source). The
//! module-level allow is scoped here only and will be removed once consumed.

#![allow(dead_code)]

use aes::Aes256;
use aes::cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

use crate::fskit::error::FsError;

/// AES-256-XTS key size: two independent 32-byte AES keys.
pub const XTS_KEY_LEN: usize = 64;
/// XTS tweak / AES block size.
pub const TWEAK_LEN: usize = 16;
const BLOCK: usize = 16;
/// Largest buffer accepted in one call (covers 4K/8K/16K sectors with margin).
pub const MAX_SECTOR_BYTES: u64 = 64 * 1024;

/// Multiply the 128-bit tweak by `alpha` (the polynomial variable x) in
/// GF(2^128), IEEE 1619 little-endian bit order. This advances the tweak by
/// one block between XTS blocks.
fn mul_alpha(t: &mut [u8]) {
    let mut carry = false;
    for byte in t.iter_mut().take(TWEAK_LEN) {
        let next = (*byte >> 7) & 1 == 1;
        *byte = (*byte << 1) | (carry as u8);
        carry = next;
    }
    if carry {
        // x^128 + x^7 + x^2 + x + 1 -> low byte 0x87 in LE bit order.
        t[0] ^= 0x87;
    }
}

/// Build an AES block from a slice already validated to be 16 bytes.
fn block_from(slice: &[u8]) -> Block<Aes256> {
    let arr: [u8; BLOCK] = slice.try_into().expect("XTS block length validated");
    Block::<Aes256>::from(arr)
}

fn validate(key: &[u8], tweak: &[u8], data: &[u8]) -> Result<(), FsError> {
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
    if data.is_empty() || data.len() % BLOCK != 0 || data.len() as u64 > MAX_SECTOR_BYTES {
        return Err(FsError::InvalidInput(format!(
            "XTS data must be a non-zero {BLOCK}-byte multiple <= {MAX_SECTOR_BYTES}, got {}",
            data.len()
        )));
    }
    Ok(())
}

/// Decrypt `data` in place with AES-256-XTS.
///
/// `key` is 64 bytes: `key[0..32]` is the data key, `key[32..64]` the tweak key.
/// `tweak` is the 16-byte initial tweak; for dm-crypt / fscrypt this is the
/// little-endian sector (or logical block) number padded to 16 bytes.
pub fn decrypt_xts(key: &[u8], tweak: &[u8], data: &mut [u8]) -> Result<(), FsError> {
    validate(key, tweak, data)?;
    let data_cipher = Aes256::new_from_slice(&key[..32])
        .map_err(|_| FsError::InvalidInput("invalid XTS data key".into()))?;
    let tweak_cipher = Aes256::new_from_slice(&key[32..])
        .map_err(|_| FsError::InvalidInput("invalid XTS tweak key".into()))?;

    let mut t = block_from(tweak);
    tweak_cipher.encrypt_block(&mut t);

    for chunk in data.as_chunks_mut::<BLOCK>().0 {
        let mut block = block_from(chunk);
        for i in 0..BLOCK {
            block[i] ^= t[i];
        }
        data_cipher.decrypt_block(&mut block);
        for i in 0..BLOCK {
            chunk[i] = block[i] ^ t[i];
        }
        mul_alpha(t.as_mut_slice());
    }
    Ok(())
}

/// Encrypt `data` in place with AES-256-XTS (symmetric counterpart, used to
/// build synthetic encrypted fixtures for the simulator and tests).
pub fn encrypt_xts(key: &[u8], tweak: &[u8], data: &mut [u8]) -> Result<(), FsError> {
    validate(key, tweak, data)?;
    let data_cipher = Aes256::new_from_slice(&key[..32])
        .map_err(|_| FsError::InvalidInput("invalid XTS data key".into()))?;
    let tweak_cipher = Aes256::new_from_slice(&key[32..])
        .map_err(|_| FsError::InvalidInput("invalid XTS tweak key".into()))?;

    let mut t = block_from(tweak);
    tweak_cipher.encrypt_block(&mut t);

    for chunk in data.as_chunks_mut::<BLOCK>().0 {
        let mut block = block_from(chunk);
        for i in 0..BLOCK {
            block[i] ^= t[i];
        }
        data_cipher.encrypt_block(&mut block);
        for i in 0..BLOCK {
            chunk[i] = block[i] ^ t[i];
        }
        mul_alpha(t.as_mut_slice());
    }
    Ok(())
}

/// Convenience: decrypt one sector with a little-endian sector number as tweak.
pub fn decrypt_sector(key: &[u8], sector: u64, data: &mut [u8]) -> Result<(), FsError> {
    let mut tweak = [0u8; TWEAK_LEN];
    tweak[..8].copy_from_slice(&sector.to_le_bytes());
    decrypt_xts(key, &tweak, data)
}

/// Convenience: encrypt one sector with a little-endian sector number as tweak.
pub fn encrypt_sector(key: &[u8], sector: u64, data: &mut [u8]) -> Result<(), FsError> {
    let mut tweak = [0u8; TWEAK_LEN];
    tweak[..8].copy_from_slice(&sector.to_le_bytes());
    encrypt_xts(key, &tweak, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks_exact(2)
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
    // (AES-256-XTS, NIST SP 800-38E) - an independent oracle, not by this code.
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
