//! AES-256-CTS filename decryption for fscrypt v2 (kernel-faithful).
//!
//! fscrypt uses the `cts(cbc(aes))` template from the Linux kernel
//! (`crypto/cts.c`, derived from RFC 3962). This module adapts the `cts` crate
//! to the exact behaviour the kernel implements:
//!
//! - ciphertext longer than one block -> [`cts::CbcCs1`] (the crate's CS1
//!   matches the kernel's `cts_cbc_decrypt`, which does NOT swap the last two
//!   blocks; verified against openssl `CRYPTO_nistcts128`).
//! - ciphertext of exactly one block -> plain CBC, because the kernel's
//!   `crypto_cts_decrypt()` special-cases `nbytes == bsize` and calls the CBC
//!   child directly (`if (nbytes == bsize) return crypto_skcipher_decrypt(...)`).
//!
//! On the user's device the policy is v2 with `flags = 0x02` (PAD_16, no
//! DIRECT_KEY / IV_INO_LBLK_64), so filenames are zero-padded and the IV is
//! all zeros. The adapter fixes that zero IV and the AES-256 key size.
//!
//! # Absolute Defense
//! - Key must be 32 bytes; IV exactly 16 bytes; ct/pt length in 16..=512.
//! - The one-block case uses CBC (no stealing); the multi-block case uses CS1.
//! - Output buffers are bounded by the input length; no truncation.

// Staged rollout: not yet wired into a CLI command (needs the key provider).
#![allow(dead_code)]

use aes::Aes256;
use aes::cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use cts::{CbcCs1, Decrypt, Encrypt, KeyIvInit};

use crate::fskit::error::FsError;

const BLOCK: usize = 16;
/// fscrypt max filename is 255 bytes; CTS ciphertext is at most 255+15.
pub const MAX_FILENAME_BYTES: u64 = 512;

type Aes256CbcCs1 = CbcCs1<Aes256>;

fn validate(key: &[u8], data: &[u8]) -> Result<(), FsError> {
    if key.len() != 32 {
        return Err(FsError::InvalidInput(format!(
            "CTS key must be 32 bytes, got {}",
            key.len()
        )));
    }
    if data.len() < BLOCK || data.len() as u64 > MAX_FILENAME_BYTES {
        return Err(FsError::InvalidInput(format!(
            "CTS data length out of range: {}",
            data.len()
        )));
    }
    Ok(())
}

/// Decrypt an fscrypt filename (AES-256-CBC-CTS, kernel variant).
///
/// `ct` length is preserved. One-block inputs are plain CBC; multi-block
/// inputs use CS1, matching `crypto/cts.c`. `iv` is all-zero on the target
/// policy but is accepted as a parameter for generality.
pub fn decrypt_cts(key: &[u8], iv: &[u8; BLOCK], ct: &[u8]) -> Result<Vec<u8>, FsError> {
    validate(key, ct)?;
    let key_arr: [u8; 32] = key.try_into().expect("CTS key length validated");
    let mut out = ct.to_vec();
    if ct.len() == BLOCK {
        // Kernel special case: nbytes == bsize -> plain CBC of one block,
        // i.e. P = AES-dec(C) XOR IV (AES-256 key from the filename key).
        let cipher = Aes256::new_from_slice(&key_arr).expect("CTS key length validated");
        let mut block = Block::<Aes256>::from([0u8; BLOCK]);
        block.copy_from_slice(ct);
        cipher.decrypt_block(&mut block);
        for i in 0..BLOCK {
            out[i] = block[i] ^ iv[i];
        }
    } else {
        Aes256CbcCs1::new(&key_arr.into(), &(*iv).into())
            .decrypt(&mut out)
            .map_err(|_| FsError::InvalidInput("CTS decrypt failed".into()))?;
    }
    Ok(out)
}

/// Encrypt an fscrypt filename (inverse of [`decrypt_cts`]).
pub fn encrypt_cts(key: &[u8], iv: &[u8; BLOCK], pt: &[u8]) -> Result<Vec<u8>, FsError> {
    validate(key, pt)?;
    let key_arr: [u8; 32] = key.try_into().expect("CTS key length validated");
    let mut out = pt.to_vec();
    if pt.len() == BLOCK {
        // Plain CBC of one block: C = AES-enc(P XOR IV).
        let cipher = Aes256::new_from_slice(&key_arr).expect("CTS key length validated");
        let mut block = Block::<Aes256>::from([0u8; BLOCK]);
        for i in 0..BLOCK {
            block[i] = pt[i] ^ iv[i];
        }
        cipher.encrypt_block(&mut block);
        out.copy_from_slice(block.as_slice());
    } else {
        Aes256CbcCs1::new(&key_arr.into(), &(*iv).into())
            .encrypt(&mut out)
            .map_err(|_| FsError::InvalidInput("CTS encrypt failed".into()))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn hex_encode(b: &[u8]) -> String {
        const H: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(b.len() * 2);
        for &x in b {
            s.push(H[(x >> 4) as usize] as char);
            s.push(H[(x & 15) as usize] as char);
        }
        s
    }

    #[test]
    fn decrypt_matches_kernel_nistcts_oracle() {
        // Authoritative vectors: openssl CRYPTO_nistcts128_encrypt with AES-256,
        // key=0x11*32, iv=0, EXCEPT the 16-byte case where the kernel falls back
        // to plain CBC (00f8f571...). These match Linux crypto/cts.c semantics.
        let key = [0x11u8; 32];
        let iv = [0u8; 16];
        let vectors: &[(&str, &str)] = &[
            (
                "4142434445464748494a4b4c4d4e4f50",
                "7b1e36a4e1bc2008c2a2c9d9274f7dfb",
            ),
            (
                "4141414141414141414141414141414141",
                "0085ee20db4df8c252656e1155b0f7433c",
            ),
            (
                "61206c6f6e6765722066696c656e616d652e6462",
                "cef7dd5021ac07a5cdee94af3acf4abd23b4c363",
            ),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b",
                "2169e247895c0845fddb8806958df9afb1533d6661b8103b2958deaf",
            ),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "2169e247895c0845fddb880601db445c137c99f331cab06c306d3697c81e454d",
            ),
        ];
        for (pt_hex, ct_hex) in vectors {
            let pt = hex(pt_hex);
            let ct = hex(ct_hex);
            let got = decrypt_cts(&key, &iv, &ct).unwrap();
            assert_eq!(hex_encode(&got), hex_encode(&pt), "ct={ct_hex}");
        }
    }

    #[test]
    fn encrypt_matches_kernel_nistcts_oracle() {
        let key = [0x11u8; 32];
        let iv = [0u8; 16];
        let vectors: &[(&str, &str)] = &[
            (
                "4142434445464748494a4b4c4d4e4f50",
                "7b1e36a4e1bc2008c2a2c9d9274f7dfb",
            ),
            (
                "4141414141414141414141414141414141",
                "0085ee20db4df8c252656e1155b0f7433c",
            ),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "2169e247895c0845fddb880601db445c137c99f331cab06c306d3697c81e454d",
            ),
        ];
        for (pt_hex, ct_hex) in vectors {
            let pt = hex(pt_hex);
            let ct = hex(ct_hex);
            let got = encrypt_cts(&key, &iv, &pt).unwrap();
            assert_eq!(hex_encode(&got), hex_encode(&ct), "pt={pt_hex}");
        }
    }

    #[test]
    fn roundtrip_all_lengths() {
        let key = [0x22u8; 32];
        let iv = [0x33u8; 16];
        for len in 16..=48 {
            let pt: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(7)).collect();
            let ct = encrypt_cts(&key, &iv, &pt).unwrap();
            assert_eq!(ct.len(), pt.len());
            let dec = decrypt_cts(&key, &iv, &ct).unwrap();
            assert_eq!(dec, pt, "roundtrip len={len}");
        }
    }

    #[test]
    fn rejects_short_and_oversize() {
        let key = [0u8; 32];
        let iv = [0u8; 16];
        assert!(decrypt_cts(&key, &iv, &[0u8; 15]).is_err());
        let huge = vec![0u8; MAX_FILENAME_BYTES as usize + 1];
        assert!(decrypt_cts(&key, &iv, &huge).is_err());
    }
}
