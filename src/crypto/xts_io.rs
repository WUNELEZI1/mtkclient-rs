//! Transparent AES-256-XTS block-decrypting read adapter ("gate 1").
//!
//! Android metadata encryption (`dm-default-key`) encrypts the **whole block
//! device** below the filesystem with AES-256-XTS, using the 64-byte key
//! recovered offline from `/metadata/vold/metadata_encryption/key/`. The
//! filesystem (ext4 here) therefore only becomes visible once every physical
//! sector is decrypted with a tweak equal to its sector number.
//!
//! This module turns any raw read callback into a **decrypting** callback with
//! the exact shape the `partition::explorer` layer already expects:
//! `FnMut(offset, len) -> Result<Vec<u8>, String>`. Wrapping the physical read
//! with [`XtsBlockReader`] lets the existing ext4 explorer see plaintext
//! superblocks / inodes / directory blocks without changing a single line of
//! the explorer itself.
//!
//! # Tweak / sector geometry
//! - `sector_size` is the dm-crypt sector size in bytes (power of two, 16-byte
//!   multiple). Linux dm-crypt defaults to **512**; some metadata-encryption
//!   configurations use 4096. It is a *parameter*, never guessed: callers must
//!   pass the device's actual value.
//! - The XTS tweak is the little-endian physical sector number via
//!   `fs_toolkit::crypto::xts::sector_tweak`, i.e. `base_sector + offset / sector_size`.
//!   `base_sector` lets a whole-disk image start at the partition's LBA while a
//!   bare partition image uses 0.
//! - Unaligned reads are expanded to whole sectors, decrypted, then sliced back
//!   to the exact requested range — the caller never sees padding.
//!
//! # Absolute Defense
//! - Key is exactly 64 bytes; sector size is a bounded power-of-two multiple of
//!   16; `len > 0`; `offset + len` cannot overflow or exceed the image cap.
//! - The underlying read must return **exactly** the aligned byte count. A
//!   short or overlong read is a hard error, never silently padded/truncated.
//! - A single decrypted read is capped at [`MAX_DECRYPT_READ`].
//!
//! # Dependency direction
//! Only `crypto::xts`, `crate::error` / `fskit::guard` and pure integers. No
//! device / USB / Session access, no filesystem parsing, no I/O of its own.

use crate::crypto::xts::{XTS_KEY_LEN, decrypt_sector};
use crate::error::FsError;
use crate::fskit::guard::{MAX_IMAGE_BYTES, check_size};

/// dm-crypt default sector size (bytes).
pub const DEFAULT_SECTOR_SIZE: u64 = 512;
/// Largest single decrypted read accepted (256 MiB). Bounded to keep the
/// alignment expansion from driving an unbounded allocation.
pub const MAX_DECRYPT_READ: u64 = 256 * 1024 * 1024;
/// Upper bound on the configurable sector size; matches the XTS primitive cap.
const MAX_SECTOR_SIZE: u64 = 64 * 1024;

/// Validate the key and sector geometry shared by every entry point.
fn validate_geometry(key: &[u8], sector_size: u64) -> Result<(), FsError> {
    if key.len() != XTS_KEY_LEN {
        return Err(FsError::LengthMismatch {
            what: "XTS block key",
            expected: XTS_KEY_LEN as u64,
            got: key.len() as u64,
        });
    }
    if !(16..=MAX_SECTOR_SIZE).contains(&sector_size) || !sector_size.is_power_of_two() {
        return Err(FsError::InvalidInput(format!(
            "invalid dm-crypt sector size {sector_size}: expected a power of two in [16, {MAX_SECTOR_SIZE}]"
        )));
    }
    Ok(())
}

/// Compute the whole-sector range covering `[offset, offset + len)`.
///
/// Returns `(first_sector, last_sector, aligned_start, aligned_len)` where
/// sector indices are relative to offset 0 (add `base_sector` for the tweak).
fn alignment(sector_size: u64, offset: u64, len: u64) -> Result<(u64, u64, u64, u64), FsError> {
    if len == 0 {
        return Err(FsError::InvalidInput("XTS read length must be > 0".into()));
    }
    check_size("XTS read", len, MAX_DECRYPT_READ)?;
    let end = offset
        .checked_add(len)
        .ok_or_else(|| FsError::InvalidInput("XTS read offset overflow".into()))?;
    check_size("XTS read end", end, MAX_IMAGE_BYTES)?;
    let first = offset / sector_size;
    let last = (end - 1) / sector_size;
    let aligned_start = first * sector_size;
    let aligned_end = (last + 1)
        .checked_mul(sector_size)
        .ok_or_else(|| FsError::InvalidInput("XTS aligned range overflow".into()))?;
    check_size(
        "XTS aligned read",
        aligned_end - aligned_start,
        MAX_DECRYPT_READ,
    )?;
    Ok((first, last, aligned_start, aligned_end - aligned_start))
}

/// Decrypt a byte range read from a raw (encrypted) source.
///
/// `raw_read(offset, len)` must return exactly `len` bytes of ciphertext. The
/// returned plaintext is the exact `[offset, offset + len)` slice the caller
/// asked for, with no sector padding.
pub fn decrypt_range<F>(
    key: &[u8],
    sector_size: u64,
    base_sector: u64,
    offset: u64,
    len: u64,
    raw_read: &mut F,
) -> Result<Vec<u8>, FsError>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
{
    validate_geometry(key, sector_size)?;
    let (first, last, aligned_start, aligned_len) = alignment(sector_size, offset, len)?;

    let mut buf = raw_read(aligned_start, aligned_len).map_err(FsError::Io)?;
    if buf.len() as u64 != aligned_len {
        return Err(FsError::LengthMismatch {
            what: "XTS raw read",
            expected: aligned_len,
            got: buf.len() as u64,
        });
    }

    let sector_count = last - first + 1;
    for i in 0..sector_count as usize {
        let start = i * sector_size as usize;
        let end = start + sector_size as usize;
        let physical_sector = base_sector
            .checked_add(first + i as u64)
            .ok_or_else(|| FsError::InvalidInput("XTS sector number overflow".into()))?;
        decrypt_sector(key, physical_sector, &mut buf[start..end])?;
    }

    let skip = (offset - aligned_start) as usize;
    Ok(buf[skip..skip + len as usize].to_vec())
}

/// A stateful decrypting read adapter over a mutable raw read callback.
///
/// Implements the same `FnMut(u64, u64) -> Result<Vec<u8>, String>` shape as the
/// explorer read callback via [`XtsBlockReader::read_string`], so it drops into
/// `partition::explorer::read_file_by_path` unchanged.
pub struct XtsBlockReader<'a, F> {
    key: [u8; XTS_KEY_LEN],
    sector_size: u64,
    base_sector: u64,
    inner: &'a mut F,
}

impl<'a, F> XtsBlockReader<'a, F>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
{
    /// Build a reader. `sector_size` defaults to [`DEFAULT_SECTOR_SIZE`] when
    /// the caller passes that constant; it must match the device dm-crypt
    /// configuration. `base_sector` is the physical sector at image offset 0.
    pub fn new(
        key: &[u8],
        sector_size: u64,
        base_sector: u64,
        inner: &'a mut F,
    ) -> Result<Self, FsError> {
        validate_geometry(key, sector_size)?;
        let mut owned = [0u8; XTS_KEY_LEN];
        owned.copy_from_slice(key);
        Ok(Self {
            key: owned,
            sector_size,
            base_sector,
            inner,
        })
    }

    /// Decrypt `[offset, offset + len)` through the wrapped raw read.
    pub fn read(&mut self, offset: u64, len: u64) -> Result<Vec<u8>, FsError> {
        decrypt_range(
            &self.key,
            self.sector_size,
            self.base_sector,
            offset,
            len,
            self.inner,
        )
    }

    /// Same as [`XtsBlockReader::read`] but maps errors to the flat `String`
    /// type used by the explorer callbacks.
    pub fn read_string(&mut self, offset: u64, len: u64) -> Result<Vec<u8>, String> {
        self.read(offset, len).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::layout::{FsKind, inspect_userdata};
    use crate::crypto::xts::encrypt_sector;

    fn key() -> Vec<u8> {
        (0..64u8).collect()
    }

    /// Encrypt a whole plaintext image per dm-crypt sector into a fresh buffer.
    fn encrypt_image(plain: &[u8], k: &[u8], sector_size: usize, base: u64) -> Vec<u8> {
        assert!(plain.len().is_multiple_of(sector_size));
        let mut ct = plain.to_vec();
        let sectors = plain.len() / sector_size;
        for s in 0..sectors {
            let a = s * sector_size;
            encrypt_sector(k, base + s as u64, &mut ct[a..a + sector_size]).unwrap();
        }
        ct
    }

    fn mem_read(data: &[u8]) -> impl FnMut(u64, u64) -> Result<Vec<u8>, String> + '_ {
        move |off: u64, len: u64| {
            let a = off as usize;
            let b = a + len as usize;
            data.get(a..b)
                .map(|s| s.to_vec())
                .ok_or_else(|| "raw read out of range".to_string())
        }
    }

    #[test]
    fn aligned_single_sector_roundtrip() {
        let k = key();
        let plain: Vec<u8> = (0..512).map(|i| i as u8).collect();
        let ct = encrypt_image(&plain, &k, 512, 0);
        let mut raw = mem_read(&ct);
        let mut r = XtsBlockReader::new(&k, 512, 0, &mut raw).unwrap();
        assert_eq!(r.read(0, 512).unwrap(), plain);
    }

    #[test]
    fn unaligned_cross_sector_slice() {
        let k = key();
        let plain: Vec<u8> = (0..2048u16).map(|i| (i as u8).wrapping_mul(7)).collect();
        let ct = encrypt_image(&plain, &k, 512, 0);
        let mut raw = mem_read(&ct);
        let mut r = XtsBlockReader::new(&k, 512, 0, &mut raw).unwrap();
        // offset 500 spans sectors 0 and 1; len 700 spans up into sector 2.
        let got = r.read(500, 700).unwrap();
        assert_eq!(got, plain[500..1200]);
    }

    #[test]
    fn multiple_sectors_tweak_increments() {
        let k = key();
        let plain = vec![0xA5u8; 512 * 4];
        let ct = encrypt_image(&plain, &k, 512, 0);
        let mut raw = mem_read(&ct);
        let mut r = XtsBlockReader::new(&k, 512, 0, &mut raw).unwrap();
        assert_eq!(r.read(0, 512 * 4).unwrap(), plain);
    }

    #[test]
    fn tweak_is_physical_sector_number() {
        let k = key();
        let mut plain = vec![0u8; 1024];
        plain[512] = 0xEF; // distinctive byte in physical sector 1
        let ct = encrypt_image(&plain, &k, 512, 0);
        let mut raw = mem_read(&ct);
        let mut r = XtsBlockReader::new(&k, 512, 0, &mut raw).unwrap();
        // Reading at sector 1 (offset 512) must use tweak 1.
        assert_eq!(r.read(512, 512).unwrap(), plain[512..1024]);
        // Reading the same ciphertext at sector 0 must NOT decrypt correctly.
        let mut raw0 = mem_read(&ct[512..1024]);
        let mut r0 = XtsBlockReader::new(&k, 512, 0, &mut raw0).unwrap();
        assert_ne!(r0.read(0, 512).unwrap(), plain[512..1024]);
    }

    #[test]
    fn base_sector_offsets_the_tweak() {
        let k = key();
        let plain = vec![0x3Cu8; 512];
        // Ciphertext produced with physical base sector 10.
        let ct = encrypt_image(&plain, &k, 512, 10);
        let mut raw = mem_read(&ct);
        let mut good = XtsBlockReader::new(&k, 512, 10, &mut raw).unwrap();
        assert_eq!(good.read(0, 512).unwrap(), plain);
        let mut raw2 = mem_read(&ct);
        let mut bad = XtsBlockReader::new(&k, 512, 0, &mut raw2).unwrap();
        assert_ne!(bad.read(0, 512).unwrap(), plain);
    }

    #[test]
    fn sector_size_4096() {
        let k = key();
        let sector = 4096usize;
        let plain: Vec<u8> = (0..sector * 2).map(|i| (i % 251) as u8).collect();
        let mut ct = plain.clone();
        for s in 0..2 {
            let a = s * sector;
            encrypt_sector(&k, s as u64, &mut ct[a..a + sector]).unwrap();
        }
        let mut raw = mem_read(&ct);
        let mut r = XtsBlockReader::new(&k, 4096, 0, &mut raw).unwrap();
        assert_eq!(r.read(100, 8192 - 100).unwrap(), plain[100..]);
    }

    #[test]
    fn synthetic_ext4_superblock_decrypts_to_plaintext() {
        // Build a 16 KB "encrypted userdata" fixture with a valid ext4
        // superblock (magic at 0x438, encrypt feature bit at 0x460).
        let mut plain = vec![0u8; 16384];
        plain[0x438..0x43A].copy_from_slice(&0xEF53u16.to_le_bytes());
        plain[0x420..0x424].copy_from_slice(&2u32.to_le_bytes()); // block size 4096
        plain[0x460..0x464].copy_from_slice(&0x40u32.to_le_bytes()); // INCOMPAT_ENCRYPT
        let ct = encrypt_image(&plain, &key(), 512, 0);

        let mut raw = mem_read(&ct);
        let mut r = XtsBlockReader::new(&key(), 512, 0, &mut raw).unwrap();
        let decrypted = r.read(0, 16384).unwrap();
        assert_eq!(decrypted, plain);
        let info = inspect_userdata(&decrypted).unwrap();
        assert_eq!(info.kind, FsKind::Ext4);
        assert!(info.fscrypt_feature);
    }

    #[test]
    fn absolute_defense_rejects_bad_inputs() {
        let k = key();
        let plain = vec![0u8; 512];
        let ct = encrypt_image(&plain, &k, 512, 0);
        let mut raw = mem_read(&ct);
        assert!(matches!(
            XtsBlockReader::new(&k[..32], 512, 0, &mut raw),
            Err(FsError::LengthMismatch { .. })
        ));
        assert!(XtsBlockReader::new(&k, 0, 0, &mut raw).is_err());
        assert!(XtsBlockReader::new(&k, 24, 0, &mut raw).is_err()); // not power of two
        let mut r = XtsBlockReader::new(&k, 512, 0, &mut raw).unwrap();
        assert!(r.read(0, 0).is_err());
        assert!(r.read(u64::MAX, 16).is_err());
        assert!(r.read(0, MAX_DECRYPT_READ + 1).is_err());
    }

    #[test]
    fn short_raw_read_is_hard_error() {
        let k = key();
        let mut short_read = |_off: u64, _len: u64| Ok(vec![0u8; 16]);
        let mut r = XtsBlockReader::new(&k, 512, 0, &mut short_read).unwrap();
        assert!(matches!(
            r.read(0, 512),
            Err(FsError::LengthMismatch { .. })
        ));
    }

    #[test]
    fn read_string_maps_errors_to_string() {
        let k = key();
        let mut short_read = |_off: u64, _len: u64| Ok(vec![0u8; 16]);
        let mut r = XtsBlockReader::new(&k, 512, 0, &mut short_read).unwrap();
        assert!(r.read_string(0, 512).is_err());
    }
}
