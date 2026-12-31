//! Pure builders for the 56-byte XFlash storage parameter block.
//!
//! Every flash operation (READ_DATA / WRITE_DATA / FORMAT) sends the same
//! layout, matching mtkclient `xflash_lib.py`:
//!
//! ```text
//! offset  size  field
//! 0       4     storage   (1 = eMMC, 2 = SLC/NAND, 3 = NOR, 4 = UFS)
//! 4       4     parttype  (0 = user, 8 = physical/user, ...)
//! 8       8     addr      (little-endian u64)
//! 16      8     size      (little-endian u64)
//! 24      32    NandExtension (all zero for eMMC)
//! ```
//!
//! Centralising the builder prevents byte-layout drift between DAXFlash
//! (`da/xflash/...`) and the engine (`da/engine/...`).

/// NandExtension trailing bytes (zeroed for eMMC).
pub const XFLASH_NAND_EXT_LEN: usize = 32;
/// Total parameter length: 24-byte header + 32-byte NandExtension.
pub const XFLASH_STORAGE_PARAM_LEN: usize = 24 + XFLASH_NAND_EXT_LEN;
/// `DaStorage.MTK_DA_STORAGE_EMMC` (storage=1).
pub const STORAGE_EMMC: u32 = 1;

/// Build the shared 56-byte storage parameter block.
pub fn storage_param(storage: u32, parttype: u32, addr: u64, size: u64) -> [u8; 56] {
    let mut param = [0u8; XFLASH_STORAGE_PARAM_LEN];
    param[0..4].copy_from_slice(&storage.to_le_bytes());
    param[4..8].copy_from_slice(&parttype.to_le_bytes());
    param[8..16].copy_from_slice(&addr.to_le_bytes());
    param[16..24].copy_from_slice(&size.to_le_bytes());
    // bytes 24..56 stay zero (NandExtension)
    param
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Golden vector computed with Python:
    /// `pack("<IIQQ", 1, 8, 0x0000000012345678, 0x0000000000100000) + bytes(32)`
    /// (mtkclient `cmd_write_data` / `cmd_read_data` layout).
    #[test]
    fn layout_matches_mtkclient_golden_vector() {
        let p = storage_param(1, 8, 0x1234_5678, 0x10_0000);
        assert_eq!(p.len(), 56);
        assert_eq!(&p[0..4], &[1, 0, 0, 0]); // storage = EMMC (LE)
        assert_eq!(&p[4..8], &[8, 0, 0, 0]); // parttype = 8 (LE)
        assert_eq!(
            &p[8..16],
            &[0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0] // addr (LE u64)
        );
        assert_eq!(
            &p[16..24],
            &[0, 0, 0x10, 0, 0, 0, 0, 0] // size (LE u64)
        );
        assert!(
            p[24..].iter().all(|b| *b == 0),
            "NandExtension must be zero"
        );
    }

    #[test]
    fn constants_match_protocol_expectations() {
        assert_eq!(XFLASH_STORAGE_PARAM_LEN, 24 + XFLASH_NAND_EXT_LEN);
        assert_eq!(STORAGE_EMMC, 1);
        let p = storage_param(STORAGE_EMMC, 0, 0, 0);
        assert_eq!(&p[..8], &[1, 0, 0, 0, 0, 0, 0, 0]);
    }
}
