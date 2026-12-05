//! fscrypt policy (`fscrypt_context`) parsing — the gate-2 entry point.
//!
//! An encrypted ext4 inode carries its fscrypt policy in an xattr named `"c"`
//! (`e_name_index = 9`, `EXT4_XATTR_INDEX_ENCRYPTION`). The value is a packed
//! `struct fscrypt_context`, either v1 (28 bytes) or v2 (40 bytes). This module
//! parses that raw value into a typed [`FscryptPolicy`] and exposes the two
//! pieces gate-2 needs: the 16-byte `key_identifier` (to select the right
//! CE/DE master key) and the 16-byte `nonce` (the HKDF info / filename IV seed).
//!
//! # Wire format (from Linux `include/uapi/linux/fscrypt.h`)
//!
//! v1 (28 bytes):
//!   version(1) contents_mode(1) filenames_mode(1) flags(1)
//!   descriptor[8] nonce[16]
//! v2 (40 bytes):
//!   version(1) contents_mode(1) filenames_mode(1) flags(1)
//!   log2_data_unit_size(1) reserved[3] key_identifier[16] nonce[16]
//!
//! # Absolute Defense
//! - Value length must be exactly [`POLICY_V1_LEN`] or [`POLICY_V2_LEN`];
//!   anything else is a hard error, never guessed or zero-padded.
//! - `version` byte must agree with the length (v1=0 with 28B, v2=2 with 40B).
//! - Encryption modes and flags are validated against the supported set
//!   before any consumer uses them.
//!
//! Dependency direction: pure byte parsing + `fskit::error`. No crypto, no I/O.

use crate::fskit::error::FsError;

/// v1 fscrypt_context length.
pub const POLICY_V1_LEN: usize = 28;
/// v2 fscrypt_context length.
pub const POLICY_V2_LEN: usize = 40;
/// fscrypt xattr short name (`EXT4_XATTR_INDEX_ENCRYPTION`, index 9).
pub const FSCRYPT_XATTR_NAME: &str = "c";
/// fscrypt xattr name index (encryption namespace).
pub const FSCRYPT_XATTR_INDEX: u8 = 9;
/// ibody xattr magic `0xEA020000` (little-endian bytes).
pub const XATTR_IBODY_MAGIC: u32 = 0xEA02_0000;

/// contents encryption mode: AES-256-XTS (the only one we support for contents).
pub const MODE_AES_256_XTS: u8 = 1;
/// filenames encryption mode: AES-256-CTS (the only one we support for names).
pub const MODE_AES_256_CTS: u8 = 4;

/// policy flag: filename padding mask (`pad = 4 << (flags & 3)`).
pub const FLAG_PAD_MASK: u8 = 0x03;
/// policy flag: DIRECT_KEY mode.
pub const FLAG_DIRECT_KEY: u8 = 0x04;
/// policy flag: IV_INO_LBLK_64.
pub const FLAG_IV_INO_LBLK_64: u8 = 0x08;
/// policy flag: IV_INO_LBLK_32.
pub const FLAG_IV_INO_LBLK_32: u8 = 0x10;

/// Parsed fscrypt policy from an inode's `"c"` xattr.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FscryptPolicy {
    /// Policy version: 0 (v1) or 2 (v2).
    pub version: u8,
    /// Contents encryption mode number (`MODE_AES_256_XTS` = 1).
    pub contents_mode: u8,
    /// Filenames encryption mode number (`MODE_AES_256_CTS` = 4).
    pub filenames_mode: u8,
    /// Policy flags (padding mask + DIRECT_KEY / IV_INO_LBLK_*).
    pub flags: u8,
    /// v2 only: `log2` of the data unit size; 0 for v1.
    pub log2_data_unit_size: u8,
    /// v1: 8-byte master key descriptor; v2: 16-byte key identifier.
    /// Stored as a 16-byte array, left-aligned, zero-filled for v1.
    pub identifier: [u8; 16],
    /// The 16-byte per-file nonce (HKDF info / filename IV seed).
    pub nonce: [u8; 16],
}

impl FscryptPolicy {
    /// True for a v2 policy (40-byte context).
    pub fn is_v2(&self) -> bool {
        self.version == 2
    }

    /// Data unit size for contents: `1 << log2_data_unit_size` for v2 (Android
    /// uses 4096); v1 is fixed at 4096.
    pub fn data_unit_size(&self) -> Result<u32, FsError> {
        if !self.is_v2() {
            return Ok(4096);
        }
        // Guard the shift: fscrypt caps log2 at 31 in practice; 12 (4096) is
        // the Android norm. Reject anything that would overflow or be absurd.
        if self.log2_data_unit_size > 20 {
            return Err(FsError::InvalidInput(format!(
                "log2_data_unit_size out of range: {}",
                self.log2_data_unit_size
            )));
        }
        Ok(1u32 << self.log2_data_unit_size)
    }

    /// Filename padding in bytes: `4 << (flags & 0x03)` (min 4, max 32).
    pub fn filename_pad(&self) -> u8 {
        4u8 << (self.flags & FLAG_PAD_MASK)
    }

    /// Whether this policy uses DIRECT_KEY key derivation.
    pub fn direct_key(&self) -> bool {
        self.flags & FLAG_DIRECT_KEY != 0
    }

    /// Whether this policy uses IV_INO_LBLK_64 (flag 0x08).
    pub fn iv_ino_lblk_64(&self) -> bool {
        self.flags & FLAG_IV_INO_LBLK_64 != 0
    }

    /// Whether this policy uses IV_INO_LBLK_32 (flag 0x10).
    pub fn iv_ino_lblk_32(&self) -> bool {
        self.flags & FLAG_IV_INO_LBLK_32 != 0
    }
}

/// Parse a raw `fscrypt_context` xattr value.
///
/// `value` is the raw xattr *value* bytes (not the whole xattr entry), already
/// read from either the inode's inline xattr area or the external xattr block.
pub fn parse_policy(value: &[u8]) -> Result<FscryptPolicy, FsError> {
    match value.len() {
        POLICY_V1_LEN => {
            if value[0] != 0 {
                return Err(FsError::InvalidInput(format!(
                    "v1 policy length but version byte = {}",
                    value[0]
                )));
            }
            let mut identifier = [0u8; 16];
            identifier[..8].copy_from_slice(&value[4..12]);
            let mut nonce = [0u8; 16];
            nonce.copy_from_slice(&value[12..28]);
            Ok(FscryptPolicy {
                version: 0,
                contents_mode: value[1],
                filenames_mode: value[2],
                flags: value[3],
                log2_data_unit_size: 0,
                identifier,
                nonce,
            })
        }
        POLICY_V2_LEN => {
            if value[0] != 2 {
                return Err(FsError::InvalidInput(format!(
                    "v2 policy length but version byte = {}",
                    value[0]
                )));
            }
            let mut identifier = [0u8; 16];
            identifier.copy_from_slice(&value[8..24]);
            let mut nonce = [0u8; 16];
            nonce.copy_from_slice(&value[24..40]);
            Ok(FscryptPolicy {
                version: 2,
                contents_mode: value[1],
                filenames_mode: value[2],
                flags: value[3],
                log2_data_unit_size: value[4],
                identifier,
                nonce,
            })
        }
        n => Err(FsError::LengthMismatch {
            what: "fscrypt_context",
            expected: POLICY_V2_LEN as u64,
            got: n as u64,
        }),
    }
}

/// Offset of `i_extra_isize` in an ext4 inode.
const INODE_EXTRA_ISIZE_OFF: usize = 0x80;
/// Offset of `i_file_acl_lo` (external xattr block) in an ext4 inode.
const INODE_FILE_ACL_LO_OFF: usize = 0x68;
/// Size of one `ext4_xattr_entry` fixed header.
const XATTR_ENTRY_HDR: usize = 16;
/// Max xattr region scanned inside an inode (defensive bound).
const MAX_XATTR_REGION: usize = 4096;

/// Extract the `"c"` (index 9) fscrypt policy value from an inline xattr region.
///
/// `region` starts at the 4-byte `0xEA020000` magic inside the inode body
/// (i.e. `inode[128 + i_extra_isize ..]`). `e_value_offs` is relative to
/// IFIRST (`region[4..]`), per Linux `ext4_xattr_ibody_find`.
fn find_fscrypt_xattr(region: &[u8]) -> Result<Option<Vec<u8>>, FsError> {
    if region.len() < 4 {
        return Err(FsError::InvalidInput(
            "xattr region shorter than magic".into(),
        ));
    }
    check_region_len(region.len())?;
    let magic = u32::from_le_bytes(region[..4].try_into().unwrap());
    if magic == 0 {
        return Ok(None); // zero-filled region = no inline xattrs at all
    }
    if magic != XATTR_IBODY_MAGIC {
        return Err(FsError::InvalidInput(format!(
            "xattr ibody magic mismatch: 0x{:08X}",
            magic
        )));
    }
    // IFIRST is region[4..]; e_value_offs is relative to it.
    let ifirst = &region[4..];
    let mut pos = 0usize;
    while pos + XATTR_ENTRY_HDR <= ifirst.len() {
        let name_len = ifirst[pos] as usize;
        let name_index = ifirst[pos + 1];
        let value_offs = u16::from_le_bytes(ifirst[pos + 2..pos + 4].try_into().unwrap()) as usize;
        let value_inum = u32::from_le_bytes(ifirst[pos + 4..pos + 8].try_into().unwrap());
        let value_size = u32::from_le_bytes(ifirst[pos + 8..pos + 12].try_into().unwrap()) as usize;
        if name_len == 0 && value_offs == 0 && value_size == 0 {
            break; // end marker
        }
        let name_start = pos + XATTR_ENTRY_HDR;
        let name_end = name_start + name_len;
        if name_end > ifirst.len() {
            return Err(FsError::InvalidInput("xattr name overruns region".into()));
        }
        if name_index == FSCRYPT_XATTR_INDEX
            && &ifirst[name_start..name_end] == FSCRYPT_XATTR_NAME.as_bytes()
        {
            // fscrypt "c" xattr must be a normal value in this block, never a
            // value stored in a separate inode (e_value_inum != 0).
            if value_inum != 0 {
                return Err(FsError::InvalidInput(format!(
                    "fscrypt xattr has e_value_inum={} (unsupported)",
                    value_inum
                )));
            }
            // value = IFIRST + e_value_offs (Linux ext4 convention).
            let vstart = value_offs;
            let vend = vstart
                .checked_add(value_size)
                .ok_or_else(|| FsError::InvalidInput("xattr value offset overflow".into()))?;
            if vend > ifirst.len() {
                return Err(FsError::InvalidInput("xattr value overruns region".into()));
            }
            return Ok(Some(ifirst[vstart..vend].to_vec()));
        }
        // Next entry: 16 + name_len, aligned to 4.
        pos = (name_end + 3) & !3;
    }
    Ok(None)
}

fn check_region_len(len: usize) -> Result<(), FsError> {
    if len > MAX_XATTR_REGION {
        Err(FsError::TooLarge {
            what: "xattr region",
            got: len as u64,
            max: MAX_XATTR_REGION as u64,
        })
    } else {
        Ok(())
    }
}

/// Read the fscrypt policy from an ext4 inode's inline xattr area.
///
/// `inode_raw` is the full inode bytes (length = `sb.inode_size`, typically 256).
/// Returns `Ok(None)` when the inode has no inline fscrypt policy (caller may
/// then try the external xattr block).
pub fn policy_from_inode_inline(inode_raw: &[u8]) -> Result<Option<FscryptPolicy>, FsError> {
    if inode_raw.len() < INODE_EXTRA_ISIZE_OFF + 2 {
        // A 128-byte inode (i_extra_isize lives at 0x80) has NO inline xattr
        // area at all. This is normal, not corruption: return None so the
        // caller falls back to the external xattr block (i_file_acl_lo).
        return Ok(None);
    }
    let extra = u16::from_le_bytes(
        inode_raw[INODE_EXTRA_ISIZE_OFF..INODE_EXTRA_ISIZE_OFF + 2]
            .try_into()
            .unwrap(),
    ) as usize;
    let start = 128usize
        .checked_add(extra)
        .ok_or_else(|| FsError::InvalidInput("xattr start overflow".into()))?;
    if start >= inode_raw.len() {
        return Ok(None); // no room for inline xattrs
    }
    match find_fscrypt_xattr(&inode_raw[start..])? {
        Some(value) => Ok(Some(parse_policy(&value)?)),
        None => Ok(None),
    }
}

/// Read the fscrypt policy from an external xattr block.
///
/// `block` is a full xattr block (starts with `ext4_xattr_header`, magic at +2),
/// entries start at offset 16. `e_value_offs` is relative to the block start.
pub fn policy_from_xattr_block(block: &[u8]) -> Result<Option<FscryptPolicy>, FsError> {
    if block.len() < 8 {
        return Err(FsError::InvalidInput("xattr block too short".into()));
    }
    let magic = u32::from_le_bytes(block[..4].try_into().unwrap());
    if magic != XATTR_IBODY_MAGIC {
        return Err(FsError::InvalidInput(format!(
            "xattr block magic mismatch: 0x{:08X}",
            magic
        )));
    }
    check_region_len(block.len())?;
    // External block: entries begin at 16; e_value_offs relative to block start.
    let mut pos = 16usize;
    while pos + XATTR_ENTRY_HDR <= block.len() {
        let name_len = block[pos] as usize;
        let name_index = block[pos + 1];
        let value_offs = u16::from_le_bytes(block[pos + 2..pos + 4].try_into().unwrap()) as usize;
        let value_inum = u32::from_le_bytes(block[pos + 4..pos + 8].try_into().unwrap());
        let value_size = u32::from_le_bytes(block[pos + 8..pos + 12].try_into().unwrap()) as usize;
        if name_len == 0 && value_offs == 0 && value_size == 0 {
            break;
        }
        let name_start = pos + XATTR_ENTRY_HDR;
        let name_end = name_start + name_len;
        if name_end > block.len() {
            return Err(FsError::InvalidInput("xattr name overruns block".into()));
        }
        if name_index == FSCRYPT_XATTR_INDEX
            && &block[name_start..name_end] == FSCRYPT_XATTR_NAME.as_bytes()
        {
            if value_inum != 0 {
                return Err(FsError::InvalidInput(format!(
                    "fscrypt xattr has e_value_inum={} (unsupported)",
                    value_inum
                )));
            }
            let vend = value_offs
                .checked_add(value_size)
                .ok_or_else(|| FsError::InvalidInput("xattr value offset overflow".into()))?;
            if vend > block.len() {
                return Err(FsError::InvalidInput("xattr value overruns block".into()));
            }
            return Ok(Some(parse_policy(&block[value_offs..vend])?));
        }
        pos = (name_end + 3) & !3;
    }
    Ok(None)
}

/// The external xattr block number from `i_file_acl_lo` (offset 0x68).
pub fn inode_external_xattr_block(inode_raw: &[u8]) -> Result<Option<u32>, FsError> {
    if inode_raw.len() < INODE_FILE_ACL_LO_OFF + 4 {
        return Err(FsError::InvalidInput(
            "inode too short for i_file_acl_lo".into(),
        ));
    }
    let b = u32::from_le_bytes(
        inode_raw[INODE_FILE_ACL_LO_OFF..INODE_FILE_ACL_LO_OFF + 4]
            .try_into()
            .unwrap(),
    );
    Ok(if b == 0 { None } else { Some(b) })
}

/// Validate that a policy is one this crate can actually decrypt.
///
/// Returns a descriptive error for unsupported modes/flags rather than ever
/// silently producing garbage — the absolute-defense rule.
pub fn ensure_supported(policy: &FscryptPolicy) -> Result<(), FsError> {
    if policy.contents_mode != MODE_AES_256_XTS {
        return Err(FsError::InvalidInput(format!(
            "unsupported contents encryption mode {} (expected AES-256-XTS={})",
            policy.contents_mode, MODE_AES_256_XTS
        )));
    }
    if policy.filenames_mode != MODE_AES_256_CTS {
        return Err(FsError::InvalidInput(format!(
            "unsupported filenames encryption mode {} (expected AES-256-CTS={})",
            policy.filenames_mode, MODE_AES_256_CTS
        )));
    }
    if policy.direct_key() {
        return Err(FsError::InvalidInput(format!(
            "unsupported fscrypt flags 0x{:02x} (DIRECT_KEY not supported)",
            policy.flags
        )));
    }
    // IV_INO_LBLK_64 (0x08) and IV_INO_LBLK_32 (0x10) ARE supported: they use
    // a per-mode key derived from (master, mode_num, fs_uuid) plus an
    // inode-dependent IV. They are mutually exclusive per the kernel ABI.
    if policy.iv_ino_lblk_64() && policy.iv_ino_lblk_32() {
        return Err(FsError::InvalidInput(format!(
            "invalid fscrypt flags 0x{:02x}: IV_INO_LBLK_64 and IV_INO_LBLK_32 are mutually exclusive",
            policy.flags
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2(
        contents: u8,
        filenames: u8,
        flags: u8,
        log2: u8,
        id: [u8; 16],
        nonce: [u8; 16],
    ) -> Vec<u8> {
        let mut v = Vec::with_capacity(POLICY_V2_LEN);
        v.extend_from_slice(&[2, contents, filenames, flags, log2, 0, 0, 0]);
        v.extend_from_slice(&id);
        v.extend_from_slice(&nonce);
        v
    }

    fn v1(contents: u8, filenames: u8, flags: u8, desc: [u8; 8], nonce: [u8; 16]) -> Vec<u8> {
        let mut v = Vec::with_capacity(POLICY_V1_LEN);
        v.extend_from_slice(&[0, contents, filenames, flags]);
        v.extend_from_slice(&desc);
        v.extend_from_slice(&nonce);
        v
    }

    #[test]
    fn parses_target_device_v2_policy() {
        // target: contents=1 (XTS), filenames=4 (CTS), flags=0x02 (PAD_16),
        // log2_data_unit_size=12 (4096).
        let id = [0xABu8; 16];
        let nonce = [0x11u8; 16];
        let p = parse_policy(&v2(1, 4, 0x02, 12, id, nonce)).unwrap();
        assert!(p.is_v2());
        assert_eq!(p.contents_mode, 1);
        assert_eq!(p.filenames_mode, 4);
        assert_eq!(p.flags, 0x02);
        assert_eq!(p.log2_data_unit_size, 12);
        assert_eq!(p.identifier, id);
        assert_eq!(p.nonce, nonce);
        assert_eq!(p.data_unit_size().unwrap(), 4096);
        assert_eq!(p.filename_pad(), 16); // 4 << 2
        assert!(!p.direct_key());
        assert!(ensure_supported(&p).is_ok());
    }

    #[test]
    fn parses_v1_policy() {
        let desc = [0xCDu8; 8];
        let nonce = [0x22u8; 16];
        let p = parse_policy(&v1(1, 4, 0, desc, nonce)).unwrap();
        assert!(!p.is_v2());
        assert_eq!(&p.identifier[..8], &desc);
        assert_eq!(&p.identifier[8..], &[0u8; 8]);
        assert_eq!(p.nonce, nonce);
        assert_eq!(p.data_unit_size().unwrap(), 4096);
        assert_eq!(p.filename_pad(), 4);
    }

    #[test]
    fn rejects_wrong_length() {
        for n in [0, 1, 27, 29, 39, 41, 100] {
            assert!(matches!(
                parse_policy(&vec![0u8; n]),
                Err(FsError::LengthMismatch { .. })
            ));
        }
    }

    #[test]
    fn rejects_version_length_mismatch() {
        let mut v = v2(1, 4, 0, 12, [0; 16], [0; 16]);
        v[0] = 0; // v2 length but version says v1
        assert!(parse_policy(&v).is_err());

        let mut v = v1(1, 4, 0, [0; 8], [0; 16]);
        v[0] = 2; // v1 length but version says v2
        assert!(parse_policy(&v).is_err());
    }

    #[test]
    fn unsupported_modes_are_rejected() {
        let p = parse_policy(&v2(9, 4, 0, 12, [0; 16], [0; 16])).unwrap(); // Adiantum
        assert!(ensure_supported(&p).is_err());

        let p = parse_policy(&v2(1, 6, 0, 12, [0; 16], [0; 16])).unwrap(); // AES-128-CTS
        assert!(ensure_supported(&p).is_err());
    }

    #[test]
    fn unsupported_flags_are_rejected() {
        let p = parse_policy(&v2(1, 4, FLAG_DIRECT_KEY, 12, [0; 16], [0; 16])).unwrap();
        assert!(ensure_supported(&p).is_err());
        // Both IV_INO_LBLK flags set is an invalid ABI combination.
        let p = parse_policy(&v2(
            1,
            4,
            FLAG_IV_INO_LBLK_64 | FLAG_IV_INO_LBLK_32,
            12,
            [0; 16],
            [0; 16],
        ))
        .unwrap();
        assert!(ensure_supported(&p).is_err());
    }

    #[test]
    fn iv_ino_lblk_64_and_32_are_supported() {
        let p = parse_policy(&v2(1, 4, FLAG_IV_INO_LBLK_64, 12, [0; 16], [0; 16])).unwrap();
        assert!(ensure_supported(&p).is_ok());
        assert!(p.iv_ino_lblk_64());

        let p = parse_policy(&v2(1, 4, FLAG_IV_INO_LBLK_32, 12, [0; 16], [0; 16])).unwrap();
        assert!(ensure_supported(&p).is_ok());
        assert!(p.iv_ino_lblk_32());
    }

    #[test]
    fn data_unit_size_guards_shift() {
        let p = parse_policy(&v2(1, 4, 0, 21, [0; 16], [0; 16])).unwrap();
        assert!(p.data_unit_size().is_err());
    }

    #[test]
    fn constants_match_kernel() {
        assert_eq!(FSCRYPT_XATTR_NAME, "c");
        assert_eq!(FSCRYPT_XATTR_INDEX, 9);
        assert_eq!(XATTR_IBODY_MAGIC, 0xEA02_0000);
    }

    /// Build an ext4_xattr_entry for "c"/index 9 with the given value.
    fn xattr_entry(value: &[u8]) -> Vec<u8> {
        // Fixed header: name_len=1, index=9, value_offs filled later, value_inum=0,
        // value_size=value.len(), hash=0; then name "c" + padding to 4.
        let mut e = vec![0u8; XATTR_ENTRY_HDR];
        e[0] = 1; // name_len
        e[1] = FSCRYPT_XATTR_INDEX;
        e[8..12].copy_from_slice(&(value.len() as u32).to_le_bytes());
        e.extend_from_slice(b"c");
        e.resize(XATTR_ENTRY_HDR + 4, 0); // name padded to 4 bytes
        e
    }

    #[test]
    fn policy_from_inline_xattr_inode() {
        let policy_val = v2(1, 4, 0x02, 12, [0xAA; 16], [0xBB; 16]);
        let entry = xattr_entry(&policy_val);
        // IFIRST = region[4..]; value placed right after entry (value_offs = entry.len()).
        let value_offs = entry.len();
        let mut ifirst = entry.clone();
        // e_value_offs at entry[2..4] relative to IFIRST = value_offs.
        ifirst[2..4].copy_from_slice(&(value_offs as u16).to_le_bytes());
        ifirst.extend_from_slice(&policy_val);

        let extra = 12usize; // i_extra_isize
        let mut inode = vec![0u8; 128 + extra + 4 + ifirst.len()];
        inode[INODE_EXTRA_ISIZE_OFF..INODE_EXTRA_ISIZE_OFF + 2]
            .copy_from_slice(&(extra as u16).to_le_bytes());
        let region_start = 128 + extra;
        inode[region_start..region_start + 4].copy_from_slice(&XATTR_IBODY_MAGIC.to_le_bytes());
        inode[region_start + 4..].copy_from_slice(&ifirst);

        let p = policy_from_inode_inline(&inode).unwrap().unwrap();
        assert_eq!(p.identifier, [0xAA; 16]);
        assert_eq!(p.nonce, [0xBB; 16]);
        assert_eq!(p.flags, 0x02);
    }

    #[test]
    fn policy_from_external_xattr_block() {
        let policy_val = v2(1, 4, 0, 12, [0xCC; 16], [0xDD; 16]);
        let mut entry = xattr_entry(&policy_val); // header(16)+name padded(4) = 20 bytes
        let value_offs = 16usize + entry.len(); // value starts after the entry; no overlap
        entry[2..4].copy_from_slice(&(value_offs as u16).to_le_bytes());
        let mut block = vec![0u8; value_offs + policy_val.len()];
        block[..4].copy_from_slice(&XATTR_IBODY_MAGIC.to_le_bytes());
        block[16..16 + entry.len()].copy_from_slice(&entry);
        block[value_offs..].copy_from_slice(&policy_val);

        let p = policy_from_xattr_block(&block).unwrap().unwrap();
        assert_eq!(p.identifier, [0xCC; 16]);
        assert_eq!(p.nonce, [0xDD; 16]);
    }

    #[test]
    fn no_policy_returns_none() {
        // inode with no inline xattr magic region
        let inode = vec![0u8; 256];
        assert!(policy_from_inode_inline(&inode).unwrap().is_none());
        assert_eq!(inode_external_xattr_block(&inode).unwrap(), None);
    }

    #[test]
    fn external_block_number_read() {
        let mut inode = vec![0u8; 256];
        inode[INODE_FILE_ACL_LO_OFF..INODE_FILE_ACL_LO_OFF + 4]
            .copy_from_slice(&1234u32.to_le_bytes());
        assert_eq!(inode_external_xattr_block(&inode).unwrap(), Some(1234));
    }

    #[test]
    fn xattr_bad_magic_rejected() {
        let mut region = vec![0u8; 32];
        region[..4].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
        assert!(find_fscrypt_xattr(&region).is_err());
    }

    #[test]
    fn inline_xattr_with_value_inum_is_rejected() {
        // e_value_inum (offset 4..8) != 0 means the value lives in a separate
        // inode; fscrypt never does that -> hard error, never misread.
        let policy_val = v2(1, 4, 0x02, 12, [0xAA; 16], [0xBB; 16]);
        let mut entry = xattr_entry(&policy_val);
        let value_offs = entry.len();
        entry[2..4].copy_from_slice(&(value_offs as u16).to_le_bytes());
        entry[4..8].copy_from_slice(&42u32.to_le_bytes()); // e_value_inum != 0
        let mut ifirst = entry;
        ifirst.extend_from_slice(&policy_val);
        let mut region = Vec::new();
        region.extend_from_slice(&XATTR_IBODY_MAGIC.to_le_bytes());
        region.extend_from_slice(&ifirst);
        assert!(find_fscrypt_xattr(&region).is_err());
    }

    #[test]
    fn external_xattr_with_value_inum_is_rejected() {
        let policy_val = v2(1, 4, 0, 12, [0xCC; 16], [0xDD; 16]);
        let mut entry = xattr_entry(&policy_val);
        let value_offs = 16 + entry.len();
        entry[2..4].copy_from_slice(&(value_offs as u16).to_le_bytes());
        entry[4..8].copy_from_slice(&7u32.to_le_bytes());
        let mut block = vec![0u8; value_offs + policy_val.len()];
        block[..4].copy_from_slice(&XATTR_IBODY_MAGIC.to_le_bytes());
        block[16..16 + entry.len()].copy_from_slice(&entry);
        block[value_offs..].copy_from_slice(&policy_val);
        assert!(policy_from_xattr_block(&block).is_err());
    }

    #[test]
    fn inode_128_bytes_has_no_inline_policy() {
        // No room for i_extra_isize -> no inline xattr area; caller must fall
        // back to the external xattr block. Must be Ok(None), not an error.
        let inode = vec![0u8; 128];
        assert!(policy_from_inode_inline(&inode).unwrap().is_none());
    }

    #[test]
    fn large_inode_inline_policy_still_parses() {
        // 256-byte inode with i_extra_isize pointing past 128: inline xattrs
        // at 128 + extra. This covers the "large inode > 256" style layout.
        let policy_val = v2(1, 4, 0x02, 12, [0xEE; 16], [0xFF; 16]);
        let entry = xattr_entry(&policy_val);
        let value_offs = entry.len();
        let mut ifirst = entry;
        ifirst[2..4].copy_from_slice(&(value_offs as u16).to_le_bytes());
        ifirst.extend_from_slice(&policy_val);
        let extra = 4usize;
        let start = 128 + extra;
        let mut inode = vec![0u8; start + 4 + ifirst.len()];
        inode[INODE_EXTRA_ISIZE_OFF..INODE_EXTRA_ISIZE_OFF + 2]
            .copy_from_slice(&(extra as u16).to_le_bytes());
        inode[start..start + 4].copy_from_slice(&XATTR_IBODY_MAGIC.to_le_bytes());
        inode[start + 4..].copy_from_slice(&ifirst);
        let p = policy_from_inode_inline(&inode).unwrap().unwrap();
        assert_eq!(p.identifier, [0xEE; 16]);
    }
}
