use super::*;

fn v2(contents: u8, filenames: u8, flags: u8, log2: u8, id: [u8; 16], nonce: [u8; 16]) -> Vec<u8> {
    let mut v = Vec::with_capacity(POLICY_V2_LEN);
    v.extend_from_slice(&[2, contents, filenames, flags, log2, 0, 0, 0]);
    v.extend_from_slice(&id);
    v.extend_from_slice(&nonce);
    v
}

fn v1(contents: u8, filenames: u8, flags: u8, desc: [u8; 8], nonce: [u8; 16]) -> Vec<u8> {
    let mut v = Vec::with_capacity(POLICY_V1_LEN);
    // On-disk v1 context version is FSCRYPT_CONTEXT_V1 = 1 (not the userspace
    // ioctl policy version 0).
    v.extend_from_slice(&[1, contents, filenames, flags]);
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
    v[0] = 1; // v2 length but version byte claims v1
    assert!(parse_policy(&v).is_err());

    let mut v = v1(1, 4, 0, [0; 8], [0; 16]);
    v[0] = 2; // v1 length but version byte claims v2
    assert!(parse_policy(&v).is_err());
}

#[test]
fn v1_context_version_is_one_not_zero() {
    // Regression: the on-disk fscrypt_context_v1.version is
    // FSCRYPT_CONTEXT_V1 = 1. A value of 0 (userspace ioctl policy version)
    // must be rejected for a 28-byte v1 context.
    let desc = [0x12u8; 8];
    let nonce = [0x34u8; 16];
    let p = parse_policy(&v1(1, 4, 0x02, desc, nonce)).unwrap();
    assert_eq!(p.version, 1);
    assert_eq!(p.identifier[..8], desc);
    assert_eq!(p.nonce, nonce);

    let mut bad = v1(1, 4, 0x02, desc, nonce);
    bad[0] = 0; // wrong version byte
    assert!(parse_policy(&bad).is_err());
}

#[test]
fn v1_policy_is_rejected_by_capability_gate() {
    // A well-formed v1 context (version=1, 28B) parses correctly, but the
    // gate-2 decryption chain rejects it: v1's 8-byte master-key descriptor
    // is not derivable from the key material we accept.
    let p = parse_policy(&v1(1, 4, 0x02, [0x12; 8], [0x34; 16])).unwrap();
    assert_eq!(p.version, 1);
    assert!(ensure_supported(&p).is_err());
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
    inode[INODE_FILE_ACL_LO_OFF..INODE_FILE_ACL_LO_OFF + 4].copy_from_slice(&1234u32.to_le_bytes());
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
