//! ext4 tests (mechanically split from ext4.rs, bodies unchanged)

use super::*;

/// Build one ext4_dir_entry_2: inode, rec_len, name_len, file_type, name.
fn dirent(ino: u32, name: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&ino.to_le_bytes());
    // rec_len = 8 + name_len, rounded up to 4.
    let rec = (8 + name.len() + 3) & !3;
    v.extend_from_slice(&(rec as u16).to_le_bytes());
    v.push(name.len() as u8);
    v.push(2); // dir
    v.extend_from_slice(name);
    v.resize(rec, 0);
    v
}

#[test]
fn parse_dir_preserves_raw_bytes_for_ciphertext_names() {
    // An fscrypt ciphertext name is arbitrary bytes (invalid UTF-8).
    let cipher_name: &[u8] = &[0xFF, 0xFE, 0x80, 0x11, 0x00, 0x00, 0xAB, 0xCD];
    let mut data = dirent(2, b".");
    data.extend_from_slice(&dirent(100, cipher_name));
    let entries = parse_dir(&data);
    assert_eq!(entries.len(), 2);
    // name (lossy) is for display only; name_raw keeps every byte.
    assert_eq!(entries[1].name_raw, cipher_name);
    assert_eq!(entries[1].inode, 100);
    assert_ne!(entries[1].name.as_bytes(), cipher_name);
}

#[test]
fn parse_dir_plaintext_name_matches_raw() {
    let data = dirent(5, b"hello.txt");
    let entries = parse_dir(&data);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "hello.txt");
    assert_eq!(entries[0].name_raw, b"hello.txt");
}

// ---- B1: extent-tree lblk fidelity ------------------------------------

const BS: usize = 4096;

/// Build an inode body with `i_flags |= EXTENTS` and a depth-0 extent tree
/// holding the given leaf extents `(lblk, len, pblk, unwritten)`.
fn inode_with_extents(file_size: u64, extents: &[(u32, u16, u32, bool)]) -> Vec<u8> {
    let mut ino = vec![0u8; 128];
    ino[4..8].copy_from_slice(&(file_size as u32).to_le_bytes()); // i_size_lo
    ino[0x20..0x24].copy_from_slice(&EXT4_INODE_FLAG_EXTENTS.to_le_bytes());
    let ib = &mut ino[40..100];
    ib[0..2].copy_from_slice(&EXTENT_HEADER_MAGIC.to_le_bytes());
    ib[2..4].copy_from_slice(&(extents.len() as u16).to_le_bytes());
    ib[4..6].copy_from_slice(&(extents.len() as u16).to_le_bytes());
    ib[6..8].copy_from_slice(&0u16.to_le_bytes()); // depth = 0
    for (i, &(lblk, len, pblk, unwritten)) in extents.iter().enumerate() {
        let o = 12 + i * 12;
        ib[o..o + 4].copy_from_slice(&lblk.to_le_bytes());
        let raw_len = len | if unwritten { 0x8000 } else { 0 };
        ib[o + 4..o + 6].copy_from_slice(&raw_len.to_le_bytes());
        ib[o + 6..o + 8].copy_from_slice(&0u16.to_le_bytes()); // start_hi
        ib[o + 8..o + 12].copy_from_slice(&pblk.to_le_bytes()); // start_lo
    }
    ino
}

/// A memory "disk": block N is filled with byte (N & 0xff), so we can
/// verify which physical block each logical block came from.
fn mem_disk(nblocks: usize) -> Vec<u8> {
    let mut d = vec![0u8; nblocks * BS];
    for b in 0..nblocks {
        let fill = (b & 0xff) as u8;
        d[b * BS..(b + 1) * BS].fill(fill);
    }
    d
}

fn mem_read(disk: &[u8]) -> impl FnMut(u64, u64) -> Result<Vec<u8>, String> + '_ {
    move |off, len| {
        let a = off as usize;
        let b = a + len as usize;
        disk.get(a..b)
            .map(|s| s.to_vec())
            .ok_or_else(|| "read out of range".to_string())
    }
}

fn sb() -> Ext4Superblock {
    Ext4Superblock {
        block_size: BS as u32,
        inodes_per_group: 1024,
        inode_size: 128,
        bgd_entry_size: 32,
        uuid: [0u8; 16],
    }
}

#[test]
fn fragmented_file_assembles_in_logical_order() {
    // lblk 0->pblk 7, lblk 1->pblk 2, lblk 2->pblk 9 (deliberately
    // non-monotonic physical order). Data must come out 7,2,9.
    let ino = inode_with_extents(
        3 * BS as u64,
        &[(0, 1, 7, false), (1, 1, 2, false), (2, 1, 9, false)],
    );
    let disk = mem_disk(12);
    let lp = LpTranslator::identity(disk.len() as u64);
    let mut rd = mem_read(&disk);
    let sb = sb();
    let units = read_inode_data_units(&mut rd, &lp, &sb, &ino).unwrap();
    assert_eq!(units.len(), 3);
    let mut fills = Vec::new();
    for (i, (lblk, bytes, zero)) in units.iter().enumerate() {
        assert_eq!(*lblk as usize, i, "logical block numbers must be 0,1,2");
        assert!(!zero, "lblk {lblk} should not be zero");
        fills.push(bytes[0]);
    }
    assert_eq!(
        fills,
        vec![7, 2, 9],
        "physical blocks must follow lblk order"
    );
}

#[test]
fn holes_and_unwritten_extents_read_as_zeros() {
    // lblk 0->pblk 5, lblk 1 = hole (no extent), lblk 2 = unwritten.
    let ino = inode_with_extents(3 * BS as u64, &[(0, 1, 5, false), (2, 1, 6, true)]);
    let disk = mem_disk(12);
    let lp = LpTranslator::identity(disk.len() as u64);
    let mut rd = mem_read(&disk);
    let sb = sb();
    let units = read_inode_data_units(&mut rd, &lp, &sb, &ino).unwrap();
    assert_eq!(units.len(), 3);
    assert!(!units[0].2);
    assert_eq!(units[0].1[0], 5);
    assert!(units[1].2, "hole must be marked zero");
    assert!(units[1].1.iter().all(|&b| b == 0));
    assert!(units[2].2, "unwritten must be marked zero");
    assert!(units[2].1.iter().all(|&b| b == 0));
}

#[test]
fn read_inode_data_matches_units_concatenation() {
    let ino = inode_with_extents(
        3 * BS as u64,
        &[(0, 1, 7, false), (1, 1, 2, false), (2, 1, 9, false)],
    );
    let disk = mem_disk(12);
    let lp = LpTranslator::identity(disk.len() as u64);
    let sb = sb();
    let mut rd1 = mem_read(&disk);
    let flat = read_inode_data(&mut rd1, &lp, &sb, &ino).unwrap();
    let mut rd2 = mem_read(&disk);
    let units = read_inode_data_units(&mut rd2, &lp, &sb, &ino).unwrap();
    let joined: Vec<u8> = units.into_iter().flat_map(|(_, b, _)| b).collect();
    assert_eq!(flat, joined);
}

#[test]
fn truncation_to_inode_size() {
    // i_size = 1.5 blocks: the last unit must be trimmed to 2048 bytes.
    let ino = inode_with_extents(BS as u64 + 2048, &[(0, 2, 3, false)]);
    let disk = mem_disk(12);
    let lp = LpTranslator::identity(disk.len() as u64);
    let mut rd = mem_read(&disk);
    let sb = sb();
    let units = read_inode_data_units(&mut rd, &lp, &sb, &ino).unwrap();
    assert_eq!(units.len(), 2);
    assert_eq!(units[0].1.len(), BS);
    assert_eq!(units[1].1.len(), 2048);
}
