use super::lp::LpTranslator;

const EXT4_MAGIC: u16 = 0xEF53;
const EXTENT_HEADER_MAGIC: u16 = 0xF30A;
pub(crate) const ROOT_INODE: u32 = 2;
pub(crate) const EXT4_INODE_FLAG_EXTENTS: u32 = 0x0008_0000;

#[derive(Debug, Clone)]
pub(crate) struct Ext4Superblock {
    pub(crate) block_size: u32,
    pub(crate) inodes_per_group: u32,
    pub(crate) inode_size: u16,
    pub(crate) bgd_entry_size: u16, // 32 or 64, depending on INCOMPAT_64BIT
}

#[derive(Debug, Clone)]
pub(crate) struct DirEntry {
    pub(crate) inode: u32,
    pub(crate) file_type: u8, // 1=file, 2=dir, 7=symlink
    /// Lossy display name (unchanged; safe for plaintext filesystems).
    pub(crate) name: String,
    /// Raw `d_name` bytes, preserved verbatim. For fscrypt-encrypted directories
    /// this is the CTS ciphertext needed by gate-2 filename decryption; it must
    /// not go through `from_utf8_lossy`. Empty only for synthesized entries.
    pub(crate) name_raw: Vec<u8>,
}

pub(crate) fn read_ext4_superblock<F>(
    read_fn: &mut F,
    lp: &LpTranslator,
) -> Result<Ext4Superblock, String>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
{
    let abs_off = lp.logical_to_abs(1024)?;
    let data = read_fn(abs_off, 1024)?;
    if data.len() < 1024 {
        return Err("superblock 数据不足 1024 字节".into());
    }
    let magic = u16::from_le_bytes(data[56..58].try_into().unwrap());
    if magic != EXT4_MAGIC {
        return Err(format!(
            "ext4 magic 不匹配: 0x{:04X} (期望 0x{:04X})",
            magic, EXT4_MAGIC
        ));
    }
    let block_size = 1024u32 << u32::from_le_bytes(data[24..28].try_into().unwrap());
    let inodes_per_group = u32::from_le_bytes(data[40..44].try_into().unwrap());
    let inode_size = u16::from_le_bytes(data[88..90].try_into().unwrap());
    let feature_incompat = u32::from_le_bytes(data[96..100].try_into().unwrap());
    // INCOMPAT_64BIT (bit 5 = 0x20) means 64-byte BGD entries
    let bgd_entry_size: u16 = if (feature_incompat & 0x20) != 0 {
        64
    } else {
        32
    };
    Ok(Ext4Superblock {
        block_size,
        inodes_per_group,
        inode_size: if inode_size == 0 { 128 } else { inode_size },
        bgd_entry_size,
    })
}

/// Read the raw data of the given inode
pub(crate) fn read_inode<F>(
    read_fn: &mut F,
    lp: &LpTranslator,
    sb: &Ext4Superblock,
    inode_num: u32,
) -> Result<Vec<u8>, String>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
{
    let group = (inode_num - 1) / sb.inodes_per_group;

    // The BGD table is at block 1 (when block_size > 1024) or block 2
    let bgd_base = if sb.block_size > 1024 {
        sb.block_size as u64
    } else {
        2048
    };
    let bgd_entry_offset = bgd_base + (group as u64) * sb.bgd_entry_size as u64;
    let bgd_abs = lp.logical_to_abs(bgd_entry_offset)?;
    let bgd_data = read_fn(bgd_abs, sb.bgd_entry_size as u64)?;
    if bgd_data.len() < 12 {
        return Err(format!(
            "短读：期望 12 字节（BGD），实际 {}",
            bgd_data.len()
        ));
    }
    let inode_table_block = u32::from_le_bytes(bgd_data[8..12].try_into().unwrap());

    // Compute the inode's logical offset within the partition
    let inode_logical_offset = inode_table_block as u64 * sb.block_size as u64
        + (inode_num - 1) as u64 * sb.inode_size as u64;

    // Translate via LP
    let abs_offset = lp.logical_to_abs(inode_logical_offset)?;
    let inode_data = read_fn(abs_offset, sb.inode_size as u64)?;
    Ok(inode_data)
}

/// Get the inode file size (i_size_lo | i_size_hi << 32)
pub(crate) fn get_inode_size(inode_data: &[u8]) -> u64 {
    if inode_data.len() < 8 {
        return 0;
    }
    let size_lo = u32::from_le_bytes(inode_data[4..8].try_into().unwrap());
    let size_hi = if inode_data.len() >= 112 {
        u32::from_le_bytes(inode_data[108..112].try_into().unwrap())
    } else {
        0
    };
    (size_lo as u64) | ((size_hi as u64) << 32)
}

/// Get the inode mode (u16 @ offset 0)
pub(crate) fn get_inode_mode(inode_data: &[u8]) -> u16 {
    if inode_data.len() < 2 {
        return 0;
    }
    u16::from_le_bytes(inode_data[0..2].try_into().unwrap())
}

/// Get the inode flags (u32 @ offset 32)
pub(crate) fn get_inode_flags(inode_data: &[u8]) -> u32 {
    if inode_data.len() < 36 {
        return 0;
    }
    u32::from_le_bytes(inode_data[32..36].try_into().unwrap())
}

/// Whether the inode is a symlink (mode & 0xF000 == 0xA000)
fn is_symlink_mode(mode: u16) -> bool {
    (mode & 0xF000) == 0xA000
}

/// Recursively parse the extent tree, returning the (physical start, physical end) range list of all leaf nodes
///
/// Supports depth=0 (leaf nodes) and depth>=1 (index nodes).
/// For index nodes, child blocks are read recursively and their extent entries parsed.
fn parse_extent_tree<F>(
    read_fn: &mut F,
    lp: &LpTranslator,
    sb: &Ext4Superblock,
    i_block_data: &[u8],
) -> Result<Vec<(u64, u64)>, String>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
{
    if i_block_data.len() < 12 {
        return Ok(vec![]);
    }
    let magic = u16::from_le_bytes(i_block_data[0..2].try_into().unwrap());
    if magic != EXTENT_HEADER_MAGIC {
        return Ok(vec![]);
    }
    let entries = u16::from_le_bytes(i_block_data[2..4].try_into().unwrap());
    let depth = u16::from_le_bytes(i_block_data[6..8].try_into().unwrap());
    let block_size = sb.block_size as u64;

    let mut ranges = Vec::new();

    for i in 0..entries {
        let off = 12 + (i as usize) * 12;
        if off + 12 > i_block_data.len() {
            break;
        }
        let _lblock = u32::from_le_bytes(i_block_data[off..off + 4].try_into().unwrap());
        let len = u16::from_le_bytes(i_block_data[off + 4..off + 6].try_into().unwrap());
        let start_hi = u16::from_le_bytes(i_block_data[off + 6..off + 8].try_into().unwrap());
        let start_lo = u32::from_le_bytes(i_block_data[off + 8..off + 12].try_into().unwrap());
        let pblock = ((start_hi as u64) << 32) | (start_lo as u64);

        if depth == 0 {
            // Leaf node: collect the physical range directly
            let start = pblock * block_size;
            let end = (pblock + len as u64) * block_size;
            ranges.push((start, end));
        } else {
            // Index node: read the child block and parse it recursively
            let child_offset = pblock * block_size;
            let fragments = lp.translate_range(child_offset, block_size);
            let mut child_data = Vec::new();
            for (abs_off, frag_len) in fragments {
                let chunk = read_fn(abs_off, frag_len)?;
                child_data.extend_from_slice(&chunk);
            }
            let child_ranges = parse_extent_tree(read_fn, lp, sb, &child_data)?;
            ranges.extend_from_slice(&child_ranges);
        }
    }
    Ok(ranges)
}

/// Read all data blocks of an inode (via extent + LP translation)
/// Handles three cases:
///   1. EXT4_INODE_FLAG_EXTENTS → standard extent-tree read (supports depth=0/1)
///   2. symlink (no EXTENTS) → inline data (i_block area, up to 60 bytes)
///   3. empty directory/file (no EXTENTS, size=0) → returns empty
pub(crate) fn read_inode_data<F>(
    read_fn: &mut F,
    lp: &LpTranslator,
    sb: &Ext4Superblock,
    inode_data: &[u8],
) -> Result<Vec<u8>, String>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
{
    let flags = get_inode_flags(inode_data);
    let mode = get_inode_mode(inode_data);
    let file_size = get_inode_size(inode_data);

    // Empty file/empty directory
    if file_size == 0 {
        return Ok(Vec::new());
    }

    // The i_block area needs at least 2 bytes to read the extent header magic (offset 40..42)
    if inode_data.len() < 42 {
        return Err(format!(
            "短读：inode 数据不足 42 字节，实际 {}",
            inode_data.len()
        ));
    }

    // symlink inline data: the target path is stored directly in the i_block area (up to 60 bytes)
    if is_symlink_mode(mode) && (flags & EXT4_INODE_FLAG_EXTENTS) == 0 {
        let i_block = &inode_data[40..100.min(inode_data.len())];
        let symlink_len = (file_size as usize).min(60).min(i_block.len());
        return Ok(i_block[..symlink_len].to_vec());
    }

    // Non-symlink without extents: legacy block map (indirect blocks), not supported yet
    if (flags & EXT4_INODE_FLAG_EXTENTS) == 0 {
        return Err("inode 不使用 extents（不支持旧版 ext 格式）".into());
    }

    // i_block @ offset 40, 60 bytes
    let i_block = &inode_data[40..100.min(inode_data.len())];
    let magic = u16::from_le_bytes(i_block[0..2].try_into().unwrap());
    if magic != EXTENT_HEADER_MAGIC {
        // Inodes of vendor/overlay COW (copy-on-write) partitions may hold a non-standard magic;
        // return empty data instead of an error so ls/cat can handle it gracefully
        return Ok(Vec::new());
    }

    let ranges = parse_extent_tree(read_fn, lp, sb, i_block)?;

    let mut data = Vec::with_capacity(file_size as usize);
    for (start, end) in ranges {
        let read_len = end - start;
        let fragments = lp.translate_range(start, read_len);
        for (abs_off, frag_len) in fragments {
            let chunk = read_fn(abs_off, frag_len)?;
            data.extend_from_slice(&chunk);
        }
    }

    if data.len() > file_size as usize {
        data.truncate(file_size as usize);
    }
    Ok(data)
}

/// Read an inode's fscrypt policy (gate-2), from inline xattrs first, then the
/// external xattr block (`i_file_acl_lo`).
///
/// Returns `Ok(None)` when the inode is not encrypted. Errors are hard failures
/// (bad magic / overruns) per the absolute-defense rule.
pub(crate) fn read_inode_fscrypt_policy<F>(
    read_fn: &mut F,
    lp: &LpTranslator,
    sb: &Ext4Superblock,
    inode_raw: &[u8],
) -> Result<Option<crate::crypto::fscrypt_policy::FscryptPolicy>, String>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
{
    use crate::crypto::fscrypt_policy as fp;
    // Inline xattr area inside the inode body.
    if let Some(p) = fp::policy_from_inode_inline(inode_raw).map_err(|e| e.to_string())? {
        return Ok(Some(p));
    }
    // External xattr block.
    if let Some(block_num) = fp::inode_external_xattr_block(inode_raw).map_err(|e| e.to_string())? {
        let off = lp
            .logical_to_abs(block_num as u64 * sb.block_size as u64)
            .map_err(|e| e.to_string())?;
        let block = read_fn(off, sb.block_size as u64)?;
        return fp::policy_from_xattr_block(&block).map_err(|e| e.to_string());
    }
    Ok(None)
}

/// Parse directory entries
pub(crate) fn parse_dir(data: &[u8]) -> Vec<DirEntry> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset + 8 <= data.len() {
        let inode = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
        let rec_len = u16::from_le_bytes(data[offset + 4..offset + 6].try_into().unwrap());
        if rec_len == 0 || rec_len as usize > data.len() - offset {
            break;
        }
        if inode != 0 {
            let name_len = data[offset + 6] as usize;
            let file_type = data[offset + 7];
            if offset + 8 + name_len > data.len() {
                break;
            }
            // Preserve the raw d_name bytes verbatim: fscrypt ciphertext names
            // are arbitrary bytes and MUST NOT pass through from_utf8_lossy.
            let name_raw = data[offset + 8..offset + 8 + name_len].to_vec();
            let name = String::from_utf8_lossy(&name_raw)
                .trim_end_matches('\0')
                .to_string();
            entries.push(DirEntry {
                inode,
                file_type,
                name,
                name_raw,
            });
        }
        offset += rec_len as usize;
    }
    entries
}

/// Resolve segment by segment down a path to the target inode
pub(crate) fn resolve_path<F>(
    read_fn: &mut F,
    lp: &LpTranslator,
    sb: &Ext4Superblock,
    start_inode: u32,
    path: &str,
) -> Result<u32, String>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
{
    let mut current_inode = start_inode;
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        let inode_data = read_inode(read_fn, lp, sb, current_inode)?;
        let dir_data = read_inode_data(read_fn, lp, sb, &inode_data)?;
        let entries = parse_dir(&dir_data);
        let found = entries
            .iter()
            .find(|e| e.name == segment)
            .ok_or_else(|| format!("未找到: '{}'", segment))?;
        current_inode = found.inode;
    }
    Ok(current_inode)
}

#[cfg(test)]
mod tests {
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
}
