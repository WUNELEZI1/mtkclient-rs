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
    /// ext4 `s_uuid` (superblock byte offset 0x68, 16 bytes). Required by
    /// fscrypt IV_INO_LBLK_64/32 per-mode key derivation (info=mode||uuid).
    pub(crate) uuid: [u8; 16],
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
    // ext4 s_uuid lives at byte offset 0x68 of the superblock (which starts
    // at byte 1024 of the partition). `data` is the 1024-byte superblock.
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&data[0x68..0x78]);
    Ok(Ext4Superblock {
        block_size,
        inodes_per_group,
        inode_size: if inode_size == 0 { 128 } else { inode_size },
        bgd_entry_size,
        uuid,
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

/// One extent from an inode's extent tree, carrying its **logical block
/// number** (`ee_block`). This is what makes fragmented files decryptable:
/// fscrypt IVs and data placement must follow lblk, not physical order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExtentMap {
    /// Starting logical block number (file-relative, in fs blocks).
    pub(crate) lblk: u32,
    /// Starting physical block number.
    pub(crate) pblk: u64,
    /// Number of blocks (unwritten flag already stripped).
    pub(crate) len: u32,
    /// `ee_len & 0x8000`: logically present but physically unallocated.
    /// Its range must read as zeros and MUST NOT be fscrypt-decrypted.
    pub(crate) unwritten: bool,
}

/// Recursively parse the extent tree into logical→physical mappings.
///
/// Supports depth=0 (leaf `ext4_extent`) and depth>=1 (`ext4_extent_idx`
/// index nodes, read recursively). `ee_len & 0x8000` marks an unwritten
/// extent; real length is the low 15 bits. Index entries are parsed with the
/// correct `ext4_extent_idx` layout (`ei_block | ei_leaf_lo | ei_leaf_hi |
/// ei_unused`), not the leaf layout — the old code got child pblk wrong.
fn parse_extent_map<F>(
    read_fn: &mut F,
    lp: &LpTranslator,
    sb: &Ext4Superblock,
    i_block_data: &[u8],
    depth: u32,
) -> Result<Vec<ExtentMap>, String>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
{
    // Defensive: ext4 max real depth is small (<8); a cycle must not spin.
    if depth > 8 {
        return Err("extent tree 深度超过 8（疑似环）".into());
    }
    if i_block_data.len() < 12 {
        return Ok(vec![]);
    }
    let magic = u16::from_le_bytes(i_block_data[0..2].try_into().unwrap());
    if magic != EXTENT_HEADER_MAGIC {
        return Ok(vec![]);
    }
    let entries = u16::from_le_bytes(i_block_data[2..4].try_into().unwrap()) as usize;
    let node_depth = u16::from_le_bytes(i_block_data[6..8].try_into().unwrap());
    let block_size = sb.block_size as u64;

    let mut maps = Vec::new();
    for i in 0..entries {
        let off = 12 + i.saturating_mul(12);
        if off + 12 > i_block_data.len() {
            break;
        }
        if node_depth == 0 {
            // ext4_extent: ee_block(4) | ee_len(2) | ee_start_hi(2) | ee_start_lo(4)
            let ee_block = u32::from_le_bytes(i_block_data[off..off + 4].try_into().unwrap());
            let ee_len_raw = u16::from_le_bytes(i_block_data[off + 4..off + 6].try_into().unwrap());
            let ee_start_hi =
                u16::from_le_bytes(i_block_data[off + 6..off + 8].try_into().unwrap());
            let ee_start_lo =
                u32::from_le_bytes(i_block_data[off + 8..off + 12].try_into().unwrap());
            let unwritten = ee_len_raw & 0x8000 != 0;
            let len = (ee_len_raw & 0x7fff) as u32;
            let pblk = ((ee_start_hi as u64) << 32) | ee_start_lo as u64;
            maps.push(ExtentMap {
                lblk: ee_block,
                pblk,
                len,
                unwritten,
            });
        } else {
            // ext4_extent_idx: ei_block(4) | ei_leaf_lo(4) | ei_leaf_hi(2) | unused(2)
            let ei_leaf_lo = u32::from_le_bytes(i_block_data[off + 4..off + 8].try_into().unwrap());
            let ei_leaf_hi =
                u16::from_le_bytes(i_block_data[off + 8..off + 10].try_into().unwrap());
            let child_pblk = ((ei_leaf_hi as u64) << 32) | ei_leaf_lo as u64;
            let child_offset = child_pblk * block_size;
            let mut child_data = Vec::new();
            for (abs_off, frag_len) in lp.translate_range(child_offset, block_size) {
                let chunk = read_fn(abs_off, frag_len)?;
                child_data.extend_from_slice(&chunk);
            }
            let child = parse_extent_map(read_fn, lp, sb, &child_data, depth + 1)?;
            maps.extend_from_slice(&child);
        }
    }
    Ok(maps)
}

/// One fs data block of an inode, emitted in **logical** block order.
#[derive(Debug, Clone)]
pub(crate) struct InodeBlock {
    /// Logical block number (file-relative) — build the fscrypt IV from this.
    pub(crate) lblk: u64,
    /// Exactly `block_size` bytes. Zero-filled for holes / unwritten extents.
    pub(crate) data: Vec<u8>,
    /// True for hole or unwritten blocks: content is zeros, do NOT decrypt.
    pub(crate) is_zero: bool,
}

/// Read an extent-mapped inode as logical blocks (lblk-faithful).
///
/// Blocks are emitted for every logical block `0..ceil(size/block_size)`.
/// Gaps between extents (holes) and unwritten extents become zero blocks.
/// This replaces the old "concatenate extents in physical order" logic,
/// which silently corrupted fragmented files and broke fscrypt lblk IVs.
fn read_inode_extent_blocks<F>(
    read_fn: &mut F,
    lp: &LpTranslator,
    sb: &Ext4Superblock,
    inode_data: &[u8],
) -> Result<Vec<InodeBlock>, String>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
{
    let file_size = get_inode_size(inode_data);
    if file_size == 0 {
        return Ok(vec![]);
    }
    let block_size = sb.block_size as u64;
    if block_size == 0 {
        return Err("ext4 block_size 为 0".into());
    }
    let total_blocks = file_size.div_ceil(block_size);
    // Defensive cap: never allocate an unbounded buffer from a corrupt i_size.
    if total_blocks > (1u64 << 24) {
        return Err(format!("inode 文件过大: {} blocks", total_blocks));
    }

    let i_block = &inode_data[40..100.min(inode_data.len())];
    let mut maps = parse_extent_map(read_fn, lp, sb, i_block, 0)?;
    maps.sort_by_key(|m| m.lblk);

    let mut blocks = Vec::with_capacity(total_blocks as usize);
    let mut mi = 0usize; // monotonic cursor: extents are sorted by lblk
    for lb in 0..total_blocks {
        while mi < maps.len() && lb >= maps[mi].lblk as u64 + maps[mi].len as u64 {
            mi += 1;
        }
        let mut data = vec![0u8; block_size as usize];
        let mut is_zero = true;
        if let Some(m) = maps.get(mi)
            && lb >= m.lblk as u64
            && !m.unwritten
        {
            let pblk = m.pblk + (lb - m.lblk as u64);
            let off = pblk * block_size;
            let mut pos = 0usize;
            for (abs_off, frag_len) in lp.translate_range(off, block_size) {
                let chunk = read_fn(abs_off, frag_len)?;
                if pos + chunk.len() > data.len() {
                    return Err("extent 块读取越界".into());
                }
                data[pos..pos + chunk.len()].copy_from_slice(&chunk);
                pos += chunk.len();
            }
            is_zero = false;
        }
        blocks.push(InodeBlock {
            lblk: lb,
            data,
            is_zero,
        });
    }
    Ok(blocks)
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

    // Assemble in LOGICAL block order; holes / unwritten extents are zeros.
    // The old physical-order concatenation broke fragmented files.
    let blocks = read_inode_extent_blocks(read_fn, lp, sb, inode_data)?;
    let mut data = Vec::with_capacity(file_size as usize);
    for b in blocks {
        data.extend_from_slice(&b.data);
    }
    data.truncate(file_size as usize);
    Ok(data)
}

/// Read an inode's content as fscrypt **data units** with exact lblk, for
/// gate-2 content decryption (B1).
///
/// Each returned `(lblk, bytes, is_zero)` uses the real logical block number
/// from the extent tree, so a fragmented file decrypts correctly: the fscrypt
/// IV is built per data unit from `lblk`, never from file position. `is_zero`
/// marks a hole/unwritten block that is already plaintext zeros and MUST NOT
/// be XTS-decrypted. `unit` is the filesystem block size (Android default
/// 4096, matching the fscrypt data unit). Output is truncated to `i_size`.
pub(crate) fn read_inode_data_units<F>(
    read_fn: &mut F,
    lp: &LpTranslator,
    sb: &Ext4Superblock,
    inode_data: &[u8],
) -> Result<Vec<(u64, Vec<u8>, bool)>, String>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
{
    let flags = get_inode_flags(inode_data);
    if flags & EXT4_INODE_FLAG_EXTENTS == 0 {
        return Err("inode 不使用 extents（不支持旧版 ext 格式）".into());
    }
    if inode_data.len() < 42 {
        return Err("inode 数据不足 42 字节".into());
    }
    let i_block = &inode_data[40..100.min(inode_data.len())];
    if u16::from_le_bytes(i_block[0..2].try_into().unwrap()) != EXTENT_HEADER_MAGIC {
        return Ok(Vec::new());
    }
    let file_size = get_inode_size(inode_data);
    let mut out = Vec::new();
    for b in read_inode_extent_blocks(read_fn, lp, sb, inode_data)? {
        out.push((b.lblk, b.data, b.is_zero));
    }
    // Trim the tail unit to the exact inode size.
    let mut remaining = file_size as usize;
    for (_, bytes, _) in out.iter_mut() {
        if remaining >= bytes.len() {
            remaining -= bytes.len();
        } else {
            bytes.truncate(remaining);
            remaining = 0;
        }
    }
    Ok(out)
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
}
