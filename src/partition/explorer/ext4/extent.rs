//! extent tree parsing and lblk-ordered block reads.

use super::super::lp::LpTranslator;
use super::EXTENT_HEADER_MAGIC;
use super::inode::get_inode_size;
use super::superblock::Ext4Superblock;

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
        return Err("extent tree depth exceeds 8 (suspected cycle)".into());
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
pub(super) fn read_inode_extent_blocks<F>(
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
        return Err("ext4 block_size is 0".into());
    }
    let total_blocks = file_size.div_ceil(block_size);
    // Defensive cap: never allocate an unbounded buffer from a corrupt i_size.
    if total_blocks > (1u64 << 24) {
        return Err(format!("inode file too large: {} blocks", total_blocks));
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
                    return Err("extent block read out of bounds".into());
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
