//! directory entry parsing and path resolution.

use super::super::lp::LpTranslator;
use super::data::read_inode_data;
use super::inode::read_inode;
use super::superblock::Ext4Superblock;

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
            .ok_or_else(|| format!("Not found: '{}'", segment))?;
        current_inode = found.inode;
    }
    Ok(current_inode)
}
