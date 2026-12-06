//! fscrypt policy lookup for an inode (inline xattrs first, then the external xattr block).

use super::super::lp::LpTranslator;
use super::superblock::Ext4Superblock;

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
