//! ext4 read layer: superblock geometry, inode lookup, extent tree, directory traversal and data reads.
//!
//! Split by responsibility; every `crate::partition::explorer::ext4::*` path is unchanged:
//! - `superblock`: superblock parsing (block size, inode geometry, UUID)
//! - `inode`: BGD lookup, inode fields, symlink mode check
//! - `extent`: logical→physical extent tree and lblk-ordered block reads
//! - `dir`: directory entry parsing and path resolution
//! - `data`: flat inode data and fscrypt data units
//! - `xattr`: fscrypt policy lookup (inline + external xattr block)

mod data;
mod dir;
mod extent;
mod inode;
mod superblock;
mod xattr;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

// ext4 on-disk constants shared by the submodules above.
const EXT4_MAGIC: u16 = 0xEF53;
const EXTENT_HEADER_MAGIC: u16 = 0xF30A;
pub(crate) const ROOT_INODE: u32 = 2;
pub(crate) const EXT4_INODE_FLAG_EXTENTS: u32 = 0x0008_0000;

pub(crate) use data::{read_inode_data, read_inode_data_units};
pub(crate) use dir::{DirEntry, parse_dir, resolve_path};
pub(crate) use inode::{get_inode_flags, get_inode_mode, get_inode_size, read_inode};
pub(crate) use superblock::{Ext4Superblock, read_ext4_superblock};
pub(crate) use xattr::read_inode_fscrypt_policy;

// Kept on the module surface (was `pub(crate)` in the old `ext4.rs`); not referenced in-crate today.
#[allow(unused_imports)]
pub(crate) use extent::ExtentMap;

// Re-exported for `tests.rs` (`use super::*`): the LP translator used by the extent tests.
#[allow(unused_imports)]
pub(crate) use super::lp::LpTranslator;
