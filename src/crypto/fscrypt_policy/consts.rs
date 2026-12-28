//! Wire-format constants for the fscrypt `fscrypt_context` and ext4 xattrs.
//!
//! Values are fixed by Linux `include/uapi/linux/fscrypt.h` and the ext4 xattr
//! ABI; they are constants of the on-disk format, never computed at runtime.

#![allow(dead_code)]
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
