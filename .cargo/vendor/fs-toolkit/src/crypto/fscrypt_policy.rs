//! fscrypt（FBE）policy context 解析 —— **只解析，不做密码学**。
//!
//! 职责边界：本仓只负责把磁盘上的原始字节原封不动交给调用方；
//! AES / HKDF / CTS(CbcCs3) / XTS 全部由 mtkclient-rs 侧用成熟 crate 完成。
//!
//! fscrypt policy 以扩展属性 `c`（name index **9**）挂在目标 inode 上，
//! 值是 policy context 二进制：
//!
//! ```text
//! v1（28 字节，磁盘 context version = FSCRYPT_CONTEXT_V1 = 1）
//!   version(1)=1 | contents_mode(1) | filenames_mode(1) | flags(1)
//!   master_key_descriptor(8) | nonce(16)
//!
//! v2（40 字节，磁盘 context version = FSCRYPT_CONTEXT_V2 = 2）
//!   version(1)=2 | contents_mode(1) | filenames_mode(1) | flags(1)
//!   reserved(4) | master_key_identifier(16) | nonce(16)
//! ```
//!
//! 注意区分两套 version 常量（极易混淆）：
//! - 用户态 ioctl `fscrypt_policy_v1`：version = `FSCRYPT_POLICY_V1` = **0**；
//! - 磁盘 xattr `fscrypt_context_v1`：version = `FSCRYPT_CONTEXT_V1` = **1**。
//!
//! 本文件解析的是磁盘 context，故 v1 的 version 字节为 1。
//!
//! v1/v2 的 nonce 均为 `FSCRYPT_FILE_NONCE_SIZE` = **16** 字节；
//! v1 的 key 字段是 8 字节 descriptor，v2 才是 16 字节 identifier。

use crate::error::{Error, Result};

/// fscrypt policy 的扩展属性名（明文名，无前缀）。
pub const FSCRYPT_XATTR_NAME: &str = "c";
/// fscrypt policy 的扩展属性 name index（ext4 `e_name_index`）。
pub const FSCRYPT_XATTR_INDEX: u8 = 9;

/// v1 policy context 长度。
pub const FSCRYPT_CONTEXT_V1_LEN: usize = 28;
/// v2 policy context 长度。
pub const FSCRYPT_CONTEXT_V2_LEN: usize = 40;

/// `flags` 位定义（与 Android fscrypt 一致）。
pub const FSCRYPT_FLAG_PAD_4: u8 = 0x00;
pub const FSCRYPT_FLAG_PAD_8: u8 = 0x01;
pub const FSCRYPT_FLAG_PAD_16: u8 = 0x02;
/// DIRECT_KEY：per-mode key，keysetup 用 context 3，本工具链不支持（内核 FSCRYPT_POLICY_FLAG_DIRECT_KEY）。
pub const FSCRYPT_FLAG_DIRECT_KEY: u8 = 0x04;
/// IV 使用 inode 号 + 逻辑块号（64 位）。
pub const FSCRYPT_FLAG_IV_INO_LBLK_64: u8 = 0x08;
/// IV 使用 inode 号 + 逻辑块号（32 位，需叠加 SipHash-2-4）。
pub const FSCRYPT_FLAG_IV_INO_LBLK_32: u8 = 0x10;

/// 已解析的 fscrypt policy context。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FscryptContext {
    /// 1 或 2。
    pub version: u8,
    /// 内容加密模式（1=AES-256-XTS 等）。
    pub contents_mode: u8,
    /// 文件名加密模式（1=AES-256-CTS 等）。
    pub filenames_mode: u8,
    /// 原始 flags 字节。
    pub flags: u8,
    /// master key 标识（16 字节）；v1 为 8 字节 descriptor 放低 8 字节，高 8 字节补 0。
    pub master_key_identifier: [u8; 16],
    /// nonce：v1/v2 均为 16 字节（FSCRYPT_FILE_NONCE_SIZE）。
    pub nonce: Vec<u8>,
}

impl FscryptContext {
    /// 是否为 per-mode key（需要 fs_uuid 参与 HKDF 派生）。
    pub fn is_per_mode(&self) -> bool {
        self.flags & (FSCRYPT_FLAG_IV_INO_LBLK_64 | FSCRYPT_FLAG_IV_INO_LBLK_32) != 0
    }

    /// IV 是否使用 64 位 inode+块号。
    pub fn iv_ino_lblk_64(&self) -> bool {
        self.flags & FSCRYPT_FLAG_IV_INO_LBLK_64 != 0
    }

    /// IV 是否使用 32 位 inode+块号（需叠加 SipHash-2-4）。
    pub fn iv_ino_lblk_32(&self) -> bool {
        self.flags & FSCRYPT_FLAG_IV_INO_LBLK_32 != 0
    }

    /// 是否使用 DIRECT_KEY（内核 `FSCRYPT_POLICY_FLAG_DIRECT_KEY`，本工具链不支持）。
    pub fn direct_key(&self) -> bool {
        self.flags & FSCRYPT_FLAG_DIRECT_KEY != 0
    }
}

/// 解析 fscrypt policy context 原始字节。
pub fn parse_context(bytes: &[u8]) -> Result<FscryptContext> {
    if bytes.is_empty() {
        return Err(Error::msg("fscrypt context 为空"));
    }
    let version = bytes[0];
    match version {
        1 => {
            // 磁盘 context v1：4B header + 8B master_key_descriptor + 16B nonce = 28B。
            // 对齐内核 struct fscrypt_context_v1（FSCRYPT_FILE_NONCE_SIZE = 16）。
            if bytes.len() < FSCRYPT_CONTEXT_V1_LEN {
                return Err(Error::msg(format!(
                    "fscrypt v1 context 长度不足（{} < {FSCRYPT_CONTEXT_V1_LEN}）",
                    bytes.len()
                )));
            }
            let mut key_id = [0u8; 16];
            // descriptor 只有 8 字节，放 identifier 低 8 字节，高 8 字节保持 0。
            key_id[..8].copy_from_slice(&bytes[4..12]);
            Ok(FscryptContext {
                version,
                contents_mode: bytes[1],
                filenames_mode: bytes[2],
                flags: bytes[3],
                master_key_identifier: key_id,
                nonce: bytes[12..28].to_vec(), // 16B nonce
            })
        }
        2 => {
            if bytes.len() < FSCRYPT_CONTEXT_V2_LEN {
                return Err(Error::msg(format!(
                    "fscrypt v2 context 长度不足（{} < {FSCRYPT_CONTEXT_V2_LEN}）",
                    bytes.len()
                )));
            }
            let mut key_id = [0u8; 16];
            key_id.copy_from_slice(&bytes[8..24]);
            Ok(FscryptContext {
                version,
                contents_mode: bytes[1],
                filenames_mode: bytes[2],
                flags: bytes[3],
                master_key_identifier: key_id,
                nonce: bytes[24..40].to_vec(),
            })
        }
        other => Err(Error::msg(format!(
            "不支持的 fscrypt context 版本: {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v1() -> Vec<u8> {
        // 对齐内核 struct fscrypt_context_v1：version=1 + 4B header + 8B descriptor + 16B nonce
        let mut v = vec![1u8]; // version = FSCRYPT_CONTEXT_V1
        v.push(1); // contents_mode = AES-256-XTS
        v.push(4); // filenames_mode = AES-256-CTS (内核 FSCRYPT_MODE_AES_256_CTS = 4)
        v.push(0); // flags
        v.extend_from_slice(&[0x11u8; 8]); // master_key_descriptor (8B)
        v.extend_from_slice(&[0x22u8; 16]); // nonce (FSCRYPT_FILE_NONCE_SIZE = 16)
        v
    }

    fn v2() -> Vec<u8> {
        let mut v = vec![2u8]; // version = FSCRYPT_CONTEXT_V2
        v.push(1); // contents_mode
        v.push(4); // filenames_mode = AES-256-CTS (内核 FSCRYPT_MODE_AES_256_CTS = 4)
        v.push(0x08); // flags = IV_INO_LBLK_64
        v.extend_from_slice(&[0u8; 4]); // reserved
        v.extend_from_slice(&[0x33u8; 16]); // master key id
        v.extend_from_slice(&[0x44u8; 16]); // nonce (16B)
        v
    }

    #[test]
    fn xattr_name_and_index_are_locked() {
        assert_eq!(FSCRYPT_XATTR_NAME, "c");
        assert_eq!(FSCRYPT_XATTR_INDEX, 9);
    }

    #[test]
    fn parse_v1_context() {
        let c = parse_context(&v1()).unwrap();
        assert_eq!(c.version, 1); // 磁盘 context v1 的 version 是 1，不是 0
        assert_eq!(c.contents_mode, 1);
        assert_eq!(c.filenames_mode, 4); // AES-256-CTS
        assert_eq!(c.flags, 0);
        // descriptor 8B 放低 8 字节，高 8 字节补 0
        let mut expect_id = [0u8; 16];
        expect_id[..8].copy_from_slice(&[0x11u8; 8]);
        assert_eq!(c.master_key_identifier, expect_id);
        assert_eq!(c.nonce, vec![0x22u8; 16]); // 16B nonce
        assert!(!c.is_per_mode());
        assert!(!c.direct_key());
    }

    #[test]
    fn parse_v2_context() {
        let c = parse_context(&v2()).unwrap();
        assert_eq!(c.version, 2);
        assert_eq!(c.filenames_mode, 4); // AES-256-CTS
        assert_eq!(c.master_key_identifier, [0x33u8; 16]);
        assert_eq!(c.nonce.len(), 16);
        assert!(c.is_per_mode());
        assert!(c.iv_ino_lblk_64());
        assert!(!c.iv_ino_lblk_32());
        assert!(!c.direct_key());
    }

    #[test]
    fn direct_key_flag_is_recognized() {
        // 0x04 是内核 FSCRYPT_POLICY_FLAG_DIRECT_KEY，不是 "UNIQUE_IDENTIFIER"。
        let mut v = v2();
        v[3] = FSCRYPT_FLAG_DIRECT_KEY;
        let c = parse_context(&v).unwrap();
        assert!(c.direct_key());
        assert_eq!(c.flags, 0x04);
    }

    #[test]
    fn truncated_and_unknown_version_rejected() {
        assert!(parse_context(&[]).is_err());
        assert!(parse_context(&[1u8; 10]).is_err());
        assert!(parse_context(&[2u8; 20]).is_err());
        assert!(parse_context(&[9u8; 40]).is_err());
    }
}
