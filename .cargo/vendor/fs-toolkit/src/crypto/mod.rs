//! 密码学层：零依赖验签（RSA PKCS#1 v1.5 SHA-256）+ fscrypt policy context 解析。
//! 用于 OTA payload metadata 签名验证；SHA256 摘要来自 crate::image::sha256。
//!
//! **边界**：`fscrypt_policy` 只解析 policy context 字节，**不做** AES / HKDF /
//! CTS / XTS —— 那些由调用方（mtkclient-rs）用成熟 crate 完成。

pub mod fscrypt_policy;
pub mod rsa;

pub use fscrypt_policy::{FscryptContext, FSCRYPT_XATTR_INDEX, FSCRYPT_XATTR_NAME};
pub use rsa::{extract_spki_from_cert, parse_rsa_public_key_der, verify_pkcs1_sha256};
