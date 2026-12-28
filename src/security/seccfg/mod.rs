//! SecCfg handling module (bootloader unlock/lock).
//!
//! Structural parsing / plaintext scoring / V4 header construction are delegated to
//! `fs_toolkit::image::mtk::seccfg`. This module only adapts the project's SEJ
//! cipher backend and keeps the legacy `SecCfgV3` / `SecCfgV4` facade.

#[path = "build.rs"]
pub mod build;
#[path = "cmd.rs"]
pub mod cmd;
#[path = "info.rs"]
pub mod info;
#[path = "plain.rs"]
pub mod plain;
#[path = "v3.rs"]
pub mod v3;
#[path = "v4.rs"]
pub mod v4;

pub use cmd::{seccfg_info, seccfg_info_file};

use fs_toolkit::image::mtk::seccfg::{SecCfgImage, SejDecryptor};

use crate::security::sej::{
    sej_sec_cfg_hw_decrypt, sej_sec_cfg_hw_v3_decrypt, sej_sec_cfg_sw_decrypt,
};

/// Adapter exposing the project's SEJ decryption primitives to fs_toolkit.
pub(crate) struct ProjectSej;

impl SejDecryptor for ProjectSej {
    fn decrypt(&mut self, hwtype: &str, ciphertext: &[u8]) -> Option<Vec<u8>> {
        match hwtype {
            "SW" => sej_sec_cfg_sw_decrypt(ciphertext).ok(),
            "V2" => sej_sec_cfg_hw_v3_decrypt(ciphertext, false).ok(),
            "V3" => sej_sec_cfg_hw_decrypt(ciphertext).ok(),
            "V4" => sej_sec_cfg_hw_v3_decrypt(ciphertext, true).ok(),
            _ => None,
        }
    }
}

/// Parse a V3 seccfg image (including SEJ cipher detection via the project backend).
pub(crate) fn parse_v3_image(
    data: &[u8],
) -> Result<fs_toolkit::image::mtk::seccfg::SecCfgV3, String> {
    match SecCfgImage::parse_with(data, &mut ProjectSej).map_err(|e| e.to_string())? {
        SecCfgImage::V3(v3) => Ok(v3),
        SecCfgImage::V4(_) => Err("expected V3 seccfg, got V4".to_string()),
    }
}
