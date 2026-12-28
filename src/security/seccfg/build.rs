//! SecCfg V4 header construction and HACC signing helpers.
//!
//! Header construction / padding are delegated to `fs_toolkit::image::mtk::seccfg`;
//! HACC signing stays here because it depends on the device DA backend.

use log::info;

use crate::da::DAXFlash;
use crate::security::sej::{
    sej_hacc_sign, sej_sec_cfg_hw_encrypt, sej_sec_cfg_sw_encrypt, with_backend,
};

use super::v4::SecCfgV4;

pub(crate) fn build_v4_header(
    v4: &SecCfgV4,
    lockflag: &str,
) -> Result<([u8; 28], u32, u32, u32), String> {
    let tk_v4 = fs_toolkit::image::mtk::seccfg::SecCfgV4 {
        magic: v4.magic,
        seccfg_ver: v4.seccfg_ver,
        seccfg_size: v4.seccfg_size,
        lock_state: v4.lock_state,
        dm_verity_state: v4.dm_verity_state,
        sboot_runtime: v4.sboot_runtime,
        endflag: v4.endflag,
        hwtype: v4.hwtype.clone(),
        hash: [0u8; 32],
    };
    let header = fs_toolkit::image::mtk::seccfg::build_v4_header(&tk_v4, lockflag)
        .map_err(|e| e.to_string())?;
    let (new_lock, new_dm, new_sboot) = match lockflag {
        "unlock" => (3u32, 0u32, 0u32),
        "lock" => (1u32, 0u32, 0u32),
        _ => return Err("Invalid lockflag".to_string()),
    };
    Ok((header, new_lock, new_dm, new_sboot))
}

pub(crate) fn sign_v4_digest(
    da: &mut DAXFlash,
    hwtype: &str,
    digest: &[u8; 32],
    hw_code: u16,
) -> Result<Vec<u8>, String> {
    let enc_hash = match hwtype {
        "SW" => {
            let enc = sej_sec_cfg_sw_encrypt(digest)?;
            let mut out = [0u8; 32];
            out.copy_from_slice(&enc[..32.min(enc.len())]);
            out.to_vec()
        }
        "V2" => match with_backend(da, || sej_hacc_sign(digest, hw_code, false)) {
            Ok(sig) => sig,
            Err(_) => {
                info!("[SECCFG] HACC unavailable; using V2 software encryption");
                let enc = sej_sec_cfg_hw_encrypt(digest)?;
                let mut out = [0u8; 32];
                out.copy_from_slice(&enc[..32.min(enc.len())]);
                out.to_vec()
            }
        },
        "V3" => with_backend(da, || sej_hacc_sign(digest, hw_code, false))?,
        "V4" => with_backend(da, || sej_hacc_sign(digest, hw_code, true))?,
        other => return Err(format!("Unsupported hwtype: {}", other)),
    };
    Ok(enc_hash)
}

pub(crate) fn pad_seccfg_image(
    header: &[u8; 28],
    enc_hash: &[u8],
    partition_size: usize,
) -> Result<Vec<u8>, String> {
    fs_toolkit::image::mtk::seccfg::pad_seccfg_image(header, enc_hash, partition_size)
        .map_err(|e| e.to_string())
}
