//! Synthetic partition images used to populate the emulated device:
//! seccfg V3 (software SEJ) and vbmeta (valid AVB descriptors).

use fs_toolkit::crypto::sej::sej_sec_cfg_sw_encrypt;
use fs_toolkit::image::avb;
use fs_toolkit::image::mtk::seccfg::{ImgInfo, PlainMarker, build_v3_plain};

const SECCFG_MAGIC: u32 = 0x4D4D_4D4D;
const SECCFG_ENDFLAG: u32 = 0x4545_4545;
const ATTR_UNLOCK: u32 = 0x4444_4444;
const ATTR_DEFAULT: u32 = 0x3333_3333;
const STATUS_COMPLETE: u32 = 0;
const EXT_LEN: usize = 0x20;

/// Build a valid synthetic V3 seccfg image (44-byte header + SW-SEJ section).
pub fn seccfg_v3(locked: bool) -> Vec<u8> {
    let attr = if locked { ATTR_DEFAULT } else { ATTR_UNLOCK };
    let images: Vec<ImgInfo> = ["preloader", "boot", "system"]
        .iter()
        .map(|name| ImgInfo::new(name, &[0x1000]).expect("short image name"))
        .collect();
    let plain = build_v3_plain(
        &PlainMarker::Img.bytes(),
        &images,
        0x1234,
        STATUS_COMPLETE,
        attr,
        &[0xA5u8; EXT_LEN],
    )
    .expect("synthetic plaintext must encode");
    let enc = sej_sec_cfg_sw_encrypt(&plain).expect("SW encryption should not fail");
    let size = 0x2C + enc.len() + 4;
    let mut out = Vec::new();
    out.extend_from_slice(b"AND_SECCFG_v\0\0\0\0");
    out.extend_from_slice(&SECCFG_MAGIC.to_le_bytes());
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&(size as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0x0100_0000u32.to_le_bytes());
    out.push(0);
    out.push(0);
    out.extend_from_slice(&0x200u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&enc);
    out.extend_from_slice(&SECCFG_ENDFLAG.to_le_bytes());
    while !out.len().is_multiple_of(0x200) {
        out.push(0);
    }
    out
}

/// Build a valid synthetic vbmeta image with a boot descriptor and flags.
pub fn vbmeta(flags: u32, names: &[&str]) -> Vec<u8> {
    avb::synthetic_vbmeta(flags, names).unwrap_or_default()
}
