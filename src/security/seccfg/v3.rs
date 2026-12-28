//! SecCfg V3 structure (44-byte header + SEJ encrypted segment + 4-byte endflag).
//!
//! Parsing, cipher identification and plaintext scoring are delegated to
//! `fs_toolkit::image::mtk::seccfg`; this wrapper keeps the legacy field names
//! and the project's software-SEJ write-back path.

use log::info;

use crate::security::sej::{
    sej_sec_cfg_hw_encrypt, sej_sec_cfg_hw_v3_encrypt, sej_sec_cfg_sw_encrypt,
};

use super::plain::{self, Plain};

pub(crate) struct SecCfgV3 {
    pub(crate) info_header: [u8; 16],
    pub(crate) magic: u32,
    pub(crate) seccfg_ver: u32,
    pub(crate) seccfg_size: u32,
    pub(crate) seccfg_enc_offset: u32,
    pub(crate) seccfg_enc_len: u32,
    pub(crate) sw_sec_lock_try: u8,
    pub(crate) sw_sec_lock_done: u8,
    pub(crate) page_size: u16,
    pub(crate) page_count: u32,
    pub(crate) seccfg_attr: u32,
    pub(crate) seccfg_status: u32,
    pub(crate) siu_status: u32,
    pub(crate) endflag: u32,
    pub(crate) hwtype: String,
    pub(crate) imginfo: Vec<[u8; 0x68]>,
    pub(crate) plain: Option<Plain>,
    pub(crate) alt_layout: bool,
    pub(crate) seccfg_ext: Vec<u8>,
}

/// Build a valid synthetic V3 seccfg (SW cipher, single image name group).
pub(crate) fn synthetic_v3_image(locked: bool) -> Vec<u8> {
    let attr = if locked {
        SecCfgV3::ATTR_DEFAULT
    } else {
        SecCfgV3::ATTR_UNLOCK
    };
    let mut plain = vec![0u8; plain::PLAIN_HEAD_LEN];
    plain[..4].copy_from_slice(b"IIII");
    let names: &[&str] = &["preloader", "boot", "system"];
    for (i, n) in names.iter().enumerate() {
        let off = (i + 1) * plain::IMG_ENTRY_SIZE;
        plain[off..off + n.len()].copy_from_slice(n.as_bytes());
        plain[off + 32..off + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    }
    plain.extend_from_slice(&0x1234u32.to_le_bytes());
    plain.extend_from_slice(&plain::STATUS_COMPLETE.to_le_bytes());
    plain.extend_from_slice(&attr.to_le_bytes());
    plain.extend(std::iter::repeat_n(0xA5u8, plain::EXT_LEN));

    let enc = sej_sec_cfg_sw_encrypt(&plain).expect("SW encryption should not fail");
    let size = 0x2C + enc.len() + 4;
    let mut out = Vec::new();
    out.extend_from_slice(b"AND_SECCFG_v\0\0\0\0");
    out.extend_from_slice(&SecCfgV3::MAGIC.to_le_bytes());
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&(size as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0x0100_0000u32.to_le_bytes());
    out.push(0);
    out.push(0);
    out.extend_from_slice(&0x200u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&enc);
    out.extend_from_slice(&SecCfgV3::ENDFLAG.to_le_bytes());
    while !out.len().is_multiple_of(0x200) {
        out.push(0);
    }
    out
}

impl SecCfgV3 {
    pub(crate) const MAGIC: u32 = 0x4D4D4D4D;
    pub(crate) const ENDFLAG: u32 = 0x45454545;
    pub(crate) const ATTR_UNLOCK: u32 = 0x44444444;
    pub(crate) const ATTR_DEFAULT: u32 = 0x33333333;

    pub(crate) fn parse(data: &[u8]) -> Result<SecCfgV3, String> {
        let v3 = super::parse_v3_image(data)?;
        let h = &v3.header;
        let plain = v3.plain.clone();
        let attr = plain.as_ref().map(|p| p.attr).unwrap_or(0);
        let status = plain.as_ref().map(|p| p.status).unwrap_or(0);
        let siu_status = plain.as_ref().map(|p| p.siu_status).unwrap_or(0);
        let hwtype = v3.hwtype.clone().unwrap_or_default();
        if let Some(p) = &plain
            && p.marker_offset != 0
        {
            log::warn!("seccfg V3 uses the special 0x850 layout; view-only, writes are forbidden");
        }
        info!(
            "seccfg V3 parsed: hwtype={}, attr=0x{:08X}, status=0x{:08X}",
            hwtype, attr, status
        );
        Ok(SecCfgV3 {
            info_header: h.info_header,
            magic: h.magic,
            seccfg_ver: h.seccfg_ver,
            seccfg_size: h.seccfg_size,
            seccfg_enc_offset: h.seccfg_enc_offset,
            seccfg_enc_len: h.seccfg_enc_len,
            sw_sec_lock_try: h.sw_sec_lock_try,
            sw_sec_lock_done: h.sw_sec_lock_done,
            page_size: h.page_size,
            page_count: h.page_count,
            seccfg_attr: attr,
            seccfg_status: status,
            siu_status,
            endflag: h.endflag,
            hwtype,
            imginfo: v3.imginfo().iter().map(|i| i.raw).collect(),
            plain,
            alt_layout: v3.alt_layout,
            seccfg_ext: v3.plain.as_ref().map(|p| p.ext.clone()).unwrap_or_default(),
        })
    }

    pub(crate) fn create(&self, lockflag: &str, partition_size: usize) -> Result<Vec<u8>, String> {
        if self.alt_layout {
            return Err(
                "This device's seccfg uses the special 0x850 layout; automatic rewriting is not yet supported (use 'zyb seccfg info' to inspect)"
                    .to_string(),
            );
        }
        let new_attr = if lockflag == "unlock" {
            if self.seccfg_attr != Self::ATTR_DEFAULT
                && self.seccfg_attr != 0x6003
                && self.seccfg_attr != 0x6002
                && self.seccfg_attr != 0x6001
                && self.seccfg_attr != 0x6000
            {
                return Err("Cannot find the unlocked state".to_string());
            }
            Self::ATTR_UNLOCK
        } else if lockflag == "lock" {
            if self.seccfg_attr != Self::ATTR_UNLOCK {
                return Err("Cannot find the locked state".to_string());
            }
            Self::ATTR_DEFAULT
        } else {
            return Err("Invalid lockflag".to_string());
        };

        let new_enc_len: u32 = if lockflag == "unlock" {
            0x07F20000
        } else {
            0x01000000
        };

        let mut inner = Vec::new();
        for img in &self.imginfo {
            inner.extend_from_slice(img);
        }
        inner.extend_from_slice(&self.siu_status.to_le_bytes());
        inner.extend_from_slice(&self.seccfg_status.to_le_bytes());
        inner.extend_from_slice(&new_attr.to_le_bytes());
        inner.extend_from_slice(&self.seccfg_ext);

        let enc_data = match self.hwtype.as_str() {
            "SW" => sej_sec_cfg_sw_encrypt(&inner)?,
            "V2" => sej_sec_cfg_hw_encrypt(&inner)?,
            "V3" => sej_sec_cfg_hw_v3_encrypt(&inner, false)?,
            "V4" => sej_sec_cfg_hw_v3_encrypt(&inner, true)?,
            _ => return Err(format!("Unsupported hwtype: {}", self.hwtype)),
        };

        let header = fs_toolkit::image::mtk::seccfg::SecCfgV3Header {
            info_header: self.info_header,
            magic: self.magic,
            seccfg_ver: self.seccfg_ver,
            seccfg_size: self.seccfg_size,
            seccfg_enc_offset: self.seccfg_enc_offset,
            seccfg_enc_len: new_enc_len,
            sw_sec_lock_try: self.sw_sec_lock_try,
            sw_sec_lock_done: self.sw_sec_lock_done,
            page_size: self.page_size,
            page_count: self.page_count,
            endflag: self.endflag,
            encrypted: Vec::new(),
        };
        let mut result = fs_toolkit::image::mtk::seccfg::build_v3_image(&header, &enc_data)
            .map_err(|e| e.to_string())?;
        while result.len() < partition_size {
            result.push(0);
        }

        info!(
            "seccfg V3 modified: attr=0x{:08X} -> 0x{:08X}, enc_len=0x{:08X} -> 0x{:08X}",
            self.seccfg_attr, new_attr, self.seccfg_enc_len, new_enc_len
        );
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::sej::sej_sec_cfg_sw_encrypt;

    /// Build a valid V3 seccfg (SW cipher) for offline unit tests
    fn synth_v3(attr: u32, names: &[&str], ext_len: usize) -> Vec<u8> {
        let mut plain = vec![0u8; plain::PLAIN_HEAD_LEN];
        plain[..4].copy_from_slice(b"IIII");
        for (i, n) in names.iter().enumerate() {
            // Entry 0 is the marker block; image names start at entry 1
            let off = (i + 1) * plain::IMG_ENTRY_SIZE;
            plain[off..off + n.len()].copy_from_slice(n.as_bytes());
            plain[off + 32..off + 36].copy_from_slice(&(0x1000u32).to_le_bytes());
        }
        plain.extend_from_slice(&0x1234u32.to_le_bytes()); // siu_status (must be preserved on write-back)
        plain.extend_from_slice(&plain::STATUS_COMPLETE.to_le_bytes());
        plain.extend_from_slice(&attr.to_le_bytes());
        plain.extend(std::iter::repeat_n(0xA5u8, ext_len));

        let enc = sej_sec_cfg_sw_encrypt(&plain).unwrap();
        let size = 0x2C + enc.len() + 4;
        let mut out = Vec::new();
        out.extend_from_slice(b"AND_SECCFG_v\0\0\0\0");
        out.extend_from_slice(&0x4D4D_4D4Du32.to_le_bytes());
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&(size as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // enc_offset
        out.extend_from_slice(&0x0100_0000u32.to_le_bytes()); // enc_len
        out.push(0); // sw_sec_lock_try
        out.push(0); // sw_sec_lock_done
        out.extend_from_slice(&0x200u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&enc);
        out.extend_from_slice(&0x4545_4545u32.to_le_bytes());
        while !out.len().is_multiple_of(0x200) {
            out.push(0);
        }
        out
    }

    #[test]
    fn parse_sw_plain_subdivision() {
        let img = synth_v3(0x3333_3333, &["preloader", "boot", "system"], 0x1004);
        let v3 = SecCfgV3::parse(&img).expect("Should parse successfully");
        assert_eq!(v3.hwtype, "SW");
        assert!(v3.seccfg_attr == 0x3333_3333);
        assert!(!v3.alt_layout);
        let p = v3.plain.as_ref().unwrap();
        assert_eq!(p.marker.label(), "IIII");
        assert!(p.score >= 75, "score={}", p.score);
        // Extension area must be fully preserved
        assert_eq!(v3.seccfg_ext.len(), 0x1004);
        assert!(v3.seccfg_ext.iter().all(|&b| b == 0xA5));
        assert_eq!(v3.siu_status, 0x1234);
        assert_eq!(p.non_empty_names(), vec!["preloader", "boot", "system"]);
    }

    #[test]
    fn unlock_preserves_ext_and_updates_attr() {
        let img = synth_v3(0x3333_3333, &["boot", "recovery"], 0x1004);
        let v3 = SecCfgV3::parse(&img).unwrap();
        let out = v3.create("unlock", img.len()).unwrap();

        let v3b = SecCfgV3::parse(&out).expect("A written-back result should be parseable again");
        assert_eq!(v3b.seccfg_attr, SecCfgV3::ATTR_UNLOCK);
        assert_eq!(v3b.hwtype, "SW");
        // Extension area must not be truncated (the old implementation always wrote an empty Vec)
        assert_eq!(v3b.seccfg_ext.len(), 0x1004);
        assert!(v3b.seccfg_ext.iter().all(|&b| b == 0xA5));
        // SIU status bits must be preserved verbatim (the old implementation wrote 0, clearing the SIU update flag)
        assert_eq!(v3b.siu_status, 0x1234);
    }

    #[test]
    fn lock_rejects_locked_attr() {
        // Running lock on an already-locked device should fail immediately (avoid pointless re-signing)
        let img = synth_v3(0x3333_3333, &["boot"], 0x1004);
        let v3 = SecCfgV3::parse(&img).unwrap();
        assert!(
            v3.create("lock", img.len()).is_err(),
            "Should not re-lock when already locked"
        );
    }

    #[test]
    fn info_report_roundtrip() {
        let img = synth_v3(0x4444_4444, &["boot", "system", "vendor"], 0x1004);
        let text = crate::security::seccfg::info::seccfg_report(&img).unwrap();
        assert!(text.contains("V3"));
        assert!(text.contains("Unlocked"));
        assert!(text.contains("system"));
        assert!(text.contains("/100"));
    }

    #[test]
    fn unknown_format_reports_error() {
        assert!(SecCfgV3::parse(&[0u8; 64]).is_err());
        assert!(crate::security::seccfg::info::seccfg_report(&[0u8, 1, 2, 3]).is_err());
    }
}
