//! Collect real device facts (chip, preloader/DA version, GPT digest) from a
//! live `DAXFlash` session for telemetry records.
//!
//! Fields are filled only from data actually observed; anything not obtained
//! stays `None` (never guessed).

use super::event::SessionFacts;

/// Gather facts from the current device session.
pub fn from_da(da: &crate::da::DAXFlash<'_>) -> SessionFacts {
    let hw_code = da.preloader.chip.as_ref().map(|c| c.hw_code);
    let chip = da.preloader.chip.as_ref().map(|c| {
        c.name
            .split('/')
            .next()
            .unwrap_or(c.name)
            .to_ascii_uppercase()
    });
    let preloader_ver = da.preloader.hw_sw_ver.map(|w| {
        format!(
            "bl{:02X}.{:04X}",
            da.preloader.bl_ver.unwrap_or(0),
            w.get(1).copied().unwrap_or(0)
        )
    });
    let da_ver = da.da_file_data.as_ref().and_then(|data| {
        let hw = hw_code?;
        fs_toolkit::image::mtk::da::parse_da_header(data, hw)
            .ok()
            .map(|h| format!("v{}.{:04X}", if h.is_v6 { 6 } else { 5 }, h.sw_version))
    });
    let layout_digest = da.last_gpt_data.as_ref().map(|gpt| {
        let digest = crate::crypto::hash::Sha256::digest(gpt);
        digest[..4]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    });
    SessionFacts {
        chip,
        preloader_ver,
        da_ver,
        layout_digest,
    }
}
