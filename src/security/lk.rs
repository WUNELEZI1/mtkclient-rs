//! Offline MediaTek LK (Little Kernel) warning / unlock-state patcher.
//!
//! Header parsing, rule scanning, first-occurrence byte patching and ledger
//! verification are delegated to `fs_toolkit::image::mtk::lk`. Only the
//! project-specific lkpatcher 4.3.0 rule table and report rendering live here.

#![allow(dead_code)]
use std::sync::LazyLock;

#[cfg(test)]
use fs_toolkit::image::mtk::lk::{LK_REPLACEMENT as REPLACEMENT, MTK_EXT_HEADER_MAGIC};
pub use fs_toolkit::image::mtk::lk::{
    LkHeaderInfo, LkPatchResult, LkRule, MTK_HEADER_MAGIC, apply_patch,
    parse_header as parse_lk_header, verify_patch as verify_with_rules,
};

/// Upstream lkpatcher 4.3.0 default rules (authoritative built-in set).
pub static DEFAULT_RULES: LazyLock<Vec<LkRule>> = LazyLock::new(|| {
    vec![
        LkRule::new(
            "fastboot",
            vec![0x2d, 0xe9, 0xf0, 0x4f, 0xad, 0xf5, 0xac, 0x5d],
            "force OPlus unlock-bit helper to return 0",
        ),
        LkRule::new(
            "fastboot",
            vec![0xf0, 0xb5, 0xad, 0xf5, 0x92, 0x5d],
            "force OPlus unlock-bit helper (alternate prologue) to return 0",
        ),
        LkRule::new(
            "dm_verity",
            vec![0x30, 0xb5, 0x83, 0xb0, 0x02, 0xab, 0x00, 0x22],
            "skip dm-verity warning helper",
        ),
        LkRule::new(
            "orange_state",
            vec![
                0x08, 0xb5, 0x0a, 0x4b, 0x7b, 0x44, 0x1b, 0x68, 0x1b, 0x68, 0x02, 0x2b,
            ],
            "skip orange-state warning helper",
        ),
        LkRule::new(
            "orange_state",
            vec![
                0x08, 0xb5, 0x0e, 0x4b, 0x7b, 0x44, 0x1b, 0x68, 0x1b, 0x68, 0x02, 0x2b,
            ],
            "skip orange-state warning helper (alternate literal pool)",
        ),
        LkRule::new(
            "red_state",
            vec![0xf0, 0xb5, 0x00, 0x24, 0x89, 0xb0],
            "skip red-state verification warning helper",
        ),
    ]
});

/// Parse the MTK LK image header without patching (for `zpd match`/diagnostics).
pub fn inspect_header(input: &[u8]) -> Result<Option<LkHeaderInfo>, String> {
    parse_lk_header(input).map_err(|e| e.to_string())
}

/// Verify the patch ledger against the default rule table.
pub fn verify_patch(result: &LkPatchResult) -> Result<(), String> {
    verify_with_rules(result, &DEFAULT_RULES).map_err(|e| e.to_string())
}

/// Apply all default rules to an LK image, returning both bytes and a report.
pub fn patch(input: &[u8]) -> Result<LkPatchResult, String> {
    apply_patch(input, &DEFAULT_RULES, false).map_err(|e| e.to_string())
}

/// Render a human-readable patch report.
pub fn render_text(result: &LkPatchResult) -> String {
    let mut out = String::new();
    match &result.header {
        Some(h) => out.push_str(&format!(
            "LK header: {} data=0x{:X}+0x{:X} load=0x{:X} {}\n",
            h.name,
            h.data_offset,
            h.data_size,
            h.load_addr,
            if h.extended { "extended" } else { "legacy" }
        )),
        None => out.push_str("LK header: none (raw mode)\n"),
    }
    out.push_str(&format!(
        "LK patch: {} rule(s) applied, {} skipped\n",
        result.applied_count(),
        result.outcomes.len() - result.applied_count()
    ));
    for o in &result.outcomes {
        match o.offset {
            Some(off) => out.push_str(&format!(
                "  [APPLIED] {:<13} @ 0x{:08X}  {}\n",
                o.category, off, o.summary
            )),
            None => out.push_str(&format!("  [MISS]    {:<13} {}\n", o.category, o.summary)),
        }
    }
    for warning in &result.warnings {
        out.push_str(&format!("  [WARN] {warning}\n"));
    }
    out.push_str("Note: fixed-signature patch only; not a universal unlock. Flash with `w lk <patched>` (M0 confirmation required).");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_header(out: &mut Vec<u8>, name: &str, data: &[u8], ext: bool) {
        let mut hdr = vec![0u8; 512];
        hdr[0..4].copy_from_slice(&MTK_HEADER_MAGIC.to_le_bytes());
        hdr[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
        hdr[8..8 + name.len()].copy_from_slice(name.as_bytes());
        hdr[40..44].copy_from_slice(&0x4C40_0000u32.to_le_bytes());
        if ext {
            hdr[48..52].copy_from_slice(&MTK_EXT_HEADER_MAGIC.to_le_bytes());
            hdr[52..56].copy_from_slice(&512u32.to_le_bytes());
            hdr[68..72].copy_from_slice(&8u32.to_le_bytes());
        }
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        while out.len() % 8 != 0 {
            out.push(0);
        }
    }

    #[test]
    fn parses_mtk_header_and_limits_scan_to_lk_data() {
        let rule = &DEFAULT_RULES[0];
        let mut lk_data = vec![0xAAu8; 128];
        lk_data[32..32 + rule.needle.len()].copy_from_slice(&rule.needle);
        let mut img = Vec::new();
        push_header(&mut img, "lk", &lk_data, false);
        let mut cert_data = vec![0x55u8; 64];
        cert_data[8..8 + rule.needle.len()].copy_from_slice(&rule.needle);
        push_header(&mut img, "cert2", &cert_data, false);
        let res = patch(&img).unwrap();
        let h = res.header.as_ref().unwrap();
        assert_eq!(h.name, "lk");
        assert_eq!(h.data_offset, 512);
        assert_eq!(h.data_size, lk_data.len());
        assert!(h.has_cert2);
        assert_eq!(res.outcomes[0].offset, Some(512 + 32));
        assert!(res.warnings.iter().any(|w| w.contains("cert2")));
    }

    #[test]
    fn applies_first_occurrence_only() {
        let mut img = vec![0xAAu8; 64];
        let rule = &DEFAULT_RULES[0];
        img[10..10 + rule.needle.len()].copy_from_slice(&rule.needle);
        img[30..30 + rule.needle.len()].copy_from_slice(&rule.needle);
        let res = patch(&img).unwrap();
        assert_eq!(res.outcomes[0].offset, Some(10));
        assert_eq!(&res.patched[10..14], &REPLACEMENT);
        assert_eq!(&res.patched[30..30 + rule.needle.len()], &rule.needle);
        assert!(res.changed());
    }
}
