//! Offline MediaTek LK (Little Kernel) warning / unlock-state patcher.
//!
//! Rule set and replacement semantics are ported from `R0rt1z2/lkpatcher` 4.3.0
//! (GPL-3.0-or-later, compatible with this project). LK is a raw ARM/Thumb
//! binary, not an Android boot image: these rules match specific helper
//! prologues and are **not** a generic MediaTek unlock bypass. Only the first
//! occurrence of each signature is overwritten with `00 20 70 47` (Thumb
//! `movs r0, #0; bx lr`); unmatched rules are reported and never written.

const REPLACEMENT: &[u8] = &[0x00, 0x20, 0x70, 0x47];
/// Refuse to treat unexpectedly large files as LK images.
pub const MAX_LK_SIZE: usize = 32 * 1024 * 1024;
/// MTK image-header magic used by LK partition chains (`struct ImageHeader`).
pub const MTK_HEADER_MAGIC: u32 = 0x5888_1688;
/// Extended MTK image-header magic (64-bit sizes/addresses, 512-byte header).
pub const MTK_EXT_HEADER_MAGIC: u32 = 0x5889_1689;
const MTK_IMAGE_HEADER_SIZE: usize = 512;

/// Validated MTK LK image header details (inspired by `R0rt1z2/liblk`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LkHeaderInfo {
    pub name: String,
    pub data_offset: usize,
    pub data_size: usize,
    pub load_addr: u64,
    pub extended: bool,
    pub has_cert2: bool,
}

/// A single byte-signature rule.
#[derive(Debug, Clone, Copy)]
pub struct LkRule {
    pub category: &'static str,
    pub needle: &'static [u8],
    pub summary: &'static str,
}

/// Upstream lkpatcher 4.3.0 default rules (authoritative built-in set).
pub const DEFAULT_RULES: &[LkRule] = &[
    LkRule {
        category: "fastboot",
        needle: &[0x2d, 0xe9, 0xf0, 0x4f, 0xad, 0xf5, 0xac, 0x5d],
        summary: "force OPlus unlock-bit helper to return 0",
    },
    LkRule {
        category: "fastboot",
        needle: &[0xf0, 0xb5, 0xad, 0xf5, 0x92, 0x5d],
        summary: "force OPlus unlock-bit helper (alternate prologue) to return 0",
    },
    LkRule {
        category: "dm_verity",
        needle: &[0x30, 0xb5, 0x83, 0xb0, 0x02, 0xab, 0x00, 0x22],
        summary: "skip dm-verity warning helper",
    },
    LkRule {
        category: "orange_state",
        needle: &[
            0x08, 0xb5, 0x0a, 0x4b, 0x7b, 0x44, 0x1b, 0x68, 0x1b, 0x68, 0x02, 0x2b,
        ],
        summary: "skip orange-state warning helper",
    },
    LkRule {
        category: "orange_state",
        needle: &[
            0x08, 0xb5, 0x0e, 0x4b, 0x7b, 0x44, 0x1b, 0x68, 0x1b, 0x68, 0x02, 0x2b,
        ],
        summary: "skip orange-state warning helper (alternate literal pool)",
    },
    LkRule {
        category: "red_state",
        needle: &[0xf0, 0xb5, 0x00, 0x24, 0x89, 0xb0],
        summary: "skip red-state verification warning helper",
    },
];

/// Result of applying one rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleOutcome {
    pub category: &'static str,
    pub summary: &'static str,
    pub offset: Option<usize>,
}

/// Result of patching an LK image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LkPatchResult {
    pub original: Vec<u8>,
    pub patched: Vec<u8>,
    pub outcomes: Vec<RuleOutcome>,
    pub header: Option<LkHeaderInfo>,
    pub warnings: Vec<String>,
}

impl LkPatchResult {
    pub fn applied_count(&self) -> usize {
        self.outcomes.iter().filter(|o| o.offset.is_some()).count()
    }

    pub fn changed(&self) -> bool {
        self.applied_count() > 0
    }
}

fn find_first(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn cstr_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

/// Parse the MTK `ImageHeader` chain when present.
///
/// Returns `Ok(None)` for raw LK dumps without the MTK header. A present but
/// malformed/truncated header chain is rejected so we never patch a truncated
/// image or scan certificates as if they were code.
fn parse_mtk_chain(input: &[u8]) -> Result<Option<LkHeaderInfo>, String> {
    if input.len() < 4 || read_u32(input, 0) != Some(MTK_HEADER_MAGIC) {
        return Ok(None);
    }
    if input.len() < MTK_IMAGE_HEADER_SIZE {
        return Err("truncated MTK LK header (smaller than 512 bytes)".into());
    }
    let mut offset = 0usize;
    let mut first: Option<LkHeaderInfo> = None;
    let mut has_cert2 = false;
    let mut count = 0usize;
    while offset + MTK_IMAGE_HEADER_SIZE <= input.len() && count < 32 {
        if read_u32(input, offset) != Some(MTK_HEADER_MAGIC) {
            break;
        }
        let name = cstr_name(&input[offset + 8..offset + 40]);
        if name.is_empty() || !name.is_ascii() {
            return Err(format!("invalid MTK header name at offset 0x{offset:X}"));
        }
        let dsize_lo = u64::from(read_u32(input, offset + 4).unwrap_or(0));
        let extended = read_u32(input, offset + 48) == Some(MTK_EXT_HEADER_MAGIC);
        let (data_size, load_addr, hdr_size) = if extended {
            let dsize_hi = u64::from(read_u32(input, offset + 72).unwrap_or(0));
            let maddr = u64::from(read_u32(input, offset + 40).unwrap_or(0));
            let maddr_hi = u64::from(read_u32(input, offset + 76).unwrap_or(0));
            let hs = read_u32(input, offset + 52).unwrap_or(0) as usize;
            if !(MTK_IMAGE_HEADER_SIZE..=65536).contains(&hs) {
                return Err(format!("invalid extended MTK header size: {hs}"));
            }
            (dsize_lo | (dsize_hi << 32), maddr | (maddr_hi << 32), hs)
        } else {
            let maddr = u64::from(read_u32(input, offset + 40).unwrap_or(0));
            (dsize_lo, maddr, MTK_IMAGE_HEADER_SIZE)
        };
        let data_offset = offset
            .checked_add(hdr_size)
            .ok_or_else(|| "MTK header offset overflow".to_string())?;
        let size = usize::try_from(data_size)
            .map_err(|_| "MTK partition data size overflows usize".to_string())?;
        let end = data_offset
            .checked_add(size)
            .ok_or_else(|| "MTK partition end offset overflow".to_string())?;
        if end > input.len() {
            return Err(format!(
                "MTK partition '{name}' declares {size} bytes at 0x{data_offset:X}, beyond image size {}",
                input.len()
            ));
        }
        if name.starts_with("cert2") {
            has_cert2 = true;
        }
        if count == 0 {
            if !name.eq_ignore_ascii_case("lk") {
                return Err(format!(
                    "first MTK partition is '{name}', expected 'lk' (not an LK image?)"
                ));
            }
            first = Some(LkHeaderInfo {
                name: name.clone(),
                data_offset,
                data_size: size,
                load_addr,
                extended,
                has_cert2: false,
            });
        }
        let align = if extended {
            read_u32(input, offset + 68).unwrap_or(8).clamp(1, 4096) as usize
        } else {
            8
        };
        let next = if end % align == 0 {
            end
        } else {
            end + (align - end % align)
        };
        count += 1;
        if read_u32(input, offset + 64) == Some(1) && extended {
            break;
        }
        if next <= offset || next > input.len() {
            break;
        }
        offset = next;
    }
    let mut info =
        first.ok_or_else(|| "MTK header present but no lk partition found".to_string())?;
    info.has_cert2 = has_cert2;
    Ok(Some(info))
}

/// Verify the patch ledger: only matched rule prefixes changed and the result
/// matches a fresh replay over the original bytes.
pub fn verify_patch(result: &LkPatchResult) -> Result<(), String> {
    if result.outcomes.len() != DEFAULT_RULES.len() {
        return Err("LK patch outcome count does not match rule table".into());
    }
    let mut expected = result.original.clone();
    for (outcome, rule) in result.outcomes.iter().zip(DEFAULT_RULES.iter()) {
        let Some(off) = outcome.offset else { continue };
        if off + rule.needle.len() > result.original.len()
            || &result.original[off..off + rule.needle.len()] != rule.needle
            || &result.patched[off..off + REPLACEMENT.len()] != REPLACEMENT
        {
            return Err(format!(
                "LK patch verification failed for {} at 0x{off:X}",
                rule.category
            ));
        }
        expected[off..off + REPLACEMENT.len()].copy_from_slice(REPLACEMENT);
    }
    if expected != result.patched {
        return Err("LK patch changed bytes outside matched signatures".into());
    }
    Ok(())
}

/// Parse the MTK LK image header without patching (for `zpd match`/diagnostics).
pub fn inspect_header(input: &[u8]) -> Result<Option<LkHeaderInfo>, String> {
    parse_mtk_chain(input)
}

/// Apply all default rules to an LK image, returning both bytes and a report.
pub fn patch(input: &[u8]) -> Result<LkPatchResult, String> {
    if input.is_empty() {
        return Err("LK image is empty".to_string());
    }
    if input.len() > MAX_LK_SIZE {
        return Err(format!(
            "LK image too large ({} bytes > {}); refusing to treat as LK",
            input.len(),
            MAX_LK_SIZE
        ));
    }
    let header = parse_mtk_chain(input)?;
    let mut warnings = Vec::new();
    let (scan_start, scan_end) = match &header {
        Some(h) => (h.data_offset, h.data_offset + h.data_size),
        None => (0, input.len()),
    };
    if header.is_none() {
        warnings.push(
            "no MTK LK header (0x58881688) at offset 0; scanning whole file in raw mode".into(),
        );
    }
    let mut patched = input.to_vec();
    let mut outcomes = Vec::with_capacity(DEFAULT_RULES.len());
    for rule in DEFAULT_RULES {
        let offset =
            find_first(&patched[scan_start..scan_end], rule.needle).map(|off| off + scan_start);
        if let Some(off) = offset {
            patched[off..off + REPLACEMENT.len()].copy_from_slice(REPLACEMENT);
        }
        outcomes.push(RuleOutcome {
            category: rule.category,
            summary: rule.summary,
            offset,
        });
    }
    if header.as_ref().is_some_and(|h| h.has_cert2) {
        warnings.push(
            "LK image carries cert2; byte patches invalidate cert2 (SBC-enforcing devices may need cert bypass)"
                .into(),
        );
    }
    let result = LkPatchResult {
        original: input.to_vec(),
        patched,
        outcomes,
        header,
        warnings,
    };
    verify_patch(&result)?;
    Ok(result)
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

    #[test]
    fn rejects_empty_and_oversized_images() {
        assert!(patch(&[]).is_err());
        assert!(patch(&vec![0u8; MAX_LK_SIZE + 1]).is_err());
    }

    #[test]
    fn applies_first_occurrence_only_and_leaves_tail_intact() {
        let mut img = vec![0xAAu8; 64];
        let rule = DEFAULT_RULES[0];
        img[10..10 + rule.needle.len()].copy_from_slice(rule.needle);
        img[30..30 + rule.needle.len()].copy_from_slice(rule.needle);
        let res = patch(&img).unwrap();
        assert_eq!(res.outcomes[0].offset, Some(10));
        assert_eq!(&res.patched[10..14], REPLACEMENT);
        assert_eq!(&res.patched[14..18], &rule.needle[4..]);
        assert_eq!(&res.patched[30..30 + rule.needle.len()], rule.needle);
        assert!(res.changed());
    }

    #[test]
    fn no_match_returns_original_bytes() {
        let img = vec![0x55u8; 128];
        let res = patch(&img).unwrap();
        assert_eq!(res.original, res.patched);
        assert_eq!(res.applied_count(), 0);
        assert!(!res.changed());
        assert!(render_text(&res).contains("0 rule(s) applied"));
    }

    #[test]
    fn every_rule_matches_and_reports_category() {
        let mut img = Vec::new();
        for (i, rule) in DEFAULT_RULES.iter().enumerate() {
            img.extend_from_slice(&[0xCCu8; 4]);
            img.extend_from_slice(rule.needle);
            let _ = i;
        }
        let res = patch(&img).unwrap();
        assert_eq!(res.applied_count(), DEFAULT_RULES.len());
        for (o, rule) in res.outcomes.iter().zip(DEFAULT_RULES) {
            assert_eq!(o.category, rule.category);
            assert!(o.offset.is_some());
        }
    }

    fn push_header(out: &mut Vec<u8>, name: &str, data: &[u8], ext: bool) {
        let mut hdr = vec![0u8; MTK_IMAGE_HEADER_SIZE];
        hdr[0..4].copy_from_slice(&MTK_HEADER_MAGIC.to_le_bytes());
        hdr[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
        hdr[8..8 + name.len()].copy_from_slice(name.as_bytes());
        hdr[40..44].copy_from_slice(&0x4C40_0000u32.to_le_bytes());
        if ext {
            hdr[48..52].copy_from_slice(&MTK_EXT_HEADER_MAGIC.to_le_bytes());
            hdr[52..56].copy_from_slice(&(MTK_IMAGE_HEADER_SIZE as u32).to_le_bytes());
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
        let rule = DEFAULT_RULES[0];
        let mut lk_data = vec![0xAAu8; 128];
        lk_data[32..32 + rule.needle.len()].copy_from_slice(rule.needle);
        let mut img = Vec::new();
        push_header(&mut img, "lk", &lk_data, false);
        let mut cert_data = vec![0x55u8; 64];
        cert_data[8..8 + rule.needle.len()].copy_from_slice(rule.needle);
        push_header(&mut img, "cert2", &cert_data, false);
        let res = patch(&img).unwrap();
        let h = res.header.as_ref().unwrap();
        assert_eq!(h.name, "lk");
        assert_eq!(h.data_offset, MTK_IMAGE_HEADER_SIZE);
        assert_eq!(h.data_size, lk_data.len());
        assert!(h.has_cert2);
        assert_eq!(res.outcomes[0].offset, Some(MTK_IMAGE_HEADER_SIZE + 32));
        assert!(res.warnings.iter().any(|w| w.contains("cert2")));

        // A needle that only exists in cert2 data must not be matched.
        let mut lk_clean = vec![0xBBu8; 128];
        lk_clean[40..40 + rule.needle.len()].copy_from_slice(DEFAULT_RULES[2].needle);
        let mut img2 = Vec::new();
        push_header(&mut img2, "lk", &lk_clean, false);
        let mut cert_only = vec![0x55u8; 64];
        cert_only[8..8 + rule.needle.len()].copy_from_slice(rule.needle);
        push_header(&mut img2, "cert2", &cert_only, false);
        let res2 = patch(&img2).unwrap();
        assert_eq!(res2.outcomes[0].offset, None);
        assert!(res2.outcomes[2].offset.is_some());
    }

    #[test]
    fn rejects_truncated_or_wrong_mtk_headers() {
        let mut truncated = vec![0u8; MTK_IMAGE_HEADER_SIZE + 16];
        truncated[0..4].copy_from_slice(&MTK_HEADER_MAGIC.to_le_bytes());
        truncated[8..10].copy_from_slice(b"lk");
        truncated[4..8].copy_from_slice(&1000u32.to_le_bytes());
        assert!(patch(&truncated).is_err());

        let mut wrong = Vec::new();
        let data = vec![0xAAu8; 64];
        push_header(&mut wrong, "dtbo", &data, false);
        assert!(patch(&wrong).is_err());
    }
}
