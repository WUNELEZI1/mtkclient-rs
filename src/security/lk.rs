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
    let mut patched = input.to_vec();
    let mut outcomes = Vec::with_capacity(DEFAULT_RULES.len());
    for rule in DEFAULT_RULES {
        let offset = find_first(&patched, rule.needle);
        if let Some(off) = offset {
            patched[off..off + REPLACEMENT.len()].copy_from_slice(REPLACEMENT);
        }
        outcomes.push(RuleOutcome {
            category: rule.category,
            summary: rule.summary,
            offset,
        });
    }
    Ok(LkPatchResult {
        original: input.to_vec(),
        patched,
        outcomes,
    })
}

/// Render a human-readable patch report.
pub fn render_text(result: &LkPatchResult) -> String {
    let mut out = String::new();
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
}
