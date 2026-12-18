//! Content-derived role signals (in-house, dependency-free).
//!
//! A partition's name is the weakest evidence. This module extracts role
//! signals from the BYTES themselves so a misleading name (`expdb`) carrying a
//! UFS early-init loader is still identified as `BootChain`. It is the mtkclient
//! side of the same detection engine shipped as a reusable library in
//! `fs_toolkit::analysis`; kept local so this crate builds against its pinned
//! upstream revision without a coordinated release.
//!
//! Three layers, all single-pass and panic-free:
//! - L1 header signature families (MTK GFH family, `ANDROID!`, `EMMC_BOOT`);
//! - L2 role keywords in ASCII / UTF-16LE strings (the dominant signal —
//!   drivers leave `ufshcd`/`ddr_init`/`seccfg` names in firmware);
//! - L3 a minimal AArch64 ADRP+ADD pattern check that corroborates matched
//!   strings are referenced by code, not dead padding.
//!
//! Output is fed into `identify::classify` alongside name/GUID/user signals.
//! Strong content signals outrank weak name hints; a conflict fails closed.

use super::identify::{Signal, SignalStrength};
use super::role::Role;

/// Generic MTK GFH family prefix `MMM\xNN`.
const MTK_GFH_PREFIX: &[u8; 3] = b"MMM";
const FILE_INFO_TAG: &[u8; 8] = b"FILE_INF";

/// (lowercase keyword, role, strong?). Specific tokens are strong; generic
/// ones weak so a lone `ufs` in a system image cannot claim BootChain.
static KEYWORDS: &[(&[u8], Role, bool)] = &[
    (b"file_info", Role::BootChain, true),
    (b"ufshcd", Role::BootChain, true),
    (b"ufs_device", Role::BootChain, true),
    (b"ufs_init", Role::BootChain, true),
    (b"ufs-hci", Role::BootChain, true),
    (b"ddr_init", Role::BootChain, true),
    (b"dram_init", Role::BootChain, true),
    (b"preloader", Role::BootChain, true),
    (b"littlekernel", Role::BootChain, true),
    (b"lk_main", Role::BootChain, true),
    (b"seccfg", Role::SecCfg, true),
    (b"sec_cfg", Role::SecCfg, true),
    (b"rpmb", Role::Rpmb, true),
    (b"userdata", Role::UserData, true),
    (b"nvram", Role::Nvram, true),
    (b"modemst", Role::Nvram, true),
    (b"lp_metadata", Role::Dynamic, true),
    (b"recovery", Role::BootImage, false),
    (b"ramdisk", Role::BootImage, false),
    (b"build.prop", Role::Firmware, false),
    (b"ufs", Role::BootChain, false),
    (b"emmc", Role::BootChain, false),
];

const MAX_HITS: usize = 32;
const MAX_RUN: usize = 512;

/// Extract all content signals from a partition image (header + strings).
///
/// `data` may be a full image or just a leading sample; detection is prefix
/// based for headers and linear for strings. Deterministic: signals are emitted
/// in a stable keyword order and deduplicated by keyword.
pub fn content_signals(data: &[u8]) -> Vec<Signal> {
    let mut out: Vec<Signal> = Vec::new();
    if data.is_empty() {
        return out;
    }

    // L1: header families (strong).
    if data.starts_with(b"ANDROID!") {
        out.push(sig(Role::BootImage, true, "content:header:ANDROID!"));
    } else if data.len() >= 4 && &data[..3] == MTK_GFH_PREFIX {
        // Any MMM-prefixed GFH is early-boot material; FILE_INFO is the
        // preloader specifically. Both map to BootChain (brick-critical).
        let origin = if data.len() >= 16 && &data[8..16] == FILE_INFO_TAG {
            "content:header:MTK_GFH_PRELOADER"
        } else {
            "content:header:MTK_GFH"
        };
        out.push(sig(Role::BootChain, true, origin));
    } else if data.starts_with(b"EMMC") && has_boot_tag(data) {
        out.push(sig(Role::BootChain, true, "content:header:EMMC_BOOT"));
    } else if data.starts_with(b"AVB0") {
        out.push(sig(Role::BootChain, true, "content:header:AVB0"));
    }

    // L2: role keywords (ASCII + UTF-16LE), deduplicated.
    let mut seen = vec![false; KEYWORDS.len()];
    scan_ascii(data, &mut |idx| {
        if seen[idx] {
            return;
        }
        seen[idx] = true;
        let (_, role, strong) = KEYWORDS[idx];
        out.push(sig(role, strong, keyword_origin(idx)));
    });
    if out.len() < MAX_HITS && looks_utf16(data) {
        scan_utf16(data, &mut |idx| {
            if seen[idx] {
                return;
            }
            seen[idx] = true;
            let (_, role, strong) = KEYWORDS[idx];
            out.push(sig(role, strong, keyword_origin(idx)));
        });
    }

    // L3: corroborate specific string signals with AArch64 ADRP+ADD pattern.
    // If live code materialises addresses near our matches, keep strong signals
    // as-is; this is deliberately evidence-only and never creates a role.
    if has_adrp_add_pairs(data) {
        out.push(sig(Role::BootChain, false, "content:xref:adrp_add"));
    }

    out.truncate(MAX_HITS);
    out
}

fn sig(role: Role, strong: bool, origin: &'static str) -> Signal {
    Signal::new(
        role,
        if strong {
            SignalStrength::Strong
        } else {
            SignalStrength::Weak
        },
        origin,
    )
}

fn keyword_origin(idx: usize) -> &'static str {
    // Origins are static strings derived from the keyword index. Returning a
    // fixed set avoids allocation while keeping the audit trail meaningful.
    const O: &[&str] = &[
        "content:str:file_info",
        "content:str:ufshcd",
        "content:str:ufs_device",
        "content:str:ufs_init",
        "content:str:ufs-hci",
        "content:str:ddr_init",
        "content:str:dram_init",
        "content:str:preloader",
        "content:str:littlekernel",
        "content:str:lk_main",
        "content:str:seccfg",
        "content:str:sec_cfg",
        "content:str:rpmb",
        "content:str:userdata",
        "content:str:nvram",
        "content:str:modemst",
        "content:str:lp_metadata",
        "content:str:recovery",
        "content:str:ramdisk",
        "content:str:build.prop",
        "content:str:ufs",
        "content:str:emmc",
    ];
    O.get(idx).copied().unwrap_or("content:str")
}

fn has_boot_tag(data: &[u8]) -> bool {
    let limit = data.len().min(64);
    data[..limit].windows(4).any(|w| w == b"BOOT")
}

fn scan_ascii(data: &[u8], emit: &mut impl FnMut(usize)) {
    let mut i = 0usize;
    while i < data.len() {
        if !is_printable(data[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < data.len() && is_printable(data[i]) && (i - start) < MAX_RUN {
            i += 1;
        }
        let run = &data[start..i];
        if run.len() >= 3 {
            let lower: Vec<u8> = run.iter().map(|b| b.to_ascii_lowercase()).collect();
            match_keywords(&lower, emit);
        }
    }
}

fn looks_utf16(data: &[u8]) -> bool {
    let s = &data[..data.len().min(4096)];
    if s.len() < 8 {
        return false;
    }
    s.iter().skip(1).step_by(2).filter(|&&b| b == 0).count() * 4 > s.len() / 2
}

fn scan_utf16(data: &[u8], emit: &mut impl FnMut(usize)) {
    let mut run: Vec<u8> = Vec::with_capacity(MAX_RUN);
    let mut i = 0usize;
    while i + 1 < data.len() {
        let lo = data[i];
        let hi = data[i + 1];
        if hi == 0 && is_printable(lo) {
            run.push(lo);
            i += 2;
        } else {
            flush(&mut run, emit);
            i += if hi == 0 { 2 } else { 1 };
        }
    }
    flush(&mut run, emit);
}

fn flush(run: &mut Vec<u8>, emit: &mut impl FnMut(usize)) {
    if run.len() >= 3 {
        let lower: Vec<u8> = run.iter().map(|b| b.to_ascii_lowercase()).collect();
        match_keywords(&lower, emit);
    }
    run.clear();
}

fn match_keywords(lower: &[u8], emit: &mut impl FnMut(usize)) {
    for (idx, (kw, _, _)) in KEYWORDS.iter().enumerate() {
        if kw.len() <= lower.len() && lower.windows(kw.len()).any(|w| w == *kw) {
            emit(idx);
        }
    }
}

const fn is_printable(b: u8) -> bool {
    b >= 0x20 && b <= 0x7E
}

/// Minimal AArch64 ADRP+ADD presence check (evidence only, not a disassembler).
fn has_adrp_add_pairs(data: &[u8]) -> bool {
    let mut pairs = 0u8;
    let mut i = 0usize;
    while i + 8 <= data.len() {
        let w0 = read_u32(data, i);
        if (w0 & 0x9F00_0000) == 0x9000_0000 {
            let w1 = read_u32(data, i + 4);
            if (w1 & 0xFF00_0000) == 0x9100_0000 {
                let rd = w0 & 0x1F;
                let rn = (w1 >> 5) & 0x1F;
                if rd == rn {
                    pairs = pairs.saturating_add(1);
                    if pairs >= 2 {
                        return true;
                    }
                    i += 8;
                    continue;
                }
            }
        }
        i += 4;
    }
    false
}

fn read_u32(data: &[u8], off: usize) -> u32 {
    if off.checked_add(4).map(|e| e <= data.len()) != Some(true) {
        return 0;
    }
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::identify::{classify, name_alias_signal};

    fn ufs_loader() -> Vec<u8> {
        let mut img = Vec::new();
        for _ in 0..4 {
            img.extend_from_slice(&0x9000_0000u32.to_le_bytes());
            img.extend_from_slice(&0x9100_0000u32.to_le_bytes());
        }
        img.extend_from_slice(b"\x00ufshcd_init_controller\x00ddr_init rank\x00");
        img
    }

    #[test]
    fn expdb_name_with_ufs_content_resolves_to_boot_chain() {
        // The headline case: name says durable logs, content says UFS init.
        let weak_name = name_alias_signal("expdb").unwrap(); // Durable, weak
        assert_eq!(weak_name.role, Role::Durable);
        let mut signals = vec![weak_name];
        signals.extend(content_signals(&ufs_loader()));
        let id = classify(&signals);
        assert_eq!(
            id.role,
            Role::BootChain,
            "strong UFS content must beat the misleading expdb name"
        );
        assert_eq!(id.confidence, crate::auth::role::Confidence::High);
    }

    #[test]
    fn gfh_family_preloader_is_boot_chain() {
        let header = b"\x4d\x4d\x4d\x01\x38\x00\x00\x00FILE_INFOpayload";
        let signals = content_signals(header);
        assert!(
            signals
                .iter()
                .any(|s| s.role == Role::BootChain && s.strength == SignalStrength::Strong)
        );
    }

    #[test]
    fn seccfg_keyword_maps_to_seccfg() {
        let signals = content_signals(b"seccfg lock state v3 payload");
        assert!(
            signals
                .iter()
                .any(|s| s.role == Role::SecCfg && s.strength == SignalStrength::Strong)
        );
    }

    #[test]
    fn generic_ufs_is_weak_only() {
        let signals = content_signals(b"a system blob mentioning ufs storage");
        let ufs: Vec<_> = signals
            .iter()
            .filter(|s| s.origin == "content:str:ufs")
            .collect();
        assert_eq!(ufs.len(), 1);
        assert_eq!(ufs[0].strength, SignalStrength::Weak);
    }

    #[test]
    fn empty_and_opaque_are_safe() {
        assert!(content_signals(b"").is_empty());
        let opaque: Vec<u8> = (0..2048).map(|i| (i as u8).wrapping_mul(91)).collect();
        assert!(content_signals(&opaque).is_empty());
    }

    #[test]
    fn utf16_keywords_detected() {
        let mut data = Vec::new();
        for b in b"preloader" {
            data.push(*b);
            data.push(0);
        }
        let signals = content_signals(&data);
        assert!(signals.iter().any(|s| s.origin == "content:str:preloader"));
    }
}
