//! MTK AllInOne DA header parsing — delegated to `fs_toolkit::image::mtk::da`.
//!
//! This module keeps the legacy tuple return shape used by the upload path and
//! the project-specific Carbonara / hash-check heuristics.

use log::{info, warn};

pub use fs_toolkit::image::mtk::da::DaRegion;

/// Parse an MTK DA header and return `(magic, regions, is_v6)`.
pub(crate) fn parse_da_header(
    da_data: &[u8],
    target_hw_code: u16,
) -> Result<(u32, Vec<DaRegion>, bool), String> {
    let header = fs_toolkit::image::mtk::da::parse_da_header(da_data, target_hw_code)
        .map_err(|e| e.to_string())?;
    for note in &header.warnings {
        warn!("{note}");
    }
    info!(
        "DA header parsed: index={} hw_code=0x{:04X} regions={} v6={} all_in_one={}",
        header.da_index,
        header.hw_code,
        header.regions.len(),
        header.is_v6,
        header.all_in_one
    );
    Ok((header.magic, header.regions, header.is_v6))
}

/// Carbonara vulnerability patch detection
/// Mirrors mtkclient Tools/da_parser.py
///
/// Returns true when the DA is patched (not vulnerable to Carbonara)
pub fn detect_carbonara_patch(da1_data: &[u8]) -> (bool, &'static str) {
    // Reuse the 5 patterns from the exploit registry so the two implementations do not drift
    // (this function used to check only 3 and missed "2nd DA address is invalid" and the V6 penumbra variant).
    for (i, p) in crate::exploit::registry::CARBONARA_PATTERNS
        .iter()
        .enumerate()
    {
        if da1_data.windows(p.len()).any(|w| w == *p) {
            return (true, CARBONARA_PATTERN_LABELS[i]);
        }
    }
    if da1_forces_da2_addr(da1_data) {
        return (
            true,
            "DA1 hardcodes the DA2 load address 0x40000000 (suspected hardening)",
        );
    }
    (false, "Carbonara vulnerable")
}

/// Readable labels for the 5 patterns (same order as `CARBONARA_PATTERNS`).
pub const CARBONARA_PATTERN_LABELS: [&str; 5] = [
    "V6 Carbonara patched (pattern 1)",
    "V6 Carbonara patched (pattern 2)",
    "V6 Carbonara patched (pattern 3, penumbra)",
    "V6 Carbonara patched (2nd DA address is invalid)",
    "V5 Carbonara patched",
];

/// A Carbonara-hardened DA1 hardcodes the DA2 load address to `0x40000000`, ignoring the host value.
pub const CARBONARA_FORCED_ADDR: u32 = 0x4000_0000;

/// Whether DA1 shows signs of forcing the DA2 load address to 0x40000000.
///
/// Two shapes:
/// - a literal in the constant pool (little-endian `00 00 00 40` / big-endian `40 00 00 00`);
/// - an ARM `MOVT rX, #0x4000` encoding (little-endian `00 00 40 E3`).
///
/// This is a **heuristic** only: 0x40000000 may just be an ordinary memory base constant, so
/// callers should treat it as "suspicious" (`Confidence::Low`), not as proof of a patch.
pub fn da1_forces_da2_addr(da1: &[u8]) -> bool {
    let le = CARBONARA_FORCED_ADDR.to_le_bytes();
    let be = CARBONARA_FORCED_ADDR.to_be_bytes();
    da1.windows(4).any(|w| w == le || w == be)
        || da1.windows(4).any(|w| w[2] == 0x40 && w[3] == 0xE3)
}

/// Hash check detection (whether the DA contains hash verification logic)
pub fn detect_hash_check(da1_data: &[u8]) -> (bool, &'static str) {
    // DA_HASH_MISMATCH error code 0xC0070004
    let hash_bytes = 0xC0070004u32.to_le_bytes();
    if da1_data.windows(4).any(|w| w == hash_bytes) {
        return (true, "Hash check v1 found");
    }
    // Alternative patterns from mtkclient
    if da1_data.windows(4).any(|w| w == b"\xCC\xF2\x07\x09") {
        return (true, "Hash check v2 found");
    }
    if da1_data
        .windows(6)
        .any(|w| &w[..2] == b"\x14\x2C" && w[4..6] == [0xFE, 0xE7])
    {
        return (true, "Hash check v3 found");
    }
    if da1_data
        .windows(8)
        .any(|w| w == b"\x04\x50\x00\xE3\x07\x50\x4C\xE3")
    {
        return (true, "Hash check v4 (V6) found");
    }
    if da1_data
        .windows(8)
        .any(|w| w == b"\x01\x10\x81\xE2\x00\x00\x51\xE1")
    {
        return (true, "Hash check v5 (V6) found");
    }
    (false, "No hash check detected")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exploit::registry::CARBONARA_PATTERNS;

    #[test]
    fn detect_carbonara_covers_all_five_patterns() {
        for (i, p) in CARBONARA_PATTERNS.iter().enumerate() {
            let mut da1 = vec![0u8; 32];
            da1.extend_from_slice(p);
            let (patched, label) = detect_carbonara_patch(&da1);
            assert!(patched, "pattern {} did not match: {:?}", i, label);
            assert_eq!(label, CARBONARA_PATTERN_LABELS[i]);
        }
    }

    #[test]
    fn detect_forced_da2_address_as_heuristic() {
        let mut da1 = vec![0u8; 16];
        da1.extend_from_slice(&CARBONARA_FORCED_ADDR.to_le_bytes());
        assert!(da1_forces_da2_addr(&da1));
        assert!(detect_carbonara_patch(&da1).0);
    }

    #[test]
    fn clean_da1_reports_vulnerable() {
        let da1 = vec![0x11u8; 128];
        let (patched, label) = detect_carbonara_patch(&da1);
        assert!(!patched);
        assert_eq!(label, "Carbonara vulnerable");
        assert!(!da1_forces_da2_addr(&da1));
    }
}
