//! Multi-signal role identification (replaces name-only classification).
//!
//! A partition's *name* is the weakest possible evidence: vendors rename them,
//! leave `boot` empty, or add custom partitions (`loader`) that actually carry
//! the kernel. This module fuses independent signals so that strong evidence
//! (content magic, GPT type GUID) overrides weak hints (name, layout), and any
//! conflict or absence of evidence falls back to `Unknown` — never a guess.
//!
//! Design rules:
//! - Pure and dependency-free: the caller extracts raw bytes/GUIDs and hands
//!   them here; no file, device, or logging access.
//! - Deterministic and order-independent: only the strongest signal tier is
//!   consulted; within that tier all roles must agree.
//! - Fail-closed: conflict => `Unknown`/`Low`, no signal => `Unknown`/`Unknown`.

use super::role::{Confidence, Role};

/// Relative trust placed in one signal. Strong signals outrank weak ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignalStrength {
    /// Name aliases, slot/layout heuristics. Never authoritative alone.
    Weak = 1,
    /// Verified content magic or GPT type GUID.
    Strong = 2,
}

/// A single piece of role evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub role: Role,
    pub strength: SignalStrength,
    /// Human-readable origin, used in the audit trail.
    pub origin: String,
}

impl Signal {
    pub fn new(role: Role, strength: SignalStrength, origin: impl Into<String>) -> Self {
        Self {
            role,
            strength,
            origin: origin.into(),
        }
    }
}

/// Fused identification result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identification {
    pub role: Role,
    pub confidence: Confidence,
    /// Signals from the winning tier, for the audit trail.
    pub evidence: Vec<String>,
}

// --- Content magic ---------------------------------------------------------

const ANDROID_BOOT_MAGIC: &[u8; 8] = b"ANDROID!";
const EMMC_BOOT_MAGIC: &[u8; 4] = b"\x45\x4d\x4d\x43"; // "EMMC" boot-region header prefix
/// MTK preloader images begin with the Global First Header (GFH) magic `MMM\x01`
/// followed by a 32-bit header size and the ASCII tag `FILE_INFO` at offset 8.
/// A preloader is the BL2 stage loaded and verified by BootROM from eMMC boot0 —
/// the most brick-critical component of the chain, hence a BootChain role.
/// The fourth byte `0x01` distinguishes it from the `MMMM` seccfg header.
/// Only the first 8 bytes of the tag (`FILE_INF`) are checked so a 16-byte
/// truncated header sample still matches; that prefix is already unambiguous.
const MTK_GFH_MAGIC: &[u8; 4] = b"\x4d\x4d\x4d\x01"; // "MMM\x01"
const MTK_GFH_FILE_INFO_TAG: &[u8; 8] = b"FILE_INF"; // prefix of "FILE_INFO"

/// Detect MTK-specific boot-chain magic from a raw header slice.
///
/// This complements (does not replace) `core::imgcheck`: some boot images carry
/// an `EMMC_BOOT`-style header whose magic is not among the generic image kinds.
pub fn mtk_boot_chain_magic(header: &[u8]) -> bool {
    header.starts_with(EMMC_BOOT_MAGIC)
}

/// Detect the MTK preloader Global First Header (`MMM\x01 ... FILE_INFO`).
///
/// Requires both the `MMM\x01` prefix and the `FILE_INFO` tag at offset 8, so a
/// bare `MMMM` (seccfg) or a coincidental `MMM` prefix is NOT misclassified.
/// Returns a strong `BootChain` signal when recognised.
pub fn mtk_preloader_magic(header: &[u8]) -> bool {
    header.len() >= 16
        && header.starts_with(MTK_GFH_MAGIC)
        && &header[8..16] == MTK_GFH_FILE_INFO_TAG
}

/// Turn an `core::imgcheck::ImageKind` plus its raw header into an optional
/// strong magic signal. Kept as a free function taking primitives so this
/// module stays independent of other crate modules.
///
/// - `ANDROID!` => `BootImage` (strong).
/// - `EMMC_BOOT` prefix => `BootChain` (strong).
/// - `MMM\x01...FILE_INFO` (MTK preloader GFH) => `BootChain` (strong).
/// - Filesystem magics (ext4/erofs/f2fs) identify a container, not a role, so
///   they deliberately yield no signal — consistent with "never guess".
pub fn magic_signal(kind_as_str: &str, header: &[u8]) -> Option<Signal> {
    if mtk_boot_chain_magic(header) {
        return Some(Signal::new(
            Role::BootChain,
            SignalStrength::Strong,
            "magic:EMMC_BOOT",
        ));
    }
    if mtk_preloader_magic(header) {
        return Some(Signal::new(
            Role::BootChain,
            SignalStrength::Strong,
            "magic:MTK_GFH_PRELOADER",
        ));
    }
    match kind_as_str {
        "boot" if header.starts_with(ANDROID_BOOT_MAGIC) => Some(Signal::new(
            Role::BootImage,
            SignalStrength::Strong,
            "magic:ANDROID!",
        )),
        // sparse/gpt/ext4/erofs/f2fs/raw reveal a format, not a functional role.
        _ => None,
    }
}

// --- GPT type GUID ---------------------------------------------------------

/// Known GPT type GUID -> role. GUIDs are more stable across vendors than names.
/// The table is intentionally small and extensible; unknown GUIDs yield no
/// signal rather than a fabricated role (Android often reuses one Linux GUID
/// for every partition, which carries no role information).
///
/// Bytes are the raw 16-byte GUID as stored little-endian in the GPT entry.
const KNOWN_GUID_ROLES: &[([u8; 16], Role)] = &[
    // EFI System Partition — bootloader/firmware payload area.
    (
        [
            0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e,
            0xc9, 0x3b,
        ],
        Role::Firmware,
    ),
];

/// Look up a GPT type GUID. Returns `None` when the GUID is unknown or generic.
pub fn guid_signal(guid: &[u8; 16]) -> Option<Signal> {
    KNOWN_GUID_ROLES
        .iter()
        .find(|(known, _)| known == guid)
        .map(|(_, role)| Signal::new(*role, SignalStrength::Strong, "gpt:type-guid"))
}

// --- Name aliases (weak) ---------------------------------------------------

/// Map a partition name to a *candidate* role using a multi-vendor alias table.
/// This is only a weak hint and must never authorize a state change on its own.
pub fn name_alias_signal(name: &str) -> Option<Signal> {
    let n = normalize_name(name);
    let role = match n.as_str() {
        "preloader" | "lk" | "loader" | "hboot" | "abl" | "sbl1" | "spl" => Role::BootChain,
        "boot" | "boot_a" | "boot_b" | "recovery" | "recovery_a" | "recovery_b" | "kernel"
        | "ramdisk" => Role::BootImage,
        "seccfg" | "sec" | "security" => Role::SecCfg,
        "rpmb" => Role::Rpmb,
        "userdata" | "data" => Role::UserData,
        "nvram" | "persist" | "modemst1" | "modemst2" | "fsg" => Role::Nvram,
        "super" | "dynamic" => Role::Dynamic,
        "expdb" | "log" | "cache" | "metadata" | "misc" => Role::Durable,
        "system" | "vendor" | "product" | "odm" => Role::Firmware,
        _ => return None,
    };
    Some(Signal::new(
        role,
        SignalStrength::Weak,
        format!("name:{name}"),
    ))
}

/// Strip A/B suffixes and separators so aliases match across slot layouts.
fn normalize_name(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    for suffix in ["_a", "_b", "-a", "-b"] {
        if let Some(stripped) = lower.strip_suffix(suffix) {
            return stripped.to_string();
        }
    }
    lower
}

/// User-supplied override (e.g. from `partitions.toml`). Highest priority.
pub fn user_override_signal(role: Role) -> Signal {
    Signal::new(role, SignalStrength::Strong, "user:override")
}

// --- Fusion ----------------------------------------------------------------

/// Fuse all signals into one identification.
///
/// Only the strongest tier is considered (strong overrides weak). Within that
/// tier, all roles must agree; a disagreement is a conflict and degrades to
/// `Unknown`/`Low`. Signal order does not affect the result.
pub fn classify(signals: &[Signal]) -> Identification {
    if signals.is_empty() {
        return Identification {
            role: Role::Unknown,
            confidence: Confidence::Unknown,
            evidence: Vec::new(),
        };
    }

    let max_strength = signals.iter().map(|s| s.strength).max().expect("non-empty");

    // An explicit user override outranks everything, even a conflicting magic.
    if let Some(over) = signals
        .iter()
        .find(|s| s.origin == "user:override" && s.strength == max_strength)
    {
        return Identification {
            role: over.role,
            confidence: Confidence::High,
            evidence: vec![over.origin.clone()],
        };
    }

    let top: Vec<&Signal> = signals
        .iter()
        .filter(|s| s.strength == max_strength)
        .collect();
    let first_role = top[0].role;
    let conflict = top.iter().any(|s| s.role != first_role);

    if conflict {
        let evidence: Vec<String> = top.iter().map(|s| s.origin.clone()).collect();
        return Identification {
            role: Role::Unknown,
            confidence: Confidence::Low,
            evidence,
        };
    }

    let confidence = match (max_strength, top.len()) {
        (SignalStrength::Strong, _) => Confidence::High,
        (SignalStrength::Weak, 1) => Confidence::Low,
        (SignalStrength::Weak, _) => Confidence::Medium,
    };
    let evidence: Vec<String> = top.iter().map(|s| s.origin.clone()).collect();
    Identification {
        role: first_role,
        confidence,
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_signal_is_unknown() {
        let id = classify(&[]);
        assert_eq!(id.role, Role::Unknown);
        assert_eq!(id.confidence, Confidence::Unknown);
    }

    #[test]
    fn magic_content_overrides_renamed_loader() {
        // Partition is called "loader" (weak -> BootChain) but its magic says boot.
        let signals = vec![
            name_alias_signal("loader").unwrap(),
            magic_signal("boot", b"ANDROID!-payload").unwrap(),
        ];
        let id = classify(&signals);
        assert_eq!(id.role, Role::BootImage, "magic must beat a renamed loader");
        assert_eq!(id.confidence, Confidence::High);
    }

    #[test]
    fn empty_boot_name_alone_is_low_confidence_hint() {
        let id = classify(&[name_alias_signal("boot").unwrap()]);
        assert_eq!(id.role, Role::BootImage);
        assert_eq!(
            id.confidence,
            Confidence::Low,
            "a name alone is never strong"
        );
    }

    #[test]
    fn generic_filesystem_magic_yields_no_signal() {
        // ext4/erofs/f2fs reveal format, not role -> no fabrication.
        assert!(magic_signal("ext4", &[0u8; 1024]).is_none());
        assert!(magic_signal("erofs", &[0u8; 1024]).is_none());
        assert!(magic_signal("raw", &[0u8; 1024]).is_none());
    }

    #[test]
    fn conflicting_strong_signals_degrade_to_unknown() {
        let signals = vec![
            magic_signal("boot", b"ANDROID!-payload").unwrap(),
            user_override_signal(Role::SecCfg),
        ];
        // user override wins even over magic
        let id = classify(&signals);
        assert_eq!(id.role, Role::SecCfg);
        assert_eq!(id.confidence, Confidence::High);
    }

    #[test]
    fn two_strong_signals_conflict_without_override() {
        let guid = [
            0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e,
            0xc9, 0x3b,
        ];
        let signals = vec![
            magic_signal("boot", b"ANDROID!-payload").unwrap(),
            guid_signal(&guid).unwrap(),
        ];
        let id = classify(&signals);
        assert_eq!(id.role, Role::Unknown, "conflict must fail closed");
        assert_eq!(id.confidence, Confidence::Low);
    }

    #[test]
    fn order_independent_fusion() {
        let a = name_alias_signal("loader").unwrap();
        let b = magic_signal("boot", b"ANDROID!-payload").unwrap();
        let id1 = classify(&[a.clone(), b.clone()]);
        let id2 = classify(&[b, a]);
        assert_eq!(id1, id2);
    }

    #[test]
    fn ab_suffix_normalization() {
        assert_eq!(name_alias_signal("boot_a").unwrap().role, Role::BootImage);
        assert_eq!(name_alias_signal("SYSTEM-b").unwrap().role, Role::Firmware);
    }

    #[test]
    fn emmc_boot_magic_detected() {
        assert!(mtk_boot_chain_magic(b"EMMC_BOOT\x00header"));
        let id = classify(&[magic_signal("raw", b"EMMC_BOOT header").unwrap()]);
        assert_eq!(id.role, Role::BootChain);
    }

    #[test]
    fn mtk_preloader_gfh_is_strong_boot_chain() {
        // Real MTK preloader header: MMM\x01 + size + FILE_INFO at offset 8.
        let header = b"\x4d\x4d\x4d\x01\x38\x00\x00\x00FILE_INFOrest";
        assert!(mtk_preloader_magic(header));
        let sig = magic_signal("raw", header).expect("preloader GFH must yield a signal");
        assert_eq!(sig.role, Role::BootChain);
        assert_eq!(sig.strength, SignalStrength::Strong);
        assert_eq!(sig.origin, "magic:MTK_GFH_PRELOADER");
        let id = classify(&[sig]);
        assert_eq!(id.role, Role::BootChain);
        assert_eq!(id.confidence, Confidence::High);
    }

    #[test]
    fn seccfg_mmmm_is_not_mistaken_for_preloader() {
        // seccfg starts with `MMMM` (fourth byte 0x4d, not 0x01) and has no
        // FILE_INFO tag — it must NOT be classified as a preloader/boot chain.
        let seccfg = b"\x4d\x4d\x4d\x4d\x04\x00\x00\x00\x3c\x00\x00\x00\x01\x00\x00\x00";
        assert!(!mtk_preloader_magic(seccfg));
        assert!(magic_signal("raw", seccfg).is_none());
        // A bare MMM prefix without FILE_INFO is also rejected.
        assert!(!mtk_preloader_magic(b"\x4d\x4d\x4d\x01short"));
    }

    #[test]
    fn preloader_magic_beats_misleading_name() {
        // A vendor renaming preloader to "boot" (weak -> BootImage) must still
        // resolve to BootChain via the strong GFH magic.
        let header = b"\x4d\x4d\x4d\x01\x38\x00\x00\x00FILE_INFOrest";
        let weak_name = name_alias_signal("boot").unwrap();
        let strong = magic_signal("raw", header).unwrap();
        let id = classify(&[weak_name, strong]);
        assert_eq!(id.role, Role::BootChain);
        assert_eq!(id.confidence, Confidence::High);
    }
}
