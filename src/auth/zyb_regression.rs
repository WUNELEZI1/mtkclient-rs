//! Real-device regression corpus for multi-signal role identification.
//!
//! Source: `zyb-flash-source` (gitee.com/WUNELEZI1/zyb-flash-source, master),
//! 14 ZYB learning-tablet models on MT6768 (`k69v1`, `tb8786p1`) and MT6771
//! (`tb8788p1`). Collected 2026-12-18 from the actual scatter files and image
//! headers. Only reproducible metadata is embedded here — the 276 MB of
//! firmware binaries stay in that separate repository and never enter this one.
//!
//! Why this exists: the corpus contains *real* counterexamples that justify the
//! "name is the weakest signal" design, which synthetic unit tests cannot prove:
//!
//! - `BOOT_1.img` / `BOOT_2.img` / `boot1.bin` are named "boot" (name alias ->
//!   `BootImage`, weak) yet carry the `EMMC_BOOT` magic (-> `BootChain`, strong).
//!   A name-only classifier would mislabel the eMMC boot region as a boot image.
//! - `preloader_*.bin` carry the MTK GFH header `MMM\x01...FILE_INFO`. A
//!   preloader is the BL2 stage BootROM loads from eMMC boot0 and verifies —
//!   the most brick-critical component — so its magic is now a *strong*
//!   `BootChain` signal, not a downgraded guess. This was corrected after
//!   confirming the MTK chain: BootROM -> preloader -> DRAM init -> lk -> kernel.
//! - `seccfg.img` carries `MMMM`, which the detector deliberately does NOT
//!   treat as a preloader (fourth byte differs, no FILE_INFO tag); it degrades
//!   to the clean scatter name — proof that unknown magic never fabricates a role.
//! - A/B slots (`boot_a`/`boot_b`, `lk_a`/`lk_b`) normalise to one role.
//!
//! These are regression tests, not an expansion of the alias table: they lock in
//! current correct behaviour and document honest coverage boundaries.

use super::identify::{
    classify, magic_signal, mtk_boot_chain_magic, mtk_preloader_magic, name_alias_signal,
};
use super::role::{Confidence, Role};

/// A sample extracted from a real firmware image: first 16 header bytes plus a
/// truncated SHA-256 so the fixture can be verified against the source repo.
#[derive(Debug, Clone, Copy)]
struct Sample {
    model: &'static str,
    file: &'static str,
    /// Clean `partition_name` parsed from that model's scatter file.
    partition: &'static str,
    magic: [u8; 16],
    sha12: &'static str,
}

// Real magic bytes copied verbatim from the firmware library headers.
const EMMC_BOOT: [u8; 16] = [
    0x45, 0x4d, 0x4d, 0x43, 0x5f, 0x42, 0x4f, 0x4f, 0x54, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
]; // "EMMC_BOOT\0\0\0\x01\0\0\0"
const ANDROID_BOOT: [u8; 16] = [
    0x41, 0x4e, 0x44, 0x52, 0x4f, 0x49, 0x44, 0x21, 0xf2, 0x2f, 0xdb, 0x00, 0x00, 0x00, 0x08, 0x40,
]; // "ANDROID!\xf2/\xdb\0\0\0\x08@" (P20 boot_b)
const MMM_PRELOADER: [u8; 16] = [
    0x4d, 0x4d, 0x4d, 0x01, 0x38, 0x00, 0x00, 0x00, 0x46, 0x49, 0x4c, 0x45, 0x5f, 0x49, 0x4e, 0x46,
]; // "MMM\x01\x38\0\0\0FILE_INF"
const MMMM_SECCFG: [u8; 16] = [
    0x4d, 0x4d, 0x4d, 0x4d, 0x04, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
]; // "MMMM\x04\0\0\0<\0\0\0\x01\0\0\0"

/// Samples chosen to cover every distinct real magic and the misleading-name
/// cases. Each (magic, sha12) pair was read from the actual header in the
/// firmware library; `partition` is the clean name from the matching scatter.
const CORPUS: &[Sample] = &[
    Sample {
        model: "P20_ZPD1202",
        file: "BOOT_1.img",
        partition: "(no scatter entry)",
        magic: EMMC_BOOT,
        sha12: "172cbb1118af",
    },
    Sample {
        model: "P30_ZPD1203",
        file: "BOOT_2.img",
        partition: "(no scatter entry)",
        magic: EMMC_BOOT,
        sha12: "708748d1c758",
    },
    Sample {
        model: "T30_ZPD1273",
        file: "boot1.bin",
        partition: "(no scatter entry)",
        magic: EMMC_BOOT,
        sha12: "cafc50c7f979",
    },
    Sample {
        model: "P20_ZPD1202",
        file: "boot_b.img",
        partition: "boot_b",
        magic: ANDROID_BOOT,
        sha12: "55343604da90",
    },
    Sample {
        model: "P30_ZPD1203",
        file: "preloader_k69v1_64_k419.bin",
        partition: "preloader",
        magic: MMM_PRELOADER,
        sha12: "e5e8d56e23d8",
    },
    Sample {
        model: "P50_ZPD1221",
        file: "preloader_tb8788p1_64_wifi_k419.bin",
        partition: "preloader",
        magic: MMM_PRELOADER,
        sha12: "91a0417e4a8d",
    },
    Sample {
        model: "P20_ZPD1202",
        file: "seccfg.img",
        partition: "seccfg",
        magic: MMMM_SECCFG,
        sha12: "836433a7c37f",
    },
];

/// Every embedded sample must have non-empty provenance fields. Guards against
/// a future edit that drops the model/file/partition labels and makes the
/// regression meaningless.
#[test]
fn corpus_metadata_is_well_formed() {
    assert!(CORPUS.len() >= 7);
    for s in CORPUS {
        assert!(!s.model.is_empty(), "{}: empty model", s.file);
        assert!(!s.file.is_empty(), "{}: empty file", s.model);
        assert!(!s.partition.is_empty(), "{}: empty partition", s.file);
        assert_eq!(s.sha12.len(), 12, "{}: bad hash", s.file);
        assert!(s.sha12.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}

/// The real `EMMC_BOOT` header is a strong `BootChain` signal regardless of the
/// file's "boot" name. This is the load-bearing counterexample: a name-only
/// classifier would call these `BootImage`.
#[test]
fn real_emmc_boot_header_beats_misleading_boot_name() {
    for s in CORPUS.iter().filter(|s| s.magic == EMMC_BOOT) {
        assert!(mtk_boot_chain_magic(&s.magic), "{}", s.file);
        let magic = magic_signal("raw", &s.magic).expect("EMMC_BOOT must yield a signal");
        assert_eq!(magic.role, Role::BootChain, "{}", s.file);
        // A weak name hint saying "boot image" must lose to the strong magic.
        let weak_name = name_alias_signal("boot").expect("boot alias");
        let id = classify(&[weak_name, magic]);
        assert_eq!(id.role, Role::BootChain, "{}", s.file);
        assert_eq!(id.confidence, Confidence::High, "{}", s.file);
    }
}

/// Real `ANDROID!` boot images resolve to `BootImage` at high confidence, and
/// the A/B slot suffix on the scatter partition name is normalised away.
#[test]
fn real_android_boot_and_ab_slots_normalise() {
    for s in CORPUS.iter().filter(|s| s.magic == ANDROID_BOOT) {
        let magic = magic_signal("boot", &s.magic).expect("ANDROID! must yield a signal");
        assert_eq!(magic.role, Role::BootImage, "{}", s.file);
        let name = name_alias_signal(s.partition).expect("partition alias");
        assert_eq!(name.role, Role::BootImage, "{}", s.partition);
        let id = classify(&[name, magic]);
        assert_eq!(id.role, Role::BootImage, "{}", s.file);
        assert_eq!(id.confidence, Confidence::High, "{}", s.file);
    }
    // Both slots of the real corpus map to a single role.
    assert_eq!(
        name_alias_signal("lk_a").unwrap().role,
        name_alias_signal("lk_b").unwrap().role
    );
    assert_eq!(
        name_alias_signal("vbmeta_a"),
        None,
        "vbmeta has no alias on purpose: unknown is not a guess"
    );
}

/// Real MTK preloader (`MMM\x01...FILE_INFO`) headers carry the strongest boot
/// signal in the whole chain: BootROM loads and verifies this BL2 from eMMC
/// boot0 before DRAM is even up. It MUST resolve to `BootChain`/High even when
/// a misleading scatter or file name suggests otherwise.
#[test]
fn real_preloader_gfh_is_strong_boot_chain() {
    for s in CORPUS.iter().filter(|s| s.magic == MMM_PRELOADER) {
        assert!(mtk_preloader_magic(&s.magic), "{}", s.file);
        let magic = magic_signal("raw", &s.magic).expect("preloader GFH must yield a signal");
        assert_eq!(magic.role, Role::BootChain, "{}", s.file);
        // Even a misleading weak name cannot downgrade the strong GFH magic.
        let weak = name_alias_signal("boot").unwrap();
        let id = classify(&[weak, magic]);
        assert_eq!(id.role, Role::BootChain, "{}", s.file);
        assert_eq!(id.confidence, Confidence::High, "{}", s.file);
    }
}

/// Real seccfg (`MMMM`) is deliberately NOT confused with a preloader: the
/// fourth byte differs and there is no FILE_INFO tag. With no strong signal,
/// the clean scatter partition name is the reliable weak hint and confidence
/// stays Low — an honest coverage boundary, never a fabricated strong role.
#[test]
fn unknown_seccfg_magic_degrades_to_weak_partition_name() {
    for s in CORPUS.iter().filter(|s| s.magic == MMMM_SECCFG) {
        assert!(!mtk_preloader_magic(&s.magic), "{}", s.file);
        assert!(
            magic_signal("raw", &s.magic).is_none(),
            "{}: seccfg must not fabricate a role",
            s.file
        );
        let name = name_alias_signal(s.partition).expect("clean scatter name must be recognised");
        let id = classify(&[name]);
        assert_eq!(id.role, Role::SecCfg, "{}", s.file);
        assert_eq!(
            id.confidence,
            Confidence::Low,
            "{}: name alone stays low-confidence",
            s.file
        );
    }
}

/// Fusion remains order-independent on real mixed-strength signals.
#[test]
fn real_signals_fuse_order_independently() {
    let file = CORPUS.iter().find(|s| s.magic == EMMC_BOOT).unwrap();
    let weak = name_alias_signal("boot").unwrap();
    let strong = magic_signal("raw", &file.magic).unwrap();
    assert_eq!(
        classify(&[weak.clone(), strong.clone()]),
        classify(&[strong, weak])
    );
}
