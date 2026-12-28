//! Built-in device profiles for the ZPD (Zuoyebang learning-device) family.
//!
//! These hardcoded values come from verified field data collected in
//! `WUNELEZI1/Kaeru_ZPD1203` and `ZYB-PJ/XuanShi-MTK` (compatibility notes,
//! seccfg hardware profiles, preloader CID bindings and partition layouts).
//! They are advisory metadata for offline/device patching: they never bypass
//! M0 authorization and only influence validation, target hints and warnings.

pub mod preloader;

/// Where the normal-boot ramdisk lives on this model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootTarget {
    /// `boot`/`boot_a`/`boot_b` ramdisk is the normal-boot init.
    Boot,
    /// Normal boot uses `vendor_boot`; `boot.img` may still hold a recovery ramdisk.
    VendorBoot,
    /// Layout varies by firmware/build; inspect the ramdisk contents first.
    BootOrVendorBoot,
}

impl BootTarget {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Boot => "boot",
            Self::VendorBoot => "vendor_boot",
            Self::BootOrVendorBoot => "boot/vendor_boot",
        }
    }
}

/// Known LK geometry for models where a device-specific payload was verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LkProfile {
    pub load_addr: u64,
    pub image_size: usize,
    pub partition: &'static str,
    pub partition_size: usize,
}

/// Captured SEJ hardware lock/unlock digest pair (SEJ-HW profiles).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SejPair {
    pub locked_sha256: &'static str,
    pub unlocked_sha256: &'static str,
}

/// One ZPD model profile. Unknown fields are `None` instead of guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZpdProfile {
    pub model: &'static str,
    pub aliases: &'static [&'static str],
    pub soc: &'static str,
    pub hw_code: Option<u16>,
    pub board: Option<&'static str>,
    pub preloader: Option<&'static str>,
    pub preloader_cid_prefix: Option<&'static str>,
    pub recovery_as_boot: bool,
    pub boot_target: BootTarget,
    pub lk: Option<LkProfile>,
    pub lk_rules_hint: Option<&'static str>,
    pub sej: Option<SejPair>,
    pub notes: &'static str,
}

const SEJ_MT6768_ZPD1203: SejPair = SejPair {
    locked_sha256: "7CD161EB265D5447A142A7DF80A9DB870688ADA5379497A25B06D67397672AED",
    unlocked_sha256: "D1B981FEE46B93CE62CD84BCB0DE78DB2288C759F33D2D7B973F3F4DED8BB69F",
};
const SEJ_MT6771_ZPD1201: SejPair = SejPair {
    locked_sha256: "F97044B89EF2A4249D45C8E7D6F512A6D9448D5AFFF7D4B3C75A27B500761BAB",
    unlocked_sha256: "6AB2D08A871D82663EEF96C7B502D67304E346C11F525BA6453CE4CE97017111",
};

/// Built-in ZPD profiles (verified data only; see notes per model).
pub const PROFILES: &[ZpdProfile] = &[
    ZpdProfile {
        model: "ZPD1201",
        aliases: &["T20", "T20PRO", "T20PROPLUS", "T20pro+"],
        soc: "MT6771/MT8788",
        hw_code: Some(0x0788),
        board: Some("tb8788p1_64_bsp_k419"),
        preloader: Some("preloader_tb8788p1_64_bsp_k419.bin"),
        preloader_cid_prefix: Some("3201014D4D433235"),
        recovery_as_boot: false,
        boot_target: BootTarget::Boot,
        lk: None,
        lk_rules_hint: None,
        sej: Some(SEJ_MT6771_ZPD1201),
        notes: "V4-style 60-byte seccfg lock/unlock verified; CID-bound preloader.",
    },
    ZpdProfile {
        model: "ZPD1202",
        aliases: &["P20"],
        soc: "MT8788",
        hw_code: Some(0x0788),
        board: Some("tb8788p1_64_wifi_k419"),
        preloader: Some("preloader_tb8788p1_64_wifi_k419.bin"),
        preloader_cid_prefix: None,
        recovery_as_boot: true,
        boot_target: BootTarget::VendorBoot,
        lk: None,
        lk_rules_hint: Some("lkpatcher default hits: orange_state + red_state"),
        sej: None,
        notes: "Android 12 build 85/88: recovery_as_boot=true, no recovery partition; boot ramdisk is recovery-style, normal init is in vendor_boot.",
    },
    ZpdProfile {
        model: "ZPD1203",
        aliases: &["P30"],
        soc: "MT6768",
        hw_code: Some(0x0707),
        board: Some("k69v1_64_k419"),
        preloader: Some("preloader_k69v1_64_k419.bin"),
        preloader_cid_prefix: Some("EC29004133344D38"),
        recovery_as_boot: false,
        boot_target: BootTarget::Boot,
        lk: Some(LkProfile {
            load_addr: 0x4C40_0000,
            image_size: 0xF3634,
            partition: "lk_b",
            partition_size: 0x20_0000,
        }),
        lk_rules_hint: Some(
            "Kaeru ZPD1203 adaptation expects LK at 0x4C400000; flash target is lk_b (2 MiB)",
        ),
        sej: Some(SEJ_MT6768_ZPD1203),
        notes: "SEJ-HW profile verified; factory preloader bound to CID EC29004133344D38; LK payload target lk_b.",
    },
    ZpdProfile {
        model: "ZPD1221",
        aliases: &["P50"],
        soc: "MT8788",
        hw_code: Some(0x0788),
        board: Some("tb8788p1_64_wifi_k419"),
        preloader: Some("preloader_tb8788p1_64_wifi_k419.bin"),
        preloader_cid_prefix: None,
        recovery_as_boot: false,
        boot_target: BootTarget::VendorBoot,
        lk: None,
        lk_rules_hint: Some("lkpatcher default hits: orange_state + red_state + dm_verity"),
        sej: None,
        notes: "GKI vendor_boot layout: boot_b v4/4096, gzip kernel, lz4_legacy ramdisk, no init.rc (Magisk overlay present when already patched).",
    },
    ZpdProfile {
        model: "ZPD1272",
        aliases: &["T30B", "T35"],
        soc: "MT8786-family",
        hw_code: None,
        board: Some("tb8786p1_64_k510_wifi"),
        preloader: Some("preloader_tb8786p1_64_k510_wifi.bin"),
        preloader_cid_prefix: None,
        recovery_as_boot: false,
        boot_target: BootTarget::BootOrVendorBoot,
        lk: None,
        lk_rules_hint: None,
        sej: None,
        notes: "Board/preloader mapping verified from firmware names; inspect ramdisk before choosing boot target.",
    },
    ZpdProfile {
        model: "ZPD1273",
        aliases: &["T30"],
        soc: "MT8786-family",
        hw_code: None,
        board: None,
        preloader: None,
        preloader_cid_prefix: None,
        recovery_as_boot: false,
        boot_target: BootTarget::BootOrVendorBoot,
        lk: None,
        lk_rules_hint: None,
        sej: None,
        notes: "boot_b.img verified as v4, 4096 page, gzip kernel, lz4_legacy ramdisk; unpack confirmed only.",
    },
    ZpdProfile {
        model: "ZPD1274",
        aliases: &["P60ULTRA"],
        soc: "MT8786-family",
        hw_code: None,
        board: Some("tb8786p1_64_k510_wifi"),
        preloader: Some("preloader_tb8786p1_64_k510_wifi.bin"),
        preloader_cid_prefix: None,
        recovery_as_boot: false,
        boot_target: BootTarget::BootOrVendorBoot,
        lk: None,
        lk_rules_hint: None,
        sej: None,
        notes: "Board/preloader mapping verified from firmware names.",
    },
    ZpdProfile {
        model: "ZPD1301",
        aliases: &["X28"],
        soc: "MT8788",
        hw_code: Some(0x0788),
        board: Some("tb8788p1_64_bsp_k419"),
        preloader: Some("preloader_tb8788p1_64_bsp_k419.bin"),
        preloader_cid_prefix: None,
        recovery_as_boot: false,
        boot_target: BootTarget::Boot,
        lk: None,
        lk_rules_hint: None,
        sej: None,
        notes: "Board/preloader mapping verified from firmware names.",
    },
    ZpdProfile {
        model: "ZPD1321",
        aliases: &["T50"],
        soc: "MT8786-family",
        hw_code: None,
        board: Some("tb8786p1_64_k510_wifi"),
        preloader: Some("preloader_tb8786p1_64_k510_wifi.bin"),
        preloader_cid_prefix: None,
        recovery_as_boot: false,
        boot_target: BootTarget::BootOrVendorBoot,
        lk: None,
        lk_rules_hint: Some(
            "lkpatcher default hits: orange_state + red_state + dm_verity (lk_a 2 MiB)",
        ),
        sej: None,
        notes: "boot_a verified v4/4096 gzip kernel+ramdisk; lk_a 2 MiB.",
    },
    ZpdProfile {
        model: "ZPD1401",
        aliases: &["X58", "XE"],
        soc: "MT8788",
        hw_code: Some(0x0788),
        board: Some("tb8788p1_64_bsp_k419"),
        preloader: Some("preloader_tb8788p1_64_bsp_k419.bin"),
        preloader_cid_prefix: None,
        recovery_as_boot: false,
        boot_target: BootTarget::Boot,
        lk: None,
        lk_rules_hint: None,
        sej: None,
        notes: "Board/preloader mapping verified from firmware names (X58 / XE).",
    },
];

fn norm(s: &str) -> String {
    s.trim().to_ascii_uppercase()
}

/// Look up a profile by model, alias, board name, SoC name, or `hw:0x0707`.
pub fn find(query: &str) -> Option<&'static ZpdProfile> {
    let q = norm(query);
    if q.is_empty() {
        return None;
    }
    if let Some(p) = PROFILES.iter().find(|p| {
        norm(p.model) == q
            || p.aliases.iter().any(|a| norm(a) == q)
            || p.board.is_some_and(|b| norm(b) == q)
    }) {
        return Some(p);
    }
    let qh = q.strip_prefix("HW:").or_else(|| q.strip_prefix("0X"));
    if let Some(hex) = qh
        && let Ok(code) = u16::from_str_radix(hex.trim_start_matches("0X"), 16)
        && let Some(p) = PROFILES.iter().find(|p| p.hw_code == Some(code))
    {
        return Some(p);
    }
    PROFILES.iter().find(|p| {
        norm(p.soc).contains(&q)
            || p.board.is_some_and(|b| norm(b).contains(&q))
            || p.preloader.is_some_and(|n| norm(n).contains(&q))
    })
}

/// Detect a profile from a filename/path (model or board substring).
pub fn from_path(path: &str) -> Option<&'static ZpdProfile> {
    let p = norm(path);
    PROFILES.iter().find(|profile| {
        p.contains(&norm(profile.model))
            || profile
                .board
                .is_some_and(|b| !b.is_empty() && p.contains(&norm(b)))
    })
}

/// All profiles sharing a hardware code (models differ by firmware/board).
pub fn by_hw(hw_code: u16) -> Vec<&'static ZpdProfile> {
    PROFILES
        .iter()
        .filter(|p| p.hw_code == Some(hw_code))
        .collect()
}

/// Match an eMMC CID prefix seen from DA1 to a bundled preloader binding.
pub fn by_preloader_cid(cid_prefix: &str) -> Option<&'static ZpdProfile> {
    let cid = norm(cid_prefix);
    if cid.len() < 8 {
        return None;
    }
    PROFILES.iter().find(|p| {
        p.preloader_cid_prefix
            .is_some_and(|known| cid.starts_with(known))
    })
}

/// Match a SEJ SHA-256 digest. Returns `(profile, is_locked)`.
pub fn by_sej_hash(hash_hex: &str) -> Option<(&'static ZpdProfile, bool)> {
    let h = norm(hash_hex);
    for p in PROFILES {
        if let Some(sej) = p.sej {
            if sej.locked_sha256 == h {
                return Some((p, true));
            }
            if sej.unlocked_sha256 == h {
                return Some((p, false));
            }
        }
    }
    None
}

/// Match LK header geometry (load address + image data size) to a profile.
pub fn match_lk(load_addr: u64, data_size: Option<usize>) -> Option<&'static ZpdProfile> {
    PROFILES.iter().find(|p| {
        p.lk.is_some_and(|lk| {
            lk.load_addr == load_addr && data_size.is_none_or(|size| size == lk.image_size)
        })
    })
}

/// Warn when an input filename names the "other" LK slot than the profile expects.
pub fn lk_slot_warning(profile: &ZpdProfile, input_path: &str) -> Option<String> {
    let lk = profile.lk?;
    let lower = input_path.to_ascii_lowercase();
    let base = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    if lk.partition == "lk_b" && base.contains("lk_a") && !base.contains("lk_b") {
        return Some(format!(
            "{} profile expects target {}; input filename looks like the other slot",
            profile.model, lk.partition
        ));
    }
    if lk.partition == "lk_a" && base.contains("lk_b") && !base.contains("lk_a") {
        return Some(format!(
            "{} profile expects target {}; input filename looks like the other slot",
            profile.model, lk.partition
        ));
    }
    None
}

/// Multi-line detail for `zpd show`.
pub fn describe(p: &ZpdProfile) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "model        : {} ({})\n\
         aliases      : {}\n\
         soc          : {}\n\
         hw code      : {}\n\
         board        : {}\n\
         preloader    : {}\n\
         preloader CID: {}\n\
         boot target  : {} (recovery_as_boot={})\n",
        p.model,
        p.aliases.join("/"),
        p.aliases.join(", "),
        p.soc,
        p.hw_code
            .map(|h| format!("0x{h:04X}"))
            .unwrap_or_else(|| "-".into()),
        p.board.unwrap_or("-"),
        p.preloader.unwrap_or("-"),
        p.preloader_cid_prefix.unwrap_or("-"),
        p.boot_target.as_str(),
        p.recovery_as_boot
    ));
    if let Some(lk) = p.lk {
        out.push_str(&format!(
            "LK           : base=0x{:X} size=0x{:X} target={} partition_size={} MiB\n",
            lk.load_addr,
            lk.image_size,
            lk.partition,
            lk.partition_size / (1024 * 1024)
        ));
    }
    if let Some(hint) = p.lk_rules_hint {
        out.push_str(&format!("LK hint      : {hint}\n"));
    }
    if let Some(sej) = p.sej {
        out.push_str(&format!(
            "SEJ locked   : {}\nSEJ unlocked : {}\n",
            sej.locked_sha256, sej.unlocked_sha256
        ));
    }
    out.push_str(&format!("notes        : {}\n", p.notes));
    out
}

/// Table for `zpd list`.
pub fn list_text() -> String {
    let mut out = String::from(
        "model    aliases                soc             hw     board                      boot target       preloader\n",
    );
    for p in PROFILES {
        out.push_str(&format!(
            "{:<8} {:<22} {:<15} {:<6} {:<26} {:<17} {}\n",
            p.model,
            p.aliases.join("/"),
            p.soc,
            p.hw_code
                .map(|h| format!("0x{h:04X}"))
                .unwrap_or_else(|| "-".into()),
            p.board.unwrap_or("-"),
            p.boot_target.as_str(),
            p.preloader.unwrap_or("-")
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_profiles_by_model_alias_board_and_hw() {
        assert_eq!(find("ZPD1203").unwrap().model, "ZPD1203");
        assert_eq!(find("p30").unwrap().model, "ZPD1203");
        assert_eq!(find("ZPD1202").unwrap().model, "ZPD1202");
        assert_eq!(find("P50").unwrap().model, "ZPD1221");
        assert_eq!(find("tb8786p1_64_k510_wifi").unwrap().model, "ZPD1272");
        assert_eq!(find("hw:0x0707").unwrap().model, "ZPD1203");
        assert!(find("ZPD9999").is_none());
    }

    #[test]
    fn detects_paths_and_hardware_families() {
        assert_eq!(
            from_path("/tmp/P30_ZPD1203/lk_b.img").unwrap().model,
            "ZPD1203"
        );
        assert_eq!(
            from_path("tb8788p1_64_wifi_k419_boot_b.img").unwrap().model,
            "ZPD1202"
        );
        let hw = by_hw(0x0788);
        assert!(hw.iter().any(|p| p.model == "ZPD1202"));
        assert!(hw.iter().any(|p| p.model == "ZPD1201"));
        assert!(by_hw(0x1234).is_empty());
    }

    #[test]
    fn matches_preloader_cid_and_sej_profiles() {
        assert_eq!(
            by_preloader_cid("EC29004133344D38FF").unwrap().model,
            "ZPD1203"
        );
        assert_eq!(
            by_preloader_cid("3201014D4D433235").unwrap().model,
            "ZPD1201"
        );
        assert!(by_preloader_cid("short").is_none());

        let (p, locked) = by_sej_hash(SEJ_MT6768_ZPD1203.locked_sha256).unwrap();
        assert_eq!(p.model, "ZPD1203");
        assert!(locked);
        let (p, locked) = by_sej_hash(SEJ_MT6771_ZPD1201.unlocked_sha256).unwrap();
        assert_eq!(p.model, "ZPD1201");
        assert!(!locked);
    }

    #[test]
    fn matches_zpd1203_lk_geometry_and_slot_warning() {
        let p = match_lk(0x4C40_0000, Some(0xF3634)).unwrap();
        assert_eq!(p.model, "ZPD1203");
        assert!(match_lk(0x4C40_0000, Some(0x1000)).is_none());
        assert!(match_lk(0x5000_0000, None).is_none());
        assert!(lk_slot_warning(p, "lk_a.img").unwrap().contains("lk_b"));
        assert!(lk_slot_warning(p, "lk_b.img").is_none());
    }

    #[test]
    fn zpd1202_marks_recovery_as_boot_vendor_boot_target() {
        let p = find("ZPD1202").unwrap();
        assert!(p.recovery_as_boot);
        assert_eq!(p.boot_target, BootTarget::VendorBoot);
        assert!(describe(p).contains("recovery_as_boot=true"));
    }
}
