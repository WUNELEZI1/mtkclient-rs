//! Built-in device presets used by `--port mock://<preset-name>`.

use super::DeviceFault;
use super::DeviceProfile;
use super::StorageProfile;
use super::layout::{ab_partitions, default_partitions, v6_partitions};

impl DeviceProfile {
    /// All built-in preset names (single source of truth for CLI hints and
    /// routing tests). Keep in sync with the `match` in [`Self::preset`].
    pub const ALL_PRESETS: &'static [&'static str] = &[
        "v5-clean",
        "v5-seccfg-v3",
        "v5-sla",
        "carbonara-hardened",
        "cve-20069-vulnerable",
        "cve-20069-patched",
        "v5-daa",
        "v6",
        "v6-heapb8",
        "ufs-ab",
        "flaky",
        "unplug",
        "flaky-write",
        "ab-unknown-slot",
        "no-emmc-info",
        "v5-eol-warning",
        "v5-daext-reject",
        "v5-daext-noack",
        "v5-eol-urgent",
    ];

    /// Built-in presets (`--port mock://<preset-name>`).
    pub fn preset(name: &str) -> Option<Self> {
        let mut p = DeviceProfile {
            partitions: default_partitions(),
            ..Default::default()
        };
        match name {
            // Clean V5 machine: no security flags, plain DA load can read the table (cost=690 path)
            "v5-clean" => {
                p.name = "MT6768 (V5 clean)".into();
                p.exploits = vec!["kamakiri2".into(), "carbonara".into()];
            }
            // V3 seccfg machine: verifies bootloader unlock/lock support across versions
            "v5-seccfg-v3" => {
                p.name = "MT6768 (V3 seccfg)".into();
                p.seccfg_v3 = true;
                p.exploits = vec!["kamakiri2".into(), "carbonara".into()];
            }
            // V5 machine with SLA on: must bypass first, otherwise SEND_DA returns 0x1D0D
            "v5-sla" => {
                p.name = "MT6768 (SLA enabled)".into();
                p.safety = 0x2; // SLA
                p.sla_required = true;
                p.exploits = vec!["kamakiri2".into(), "carbonara".into()];
            }
            // Carbonara-hardened machine: SLA on, but DA1 already carries the patch signature → carbonara unusable.
            // Used to verify "the Planner does not plan a Carbonara path when probe returns NotVulnerable".
            "carbonara-hardened" => {
                p.name = "MT6768 (Carbonara hardened)".into();
                p.safety = 0x2;
                p.sla_required = true;
                p.da1_hardened = true;
                p.exploits = vec!["kamakiri2".into(), "carbonara".into()];
            }
            // CVE-2022-20069 (Preloader USB OOB write): affected and unpatched → auth can be bypassed
            "cve-20069-vulnerable" => {
                p.name = "MT6768 (CVE-2022-20069 affected)".into();
                p.safety = 0x2;
                p.sla_required = true;
                // BROM needs auth and kamakiri2 is unavailable → the only viable path is Preloader OOB
                p.brom_auth = true;
                p.cve_20069_affected = true;
                // Accept only this CVE's path, to verify the Planner really picks it (rather than
                // being taken by the equally cheap kamakiri2 ranked ahead).
                p.exploits = vec!["cve-20069".into()];
            }
            // Same chip but OEM-patched → probe must report unavailable
            "cve-20069-patched" => {
                p.name = "MT6768 (CVE-2022-20069 patched)".into();
                p.safety = 0x2;
                p.sla_required = true;
                p.brom_auth = true;
                // Also block Carbonara so "no available bypass" is the only conclusion
                p.da1_hardened = true;
                p.cve_20069_affected = true;
                p.cve_20069_patched = true;
                p.exploits = vec!["cve-20069".into()];
            }
            // DAA + SBC both on: only a DA-layer patch can get through
            "v5-daa" => {
                p.name = "MT6785 (DAA+SBC)".into();
                p.hw_code = 0x0707;
                p.da_code = 0x6785;
                p.safety = 0x2 | 0x4; // SLA + DAA
                p.exploits = vec!["kamakiri2".into(), "carbonara".into()];
            }
            // V6 platform: BROM unreachable, DA path only
            "v6" => {
                p.name = "MT6983 (V6 XML)".into();
                p.hw_code = 0x0A0A;
                p.da_code = 0x6983;
                p.v6 = true;
                p.partitions = v6_partitions();
                p.exploits = vec!["carbonara".into()];
            }
            // V6 XML + heapb8 scenario (Phase E1): for exercising the heapb8 orchestration
            // path in simulation. Device-side heap overflow is NOT simulated — only the
            // XML DA session and extension handshake are available for timing validation.
            "v6-heapb8" => {
                p.name = "MT6983 (V6 XML + heapb8)".into();
                p.hw_code = 0x0A0A;
                p.da_code = 0x6983;
                p.v6 = true;
                p.partitions = v6_partitions();
                p.exploits = vec!["heapb8".into(), "carbonara".into()];
                p.daext_accept = true;
                p.daext_boot_to_status1 = None;
            }
            // UFS + A/B layout
            "ufs-ab" => {
                p.name = "MT6877 (UFS, A/B)".into();
                p.da_code = 0x6877;
                p.storage = StorageProfile {
                    boot1: 0,
                    boot2: 0,
                    user: 0x3B80_00000,
                    rpmb: 0x1000_0000,
                    block: 4096,
                    emmc_type: 1,
                };
                p.partitions = ab_partitions();
                p.exploits = vec!["kamakiri2".into(), "carbonara".into()];
            }
            // Flaky link: device goes silent from host byte 400 (simulates poor cable contact)
            "flaky" => {
                p.name = "MT6768 (flaky link)".into();
                p.faults = vec![(400, DeviceFault::Silent)];
                p.exploits = vec!["kamakiri2".into()];
            }
            // Drop mid-way: disconnect before the DA upload
            "unplug" => {
                p.name = "MT6768 (unplugged)".into();
                p.faults = vec![(120, DeviceFault::Dead)];
            }
            // Unplug mid-write: disconnect at 10MB, for resume tests
            "flaky-write" => {
                p.name = "MT6768 (write drops @10MB)".into();
                p.faults = vec![(0, DeviceFault::WriteDead(10 * 1024 * 1024))];
                p.exploits = vec!["kamakiri2".into()];
            }
            // Mixed A/B layout + unreadable bootctrl: slot undeterminable (vbmeta must error, not guess)
            "ab-unknown-slot" => {
                p.name = "MT6877 (A/B, bootctrl unreadable)".into();
                p.da_code = 0x6877;
                p.partitions = ab_partitions();
                p.slot = None;
                p.bootctrl = false;
                p.exploits = vec!["kamakiri2".into()];
            }
            // DA rejects service (SEND_DA status error): for error propagation tests
            "no-emmc-info" => {
                p.name = "MT6768 (no emmc info)".into();
                p.emmc_info = false;
                p.exploits = vec!["kamakiri2".into()];
            }
            // Flash health: reserved blocks 80% consumed (PRE_EOL 0x02), life 50% (0x05) → Warning.
            "v5-eol-warning" => {
                p.name = "MT6768 (eMMC aging warning)".into();
                p.ext_csd_pre_eol = Some(0x02);
                p.ext_csd_life_a = Some(0x05);
                p.ext_csd_life_b = Some(0x05);
                p.exploits = vec!["kamakiri2".into()];
            }
            // Real-device failure reproduction: MT6768, no SLA/DAA, eMMC; first status of DA extensions boot_to
            // returns non-zero (simulates the user's "boot to error -> extension not enabled -> write timeout").
            "v5-daext-reject" => {
                p.name = "MT6768 (DA ext boot_to status1 error)".into();
                p.daext_boot_to_status1 = Some(0xC001_0004); // UNSUPPORTED
                p.exploits = vec!["kamakiri2".into(), "carbonara".into()];
            }
            // CUSTOM_ACK rejection: boot_to succeeds but the device returns no ACK magic -> extension cannot be enabled
            "v5-daext-noack" => {
                p.name = "MT6768 (DA ext CUSTOM_ACK reject)".into();
                p.daext_accept = false;
                p.exploits = vec!["kamakiri2".into(), "carbonara".into()];
            }
            // Flash health: reserved blocks 90% (0x03), life estimate exceeded (0x0B) → Critical.
            "v5-eol-urgent" => {
                p.name = "MT6768 (eMMC near EOL)".into();
                p.ext_csd_pre_eol = Some(0x03);
                p.ext_csd_life_a = Some(0x0B);
                p.ext_csd_life_b = Some(0x0A);
                p.exploits = vec!["kamakiri2".into()];
            }
            _ => return None,
        }
        p.fit_storage();
        Some(p)
    }
}
