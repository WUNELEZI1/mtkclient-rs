//! `fix` — symptom → advisory recipe (offline, never executes writes).

use super::*;

/// One primitive command in a fix recipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixStep {
    pub description: &'static str,
    pub command: &'static str,
    /// Whether the primitive is a write/erase/unlock that still needs the
    /// authorization sandbox (explicit confirmation, or --yes in scripts).
    pub needs_authorization: bool,
}

/// A verified, advisory recipe for one symptom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixPlan {
    pub symptom: &'static str,
    pub summary: &'static str,
    pub likely_cause: &'static str,
    pub steps: &'static [FixStep],
}

/// Normalize a symptom token: lowercase alphanumerics only.
pub(crate) fn symptom_key(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

pub(crate) const FIX_NOP: FixPlan = FixPlan {
    symptom: "no-port / device-not-detected",
    summary: "The device is not visible over USB",
    likely_cause: "Wrong mode (not BROM/Preloader), missing MTK USB/WinUSB driver, or a bad cable/port.",
    steps: &[
        FixStep {
            description: "Enumerate local ports and confirm the PC sees the device (read-only).",
            command: "mtkclient serial",
            needs_authorization: false,
        },
        FixStep {
            description: "Inspect the offline path plan and per-item evidence (read-only).",
            command: "mtkclient plan printgpt",
            needs_authorization: false,
        },
        FixStep {
            description: "On Windows install the MTK USB/WinUSB driver as Administrator, then retry.",
            command: "mtkclient serial",
            needs_authorization: false,
        },
    ],
};

pub(crate) const FIX_DRIVER: FixPlan = FixPlan {
    symptom: "driver / winusb",
    summary: "USB driver is missing or mis-bound",
    likely_cause: "Windows bound the MTK device to a vendor driver instead of WinUSB.",
    steps: &[
        FixStep {
            description: "Check whether the device is enumerated (read-only).",
            command: "mtkclient serial",
            needs_authorization: false,
        },
        FixStep {
            description: "Follow the README driver setup as Administrator, then re-enumerate.",
            command: "mtkclient serial",
            needs_authorization: false,
        },
    ],
};

pub(crate) const FIX_LOCKED: FixPlan = FixPlan {
    symptom: "locked / unlock / bootloader-locked",
    summary: "Bootloader is locked",
    likely_cause: "seccfg lock state and vbmeta verification are still enabled.",
    steps: &[
        FixStep {
            description: "Back up all partitions first (read-only).",
            command: "mtkclient rl backup/",
            needs_authorization: false,
        },
        FixStep {
            description: "Back up Preloader and BROM for brick recovery (read-only).",
            command: "mtkclient dumppreloader",
            needs_authorization: false,
        },
        FixStep {
            description: "Unlock bootloader (seccfg + vbmeta); this WIPES user data and needs confirmation.",
            command: "mtkclient unlock",
            needs_authorization: true,
        },
    ],
};

pub(crate) const FIX_BOOTLOOP: FixPlan = FixPlan {
    symptom: "bootloop / stuck-boot / wont-boot",
    summary: "Device loops at boot or never boots",
    likely_cause: "A patched/corrupt boot or vbmeta image, or a failed prior flash.",
    steps: &[
        FixStep {
            description: "Validate the image header and hash offline.",
            command: "mtkclient imgcheck boot.img --hash",
            needs_authorization: false,
        },
        FixStep {
            description: "Back up current partitions before changing anything.",
            command: "mtkclient rl backup/",
            needs_authorization: false,
        },
        FixStep {
            description: "Reflash the affected partition with post-write verification (needs confirmation).",
            command: "mtkclient w boot boot.img --verify",
            needs_authorization: true,
        },
    ],
};

pub(crate) const FIX_VERITY: FixPlan = FixPlan {
    symptom: "dm-verity / verification / verity",
    summary: "Verified boot rejects the modified image",
    likely_cause: "vbmeta still carries a valid verification descriptor for the changed partition.",
    steps: &[
        FixStep {
            description: "Patch a vbmeta image offline (no device connection).",
            command: "mtkclient avb disable vbmeta.img",
            needs_authorization: false,
        },
        FixStep {
            description: "Write the patched vbmeta (dangerous partition, needs confirmation).",
            command: "mtkclient w vbmeta vbmeta.img",
            needs_authorization: true,
        },
    ],
};

pub(crate) const FIX_BRICKED: FixPlan = FixPlan {
    symptom: "bricked / no-boot / recovery",
    summary: "Device appears hard-bricked",
    likely_cause: "Boot chain / preloader damaged; recovery depends on what the BROM can still read.",
    steps: &[
        FixStep {
            description: "Dump the Preloader from RAM via the BROM fallback.",
            command: "mtkclient dumppreloader",
            needs_authorization: false,
        },
        FixStep {
            description: "Dump the BROM from RAM (read-only).",
            command: "mtkclient dumpbrom",
            needs_authorization: false,
        },
        FixStep {
            description: "Probe offline exploit paths to see which recovery routes are available.",
            command: "mtkclient exploit probe",
            needs_authorization: false,
        },
    ],
};

pub(crate) const FIX_FRP: FixPlan = FixPlan {
    symptom: "frp / google-lock / forgot-password",
    summary: "Factory Reset Protection (FRP) lock",
    likely_cause: "The OEM FRP flag in the frp partition is still set.",
    steps: &[
        FixStep {
            description: "Back up partitions first (read-only).",
            command: "mtkclient rl backup/",
            needs_authorization: false,
        },
        FixStep {
            description: "FRP OEM unlock (dangerous operation, needs confirmation).",
            command: "mtkclient frp",
            needs_authorization: true,
        },
    ],
};

pub(crate) const FIX_USERDATA: FixPlan = FixPlan {
    symptom: "userdata / decrypt / encrypted",
    summary: "Userdata is encrypted / unreadable",
    likely_cause: "FBE or metadata encryption with keys not available to the current session.",
    steps: &[
        FixStep {
            description: "Triage the encryption scheme from fstab offline (no decryption yet).",
            command: "mtkclient cryptinfo --fstab fstab.img",
            needs_authorization: false,
        },
        FixStep {
            description: "Browse the filesystem; supply CE/DE keys when prompted (authorization required).",
            command: "mtkclient fs_shell userdata ls /",
            needs_authorization: true,
        },
    ],
};

pub(crate) const FIX_WEAR: FixPlan = FixPlan {
    symptom: "wear / flash-health / eol",
    summary: "Flash wear or end-of-life warning",
    likely_cause: "High reserved-block consumption or an exceeded life estimate.",
    steps: &[
        FixStep {
            description: "Read the offline health report (Unknown is not healthy).",
            command: "mtkclient doctor",
            needs_authorization: false,
        },
        FixStep {
            description: "Back up immediately if health is degraded (read-only).",
            command: "mtkclient rl backup/",
            needs_authorization: false,
        },
        FixStep {
            description: "Avoid further writes and never use --force on a worn device.",
            command: "(no write recommended)",
            needs_authorization: false,
        },
    ],
};

/// ZYB learning tablets: stage ① of the real three-stage recovery case.
/// Repeated USB plug/unplug sound with a dark screen means the Preloader keeps
/// re-enumerating (boot bootloop), NOT a hard brick — flash the boot image
/// during an enumeration window. Captured from a confirmed 2026-11-11 case.
pub(crate) const FIX_ZYB_NO_SCREEN_USB: FixPlan = FixPlan {
    symptom: "zyb-no-screen-usb / zyb-dark-usb-repeat",
    summary: "ZYB tablet dark screen with repeated USB plug/unplug sound",
    likely_cause: "Boot chain damaged -> bootloop; Preloader re-enumerates on every watchdog reset, not a hard brick.",
    steps: &[
        FixStep {
            description: "Confirm the MTK Preloader/VCOM port and the repeated enumeration (read-only).",
            command: "mtkclient doctor",
            needs_authorization: false,
        },
        FixStep {
            description: "Keep power stable (short cable / rear USB / charged tablet), then reflash boot_a during an enumeration window (confirmation required). DA session reuse tolerates unstable links.",
            command: "mtkclient w boot_a boot_a.img",
            needs_authorization: true,
        },
        FixStep {
            description: "MANDATORY companion step: disable vbmeta verification, or the modified boot triggers stage ② AVB red-text loop (confirmation required).",
            command: "mtkclient zyb vbmeta 0",
            needs_authorization: true,
        },
    ],
};

/// ZYB stage ②: verified boot rejects the modified boot image. This is a
/// direct real-world case of the generic `FIX_VERITY`, with the ZYB one-shot
/// primitive named explicitly. `w boot` + `zyb vbmeta 0` MUST be a pair.
pub(crate) const FIX_ZYB_AVB_RED: FixPlan = FixPlan {
    symptom: "zyb-avb-red / zyb-dm-verity / zyb-stuck-logo",
    summary: "ZYB tablet shows AVB red text ('device is corrupt' / dm-verity) and loops at logo",
    likely_cause: "Only boot was flashed; vbmeta still verifies it. MTK enables AVB by default, so the modified boot is rejected.",
    steps: &[
        FixStep {
            description: "Understand the cause: flashing boot without disabling vbmeta always triggers this loop.",
            command: "mtkclient doctor",
            needs_authorization: false,
        },
        FixStep {
            description: "Disable vbmeta verification (ZYB one-shot; confirmation required). Do NOT skip this after flashing boot.",
            command: "mtkclient zyb vbmeta 0",
            needs_authorization: true,
        },
        FixStep {
            description: "If red text persists, reflash the stock boot_a for this exact model/version, then repeat vbmeta disable (confirmation required).",
            command: "mtkclient w boot_a boot_a.img",
            needs_authorization: true,
        },
    ],
};

/// ZYB stage ③: framework bootloop after AVB is cleared. For a Magisk-patched
/// stock boot, kernel/ramdisk match system/vendor, so stale data/metadata is
/// the top cause; `zyb erase_data` resolved the confirmed case.
pub(crate) const FIX_ZYB_FRAMEWORK_LOOP: FixPlan = FixPlan {
    symptom: "zyb-framework-loop / zyb-boot-animation-restart / zyb-data-conflict",
    summary: "ZYB tablet plays boot animation then loops at the logo after AVB is cleared",
    likely_cause: "Framework bootloop: with a patched stock boot, kernel/ramdisk match; stale data/metadata (encryption/overlay/root residue) conflicts with early-init.",
    steps: &[
        FixStep {
            description: "Confirm boot_a is the stock image for this exact model; if not, replace it before further steps (confirmation required).",
            command: "mtkclient w boot_a boot_a.img",
            needs_authorization: true,
        },
        FixStep {
            description: "Double-clear userdata+metadata ('zyb erase_data'); first boot after wipe is slow by design, do not misread it as another loop (confirmation required, WIPES data).",
            command: "mtkclient zyb erase_data",
            needs_authorization: true,
        },
        FixStep {
            description: "If still stuck, flash an UNPATCHED stock boot to isolate a patch problem (confirmation required).",
            command: "mtkclient w boot_a boot_a.img",
            needs_authorization: true,
        },
    ],
};

/// All symptom plans, in display order.
pub const FIX_PLANS: &[FixPlan] = &[
    FIX_NOP,
    FIX_DRIVER,
    FIX_LOCKED,
    FIX_BOOTLOOP,
    FIX_VERITY,
    FIX_BRICKED,
    FIX_FRP,
    FIX_USERDATA,
    FIX_WEAR,
    FIX_ZYB_NO_SCREEN_USB,
    FIX_ZYB_AVB_RED,
    FIX_ZYB_FRAMEWORK_LOOP,
];

/// Resolve a symptom token (canonical or alias) to a verified recipe.
pub fn symptom_plan(token: &str) -> Option<&'static FixPlan> {
    let key = symptom_key(token);
    let keys: &[(&str, usize)] = &[
        ("noport", 0),
        ("devicenotdetected", 0),
        ("notdetected", 0),
        ("connect", 0),
        ("connection", 0),
        ("usb", 0),
        ("driver", 1),
        ("winusb", 1),
        ("locked", 2),
        ("unlock", 2),
        ("bootloaderlocked", 2),
        ("bootloop", 3),
        ("stuckboot", 3),
        ("wontboot", 3),
        ("dmverity", 4),
        ("verification", 4),
        ("verity", 4),
        ("bricked", 5),
        ("noboot", 5),
        ("recovery", 5),
        ("frp", 6),
        ("googlelock", 6),
        ("forgotpassword", 6),
        ("userdata", 7),
        ("decrypt", 7),
        ("encrypted", 7),
        ("wear", 8),
        ("flashhealth", 8),
        ("eol", 8),
        ("zybnoscreenusb", 9),
        ("zybdarkusbrepeat", 9),
        ("zybusbrepeat", 9),
        ("zybavbred", 10),
        ("zybdmverity", 10),
        ("zybstucklogo", 10),
        ("zybframeworkloop", 11),
        ("zybbootanimationrestart", 11),
        ("zybdataconflict", 11),
    ];
    keys.iter()
        .find(|(k, _)| *k == key)
        .map(|(_, i)| &FIX_PLANS[*i])
}

pub(crate) fn render_fix_text(plan: &FixPlan, expert: bool) -> String {
    let mut out = String::new();
    if expert {
        out.push_str("[expert] Full detail mode enabled (--expert / MTK_EXPERT=1).\n");
    }
    out.push_str(&format!("Fix plan: {} (advisory only)\n", plan.symptom));
    out.push_str("================================\n");
    out.push_str(&format!("Summary:      {}\n", plan.summary));
    out.push_str(&format!("Likely cause: {}\n\n", plan.likely_cause));
    out.push_str("Primitive commands this plan would use (NOT executed):\n");
    for (i, step) in plan.steps.iter().enumerate() {
        out.push_str(&format!("  {}. {}\n", i + 1, step.description));
        out.push_str(&format!("     command: {}\n", step.command));
        out.push_str(&format!(
            "     authorization: {}\n",
            if step.needs_authorization {
                "REQUIRED (write/erase/unlock; explicit confirmation or --yes)"
            } else {
                "none (read-only / offline)"
            }
        ));
    }
    out.push('\n');
    out.push_str(AUDIT_NOTE);
    out.push('\n');
    out
}

pub(crate) fn render_fix_json(plan: &FixPlan, expert: bool) -> String {
    let mut out = String::from("{\n");
    out.push_str("  \"command\": \"fix\",\n");
    out.push_str("  \"advisory_only\": true,\n");
    out.push_str(&format!("  \"expert\": {},\n", bool_token(expert)));
    out.push_str(&format!("  \"symptom\": {},\n", jstr(plan.symptom)));
    out.push_str(&format!("  \"summary\": {},\n", jstr(plan.summary)));
    out.push_str(&format!(
        "  \"likely_cause\": {},\n",
        jstr(plan.likely_cause)
    ));
    out.push_str("  \"steps\": [\n");
    for (i, s) in plan.steps.iter().enumerate() {
        out.push_str(&format!(
            "    {{\"description\":{},\"command\":{},\"requires_authorization\":{}}}{}\n",
            jstr(s.description),
            jstr(s.command),
            bool_token(s.needs_authorization),
            if i + 1 == plan.steps.len() { "" } else { "," }
        ));
    }
    out.push_str("  ],\n");
    out.push_str(&format!("  \"note\": {}\n", jstr(AUDIT_NOTE)));
    out.push_str("}\n");
    out
}

pub(crate) fn fix_index() -> String {
    let mut out =
        String::from("Usage: mtkclient fix <symptom|--from-doctor> [--format text|json]\n");
    out.push_str("Known symptoms (aliases accepted):\n");
    for p in FIX_PLANS {
        out.push_str(&format!("  {:<38} {}\n", p.symptom, p.summary));
    }
    out.push_str("Run `mtkclient fix --list` to see this index.\n");
    out
}

/// `mtkclient fix <symptom|--from-doctor> [--format text|json]` — advisory intent layer only.
pub fn cmd_fix(args: &[String], expert: bool) -> Result<(), String> {
    let fmt = output_format(args)?;
    if args.iter().any(|a| a == "--list" || a == "--help") {
        print!("{}", fix_index());
        return Ok(());
    }
    let symptom = if args.iter().any(|a| a == "--from-doctor") {
        // Connect the M2.5 intent layer: derive an advisory recipe from the
        // read-only preflight report. Ambiguous or unverified findings never
        // auto-select a recipe (fail closed).
        let report = build_report(args)?;
        let mut matches: Vec<&'static str> = diagnoses(&report)
            .into_iter()
            .filter(|d| d.status != ItemStatus::Ok)
            .filter_map(|d| d.fix_symptom)
            .collect();
        matches.sort_unstable();
        matches.dedup();
        match matches.as_slice() {
            [only] => *only,
            [] => {
                return Err(
                    "doctor found no verified symptom with a fix recipe; inspect `mtkclient doctor` output"
                        .into(),
                );
            }
            _ => {
                return Err(
                    "doctor found multiple fix recipes; choose one explicitly with `mtkclient fix <symptom>`"
                        .into(),
                );
            }
        }
    } else {
        args.iter()
            .find(|a| !a.starts_with('-'))
            .ok_or_else(fix_index)?
    };
    let plan = symptom_plan(symptom).ok_or_else(|| {
        format!("Unknown symptom '{symptom}'. Run `mtkclient fix --list` for supported symptoms.")
    })?;
    if fmt == "json" {
        print!("{}", render_fix_json(plan, expert));
    } else {
        print!("{}", render_fix_text(plan, expert));
    }
    Ok(())
}
