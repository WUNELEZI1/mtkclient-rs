//! `doctor` and `fix`: the beginner-facing intent layer.
//!
//! `doctor` reuses the pure [`crate::core::preflight::preflight`] aggregator to
//! produce a "problem -> cause -> suggested fix" report. `fix` maps a common
//! symptom to a verified, advisory recipe of primitive commands.
//!
//! Absolute-defence rules (identical spirit to `core::preflight` and `guide`):
//! - **Read-only / advisory only.** Neither command connects to a device,
//!   writes anything, or bypasses the authorization sandbox. `fix` only prints
//!   the commands it *would* run; it never executes them in this phase.
//! - **Unknown is not healthy.** Any check that cannot be performed is shown
//!   as `UNKNOWN` and never silently upgraded to `OK`.
//! - **Traceable.** The output always points at the audit/trace facilities
//!   (`--dump_trace`) and the authorization requirement for write primitives.
//! - No new dependency: JSON uses the same escaping style as
//!   `spec::render::json_escape` (kept local because that helper is crate-private
//!   and this module must stay inside its own file domain).

use crate::core::flash_health::FlashHealth;
use crate::core::imgcheck::check_header;
use crate::core::preflight::{
    ItemStatus, PreflightInput, PreflightItem, PreflightReport, preflight,
};

/// Standard footer: makes traceability and the authorization sandbox explicit.
pub(crate) const AUDIT_NOTE: &str = "\
Authorization & audit note: \
doctor is read-only and fix is advisory-only in this phase; neither writes to a device nor bypasses the authorization sandbox. \
Every primitive command above is still subject to the authorization policy: writes, erases and unlocks require explicit confirmation (or --yes in scripts). \
Operations are recorded in the audit trail and the in-process trace ring log (--dump_trace <FILE>) with the resolved role and authorization level. \
Unknown is never reported as healthy.";

// ---------------------------------------------------------------------------
// Minimal JSON escaping (mirrors spec::render::json_escape; no new dependency)
// ---------------------------------------------------------------------------

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn jstr(s: &str) -> String {
    format!("\"{}\"", json_escape(s))
}

fn bool_token(b: bool) -> &'static str {
    if b { "true" } else { "false" }
}

// ---------------------------------------------------------------------------
// Shared option parsing
// ---------------------------------------------------------------------------

/// Extract `--format text|json` (also `--format=json`). Defaults to `text`.
fn output_format(args: &[String]) -> Result<&'static str, String> {
    let mut fmt = "text";
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--json" {
            fmt = "json";
        } else if let Some(v) = a.strip_prefix("--format=") {
            fmt = parse_format(v)?;
        } else if a == "--format" {
            let v = args
                .get(i + 1)
                .ok_or_else(|| "--format needs a value (text|json)".to_string())?;
            fmt = parse_format(v)?;
            i += 1;
        }
        i += 1;
    }
    Ok(fmt)
}

fn parse_format(v: &str) -> Result<&'static str, String> {
    match v.to_ascii_lowercase().as_str() {
        "text" => Ok("text"),
        "json" => Ok("json"),
        other => Err(format!("unknown output format '{other}' (text|json)")),
    }
}

fn option_value<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    let i = args.iter().position(|a| a == key)?;
    args.get(i + 1).map(String::as_str)
}

fn parse_u64(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let hex = crate::util::strip_hex_prefix(s);
    if hex.len() < s.len() {
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid number: {s}"))
    } else {
        s.parse::<u64>().map_err(|_| format!("invalid number: {s}"))
    }
}

// ---------------------------------------------------------------------------
// doctor: problem -> cause -> suggested fix
// ---------------------------------------------------------------------------

/// One diagnosis row, derived entirely from a [`PreflightItem`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnosis {
    pub check: &'static str,
    pub status: ItemStatus,
    pub problem: String,
    pub cause: String,
    pub fix: String,
    /// Verified `fix` symptom token when a curated advisory recipe exists.
    /// `None` for Unknown or unmatched checks — never guessed.
    pub fix_symptom: Option<&'static str>,
}

/// Map a pre-flight check to a curated `fix` symptom, if one exists.
/// Conservative: only unambiguous Warning/Critical states map to a recipe.
fn suggest_symptom(check: &str, status: ItemStatus) -> Option<&'static str> {
    match (check, status) {
        ("flash-health", ItemStatus::Warning | ItemStatus::Critical) => Some("wear"),
        ("image-header", ItemStatus::Critical) => Some("bricked"),
        _ => None,
    }
}

/// Map one pre-flight item to an actionable diagnosis. Unknown items are
/// explicit "could not verify" entries — never "healthy".
fn diagnose(item: &PreflightItem) -> Diagnosis {
    let (problem, cause, fix) = match (item.name, item.status) {
        ("flash-health", ItemStatus::Unknown) => (
            "Flash health could not be determined",
            "EXT_CSD health bytes are unavailable (the real-device channel is not wired, or no --extcsd dump was supplied).",
            "mtkclient doctor --extcsd <512-byte-EXT_CSD.bin>  # offline decode of a prior dump",
        ),
        ("flash-health", ItemStatus::Warning) => (
            "Flash showing wear warning",
            "Reserved-block consumption or life estimate crossed the advisory 80% threshold.",
            "Back up now: mtkclient rl backup/  (avoid writes until the backup is verified)",
        ),
        ("flash-health", ItemStatus::Critical) => (
            "Flash severely worn - bricking risk",
            "Urgent reserved-block consumption or an exceeded life estimate was reported.",
            "Stop writing; back up readable partitions (mtkclient r boot boot.img). Do NOT use --force.",
        ),
        ("flash-health", ItemStatus::Ok) => (
            "None",
            "EXT_CSD health indicators are within normal limits.",
            "No action needed.",
        ),
        ("capacity", ItemStatus::Unknown) => (
            "Capacity match could not be checked",
            "No --image was supplied (and --part-size is 0), so image and partition sizes cannot be compared.",
            "mtkclient doctor --image <file> --part-size <bytes>",
        ),
        ("capacity", ItemStatus::Critical) => (
            "Image exceeds the target partition",
            "image_size > partition_size; this tool never truncates an image to fit.",
            "Use a smaller image or a larger target partition; do not use --force.",
        ),
        ("capacity", ItemStatus::Ok) => (
            "None",
            "Image fits the target partition.",
            "No action needed.",
        ),
        ("alignment", ItemStatus::Unknown) => (
            "Write alignment could not be checked",
            "Image size is unknown, so block alignment cannot be verified.",
            "mtkclient doctor --image <file> --offset <bytes> --block-size 512",
        ),
        ("alignment", ItemStatus::Critical) => (
            "Write is not block-aligned",
            "The write offset or image size is not a multiple of the DA block size.",
            "Rebuild the image/offset with 512-byte alignment, then: mtkclient w <part> <img>",
        ),
        ("alignment", ItemStatus::Ok) => (
            "None",
            "Write offset and image size are block-aligned.",
            "No action needed.",
        ),
        ("image-header", ItemStatus::Unknown) => (
            "Image header was not checked",
            "No image was supplied, so its structural sanity is unknown.",
            "mtkclient imgcheck <file> --hash  then  mtkclient doctor --image <file>",
        ),
        ("image-header", ItemStatus::Critical) => (
            "Corrupt image header",
            "Header magic/sanity validation failed for the supplied image.",
            "Re-download or rebuild the image and run mtkclient imgcheck <file> --hash. Do NOT force it.",
        ),
        ("image-header", ItemStatus::Ok) => (
            "None",
            "Image header passed structural sanity checks.",
            "No action needed.",
        ),
        _ => (
            "Check could not be interpreted",
            "The check returned an unrecognised status; treat it as unverified.",
            "Re-run mtkclient doctor --format text with explicit --image/--extcsd inputs.",
        ),
    };
    Diagnosis {
        check: item.name,
        status: item.status,
        problem: problem.to_string(),
        cause: cause.to_string(),
        fix: fix.to_string(),
        fix_symptom: suggest_symptom(item.name, item.status),
    }
}

fn diagnoses(report: &PreflightReport) -> Vec<Diagnosis> {
    report.items.iter().map(diagnose).collect()
}

fn decision_token(report: &PreflightReport) -> &'static str {
    match report.decision {
        crate::core::preflight::PreflightDecision::Proceed => "PROCEED",
        crate::core::preflight::PreflightDecision::ProceedWithWarning => {
            "PROCEED WITH WARNING (confirmation required)"
        }
        crate::core::preflight::PreflightDecision::Refuse => "REFUSE (do not write)",
    }
}

/// Human-readable doctor report.
pub fn render_doctor_text(report: &PreflightReport, expert: bool) -> String {
    let mut out = String::new();
    if expert {
        out.push_str("[expert] Full detail mode enabled (--expert / MTK_EXPERT=1).\n");
    }
    out.push_str("Doctor report (read-only; no device access)\n");
    out.push_str("==========================================\n");
    for item in &report.items {
        out.push_str(&format!(
            "  [{:<8}] {}: {}\n",
            item.status.label(),
            item.name,
            item.detail
        ));
    }
    out.push_str(&format!(
        "  Health grade: {} | overall: {}\n",
        report.health_grade.label(),
        report.worst_status().label()
    ));
    out.push_str(&format!(
        "  Decision: {}{}\n\n",
        decision_token(report),
        if report.forced { " [forced]" } else { "" }
    ));

    out.push_str("Findings (problem -> cause -> suggested fix):\n");
    let rows = diagnoses(report);
    let notable: Vec<&Diagnosis> = rows.iter().filter(|d| d.status != ItemStatus::Ok).collect();
    if notable.is_empty() {
        out.push_str("  No problems in the checks that could be performed.\n");
    } else {
        for d in notable {
            out.push_str(&format!("  * {} [{}]\n", d.check, d.status.label()));
            out.push_str(&format!("      Problem: {}\n", d.problem));
            out.push_str(&format!("      Cause:   {}\n", d.cause));
            out.push_str(&format!("      Fix:     {}\n", d.fix));
            if let Some(symptom) = d.fix_symptom {
                out.push_str(&format!(
                    "      Recipe:  mtkclient fix {symptom}  (advisory, read-only)\n"
                ));
            }
        }
    }
    out.push('\n');
    out.push_str(AUDIT_NOTE);
    out.push('\n');
    out
}

/// Strict-JSON doctor report (escaping mirrors `spec::render::json_escape`).
pub fn render_doctor_json(report: &PreflightReport, expert: bool) -> String {
    let rows = diagnoses(report);
    let mut out = String::from("{\n");
    out.push_str("  \"command\": \"doctor\",\n");
    out.push_str(&format!("  \"read_only\": {},\n", bool_token(true)));
    out.push_str(&format!("  \"expert\": {},\n", bool_token(expert)));
    out.push_str(&format!(
        "  \"decision\": {},\n",
        jstr(decision_token(report))
    ));
    out.push_str(&format!(
        "  \"worst_status\": {},\n",
        jstr(report.worst_status().label())
    ));
    out.push_str(&format!(
        "  \"health_grade\": {},\n",
        jstr(report.health_grade.label())
    ));
    out.push_str(&format!("  \"forced\": {},\n", bool_token(report.forced)));
    out.push_str("  \"diagnoses\": [\n");
    for (i, d) in rows.iter().enumerate() {
        let symptom = match d.fix_symptom {
            Some(s) => jstr(s),
            None => "null".to_string(),
        };
        out.push_str(&format!(
            "    {{\"check\":{},\"status\":{},\"problem\":{},\"cause\":{},\"fix\":{},\"fix_symptom\":{}}}{}\n",
            jstr(d.check),
            jstr(d.status.label()),
            jstr(&d.problem),
            jstr(&d.cause),
            jstr(&d.fix),
            symptom,
            if i + 1 == rows.len() { "" } else { "," }
        ));
    }
    out.push_str("  ],\n");
    out.push_str(&format!("  \"note\": {}\n", jstr(AUDIT_NOTE)));
    out.push_str("}\n");
    out
}

/// Build a pre-flight report from local, read-only inputs only.
fn build_report(args: &[String]) -> Result<PreflightReport, String> {
    let mut health = FlashHealth::default(); // Unknown unless a real dump is supplied
    if let Some(path) = option_value(args, "--extcsd") {
        let data = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
        health = FlashHealth::from_ext_csd(&data);
    }

    let (image_check, image_size) = if let Some(path) = option_value(args, "--image") {
        let data = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
        (Some(check_header(&data)), data.len() as u64)
    } else {
        (None, 0)
    };

    let part_size = option_value(args, "--part-size")
        .map(parse_u64)
        .transpose()?
        .unwrap_or(0);
    let offset = option_value(args, "--offset")
        .map(parse_u64)
        .transpose()?
        .unwrap_or(0);
    let block_size = option_value(args, "--block-size")
        .map(parse_u64)
        .transpose()?
        .unwrap_or(512);

    let input = PreflightInput {
        health,
        image: image_check,
        image_size,
        partition_size: part_size,
        write_offset: offset,
        block_size,
        force: args.iter().any(|a| a == "--force"),
    };
    Ok(preflight(&input))
}

/// `mtkclient doctor [--image <file>] [--extcsd <bin>] [--part-size N] [--offset N]
///  [--block-size N] [--force] [--format text|json]`
pub fn cmd_doctor(args: &[String], expert: bool) -> Result<(), String> {
    let fmt = output_format(args)?;
    let report = build_report(args)?;
    if fmt == "json" {
        print!("{}", render_doctor_json(&report, expert));
    } else {
        print!("{}", render_doctor_text(&report, expert));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// fix: symptom -> verified advisory recipe
// ---------------------------------------------------------------------------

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
fn symptom_key(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

const FIX_NOP: FixPlan = FixPlan {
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

const FIX_DRIVER: FixPlan = FixPlan {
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

const FIX_LOCKED: FixPlan = FixPlan {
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

const FIX_BOOTLOOP: FixPlan = FixPlan {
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

const FIX_VERITY: FixPlan = FixPlan {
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

const FIX_BRICKED: FixPlan = FixPlan {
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

const FIX_FRP: FixPlan = FixPlan {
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

const FIX_USERDATA: FixPlan = FixPlan {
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

const FIX_WEAR: FixPlan = FixPlan {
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
const FIX_ZYB_NO_SCREEN_USB: FixPlan = FixPlan {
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
const FIX_ZYB_AVB_RED: FixPlan = FixPlan {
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
const FIX_ZYB_FRAMEWORK_LOOP: FixPlan = FixPlan {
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

fn render_fix_text(plan: &FixPlan, expert: bool) -> String {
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

fn render_fix_json(plan: &FixPlan, expert: bool) -> String {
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

fn fix_index() -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::preflight::{PreflightDecision, PreflightInput};

    fn report(input: &PreflightInput) -> PreflightReport {
        preflight(input)
    }

    #[test]
    fn unknown_is_reported_as_unverified_not_healthy() {
        let r = report(&PreflightInput::default());
        let rows = diagnoses(&r);
        let health = rows.iter().find(|d| d.check == "flash-health").unwrap();
        assert_eq!(health.status, ItemStatus::Unknown);
        assert!(health.problem.contains("could not be determined"));
        assert!(health.fix.contains("doctor --extcsd"));
        let text = render_doctor_text(&r, false);
        assert!(text.contains("[UNKNOWN ] flash-health"), "{text}");
    }

    #[test]
    fn doctor_text_and_json_are_self_consistent() {
        let r = report(&PreflightInput::default());
        let text = render_doctor_text(&r, false);
        let json = render_doctor_json(&r, false);
        assert!(text.contains("Doctor report"));
        assert!(text.contains("problem -> cause -> suggested fix"));
        assert!(json.starts_with("{\n") && json.ends_with("}\n"));
        assert!(
            json.contains("\"status\": \"UNKNOWN\"") || json.contains("\"status\":\"UNKNOWN\"")
        );
        assert!(json.contains("\"read_only\": true"));
    }

    #[test]
    fn critical_health_gets_a_bricking_fix() {
        let input = PreflightInput {
            health: FlashHealth {
                grade: crate::core::flash_health::HealthGrade::Critical,
                ..FlashHealth::default()
            },
            ..PreflightInput::default()
        };
        let r = report(&input);
        assert_eq!(r.decision, PreflightDecision::Refuse);
        let d = diagnoses(&r)
            .into_iter()
            .find(|d| d.check == "flash-health")
            .unwrap();
        assert!(d.problem.contains("bricking risk"));
        assert!(d.fix.contains("Do NOT use --force"));
    }

    #[test]
    fn output_format_parses_and_rejects() {
        assert_eq!(output_format(&[]).unwrap(), "text");
        assert_eq!(
            output_format(&["--format".into(), "json".into()]).unwrap(),
            "json"
        );
        assert_eq!(output_format(&["--format=json".into()]).unwrap(), "json");
        assert!(output_format(&["--format".into(), "xml".into()]).is_err());
        assert!(output_format(&["--format".into()]).is_err());
    }

    #[test]
    fn cmd_doctor_runs_offline_with_no_args() {
        assert!(cmd_doctor(&[], false).is_ok());
        assert!(cmd_doctor(&["--format".into(), "json".into()], true).is_ok());
    }

    #[test]
    fn symptom_plan_resolves_canonical_and_aliases() {
        assert_eq!(symptom_plan("no-port").unwrap().symptom, FIX_NOP.symptom);
        assert_eq!(
            symptom_plan("Device Not Detected").unwrap().symptom,
            FIX_NOP.symptom
        );
        assert_eq!(
            symptom_plan("dm-verity").unwrap().symptom,
            FIX_VERITY.symptom
        );
        assert_eq!(symptom_plan("FRP").unwrap().symptom, FIX_FRP.symptom);
        assert!(symptom_plan("nonsense").is_none());
    }

    #[test]
    fn fix_plan_marks_write_steps_as_requiring_authorization() {
        let plan = symptom_plan("locked").unwrap();
        assert!(plan.steps.iter().any(|s| s.needs_authorization));
        let text = render_fix_text(plan, true);
        assert!(text.contains("REQUIRED (write/erase/unlock"));
        assert!(text.contains("NOT executed"));
        let json = render_fix_json(plan, true);
        assert!(json.contains("\"requires_authorization\":true"));
    }

    #[test]
    fn fix_footer_mentions_audit_and_sandbox() {
        assert!(AUDIT_NOTE.contains("authorization sandbox"));
        assert!(AUDIT_NOTE.contains("audit trail"));
        assert!(AUDIT_NOTE.contains("--dump_trace"));
    }

    #[test]
    fn cmd_fix_lists_and_reports_unknown_symptom() {
        assert!(cmd_fix(&["--list".into()], false).is_ok());
        assert!(cmd_fix(&["locked".into(), "--format".into(), "json".into()], false).is_ok());
        assert!(cmd_fix(&["bogus".into()], false).is_err());
    }

    // Real ZYB three-stage recovery case (confirmed 2026-11-11), absorbed into
    // the advisory symptom library. These lock in the "boot + vbmeta pair"
    // rule and the stage-3 double-clear, all consult-only (never executed).

    #[test]
    fn zyb_symptoms_resolve_by_canonical_and_alias() {
        assert_eq!(
            symptom_plan("zyb-no-screen-usb").unwrap().symptom,
            FIX_ZYB_NO_SCREEN_USB.symptom
        );
        assert_eq!(
            symptom_plan("ZYB USB Repeat").unwrap().symptom,
            FIX_ZYB_NO_SCREEN_USB.symptom
        );
        assert_eq!(
            symptom_plan("zyb-avb-red").unwrap().symptom,
            FIX_ZYB_AVB_RED.symptom
        );
        assert_eq!(
            symptom_plan("zyb-dm-verity").unwrap().symptom,
            FIX_ZYB_AVB_RED.symptom
        );
        assert_eq!(
            symptom_plan("zyb-framework-loop").unwrap().symptom,
            FIX_ZYB_FRAMEWORK_LOOP.symptom
        );
        assert_eq!(
            symptom_plan("zyb-data-conflict").unwrap().symptom,
            FIX_ZYB_FRAMEWORK_LOOP.symptom
        );
    }

    #[test]
    fn zyb_stage_one_pairs_boot_with_vbmeta() {
        let cmds: Vec<&str> = FIX_ZYB_NO_SCREEN_USB
            .steps
            .iter()
            .map(|s| s.command)
            .collect();
        assert!(
            cmds.iter().any(|c| c.contains("w boot_a")),
            "stage 1 must reflash boot during the enumeration window"
        );
        assert!(
            cmds.iter().any(|c| c.contains("zyb vbmeta 0")),
            "stage 1 must pair boot flash with vbmeta disable (real-world rule)"
        );
    }

    #[test]
    fn zyb_stage_two_emphasizes_vbmeta_companion() {
        let plan = symptom_plan("zyb-avb-red").unwrap();
        assert!(
            plan.steps
                .iter()
                .any(|s| s.command.contains("zyb vbmeta 0") && s.needs_authorization)
        );
        let text = render_fix_text(plan, false);
        assert!(
            text.contains("Do NOT skip this"),
            "must warn against skipping vbmeta"
        );
        assert!(text.contains("NOT executed"), "advisory only");
    }

    #[test]
    fn zyb_stage_three_uses_double_clear_and_wipes_data() {
        let plan = symptom_plan("zyb-framework-loop").unwrap();
        let erase = plan
            .steps
            .iter()
            .find(|s| s.command.contains("zyb erase_data"))
            .expect("stage 3 must double-clear data/metadata");
        assert!(
            erase.needs_authorization,
            "erase_data wipes data, needs confirmation"
        );
        assert!(erase.description.contains("WIPES data"));
    }
}

#[cfg(test)]
#[path = "doctor_m25_tests.rs"]
mod m25_tests;
