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

pub(crate) fn json_escape(s: &str) -> String {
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

pub(crate) fn jstr(s: &str) -> String {
    format!("\"{}\"", json_escape(s))
}

pub(crate) fn bool_token(b: bool) -> &'static str {
    if b { "true" } else { "false" }
}

// ---------------------------------------------------------------------------
// Shared option parsing
// ---------------------------------------------------------------------------

/// Extract `--format text|json` (also `--format=json`). Defaults to `text`.
pub(crate) fn output_format(args: &[String]) -> Result<&'static str, String> {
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

pub(crate) fn parse_format(v: &str) -> Result<&'static str, String> {
    match v.to_ascii_lowercase().as_str() {
        "text" => Ok("text"),
        "json" => Ok("json"),
        other => Err(format!("unknown output format '{other}' (text|json)")),
    }
}

pub(crate) fn option_value<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    let i = args.iter().position(|a| a == key)?;
    args.get(i + 1).map(String::as_str)
}

pub(crate) fn parse_u64(s: &str) -> Result<u64, String> {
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
    let trace_fp = match option_value(args, "--trace") {
        Some(p) => crate::planning::fingerprint::from_trace_file(p)?,
        None => None,
    };
    if fmt == "json" {
        let mut json = render_doctor_json(&report, expert);
        if let Some(fp) = &trace_fp {
            let field = format!("  \"trace_diagnosis\": {},\n", fp.render_json());
            json = json.replacen("  \"note\":", &format!("{field}  \"note\":"), 1);
        }
        print!("{json}");
    } else {
        print!("{}", render_doctor_text(&report, expert));
        if let Some(fp) = &trace_fp {
            println!("\nTrace diagnosis (--trace):\n{}", fp.render_text());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// fix: symptom -> verified advisory recipe
// ---------------------------------------------------------------------------

mod fix;
#[cfg(test)]
mod tests;

pub use fix::cmd_fix;
#[cfg(test)]
pub(crate) use fix::*;

#[cfg(test)]
#[path = "doctor_m25_tests.rs"]
mod m25_tests;
