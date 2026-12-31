//! Unit tests for doctor/fix output.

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
    assert!(json.contains("\"status\": \"UNKNOWN\"") || json.contains("\"status\":\"UNKNOWN\""));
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
