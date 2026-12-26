//! M2.5 doctor->fix intent-layer tests.

use super::*;

#[test]
fn doctor_suggests_only_verified_symptoms() {
    let report = preflight(&PreflightInput::default());
    let rows = diagnoses(&report);
    assert!(
        rows.iter()
            .all(|d| d.fix_symptom.is_none() || d.status != ItemStatus::Ok)
    );
    let json = render_doctor_json(&report, false);
    assert!(json.contains("\"fix_symptom\":"), "{json}");
    let text = render_doctor_text(&report, false);
    assert!(
        !text.contains("Recipe:"),
        "Unknown findings must not auto-select a recipe: {text}"
    );
}

#[test]
fn doctor_critical_health_maps_to_wear_recipe() {
    let input = PreflightInput {
        health: FlashHealth {
            grade: crate::core::flash_health::HealthGrade::Critical,
            ..FlashHealth::default()
        },
        ..PreflightInput::default()
    };
    let rows = diagnoses(&preflight(&input));
    let health = rows.iter().find(|d| d.check == "flash-health").unwrap();
    assert_eq!(health.fix_symptom, Some("wear"));
    assert!(render_doctor_text(&preflight(&input), false).contains("mtkclient fix wear"));
}

#[test]
fn fix_from_doctor_fails_closed_without_verified_recipe() {
    let empty: Vec<String> = vec!["--from-doctor".into()];
    assert!(cmd_fix(&empty, false).is_err());
}
