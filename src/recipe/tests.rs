//! Unit tests for the declarative recipe + transaction engine (M1).

use super::builtin;
use super::engine::{Event, Plan, PlanError, Transaction, TxState};
use super::model::{OpIntent, Recipe, StepBuilder};
use super::{ApprovalBackend, RecordingSink};
use crate::auth::{Authorizer, Confidence, DenyBackend, Operation, Resource, Role};

fn trivial() -> Recipe {
    Recipe::new("t", "test").with_steps(vec![
        StepBuilder::new("s1", "r boot_a out.img")
            .intent(OpIntent::read(
                Role::BootImage,
                Resource::Partition("boot_a".into()),
            ))
            .build(),
    ])
}

#[test]
fn recipe_validation_catches_empty_and_duplicates() {
    assert_eq!(Recipe::new("", "").validate().len(), 2); // empty name + no steps
    let dup = Recipe::new("r", "s").with_steps(vec![
        StepBuilder::new("x", "a").build(),
        StepBuilder::new("x", "b").build(),
    ]);
    assert!(dup.validate().iter().any(|p| p.contains("duplicate")));
    assert!(trivial().is_valid());
}

#[test]
fn capability_is_recomputed_from_intent_not_trusted_input() {
    // Unknown role + write must fail closed to Critical regardless of confidence.
    let intent = OpIntent::new(
        Role::Unknown,
        Operation::Write,
        Confidence::High,
        Resource::Partition("mystery".into()),
    );
    assert_eq!(intent.capability().level, crate::auth::AuthLevel::Critical);

    // min_level can only tighten; a normal firmware read stays L0.
    let read = OpIntent::read(Role::Firmware, Resource::Partition("expdb".into()));
    assert_eq!(read.capability().level, crate::auth::AuthLevel::Auto);
}

#[test]
fn plan_build_rejects_invalid_recipe() {
    assert!(matches!(
        Plan::build(&Recipe::new("", "")),
        Err(PlanError::Invalid(_))
    ));
    let plan = Plan::build(&trivial()).unwrap();
    assert_eq!(plan.steps.len(), 1);
    assert_eq!(plan.max_level, crate::auth::AuthLevel::Auto);
    assert_eq!(plan.resources, vec!["partition:boot_a"]);
}

#[test]
fn apply_yes_approves_l0_l1_and_records_journal() {
    let recipe = trivial();
    let plan = Plan::build(&recipe).unwrap();
    let mut tx = Transaction::new(plan);
    let mut sink = RecordingSink::default();
    let mut auth = Authorizer::new(
        true,
        ApprovalBackend {
            max_level: crate::auth::AuthLevel::Standard,
        },
    );
    assert!(tx.apply(&recipe, &mut sink, &mut auth).is_ok());
    assert_eq!(tx.state, TxState::Applied);
    assert_eq!(sink.executed, vec!["s1"]);
    assert!(
        tx.journal
            .iter()
            .any(|e| matches!(e.event, Event::Authorized { .. }))
    );
    assert!(
        tx.journal
            .iter()
            .any(|e| matches!(e.event, Event::Applied { .. }))
    );
}

#[test]
fn apply_without_yes_denies_state_changing_step() {
    // A boot write is L1 (Standard); the deny backend refuses non-interactive.
    let recipe = Recipe::new("w", "w").with_steps(vec![
        StepBuilder::new("wb", "w boot_a x")
            .intent(OpIntent::new(
                Role::BootImage,
                Operation::Write,
                Confidence::High,
                Resource::Partition("boot_a".into()),
            ))
            .build(),
    ]);
    let plan = Plan::build(&recipe).unwrap();
    let mut tx = Transaction::new(plan);
    let mut sink = RecordingSink::default();
    let mut auth = Authorizer::new(false, DenyBackend);
    assert!(matches!(
        tx.apply(&recipe, &mut sink, &mut auth),
        Err(PlanError::Denied { .. })
    ));
    assert_eq!(tx.state, TxState::Failed);
    assert!(
        sink.executed.is_empty(),
        "denied step must never reach the sink"
    );
}

#[test]
fn apply_records_sink_note_outcome() {
    let recipe = trivial();
    let plan = Plan::build(&recipe).unwrap();
    let mut tx = Transaction::new(plan);
    let mut sink = RecordingSink {
        note_on: Some("s1".into()),
        ..Default::default()
    };
    let mut auth = Authorizer::new(
        true,
        ApprovalBackend {
            max_level: crate::auth::AuthLevel::Standard,
        },
    );
    tx.apply(&recipe, &mut sink, &mut auth).unwrap();
    assert!(tx.journal.iter().any(|e| matches!(
        e.event,
        Event::Applied {
            outcome: super::engine::StepOutcome::Note(_)
        }
    )));
}

#[test]
fn apply_is_idempotent() {
    let recipe = trivial();
    let plan = Plan::build(&recipe).unwrap();
    let mut tx = Transaction::new(plan);
    let mut sink = RecordingSink::default();
    let mut auth = Authorizer::new(
        true,
        ApprovalBackend {
            max_level: crate::auth::AuthLevel::Standard,
        },
    );
    tx.apply(&recipe, &mut sink, &mut auth).unwrap();
    let journal_len = tx.journal.len();
    tx.apply(&recipe, &mut sink, &mut auth).unwrap();
    assert_eq!(
        tx.journal.len(),
        journal_len,
        "second apply must be a no-op"
    );
    assert_eq!(sink.executed.len(), 1);
}

#[test]
fn scope_change_between_plan_and_apply_is_rejected() {
    let recipe = trivial();
    let plan = Plan::build(&recipe).unwrap();
    let mut tx = Transaction::new(plan);
    let mut sink = RecordingSink::default();
    let mut auth = Authorizer::new(
        true,
        ApprovalBackend {
            max_level: crate::auth::AuthLevel::Critical,
        },
    );
    // Tamper: escalate the step from a read to a poke after planning.
    let tampered = Recipe::new("t", "test").with_steps(vec![
        StepBuilder::new("s1", "poke 0x0 1")
            .intent(OpIntent::new(
                Role::Firmware,
                Operation::Poke,
                Confidence::High,
                Resource::RawAddress(0),
            ))
            .build(),
    ]);
    assert!(matches!(
        tx.apply(&tampered, &mut sink, &mut auth),
        Err(PlanError::ScopeChanged { .. })
    ));
    assert!(sink.executed.is_empty(), "tampered step must not execute");
}

#[test]
fn failed_step_stops_transaction() {
    let recipe = Recipe::new("t", "t").with_steps(vec![
        StepBuilder::new("a", "r a")
            .intent(OpIntent::read(
                Role::Firmware,
                Resource::Partition("a".into()),
            ))
            .build(),
        StepBuilder::new("b", "r b")
            .intent(OpIntent::read(
                Role::Firmware,
                Resource::Partition("b".into()),
            ))
            .build(),
    ]);
    let plan = Plan::build(&recipe).unwrap();
    let mut tx = Transaction::new(plan);
    let mut sink = RecordingSink {
        fail_on: Some("a".into()),
        ..Default::default()
    };
    let mut auth = Authorizer::new(
        true,
        ApprovalBackend {
            max_level: crate::auth::AuthLevel::Standard,
        },
    );
    assert!(tx.apply(&recipe, &mut sink, &mut auth).is_err());
    assert_eq!(tx.state, TxState::Failed);
    assert_eq!(sink.executed, Vec::<String>::new()); // 'a' failed before recording; 'b' never ran
}

#[test]
fn rollback_reverses_reversible_steps_in_order_and_is_idempotent() {
    let recipe = builtin::update_boot_with_backup();
    let plan = Plan::build(&recipe).unwrap();
    let mut tx = Transaction::new(plan);
    let mut sink = RecordingSink::default();
    let mut auth = Authorizer::new(
        true,
        ApprovalBackend {
            max_level: crate::auth::AuthLevel::Critical,
        },
    );
    tx.apply(&recipe, &mut sink, &mut auth).unwrap();
    assert_eq!(tx.state, TxState::Applied);

    let mut undo_sink = RecordingSink::default();
    tx.rollback(&recipe, &mut undo_sink).unwrap();
    assert_eq!(tx.state, TxState::RolledBack);
    // Only the reversible 'flash-boot' step is undone (the read snapshot is not).
    assert_eq!(undo_sink.undone, vec!["flash-boot"]);

    // Idempotent: a second rollback performs no additional undo.
    let mut undo_sink2 = RecordingSink::default();
    tx.rollback(&recipe, &mut undo_sink2).unwrap();
    assert!(undo_sink2.undone.is_empty());
}

#[test]
fn rollback_of_irreversible_only_skips_without_error() {
    let recipe = Recipe::new("irrev", "irrev").with_steps(vec![
        StepBuilder::new("erase", "e userdata")
            .intent(OpIntent::new(
                Role::UserData,
                Operation::Erase,
                Confidence::High,
                Resource::Partition("userdata".into()),
            ))
            .build(),
    ]);
    let plan = Plan::build(&recipe).unwrap();
    let mut tx = Transaction::new(plan);
    let mut sink = RecordingSink::default();
    let mut auth = Authorizer::new(
        true,
        ApprovalBackend {
            max_level: crate::auth::AuthLevel::Critical,
        },
    );
    tx.apply(&recipe, &mut sink, &mut auth).unwrap();
    let mut undo_sink = RecordingSink::default();
    // Irreversible steps have nothing to undo: rollback succeeds but performs no undo.
    assert!(tx.rollback(&recipe, &mut undo_sink).is_ok());
    assert_eq!(tx.state, TxState::RolledBack);
    assert!(undo_sink.undone.is_empty());
    assert!(
        tx.journal
            .iter()
            .any(|e| matches!(e.event, Event::SkippedIrreversible))
    );
}

#[test]
fn rollback_undo_failure_marks_partial_or_failed() {
    // Two reversible steps; the second fails to undo. The first is still undone.
    let recipe = Recipe::new("r", "r").with_steps(vec![
        StepBuilder::new("a", "w a")
            .intent(OpIntent::new(
                Role::Firmware,
                Operation::Write,
                Confidence::High,
                Resource::Partition("a".into()),
            ))
            .reversible("restore a")
            .build(),
        StepBuilder::new("b", "w b")
            .intent(OpIntent::new(
                Role::Firmware,
                Operation::Write,
                Confidence::High,
                Resource::Partition("b".into()),
            ))
            .reversible("restore b")
            .build(),
    ]);
    let plan = Plan::build(&recipe).unwrap();
    let mut tx = Transaction::new(plan);
    let mut sink = RecordingSink::default();
    let mut auth = Authorizer::new(
        true,
        ApprovalBackend {
            max_level: crate::auth::AuthLevel::Standard,
        },
    );
    tx.apply(&recipe, &mut sink, &mut auth).unwrap();
    let mut undo_sink = RecordingSink {
        fail_undo_on: Some("b".into()),
        ..Default::default()
    };
    assert!(tx.rollback(&recipe, &mut undo_sink).is_err());
    assert_eq!(tx.state, TxState::PartialRollback);
    // 'b' undone first (reverse order) and failed; 'a' still undone afterwards.
    assert_eq!(undo_sink.undone, vec!["a"]);
}

#[test]
fn builtin_zyb_recipe_has_correct_levels_and_order() {
    let recipe = builtin::zyb_three_stage_recovery();
    assert!(recipe.is_valid());
    let plan = Plan::build(&recipe).unwrap();
    // backup-boot is L0 read, patch-vbmeta is L2, erase-data is L3.
    assert_eq!(plan.steps[0].capability.level, crate::auth::AuthLevel::Auto);
    assert_eq!(
        plan.steps[1].capability.level,
        crate::auth::AuthLevel::Elevated
    );
    assert_eq!(
        plan.steps[2].capability.level,
        crate::auth::AuthLevel::Critical
    );
    assert_eq!(plan.max_level, crate::auth::AuthLevel::Critical);
    assert!(!plan.steps[0].reversible);
}

#[test]
fn status_reflects_journal_counts() {
    let recipe = trivial();
    let plan = Plan::build(&recipe).unwrap();
    let mut tx = Transaction::new(plan);
    let status = tx.status();
    assert!(status.contains("state=Planned"));
    let mut sink = RecordingSink::default();
    let mut auth = Authorizer::new(
        true,
        ApprovalBackend {
            max_level: crate::auth::AuthLevel::Standard,
        },
    );
    tx.apply(&recipe, &mut sink, &mut auth).unwrap();
    let status = tx.status();
    assert!(status.contains("state=Applied"));
    assert!(status.contains("applied=1"));
}

// --- M2: data-loss warning contract ---------------------------------------

#[test]
fn zyb_three_stage_carries_data_loss_warning() {
    let recipe = builtin::zyb_three_stage_recovery();
    assert!(
        recipe.has_warnings(),
        "erase-data must carry an explicit warning"
    );
    let warnings = recipe.warnings();
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].0, "erase-data");
    let text = &warnings[0].1;
    assert!(text.to_ascii_lowercase().contains("permanent"));
    assert!(text.to_ascii_lowercase().contains("userdata"));
    assert!(text.to_ascii_lowercase().contains("cannot be undone"));
}

#[test]
fn userdata_erase_is_critical_and_warned() {
    let recipe = builtin::zyb_three_stage_recovery();
    let plan = Plan::build(&recipe).unwrap();
    let erase = plan.steps.iter().find(|p| p.id == "erase-data").unwrap();
    assert_eq!(erase.capability.level, crate::auth::AuthLevel::Critical);
    assert!(erase.warning.is_some(), "warning is frozen into the plan");
    // min_level(Critical) on top of policy: cannot be downgraded.
    assert_eq!(recipe.max_level(), crate::auth::AuthLevel::Critical);
}

#[test]
fn removing_a_warning_between_plan_and_apply_is_rejected() {
    // A recipe whose destructive warning is silently stripped after planning
    // must be caught by scope re-verification (informed consent cannot vanish).
    let with_warning = Recipe::new("w", "warn").with_steps(vec![
        StepBuilder::new("erase", "e userdata")
            .intent(OpIntent::new(
                Role::UserData,
                Operation::Erase,
                Confidence::High,
                Resource::Partition("userdata".into()),
            ))
            .warn("PERMANENT DATA LOSS")
            .build(),
    ]);
    let plan = Plan::build(&with_warning).unwrap();

    let stripped = Recipe::new("w", "warn").with_steps(vec![
        StepBuilder::new("erase", "e userdata")
            .intent(OpIntent::new(
                Role::UserData,
                Operation::Erase,
                Confidence::High,
                Resource::Partition("userdata".into()),
            ))
            .build(),
    ]);
    let mut tx = Transaction::new(plan);
    let mut sink = RecordingSink::default();
    let mut auth = Authorizer::new(
        true,
        ApprovalBackend {
            max_level: crate::auth::AuthLevel::Critical,
        },
    );
    let err = tx.apply(&stripped, &mut sink, &mut auth).unwrap_err();
    assert!(
        matches!(err, PlanError::ScopeChanged { .. }),
        "stripped warning must be a scope change: {err:?}"
    );
}

#[test]
fn read_only_recipe_has_no_warnings() {
    let recipe = builtin::backup_boot_and_vbmeta();
    assert!(!recipe.has_warnings());
    assert!(recipe.warnings().is_empty());
}
