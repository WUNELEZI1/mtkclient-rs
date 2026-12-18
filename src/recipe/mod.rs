//! Declarative recipes + transactional execution (M1).
//!
//! This module turns the M0 authorization sandbox into a reusable, declarative
//! workflow engine:
//! - [`model`]: recipes are pure data; each step declares an authorization
//!   *intent* and the required capability is always recomputed from it.
//! - [`engine`]: a `plan → apply → status/rollback` state machine with an
//!   append-only journal, scope re-verification and step-level authorization.
//! - [`builtin`]: verified recipes (ZYB three-stage recovery, read-only backup,
//!   snapshot-then-update with undo) expressed in that model.
//!
//! Everything here is pure logic with a [`engine::StepSink`] abstraction for
//! the execution backend, so the entire lifecycle is testable offline. The CLI
//! supplies a real sink; tests supply a recording sink.

pub mod builtin;
pub mod cli;
pub mod engine;
pub mod model;

#[cfg(test)]
mod tests;

// Public API surface of the recipe module. Some items are consumed only by the
// CLI/tests or by downstream milestones; keep them re-exported without tripping
// the strict `-D warnings` gate on targets that do not use them yet.
#[allow(unused_imports)]
pub use engine::{
    Event, JournalEntry, Plan, PlanError, PlannedStep, StepOutcome, Transaction, TxState,
};
#[allow(unused_imports)]
pub use model::{OpIntent, Recipe, Step, StepBuilder};

use crate::auth::{AuthBackend, AuthError, AuthLevel, Capability};

/// A `StepSink` that records executed/undone step ids and optionally fails a
/// chosen step. Used by unit tests and by `dry-run` (which never touches a
/// device). Pure: no I/O, no state beyond the two id vectors.
#[derive(Debug, Default, Clone)]
pub struct RecordingSink {
    pub executed: Vec<String>,
    pub undone: Vec<String>,
    /// Step id that should fail on `execute` (simulate a device error).
    pub fail_on: Option<String>,
    /// Step id that should fail on `undo`.
    pub fail_undo_on: Option<String>,
    /// Step id that should return a note outcome on `execute`.
    pub note_on: Option<String>,
}

impl engine::StepSink for RecordingSink {
    fn execute(&mut self, step: &Step, _cap: &Capability) -> Result<StepOutcome, String> {
        if self.fail_on.as_deref() == Some(step.id.as_str()) {
            return Err(format!("simulated failure at {}", step.id));
        }
        self.executed.push(step.id.clone());
        if self.note_on.as_deref() == Some(step.id.as_str()) {
            return Ok(StepOutcome::Note(format!("note at {}", step.id)));
        }
        Ok(StepOutcome::Ok)
    }

    fn undo(&mut self, step: &Step) -> Result<(), String> {
        if self.fail_undo_on.as_deref() == Some(step.id.as_str()) {
            return Err(format!("simulated undo failure at {}", step.id));
        }
        self.undone.push(step.id.clone());
        Ok(())
    }
}

/// A backend that approves every capability up to and including `max_level`
/// (used in tests and for a fully pre-authorized non-interactive batch).
#[derive(Debug, Clone, Copy)]
pub struct ApprovalBackend {
    pub max_level: AuthLevel,
}

impl AuthBackend for ApprovalBackend {
    fn prompt(&mut self, _cap: &Capability, level: AuthLevel) -> Result<(), AuthError> {
        if level <= self.max_level {
            Ok(())
        } else {
            Err(AuthError::NeedConfirmation(level))
        }
    }
}
