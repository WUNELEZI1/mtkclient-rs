//! Transaction engine for recipes (M1).
//!
//! Turns a declarative [`Recipe`] into a `plan → dry-run → apply →
//! status/rollback` lifecycle. Every step carries a capability recomputed from
//! its intent; the plan aggregates the highest level and the resource set, and
//! `apply` re-verifies each step's scope against the plan before executing so a
//! recipe mutated between plan and apply cannot escalate privileges.
//!
//! The engine is deliberately backend-agnostic: a [`StepSink`] abstracts what
//! "execute" and "undo" mean. The CLI supplies a sink backed by the real ops
//! layer; tests supply a recording sink. This keeps the whole transaction
//! state machine pure and offline-verifiable.

use super::model::{Recipe, Step};
use crate::auth::{AuthBackend, Authorizer, Capability};

/// A planned step: intent + its recomputed capability, frozen at plan time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedStep {
    pub id: String,
    pub capability: Capability,
    pub reversible: bool,
    /// Warning carried by this step, frozen at plan time for output integrity.
    pub warning: Option<String>,
    /// Serialized intent used for scope re-verification at apply time.
    pub intent_key: String,
}

/// An immutable plan produced from a validated recipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub recipe: String,
    pub steps: Vec<PlannedStep>,
    /// Highest required level across steps.
    pub max_level: crate::auth::AuthLevel,
    /// All involved resources (audit labels), deduplicated in step order.
    pub resources: Vec<String>,
}

/// Errors from plan construction or authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    /// The recipe failed structural validation (details attached).
    Invalid(Vec<String>),
    /// A step's capability changed between plan and apply (tamper / drift).
    ScopeChanged {
        step: String,
        expected: String,
        got: String,
    },
    /// Authorization was denied for a capability.
    Denied { step: String, error: String },
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlanError::Invalid(items) => write!(f, "invalid recipe: {}", items.join("; ")),
            PlanError::ScopeChanged {
                step,
                expected,
                got,
            } => {
                write!(
                    f,
                    "step '{step}' scope changed: planned {expected}, now {got}"
                )
            }
            PlanError::Denied { step, error } => write!(f, "step '{step}' denied: {error}"),
        }
    }
}

/// Stable key for a step's consent-relevant surface: intent plus the explicit
/// warning. Captured at plan time and re-checked at apply time so neither the
/// authorization scope nor the data-loss disclosure can be stripped silently.
fn intent_key(step: &Step) -> String {
    let intent = &step.intent;
    let min = match intent.min_level {
        Some(l) => l.as_str(),
        None => "none",
    };
    let warning = step.warning.as_deref().unwrap_or("none");
    format!(
        "{}|{}|{}|{}|{}|{}",
        intent.role.as_str(),
        intent.operation.as_str(),
        intent.confidence.as_str(),
        intent.resource.label(),
        min,
        warning,
    )
}

impl Plan {
    /// Build a plan from a recipe. Validation failures are surfaced before any
    /// step is produced, so an invalid recipe can never enter `apply`.
    pub fn build(recipe: &Recipe) -> Result<Self, PlanError> {
        let problems = recipe.validate();
        if !problems.is_empty() {
            return Err(PlanError::Invalid(problems));
        }
        let steps: Vec<PlannedStep> = recipe
            .steps
            .iter()
            .map(|step| PlannedStep {
                id: step.id.clone(),
                capability: step.capability(),
                reversible: step.is_reversible(),
                warning: step.warning.clone(),
                intent_key: intent_key(step),
            })
            .collect();
        let max_level = steps.iter().fold(crate::auth::AuthLevel::Auto, |a, s| {
            a.max(s.capability.level)
        });
        let resources = recipe.resources();
        Ok(Self {
            recipe: recipe.name.clone(),
            steps,
            max_level,
            resources,
        })
    }

    /// Re-verify a live step against the frozen plan entry. Returns the derived
    /// capability (authoritative) on success.
    pub fn verify_step(&self, step: &Step) -> Result<Capability, PlanError> {
        let planned =
            self.steps
                .iter()
                .find(|p| p.id == step.id)
                .ok_or_else(|| PlanError::ScopeChanged {
                    step: step.id.clone(),
                    expected: "existing step".into(),
                    got: "unknown step".into(),
                })?;
        let now_key = intent_key(step);
        if now_key != planned.intent_key {
            return Err(PlanError::ScopeChanged {
                step: step.id.clone(),
                expected: planned.intent_key.clone(),
                got: now_key,
            });
        }
        let cap = step.capability();
        if cap != planned.capability {
            return Err(PlanError::ScopeChanged {
                step: step.id.clone(),
                expected: format!("{:?}", planned.capability),
                got: format!("{cap:?}"),
            });
        }
        Ok(cap)
    }
}

/// Result of applying one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepOutcome {
    Ok,
    /// The sink executed the step but produced a message (e.g. advisory text).
    Note(String),
}

/// Backend abstraction: what "execute" / "undo" a primitive means.
pub trait StepSink {
    fn execute(&mut self, step: &Step, cap: &Capability) -> Result<StepOutcome, String>;
    fn undo(&mut self, step: &Step) -> Result<(), String>;
}

/// Journal event types, forming an append-only audit trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Planned,
    Authorized {
        level: crate::auth::AuthLevel,
    },
    Applied {
        outcome: StepOutcome,
    },
    Failed {
        reason: String,
    },
    RolledBack,
    /// A reversible step whose undo command failed.
    RollbackFailed {
        reason: String,
    },
    /// An irreversible step was left as-is (nothing to undo) — not a failure.
    SkippedIrreversible,
}

/// A single journal record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub seq: usize,
    pub step: String,
    pub event: Event,
}

/// Lifecycle state of a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxState {
    Planned,
    Applied,
    Failed,
    RolledBack,
    PartialRollback,
}

/// A transaction couples an immutable plan with an append-only journal.
#[derive(Debug, Clone)]
pub struct Transaction {
    pub plan: Plan,
    pub state: TxState,
    pub journal: Vec<JournalEntry>,
}

impl Transaction {
    pub fn new(plan: Plan) -> Self {
        let mut tx = Self {
            plan,
            state: TxState::Planned,
            journal: Vec::new(),
        };
        tx.record(String::new(), Event::Planned);
        tx
    }

    fn record(&mut self, step: impl Into<String>, event: Event) {
        let seq = self.journal.len() + 1;
        self.journal.push(JournalEntry {
            seq,
            step: step.into(),
            event,
        });
    }

    /// Render the plan as stable text (used by `plan` and `dry-run`).
    pub fn render_plan(&self, recipe: &Recipe) -> String {
        let mut out = String::new();
        out.push_str(&format!("Recipe: {} — {}\n", recipe.name, recipe.summary));
        out.push_str(&format!(
            "Max auth level: {}\n",
            self.plan.max_level.as_str()
        ));
        out.push_str(&format!("Resources: {}\n", self.plan.resources.join(", ")));
        out.push('\n');
        for (i, step) in recipe.steps.iter().enumerate() {
            let cap = self.plan.steps[i].capability.clone();
            let rev = if step.is_reversible() {
                "reversible"
            } else {
                "irreversible"
            };
            out.push_str(&format!(
                "{:>2}. [{}] {} ({})\n    $ {}\n",
                i + 1,
                cap.level.as_str(),
                step.description,
                rev,
                step.command,
            ));
        }
        out
    }

    /// Apply every step: re-verify scope, authorize, then execute. Stops at the
    /// first failure and records it. `assume_yes` mirrors the CLI `--yes` and is
    /// subject to the authorizer's L0/L1-only fast path.
    pub fn apply<B: AuthBackend, S: StepSink>(
        &mut self,
        recipe: &Recipe,
        sink: &mut S,
        authorizer: &mut Authorizer<B>,
    ) -> Result<(), PlanError> {
        if self.state == TxState::Applied {
            return Ok(()); // idempotent: already applied
        }
        for step in &recipe.steps {
            let cap = self.plan.verify_step(step)?;
            if let Err(e) = authorizer.check(cap.clone()) {
                let err = e.to_string();
                self.record(
                    &step.id,
                    Event::Failed {
                        reason: err.clone(),
                    },
                );
                self.state = TxState::Failed;
                return Err(PlanError::Denied {
                    step: step.id.clone(),
                    error: err,
                });
            }
            self.record(&step.id, Event::Authorized { level: cap.level });
            match sink.execute(step, &cap) {
                Ok(outcome) => self.record(&step.id, Event::Applied { outcome }),
                Err(reason) => {
                    self.record(
                        &step.id,
                        Event::Failed {
                            reason: reason.clone(),
                        },
                    );
                    self.state = TxState::Failed;
                    return Err(PlanError::Denied {
                        step: step.id.clone(),
                        error: reason,
                    });
                }
            }
        }
        self.state = TxState::Applied;
        Ok(())
    }

    /// Roll back all reversible steps in reverse order. Idempotent: a step
    /// already rolled back is skipped. Irreversible steps (e.g. reads used as
    /// snapshots) have nothing to undo and are recorded as
    /// [`Event::SkippedIrreversible`] — they never count as a rollback failure.
    /// Only a reversible step whose `undo` fails makes the rollback fail; other
    /// reversible steps still get rolled back so the device is left as close to
    /// its original state as possible.
    pub fn rollback<S: StepSink>(&mut self, recipe: &Recipe, sink: &mut S) -> Result<(), String> {
        let mut last_error: Option<String> = None;
        let mut any_rolled = false;
        let mut any_undo_failed = false;

        let by_id: std::collections::BTreeMap<&str, &Step> =
            recipe.steps.iter().map(|s| (s.id.as_str(), s)).collect();
        let order: Vec<String> = self
            .journal
            .iter()
            .filter(|e| matches!(e.event, Event::Applied { .. }))
            .map(|e| e.step.clone())
            .collect();

        for id in order.iter().rev() {
            let already = self
                .journal
                .iter()
                .any(|e| e.step == *id && matches!(e.event, Event::RolledBack));
            if already {
                continue;
            }
            match by_id.get(id.as_str()) {
                Some(step) if step.is_reversible() => match sink.undo(step) {
                    Ok(()) => {
                        self.record(id, Event::RolledBack);
                        any_rolled = true;
                    }
                    Err(reason) => {
                        self.record(
                            id,
                            Event::RollbackFailed {
                                reason: reason.clone(),
                            },
                        );
                        last_error = Some(reason);
                        any_undo_failed = true;
                    }
                },
                _ => self.record(id, Event::SkippedIrreversible),
            }
        }

        self.state = if any_undo_failed && any_rolled {
            TxState::PartialRollback
        } else if any_undo_failed {
            TxState::Failed
        } else {
            TxState::RolledBack
        };

        match last_error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Human-readable status summary.
    pub fn status(&self) -> String {
        let applied = self
            .journal
            .iter()
            .filter(|e| matches!(e.event, Event::Applied { .. }))
            .count();
        let rolled = self
            .journal
            .iter()
            .filter(|e| matches!(e.event, Event::RolledBack))
            .count();
        let failed = self
            .journal
            .iter()
            .filter(|e| matches!(e.event, Event::Failed { .. } | Event::RollbackFailed { .. }))
            .count();
        format!(
            "recipe={} state={:?} applied={} rolled_back={} failed={} events={}",
            self.plan.recipe,
            self.state,
            applied,
            rolled,
            failed,
            self.journal.len(),
        )
    }
}
