//! Declarative recipe data model (M1).
//!
//! A [`Recipe`] is a *declarative* list of [`Step`]s. Each step declares its
//! authorization **intent** (role / operation / confidence / resource) instead
//! of embedding a trust decision. The required capability is always recomputed
//! from that intent via the M0 policy — a recipe can never smuggle in a
//! pre-approved low level. This is the "capability-driven, not flow-driven"
//! rule already used by `ops`.
//!
//! The model is pure data: it touches no device and performs no I/O, so the
//! whole recipe→plan→transaction path is exhaustively testable offline.

use crate::auth::policy::apply_override;
use crate::auth::{AuthLevel, Capability, Confidence, Operation, Resource, Role};

/// The authorization intent of a single step. `min_level`, when present, can
/// only *tighten* the policy result (see [`apply_override`]); it can never
/// weaken a level derived from role/op/confidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpIntent {
    pub role: Role,
    pub operation: Operation,
    pub confidence: Confidence,
    pub resource: Resource,
    pub min_level: Option<AuthLevel>,
}

impl OpIntent {
    pub fn new(
        role: Role,
        operation: Operation,
        confidence: Confidence,
        resource: Resource,
    ) -> Self {
        Self {
            role,
            operation,
            confidence,
            resource,
            min_level: None,
        }
    }

    /// A read-only, automatically-approved intent (audit only).
    pub fn read(role: Role, resource: Resource) -> Self {
        Self::new(role, Operation::Read, Confidence::High, resource)
    }

    /// Recompute the required capability. This is the single source of truth;
    /// callers must use it rather than trusting any stored level.
    pub fn capability(&self) -> Capability {
        let base = crate::auth::required_level(self.role, self.operation, self.confidence);
        Capability::new(
            apply_override(base, self.min_level),
            self.resource.clone(),
            self.operation,
        )
    }
}

/// One declarative step in a recipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Stable, unique id within the recipe (used as the journal key).
    pub id: String,
    /// Human-readable description (shown in plan / status output).
    pub description: String,
    /// The primitive command this step expands to (advisory in text output).
    pub command: String,
    /// Authorization intent; the capability is derived from this, never stored.
    pub intent: OpIntent,
    /// Some(undo-command) marks the step as reversible; None means irreversible.
    /// Only reversible steps can be rolled back.
    pub undo: Option<String>,
    /// Explicit warning for destructive steps (e.g. wiping userdata). Surfaced
    /// in plans, status and machine-readable envelopes so the user is told the
    /// exact consequence *before* authorization. Frozen into the plan's scope
    /// key: a warning removed between plan and apply is detected as tampering,
    /// so informed consent cannot be silently stripped away.
    pub warning: Option<String>,
}

impl Step {
    pub fn is_reversible(&self) -> bool {
        self.undo.is_some()
    }

    /// The capability required to authorize this step.
    pub fn capability(&self) -> Capability {
        self.intent.capability()
    }
}

/// Builder for [`Step`], kept small so built-in recipes read declaratively.
#[derive(Debug, Clone)]
pub struct StepBuilder {
    step: Step,
}

impl StepBuilder {
    pub fn new(id: impl Into<String>, command: impl Into<String>) -> Self {
        let id = id.into();
        Self {
            step: Step {
                description: id.clone(),
                id,
                command: command.into(),
                intent: OpIntent::read(Role::Firmware, Resource::Partition("device".into())),
                undo: None,
                warning: None,
            },
        }
    }

    pub fn describe(mut self, text: impl Into<String>) -> Self {
        self.step.description = text.into();
        self
    }

    pub fn intent(mut self, intent: OpIntent) -> Self {
        self.step.intent = intent;
        self
    }

    /// Mark the step reversible with an explicit undo command.
    pub fn reversible(mut self, undo: impl Into<String>) -> Self {
        self.step.undo = Some(undo.into());
        self
    }

    /// Tighten the derived level (can never weaken it).
    pub fn min_level(mut self, level: AuthLevel) -> Self {
        self.step.intent.min_level = Some(level);
        self
    }

    /// Attach an explicit warning shown before this step is authorized. Used
    /// for irreversible/destructive actions so data-loss consent is informed.
    pub fn warn(mut self, text: impl Into<String>) -> Self {
        self.step.warning = Some(text.into());
        self
    }

    pub fn build(self) -> Step {
        self.step
    }
}

/// A named, declarative recipe: an ordered list of steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipe {
    pub name: String,
    pub summary: String,
    pub steps: Vec<Step>,
}

impl Recipe {
    pub fn new(name: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            summary: summary.into(),
            steps: Vec::new(),
        }
    }

    pub fn with_steps(mut self, steps: Vec<Step>) -> Self {
        self.steps = steps;
        self
    }

    /// Validate structural invariants: non-empty, unique step ids, and every
    /// step must declare a non-empty command. Returns a list of human-readable
    /// problems (empty means valid).
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.name.trim().is_empty() {
            problems.push("recipe name is empty".to_string());
        }
        if self.steps.is_empty() {
            problems.push("recipe has no steps".to_string());
        }
        let mut seen = std::collections::BTreeSet::new();
        for (i, step) in self.steps.iter().enumerate() {
            if step.id.trim().is_empty() {
                problems.push(format!("step {i} has an empty id"));
            } else if !seen.insert(step.id.as_str()) {
                problems.push(format!("duplicate step id: {}", step.id));
            }
            if step.command.trim().is_empty() {
                problems.push(format!("step '{}' has an empty command", step.id));
            }
        }
        problems
    }

    pub fn is_valid(&self) -> bool {
        self.validate().is_empty()
    }

    /// Highest authorization level across all steps (L0 when empty).
    pub fn max_level(&self) -> AuthLevel {
        self.steps
            .iter()
            .fold(AuthLevel::Auto, |acc, s| acc.max(s.capability().level))
    }

    /// Explicit warnings attached to destructive steps, in step order. Used by
    /// plan/apply output and the JSON envelope so data loss is always disclosed.
    pub fn warnings(&self) -> Vec<(String, String)> {
        self.steps
            .iter()
            .filter_map(|s| s.warning.as_ref().map(|w| (s.id.clone(), w.clone())))
            .collect()
    }

    /// True when at least one step carries an explicit destructive-action warning.
    pub fn has_warnings(&self) -> bool {
        self.steps.iter().any(|s| s.warning.is_some())
    }

    /// Resources touched by the recipe, in step order (deduplicated).
    pub fn resources(&self) -> Vec<String> {
        let mut out = Vec::new();
        for step in &self.steps {
            let label = step.intent.resource.label();
            if !out.contains(&label) {
                out.push(label);
            }
        }
        out
    }
}
