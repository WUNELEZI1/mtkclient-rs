//! Executor: the **single execution entry point**.
//!
//! Responsibility boundaries:
//! - decide what to do → delegated to [`Orchestrator`] (Planner search + decision logging);
//! - translate `PlanStep` into [`crate::session::Session`] calls;
//! - after each step, **verify the capability actually increased** (guarding against "step ran but had no effect");
//! - at the end check `required ⊆ acquired`, error out if unsatisfied instead of continuing.
//!
//! This makes "capability-driven" **verifiable**: logs show both the planning conclusion and each step's capability gain.

use log::{info, trace};

use crate::confirm::DangerConfirm;
use crate::core::capability::{Capability, CapabilitySet};
use crate::core::device::ProtocolVersion;
use crate::core::plan::{Mode, PlanStep};
use crate::exploit::orchestrator::{Decision, DecisionLog, Orchestrator};
use crate::exploit::planner::{PlanError, Planner};
use crate::exploit::registry::ExploitRegistry;
use crate::ops::{Op, OpCtx, OpOutcome};
use crate::session::Session;

/// Execution error.
#[derive(Debug)]
pub enum ExecError {
    /// Planning failed (no feasible path)
    Plan(PlanError),
    /// A step failed to execute
    Step { step: String, msg: String },
    /// Step finished but the capability did not increase (backend did not take effect)
    NoProgress {
        step: String,
        missing: Vec<&'static str>,
    },
    /// All steps finished but the target capability is still unsatisfied
    Incomplete { missing: Vec<&'static str> },
    /// The op itself failed
    Op(String),
}

impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecError::Plan(e) => write!(f, "Planning failed: {}", e),
            ExecError::Step { step, msg } => write!(f, "Step {} failed: {}", step, msg),
            ExecError::NoProgress { step, missing } => {
                write!(
                    f,
                    "Step {} did not produce the expected capability: {}",
                    step,
                    missing.join(",")
                )
            }
            ExecError::Incomplete { missing } => {
                write!(
                    f,
                    "Capabilities still missing after execution: {}",
                    missing.join(",")
                )
            }
            ExecError::Op(m) => write!(f, "Operation failed: {}", m),
        }
    }
}

impl std::error::Error for ExecError {}

/// Execution report.
#[derive(Debug)]
pub struct ExecReport {
    pub decision: DecisionLog,
    /// Steps actually executed (label)
    pub executed: Vec<String>,
    /// Capabilities newly gained by each step
    pub gains: Vec<(String, Vec<&'static str>)>,
    /// Op execution result (summary / artifacts / key counts) for caller display and test assertions
    #[allow(dead_code)]
    pub outcome: OpOutcome,
}

/// Executor.
pub struct Executor {
    orch: Orchestrator,
    /// Danger-operation confirmer (`--yes` / interactive terminal)
    confirm: DangerConfirm,
}

impl Executor {
    pub fn new(mode: Mode) -> Self {
        Self {
            orch: Orchestrator::new(Planner::new(ExploitRegistry::builtin(), mode)),
            confirm: DangerConfirm::new(false),
        }
    }

    /// `--yes`: skip interaction and warnings, pass through directly (for script/programmatic calls).
    pub fn with_assume_yes(mut self, yes: bool) -> Self {
        self.confirm = DangerConfirm::new(yes);
        self
    }

    /// Test-only: pre-approve every authorization level (headless flow tests).
    #[cfg(test)]
    pub fn with_approve_all(mut self) -> Self {
        self.confirm.approve_all = true;
        self
    }

    /// Allow interactive confirmation (enabled by the CLI when stdin is a terminal).
    pub fn with_interactive(mut self, on: bool) -> Self {
        self.confirm.set_interactive(on);
        self
    }

    /// Print the decision (human-readable + single-line JSON) and return the log object.
    fn announce(
        &self,
        goal: &'static str,
        session: &mut dyn Session,
        required: CapabilitySet,
        log_level: u8,
    ) -> Result<Decision, ExecError> {
        let state = session.state();
        let current = session.caps();
        let decision = self
            .orch
            .decide(
                goal,
                required,
                current,
                &state,
                session.da(),
                session.da_source(),
            )
            .map_err(|e| {
                println!(
                    "{}",
                    Orchestrator::log_failure(
                        goal,
                        required,
                        &e,
                        &state,
                        self.orch.planner().mode().label(),
                        session.da_source()
                    )
                );
                ExecError::Plan(e)
            })?;

        log::debug!("[exec] execution backend: {}", session.label());
        // Human-readable (includes gap / selected / alternatives / reason)
        print!("{}", decision.log.human());
        // Structured decision log: emitted from --log 2 (by default only the human-readable selected/reason is kept,
        // to avoid a whole JSON line mixed into normal flashing output). The `plan` command still always emits JSON.
        if log_level >= 2 {
            println!("{}", decision.log.json());
        }
        if let Some(alt) = decision.alternatives.first() {
            trace!(
                "[exec] suboptimal path (cost={}): {}",
                alt.cost.total(),
                alt.labels().join(" -> ")
            );
        }
        Ok(decision)
    }

    /// Execute an op.
    pub fn execute(
        &mut self,
        op: &dyn Op,
        session: &mut dyn Session,
        write_artifacts: bool,
        log_level: u8,
    ) -> Result<ExecReport, ExecError> {
        let required = op.required_caps();
        let decision = self.announce(op.name(), session, required, log_level)?;
        let log = decision.log.clone();
        // The decision is the execution plan: do not re-plan, avoiding a mismatch between "what the log says" and "what actually runs"
        let steps = decision.selected.steps.clone();

        let mut acquired = session.caps();
        let mut executed = Vec::new();
        let mut gains = Vec::new();

        for (i, step) in steps.iter().enumerate() {
            let label = step.label();
            info!("[exec] step {}/{}: {}", i + 1, steps.len(), label);
            self.run_step(step, session)?;
            executed.push(label.clone());

            let effect = self.effect_of(step);
            let actual = session.caps();
            let missing: Vec<&'static str> = Capability::ALL
                .iter()
                .filter(|c| effect.contains(**c) && !actual.contains(**c))
                .map(|c| c.label())
                .collect();
            if !missing.is_empty() {
                return Err(ExecError::NoProgress {
                    step: label,
                    missing,
                });
            }
            let before = acquired;
            acquired = acquired.union(effect);
            let gained: Vec<&'static str> = Capability::ALL
                .iter()
                .filter(|c| acquired.contains(**c) && !before.contains(**c))
                .map(|c| c.label())
                .collect();
            trace!("[exec] capability gain: [{}]", gained.join(","));
            gains.push((label, gained));
        }

        let missing: Vec<&'static str> = Capability::ALL
            .iter()
            .filter(|c| required.contains(**c) && !acquired.contains(**c))
            .map(|c| c.label())
            .collect();
        if !missing.is_empty() {
            return Err(ExecError::Incomplete { missing });
        }
        trace!(
            "[exec] capabilities complete: [{}]",
            Capability::ALL
                .iter()
                .filter(|c| acquired.contains(**c))
                .map(|c| c.label())
                .collect::<Vec<_>>()
                .join(",")
        );

        let mut ctx = OpCtx {
            session,
            write_artifacts,
            log_level,
            confirm: &mut self.confirm,
        };
        let outcome = op.run(&mut ctx).map_err(ExecError::Op)?;
        info!("[exec] complete: {}", outcome.summary);
        if !outcome.facts.is_empty() {
            log::debug!(
                "[exec] facts: {}",
                outcome
                    .facts
                    .iter()
                    .map(|(k, v)| format!("{}={}", k, v))
                    .collect::<Vec<_>>()
                    .join(" ")
            );
        }

        Ok(ExecReport {
            decision: log,
            executed,
            gains,
            outcome,
        })
    }

    /// `PlanStep` → concrete backend call.
    fn run_step(&self, step: &PlanStep, session: &mut dyn Session) -> Result<(), ExecError> {
        let label = step.label();
        let res = match step {
            PlanStep::Exploit(name) => session.apply_exploit(name),
            PlanStep::DaLoad(_) => session.load_da(),
            PlanStep::ParamAdjust("open_storage") => session.open_storage(),
            PlanStep::ParamAdjust("parse_gpt") => session.parse_gpt(),
            other => Err(format!(
                "Executor does not yet support this step: {}",
                other.label()
            )),
        };
        res.map_err(|msg| ExecError::Step { step: label, msg })
    }

    /// Capabilities "expected" from each step.
    fn effect_of(&self, step: &PlanStep) -> CapabilitySet {
        match step {
            PlanStep::Exploit(name) => self
                .orch
                .planner()
                .registry()
                .get(name)
                .map(|m| m.produces)
                .unwrap_or(CapabilitySet::EMPTY),
            PlanStep::DaLoad(proto) => {
                let mut s = CapabilitySet::EMPTY.with(Capability::DaLoaded);
                s.insert(match proto {
                    ProtocolVersion::V6 => Capability::DaXml,
                    _ => Capability::DaXFlash,
                });
                s
            }
            PlanStep::ParamAdjust("open_storage") => CapabilitySet::EMPTY
                .with(Capability::StorageRead)
                .with(Capability::StorageWrite),
            PlanStep::ParamAdjust("parse_gpt") => CapabilitySet::EMPTY.with(Capability::GptParsed),
            _ => CapabilitySet::EMPTY,
        }
    }
}

#[cfg(all(test, feature = "vdev"))]
#[path = "ops_flow.rs"]
mod ops_flow;

#[cfg(all(test, feature = "vdev"))]
mod tests;
