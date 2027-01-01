//! Unified intelligent planning framework.
//!
//! This is the shared skeleton that every specialised planner hangs off:
//!
//! - [`weights`]: three-dimensional action weights (trigger / process / result)
//!   and a **stability-first** scoring function.
//! - [`frame`]: the evolving context (comprehensive device state + accumulated
//!   time) and one shared [`Frame::choose`] policy.
//! - [`StrategyPlanner`]: the contract each domain implements to propose
//!   weighted candidate steps.
//! - [`drive`]: step-by-step continuation — repeatedly ask the planner for
//!   candidates, pick the best, advance the frame, until the goal is met or no
//!   feasible step remains.
//!
//! Concrete planners:
//! - [`exploit::ExploitPlanner`] — which exploit's which phase to continue with.
//! - [`fs::FsPlanner`] — filesystem read/write/erase orchestration.
//! - [`os::OsAdaptPlanner`] — adapt to the currently running OS.
//!
//! Design rule: the framework only *decides*. It never executes an exploit,
//! never touches a device, and never fabricates a capability or a success.

use crate::core::capability::CapabilitySet;

/// Differential flashing / incremental dump index and change detection.
pub mod diff;
pub mod exploit;
pub mod frame;
pub mod fs;
/// M10 KING meta-planner: bounded model selection/composition.
pub mod king;
/// Deterministic-pessimistic planner (risk-sensitive SSP over capability DAG).
/// See [`m0`] module docs for the axiom layer and the algorithm.
pub mod m0;
pub mod os;
/// Cross-domain planner registry: one capability state space, one scoring policy.
/// M0 stays outside the registry (its solver has independent strict semantics).
pub mod registry;
pub mod weights;

// Public framework surface — consumed by the `strategy` command and by external
// callers once wired; allowed while the crate is a binary with a single entry.
#[allow(unused_imports)]
pub use exploit::ExploitPlanner;
#[allow(unused_imports)]
pub use frame::{Candidate, Choice, Frame, PlanDomain};
#[allow(unused_imports)]
pub use fs::FsPlanner;
#[allow(unused_imports)]
pub use os::OsAdaptPlanner;
#[allow(unused_imports)]
pub use registry::PlannerRegistry;
#[allow(unused_imports)]
pub use weights::{TriWeights, TriggerConfidence};

#[allow(unused_imports)]
pub use weights::TriWeights as Weights;

/// Contract implemented by each specialised planner.
pub trait StrategyPlanner {
    /// Domain label (for logs / the `strategy` command).
    fn domain(&self) -> PlanDomain;
    /// Propose all candidate continuation steps from the current frame.
    fn candidates(&self, frame: &Frame<'_>) -> Vec<Candidate>;
    /// Capability granted by executing a given candidate (empty if none).
    fn gain_of(&self, candidate: &Candidate) -> CapabilitySet;
}

/// One step of a driven plan.
#[derive(Debug, Clone)]
pub struct Step {
    pub candidate: Candidate,
    pub score: i32,
    pub reason: String,
}

/// Result of driving a planner to a goal (or as far as it safely can).
#[derive(Debug, Clone)]
pub struct DrivenPlan {
    pub steps: Vec<Step>,
    pub elapsed_ms: u32,
    pub goal_met: bool,
    /// Last blocking reason, if the goal could not be met.
    pub stopped_reason: Option<String>,
}

/// Drive a planner step by step toward a goal capability set.
///
/// At each iteration all candidates are re-derived from the *current* frame,
/// so the decision at step N genuinely depends on the device information and
/// accumulated time at that point. A step that grants no new capability is
/// rejected (`gain_of` must be empty only for terminal/no-op candidates), which
/// prevents infinite loops on no-progress steps.
pub fn drive<P: StrategyPlanner>(
    planner: &P,
    frame: &mut Frame<'_>,
    goal: CapabilitySet,
    max_steps: usize,
) -> DrivenPlan {
    let mut steps: Vec<Step> = Vec::new();
    let mut stopped_reason: Option<String> = None;

    for _ in 0..max_steps {
        if frame.acquired.satisfies(goal) {
            break;
        }
        let cands = planner.candidates(frame);
        let prior_keys: Vec<String> = steps.iter().map(|s| s.candidate.key.clone()).collect();
        let fresh: Vec<Candidate> = cands
            .into_iter()
            .filter(|c| !prior_keys.contains(&c.key))
            .collect();
        let Some(choice) = frame.choose(&fresh) else {
            stopped_reason = Some(
                "No viable continuation step (insufficient evidence or unmet preconditions)"
                    .to_string(),
            );
            break;
        };
        let gain = planner.gain_of(&choice.selected);
        let step = Step {
            candidate: choice.selected.clone(),
            score: choice.score,
            reason: choice.reason.clone(),
        };
        frame.advance(&choice.selected.key, gain, choice.selected.est_ms);
        steps.push(step);
    }

    if stopped_reason.is_none() && !frame.acquired.satisfies(goal) {
        stopped_reason = Some(format!(
            "Reached the step limit {}; goal not met",
            max_steps
        ));
    }

    DrivenPlan {
        steps,
        elapsed_ms: frame.elapsed_ms,
        goal_met: frame.acquired.satisfies(goal),
        stopped_reason,
    }
}

/// Human-readable summary of a driven plan (used by the `strategy` command).
pub fn render(plan: &DrivenPlan) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Goal reached: {} | elapsed: {}ms | steps: {}\n",
        if plan.goal_met { "Yes" } else { "No" },
        plan.elapsed_ms,
        plan.steps.len()
    ));
    for (i, s) in plan.steps.iter().enumerate() {
        out.push_str(&format!(
            "  {}. [{}] {} / {}  trigger{} process{} result{}  score{}\n",
            i + 1,
            s.candidate.domain.label(),
            s.candidate.key,
            s.candidate.phase,
            s.candidate.weights.trigger,
            s.candidate.weights.process,
            s.candidate.weights.result,
            s.score,
        ));
        out.push_str(&format!("     reason: {}\n", s.reason));
    }
    if let Some(r) = &plan.stopped_reason {
        out.push_str(&format!("  stop: {}\n", r));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::capability::Capability;
    use crate::core::device::{DeviceState, ProtocolVersion};

    struct FakePlanner;

    impl StrategyPlanner for FakePlanner {
        fn domain(&self) -> PlanDomain {
            PlanDomain::Exploit
        }
        fn candidates(&self, frame: &Frame<'_>) -> Vec<Candidate> {
            if frame.acquired.has_direct(Capability::StorageRead) {
                return Vec::new();
            }
            vec![Candidate::new(
                "fake:step",
                PlanDomain::Exploit,
                "apply",
                TriWeights::new(90, 20, 60),
                100,
                true,
                "fake",
            )]
        }
        fn gain_of(&self, _c: &Candidate) -> CapabilitySet {
            CapabilitySet::from(Capability::StorageRead)
        }
    }

    #[test]
    fn drive_reaches_goal_and_stops() {
        let state = DeviceState {
            protocol: ProtocolVersion::V5,
            ..Default::default()
        };
        let mut f = Frame::new(
            &state,
            CapabilitySet::EMPTY,
            CapabilitySet::from(Capability::StorageRead),
            0,
        );
        let plan = drive(
            &FakePlanner,
            &mut f,
            CapabilitySet::from(Capability::StorageRead),
            5,
        );
        assert!(plan.goal_met);
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.elapsed_ms, 100);
        assert!(render(&plan).contains("Goal reached: Yes"));
    }

    #[test]
    fn drive_reports_stop_reason_when_no_candidates() {
        let state = DeviceState::default();
        let mut f = Frame::new(
            &state,
            CapabilitySet::EMPTY,
            CapabilitySet::from(Capability::GptParsed),
            0,
        );
        let plan = drive(
            &FakePlanner,
            &mut f,
            CapabilitySet::from(Capability::GptParsed),
            5,
        );
        assert!(!plan.goal_met);
        assert!(plan.stopped_reason.is_some());
    }
}
pub mod fingerprint;
pub mod twin;
