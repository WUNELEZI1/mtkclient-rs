//! Planner registry: one capability-set state space, one scoring frame.
//!
//! [`crate::planning::StrategyPlanner`] is object-safe, so every domain planner
//! can be stored behind a `Box<dyn StrategyPlanner>` and driven through the same
//! [`Frame::choose`] stability-first policy. This is the "include any plannable
//! system" foundation: a new planner only has to implement the trait and register
//! a [`PlanDomain`] — the drive loop, scoring and rendering stay unchanged.
//!
//! **The baseline solver is deliberately not registered.** It has its own strict,
//! write-class-excluded semantics; folding it into the generic registry would
//! dilute its proof. Callers drive M0 directly via [`crate::planning::m0`].
//!
//! The registry only *decides*; it never executes a step or fabricates a
//! capability (matching the framework design rule).

use crate::core::capability::CapabilitySet;

use super::exploit::ExploitPlanner;
use super::frame::{Candidate, Frame, PlanDomain};
use super::fs::{BackendMode, FsPlanner};
use super::os::{HostOs, OsAdaptPlanner};
use super::{DrivenPlan, Step, StrategyPlanner};

/// Owns a set of domain planners behind a common trait object.
pub struct PlannerRegistry {
    planners: Vec<Box<dyn StrategyPlanner>>,
}

impl Default for PlannerRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl PlannerRegistry {
    /// Empty registry. Register domains explicitly with [`Self::register`].
    pub fn new() -> Self {
        Self {
            planners: Vec::new(),
        }
    }

    /// The three built-in domain planners (exploit / fs / os).
    ///
    /// M0 is intentionally excluded — see the module docs.
    pub fn builtin(mode: crate::core::plan::Mode, backend: BackendMode, host: HostOs) -> Self {
        let mut r = Self::new();
        r.register(Box::new(ExploitPlanner::new(
            crate::exploit::registry::ExploitRegistry::builtin(),
            mode,
        )));
        r.register(Box::new(FsPlanner::new(backend)));
        r.register(Box::new(OsAdaptPlanner::new(host)));
        r
    }

    /// Register a planner. If a planner for the same domain already exists it is
    /// replaced, keeping the registry's "one planner per domain" invariant.
    pub fn register(&mut self, planner: Box<dyn StrategyPlanner>) {
        let domain = planner.domain();
        self.planners.retain(|p| p.domain() != domain);
        self.planners.push(planner);
    }

    /// Domains present in this registry, in registration order.
    pub fn domains(&self) -> Vec<PlanDomain> {
        self.planners.iter().map(|p| p.domain()).collect()
    }

    /// Look up a planner by domain.
    pub fn get(&self, domain: PlanDomain) -> Option<&dyn StrategyPlanner> {
        self.planners
            .iter()
            .find(|p| p.domain() == domain)
            .map(|p| p.as_ref())
    }

    /// Candidates contributed by one domain from the given frame.
    pub fn candidates_in(&self, frame: &Frame<'_>, domain: PlanDomain) -> Vec<Candidate> {
        self.get(domain)
            .map(|p| p.candidates(frame))
            .unwrap_or_default()
    }

    /// All candidates across every registered domain, tagged with their domain.
    /// The caller can feed this straight into [`Frame::choose`] for a
    /// cross-domain decision under one shared policy.
    pub fn all_candidates(&self, frame: &Frame<'_>) -> Vec<Candidate> {
        let mut out = Vec::new();
        for p in &self.planners {
            out.extend(p.candidates(frame));
        }
        out
    }

    /// Capability granted by a candidate, resolved through the planner that owns
    /// its domain.
    pub fn gain_of(&self, candidate: &Candidate) -> CapabilitySet {
        self.get(candidate.domain)
            .map(|p| p.gain_of(candidate))
            .unwrap_or(CapabilitySet::EMPTY)
    }

    /// Cross-domain drive: repeatedly gather every domain's candidates from the
    /// current frame, pick the single best with the shared policy, advance, and
    /// stop when the goal is met or no feasible step remains.
    ///
    /// A candidate key already executed is skipped (matching [`super::drive`]),
    /// which prevents no-progress loops across domains.
    pub fn drive_all(
        &self,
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
            let prior_keys: Vec<String> = steps.iter().map(|s| s.candidate.key.clone()).collect();
            let fresh: Vec<Candidate> = self
                .all_candidates(frame)
                .into_iter()
                .filter(|c| !prior_keys.contains(&c.key))
                .collect();
            let Some(choice) = frame.choose(&fresh) else {
                stopped_reason = Some(
                    "No viable continuation step across all domains (insufficient evidence or unmet preconditions)"
                        .to_string(),
                );
                break;
            };
            let gain = self.gain_of(&choice.selected);
            steps.push(Step {
                candidate: choice.selected.clone(),
                score: choice.score,
                reason: choice.reason.clone(),
            });
            frame.advance(&choice.selected.key, gain, choice.selected.est_ms);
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::capability::Capability;
    use crate::core::device::{DeviceState, ProtocolVersion};
    use crate::planning::weights::TriWeights;

    struct StubPlanner {
        domain: PlanDomain,
        key: &'static str,
        gain: Capability,
    }

    impl StrategyPlanner for StubPlanner {
        fn domain(&self) -> PlanDomain {
            self.domain
        }
        fn candidates(&self, frame: &Frame<'_>) -> Vec<Candidate> {
            if frame.has_advanced(self.key) {
                return Vec::new();
            }
            vec![Candidate::new(
                self.key,
                self.domain,
                "apply",
                TriWeights::new(90, 20, 60),
                100,
                true,
                "stub",
            )]
        }
        fn gain_of(&self, _c: &Candidate) -> CapabilitySet {
            CapabilitySet::from(self.gain)
        }
    }

    fn frame<'a>(state: &'a DeviceState, goal: CapabilitySet) -> Frame<'a> {
        Frame::new(state, CapabilitySet::EMPTY, goal, 0)
    }

    #[test]
    fn register_replaces_same_domain() {
        let mut r = PlannerRegistry::new();
        r.register(Box::new(StubPlanner {
            domain: PlanDomain::Fs,
            key: "first",
            gain: Capability::StorageRead,
        }));
        r.register(Box::new(StubPlanner {
            domain: PlanDomain::Fs,
            key: "second",
            gain: Capability::StorageRead,
        }));
        assert_eq!(r.domains(), vec![PlanDomain::Fs]);
        let state = DeviceState::default();
        let f = frame(&state, CapabilitySet::EMPTY);
        let cands = r.all_candidates(&f);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].key, "second");
    }

    #[test]
    fn domains_are_isolated() {
        let mut r = PlannerRegistry::new();
        r.register(Box::new(StubPlanner {
            domain: PlanDomain::Fs,
            key: "fs:step",
            gain: Capability::StorageRead,
        }));
        r.register(Box::new(StubPlanner {
            domain: PlanDomain::Exploit,
            key: "exploit:step",
            gain: Capability::BromRead,
        }));
        assert_eq!(r.domains().len(), 2);
        assert!(r.get(PlanDomain::OsAdapt).is_none());
    }

    #[test]
    fn drive_all_gathers_across_domains_and_reaches_goal() {
        let mut r = PlannerRegistry::new();
        r.register(Box::new(StubPlanner {
            domain: PlanDomain::Exploit,
            key: "exploit:step",
            gain: Capability::BromRead,
        }));
        r.register(Box::new(StubPlanner {
            domain: PlanDomain::Fs,
            key: "fs:step",
            gain: Capability::StorageRead,
        }));
        let state = DeviceState {
            protocol: ProtocolVersion::V5,
            ..Default::default()
        };
        let goal = CapabilitySet::from(Capability::BromRead)
            .union(CapabilitySet::from(Capability::StorageRead));
        let mut f = frame(&state, goal);
        let plan = r.drive_all(&mut f, goal, 6);
        assert!(plan.goal_met);
        assert_eq!(plan.steps.len(), 2);
        // Both domains contributed, under one shared policy.
        let domains: Vec<PlanDomain> = plan.steps.iter().map(|s| s.candidate.domain).collect();
        assert!(domains.contains(&PlanDomain::Exploit));
        assert!(domains.contains(&PlanDomain::Fs));
    }

    #[test]
    fn drive_all_reports_stop_when_no_planners() {
        let r = PlannerRegistry::new();
        let state = DeviceState::default();
        let mut f = frame(&state, CapabilitySet::from(Capability::StorageRead));
        let plan = r.drive_all(&mut f, CapabilitySet::from(Capability::StorageRead), 3);
        assert!(!plan.goal_met);
        assert!(plan.stopped_reason.is_some());
    }

    #[test]
    fn gain_of_unknown_domain_is_empty() {
        let r = PlannerRegistry::new();
        let c = Candidate::new(
            "ghost",
            PlanDomain::OsAdapt,
            "apply",
            TriWeights::new(90, 10, 40),
            1,
            true,
            "x",
        );
        assert!(r.gain_of(&c).is_empty());
    }
}
