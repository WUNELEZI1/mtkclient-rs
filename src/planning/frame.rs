//! Decision frame: the evolving context used by every planner.
//!
//! A [`Frame`] carries the *comprehensive* device information plus the
//! accumulated elapsed time. Each planning domain reads the same frame and
//! proposes weighted candidate steps; [`Frame::choose`] applies one shared,
//! stability-first policy to pick the best continuation. This is what makes
//! "at every step, pick which exploit's which phase to continue with" a single
//! deterministic operation instead of ad-hoc rules in each domain.

use crate::core::capability::CapabilitySet;
use crate::core::device::DeviceState;

use super::weights::TriWeights;

/// Which planning domain a candidate belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanDomain {
    Exploit,
    Fs,
    OsAdapt,
    /// M10 KING meta-planning: choose/compose which decision model to use.
    #[allow(dead_code)] // Reserved for future KING composite-plan execution.
    Meta,
}

impl PlanDomain {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Exploit => "exploit",
            Self::Fs => "fs",
            Self::OsAdapt => "os",
            Self::Meta => "meta",
        }
    }
}

/// A single weighted continuation step proposed by a planner.
#[derive(Debug, Clone)]
pub struct Candidate {
    /// Unique key within a domain (e.g. `carbonara:trigger`).
    pub key: String,
    pub domain: PlanDomain,
    /// Which part/phase of the action continues from here (e.g. `probe`, `trigger`, `apply`).
    pub phase: &'static str,
    pub weights: TriWeights,
    /// Estimated milliseconds for this step (feeds process weight + time pressure).
    pub est_ms: u32,
    /// Hard gate: false means the evidence/prerequisite failed — excluded regardless of score.
    pub feasible: bool,
    /// Why feasible or excluded (auditable).
    pub why: String,
}

impl Candidate {
    pub fn new(
        key: impl Into<String>,
        domain: PlanDomain,
        phase: &'static str,
        weights: TriWeights,
        est_ms: u32,
        feasible: bool,
        why: impl Into<String>,
    ) -> Self {
        Self {
            key: key.into(),
            domain,
            phase,
            weights,
            est_ms,
            feasible,
            why: why.into(),
        }
    }
}

/// A chosen step plus its stability score and an auditable reason.
#[derive(Debug, Clone)]
pub struct Choice {
    pub selected: Candidate,
    pub score: i32,
    pub reason: String,
}

/// Evolving planning context shared by all domains.
#[derive(Debug, Clone)]
pub struct Frame<'a> {
    pub state: &'a DeviceState,
    /// Capabilities already acquired.
    pub acquired: CapabilitySet,
    /// Capabilities still needed (from the operation's required set).
    pub gap: CapabilitySet,
    /// Accumulated elapsed time in milliseconds (raises time pressure over steps).
    pub elapsed_ms: u32,
    /// Keys of candidates already executed — lets phase-oriented planners know
    /// how far each action has progressed (probe → trigger → apply).
    pub advanced: Vec<String>,
}

impl<'a> Frame<'a> {
    pub fn new(
        state: &'a DeviceState,
        acquired: CapabilitySet,
        gap: CapabilitySet,
        elapsed_ms: u32,
    ) -> Self {
        Self {
            state,
            acquired,
            gap,
            elapsed_ms,
            advanced: Vec::new(),
        }
    }

    /// Advance the frame after executing a chosen step.
    pub fn advance(&mut self, key: &str, gained: CapabilitySet, est_ms: u32) {
        self.advanced.push(key.to_string());
        self.acquired = self.acquired.union(gained);
        self.gap = self.gap.missing_from(self.acquired);
        self.elapsed_ms = self.elapsed_ms.saturating_add(est_ms);
    }

    /// Whether a candidate key has already been executed.
    pub fn has_advanced(&self, key: &str) -> bool {
        self.advanced.iter().any(|k| k == key)
    }

    /// Pick the best feasible candidate with the shared stability-first policy.
    ///
    /// Ties: higher stability score → lower process weight → lower est_ms →
    /// lexical key (fully deterministic, no hidden randomness).
    pub fn choose(&self, candidates: &[Candidate]) -> Option<Choice> {
        let mut ranked: Vec<&Candidate> = candidates.iter().filter(|c| c.feasible).collect();
        if ranked.is_empty() {
            return None;
        }
        ranked.sort_by(|a, b| {
            b.weights
                .stability_score(self.elapsed_ms)
                .cmp(&a.weights.stability_score(self.elapsed_ms))
                .then_with(|| a.weights.process.cmp(&b.weights.process))
                .then_with(|| a.est_ms.cmp(&b.est_ms))
                .then_with(|| a.key.cmp(&b.key))
        });
        let best = ranked[0];
        let score = best.weights.stability_score(self.elapsed_ms);
        let runner_up = ranked
            .get(1)
            .map(|c| (c.key.clone(), c.weights.stability_score(self.elapsed_ms)));
        let reason = format!(
            "Stability score {} (trigger {} / process {} / result {}, cumulative {}ms){}",
            score,
            best.weights.trigger,
            best.weights.process,
            best.weights.result,
            self.elapsed_ms,
            match &runner_up {
                Some((k, s)) => format!("; runner-up {} scored {}", k, s),
                None => "; the only feasible step".to_string(),
            }
        );
        Some(Choice {
            selected: best.clone(),
            score,
            reason,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::device::ProtocolVersion;

    fn frame(elapsed: u32) -> Frame<'static> {
        // Leak a tiny static state for tests; frame only reads it.
        let s = Box::leak(Box::new(DeviceState {
            da_code: 0x6768,
            hw_code: 0x0707,
            protocol: ProtocolVersion::V5,
            ..Default::default()
        }));
        Frame::new(s, CapabilitySet::EMPTY, CapabilitySet::EMPTY, elapsed)
    }

    #[test]
    fn choose_excludes_infeasible_even_with_top_score() {
        let f = frame(0);
        let mut cands = vec![Candidate::new(
            "risky:infeasible",
            PlanDomain::Exploit,
            "trigger",
            TriWeights::new(100, 5, 100),
            100,
            false,
            "patch marker hit",
        )];
        cands.push(Candidate::new(
            "safe:feasible",
            PlanDomain::Exploit,
            "probe",
            TriWeights::new(80, 20, 40),
            200,
            true,
            "evidence ok",
        ));
        let c = f.choose(&cands).unwrap();
        assert_eq!(c.selected.key, "safe:feasible");
    }

    #[test]
    fn choose_prefers_stable_over_greedy() {
        let f = frame(0);
        let cands = vec![
            Candidate::new(
                "greedy",
                PlanDomain::Exploit,
                "trigger",
                TriWeights::new(30, 85, 100),
                100,
                true,
                "high gain",
            ),
            Candidate::new(
                "stable",
                PlanDomain::Exploit,
                "probe",
                TriWeights::new(95, 15, 35),
                300,
                true,
                "high certainty",
            ),
        ];
        assert_eq!(f.choose(&cands).unwrap().selected.key, "stable");
    }

    #[test]
    fn choose_is_deterministic_on_ties() {
        let f = frame(0);
        let cands = vec![
            Candidate::new(
                "b",
                PlanDomain::Fs,
                "read",
                TriWeights::new(90, 20, 40),
                100,
                true,
                "x",
            ),
            Candidate::new(
                "a",
                PlanDomain::Fs,
                "read",
                TriWeights::new(90, 20, 40),
                100,
                true,
                "x",
            ),
        ];
        assert_eq!(f.choose(&cands).unwrap().selected.key, "a");
    }

    #[test]
    fn advance_updates_acquired_gap_and_time() {
        use crate::core::capability::Capability;
        let mut f = frame(0);
        f.gap = CapabilitySet::from(Capability::StorageRead);
        f.advance(
            "test:step",
            CapabilitySet::from(Capability::StorageRead),
            250,
        );
        assert!(f.acquired.contains(Capability::StorageRead));
        assert!(f.gap.is_empty());
        assert_eq!(f.elapsed_ms, 250);
    }

    #[test]
    fn no_feasible_candidate_returns_none() {
        let f = frame(0);
        let cands = vec![Candidate::new(
            "x",
            PlanDomain::OsAdapt,
            "apply",
            TriWeights::new(90, 10, 90),
            10,
            false,
            "unsupported",
        )];
        assert!(f.choose(&cands).is_none());
    }
}
