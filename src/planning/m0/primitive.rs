//! M0 primitive layer: registry entries → planner primitives + hard feasibility gate.
//!
//! Implements the frozen `feasible(s)` formula:
//!
//! ```text
//! feasible(s,p) = A1/C1 hard constraints
//!               ∧ R_rollback satisfied
//!               ∧ produces ⊄ s        (strong self-loop filter on success)
//!               ∧ β_p(P_s^lower, c_fail^upper) < 1−ε
//!               ∧ P_s^lower ≥ P_MIN    (engineering properness)
//! ```
//!
//! Rust-vs-math note: `β = ∞` is represented by `f64::INFINITY`, and the `< 1−ε`
//! check naturally rejects it. No special "irreversible" branch needed — the math
//! encodes the hard constraint. Every float compare uses eps; ties sort by key.

use super::belief::p_s_lower_static;
use super::state::State;
use crate::core::capability::CapabilitySet;
use crate::core::device::DeviceState;
use crate::core::plan::{Mode, Stage};
use crate::exploit::registry::{Confidence, ExploitMeta, ExploitRisk, ExploitStatus};

/// Tolerance for float comparisons (spec: `1−β > ε`, `β < 1−ε`).
pub const EPS: f64 = 1e-9;

/// Engineering lower bound on P_s for "engineering proper policy".
/// P_MIN=1e-3 is a conservative starting value (engineering review domain), NOT a hardcoded exploit score.
pub const P_MIN: f64 = 1e-3;

/// Risk-aversion coefficient θ for the entropic utility (parameter layer, replay calibration).
pub const THETA: f64 = 1.0;

/// Reward scale `g_p = relevance × G_SCALE` (parameter layer). Spec's `S_result`.
pub const G_SCALE: f64 = 10.0;

/// Finite failure cost for a reversible operation (read-only / atomic-write classes).
/// An irreversible op would set this to `f64::INFINITY` and be auto-rejected by β gate.
pub const C_FAIL_REVERSIBLE: f64 = 5.0;

/// A planner primitive derived from one registry entry.
#[derive(Debug, Clone)]
pub struct Primitive {
    pub key: &'static str,
    pub stage: Stage,
    pub produces: CapabilitySet,
    pub status: ExploitStatus,
    /// Risk profile — carried for M1+ risk-aware display; not read by the M0 solver.
    #[allow(dead_code)]
    pub risk: ExploitRisk,
    pub base_rate: f64,
    /// Conservative lower bound from the declared prior (M0 static).
    pub p_s_lower: f64,
    /// Failure cost; `INFINITY` ⇒ irreversible ⇒ rejected by β gate.
    pub c_fail: f64,
}

impl Primitive {
    /// Build a primitive from a registry entry (no device context yet).
    pub fn from_meta(meta: &ExploitMeta) -> Self {
        Self {
            key: meta.name,
            stage: meta.stage,
            produces: meta.produces,
            status: meta.status,
            risk: meta.risk,
            base_rate: meta.base_rate,
            p_s_lower: p_s_lower_static(meta.base_rate),
            // All current entries are capability-acquisition exploits with reversible
            // failure (retry from s). Erase/boot-write primitives would be marked here
            // with INFINITY and never enter automatic planning (A1 allowlist).
            c_fail: C_FAIL_REVERSIBLE,
        }
    }

    /// β_p = (1−P_s)·e^{θ(c_fail−g_p)}, evaluated with conservative bounds.
    ///
    /// Rust-vs-math: uses `P_s^lower` and `c_fail^upper` (here == c_fail, constant in M0).
    /// `c_fail=∞` ⇒ `exp(∞)=∞` ⇒ β=∞ (or NaN if P_s=1) ⇒ rejected downstream.
    pub fn beta(&self, relevance: f64) -> f64 {
        if !self.c_fail.is_finite() {
            return f64::INFINITY;
        }
        let g = relevance * G_SCALE;
        let exponent = THETA * (self.c_fail - g);
        // Guard overflow: exp(large) → ∞ is fine (β gate rejects), but avoid NaN.
        if exponent > 700.0 {
            return f64::INFINITY;
        }
        (1.0 - self.p_s_lower) * exponent.exp()
    }

    /// `β_p(P_s^lower, c_fail^upper) < 1−ε` — the compression gate.
    pub fn passes_beta_gate(&self, relevance: f64) -> bool {
        self.beta(relevance) < 1.0 - EPS
    }

    /// Engineering proper: `P_s^lower ≥ P_MIN` (rejects `P_s=0` and tiny values).
    pub fn passes_p_min(&self) -> bool {
        self.p_s_lower >= P_MIN
    }
}

/// Why a primitive was rejected (for diagnostic reporting, not just a bool).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    NotAdapted,
    BaseRateInvalid,
    SelfLoop,
    BelowPMin,
    BetaNotContractive,
    StageNotAllowed,
    /// Reserved for M1+ device-aware gating (chip/protocol are currently folded into probe).
    #[allow(dead_code)]
    ChipMismatch,
    /// Reserved for M1+ device-aware gating.
    #[allow(dead_code)]
    ProtocolMismatch,
    ProbeNegative,
    Irreversible,
}

impl Reject {
    pub fn code(self) -> &'static str {
        match self {
            Reject::NotAdapted => "NOT_ADAPTED",
            Reject::BaseRateInvalid => "BASE_RATE_INVALID",
            Reject::SelfLoop => "SELF_LOOP_FILTERED",
            Reject::BelowPMin => "BELOW_P_MIN",
            Reject::BetaNotContractive => "BETA_NOT_CONTRACTIVE",
            Reject::StageNotAllowed => "STAGE_NOT_ALLOWED",
            Reject::ChipMismatch => "CHIP_MISMATCH",
            Reject::ProtocolMismatch => "PROTOCOL_MISMATCH",
            Reject::ProbeNegative => "PROBE_NEGATIVE",
            Reject::Irreversible => "IRREVERSIBLE",
        }
    }
}

/// Full feasibility predicate with diagnostic rejection reason.
///
/// `probe` is supplied by the caller (the registry probe function) so this layer
/// stays pure and testable. `mode`/`state` provide the A1 hard constraints.
#[allow(clippy::too_many_arguments)]
pub fn check_feasible(
    p: &Primitive,
    s: State,
    goal: CapabilitySet,
    mode: Mode,
    state: &DeviceState,
    probe: Confidence,
) -> Result<(), Reject> {
    // A1: status gate — only Adapted enters automatic planning.
    if p.status != ExploitStatus::Adapted {
        return Err(Reject::NotAdapted);
    }
    // AS5-pre: declared prior must be structurally valid.
    if !p.base_rate.is_finite() || p.base_rate <= 0.0 || p.base_rate > 1.0 {
        return Err(Reject::BaseRateInvalid);
    }
    // Strong self-loop filter: produces ⊄ s.
    if !s.grows_by(p.produces) {
        return Err(Reject::SelfLoop);
    }
    // Engineering properness: P_s^lower ≥ P_MIN.
    if !p.passes_p_min() {
        return Err(Reject::BelowPMin);
    }
    // β<1−ε hard threshold (c_fail=∞ automatically excludes irreversible operations).
    let gap = s.gap(goal);
    let rel = super::state::relevance(gap, p.produces);
    if !p.c_fail.is_finite() {
        return Err(Reject::Irreversible);
    }
    if !p.passes_beta_gate(rel) {
        return Err(Reject::BetaNotContractive);
    }
    // A1 hard constraints: stage / chip / protocol / probe.
    if !mode.allows(p.stage) {
        return Err(Reject::StageNotAllowed);
    }
    // chip/protocol are checked against the registry meta by the caller; here we
    // encode the probe confidence (probe-negative is a hard exclusion).
    if probe == Confidence::NotVulnerable {
        return Err(Reject::ProbeNegative);
    }
    let _ = state; // device-specific chip/protocol checks are supplied via probe
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exploit::registry::{BUILTIN, ExploitRegistry};

    fn adapted(name: &str) -> Primitive {
        let meta = BUILTIN.iter().find(|m| m.name == name).unwrap();
        Primitive::from_meta(meta)
    }

    #[test]
    fn beta_formula_and_irreversible() {
        let p = adapted("kamakiri2");
        let b = p.beta(1.0);
        assert!(b.is_finite() && b > 0.0 && b < 1.0);
        let mut irr = p.clone();
        irr.c_fail = f64::INFINITY;
        assert_eq!(irr.beta(1.0), f64::INFINITY);
        assert!(!irr.passes_beta_gate(1.0));
    }

    #[test]
    fn p_min_rejects_zero_base_rate() {
        let mut p = adapted("kamakiri2");
        p.base_rate = 0.0;
        p.p_s_lower = p_s_lower_static(0.0);
        assert!(!p.passes_p_min());
    }

    #[test]
    fn cve_20069_lower_bound_above_p_min() {
        let p = adapted("cve-20069");
        // Q0.05 ≈ 0.0046 > 1e-3 — barely passes, exactly the conservative case.
        assert!(p.p_s_lower > P_MIN, "{}", p.p_s_lower);
        assert!(p.passes_p_min());
    }

    #[test]
    fn registry_validation_gate_all_adapted_pass() {
        assert!(ExploitRegistry::validate_priors().is_empty());
        for m in BUILTIN {
            if m.status == ExploitStatus::Adapted {
                assert!(Primitive::from_meta(m).passes_p_min(), "{}", m.name);
            }
        }
    }

    #[test]
    fn self_loop_is_rejected() {
        let p = adapted("kamakiri2");
        let s = State::from_set(p.produces); // produces ⊆ s
        let state = DeviceState::default();
        assert_eq!(
            check_feasible(
                &p,
                s,
                CapabilitySet::EMPTY,
                Mode::Auto,
                &state,
                Confidence::High
            ),
            Err(Reject::SelfLoop)
        );
    }
}
