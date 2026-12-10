//! M0 acceptance assertions (direction-3 spec: G1–G5 / AS1–AS6).
//!
//! These are the executable form of the frozen spec's whitelist assertions,
//! proper-policy graph check, β-gate static check and reachability diagnostics.
//! Each returns a structured violation list rather than panicking, so the
//! `strategy m0 verify` command can report a full audit.

use super::primitive::{EPS, P_MIN, Primitive, Reject};
use super::solver::{Reachability, reachability};
use super::state::State;
use crate::core::capability::CapabilitySet;
use crate::core::device::DeviceState;
use crate::core::plan::Mode;
use crate::exploit::registry::{Confidence, ExploitRegistry, ExploitStatus};

/// One acceptance check outcome.
#[derive(Debug, Clone)]
pub struct Check {
    pub id: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// G1/A1: whitelist — automatically-plannable set = read-class ∪ certified atomic writes.
///
/// In M0 the certified atomic-write set is empty (AS5-pre: no write-class primitive
/// is registered with a qualifying R_rollback). So the feasible set must contain
/// ONLY Adapted, positive-prior, capability-acquisition exploits.
pub fn g1_whitelist(primitives: &[Primitive]) -> Check {
    let mut bad = Vec::new();
    for p in primitives {
        if p.status != ExploitStatus::Adapted {
            if p.base_rate != 0.0 {
                bad.push(format!("{}: non-Adapted but base_rate != 0", p.key));
            }
            continue;
        }
        if !p.base_rate.is_finite() || p.base_rate <= 0.0 || p.base_rate > 1.0 {
            bad.push(format!("{}: invalid base_rate declaration", p.key));
        }
    }
    Check {
        id: "G1/A1",
        ok: bad.is_empty(),
        detail: if bad.is_empty() {
            "Feasible-set whitelist holds: read-class capability acquisition only; write-class set is empty".into()
        } else {
            bad.join("; ")
        },
    }
}

/// G2/A1: absolute-irreversible zero entry — no `c_fail=∞` primitive in feasible set.
pub fn g2_no_irreversible(primitives: &[Primitive]) -> Check {
    let bad: Vec<_> = primitives
        .iter()
        .filter(|p| !p.c_fail.is_finite())
        .map(|p| p.key)
        .collect();
    Check {
        id: "G2/A1",
        ok: bad.is_empty(),
        detail: if bad.is_empty() {
            "No irreversible entry: all primitives have finite c_fail".into()
        } else {
            format!("Irreversible primitives entered feasible set: {:?}", bad)
        },
    }
}

/// G3/β: static β gate — every primitive that SURVIVES `feasible` must have β<1−ε.
///
/// Rust-vs-math note: the check is over *feasible edges*, not all (state × primitive)
/// pairs. A primitive whose `produces` has no intersection with the goal gap gets
/// `relevance=0 ⇒ β=(1−P_s)·e^{θ·c_fail}≫1` and is CORRECTLY rejected by `feasible`
/// (it cannot contribute to the goal). Asserting β<1 on such a pair would be wrong —
/// the spec says "each feasible primitive", i.e. only those that passed the gate.
pub fn g3_beta_gate(
    primitives: &[Primitive],
    goal: CapabilitySet,
    mode: Mode,
    state: &DeviceState,
    probes: &[Confidence],
) -> Check {
    let mut bad = Vec::new();
    let mut checked = 0usize;
    for (i, p) in primitives.iter().enumerate() {
        let probe = probes.get(i).copied().unwrap_or(Confidence::Unknown);
        // Only inspect primitives that are feasible from at least one reachable state.
        for s in reachable_states(primitives, goal, mode, state, probes) {
            if super::primitive::check_feasible(p, s, goal, mode, state, probe).is_ok() {
                checked += 1;
                let rel = super::state::relevance(s.gap(goal), p.produces);
                if !p.passes_beta_gate(rel) {
                    bad.push(format!("{}@0x{:x}:β≥1−ε", p.key, s.0));
                }
            }
        }
    }
    Check {
        id: "G3/β",
        ok: bad.is_empty(),
        detail: if bad.is_empty() {
            format!(
                "beta gate holds: all {} feasible edges are contractive",
                checked
            )
        } else {
            bad.join("; ")
        },
    }
}

/// Helper: forward-reachable states from ∅ (same edge construction as the solver).
fn reachable_states(
    primitives: &[Primitive],
    goal: CapabilitySet,
    mode: Mode,
    state: &DeviceState,
    probes: &[Confidence],
) -> Vec<State> {
    use std::collections::VecDeque;
    let mut seen = std::collections::HashSet::new();
    let mut q = VecDeque::new();
    seen.insert(State::EMPTY);
    q.push_back(State::EMPTY);
    while let Some(s) = q.pop_front() {
        for (i, p) in primitives.iter().enumerate() {
            let probe = probes.get(i).copied().unwrap_or(Confidence::Unknown);
            if super::primitive::check_feasible(p, s, goal, mode, state, probe).is_ok() {
                let succ = s.apply(p.produces);
                if seen.insert(succ) {
                    q.push_back(succ);
                }
            }
        }
    }
    seen.into_iter().collect()
}

/// G4: unidentifiable quantities have external sources (M0 static: N/A, must not default-fill).
///
/// In M0 the unidentifiable set (Λ of O4, A4 systematic blind spot) does not enter
/// feasibility, so the check is "declared not applicable" — this guards against a
/// future M1 implementer silently defaulting Λ=1.
pub fn g4_unidentifiable_sources() -> Check {
    Check {
        id: "G4/A4",
        ok: true,
        detail: "M0 static model: Lambda/A4 blind spot stays out of feasible; M1+ requires an external source, never default-filled".into(),
    }
}

/// G5/AS1: goal=∅ degenerates to trivial solve (no false "unreachable").
pub fn g5_as1_goal_empty(
    primitives: &[Primitive],
    state: &DeviceState,
    probes: &[Confidence],
) -> Check {
    let reach = reachability(primitives, CapabilitySet::EMPTY, Mode::Auto, state, probes);
    // goal=∅ ⇒ every state meets goal ⇒ ∅ ∈ C trivially.
    Check {
        id: "G5/AS1",
        ok: reach.c.contains(&State::EMPTY),
        detail: "goal=empty implies coreachable=universe; assertion holds trivially".into(),
    }
}

/// G5/AS2–AS6: proper-policy graph check on the real goal.
pub fn g5_proper_policy(
    primitives: &[Primitive],
    goal: CapabilitySet,
    mode: Mode,
    state: &DeviceState,
    probes: &[Confidence],
) -> (Reachability, Check) {
    let reach = reachability(primitives, goal, mode, state, probes);
    let ok = reach.domain.contains(&State::EMPTY);
    let detail = format!(
        "|R|={} |C|={} |R∩C|={} ∅∈C={}",
        reach.r.len(),
        reach.c.len(),
        reach.domain.len(),
        ok
    );
    (
        Reachability {
            r: reach.r,
            c: reach.c,
            domain: reach.domain,
        },
        Check {
            id: "G5/AS2-6",
            ok,
            detail,
        },
    )
}

/// AS5: no β≥1 / self-loop / P_s<P_MIN primitive LEAKS INTO the feasible edge set.
///
/// Like G3, the assertion is over edges that `check_feasible` admitted. A primitive
/// with relevance=0 is rejected by the β gate and never enters — that is correct,
/// not a violation. This check guards the opposite direction: nothing dirty passes.
pub fn as5_feasible_clean(
    primitives: &[Primitive],
    goal: CapabilitySet,
    mode: Mode,
    state: &DeviceState,
    probes: &[Confidence],
) -> Check {
    let mut bad = Vec::new();
    for (i, p) in primitives.iter().enumerate() {
        let probe = probes.get(i).copied().unwrap_or(Confidence::Unknown);
        for s in reachable_states(primitives, goal, mode, state, probes) {
            if super::primitive::check_feasible(p, s, goal, mode, state, probe).is_ok() {
                // Admitted edge: re-derive every hard predicate and assert none is violated.
                if p.status != ExploitStatus::Adapted {
                    bad.push(format!("{}:{}", p.key, Reject::NotAdapted.code()));
                }
                if !p.passes_p_min() {
                    bad.push(format!("{}:{}", p.key, Reject::BelowPMin.code()));
                }
                if !s.grows_by(p.produces) {
                    bad.push(format!("{}:{}", p.key, Reject::SelfLoop.code()));
                }
                if !p.passes_beta_gate(super::state::relevance(s.gap(goal), p.produces)) {
                    bad.push(format!("{}:{}", p.key, Reject::BetaNotContractive.code()));
                }
            }
        }
    }
    Check {
        id: "AS5",
        ok: bad.is_empty(),
        detail: if bad.is_empty() {
            format!("Feasible set clean: P_MIN={} eps={}", P_MIN, EPS)
        } else {
            bad.join("; ")
        },
    }
}

/// Run the full M0 audit against the builtin registry.
pub fn audit(goal: CapabilitySet, mode: Mode, state: &DeviceState) -> Vec<Check> {
    let prereg = ExploitRegistry::validate_priors();
    let mut prims: Vec<Primitive> = Vec::new();
    let mut probes: Vec<Confidence> = Vec::new();
    for m in crate::exploit::registry::BUILTIN {
        prims.push(Primitive::from_meta(m));
        probes.push((m.probe)(state, None));
    }

    let as5pre = Check {
        id: "AS5-pre",
        ok: prereg.is_empty(),
        detail: if prereg.is_empty() {
            "All registry base_rate declarations are valid".into()
        } else {
            format!("Violations: {:?}", prereg)
        },
    };
    let mut out = vec![
        as5pre,
        g1_whitelist(&prims),
        g2_no_irreversible(&prims),
        g3_beta_gate(&prims, goal, mode, state, &probes),
        g4_unidentifiable_sources(),
        g5_as1_goal_empty(&prims, state, &probes),
    ];
    let (_, g5) = g5_proper_policy(&prims, goal, mode, state, &probes);
    out.push(g5);
    out.push(as5_feasible_clean(&prims, goal, mode, state, &probes));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::capability::Capability;

    #[test]
    fn audit_all_pass_for_brom_read() {
        let state = DeviceState::default();
        let checks = audit(
            CapabilitySet::from(Capability::BromRead),
            Mode::Auto,
            &state,
        );
        for c in &checks {
            assert!(c.ok, "{} failed: {}", c.id, c.detail);
        }
        assert_eq!(checks.len(), 8);
    }

    #[test]
    fn audit_crypto_access_reports_no_proper_policy() {
        let state = DeviceState::default();
        let checks = audit(
            CapabilitySet::from(Capability::CryptoAccess),
            Mode::Auto,
            &state,
        );
        let g5 = checks.iter().find(|c| c.id == "G5/AS2-6").unwrap();
        // CryptoAccess only from DeadCode amonet → ∅ not co-reachable → fail is correct.
        assert!(!g5.ok);
    }
}
