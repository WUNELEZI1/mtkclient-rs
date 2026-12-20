//! Deterministic pessimistic baseline planner (axiom layer A1–A5, C1–C2).
//!
//! This is the first executable implementation of the frozen model. It is a
//! **decision-only** planner: it never touches a device, never executes an exploit,
//! and never fabricates a capability or a success. The layer boundary is the same
//! as R8's `planning` framework, but the algorithm is the risk-sensitive SSP over a
//! monotonic capability DAG (γ=1, entropic utility, β<1−ε compression gate).
//!
//! Scope (M0): no runtime belief, P_s = static lower bound from declared base_rate,
//! no VOI, no LLM. Write/erase primitives are NOT in the feasible set (whitelist
//! assertion G1). M1+ adds Beta updates, VOI and LLM explanations without changing
//! this solver — only the parameter source changes.
//!
//! Modules:
//! - [`state`]      — capability bitset, strict-growth & goal predicates
//! - [`belief`]     — Beta quantile → P_s^lower_static
//! - [`primitive`]  — registry → primitives + `feasible(s)` hard gate
//! - [`solver`]     — reverse-topological SSP solve + two-BFS proper check
//! - [`verify`]     — G1–G5 / AS1–AS6 acceptance audit

mod belief;
mod primitive;
mod solver;
mod state;
mod verify;

// Public surface — consumed by the `strategy m0` command and by tests. A binary
// crate has no external dependents, so some re-exports are exercised only by tests.
#[allow(unused_imports)]
pub use belief::{KAPPA, beta_quantile, p_s_lower_static, regularized_incomplete_beta};
#[allow(unused_imports)]
pub use primitive::{
    C_FAIL_REVERSIBLE, EPS, G_SCALE, P_MIN, Primitive, Reject, THETA, check_feasible,
};
#[allow(unused_imports)]
pub use solver::{M0Step, Reachability, SolveResult, reachability, solve};
#[allow(unused_imports)]
pub use state::{State, relevance};
#[allow(unused_imports)]
pub use verify::{
    Check, as5_feasible_clean, audit, g1_whitelist, g2_no_irreversible, g3_beta_gate,
    g4_unidentifiable_sources, g5_as1_goal_empty, g5_proper_policy,
};

use crate::core::capability::CapabilitySet;
use crate::core::device::DeviceState;
use crate::core::plan::Mode;
use crate::exploit::registry::{BUILTIN, Confidence, ExploitStatus};

/// Build only the Adapted subset (the automatic-planning candidate pool).
pub fn adaptable_for(state: &DeviceState) -> (Vec<Primitive>, Vec<Confidence>) {
    let mut prims = Vec::new();
    let mut probes = Vec::new();
    for m in BUILTIN {
        if m.status != ExploitStatus::Adapted {
            continue;
        }
        prims.push(Primitive::from_meta(m));
        probes.push((m.probe)(state, None));
    }
    (prims, probes)
}

/// Human-readable rendering of a solve result (used by `strategy m0`).
pub fn render(result: &SolveResult) -> String {
    match result {
        SolveResult::Solved { steps, w_goal } => {
            let mut out = format!(
                "M0 planning: solvable | steps {} | W(empty)={:.6}\n",
                steps.len(),
                w_goal
            );
            for (i, s) in steps.iter().enumerate() {
                out.push_str(&format!(
                    "  {}. {}  (0x{:x} → 0x{:x})  β={:.4}  W={:.6}\n",
                    i + 1,
                    s.key,
                    s.from,
                    s.to,
                    s.beta,
                    s.w
                ));
            }
            out
        }
        SolveResult::Stopped { code, detail } => {
            format!("M0 planning: halted [{}] - {}\n", code, detail)
        }
    }
}

/// Render an acceptance audit.
pub fn render_audit(checks: &[Check]) -> String {
    use crate::style::Label;
    let mut out = String::from("M0 acceptance audit:\n");
    for c in checks {
        let label = if c.ok { Label::Ok } else { Label::Error };
        out.push_str(&format!(
            "  [{}] {} — {}\n",
            label.tag_upper(),
            c.id,
            c.detail
        ));
    }
    out
}

/// Convenience: solve from the builtin registry for a goal + device.
pub fn plan(state: &DeviceState, goal: CapabilitySet, mode: Mode) -> SolveResult {
    let (prims, probes) = adaptable_for(state);
    solve(&prims, goal, mode, state, &probes)
}
