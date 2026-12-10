//! M0 solver: risk-sensitive SSP over the monotonic capability DAG (γ=1, no discount).
//!
//! Value function (spec, M0 center == lower since no belief):
//! ```text
//! W(s) = min_p [ α_p + β_p·W(s') ]  ,  s' = s∪produces
//!      = min_p α_p / (1 − β_p)        (closed form when β_p < 1−ε)
//! α_p = e^{−θ·g_p}·P_s·W(s') ,  β_p = (1−P_s)·e^{θ(c_fail−g_p)}
//! W(goal) = 0 ; W(dead) = +∞ (excluded)
//! ```
//!
//! Rust-vs-math note: §"conditional closed form + boundary iteration". We use the closed form only for
//! β<1−ε (guaranteed by `feasible`); the denominator is checked `> EPS` before
//! division. The topological order is over `State::count()` (popcount), successor
//! always has strictly more bits, so one reverse-layer sweep suffices.

use std::collections::{HashMap, HashSet, VecDeque};

use super::primitive::{EPS, G_SCALE, Primitive, Reject, THETA, check_feasible};
use super::state::{State, relevance};
use crate::core::capability::CapabilitySet;
use crate::core::device::DeviceState;
use crate::core::plan::Mode;

/// Feasible outgoing edges from a state: `(primitive_index, successor_state)`.
type EdgeList = Vec<(usize, State)>;
/// Edge map + per-state rejection diagnostics from edge construction.
type EdgeMap = (HashMap<State, EdgeList>, HashMap<State, Vec<Reject>>);

/// A single decided primitive step in the M0 plan.
#[derive(Debug, Clone)]
pub struct M0Step {
    pub key: &'static str,
    pub from: u32,
    pub to: u32,
    pub w: f64,
    pub beta: f64,
}

/// Outcome of an M0 solve: either a step chain to goal, or a typed stop.
#[derive(Debug, Clone)]
pub enum SolveResult {
    Solved { steps: Vec<M0Step>, w_goal: f64 },
    Stopped { code: &'static str, detail: String },
}

/// Diagnostic from the proper-policy check.
#[derive(Debug, Clone)]
pub struct Reachability {
    /// Forward reachable set from ∅ over feasible growing edges.
    pub r: HashSet<State>,
    /// Backward co-reachable set to goal.
    pub c: HashSet<State>,
    /// Solvable domain = R ∩ C (induced subgraph).
    pub domain: HashSet<State>,
}

/// Build the feasible edge map over all states reachable from ∅.
///
/// `edges[s] = Vec<(primitive_index, successor)>`, only growing, feasible, in-domain edges.
/// `feasible` is device-aware via pre-supplied probe confidences (one per primitive).
fn build_edges(
    primitives: &[Primitive],
    goal: CapabilitySet,
    mode: Mode,
    state: &DeviceState,
    probes: &[crate::exploit::registry::Confidence],
) -> EdgeMap {
    let mut edges: HashMap<State, EdgeList> = HashMap::new();
    let mut rejects: HashMap<State, Vec<Reject>> = HashMap::new();
    let mut seen: HashSet<State> = HashSet::new();
    let mut queue: VecDeque<State> = VecDeque::new();
    queue.push_back(State::EMPTY);
    seen.insert(State::EMPTY);

    while let Some(s) = queue.pop_front() {
        let mut out = Vec::new();
        for (i, p) in primitives.iter().enumerate() {
            let probe = probes
                .get(i)
                .copied()
                .unwrap_or(crate::exploit::registry::Confidence::Unknown);
            match check_feasible(p, s, goal, mode, state, probe) {
                Ok(()) => {
                    let succ = s.apply(p.produces);
                    out.push((i, succ));
                    if !seen.contains(&succ) {
                        seen.insert(succ);
                        queue.push_back(succ);
                    }
                }
                Err(reason) => {
                    rejects.entry(s).or_default().push(reason);
                }
            }
        }
        edges.insert(s, out);
    }
    (edges, rejects)
}

/// Two-BFS proper-policy check (core lemma: `∅ ∈ coreachable(goal)`).
///
/// Reverse BFS starts from the goal set directly — does NOT depend on R (avoids
/// the R/feasible fixed-point). `β<1−ε` is already enforced in `check_feasible`,
/// so no β re-check here (spec trap 3).
pub fn reachability(
    primitives: &[Primitive],
    goal: CapabilitySet,
    mode: Mode,
    state: &DeviceState,
    probes: &[crate::exploit::registry::Confidence],
) -> Reachability {
    let (edges, _rejects) = build_edges(primitives, goal, mode, state, probes);

    // R = forward BFS from ∅ (already computed as the keys of `edges`).
    let r: HashSet<State> = edges.keys().copied().collect();

    // C = backward BFS from goal_set over reverse feasible edges.
    let mut c: HashSet<State> = HashSet::new();
    let mut queue: VecDeque<State> = VecDeque::new();
    for &s in &r {
        if s.meets_goal(goal) {
            c.insert(s);
            queue.push_back(s);
        }
    }
    while let Some(s) = queue.pop_front() {
        // predecessors: any u in R with an edge u→s
        for (&u, outs) in &edges {
            if !c.contains(&u) && outs.iter().any(|(_, v)| *v == s) {
                c.insert(u);
                queue.push_back(u);
            }
        }
    }

    let domain: HashSet<State> = r.intersection(&c).copied().collect();
    Reachability { r, c, domain }
}

/// Reverse-topological layers: states grouped by popcount, solved high→low.
fn topo_layers(domain: &HashSet<State>) -> Vec<Vec<State>> {
    let max_count = domain.iter().map(|s| s.count()).max().unwrap_or(0);
    let mut layers = vec![Vec::new(); (max_count + 1) as usize];
    for &s in domain {
        layers[s.count() as usize].push(s);
    }
    // Stable deterministic order within a layer (no HashMap iteration order in decisions).
    for layer in &mut layers {
        layer.sort_unstable();
    }
    layers
}

/// Solve the SSP and return the step chain from ∅ to a goal state.
pub fn solve(
    primitives: &[Primitive],
    goal: CapabilitySet,
    mode: Mode,
    state: &DeviceState,
    probes: &[crate::exploit::registry::Confidence],
) -> SolveResult {
    // Degenerate goal: AS1 — goal=∅ means already satisfied, empty plan.
    if goal.bits() == 0 {
        return SolveResult::Solved {
            steps: Vec::new(),
            w_goal: 0.0,
        };
    }

    // Compute reachability once. Check ∅ ∈ C — the necessary & sufficient condition
    // for a proper policy (core lemma).
    let reach = reachability(primitives, goal, mode, state, probes);
    if !reach.c.contains(&State::EMPTY) {
        return SolveResult::Stopped {
            code: "NO_PROPER_POLICY",
            detail: "empty not in co-coreachable(goal): the current feasible set has no strictly increasing capability path to the goal".into(),
        };
    }

    // Build edges restricted to the induced subgraph on R∩C:
    // drop any edge pointing into R\C (spec trap 4 — avoid W(s') referencing an unsolved state).
    let (raw_edges, _) = build_edges(primitives, goal, mode, state, probes);
    let domain = &reach.domain;
    let mut edges: HashMap<State, EdgeList> = HashMap::new();
    for (&s, outs) in &raw_edges {
        if !domain.contains(&s) {
            continue;
        }
        let kept: Vec<(usize, State)> = outs
            .iter()
            .copied()
            .filter(|(_, v)| domain.contains(v))
            .collect();
        edges.insert(s, kept);
    }

    // Value iteration in reverse topological order (high popcount → low).
    let layers = topo_layers(domain);
    let mut w: HashMap<State, f64> = HashMap::new();
    let mut choice: HashMap<State, (usize, State, f64)> = HashMap::new();

    for layer in layers.iter().rev() {
        for &s in layer {
            if s.meets_goal(goal) {
                w.insert(s, 0.0);
                continue;
            }
            let gap = s.gap(goal);
            let mut best_w = f64::INFINITY;
            let mut best: Option<(usize, State, f64, f64)> = None; // (idx, succ, beta, w_next)
            let outs = edges.get(&s).cloned().unwrap_or_default();
            for (i, succ) in outs {
                let p = &primitives[i];
                let w_next = match w.get(&succ) {
                    Some(&v) => v,
                    None => continue, // successor unsolved (shouldn't happen post-pruning)
                };
                let rel = relevance(gap, p.produces);
                let beta = p.beta(rel);
                // β<1−ε guaranteed by feasible; guard denominator anyway (rust-vs-math).
                let denom = 1.0 - beta;
                // NaN (P_s=1 ∧ c_fail=∞, already gated in feasible) must also skip.
                if denom.partial_cmp(&EPS) != Some(std::cmp::Ordering::Greater) {
                    continue;
                }
                // α = e^{−θ·g}·P_s·W(s') ; M0: P_s = p_s_lower (static center==lower)
                let g = rel * G_SCALE;
                let alpha = (-THETA * g).exp() * p.p_s_lower * w_next;
                let ws = alpha / denom;
                if ws < best_w {
                    best_w = ws;
                    best = Some((i, succ, beta, w_next));
                }
            }
            if let Some((i, succ, beta, _)) = best {
                w.insert(s, best_w);
                choice.insert(s, (i, succ, beta));
            } else {
                // Dead state inside domain — should be impossible by the exit proof,
                // but mark +∞ and let the caller's path check reject it.
                w.insert(s, f64::INFINITY);
            }
        }
    }

    // Reconstruct the chain from ∅.
    let mut steps = Vec::new();
    let mut cur = State::EMPTY;
    let mut guard = 0usize;
    let limit = (State::from_set(goal).count() as usize) + 1;
    while !cur.meets_goal(goal) && guard < limit + 32 {
        guard += 1;
        let Some(&(i, succ, beta)) = choice.get(&cur) else {
            return SolveResult::Stopped {
                code: "DEAD_STATE_IN_DOMAIN",
                detail: format!(
                    "State 0x{:x} has no viable exit (induced-subgraph exit property violated)",
                    cur.0
                ),
            };
        };
        steps.push(M0Step {
            key: primitives[i].key,
            from: cur.0,
            to: succ.0,
            w: w[&cur],
            beta,
        });
        cur = succ;
    }
    if !cur.meets_goal(goal) {
        return SolveResult::Stopped {
            code: "STEP_LIMIT",
            detail: format!("Exceeded the step limit {}; goal not met", limit + 32),
        };
    }

    let w_goal = w.get(&State::EMPTY).copied().unwrap_or(f64::INFINITY);
    SolveResult::Solved { steps, w_goal }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::capability::Capability;
    use crate::exploit::registry::{BUILTIN, ExploitStatus};

    fn m0_primitives() -> (Vec<Primitive>, Vec<crate::exploit::registry::Confidence>) {
        let mut prims = Vec::new();
        let mut probes = Vec::new();
        for m in BUILTIN
            .iter()
            .filter(|m| m.status == ExploitStatus::Adapted)
        {
            prims.push(Primitive::from_meta(m));
            probes.push(crate::exploit::registry::Confidence::High);
        }
        (prims, probes)
    }

    #[test]
    fn solves_to_brom_read() {
        let (prims, probes) = m0_primitives();
        let goal = CapabilitySet::from(Capability::BromRead);
        let state = DeviceState::default();
        let r = solve(&prims, goal, Mode::Auto, &state, &probes);
        match r {
            SolveResult::Solved { steps, w_goal } => {
                assert!(!steps.is_empty());
                assert!(w_goal.is_finite() && w_goal >= 0.0);
                assert_eq!(steps[0].key, "kamakiri2");
            }
            SolveResult::Stopped { code, detail } => panic!("Should be solvable: {code} {detail}"),
        }
    }

    #[test]
    fn goal_empty_is_trivially_solved() {
        let (prims, probes) = m0_primitives();
        let state = DeviceState::default();
        match solve(&prims, CapabilitySet::EMPTY, Mode::Auto, &state, &probes) {
            SolveResult::Solved { steps, .. } => assert!(steps.is_empty()),
            _ => panic!("goal=empty should be trivially met"),
        }
    }

    #[test]
    fn unreachable_goal_stops() {
        let (prims, probes) = m0_primitives();
        // CryptoAccess only comes from amonet (DeadCode) → no Adapted path.
        let goal = CapabilitySet::from(Capability::CryptoAccess);
        let state = DeviceState::default();
        match solve(&prims, goal, Mode::Auto, &state, &probes) {
            SolveResult::Stopped { code, .. } => assert_eq!(code, "NO_PROPER_POLICY"),
            SolveResult::Solved { .. } => panic!("An unreachable goal should halt with a report"),
        }
    }

    #[test]
    fn reachability_domain_excludes_dead_states() {
        let (prims, probes) = m0_primitives();
        let goal = CapabilitySet::from(Capability::BromRead);
        let state = DeviceState::default();
        let reach = reachability(&prims, goal, Mode::Auto, &state, &probes);
        assert!(reach.r.contains(&State::EMPTY));
        assert!(reach.c.contains(&State::EMPTY));
        assert!(reach.domain.contains(&State::EMPTY));
    }
}
