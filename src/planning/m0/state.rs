//! M0 state layer: capability bitset as the sole state key (axiom A2, route ①/A-pure).
//!
//! Rust-vs-math note: the spec's capability lattice is a **partial order** (`implies`),
//! so `goal ⊆ C` is a partial-order judgment, not a raw-bit one. E.g. `SafetyBypassed
//! implies DaAuthBypass` — a state holding SafetyBypassed already satisfies a
//! DaAuthBypass goal. To keep O(1) bit operations AND correct lattice semantics, we
//! store the **transitive closure** of the capability set in `State.0`: owning a bit
//! implies owning everything it entails. Additions remain monotonic (closure only
//! adds bits), so the DAG solver's strict-growth ordering is preserved.

use crate::core::capability::{Capability, CapabilitySet};

/// Transitive partial-order closure of a capability set as a raw bitmask.
///
/// `closure(S) = S ∪ {c : ∃a∈S, a implies c}` iterated to a fixed point.
pub fn closure(set: CapabilitySet) -> u32 {
    let mut bits = set.bits();
    loop {
        let mut next = bits;
        for &a in &Capability::ALL {
            if bits & a.bit() != 0 {
                for &b in &Capability::ALL {
                    if a.implies(b) {
                        next |= b.bit();
                    }
                }
            }
        }
        if next == bits {
            return bits;
        }
        bits = next;
    }
}

/// A search state = the **closed** capability bitset. Kept as a newtype so the M0
/// module never accidentally mixes raw and closed bitsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct State(pub u32);

impl State {
    pub const EMPTY: State = State(0);

    pub fn from_set(set: CapabilitySet) -> Self {
        State(closure(set))
    }

    /// `produces ⊄ s`: whether `produces` grows this state (adds ≥1 new closed bit).
    ///
    /// This is the "strong self-loop filter on success" predicate — a candidate whose closed `produces ⊆ s`
    /// yields `s' = s` and is rejected in `feasible`, never entering the solver.
    pub fn grows_by(self, produces: CapabilitySet) -> bool {
        closure(produces) & !self.0 != 0
    }

    /// `goal ⊆ s` in the partial order: all goal bits (closed) present in this state.
    pub fn meets_goal(self, goal: CapabilitySet) -> bool {
        closure(goal) & !self.0 == 0
    }

    /// Successor `s' = s ∪ produces` (closed). Monotonic: only adds bits.
    pub fn apply(self, produces: CapabilitySet) -> Self {
        State(self.0 | closure(produces))
    }

    /// Number of capability bits — the topological layer index.
    pub fn count(self) -> u32 {
        self.0.count_ones()
    }

    /// `goal \ s` as a closed bitset (the "gap" q for attention relevance).
    pub fn gap(self, goal: CapabilitySet) -> u32 {
        closure(goal) & !self.0
    }
}

/// Inverse-capacity popcount: `|gap ∩ produces| / |gap|` as an attention-style relevance.
///
/// Rust-vs-math note: the spec writes `a_p = softmax(q·kᵀ/√d)`. In M0 the capability
/// vectors are raw bitsets, so the dot product is exactly `popcount(gap & produces)`;
/// with M0's single-query deterministic setting the softmax collapses to normalized
/// intersection size (no learned semantics, no temperature). This is the spec's
/// "attention as deterministic structured matching" made concrete.
pub fn relevance(gap: u32, produces: CapabilitySet) -> f64 {
    if gap == 0 {
        return 0.0;
    }
    let hits = (gap & closure(produces)).count_ones();
    hits as f64 / gap.count_ones() as f64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::capability::Capability::*;

    fn set(caps: &[crate::core::capability::Capability]) -> CapabilitySet {
        let mut s = CapabilitySet::EMPTY;
        for &c in caps {
            s.insert(c);
        }
        s
    }

    #[test]
    fn grows_by_detects_strict_increase() {
        let s = State::from_set(set(&[BromRead]));
        assert!(s.grows_by(set(&[StorageRead])));
        assert!(!s.grows_by(set(&[BromRead]))); // produces ⊆ s → self-loop
        assert!(!s.grows_by(CapabilitySet::EMPTY));
    }

    #[test]
    fn meets_goal_raw_bits() {
        let goal = set(&[StorageRead, GptParsed]);
        assert!(State::from_set(set(&[StorageRead, GptParsed, BromRead])).meets_goal(goal));
        assert!(!State::from_set(set(&[StorageRead])).meets_goal(goal));
        assert!(State::EMPTY.meets_goal(CapabilitySet::EMPTY)); // goal=∅ degenerate case
    }

    #[test]
    fn apply_is_bit_union() {
        let s = State::from_set(set(&[BromRead]));
        let s2 = s.apply(set(&[StorageRead]));
        assert_eq!(s2.0, BromRead.bit() | StorageRead.bit());
        assert_eq!(s2.count(), 2);
    }

    #[test]
    fn closure_makes_safety_bypass_satisfy_auth_bypass() {
        // Real bug caught end-to-end: SafetyBypassed implies DaAuthBypass in the
        // lattice. Raw bit AND would give relevance=0 and wrongly reject kamakiri2.
        let produced = set(&[SafetyBypassed]);
        let goal = set(&[DaAuthBypass]);
        let s = State::EMPTY.apply(produced);
        assert!(s.meets_goal(goal));
        let gap = State::EMPTY.gap(goal);
        assert!((relevance(gap, produced) - 1.0).abs() < 1e-12);
    }

    #[test]
    fn relevance_is_normalized_intersection() {
        let goal = set(&[StorageRead, GptParsed, RpmbAccess]); // gap = 3 bits
        let gap = State::EMPTY.gap(goal);
        let r = relevance(gap, set(&[StorageRead, GptParsed])); // 2 of 3
        assert!((r - 2.0 / 3.0).abs() < 1e-12);
        assert_eq!(relevance(0, set(&[StorageRead])), 0.0);
        assert_eq!(relevance(gap, CapabilitySet::EMPTY), 0.0);
    }
}
