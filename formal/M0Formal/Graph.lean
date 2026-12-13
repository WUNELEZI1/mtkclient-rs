namespace M0Formal

/-!
# L2 Graph/DP layer (proper policy & two-BFS reachability)

Core theorem (Direction Three §G5): when feasibility guarantees `P_s ≥ P_MIN > 0`
and every edge strictly increases capability,
`s has a proper policy ⟺ s ∈ coreachable(goal)`.

The combinatorial structure (Path / two BFS / induced-subgraph exit) is decoupled
from the probabilistic parameters:
- `Path` is defined over an arbitrary step relation; purely combinatorial.
- `Reachability` is the behavioral contract of the two-BFS result (R/F closure +
  C/backward closure).
- Probabilistic retry is expressed with Rat (ordered-field properties are
  axiomatized as fields of RetryModel).
-/

/-- Path: from s along step edges to t (purely combinatorial, no probabilities). -/
inductive Path {α : Type} (step : α → α → Prop) : α → α → Prop
| refl (s : α) : Path step s s
| cons {s t u : α} (h : step s t) (rest : Path step t u) : Path step s u

namespace Path

theorem trans {α : Type} {step : α → α → Prop} {s t u : α}
    (h1 : Path step s t) (h2 : Path step t u) : Path step s u := by
  induction h1 with
  | refl _ => exact h2
  | cons h hrest ih => exact cons h (ih h2)

/-- Transitivity of Path is given above; here we record the head decomposition of
    cons (immediate from the structure). -/
theorem cons_head {α : Type} {step : α → α → Prop} {s t u : α}
    (hst : step s t) (hrest : Path step t u) : Path step s u := cons hst hrest

end Path

/-- Forward reachability R(s) and backward co-reachability C(s). -/
def Reach (step : α → α → Prop) (start s : α) := Path step start s
def Coreach (step : α → α → Prop) (goal : α → Prop) (s : α) :=
  ∃ g, goal g ∧ Path step s g

/-- Both sides of the core lemma (combinatorial skeleton):
    co-reachability ⇔ existence of a path to goal; a proper policy follows this
    path forward and retries on a failed self-loop. -/
theorem coreach_iff_path {α : Type} {step : α → α → Prop} {goal : α → Prop} {s : α} :
    Coreach step goal s ↔ ∃ g, goal g ∧ Path step s g := Iff.rfl

theorem path_implies_coreach {α : Type} {step : α → α → Prop} {goal : α → Prop} {s g : α}
    (hg : goal g) (hp : Path step s g) : Coreach step goal s := ⟨g, hg, hp⟩

/-- Behavioral contract of the two BFS passes. -/
structure Reachability (α : Type) where
  start : α
  goal : α → Prop
  step : α → α → Prop
  R : α → Prop
  C : α → Prop
  R_def : ∀ s, R s ↔ Reach step start s
  C_def : ∀ s, C s ↔ Coreach step goal s

namespace Reachability

variable {α : Type} (M : Reachability α)

/-- AS1: when goal holds everywhere (degenerate case), start is co-reachable
    (empty path). -/
theorem trivial_goal_start_coreach (hall : ∀ s, M.goal s) : M.C M.start :=
  (M.C_def M.start).mpr ⟨M.start, hall M.start, Path.refl M.start⟩

/-- AS2: start ∈ C is a necessary and sufficient condition for the task to be
    solvable. -/
theorem solvable_iff_start_coreach : M.C M.start ↔
    ∃ g, M.goal g ∧ Path M.step M.start g := by
  exact M.C_def M.start

/-- Exit existence (Direction Three §exit-existence proof): s ∈ R ∩ C and not a
    goal ⇒ taking the first step s₁ of the s→goal path: s₁ ∈ R by forward closure
    of R, and s₁ ∈ C by backward closure of C. -/
theorem exit_in_domain {s : α} (hsR : M.R s) (hsC : M.C s)
    (hnotgoal : ¬ M.goal s) : ∃ t, M.step s t ∧ M.R t ∧ M.C t := by
  rcases (M.C_def s).mp hsC with ⟨g, hg, hpath⟩
  cases hpath with
  | refl => exact False.elim (hnotgoal hg)
  | cons hst hrest =>
      refine ⟨_, hst, ?_, ?_⟩
      · apply (M.R_def _).mpr
        have hRs : Path M.step M.start s := (M.R_def s).mp hsR
        exact Path.trans hRs (Path.cons hst (Path.refl _))
      · exact (M.C_def _).mpr ⟨g, hg, hrest⟩

/-- AS3 dead-state elimination: s ∉ C ⇒ every successor t is also ∉ C (otherwise
    s would be co-reachable via t). -/
theorem dead_successors {s : α} (hsnotC : ¬ M.C s) : ∀ t, M.step s t → ¬ M.C t := by
  intro t hst htC
  apply hsnotC
  apply (M.C_def s).mpr
  rcases (M.C_def t).mp htC with ⟨g, hg, hpath⟩
  exact ⟨g, hg, Path.cons hst hpath⟩

/-- AS4 determinism: R/C are uniquely determined by start/goal/step. -/
theorem determinism (M₁ M₂ : Reachability α)
    (hstep : M₁.step = M₂.step) (hgoal : M₁.goal = M₂.goal)
    (hstart : M₁.start = M₂.start) :
    (∀ s, M₁.R s ↔ M₂.R s) ∧ (∀ s, M₁.C s ↔ M₂.C s) := by
  constructor
  · intro s
    rw [M₁.R_def, M₂.R_def, hstep, hstart]
  · intro s
    rw [M₁.C_def, M₂.C_def, hstep, hgoal]

end Reachability

/-- Retry model: each step succeeds with probability p_min > 0, failure retries on
    a self-loop. The probability lower bound is expressed with Rat. -/
structure RetryModel (α : Type) where
  pMin : Rat
  pMin_pos : pMin > 0
  pMin_le_one : pMin ≤ 1

namespace RetryModel

variable {α : Type} (M : RetryModel α)

/-- p_min > 0 guarantees the denominator is non-zero (so the expected-step bound
    1/p_min is well defined). -/
theorem pMin_ne_zero : M.pMin ≠ 0 := Rat.ne_of_gt M.pMin_pos

/-- Monotonicity skeleton for the expected-step bound: if L ≤ |CapabilitySet| and
    1/p_min > 0, then L·(1/p_min) ≤ |Cap|·(1/p_min). Uses
    Rat.mul_le_mul_of_nonneg_right. -/
theorem path_expectation_bound (L capSize : Nat)
    (hL : L ≤ capSize) (invPos : 0 ≤ 1 / M.pMin) :
    (L : Rat) * (1 / M.pMin) ≤ (capSize : Rat) * (1 / M.pMin) := by
  apply Rat.mul_le_mul_of_nonneg_right
  · exact_mod_cast hL
  · exact invPos

end RetryModel
end M0Formal
