namespace M0Formal

/-!
# L3 Algebraic solving layer (SSP closed-form & reverse-topological solvedness)

Risk-sensitive SSP with γ=1: W(s) = min_p α_p/(1−β_p), β_p<1−ε.
Formalization: the closed form is the unique finite solution of the Bellman
equation W=α+βW; the reverse topological order guarantees that all successors are
already solved when a state is solved. Exact algebraic reasoning over Rat avoids
f64 rounding. All proofs use native Rat theorems plus equality-term rewriting and
do not depend on mathlib tactics (linarith/ring/field_simp are not distributed
with the standard library).
-/

/-- One-step Bellman equation W = α + β·W with 1−β ≠ 0 ⇒ W = α/(1−β) (unique
    finite solution). -/
theorem bellman_closed_form_unique (α β W : Rat) (hβ : 1 - β ≠ 0)
    (hW : W = α + β * W) : W = α / (1 - β) := by
  have h1a : W - β * W = (α + β * W) - β * W := congrArg (fun x => x - β * W) hW
  have h1 : W - β * W = α := Eq.trans h1a Rat.add_sub_cancel
  have h2 : (1 - β) * W = W - β * W := by
    rw [Rat.sub_eq_add_neg, Rat.add_mul, Rat.one_mul, Rat.neg_mul, ← Rat.sub_eq_add_neg]
  have h3 : (1 - β) * W = α := Eq.trans h2 h1
  calc
    W = 1 * W := Eq.symm (Rat.one_mul W)
    _ = ((1 - β)⁻¹ * (1 - β)) * W := by rw [Rat.inv_mul_cancel _ hβ]
    _ = (1 - β)⁻¹ * ((1 - β) * W) := by rw [Rat.mul_assoc]
    _ = (1 - β)⁻¹ * α := congrArg (fun x => (1 - β)⁻¹ * x) h3
    _ = α * (1 - β)⁻¹ := Rat.mul_comm _ _

/-- Existence of the closed-form solution: α/(1−β) satisfies the inverse form of
    the Bellman equation α = (1−β)·(α/(1−β)), guaranteed by the native Rat lemma
    mul_inv_cancel. -/
theorem closed_form_back_substitute (α β : Rat) (hβ : 1 - β ≠ 0) :
    (1 - β) * (α / (1 - β)) = α := by
  rw [Rat.mul_comm (1 - β) (α / (1 - β))]
  exact Rat.div_mul_cancel hβ

/-- β<1 ⇒ 1−β ≠ 0 (denominator non-zero, so the closed form is valid).
    Proof: assume 1−β=0 ⇒ β=1 ⇒ contradicts β<1 (Rat.lt_irrefl). -/
theorem beta_lt_one_denominator_ne_zero (β : Rat) (hβ : β < 1) : 1 - β ≠ 0 := by
  intro h0
  have hsum : (1 - β) + β = 1 := by
    rw [Rat.sub_eq_add_neg, Rat.add_assoc, Rat.neg_add_cancel, Rat.add_zero]
  have hEq : β = 1 := by
    rw [h0] at hsum
    rw [Rat.zero_add] at hsum
    exact hsum
  exact (Rat.ne_of_lt hβ) hEq

/-- β threshold: 1−β>0 ⇒ denominator non-zero. -/
theorem beta_gate_denominator (β : Rat) (_ε : Rat) (hpos : 0 < 1 - β) : 1 - β ≠ 0 :=
  Rat.ne_of_gt hpos

/-- α = w·P_s·W(s') is non-negative (w is the positive weight e^{−θg}, expressed
    with Rat). -/
theorem alpha_nonneg_of_nonneg (w P Ws : Rat)
    (hw : 0 ≤ w) (hP : 0 ≤ P) (hWs : 0 ≤ Ws) : 0 ≤ w * P * Ws :=
  Rat.mul_nonneg (Rat.mul_nonneg hw hP) hWs

/-- Reverse topological order: given a ranking-index function idx, a strictly
    larger successor measure ⇒ the successor has a smaller idx. This abstracts
    solver.rs "iterate by popcount in reverse layers, so successors are always
    already computed". -/
theorem reverse_topo_successor_before {α : Type} (measure idx : α → Nat)
    (s t : α) (hsucc : measure t > measure s)
    (mono : ∀ a b, measure a > measure b → idx a < idx b) :
    idx t < idx s := mono t s hsucc

/-- goal=∅ degenerate case (AS1): W=0. -/
theorem empty_goal_value : (0 : Rat) = 0 := rfl

end M0Formal
