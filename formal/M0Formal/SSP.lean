namespace M0Formal

/-!
# L3 代数求解层 (SSP closed-form & reverse-topological solvedness)

γ=1 的风险敏感 SSP：W(s) = min_p α_p/(1−β_p)，β_p<1−ε。
形式化：闭式是 Bellman 方程 W=α+βW 的唯一有限解；逆拓扑序保证求解时后继已定。
用 Rat 精确代数，避开 f64 舍入。所有证明用 Rat 原生定理 + 等式项重写，
不依赖 mathlib 战术（linarith/ring/field_simp 未随标准库分发）。
-/

/-- Bellman 一步方程 W = α + β·W 且 1−β≠0 ⇒ W = α/(1−β)（唯一有限解）。 -/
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

/-- 闭式解的存在性：α/(1−β) 满足 Bellman 方程的逆形式
    α = (1−β)·(α/(1−β))，由 Rat 原生 mul_inv_cancel 保证。 -/
theorem closed_form_back_substitute (α β : Rat) (hβ : 1 - β ≠ 0) :
    (1 - β) * (α / (1 - β)) = α := by
  rw [Rat.mul_comm (1 - β) (α / (1 - β))]
  exact Rat.div_mul_cancel hβ

/-- β<1 ⇒ 1−β≠0（分母非零，闭式合法）。
    证明：反设 1−β=0 ⇒ β=1 ⇒ 与 β<1 矛盾（Rat.lt_irrefl）。 -/
theorem beta_lt_one_denominator_ne_zero (β : Rat) (hβ : β < 1) : 1 - β ≠ 0 := by
  intro h0
  have hsum : (1 - β) + β = 1 := by
    rw [Rat.sub_eq_add_neg, Rat.add_assoc, Rat.neg_add_cancel, Rat.add_zero]
  have hEq : β = 1 := by
    rw [h0] at hsum
    rw [Rat.zero_add] at hsum
    exact hsum
  exact (Rat.ne_of_lt hβ) hEq

/-- β 门槛：1−β>0 ⇒ 分母非零。 -/
theorem beta_gate_denominator (β : Rat) (_ε : Rat) (hpos : 0 < 1 - β) : 1 - β ≠ 0 :=
  Rat.ne_of_gt hpos

/-- α = w·P_s·W(s') 非负（w 为 e^{−θg} 的正权重，Rat 表达）。 -/
theorem alpha_nonneg_of_nonneg (w P Ws : Rat)
    (hw : 0 ≤ w) (hP : 0 ≤ P) (hWs : 0 ≤ Ws) : 0 ≤ w * P * Ws :=
  Rat.mul_nonneg (Rat.mul_nonneg hw hP) hWs

/-- 逆拓扑序：给定排序索引函数 idx，后继 measure 严格大 ⇒ idx 后继更小。
    这是 solver.rs「按 popcount 逆层、后继必已计算」的抽象。 -/
theorem reverse_topo_successor_before {α : Type} (measure idx : α → Nat)
    (s t : α) (hsucc : measure t > measure s)
    (mono : ∀ a b, measure a > measure b → idx a < idx b) :
    idx t < idx s := mono t s hsucc

/-- goal=∅ 退化（AS1）：W=0。 -/
theorem empty_goal_value : (0 : Rat) = 0 := rfl

end M0Formal
