namespace M0Formal

/-!
# L2 图/DP 层 (proper policy & two-BFS reachability)

核心定理（方向三 §G5）：feasible 保证 `P_s ≥ P_MIN > 0` 且边严格增能力时，
`s 存在 proper policy ⟺ s ∈ coreachable(goal)`。

组合结构（Path / 双 BFS / 诱导子图出口）与概率参数解耦：
- `Path` 定义在任意 step 关系上，纯组合。
- `Reachability` 是双 BFS 结果的行为契约（R/F 闭包 + C/反向闭包）。
- 概率 retry 用 Rat 表达（有序域性质公理化为 RetryModel 字段）。
-/

/-- 路径：从 s 沿 step 边到 t（纯组合，无概率）。 -/
inductive Path {α : Type} (step : α → α → Prop) : α → α → Prop
| refl (s : α) : Path step s s
| cons {s t u : α} (h : step s t) (rest : Path step t u) : Path step s u

namespace Path

theorem trans {α : Type} {step : α → α → Prop} {s t u : α}
    (h1 : Path step s t) (h2 : Path step t u) : Path step s u := by
  induction h1 with
  | refl _ => exact h2
  | cons h hrest ih => exact cons h (ih h2)

/-- 路径的传递性已给出；此处给出 cons 的首步分解（结构上直接可得）。 -/
theorem cons_head {α : Type} {step : α → α → Prop} {s t u : α}
    (hst : step s t) (hrest : Path step t u) : Path step s u := cons hst hrest

end Path

/-- 前向可达 R(s) 与后向共达 C(s)。 -/
def Reach (step : α → α → Prop) (start s : α) := Path step start s
def Coreach (step : α → α → Prop) (goal : α → Prop) (s : α) :=
  ∃ g, goal g ∧ Path step s g

/-- 核心引理两侧（组合骨架）：
    共达 ⇔ 存在到 goal 的路径；proper 的策略沿此路径前进、失败自环重试。 -/
theorem coreach_iff_path {α : Type} {step : α → α → Prop} {goal : α → Prop} {s : α} :
    Coreach step goal s ↔ ∃ g, goal g ∧ Path step s g := Iff.rfl

theorem path_implies_coreach {α : Type} {step : α → α → Prop} {goal : α → Prop} {s g : α}
    (hg : goal g) (hp : Path step s g) : Coreach step goal s := ⟨g, hg, hp⟩

/-- 双 BFS 的行为契约。 -/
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

/-- AS1：goal 恒真退化时 start 共达（空路径）。 -/
theorem trivial_goal_start_coreach (hall : ∀ s, M.goal s) : M.C M.start :=
  (M.C_def M.start).mpr ⟨M.start, hall M.start, Path.refl M.start⟩

/-- AS2：start∈C 是任务有解的充要条件。 -/
theorem solvable_iff_start_coreach : M.C M.start ↔
    ∃ g, M.goal g ∧ Path M.step M.start g := by
  exact M.C_def M.start

/-- 出口存在性（方向三 §出口存在性证明）：s∈R∩C 且非 goal ⇒
    取 s→goal 路径首步 s₁：由 R 前向闭包 s₁∈R，由 C 后向闭包 s₁∈C。 -/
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

/-- AS3 死状态剔除：s∉C ⇒ 所有后继 t 也 ∉C（否则 s 经 t 共达）。 -/
theorem dead_successors {s : α} (hsnotC : ¬ M.C s) : ∀ t, M.step s t → ¬ M.C t := by
  intro t hst htC
  apply hsnotC
  apply (M.C_def s).mpr
  rcases (M.C_def t).mp htC with ⟨g, hg, hpath⟩
  exact ⟨g, hg, Path.cons hst hpath⟩

/-- AS4 确定性：R/C 由 start/goal/step 唯一决定。 -/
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

/-- Retry 模型：每步成功概率 p_min>0，失败自环重试。概率下界以 Rat 表达。 -/
structure RetryModel (α : Type) where
  pMin : Rat
  pMin_pos : pMin > 0
  pMin_le_one : pMin ≤ 1

namespace RetryModel

variable {α : Type} (M : RetryModel α)

/-- p_min>0 保证分母非零（期望步数上界 1/p_min 有定义）。 -/
theorem pMin_ne_zero : M.pMin ≠ 0 := Rat.ne_of_gt M.pMin_pos

/-- 期望步数上界的单调性骨架：若 L ≤ |CapabilitySet| 且 1/p_min>0，
    则 L·(1/p_min) ≤ |Cap|·(1/p_min)。用 Rat.mul_le_mul_of_nonneg_right。 -/
theorem path_expectation_bound (L capSize : Nat)
    (hL : L ≤ capSize) (invPos : 0 ≤ 1 / M.pMin) :
    (L : Rat) * (1 / M.pMin) ≤ (capSize : Rat) * (1 / M.pMin) := by
  apply Rat.mul_le_mul_of_nonneg_right
  · exact_mod_cast hL
  · exact invPos

end RetryModel
end M0Formal
