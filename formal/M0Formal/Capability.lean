namespace M0Formal

/-!
# L1 Capability lattice layer

Packages the spec-frozen partial-order closure semantics as `CapModel`. The
`closure`/`State` types in Rust `src/planning/m0/state.rs` form an instance of
this structure; this file only proves theorems derived from these axioms, and
does not prove the instance itself (the instance is covered by 768 Rust unit
tests).

Axiom mapping: A2 (state = set of capability bits), Direction One §4.6
(partial-order lattice), Direction Three §A-pure (strict growth).
-/

structure CapModel where
  Cap : Type
  le : Cap → Cap → Prop
  le_refl : ∀ s : Cap, le s s
  le_trans : ∀ {a b c : Cap}, le a b → le b c → le a c
  le_antisymm : ∀ {a b : Cap}, le a b → le b a → a = b
  closure : Cap → Cap
  le_closure : ∀ s : Cap, le s (closure s)
  closure_mono : ∀ {a b : Cap}, le a b → le (closure a) (closure b)
  closure_idem_le : ∀ s : Cap, le (closure (closure s)) (closure s)
  sup : Cap → Cap → Cap
  le_sup_left : ∀ a b : Cap, le a (sup a b)
  le_sup_right : ∀ a b : Cap, le b (sup a b)
  sup_le : ∀ {a b c : Cap}, le a c → le b c → le (sup a b) c
  measure : Cap → Nat
  measure_strict : ∀ {a b : Cap}, le a b → ¬ le b a → measure a < measure b
  maxMeasure : Nat
  measure_le_max : ∀ s : Cap, measure s ≤ maxMeasure

namespace CapModel

variable (M : CapModel)

theorem closure_idem (s : M.Cap) : M.closure (M.closure s) = M.closure s :=
  M.le_antisymm (M.closure_idem_le s) (M.le_closure (M.closure s))

theorem closure_sup_closed (a b : M.Cap) :
    M.closure (M.sup (M.closure a) (M.closure b)) = M.closure (M.sup a b) := by
  apply M.le_antisymm
  · have hsup : M.le (M.sup (M.closure a) (M.closure b)) (M.closure (M.sup a b)) := by
      apply M.sup_le
      · apply M.closure_mono
        exact M.le_sup_left a b
      · apply M.closure_mono
        exact M.le_sup_right a b
    have hmono := M.closure_mono hsup
    rw [M.closure_idem] at hmono
    exact hmono
  · apply M.closure_mono
    apply M.sup_le
    · exact M.le_trans (M.le_closure a) (M.le_sup_left (M.closure a) (M.closure b))
    · exact M.le_trans (M.le_closure b) (M.le_sup_right (M.closure a) (M.closure b))

def grows (s p : M.Cap) : Prop := ¬ M.le (M.closure p) s

def meetsGoal (s g : M.Cap) : Prop := M.le (M.closure g) s

def applyP (s p : M.Cap) : M.Cap := M.sup s (M.closure p)

theorem apply_ge (s p : M.Cap) : M.le s (M.applyP s p) :=
  M.le_sup_left s (M.closure p)

theorem apply_ge_prod (s p : M.Cap) : M.le (M.closure p) (M.applyP s p) :=
  M.le_sup_right s (M.closure p)

theorem grows_iff_not_le_apply (s p : M.Cap) :
    M.grows s p ↔ ¬ M.le (M.applyP s p) s := by
  constructor
  · intro h hle
    exact h (M.le_trans (M.apply_ge_prod s p) hle)
  · intro h hc
    exact h (M.sup_le (M.le_refl s) hc)

theorem grows_strict (s p : M.Cap) (h : M.grows s p) :
    M.measure s < M.measure (M.applyP s p) :=
  M.measure_strict (M.apply_ge s p) ((M.grows_iff_not_le_apply s p).mp h)

theorem meetsGoal_mono (s t g : M.Cap) (h : M.le s t) (hs : M.meetsGoal s g) :
    M.meetsGoal t g := M.le_trans hs h

theorem meetsGoal_apply (s p g : M.Cap) (hs : M.meetsGoal s g) :
    M.meetsGoal (M.applyP s p) g := M.meetsGoal_mono s (M.applyP s p) g (M.apply_ge s p) hs

theorem no_infinite_growth (f : Nat → M.Cap)
    (hstep : ∀ n, M.le (f n) (f (n + 1)) ∧ ¬ M.le (f (n + 1)) (f n)) : False := by
  let m : Nat → Nat := fun n => M.measure (f n)
  have hmono : ∀ n, m n < m (n + 1) := by
    intro n
    exact M.measure_strict (hstep n).1 (hstep n).2
  have hbound : ∀ n, m 0 + n ≤ m n := by
    intro n
    induction n with
    | zero => simp
    | succ n ih =>
        rw [Nat.add_succ]
        exact Nat.le_trans (Nat.succ_le_succ ih) (Nat.succ_le_of_lt (hmono n))
  have hle := hbound (M.maxMeasure + 1)
  have hmax := M.measure_le_max (f (M.maxMeasure + 1))
  exact Nat.not_succ_le_self M.maxMeasure
    (Nat.le_trans (Nat.le_add_left (M.maxMeasure + 1) (m 0)) (Nat.le_trans hle hmax))

end CapModel
end M0Formal
