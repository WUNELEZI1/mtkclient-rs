import Std
import AuthFormal.Model

/-!
  Signal fusion theorems (planning section 4.5, items 1-3).

  These mirror `src/auth/identify.rs::classify`:
    - only the strongest signal tier is consulted (Strong beats Weak);
    - within that tier all roles must agree, else Unknown/Low (fail closed);
    - a user override at the winning tier wins outright;
    - no signal at all => Unknown/Unknown;
    - the result is independent of signal order.

  `Signal.origin` from Rust is collapsed to the boolean `isOverride`, because
  that is the only aspect of the origin string that `classify` inspects
  (`origin == "user:override"`). All other origin strings are audit-only.
-/

namespace AuthFormal

open SignalStrength

-- Binary evidence merge (the "join" of the strength semilattice) -----------

/-- Merge two signal strengths by keeping the stronger one. -/
def mergeStrength (a b : SignalStrength) : SignalStrength :=
  match a, b with
  | .Strong, _     => .Strong
  | _,       .Strong => .Strong
  | .Weak,   .Weak   => .Weak

/-- A list of strengths is merged by folding `mergeStrength` from `Weak`. -/
def foldStrength : List SignalStrength → SignalStrength :=
  List.foldl mergeStrength .Weak

/--
  Theorem 1a -- evidence merge laws (the semilattice core of signal fusion).
  `mergeStrength` is idempotent, commutative and associative, so a list fold
  depends only on the multiset of signal strengths, not their order.
-/
theorem mergeStrength_idem (a : SignalStrength) : mergeStrength a a = a := by
  cases a <;> rfl

theorem mergeStrength_comm (a b : SignalStrength) :
    mergeStrength a b = mergeStrength b a := by
  cases a <;> cases b <;> rfl

theorem mergeStrength_assoc (a b c : SignalStrength) :
    mergeStrength (mergeStrength a b) c = mergeStrength a (mergeStrength b c) := by
  cases a <;> cases b <;> cases c <;> rfl

-- The signal set as a multiset: counts per (role, strength, isOverride) ----

/-- The complete enumeration of roles (each exactly once), used as a fixed index. -/
def allRoles : List Role :=
  [.BootChain, .BootImage, .SecCfg, .Rpmb, .UserData,
   .Nvram, .Dynamic, .Durable, .Firmware, .Unknown]

theorem mem_allRoles (r : Role) : r ∈ allRoles := by
  cases r <;> simp [allRoles]

theorem allRoles_nodup : allRoles.Nodup := by
  decide

/-- How many signals of a given (role, strength, isOverride) class are present. -/
def presentCount (ss : List Signal) (r : Role) (st : SignalStrength) (o : Bool) : Nat :=
  ss.countP (fun s => decide (s.role = r ∧ s.strength = st ∧ s.isOverride = o))

theorem presentCount_perm {a b : List Signal} (h : a.Perm b)
    (r : Role) (st : SignalStrength) (o : Bool) :
    presentCount a r st o = presentCount b r st o := by
  unfold presentCount
  exact List.Perm.countP_eq
    (fun s : Signal => decide (s.role = r ∧ s.strength = st ∧ s.isOverride = o)) h

theorem presentCount_eq_zero_of_role_ne {ss : List Signal} {r : Role}
    (st : SignalStrength) (o : Bool) (h : ∀ x ∈ ss, x.role ≠ r) :
    presentCount ss r st o = 0 := by
  unfold presentCount
  rw [List.countP_eq_zero]
  intro x hx
  have hxr := h x hx
  simp [hxr]

theorem presentCount_pos_of_mem : ∀ {ss : List Signal} {x : Signal}
    {r : Role} {st : SignalStrength} {o : Bool},
    x ∈ ss → x.role = r → x.strength = st → x.isOverride = o →
    presentCount ss r st o > 0 := by
  intro ss
  induction ss with
  | nil =>
      intro x r st o hx
      simp at hx
  | cons y ys ih =>
      intro x r st o hxmem hxr hxst hxo
      simp at hxmem
      rcases hxmem with hxy | hxys
      · subst x
        simp [presentCount, hxr, hxst, hxo]
      · have htail : presentCount ys r st o > 0 := ih hxys hxr hxst hxo
        unfold presentCount at htail ⊢
        by_cases hy : y.role = r ∧ y.strength = st ∧ y.isOverride = o
        · simp [hy]
        · simpa [hy] using htail

theorem exists_signal_of_presentCount_pos : ∀ {ss : List Signal}
    {r : Role} {st : SignalStrength} {o : Bool},
    presentCount ss r st o > 0 →
    ∃ x ∈ ss, x.role = r ∧ x.strength = st ∧ x.isOverride = o := by
  intro ss
  induction ss with
  | nil =>
      intro r st o hpos
      simp [presentCount] at hpos
  | cons y ys ih =>
      intro r st o hpos
      by_cases hy : y.role = r ∧ y.strength = st ∧ y.isOverride = o
      · exact ⟨y, by simp, hy⟩
      · have htail : presentCount ys r st o > 0 := by
          unfold presentCount at hpos ⊢
          simpa [hy] using hpos
        obtain ⟨x, hx, hprops⟩ := ih htail
        exact ⟨x, by simp [hx], hprops⟩

-- Aggregate views of the signal set ----------------------------------------

/-- Roles that appear at a given strength tier (the `top` tier filter of Rust). -/
def topRoles (ss : List Signal) (st : SignalStrength) : List Role :=
  allRoles.filter (fun r =>
    decide (presentCount ss r st false > 0) || decide (presentCount ss r st true > 0))

/-- Roles with an override signal at a given strength tier. -/
def overrideRoles (ss : List Signal) (st : SignalStrength) : List Role :=
  allRoles.filter (fun r => decide (presentCount ss r st true > 0))

/-- Total number of signals at a given strength tier. -/
def countAt (ss : List Signal) (st : SignalStrength) : Nat :=
  allRoles.foldl (fun acc r => acc + presentCount ss r st false + presentCount ss r st true) 0

theorem topRoles_perm {a b : List Signal} (h : a.Perm b) (st : SignalStrength) :
    topRoles a st = topRoles b st := by
  unfold topRoles
  apply congrArg (fun f : Role → Bool => allRoles.filter f)
  funext r
  simp [presentCount_perm h r st false, presentCount_perm h r st true]

theorem overrideRoles_perm {a b : List Signal} (h : a.Perm b) (st : SignalStrength) :
    overrideRoles a st = overrideRoles b st := by
  unfold overrideRoles
  apply congrArg (fun f : Role → Bool => allRoles.filter f)
  funext r
  simp [presentCount_perm h r st true]

theorem countAtAux_perm {a b : List Signal} (h : a.Perm b) (st : SignalStrength)
    (rs : List Role) :
    ∀ acc,
      rs.foldl (fun acc r => acc + presentCount a r st false + presentCount a r st true) acc =
      rs.foldl (fun acc r => acc + presentCount b r st false + presentCount b r st true) acc := by
  induction rs with
  | nil => intro acc; rfl
  | cons r rs ih =>
      intro acc
      simp
      rw [presentCount_perm h r st false, presentCount_perm h r st true]
      exact ih _

theorem countAt_perm {a b : List Signal} (h : a.Perm b) (st : SignalStrength) :
    countAt a st = countAt b st := by
  unfold countAt
  exact countAtAux_perm h st allRoles 0

/--
  The faithful translation of Rust `classify`, returning only (role, confidence).
  Override conflicts degrade to Unknown/Low (a fail-closed strengthening of
  Rust's "first matching override wins"; identical whenever overrides agree).
-/
def classify (ss : List Signal) : Identification :=
  match topRoles ss .Strong with
  | [] =>
      match topRoles ss .Weak with
      | [] => ⟨.Unknown, .Unknown⟩
      | [r] =>
          match overrideRoles ss .Weak with
          | [] => if countAt ss .Weak = 1 then ⟨r, .Low⟩ else ⟨r, .Medium⟩
          | [ro] => ⟨ro, .High⟩
          | _ => ⟨.Unknown, .Low⟩
      | _ =>
          match overrideRoles ss .Weak with
          | [ro] => ⟨ro, .High⟩
          | _ => ⟨.Unknown, .Low⟩
  | rs =>
      match overrideRoles ss .Strong with
      | [] =>
          match rs with
          | [r] => ⟨r, .High⟩
          | _ => ⟨.Unknown, .Low⟩
      | [ro] => ⟨ro, .High⟩
      | _ => ⟨.Unknown, .Low⟩

/--
  `classify` depends only on `presentCount`, which is permutation invariant;
  hence the whole identification is invariant under permutation of the signals.
-/
theorem classify_perm {a b : List Signal} (h : a.Perm b) : classify a = classify b := by
  unfold classify
  rw [topRoles_perm h .Strong, topRoles_perm h .Weak,
      overrideRoles_perm h .Strong, overrideRoles_perm h .Weak,
      countAt_perm h .Weak]

/--
  Theorem 1b -- `classify` is order independent: swapping two concatenated
  signal batches yields the same identification (planning item 1,
  "classify 结果与信号输入顺序无关").
-/
theorem classify_append_comm (a b : List Signal) :
    classify (a ++ b) = classify (b ++ a) := by
  exact classify_perm List.perm_append_comm

/--
  Theorem 2 -- recognition determinism: two signal lists that are permutations
  of each other (same signal multiset) yield the same (Role, Confidence)
  (planning item 2, "相同信号集合 ⇒ 相同 (Role, Confidence)").
-/
theorem classify_of_perm {a b : List Signal} (h : a.Perm b) :
    classify a = classify b := by
  exact classify_perm h

-- Lemmas for confidence monotonicity ---------------------------------------

theorem mem_topRoles_iff {ss : List Signal} {r : Role} {st : SignalStrength} :
    r ∈ topRoles ss st ↔ ∃ x ∈ ss, x.role = r ∧ x.strength = st := by
  unfold topRoles
  rw [List.mem_filter]
  constructor
  · intro ⟨_, hcond⟩
    have hAB : presentCount ss r st false > 0 ∨ presentCount ss r st true > 0 := by
      by_cases hA : presentCount ss r st false > 0
      · exact Or.inl hA
      · right
        by_cases hB : presentCount ss r st true > 0
        · exact hB
        · have hfalse : False := by
            simp [hA, hB] at hcond
          exact False.elim hfalse
    rcases hAB with hp | hp
    · obtain ⟨x, hx, hxr, hxst, _⟩ := exists_signal_of_presentCount_pos hp
      exact ⟨x, hx, hxr, hxst⟩
    · obtain ⟨x, hx, hxr, hxst, _⟩ := exists_signal_of_presentCount_pos hp
      exact ⟨x, hx, hxr, hxst⟩
  · rintro ⟨x, hx, hxr, hxst⟩
    constructor
    · exact mem_allRoles r
    · by_cases ho : x.isOverride = true
      · have hpos : presentCount ss r st true > 0 := presentCount_pos_of_mem hx hxr hxst ho
        simp [hpos]
      · have hof : x.isOverride = false := by
          cases hxov : x.isOverride with
          | false => rfl
          | true => exact False.elim (ho hxov)
        have hpos : presentCount ss r st false > 0 := presentCount_pos_of_mem hx hxr hxst hof
        simp [hpos]

theorem mem_overrideRoles_iff {ss : List Signal} {r : Role} {st : SignalStrength} :
    r ∈ overrideRoles ss st ↔ ∃ x ∈ ss, x.role = r ∧ x.strength = st ∧ x.isOverride = true := by
  unfold overrideRoles
  rw [List.mem_filter]
  constructor
  · intro ⟨_, hp⟩
    have hpos : presentCount ss r st true > 0 := by simpa using hp
    exact exists_signal_of_presentCount_pos hpos
  · rintro ⟨x, hx, hxr, hxst, hxo⟩
    have hpos : presentCount ss r st true > 0 := presentCount_pos_of_mem hx hxr hxst hxo
    exact ⟨mem_allRoles r, by simpa using hpos⟩

theorem overrideRoles_cons_length_le_one (ss : List Signal) (s : Signal)
    (hall : ∀ x ∈ s :: ss, x.role = s.role) :
    (overrideRoles (s :: ss) .Strong).length ≤ 1 := by
  have hnd : (overrideRoles (s :: ss) .Strong).Nodup := by
    unfold overrideRoles
    exact allRoles_nodup.filter _
  have hall' : ∀ r ∈ overrideRoles (s :: ss) .Strong, r = s.role := by
    intro r hr
    obtain ⟨x, hx, hxr, _, _⟩ := (mem_overrideRoles_iff.mp hr)
    exact hxr.symm.trans (hall x (by simp [hx]))
  cases h : overrideRoles (s :: ss) .Strong with
  | nil => simp
  | cons r rest =>
      cases rest with
      | nil => simp
      | cons r2 rest2 =>
          have hr1 := hall' r (by simp [h])
          have hr2 := hall' r2 (by simp [h])
          have hrr : r = r2 := hr1.trans hr2.symm
          rw [h] at hnd
          simp [hrr] at hnd

theorem classify_cons_high (ss : List Signal) (s : Signal)
    (hs : s.strength = .Strong)
    (hall : ∀ x ∈ s :: ss, x.role = s.role) :
    classify (s :: ss) = ⟨s.role, .High⟩ := by
  have hnd_top : (topRoles (s :: ss) .Strong).Nodup := by
    unfold topRoles
    exact allRoles_nodup.filter _
  cases htop : topRoles (s :: ss) .Strong with
  | nil =>
      have hmem : s.role ∈ topRoles (s :: ss) .Strong :=
        (mem_topRoles_iff).mpr ⟨s, by simp, rfl, hs⟩
      simp [htop] at hmem
  | cons r rest =>
      have hr : r = s.role := by
        have hrmem : r ∈ topRoles (s :: ss) .Strong := by simp [htop]
        obtain ⟨x, hx, hxr, _⟩ := (mem_topRoles_iff.mp hrmem)
        exact hxr.symm.trans (hall x hx)
      cases rest with
      | nil =>
          subst r
          unfold classify
          rw [htop]
          have hle := overrideRoles_cons_length_le_one ss s hall
          cases hov : overrideRoles (s :: ss) .Strong with
          | nil => simp
          | cons ro rest2 =>
              cases rest2 with
              | nil =>
                  have hro : ro = s.role := by
                    have hrmem : ro ∈ overrideRoles (s :: ss) .Strong := by simp [hov]
                    obtain ⟨x, hx, hxr, _, _⟩ := (mem_overrideRoles_iff.mp hrmem)
                    exact hxr.symm.trans (hall x hx)
                  subst ro
                  simp
              | cons ro2 rest3 =>
                  rw [hov] at hle
                  simp at hle
      | cons r2 rest2 =>
          have hr2 : r2 = s.role := by
            have hmem2 : r2 ∈ topRoles (s :: ss) .Strong := by simp [htop]
            obtain ⟨x, hx, hxr, _⟩ := (mem_topRoles_iff.mp hmem2)
            exact hxr.symm.trans (hall x hx)
          rw [htop] at hnd_top
          simp [hr, hr2] at hnd_top

/--
  Theorem 3 -- confidence monotonicity in the consistent case. Adding a strong
  signal whose role agrees with every existing signal can never lower the
  identification confidence (planning item 3, "增加强信号不会降低 Confidence").
  The new classification is High, and Confidence rank is bounded above by 3.
-/
theorem confidence_mono_add_strong (ss : List Signal) (s : Signal)
    (hs : s.strength = .Strong)
    (hall : ∀ x ∈ s :: ss, x.role = s.role) :
    confRank (classify ss).confidence ≤ confRank (classify (s :: ss)).confidence := by
  rw [classify_cons_high ss s hs hall]
  simp [confRank]
  cases (classify ss).confidence <;> simp

end AuthFormal
