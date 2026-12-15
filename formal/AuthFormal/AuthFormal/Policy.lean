import AuthFormal.Model

/-!
  Authorization-policy safety theorems (planning section 4.5, items 4-7).
  All theorems are proved over the finite vocabulary of `Model.lean`, i.e. by
  exhaustive case analysis on the (small) enums plus linear arithmetic. No
  unproved placeholders or extra axioms, and no mathlib.

  Because `requiredLevel = fromRank ∘ requiredRank` and ranks 0..3 are exactly
  Auto/Standard/Elevated/Critical, comparing `requiredRank` is equivalent to
  comparing the corresponding `AuthLevel`.
-/

namespace AuthFormal

/--
  Theorem 4 -- antitonicity in confidence (the key safety invariant):
  a less certain identification never *lowers* the required authorization
  level. `Confidence` order (Unknown < Low < Medium < High) maps to the reverse
  of the `AuthLevel` order (planning item 4).
-/
theorem required_antitone_conf (role : Role) (op : Operation) {c1 c2 : Confidence}
    (h : confRank c1 ≤ confRank c2) :
    requiredRank role op c2 ≤ requiredRank role op c1 := by
  cases role <;> cases op <;> cases c1 <;> cases c2 <;>
    simp [requiredRank, baseLevelRank, baseLevelRankRaw, confidencePenalty,
          rawFloorRank, isStateChanging, confRank] at h ⊢ <;> omega

/--
  Theorem 5a -- fail-closed for an unknown role: every operation except a plain
  Read requires Critical, independent of confidence (planning item 5).
-/
theorem fail_closed_unknown_role (op : Operation) (c : Confidence) (hop : op ≠ .Read) :
    requiredRank .Unknown op c = 3 := by
  cases op <;> cases c <;>
    simp [requiredRank, baseLevelRank, baseLevelRankRaw, confidencePenalty,
          rawFloorRank, isStateChanging] at hop ⊢ <;> omega

/--
  Theorem 5b -- fail-closed for unknown confidence: every operation except a
  plain Read requires Critical, independent of role (planning item 5).
-/
theorem fail_closed_unknown_conf (role : Role) (op : Operation) (hop : op ≠ .Read) :
    requiredRank role op .Unknown = 3 := by
  cases role <;> cases op <;>
    simp [requiredRank, baseLevelRank, baseLevelRankRaw, confidencePenalty,
          rawFloorRank, isStateChanging] at hop ⊢ <;> omega

/--
  Chain rank for the operation order `Read <= Write <= Erase/Format <= Poke`.
  `Peek` is deliberately excluded: it is a raw-memory primitive governed by its
  own floor, and for bricking-critical roles `required(Erase)=Critical` can
  exceed `required(Peek)=Elevated`. Rust's own unit test checks exactly this
  chain (Read <= Write <= Erase <= Poke), so the Lean model mirrors it.
-/
def chainRank : Operation → Nat
  | .Read   => 0
  | .Write  => 1
  | .Erase  => 2
  | .Format => 2
  | .Poke   => 3
  | .Peek   => 0

/--
  Theorem 6 -- operation partial order: along the chain Read <= Write <=
  Erase/Format <= Poke, a higher-strength operation never requires a lower
  level, for any role or confidence (planning item 6; equal ranks permitted,
  e.g. UserData Read = Write = Elevated).
-/
theorem required_mono_chain (role : Role) (c : Confidence) {op1 op2 : Operation}
    (h1 : op1 ≠ .Peek) (h2 : op2 ≠ .Peek)
    (h : chainRank op1 ≤ chainRank op2) :
    requiredRank role op1 c ≤ requiredRank role op2 c := by
  cases role <;> cases c <;> cases op1 <;> cases op2 <;>
    simp [requiredRank, baseLevelRank, baseLevelRankRaw, confidencePenalty,
          rawFloorRank, isStateChanging, chainRank] at h1 h2 h ⊢ <;> omega

/--
  Theorem 7 -- override cannot downgrade: `apply_override` either tightens or
  leaves the level unchanged, never lowers it (planning item 7, no override
  backdoor).
-/
theorem override_no_downgrade (base : AuthLevel) (o : Option AuthLevel) :
    levelRank base ≤ levelRank (applyOverride base o) := by
  cases o with
  | none => simp [applyOverride]
  | some l =>
      cases base <;> cases l <;>
        simp [applyOverride, levelMax, levelRank, fromRank] <;> omega

/--
  Auxiliary invariant (raw-memory floor): `peek` is never below Elevated,
  even for a fully identified low-risk role.
-/
theorem required_peek_floor (role : Role) (c : Confidence) :
    2 ≤ requiredRank role .Peek c := by
  cases role <;> cases c <;>
    simp [requiredRank, baseLevelRank, baseLevelRankRaw, confidencePenalty,
          rawFloorRank, isStateChanging]

/--
  Auxiliary invariant (raw-memory floor): `poke` is always Critical.
-/
theorem required_poke_critical (role : Role) (c : Confidence) :
    requiredRank role .Poke c = 3 := by
  cases role <;> cases c <;>
    simp [requiredRank, baseLevelRank, baseLevelRankRaw, confidencePenalty,
          rawFloorRank, isStateChanging]

end AuthFormal
