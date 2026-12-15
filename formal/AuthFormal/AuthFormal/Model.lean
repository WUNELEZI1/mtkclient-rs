/-
  Pure Lean model of the role-based authorization policy implemented in Rust
  `src/auth/{role,identify,policy}.rs` (commit 4bb9f1f).

  This file is the *declared model*: it mirrors the Rust vocabulary and the
  `required_level` decision procedure exactly enough that every theorem proved
  in `Signals.lean` / `Policy.lean` is about the same object the Rust code
  implements. It depends only on Lean's core + Std (no mathlib).

  Correspondence with Rust
  ------------------------
  * `Role`, `Confidence`, `Operation`, `AuthLevel` -- the four enums of
    `src/auth/role.rs` (same constructors, same intended order).
  * `confRank`, `levelRank`, `opStrength`, `isStateChanging`, `rawFloor` --
    the `Ord`/`rank`/`strength`/`is_state_changing`/`raw_memory_floor` methods.
  * `baseLevelRankRaw` -- the match arms of `base_level` in `policy.rs`, written
    with numeric ranks (Auto=0, Standard=1, Elevated=2, Critical=3) instead of
    enum constructors. The match order is identical to Rust: the `Rpmb` and
    `Unknown` catch-alls come before the `(_, Peek) | (_, Poke)` catch-all.
  * `baseLevelRank` = `max baseLevelRankRaw rawFloor(rank)` -- Rust `.max(raw_memory_floor(op))`.
  * `confidencePenalty` -- `policy.rs::confidence_penalty` (High=0 .. Unknown=3).
  * `requiredRank` -- `required_level`: base + penalty, capped at 3, then the
    two fail-closed `max ... Critical` rules and the raw-memory floor.
  * `fromRank` / `requiredLevel` / `levelMax` / `applyOverride` -- the
    enum-forming and override helpers of `role.rs` / `policy.rs`.
-/

namespace AuthFormal

-- Vocabulary: four enums from src/auth/role.rs -----------------------------

inductive Role where
  | BootChain | BootImage | SecCfg | Rpmb | UserData
  | Nvram | Dynamic | Durable | Firmware | Unknown
deriving DecidableEq, Repr

inductive Confidence where
  | Unknown | Low | Medium | High
deriving DecidableEq, Repr

inductive Operation where
  | Read | Write | Erase | Format | Peek | Poke
deriving DecidableEq, Repr

inductive AuthLevel where
  | Auto | Standard | Elevated | Critical
deriving DecidableEq, Repr

/-- Numeric order of Confidence: Unknown < Low < Medium < High (role.rs). -/
def confRank : Confidence → Nat
  | .Unknown => 0
  | .Low     => 1
  | .Medium  => 2
  | .High    => 3

/-- Numeric rank of AuthLevel: Auto=0 .. Critical=3 (role.rs::rank). -/
def levelRank : AuthLevel → Nat
  | .Auto     => 0
  | .Standard => 1
  | .Elevated => 2
  | .Critical => 3

/-- Operation strength order Read <= Write <= Erase/Format <= Peek/Poke. -/
def opStrength : Operation → Nat
  | .Read   => 0
  | .Write  => 1
  | .Erase  => 2
  | .Format => 2
  | .Peek   => 3
  | .Poke   => 3

/-- Rust `Operation::is_state_changing`: everything but Read and Peek. -/
def isStateChanging : Operation → Bool
  | .Read => false
  | .Peek => false
  | _     => true

/-- Rust `raw_memory_floor`: peek >= Elevated, poke = Critical. -/
def rawFloorRank : Operation → Nat
  | .Peek => 2
  | .Poke => 3
  | _     => 0

/-- Rust `AuthLevel::from_rank`, clamping every rank >= 3 to Critical. -/
def fromRank : Nat → AuthLevel
  | 0 => .Auto
  | 1 => .Standard
  | 2 => .Elevated
  | _ => .Critical

-- Base-level table: the match arms of policy.rs::base_level ----------------

/--
  The match arms of `base_level` written as ranks. Match order matches Rust:
  `Rpmb` and `Unknown` catch-alls precede the final `(_, Peek)|(_, Poke)` arm.
-/
def baseLevelRankRaw : Role → Operation → Nat
  | .Firmware,  .Read   => 0
  | .Durable,   .Read   => 0
  | .Dynamic,   .Read   => 0
  | .BootImage, .Read   => 0
  | .Firmware,  .Write  => 0
  | .Durable,   .Write  => 0
  | .Firmware,  .Erase  => 1
  | .Firmware,  .Format => 1
  | .Durable,   .Erase  => 1
  | .Durable,   .Format => 1
  | .Dynamic,   .Write  => 1
  | .BootImage, .Write  => 1
  | .Dynamic,   .Erase  => 2
  | .Dynamic,   .Format => 2
  | .BootImage, .Erase  => 2
  | .BootImage, .Format => 2
  | .BootChain, .Read   => 1
  | .SecCfg,    .Read   => 1
  | .Nvram,     .Read   => 1
  | .BootChain, .Write  => 2
  | .SecCfg,    .Write  => 2
  | .Nvram,     .Write  => 2
  | .BootChain, .Erase  => 3
  | .BootChain, .Format => 3
  | .SecCfg,    .Erase  => 3
  | .SecCfg,    .Format => 3
  | .Nvram,     .Erase  => 3
  | .Nvram,     .Format => 3
  | .UserData,  .Read   => 2
  | .UserData,  .Write  => 2
  | .UserData,  .Erase  => 3
  | .UserData,  .Format => 3
  | .Rpmb,      _       => 3
  | .Unknown,   .Read   => 2
  | .Unknown,   _       => 3
  | _,          .Peek   => 0
  | _,          .Poke   => 0

/-- Rust `.max(raw_memory_floor(op))` applied to the base table. -/
def baseLevelRank (role : Role) (op : Operation) : Nat :=
  max (baseLevelRankRaw role op) (rawFloorRank op)

/-- Rust `confidence_penalty` in level ranks. -/
def confidencePenalty : Confidence → Nat
  | .High    => 0
  | .Medium  => 1
  | .Low     => 2
  | .Unknown => 3

/--
  Rust `required_level` as its numeric rank. Steps:
    adjusted  = min (base + penalty) 3
    fc1       = if confidence = Unknown and op != Read then 3 else 0
    fc2       = if role = Unknown and op is state-changing then 3 else 0
    result    = max (max (max adjusted fc1) fc2) rawFloor
-/
def requiredRank (role : Role) (op : Operation) (conf : Confidence) : Nat :=
  let base : Nat := baseLevelRank role op
  let adjusted : Nat := min (base + confidencePenalty conf) 3
  let fc1 : Nat := if conf = .Unknown ∧ op ≠ .Read then 3 else 0
  let fc2 : Nat := if role = .Unknown ∧ isStateChanging op = true then 3 else 0
  let floor : Nat := rawFloorRank op
  max (max (max adjusted fc1) fc2) floor

/-- Enum-forming version of `requiredRank`, faithful to Rust `required_level`. -/
def requiredLevel (role : Role) (op : Operation) (conf : Confidence) : AuthLevel :=
  fromRank (requiredRank role op conf)

/-- Rust `AuthLevel::max`, expressed via ranks (monotone and injective on 0..3). -/
def levelMax (a b : AuthLevel) : AuthLevel :=
  fromRank (max (levelRank a) (levelRank b))

/-- Rust `apply_override`: `Some l => base.max l`, `None => base`. -/
def applyOverride (base : AuthLevel) (o : Option AuthLevel) : AuthLevel :=
  match o with
  | none   => base
  | some l => levelMax base l

-- Signal vocabulary: src/auth/identify.rs ----------------------------------

/-- Rust `SignalStrength`: Weak < Strong. -/
inductive SignalStrength where
  | Weak | Strong
deriving DecidableEq, Repr

def strengthRank : SignalStrength → Nat
  | .Weak   => 0
  | .Strong => 1

/--
  Rust `Signal`. `origin` is simplified to the single boolean that `classify`
  actually inspects (`origin == "user:override"`); every other origin string
  is irrelevant to the role/confidence result, so it is intentionally dropped.
-/
structure Signal where
  role       : Role
  strength   : SignalStrength
  isOverride : Bool
deriving DecidableEq, Repr

/-- Rust `Identification`, minus the `evidence` string list (audit-only). -/
structure Identification where
  role       : Role
  confidence : Confidence
deriving DecidableEq, Repr

end AuthFormal
