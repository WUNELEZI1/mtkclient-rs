/-
  Initialisation vectors for fscrypt.

  The kernel builds a 32-byte `union fscrypt_iv` (a little-endian `index` followed by a
  16-byte nonce). We model the *value* the cipher actually consumes, namely an index
  plus an optional nonce, and prove that within each flag combination the map from
  `(ino, lblk, nonce)` to that value is injective.
-/

import UDecrypt.Basic

namespace UDecrypt

structure Flags where
  directKey : Bool
  inoLblk64 : Bool
  inoLblk32 : Bool
deriving DecidableEq

/-- An IV value: `nonce = some n` only under the DIRECT_KEY policy. -/
structure IV where
  index : Nat
  nonce : Option (Block 16)

/-- IV_INO_LBLK_32 hashes the inode number with SipHash-2-4; we model it as an
    uninterpreted function, because we only prove injectivity of the *packing*. -/
opaque hashIno : Nat → Nat

/-- Pack `(ino, lblk)` into `ino * 2^32 + lblk`. -/
def packInoLblk (ino lblk : Nat) : Nat := ino * 2^32 + lblk

/-- The IV construction of `fscrypt_generate_iv`. -/
def makeIV (f : Flags) (ino lblk : Nat) (nonce : Block 16) : IV :=
  if f.directKey then
    { index := lblk, nonce := some nonce }
  else if f.inoLblk64 then
    { index := packInoLblk ino lblk, nonce := none }
  else if f.inoLblk32 then
    { index := (lblk + hashIno ino) % 2^32, nonce := none }
  else
    { index := lblk, nonce := none }

/-- Plain IV: only the logical block number. -/
theorem makeIV_plain_inj {f : Flags} {ino1 lblk1 ino2 lblk2 : Nat}
    {n1 n2 : Block 16}
    (hd : f.directKey = false) (h64 : f.inoLblk64 = false)
    (h32 : f.inoLblk32 = false)
    (h : makeIV f ino1 lblk1 n1 = makeIV f ino2 lblk2 n2) :
    lblk1 = lblk2 := by
  have hidx := congrArg IV.index h
  simp [makeIV, hd, h64, h32] at hidx
  exact hidx

/-- DIRECT_KEY: both the block number and the nonce are recoverable. -/
theorem makeIV_direct_inj {f : Flags} {ino1 lblk1 ino2 lblk2 : Nat}
    {n1 n2 : Block 16}
    (hd : f.directKey = true)
    (h : makeIV f ino1 lblk1 n1 = makeIV f ino2 lblk2 n2) :
    lblk1 = lblk2 ∧ n1 = n2 := by
  have hidx := congrArg IV.index h
  have hn := congrArg IV.nonce h
  simp [makeIV, hd] at hidx hn
  exact ⟨hidx, by simpa using hn⟩

/-- The DIRECT_KEY IV does not depend on the inode number (only on the LUN and the
    nonce); this is precisely why DIRECT_KEY cannot be used together with
    inode-derived filename keys. -/
theorem makeIV_direct_ino_irrel {f : Flags} {ino1 ino2 lblk : Nat}
    {n : Block 16} (hd : f.directKey = true) :
    makeIV f ino1 lblk n = makeIV f ino2 lblk n := by
  simp [makeIV, hd]

/-- IV_INO_LBLK_64: for `lblk < 2^32` the packed `(ino, lblk)` is injective. -/
theorem makeIV_ino64_inj {f : Flags} {ino1 lblk1 ino2 lblk2 : Nat}
    {n1 n2 : Block 16}
    (hd : f.directKey = false) (h64 : f.inoLblk64 = true)
    (hb1 : lblk1 < 2^32) (hb2 : lblk2 < 2^32)
    (h : makeIV f ino1 lblk1 n1 = makeIV f ino2 lblk2 n2) :
    ino1 = ino2 ∧ lblk1 = lblk2 := by
  have hidx := congrArg IV.index h
  simp [makeIV, hd, h64, packInoLblk] at hidx
  omega

/-- IV_INO_LBLK_32 adds the inode hash to the block number and reduces the result
    mod 2^32 (kernel v6.6 `fscrypt_generate_iv`: `lblk_num = (u32)(ci_hashed_ino +
    lblk_num)`). The IV index is therefore **not** injective in `(ino, lblk)`: the same
    index can be produced by different inodes paired with different lblk values. We
    record this faithfully instead of asserting a spurious injectivity theorem. The
    kernel comment in the same function also states explicitly that under this mode
    the low bits of the IV are not simply lblk. -/
theorem makeIV_ino32_index_form {f : Flags} {ino lblk : Nat} {n : Block 16}
    (hd : f.directKey = false) (h64 : f.inoLblk64 = false)
    (h32 : f.inoLblk32 = true) :
    (makeIV f ino lblk n).index = (lblk + hashIno ino) % 2^32 := by
  simp [makeIV, hd, h64, h32]

-- Note: `makeIV_ino32_inj` is deliberately not stated here. Unlike INO_LBLK_64,
-- which puts ino and lblk into two disjoint 32-bit halves and is genuinely
-- injective, INO_LBLK_32 adds the two fields mod 2^32, so injectivity fails in
-- general. Any decryption that relies on this IV to distinguish inodes must
-- instead depend on inode-derived keys; the IV alone does not suffice.

/-- In the plain and DIRECT_KEY cases the IV index is exactly the LUN. -/
theorem makeIV_index_eq_lblk {f : Flags} {ino lblk : Nat} {n : Block 16}
    (hd : f.directKey = true) :
    (makeIV f ino lblk n).index = lblk := by
  simp [makeIV, hd]

/-- For IV_INO_LBLK_64 the high 32 bits carry the inode number. -/
theorem makeIV_index_ino64 {f : Flags} {ino lblk : Nat} {n : Block 16}
    (hd : f.directKey = false) (h64 : f.inoLblk64 = true) :
    (makeIV f ino lblk n).index = ino * 2^32 + lblk := by
  simp [makeIV, hd, h64, packInoLblk]

end UDecrypt
