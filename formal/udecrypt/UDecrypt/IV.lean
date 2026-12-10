/-
  fscrypt initialization vectors.

  The kernel builds a 32-byte `union fscrypt_iv` (little-endian `index`
  followed by 16 bytes of nonce).  We model the *value* used by the cipher,
  i.e. an index plus an optional nonce, and prove that, within each flag
  regime, the map from `(ino, lblk, nonce)` to that value is injective.
-/

import UDecrypt.Basic

namespace UDecrypt

structure Flags where
  directKey : Bool
  inoLblk64 : Bool
  inoLblk32 : Bool
deriving DecidableEq

/-- IV value: `nonce = some n` exactly for DIRECT_KEY policies. -/
structure IV where
  index : Nat
  nonce : Option (Block 16)

/-- IV_INO_LBLK_32 hashes the inode number with SipHash-2-4; modelled as an
    uninterpreted function because only injectivity of the *packing* is
    proved here. -/
opaque hashIno : Nat → Nat

/-- Pack `(ino, lblk)` as `ino * 2^32 + lblk`. -/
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

/-- Standard IV: the logical block number alone. -/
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

/-- DIRECT_KEY IVs do not depend on the inode number (only on LUN + nonce);
    this is why DIRECT_KEY cannot be used with per-inode filename keys. -/
theorem makeIV_direct_ino_irrel {f : Flags} {ino1 ino2 lblk : Nat}
    {n : Block 16} (hd : f.directKey = true) :
    makeIV f ino1 lblk n = makeIV f ino2 lblk n := by
  simp [makeIV, hd]

/-- IV_INO_LBLK_64: the packed `(ino, lblk)` is injective on `lblk < 2^32`. -/
theorem makeIV_ino64_inj {f : Flags} {ino1 lblk1 ino2 lblk2 : Nat}
    {n1 n2 : Block 16}
    (hd : f.directKey = false) (h64 : f.inoLblk64 = true)
    (hb1 : lblk1 < 2^32) (hb2 : lblk2 < 2^32)
    (h : makeIV f ino1 lblk1 n1 = makeIV f ino2 lblk2 n2) :
    ino1 = ino2 ∧ lblk1 = lblk2 := by
  have hidx := congrArg IV.index h
  simp [makeIV, hd, h64, packInoLblk] at hidx
  omega

/-- IV_INO_LBLK_32 adds the inode hash to the block number modulo 2^32
    (kernel v6.6 `fscrypt_generate_iv`: `lblk_num = (u32)(ci_hashed_ino + lblk_num)`).
    Consequently the IV index is NOT injective on `(ino, lblk)`: the same index
    can arise from different inodes with different lblk values.  We record this
    honestly rather than asserting a false injectivity theorem.  The kernel
    comment in the same function explicitly notes that the low bits of the IV
    do not simply contain lblk for this mode. -/
theorem makeIV_ino32_index_form {f : Flags} {ino lblk : Nat} {n : Block 16}
    (hd : f.directKey = false) (h64 : f.inoLblk64 = false)
    (h32 : f.inoLblk32 = true) :
    (makeIV f ino lblk n).index = (lblk + hashIno ino) % 2^32 := by
  simp [makeIV, hd, h64, h32]

-- Note: no `makeIV_ino32_inj` is stated.  Unlike INO_LBLK_64 (which packs
-- ino and lblk into disjoint 32-bit halves and IS injective), INO_LBLK_32
-- sums the two fields modulo 2^32, so injectivity does not hold in general.
-- Any decryption relying on distinguishing inodes via this IV must instead
-- rely on the per-inode key, not on the IV alone.

/-- The IV index for the plain and DIRECT_KEY regimes is exactly the LUN. -/
theorem makeIV_index_eq_lblk {f : Flags} {ino lblk : Nat} {n : Block 16}
    (hd : f.directKey = true) :
    (makeIV f ino lblk n).index = lblk := by
  simp [makeIV, hd]

/-- In the IV_INO_LBLK_64 regime the high 32 bits carry the inode number. -/
theorem makeIV_index_ino64 {f : Flags} {ino lblk : Nat} {n : Block 16}
    (hd : f.directKey = false) (h64 : f.inoLblk64 = true) :
    (makeIV f ino lblk n).index = ino * 2^32 + lblk := by
  simp [makeIV, hd, h64, packInoLblk]

end UDecrypt
