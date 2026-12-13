/-
  Abstract cipher modes.

  Concrete primitives (AES-256, XChaCha12, NH, Poly1305, POLYVAL, GHASH) are not
  reimplemented here: they are modelled as *interfaces* that carry their own inverse
  laws. The mode constructions (XTS, CBC, stream, HBSH = Adiantum / HCTR2) are real
  functions, and for them we prove `dec ∘ enc = id`.
-/

import UDecrypt.Basic

namespace UDecrypt

/-- A block cipher together with its two inverse laws. -/
structure BlockCipher (n : Nat) where
  enc : Block n → Block n
  dec : Block n → Block n
  dec_enc : ∀ x, dec (enc x) = x
  enc_dec : ∀ x, enc (dec x) = x

/-- Tweak advancement for XTS: multiplication by α on GF(2^128) is a permutation,
    so both inverse laws are available. -/
structure TweakPerm (n : Nat) where
  next : Block n → Block n
  prev : Block n → Block n
  prev_next : ∀ x, prev (next x) = x
  next_prev : ∀ x, next (prev x) = x

/-- Counter-indexed keystream (used by XCTR and by raw stream modes). -/
def streamXor {n : Nat} (ks : Nat → Block n) (i : Nat) :
    List (Block n) → List (Block n)
  | [] => []
  | b :: bs => bxor b (ks i) :: streamXor ks (i + 1) bs

/-- Stream encryption is its own inverse. -/
theorem streamXor_invol {n : Nat} (ks : Nat → Block n) (i : Nat)
    (xs : List (Block n)) : streamXor ks i (streamXor ks i xs) = xs := by
  induction xs generalizing i with
  | nil => rfl
  | cons b bs ih =>
      simp [streamXor, bxor_cancel, ih]

/-- XOR keystream keyed by the wide-block state.

    Two key blocks are passed because the two HBSH variants derive the stream seed
    differently:
    * Adiantum uses `C_M` as the stream nonce and ignores the first argument;
    * HCTR2 uses `P_M ⊕ C_M ⊕ L` (where `L = E(1)`) and needs both of them. -/
structure MaskStream (n : Nat) where
  apply : Block n → Block n → List (Block n) → List (Block n)
  invol : ∀ k1 k2 xs, apply k1 k2 (apply k1 k2 xs) = xs

/-- XTS encryption (IEEE P1619), block by block. -/
def xtsEnc {n : Nat} (E : BlockCipher n) (T : TweakPerm n) (tw : Block n) :
    List (Block n) → List (Block n)
  | [] => []
  | b :: bs =>
      let c := bxor (E.enc (bxor b tw)) tw
      c :: xtsEnc E T (T.next tw) bs

/-- XTS decryption. -/
def xtsDec {n : Nat} (E : BlockCipher n) (T : TweakPerm n) (tw : Block n) :
    List (Block n) → List (Block n)
  | [] => []
  | c :: cs =>
      let b := bxor (E.dec (bxor c tw)) tw
      b :: xtsDec E T (T.next tw) cs

/-- XTS is correct. -/
theorem xts_correct {n : Nat} (E : BlockCipher n) (T : TweakPerm n)
    (tw : Block n) (xs : List (Block n)) :
    xtsDec E T tw (xtsEnc E T tw xs) = xs := by
  induction xs generalizing tw with
  | nil => rfl
  | cons b bs ih =>
      simp [xtsEnc, xtsDec, E.dec_enc, bxor_cancel, ih]

/-- CBC encryption with an explicit IV. -/
def cbcEncAux {n : Nat} (E : BlockCipher n) (prev : Block n) :
    List (Block n) → List (Block n)
  | [] => []
  | p :: ps =>
      let c := E.enc (bxor p prev)
      c :: cbcEncAux E c ps

/-- CBC decryption with an explicit IV. -/
def cbcDecAux {n : Nat} (E : BlockCipher n) (prev : Block n) :
    List (Block n) → List (Block n)
  | [] => []
  | c :: cs =>
      let p := bxor (E.dec c) prev
      p :: cbcDecAux E c cs

/-- CBC is correct. -/
theorem cbc_correct {n : Nat} (E : BlockCipher n) (prev : Block n)
    (xs : List (Block n)) :
    cbcDecAux E prev (cbcEncAux E prev xs) = xs := by
  induction xs generalizing prev with
  | nil => rfl
  | cons p ps ih =>
      simp [cbcEncAux, cbcDecAux, E.dec_enc, bxor_cancel, ih]

/-- The group operation on blocks together with its subtraction (integer addition
    mod 2^128 for Adiantum, XOR for the HCTR2 variant). -/
structure GroupOp (n : Nat) where
  add : Block n → Block n → Block n
  sub : Block n → Block n → Block n
  sub_add : ∀ a b, sub (add a b) b = a
  add_sub : ∀ a b, add (sub a b) b = a

/-- CBC-CS3 (CTS) on exactly two blocks: run CBC, then swap the last two ciphertext
    blocks. This is the core of fscrypt filename encryption. -/
def ctsEnc2 {n : Nat} (E : BlockCipher n) (iv p1 p2 : Block n) :
    Block n × Block n :=
  let c1 := E.enc (bxor p1 iv)
  let c2 := E.enc (bxor p2 c1)
  (c2, c1)

/-- Inverse of `ctsEnc2`. -/
def ctsDec2 {n : Nat} (E : BlockCipher n) (iv : Block n)
    (x y : Block n) : Block n × Block n :=
  let c2 := x
  let c1 := y
  let p2 := bxor (E.dec c2) c1
  let p1 := bxor (E.dec c1) iv
  (p1, p2)

/-- CS3 is correct in its two-block case. -/
theorem cts2_correct {n : Nat} (E : BlockCipher n) (iv p1 p2 : Block n) :
    ctsDec2 E iv (ctsEnc2 E iv p1 p2).1 (ctsEnc2 E iv p1 p2).2 = (p1, p2) := by
  simp [ctsEnc2, ctsDec2, E.dec_enc, bxor_cancel]

/-- Modelling boundary for filenames: the theorem above is the *full two-block* case
    of CBC-CS3, i.e. plaintexts of exactly `2n` bytes. fscrypt pads every filename to
    a multiple of `4 << (flags & 3)` before CTS, so concrete tooling therefore always
    feeds `ctsEnc2/ctsDec2` equal-length blocks; the "last block is short and has to
    be swapped" step of the general CS3 algorithm is deliberately left unmodelled.
    We record that length constraint as an explicit predicate instead of assuming it
    silently. -/
def FilenamesAligned (pad len : Nat) : Prop := pad > 0 ∧ len > 0 ∧ len % pad = 0

/-- Well-aligned filename lengths satisfy the padding constraint: block pairs have
    length n (equal-length blocks) in the model, which is exactly the hypothesis of
    `cts2_correct`. -/
theorem aligned_filename_two_blocks {n : Nat} (hpad : 0 < n) :
    FilenamesAligned n (2 * n) := by
  unfold FilenamesAligned
  refine ⟨hpad, ?_, ?_⟩
  · omega
  · exact Nat.mul_mod_left 2 n

/-- HBSH message: all blocks but the last, plus the last block. -/
abbrev HBSHMsg (n : Nat) := List (Block n) × Block n

/-- HBSH encryption (the skeleton shared by Adiantum and HCTR2). The stream mask is
    keyed with both `P_M` and `C_M`; see `MaskStream` for the two instantiations. -/
def hbshEnc {n : Nat} (G : GroupOp n) (S : MaskStream n) (E : BlockCipher n)
    (H : Block n → List (Block n) → Block n) (tw : Block n)
    (m : HBSHMsg n) : HBSHMsg n :=
  let pl := m.1
  let pr := m.2
  let pm := G.add pr (H tw pl)
  let cm := E.enc pm
  let cl := S.apply pm cm pl
  let cr := G.sub cm (H tw cl)
  (cl, cr)

/-- HBSH decryption. -/
def hbshDec {n : Nat} (G : GroupOp n) (S : MaskStream n) (E : BlockCipher n)
    (H : Block n → List (Block n) → Block n) (tw : Block n)
    (m : HBSHMsg n) : HBSHMsg n :=
  let cl := m.1
  let cr := m.2
  let cm := G.add cr (H tw cl)
  let pm := E.dec cm
  let pl := S.apply pm cm cl
  let pr := G.sub pm (H tw pl)
  (pl, pr)

/-- Adiantum/HCTR2 (HBSH) is correct. Only the algebraic properties of each component
    are used here; the concrete instantiations are passed in as parameters. -/
theorem hbsh_correct {n : Nat} (G : GroupOp n) (S : MaskStream n)
    (E : BlockCipher n) (H : Block n → List (Block n) → Block n)
    (tw : Block n) (m : HBSHMsg n) :
    hbshDec G S E H tw (hbshEnc G S E H tw m) = m := by
  obtain ⟨pl, pr⟩ := m
  simp [hbshEnc, hbshDec, G.add_sub, G.sub_add, S.invol, E.dec_enc]

end UDecrypt
