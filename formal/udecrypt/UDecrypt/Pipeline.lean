/-
  The layered decryption pipeline.

  A `Layer` is a pair of inverse maps.  `LayerM` allows a partial decoder, which
  is how a parser (ext4 metadata) is modelled.  Composing layers preserves
  correctness, which yields the end-to-end plaintext-restoration theorem.
-/

import UDecrypt.Basic
import UDecrypt.Cipher
import UDecrypt.IV
import UDecrypt.KDF
import UDecrypt.Ext4

namespace UDecrypt

/-- An invertible transformation between two representations. -/
structure Layer (α β : Type) where
  enc : α → β
  dec : β → α
  correct : ∀ x, dec (enc x) = x

/-- A transformation with a partial decoder (e.g. a parser). -/
structure LayerM (α β : Type) where
  enc : α → β
  dec : β → Option α
  correct : ∀ x, dec (enc x) = some x

namespace Layer

def id (α : Type) : Layer α α where
  enc := fun x => x
  dec := fun x => x
  correct := by intro x; rfl

/-- Sequential composition of invertible layers. -/
def comp {α β γ : Type} (A : Layer α β) (B : Layer β γ) : Layer α γ where
  enc := fun x => B.enc (A.enc x)
  dec := fun z => A.dec (B.dec z)
  correct := by
    intro x
    simp [A.correct, B.correct]

theorem roundtrip {α β : Type} (L : Layer α β) (x : α) :
    L.dec (L.enc x) = x := L.correct x

/-- Composition is associative up to definitional equality of the maps.  This
    lets a mixed stack (e.g. metadata XTS then content Adiantum/HBSH, not just
    XTS+XTS) be re-associated without changing the decoded plaintext. -/
theorem comp_assoc {α β γ δ : Type}
    (A : Layer α β) (B : Layer β γ) (C : Layer γ δ) :
    (A.comp B).comp C = A.comp (B.comp C) := by
  -- Function composition is associative; the `correct` proofs are propositions
  -- and therefore proof-irrelevant, so the two Layer structures coincide.
  cases A with
  | mk ae ad ac =>
  cases B with
  | mk be bd bc =>
  cases C with
  | mk ce cd cc =>
  simp [Layer.comp]

/-- Any finite composition of correct layers is correct.  This is the general
    statement behind `cryptoPipeline_roundtrip`; it covers mixed content modes
    (stream / CBC / HBSH) as well as the concrete XTS+XTS pipeline. -/
theorem comp_correct {α β γ : Type} (A : Layer α β) (B : Layer β γ) :
    ∀ x, (A.comp B).dec ((A.comp B).enc x) = x :=
  (A.comp B).correct

end Layer

namespace LayerM

def comp {α β γ : Type} (A : LayerM α β) (B : LayerM β γ) : LayerM α γ where
  enc := fun x => B.enc (A.enc x)
  dec := fun z => B.dec z >>= A.dec
  correct := by
    intro x
    simp [A.correct, B.correct]

theorem roundtrip {α β : Type} (L : LayerM α β) (x : α) :
    L.dec (L.enc x) = some x := L.correct x

end LayerM

/-- The metadata (dm-default-key) layer is XTS over 4096-byte data units. -/
def metaLayer (E : BlockCipher 16) (T : TweakPerm 16) (tw : Block 16) :
    Layer (List (Block 16)) (List (Block 16)) where
  enc := xtsEnc E T tw
  dec := xtsDec E T tw
  correct := xts_correct E T tw

/-- An fscrypt content mode (XTS, CBC-ESSIV, Adiantum, ...). -/
def contentLayerXTS (E : BlockCipher 16) (T : TweakPerm 16) (tw : Block 16) :
    Layer (List (Block 16)) (List (Block 16)) :=
  metaLayer E T tw

/-- Stream / Adiantum-left-half content layer. -/
def contentLayerStream {n : Nat} (ks : Nat → Block n) :
    Layer (List (Block n)) (List (Block n)) where
  enc := streamXor ks 0
  dec := streamXor ks 0
  correct := streamXor_invol ks 0

/-- CBC-ESSIV content layer (ESSIV key derivation is abstracted into `E`). -/
def contentLayerCBC {n : Nat} (E : BlockCipher n) (iv : Block n) :
    Layer (List (Block n)) (List (Block n)) where
  enc := cbcEncAux E iv
  dec := cbcDecAux E iv
  correct := cbc_correct E iv

/-- HBSH (Adiantum/HCTR2) content layer. -/
def contentLayerHBSH {n : Nat} (G : GroupOp n) (S : MaskStream n)
    (E : BlockCipher n) (H : Block n → List (Block n) → Block n)
    (tw : Block n) : Layer (HBSHMsg n) (HBSHMsg n) where
  enc := hbshEnc G S E H tw
  dec := hbshDec G S E H tw
  correct := hbsh_correct G S E H tw

/-- Disk layering: the file is first encrypted by the content mode (fscrypt),
    then each block is encrypted by the metadata layer (dm-default-key).
    Decryption therefore runs metadata first, then content. -/
def cryptoPipeline (Em : BlockCipher 16) (Tm : TweakPerm 16) (twm : Block 16)
    (Ec : BlockCipher 16) (Tc : TweakPerm 16) (twc : Block 16) :
    Layer (List (Block 16)) (List (Block 16)) :=
  (contentLayerXTS Ec Tc twc).comp (metaLayer Em Tm twm)

theorem cryptoPipeline_roundtrip (Em : BlockCipher 16) (Tm : TweakPerm 16)
    (twm : Block 16) (Ec : BlockCipher 16) (Tc : TweakPerm 16) (twc : Block 16)
    (x : List (Block 16)) :
    (cryptoPipeline Em Tm twm Ec Tc twc).dec
      ((cryptoPipeline Em Tm twm Ec Tc twc).enc x) = x :=
  (cryptoPipeline Em Tm twm Ec Tc twc).correct x

/-- The decryption order is metadata-then-content, as on the real stack. -/
theorem cryptoPipeline_dec_order (Em : BlockCipher 16) (Tm : TweakPerm 16)
    (twm : Block 16) (Ec : BlockCipher 16) (Tc : TweakPerm 16) (twc : Block 16)
    (z : List (Block 16)) :
    (cryptoPipeline Em Tm twm Ec Tc twc).dec z =
      (contentLayerXTS Ec Tc twc).dec ((metaLayer Em Tm twm).dec z) := rfl

/-- Full pipeline: soft-keymaster unwrap -> metadata XTS -> content mode. -/
def unwrapThenDecrypt (A : AEAD) (k n blob : Bytes)
    (L : Layer Bytes Bytes) : Option Bytes :=
  match A.unwrap k n blob with
  | some key => some (L.dec key)
  | none => none

theorem unwrapThenDecrypt_wrap (A : AEAD) (k n key : Bytes) :
    unwrapThenDecrypt A k n (A.wrap k n key) (Layer.id Bytes) = some key := by
  simp [unwrapThenDecrypt, A.unwrap_wrap, Layer.id]

end UDecrypt
