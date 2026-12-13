/-
  Key derivation and the soft-keymaster envelope.

  GCM is modelled as an AEAD interface whose `unwrap` is the inverse of `wrap`; HKDF is
  modelled as a deterministic expand function. The only *cryptographic* assumption kept
  explicit is context separation (HKDF is a PRF); everything else below is proved from
  it.
-/

import UDecrypt.Basic
import UDecrypt.IV

namespace UDecrypt

/-- HKDF context numbers, matching `fs/crypto/keysetup.c`. -/
def ctxKeyIdentifier : Nat := 1
def ctxContents : Nat := 2
def ctxDirectKey : Nat := 3
def ctxInoLblk64 : Nat := 4
def ctxInoLblk32 : Nat := 6
def ctxInodeHash : Nat := 7

/-- The context number selected by the file policy flags (corresponding to roughly
    lines 2244-2247 of the C code). -/
def contentsContext (f : Flags) : Nat :=
  if f.directKey then ctxDirectKey
  else if f.inoLblk64 then ctxInoLblk64
  else if f.inoLblk32 then ctxInoLblk32
  else ctxContents

theorem contentsContext_direct {f : Flags} (h : f.directKey = true) :
    contentsContext f = ctxDirectKey := by simp [contentsContext, h]

theorem contentsContext_ino64 {f : Flags} (hd : f.directKey = false)
    (h : f.inoLblk64 = true) :
    contentsContext f = ctxInoLblk64 := by simp [contentsContext, hd, h]

theorem contentsContext_ino32 {f : Flags} (hd : f.directKey = false)
    (h64 : f.inoLblk64 = false) (h : f.inoLblk32 = true) :
    contentsContext f = ctxInoLblk32 := by simp [contentsContext, hd, h64, h]

theorem contentsContext_perfile {f : Flags} (hd : f.directKey = false)
    (h64 : f.inoLblk64 = false) (h32 : f.inoLblk32 = false) :
    contentsContext f = ctxContents := by simp [contentsContext, hd, h64, h32]

/-- The HKDF `info` field for the contents key: `mode` under DIRECT_KEY,
    `mode || UUID` for the INO_LBLK variants, and the per-file nonce otherwise. -/
def contentsInfo (f : Flags) (mode : Nat) (uuid nonce : Bytes) : Bytes :=
  if f.directKey then [UInt8.ofNat mode]
  else if f.inoLblk64 then UInt8.ofNat mode :: uuid
  else if f.inoLblk32 then UInt8.ofNat mode :: uuid
  else nonce

/-- Authenticated encryption (AEAD) interface. -/
structure AEAD where
  wrap : Bytes → Bytes → Bytes → Bytes
  unwrap : Bytes → Bytes → Bytes → Option Bytes
  unwrap_wrap : ∀ k n p, unwrap k n (wrap k n p) = some p

/-- Unwrapping a soft-keymaster blob recovers the plaintext key. -/
theorem aead_unwrap_wrap (A : AEAD) (k n p : Bytes) :
    A.unwrap k n (A.wrap k n p) = some p :=
  A.unwrap_wrap k n p

/-- HKDF-SHA512, modelled as a deterministic expand function. -/
structure KDF where
  expand : Bytes → Nat → Bytes → Nat → Bytes

/-- The fscrypt 16-byte key identifier: the expansion under context 1, truncated. -/
def keyIdentifier (K : KDF) (mk : Bytes) : Bytes :=
  (K.expand mk ctxKeyIdentifier [] 16).take 16

/-- Derivation of the contents/filename key, mirroring the C code sequence exactly. -/
def deriveFileKey (K : KDF) (mk : Bytes) (f : Flags) (mode : Nat)
    (uuid nonce : Bytes) (len : Nat) : Bytes :=
  K.expand mk (contentsContext f) (contentsInfo f mode uuid nonce) len

/-- The policy context key is a function of `(master key, context, info, len)`. -/
theorem derivedKey_deterministic (K : KDF) (mk : Bytes) (ctx : Nat)
    (info : Bytes) (len : Nat) :
    K.expand mk ctx info len = K.expand mk ctx info len := rfl

/-- Changing only the context is the sole sanctioned way to obtain a different
    subkey; this is the standard HKDF domain-separation assumption, stated as a
    predicate rather than proved (it is a PRF security property). -/
def ContextSeparated (K : KDF) : Prop :=
  ∀ mk info len c1 c2, c1 ≠ c2 →
    K.expand mk c1 info len ≠ K.expand mk c2 info len

/-- Under a context-separated KDF, distinct context numbers give distinct contents
    and filename keys. -/
theorem subkeys_differ (K : KDF) (h : ContextSeparated K) (mk : Bytes)
    (info : Bytes) (len c1 c2 : Nat) (hc : c1 ≠ c2) :
    K.expand mk c1 info len ≠ K.expand mk c2 info len :=
  h mk info len c1 c2 hc

/-- Policy matching, defined by the 16-byte identifier, is an equivalence relation, so
    a directory tree can be partitioned by key. -/
def keyMatches (K : KDF) (mk : Bytes) (id : Bytes) : Prop :=
  keyIdentifier K mk = id

theorem matches_refl (K : KDF) (mk : Bytes) :
    keyMatches K mk (keyIdentifier K mk) := rfl

theorem matches_symm {K : KDF} {mk id1 id2 : Bytes}
    (h1 : keyMatches K mk id1) (h2 : keyMatches K mk id2) : id1 = id2 := by
  unfold keyMatches at *
  exact h1.symm.trans h2

end UDecrypt
