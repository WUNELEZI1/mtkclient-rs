/-
  Algebraic foundations used throughout the udecrypt formal model.

  We model an `n`-byte disk block as a function `Fin n → UInt8` and work with
  pointwise XOR. The lemmas below are the algebraic core of every cipher mode that
  follows (tweak cancellation in XTS, stream ciphers, CBC chaining).
-/

namespace UDecrypt

abbrev Byte := UInt8
abbrev Bytes := List Byte
abbrev Block (n : Nat) := Fin n → UInt8

/-- Pointwise XOR of fixed-length blocks. -/
def bxor {n : Nat} (a b : Block n) : Block n := fun i => a i ^^^ b i

@[simp] theorem bxor_apply {n : Nat} (a b : Block n) (i : Fin n) :
    bxor a b i = a i ^^^ b i := rfl

/-- The all-zero block. -/
def zeroBlock (n : Nat) : Block n := fun _ => 0

@[simp] theorem zeroBlock_apply (n : Nat) (i : Fin n) : zeroBlock n i = 0 := rfl

theorem bxor_comm {n : Nat} (a b : Block n) : bxor a b = bxor b a := by
  funext i
  simp [bxor, UInt8.xor_comm]

theorem bxor_assoc {n : Nat} (a b c : Block n) :
    bxor (bxor a b) c = bxor a (bxor b c) := by
  funext i
  simp [bxor, UInt8.xor_assoc]

@[simp] theorem bxor_self {n : Nat} (a : Block n) : bxor a a = zeroBlock n := by
  funext i
  simp [bxor, zeroBlock]

@[simp] theorem bxor_zero_right {n : Nat} (a : Block n)
    : bxor a (zeroBlock n) = a := by
  funext i
  simp [bxor, zeroBlock]

@[simp] theorem bxor_zero_left {n : Nat} (a : Block n)
    : bxor (zeroBlock n) a = a := by
  funext i
  simp [bxor, zeroBlock]

/-- The key cancellation identity behind XTS and stream decryption. -/
theorem bxor_cancel {n : Nat} (a t : Block n) : bxor (bxor a t) t = a := by
  rw [bxor_assoc, bxor_self, bxor_zero_right]

/-- XOR with a mask is an involution (pointwise form). -/
theorem bxor_involutive {n : Nat} (t : Block n) (a : Block n) :
    bxor (bxor a t) t = a := bxor_cancel a t

/-- Combining two successive XOR masks into a single mask. -/
theorem bxor_comm_cancel {n : Nat} (a t u : Block n) :
    bxor (bxor a t) u = bxor a (bxor t u) := bxor_assoc a t u

/-- Little-endian 16-bit encoder, used for length-prefixed byte records. -/
def u16le (n : Nat) : Bytes :=
  [UInt8.ofNat (n % 256), UInt8.ofNat ((n / 256) % 256)]

/-- The byte length of a block type. -/
abbrev blockBytes (n : Nat) : Nat := n

/-- Read a little-endian 16-bit integer from the first two bytes. -/
def readU16le : Bytes → Nat
  | x :: y :: _ => x.toNat + 256 * y.toNat
  | _ => 0

/-- Length-prefixed encoding of a byte string. -/
def encodeBytes (b : Bytes) : Bytes := u16le b.length ++ b

/-- Decode a length-prefixed byte string. -/
def decodeBytes (b : Bytes) : Option Bytes :=
  match b with
  | _ :: _ :: rest =>
      let n := readU16le b
      if n ≤ rest.length then some (rest.take n) else none
  | _ => none

/-- For strings shorter than 65536 bytes, `decodeBytes` is an inverse of `encodeBytes`. -/
theorem decodeBytes_encodeBytes (b : Bytes) (h : b.length < 65536) :
    decodeBytes (encodeBytes b) = some b := by
  unfold decodeBytes encodeBytes u16le readU16le
  have hlen : (b.length % 256 + 256 * ((b.length / 256) % 256)) = b.length := by
    omega
  simp [hlen]

end UDecrypt
