/-
  ext4 extent maps and directory entries.

  `extLookup` is the mathematical core of the read path: a logical block is
  mapped to a physical block by the first extent containing it, or reported
  as a hole.  `dirInsert` / `dirRemove` / `dirLookup` model dirent handling.
-/

import UDecrypt.Basic

namespace UDecrypt

structure Extent where
  lblk : Nat
  pblk : Nat
  len : Nat
  /-- ext4 `ee_len` high bit: an unwritten extent reads back as zeros. -/
  unwritten : Bool := false
deriving DecidableEq, Repr

/-- Decidable membership test for an initialized extent. -/
def Extent.containsB (e : Extent) (l : Nat) : Bool :=
  !e.unwritten && decide (e.lblk ≤ l ∧ l < e.lblk + e.len)

/-- The extent predicate as a proposition (unwritten extents are holes). -/
def Extent.contains (e : Extent) (l : Nat) : Prop :=
  e.unwritten = false ∧ e.lblk ≤ l ∧ l < e.lblk + e.len

theorem Extent.containsB_iff (e : Extent) (l : Nat) :
    e.containsB l = true ↔ e.contains l := by
  unfold Extent.containsB Extent.contains
  cases e.unwritten <;> simp

/-- Logical-to-physical mapping as performed by the extent tree reader. -/
def extLookup (es : List Extent) (l : Nat) : Option Nat :=
  match es.find? (fun e => e.containsB l) with
  | some e => some (e.pblk + (l - e.lblk))
  | none => none

/-- A logical block outside every extent is a hole (`none`). -/
theorem extLookup_hole {es : List Extent} {l : Nat}
    (h : ∀ e ∈ es, e.containsB l = false) : extLookup es l = none := by
  have hfind : List.find? (fun e => e.containsB l) es = none := by
    rw [List.find?_eq_none]
    intro e he
    rw [h e he]
    simp
  unfold extLookup
  rw [hfind]

/-- A successful lookup yields a physical block inside the matched extent. -/
theorem extLookup_some_witness {es : List Extent} {l p : Nat}
    (h : extLookup es l = some p) :
    ∃ e ∈ es, e.containsB l = true ∧ p = e.pblk + (l - e.lblk) := by
  unfold extLookup at h
  split at h
  · next e he =>
      refine ⟨e, List.mem_of_find?_eq_some he,
        List.find?_some (p := fun (x : Extent) => x.containsB l) he, ?_⟩
      injection h with hp
      exact hp.symm
  · simp at h

/-- A successful lookup maps into the physical range of the matched extent. -/
theorem extLookup_in_range {es : List Extent} {l p : Nat}
    (h : extLookup es l = some p) :
    ∃ e ∈ es, e.pblk ≤ p ∧ p < e.pblk + e.len := by
  obtain ⟨e, he, hc, hp⟩ := extLookup_some_witness h
  have hcont : e.contains l := (Extent.containsB_iff e l).mp hc
  rcases hcont with ⟨_, h1, h2⟩
  subst hp
  refine ⟨e, he, ?_, ?_⟩ <;> omega

/-- Sorted, non-overlapping extents satisfy the disjointness premise. -/
theorem extents_separated_disjoint {es : List Extent} {l : Nat}
    (hsep : ∀ a ∈ es, ∀ b ∈ es, a ≠ b →
      a.lblk + a.len ≤ b.lblk ∨ b.lblk + b.len ≤ a.lblk) :
    ∀ a ∈ es, ∀ b ∈ es, a.contains l → b.contains l → a = b := by
  intro a ha b hb hca hcb
  by_cases hab : a = b
  · exact hab
  · have hs := hsep a ha b hb hab
    rcases hca with ⟨_, hca⟩
    rcases hcb with ⟨_, hcb⟩
    rcases hs with hs | hs <;> omega

/-- If no two distinct extents contain the same logical block, the mapping is
    unique.  (Sorted, non-overlapping extents satisfy this invariant.) -/
theorem extLookup_unique {es : List Extent} {l p q : Nat}
    (hdisj : ∀ a ∈ es, ∀ b ∈ es, a.contains l → b.contains l → a = b)
    (hp : extLookup es l = some p) (hq : extLookup es l = some q) : p = q := by
  obtain ⟨e, he, hce, hpe⟩ := extLookup_some_witness hp
  obtain ⟨f, hf, hcf, hqf⟩ := extLookup_some_witness hq
  have hce' : e.contains l := (Extent.containsB_iff e l).mp hce
  have hcf' : f.contains l := (Extent.containsB_iff f l).mp hcf
  have hef : e = f := hdisj e he f hf hce' hcf'
  subst hef
  omega

/-- Extent-tree invariant directly gives a unique logical-to-physical map. -/
theorem extLookup_unique_of_separated {es : List Extent} {l p q : Nat}
    (hsep : ∀ a ∈ es, ∀ b ∈ es, a ≠ b →
      a.lblk + a.len ≤ b.lblk ∨ b.lblk + b.len ≤ a.lblk)
    (hp : extLookup es l = some p) (hq : extLookup es l = some q) : p = q :=
  extLookup_unique (extents_separated_disjoint hsep) hp hq

/-- A directory entry: inode number plus (decrypted) name bytes. -/
structure DirEnt where
  ino : Nat
  name : Bytes
deriving DecidableEq, Repr

/-- Prepend a dirent (a directory block insertion, order-insensitive model). -/
def dirInsert (e : DirEnt) (es : List DirEnt) : List DirEnt := e :: es

/-- Remove the first structurally-equal dirent. -/
def dirRemove (e : DirEnt) : List DirEnt → List DirEnt
  | [] => []
  | x :: xs => if x = e then xs else x :: dirRemove e xs

/-- Look up an inode number by name. -/
def dirLookup (name : Bytes) : List DirEnt → Option Nat
  | [] => none
  | x :: xs => if x.name = name then some x.ino else dirLookup name xs

@[simp] theorem dirRemove_insert (e : DirEnt) (es : List DirEnt) :
    dirRemove e (dirInsert e es) = es := by
  simp [dirInsert, dirRemove]

@[simp] theorem dirLookup_insert (e : DirEnt) (es : List DirEnt) :
    dirLookup e.name (dirInsert e es) = some e.ino := by
  simp [dirInsert, dirLookup]

/-- Removing an entry cannot introduce a name that was not already present. -/
theorem dirLookup_remove_other {e x : DirEnt} {es : List DirEnt}
    (h : x.name ≠ e.name) :
    dirLookup x.name (dirRemove e es) = dirLookup x.name es := by
  induction es with
  | nil => rfl
  | cons y ys ih =>
      by_cases hy : y = e
      · subst hy
        have h' : y.name ≠ x.name := fun hh => h hh.symm
        simp [dirRemove, dirLookup, h']
      · by_cases hyx : y.name = x.name
        · simp [dirRemove, hy, dirLookup, hyx]
        · simp [dirRemove, hy, dirLookup, hyx, ih]

end UDecrypt
