# UDecrypt: a Lean 4 model of the fscrypt / MTK userdata decryption flow

This package is the **property-level mathematical model** that accompanies `udecrypt.c` (the MTK userdata offline decryption tool),
formalized in Lean 4 and proved by machine checking. It proves **correctness of the mode constructions and of their layered composition**
(invertibility, IV injectivity, block mapping, directory operations, pipeline recovery), not a line-by-line
refinement of the C code, and it contains neither implementations of cryptographic primitives nor security reductions.

## Environment and build

Requires Lean 4 v4.36.0 (pinned by `lean-toolchain`), installable via elan:

```bash
curl https://elan.lean-lang.org/elan-init.sh -sSf | sh -s -- -y
export PATH=$HOME/.elan/bin:$PATH
cd lean
lake build          # no external dependencies; output goes to .lake/
```

Expected output: `Build completed successfully (16 jobs).`, with no warnings and no `sorry`.
There are 43 theorems in total; `#print axioms` reports only `propext`/`Quot.sound`/`Classical.choice`.

## Directory layout

| File | Content |
|---|---|
| `UDecrypt.lean` | Entry point, imports all modules below |
| `UDecrypt/Basic.lean` | Byte/block/list helpers, XOR group properties, invertible length-prefixed encoding |
| `UDecrypt/Cipher.lean` | XTS, CBC-ESSIV, stream ciphers, HBSH (Adiantum/HCTR2), CBC-CS3 (two blocks) |
| `UDecrypt/IV.lean` | `Flags` and IV construction for plain / DIRECT_KEY / INO_LBLK_64 / INO_LBLK_32 |
| `UDecrypt/KDF.lean` | AEAD software-key wrapping, HKDF context constants, key identifier, context-separation assumption |
| `UDecrypt/Ext4.lean` | extent lookup (including unwritten), directory entry lookup/insert/delete |
| `UDecrypt/Pipeline.lean` | Composition of the metadata and content layers, the whole decryption pipeline |

## Main theorems

- `bxor_cancel` and friends: XOR cancellation, the basis of invertibility for every mode.
- `xts_correct`: `xtsDec ∘ xtsEnc = id`.
- `cbc_correct`: CBC-ESSIV chaining is invertible.
- `streamXor_invol`: counter-mode keystream encryption is its own inverse.
- `hbsh_correct`: the HBSH structure shared by Adiantum / HCTR2 is invertible.
- `cts2_correct`: filename CBC-CS3 (two-full-block case) is invertible.
- `makeIV_plain_inj`, `makeIV_direct_inj`, `makeIV_ino64_inj`: IV injectivity under each flag.
- `makeIV_ino32_index_form`: the IV_INO_LBLK_32 index is `(hash(ino)+lblk) mod 2^32`
  (consistent with kernel v6.6); injectivity is **deliberately not claimed** — the mode adds the two fields modulo,
  so it is not injective to begin with, and inode separation comes from the per-inode key rather than the IV.
- `makeIV_direct_ino_irrel`: the DIRECT_KEY IV does not depend on the inode number.
- `unwrapThenDecrypt_wrap`: unwrapping the software key and then the identity layer recovers the key.
- `contentsContext_*`: correspondence of HKDF contexts 1/2/3/4/6 to the policy flags.
- `ContextSeparated` / `subkeys_differ`: context separation as an explicit PRF assumption.
- `extLookup_hole`, `extLookup_some_witness`, `extLookup_in_range`:
  holes, hits inside a physical range, boundaries.
- `extents_separated_disjoint`, `extLookup_unique_of_separated`: separated ranges ⇒ unique mapping.
- `dirRemove_insert`, `dirLookup_insert`, `dirLookup_remove_other`: consistency of directory operations.
- `cryptoPipeline_roundtrip`, `cryptoPipeline_dec_order`: encryption goes content→meta,
  decryption meta→content, and the whole is invertible.
- `Layer.comp_assoc`, `Layer.comp_correct`: associativity and generic correctness of layered composition,
  covering mixed content layers (stream/CBC/HBSH), not only XTS+XTS.
- `FilenamesAligned` / `aligned_filename_two_blocks`: the alignment discipline of filename CTS,
  spelling out the "two full blocks" premise of `cts2_correct`.

## Axiom check

Running `#print axioms` on the key theorems yields only `propext`, `Quot.sound`,
`Classical.choice` (needed by `omega`/decide). There is no `sorryAx`, and no custom axioms.

## Modeling boundaries

1. AES / XChaCha12 / NH / Poly1305 / POLYVAL / GHASH / SipHash are **interface parameters**
   carrying inverse laws; the proofs do not cover their implementation correctness.
2. AEAD `unwrap∘wrap` correctness and HKDF context separation are **explicit cryptographic assumptions**.
3. Not modeled: XTS K2 and the initial tweak, CBC-ESSIV salt derivation, trailing NUL truncation of filenames,
   CTS with arbitrary tail lengths, ext4 multi-level index extents / htree / journal replay / inline xattr,
   v1 key descriptors, ordering within directory blocks and link counts, invalid `Flags` combinations.
4. The model is therefore a **property-level correspondence** to the C implementation, not a claim of implementation-level equivalence.

## Correspondence with the implementation

The correspondence points between the model and `udecrypt.c` were checked item by item in the previous review round, mainly:
`xts_decrypt_unit`, `cbc_decrypt`, `adiantum_crypt`, `hctr2_*`, `w_content_iv`,
`fscrypt_iv_name`, `fctx_derive_fname_key`/`fctx_derive_contents_key`,
`ext_map_depth` (including unwritten), `dir_load`/`w_dir_*`, and the decryption order in `fdec_block`.
