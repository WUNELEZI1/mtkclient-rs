# Payload Provenance

The seven precompiled blobs under `src/exploit/heapbait/blobs/` are third-party
resources, not part of this project's source.

- Upstream: `shomykohai/mtk-payloads` (as distributed in `penumbra-main/core/payloads`).
- Licensing and per-blob attribution: see `NOTICE-THIRD-PARTY.md`.
- Integrity: every blob's SHA-256 is recorded in
  `src/exploit/heapbait/blobs/mod.rs` and checked by `verify_all()` before any
  orchestration plan is built, so a corrupted resource aborts instead of
  producing a silently wrong patch.
- The same seven files also ship in GeekFlashCore (AGPL-3.0); the three blobs
  present before the import matched byte-for-byte, which is what established the
  common upstream.
