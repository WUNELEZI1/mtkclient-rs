# Third-Party Notices — MTK Payload Resources

This file records the provenance and licensing of the precompiled MTK payload
blobs embedded under `src/exploit/heapbait/blobs/`. The project source is
**GPL-3.0-or-later** (`LICENSE`); several embedded resources carry a different
license. Attribution is retained verbatim from the upstream notice.

> **Compliance warning**: AGPL-3.0 and GPL-3.0 are **one-way incompatible**.
> Embedding AGPL-licensed binaries in a GPL-3.0 project is acceptable for
> private/study use, but **commercial or closed-source distribution requires a
> legal assessment**. This notice does not resolve that question — it makes
> the provenance explicit so the user can decide. No provenance is hidden.

## Binary source

- Upstream project: `shomykohai/mtk-payloads` — https://github.com/shomykohai/mtk-payloads
- Archive as distributed: `penumbra-main/core/payloads` (copied unchanged).
- The archive does **not** identify an exact source/build revision. Notices below
  retain the attribution observed in the upstream tree.
- Same seven files are embedded in GeekFlashCore (AGPL-3.0), cross-checked by
  SHA-256 in `docs/GFT_INTELLIGENCE.md`. Three pre-existing blobs matched
  byte-for-byte; four were imported on 2026-12-04 from that same report pack.

## Per-blob licensing

| Blob | SHA-256 (first 12) | SPDX | Copyright |
|---|---|---|---|
| `brom_defuse.bin` | `c419a9937683` | AGPL-3.0-or-later | Copyright (c) 2025-2026 Shomy |
| `extloader_v5.bin` | `c49ef0646738` | AGPL-3.0-or-later | Copyright (c) 2025-2026 Shomy |
| `extloader_v6.bin` | `ab2c6477ef64` | AGPL-3.0-or-later | Copyright (c) 2025-2026 Shomy |
| `da_x.bin` | `c72121d2a6eb` | AGPL-3.0-or-later | Copyright (c) 2025-2026 Shomy |
| `da_xml.bin` | `38c1a93c1b10` | AGPL-3.0-or-later | Copyright (c) 2025-2026 Shomy |
| `hakujoudai.bin` | `53a43dd2143e` | AGPL-3.0-or-later | Copyright (c) 2026 Shomy, R0rt1z2 |
| `sla_xml.bin` | `35690b4ad0d9` | AGPL-3.0-or-later | Copyright (c) 2025-2026 Shomy |

Full AGPL-3.0 text: `licenses/PAYLOADS-AGPL-3.0.txt`.

## Technique attribution (from upstream notice)

- Original exploit discovery: Chimera Tool team; wrapped as `PENUMBRAV6P` by
  penumbra (Shomy, AGPL-3.0).
- Linecode: credits Chimera Tool team (original discovery), R0rt1z2/kamakiri
  (`mt8516-cupcake`, implementation details studied), and chaosmaster (k4y0z) /
  xyzz (MIT License) for the original work.
- SoC MMIO metadata (uart0, newer-SoC watchdog groups): `shomykohai/acon`,
  Copyright (c) Shomy, AGPL-3.0-or-later.

## Algorithm implementations in this repo

The host-side algorithm code (`src/exploit/analysis/`, `heapbait/ext.rs`,
`da/xml/heapbait.rs`) is **independently rewritten from public principles** — no
source text from AGPL projects is copied. Only the precompiled blobs above are
retained as binary resources. See module headers in those files for details.

## Verification

`src/exploit/heapbait/blobs/mod.rs` records the exact size and SHA-256 of every
blob and verifies them at runtime before any exploit plan is built
(`orchestrate()` hard-aborts on mismatch). This guarantees the shipped files
are the attributed upstream binaries and have not been tampered with.
