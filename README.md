# MTKClient-RS

[![CI](https://github.com/WUNELEZI1/mtkclient-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/WUNELEZI1/mtkclient-rs/actions/workflows/ci.yml)
[![Release](https://github.com/WUNELEZI1/mtkclient-rs/actions/workflows/release.yml/badge.svg)](https://github.com/WUNELEZI1/mtkclient-rs/actions/workflows/release.yml)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-nightly-orange.svg)](rust-toolchain.toml)

> A low-level flashing and device-communication toolkit for MediaTek (MTK) chips, written in Rust.
> Pure native build, single executable, zero runtime dependencies.

**Language / Язык / 语言:** [English](README.md) · [Русский](README_RU.md) · [中文](README_ZH.md)

---

## Overview

**MTKClient-RS** is a native Rust tool for low-level operations on MediaTek devices. It reads, writes, and erases partitions, unlocks the Preloader/Bootloader, browses dynamic partitions, and extracts the Preloader — all from a single self-contained executable. No Python, .NET, Visual C++ runtime, or libusb DLL is required.

The tool talks to the device's BROM or Preloader mode over USB (WinUSB). It reuses the DA (Download Agent) session across commands and supports resume-from-breakpoint, which dramatically cuts the time needed for large partition reads and writes.

> Built for device owners: learning, research, repair, and backup. See [Safety & Legal](#safety--legal-notice).

## Features

- **Partition read / write / erase** — `r` / `w` / `e` on any partition.
- **GPT management** — `printgpt` prints the full GPT and generates `scatter.txt`; `r gpt` dumps raw GPT data.
- **Bootloader unlock** — `zyb seccfg unlock/lock` toggles the bootloader via the seccfg partition's HACC hardware encryption (V3/V4); `zyb oem unlock/lock` and `frp` handle FRP/OEM state.
- **AVB / vbmeta** — `zyb vbmeta` patches vbmeta to disable or enable AVB verification.
- **Reboot routing** — `reboot` supports `system / fastboot / recovery / fastbootd / meta`, with `--via` (para/misc/da/xml/preloader).
- **Interactive filesystem** — `fs_shell` browses the ext4 filesystem inside `super` directly on the device (`ls` / `cd` / `cat` / `cp` / `tree` / `info`) without pulling images locally first.
- **Preloader extraction** — `dumppreloader` sends a payload through the BROM exploit to dump the Preloader.
- **Memory read / write** — `peek` / `poke` access eMMC memory directly.
- **Session reuse & resume** — the DA session persists across commands (`.state`); an interrupted large transfer (`Ctrl+C`) resumes from its breakpoint.
- **Automatic driver install** — on first run, `wdi-rs` generates, signs, and installs the WinUSB driver; no Zadig needed.
- **Dynamic chip loading** — chip/payload mapping is resolved at runtime from `data/sdata.json`; no hardcoded models.
- **Deterministic plan optimizer** — the R9-M0 planner uses a risk-averse MDP with a machine-checked Lean model in [`formal/`](formal/README.md).
- **Optional support bundle (off by default)** — `telemetry on` captures redacted command outcomes and seals them locally with ECIES; `telemetry bundle` writes a local file to attach to an email to `wunelezi114514@gmail.com`. There is no server, GitHub upload, or automatic network I/O; see [SECURITY.md](SECURITY.md#optional-telemetry-privacy-model).

## Architecture

```mermaid
flowchart LR
    CLI[cmd / CLI] --> Exec[exec: Planner + Executor]
    Exec --> Ops[ops: capability-driven operations]
    Exec --> Core[core: Plan / Capability / Device]
    Ops --> Session[session: Real / Sim]
    Session --> Engine[da::engine: BROM / DA state machine]
    Engine --> Transport[transport: WinUSB / Serial / Virtual]
    Ops --> Fs[fs: ext4 / f2fs]
    Ops --> Sec[security: seccfg / AVB]
    CLI --> I18n[i18n: 6 languages]
```

Dependency direction: `core ← transport ← da ← exec/ops ← cmd`. Every operation can be exercised offline through the same executor with `--sim`.

### Offline device emulation (`mtkvdev-rs`)

The device side of the protocol lives in the in-repo `mtkvdev/` workspace crate (BROM / Preloader / XFlash / DA state machine, device profiles, storage model, chaos/fault injection). It is an **optional** dependency: the `vdev` feature (default on) compiles it for `--sim` and the device-flow tests; `--no-default-features` builds a binary with no emulator code at all. Extra emulator capabilities are opt-in: `--features vdev-usbip` (USB/IP server) and `--features vdev-gpu` (wgpu compute kernels). During `cargo test` the workspace builds the emulator crate (`mtkvdev`) and runs its state-machine, golden-transcript and OS-device tests as well.

`mtkvdev` can also run against real operating-system devices:

- `mtkvdev serial --profile v5-clean [--link /dev/ttyACM99]` creates a POSIX pty (a real tty, usable by the `serialport` crate) backed by the virtual device;
- `mtkvdev usbip --profile v5-clean --listen 0.0.0.0:3240` exposes a real USB device (VID 0x0E8D / PID 0x0003) over USB/IP; attach it with the kernel `vhci-hcd` driver (`usbip attach -r <host> -b 1-1`) and `nusb` enumerates it like a phone.
- `mtkvdev serve --profile v5-clean --listen 127.0.0.1:5555` serves the raw byte stream over TCP/stdio.

The crate also ships golden byte-stream fixtures pinning the device protocol and CPU block-CRC kernels (GPU path behind `vdev-gpu`).


The filesystem and container layer — ext4 / f2fs / erofs readers and writers, Android sparse, GPT, vendor_boot, OTA payload, super/LP metadata, boot ramdisk/CPIO,
compression codecs, ext4 empty-image formatting, the offline fscrypt stack, AES/HKDF/SHA/X25519,
the OS CSPRNG, and MTK partition/binary parsers (proinfo, seccfg, LK, preloader, DA) — is provided by the companion project
**[fs_toolkit-rs](https://github.com/WUNELEZI1/fs_toolkit-rs)** (zero third-party dependencies, MIT). It is pinned to a commit in `Cargo.toml`;
the first build fetches it, later builds reuse Cargo's cache.

## Supported chips

| Chip | Platform | Status |
|------|----------|--------|
| MT6768 | Helio G85 / G88 | ✅ Supported |
| MT6769 | Helio G85 / G88 series | ✅ Supported |
| MT6771 | Helio P60 / P70 | ✅ Supported |
| MT8183 / MT8385 / MT8666 | Helio P60/P70/G80 series | ✅ Supported |

More chips are covered by the dynamic table in `sdata.json` (currently 6 MediaTek chips). The authoritative list is the `support_chip` field in `data/sdata.json`.

## Download & installation

1. Download the latest archive from [Releases](../../releases) and extract it anywhere.
2. Power off the device, hold **Volume Up + Volume Down** and plug in USB to enter **BROM mode** (or press nothing for Preloader mode).
3. Open a terminal **as Administrator** (PowerShell recommended).
4. On first run the WinUSB driver is installed automatically; if that fails, use `drivers/installer_x64.exe` to install it manually.

## Quick start

```powershell
# Print the partition table (also generates scatter.txt)
.\mtkclient-rs.exe printgpt

# Read boot_a to a local image
.\mtkclient-rs.exe r boot_a boot_a.img

# Write boot_a back
.\mtkclient-rs.exe w boot_a boot_a.img

# Erase lk_b
.\mtkclient-rs.exe e lk_b

# Reboot to fastboot
.\mtkclient-rs.exe reboot fastboot

# Unlock the bootloader (seccfg HACC)
.\mtkclient-rs.exe zyb seccfg unlock

# Browse the filesystem inside super
.\mtkclient-rs.exe fs_shell
```

## Command reference

| Command | Description |
|---------|-------------|
| `r <part> [out]` | Read a partition to a local image |
| `w <part> <in>` | Write a local image to a partition |
| `e <part>` | Erase a partition |
| `printgpt` | Print the GPT and generate `scatter.txt` |
| `r gpt` | Dump raw GPT data (MBR + header + entries) |
| `reboot [mode] --via <method>` | Reboot (system/fastboot/recovery/fastbootd/meta) |
| `zyb seccfg unlock/lock` | Unlock/lock the bootloader via HACC |
| `zyb oem unlock/lock` / `frp` | FRP/OEM unlock and re-lock |
| `zyb vbmeta` | Patch vbmeta to disable/enable AVB |
| `zyb erase_data` / `wipe_data` | Erase userdata etc. (factory reset) |
| `zyb get_build_prop` | Read `build.prop` straight from a device partition |
| `slot show/a/b` | Show / switch the A/B slot |
| `multi` | Run several commands in one DA session |
| `adb` | Enable ADB debugging in DA mode |
| `fs_shell` | Interactive ext4 browser inside `super` |
| `dumppreloader` | Extract the Preloader via the BROM exploit |
| `peek` / `poke` | Read / write eMMC memory |
| `r boot1/boot2/rpmb` | Read special partitions |
| `r/w system/vendor/product/system_ext` | Read/write dynamic partitions inside `super` (auto slot match) |

Common options: `--mode brom|preloader|auto` selects the connection mode; `--da_x_speed <n>` sets the DA speed level; `--data-dir <path>` overrides the data directory.

## Library embedding

`mtkclient-rs` is a Rust library crate (`mtkclient_rs`) as well as a CLI binary.
External toolboxes can link it directly instead of spawning processes:

```rust
let manifest = mtkclient_rs::capabilities_manifest();
let envelope = mtkclient_rs::Envelope::ok("toolbox")
    .data("manifest_bytes", mtkclient_rs::Json::n(manifest.len()))
    .render_json();
let exit_code = mtkclient_rs::output::exit::classify_error("Unknown command: foo").exit;
```

Stable entry points: `capabilities_manifest`, `output::{Envelope, Json, OutputFormat, emit}`,
`output::exit::{FailureInfo, ToolError, classify, classify_dyn}` and (with the
default `vdev` feature) `emulator` (`mtkvdev`). The CLI `main.rs` is a thin
wrapper over `startup::run`, and the startup pipeline is split into
`bootstrap → config → dispatch → device` stages.

## Toolbox / scripting integration

External tools (GUI wrappers, batch runners, MCP servers) can drive the CLI without screen-scraping:

- **Discovery**: `mtkclient-rs --capabilities` (or `capabilities --json`) prints a single JSON manifest with the binary version, every command (group/risk/aliases/offline/json/json_shape), global flags, env vars, config keys, error codes and exit codes.
- **Machine output**: `--json` (a global shorthand for `--format json`, accepted before or after the command, or `MTK_JSON=1`) makes stdout carry exactly one strict-JSON result; progress, warnings and diagnostics go to stderr. Commands without native structured output are wrapped as `{"command":"…","status":"ok","data":{"output":"<captured text>"}}` (`json_shape: "wrapped"` in the manifest), so the contract holds for every command, including device and simulation runs.
- **Errors**: failed envelopes include `error_info: {code, exit_code, retryable, hint}`. Process exit codes: `0` ok, `1` generic/io, `2` usage, `3` not found, `4` permission, `5` timeout, `6` conflict, `7` unsupported, `8` cancelled, `9` device, `10` security.
- **Non-interactive runs**: pass `--non-interactive` together with `--yes` for writes; `--non-interactive` alone never reads stdin.
- **Serve authorization**: without `--yes` at server start, any command whose registry risk is `careful` or `danger` is refused with `{"authorization_required":true,"nonce":"…","expires_in":60}`. The client re-sends the identical request with `"grant":"<nonce>"`; the nonce is one-time and bound to the exact command plus arguments. Starting `serve` with `--yes` grants blanket consent for pre-approved automation.
- **Defaults / profiles**: `--config <file>` (or `MTK_CONFIG`) loads a TOML-subset profile (`format`, `quiet`, `threads`, `language`, `yes`, `non_interactive`, `no_color`, ...); explicit CLI flags win over the profile. `--print-config` dumps the effective configuration.
- **Clean logs**: `--no-color` / `MTK_NO_COLOR=1` / `NO_COLOR=1` disable ANSI even on a TTY.

Example profile:

```toml
[defaults]
format = "json"
quiet = true
threads = 4
```

## Toolbox server, diagnostics & incremental tooling

Beyond one-shot commands, the binary ships offline tooling for automation and recovery:

- **`serve` (JSON-RPC / MCP)** — long-lived stdin/stdout server. One JSON request per line (`{"id":1,"command":"doctor","args":["--format","json"]}`); supports JSON-RPC 2.0 including batches (`method:"command"`, `capabilities`, `ping`, `shutdown`) and MCP (`initialize`, `tools/list`, `tools/call`). Requests never consume stdin for interactive prompts. On a real device the server runs on the already-connected DA session (handshake/DA upload once per process, stdout captured on Unix via `dup2` and on Windows via `SetStdHandle`). With `--sim <spec>` requests share one persistent flash-state file.
- **`twin plan|apply`** — digital-twin preview: streaming block diff (bounded memory, parallel across partitions) of a base device dump against a firmware directory, emitting changed byte spans, estimated write time, disk-space/risk classification (`safe`/`high`/`irreversible`) and atomic incremental apply verified byte-for-byte.
- **`snapshot create|verify|restore|info`** — streaming delta backup bundles (`manifest.mtk` + `manifest.json` + `data.bin`): create from an image (optionally against a base image), verify every chunk and the reconstructed image with SHA-256, restore/rollback atomically offline.
- **`devdb record|list|import|path`** — local JSONL device fingerprint catalog (hw_code/hw_sub/chip + preloader/DA SHA-256) with offline merge of community catalogs.
- **`diagpack --out <dir|bundle.tar>`** — reproducible support bundle: capability manifest, effective config, optional trace JSONL, hashes and reproduction commands. Write to a directory or a single `.tar`.
- **`--progress json`** — machine-readable NDJSON progress events on stderr (`start`/`progress`/`done` with position/total/percent/speed) alongside the classic ANSI bar (`text`) or silence (`none`).

### Delta writes, trace diagnosis, remote relay and benchmarks

- **Online incremental write**: `twin plan --base <dir> --new <dir> --only <part.img> --block-size 512 --spans-out spans.json` emits the exact changed block ranges; `w <part> <image> --spans spans.json` writes only those spans (512-byte aligned, authorized and read-back verified).
- **Failure fingerprints**: `doctor --trace <trace.jsonl>` (text or `--json`) extracts the first error/warning, normalizes paths/numbers into a stable 8-hex signature, pins the stage and returns an actionable hint (`trace_diagnosis` in JSON).
- **Remote TCP relay**: `remote serve --listen 127.0.0.1:3241 --out received.bin` and `remote send --peer <host:port> --file <path>` transfer over `TcpLink` using the CRC-protected `MTR5` frames, cumulative ACKs, duplicate suppression and token-based reconnect (`remote selftest` covers fault injection offline).
- **Multi-device USB/IP**: `mtkvdev usbip --profile v5-clean --profile v5-sla --listen 0.0.0.0:3240` exports several distinct virtual MTK USB devices (`1-1`, `1-2`, ...) for concurrent `usbip attach` sessions.
- **Performance harness**: `cargo test --release --test bench -- --ignored --nocapture` measures streaming twin diff, strict JSON parsing and CRC32 throughput.

### Protocol conformance

The wire constants and connection flow are pinned by a conformance test against
[mtkclient](https://github.com/bkerler/mtkclient) upstream (`Library/mtk_preloader.py`,
`Library/DA/xflash/xflash_param.py`): BROM handshake `A0 0A 50 05`, `GET_HW_CODE=0xFD`,
`GET_TARGET_CONFIG=0xD8`, `SEND_DA=0xD7`, `JUMP_DA=0xD5`, `GET_ME_ID=0xE1`, `GET_SOC_ID=0xE7`,
XFlash magic `0xFEEEEEEF`, `FORMAT/WRITE_DATA/READ_DATA/BOOT_TO/DEVICE_CTRL`, `GET_EMMC_INFO=0x040001`,
`GET_DA_VERSION=0x040005` (corrected from the non-standard `0x010106`), `CUSTOM_ACK=0x0F0000`,
`CUSTOM_SET_STORAGE=0x0F0005`, `CC_OPTIONAL_DOWNLOAD_ACT=0x080005`. Field
endianness (big-endian BROM HW-code/target-config, little-endian XFlash headers)
was cross-checked against mtkclient upstream and the GeekFlashCore/GeekFlashTool
protocol notes. The test lives in `src/transport/wire.rs` and runs on every `cargo test`.

## Data directory layout

Runtime resources under `data/` (payload, DA, chip map) must sit next to the executable:

```text
mtkclient-rs.exe
data/
├── generic/
│   └── payload_xxx.bin        # generic payload
├── {chip}/                    # per-chip payload, e.g. mt6768/mt6768_payload.bin
│   └── mtxxx.bin
├── MTK_DA_V5.bin              # DA download agent (core component, do not delete)
└── sdata.json                 # dynamic chip map (support_chip / payloads)
```

> `data/` is live runtime configuration and is not tracked in the source repo. Place it yourself when deploying or switching `--release` builds.

## Building from source

```bash
# Requires the Rust nightly toolchain (see rust-toolchain.toml)
git clone https://github.com/WUNELEZI1/mtkclient-rs.git
cd mtkclient-rs
cargo build --release

# Output: target/release/mtkclient-rs.exe
# Put the data/ directory next to the executable
```

API docs: `cargo doc --no-deps --open` (output in `target/doc/mtkclient_rs/`).

## Release verification

Every tagged release ships with:

- `SHA256SUMS.txt` — SHA-256 of all artifacts;
- `sbom.cdx.json` — CycloneDX 1.5 SBOM;
- an Authenticode-signed `mtkclient-rs.exe` when a signing certificate is configured.

Verify with `sha256sum -c SHA256SUMS.txt`. See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Safety & legal notice

- Intended **only for device owners** — learning, research, repair, and backup.
- Write, erase, and unlock operations are **irreversible**. Back up important data and verify images before acting.
- **Never disconnect USB** during an operation.
- Comply with the laws of your country/region. Do not use this tool on any device you are not authorized to modify.

## License

[GPL-3.0-or-later](LICENSE) · Original authors: sky & cfk99
