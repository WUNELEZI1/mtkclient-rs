# mtkvdev-rs

Offline MediaTek virtual device: a software emulation of the device side of the
BROM / Preloader / XFlash protocol, used to exercise
[mtkclient-rs](https://github.com/WUNELEZI1/mtkclient-rs) without hardware.

This crate lives inside the mtkclient-rs repository as a workspace member and
is an optional dependency of the host binary (`vdev` feature). It can be built
and tested on its own, and it can present the virtual device to the operating
system as a real serial port or a real USB device.

## What is inside

- `src/vdev/` — byte-at-a-time BROM/XFlash state machine, device profiles
  (`v5-clean`, `v5-seccfg-v3`, `v5-sla`, `carbonara-hardened`,
  `cve-20069-vulnerable`, ...), sparse 4 KiB page storage, Chinese remainder
  aware GPT/seccfg/vbmeta synthetic images, chaos/fault injection.
- `src/emu/` — compute kernels that model firmware work: per-block CRC-32 on the
  host CPU (std threads) and an optional GPU path (`--features gpu`, wgpu
  compute shader, CPU fallback when no adapter is present).
- Dependencies: `clap`, `anyhow`, `nix` (serial pty), `fs-toolkit` (synthetic
  seccfg/vbmeta + hashing), optional `usbip` + `tokio`, optional `wgpu`.
- `src/os/serial.rs` (`serial` feature, default) — POSIX pty exposed as a real
  serial port (`/dev/pts/N` or a symlink such as `/dev/ttyACM99`), usable by the
  `serialport` crate with termios baud/raw settings.
- `src/os/usbip.rs` (`usbip` feature) — USB/IP server that presents the device
  as a real USB device (MediaTek VID 0x0E8D / PID 0x0003, bulk IN/OUT bridged to
  the protocol state machine), attachable through the kernel `vhci-hcd` driver.
- `src/bridge.rs` + `src/bin/mtkvdev.rs` — run the device as its own process:

```text
mtkvdev list
mtkvdev info --profile v5-clean
mtkvdev serve --profile v5-clean --listen 127.0.0.1:5555   # TCP byte stream
mtkvdev serve --profile v5-clean --stdio                   # stdio byte stream
mtkvdev serial --profile v5-clean [--link /dev/ttyACM99]   # virtual serial port
mtkvdev usbip --profile v5-clean --listen 0.0.0.0:3240     # virtual USB device
mtkvdev usbip --profile v5-clean --profile v5-sla           # multiple devices (1-1, 1-2, ...)
```

- `tests/golden_protocol.rs` + `tests/fixtures_brom.txt` — golden host→device /
  device→host byte transcripts (handshake, `GET_HW_CODE`, `GET_TARGET_CONFIG`,
  sync `FE`, `SEND_DA`, `JUMP_DA` + DA SYNC). Any drift in the byte-level
  protocol fails the replay before it reaches a phone.

## Relation to mtkclient-rs

mtkclient-rs depends on this crate by path (`mtkvdev/`, optional `vdev`
feature) and keeps only a thin host-side adapter (`SimSession`, `--sim`). Host
wire constants are cross-checked against this crate in `src/transport/wire.rs`
(`constants_match_companion_mtkvdev`).

## Build and test

```text
cargo test                   # device state machine, profiles, chaos, golden replays, pty serial
cargo test --features usbip  # also compiles/exercises the USB/IP bridge
cargo test --features gpu    # also exercises the GPU fallback path
```

Without a GPU adapter the `gpu` feature transparently falls back to the CPU
kernels, so CI and laptops without Vulkan/Metal/DX12 still pass.
