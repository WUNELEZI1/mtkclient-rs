//! Chaos-injection tests moved out of the main vdev test module.

use super::chaos::{ChaosConfig, ChaosRng, ChaosState};
use super::*;

fn chaos_state(cfg: ChaosConfig) -> ChaosState {
    ChaosState {
        cfg,
        rng: ChaosRng::new(cfg.seed),
        bitflips: 0,
        drops: 0,
        silences: 0,
        glitches: 0,
    }
}

#[test]
fn chaos_rng_is_deterministic() {
    let mut a = ChaosRng::new(12345);
    let mut b = ChaosRng::new(12345);
    for _ in 0..16 {
        assert_eq!(
            a.next_u64(),
            b.next_u64(),
            "the same seed must produce the same sequence"
        );
    }
    let mut c = ChaosRng::new(54321);
    assert_ne!(a.next_u64(), c.next_u64(), "different seeds should differ");
}

#[test]
fn chaos_default_is_noop() {
    assert!(ChaosConfig::default().is_noop());
    let dev = VirtualDevice::from_preset("v5-clean")
        .unwrap()
        .with_chaos(ChaosConfig::default());
    assert!(dev.chaos.is_none(), "noop config should not enable chaos");
}

#[test]
fn chaos_bitflip_primitive() {
    // 0‰ never flips
    let mut nil = chaos_state(ChaosConfig::default());
    assert_eq!(nil.dirty(64), None);

    // 1000‰ always flips, with index/bit within range
    let cfg = ChaosConfig {
        seed: 42,
        bitflip_permille: 1000,
        ..ChaosConfig::default()
    };
    let mut c = chaos_state(cfg);
    let (idx, bit) = c.dirty(64).expect("1000 per-mille must hit");
    assert!(
        idx < 64 && bit < 8,
        "flip position out of bounds: ({}, {})",
        idx,
        bit
    );
    assert_eq!(c.bitflips, 1);
}

#[test]
fn chaos_silence_latches_read() {
    let cfg = ChaosConfig {
        seed: 1,
        silence_permille: 1000,
        ..ChaosConfig::default()
    };
    let mut dev = VirtualDevice::from_preset("v5-clean")
        .unwrap()
        .with_chaos(cfg);
    dev.out.push_back(0x5A);
    let mut b = [0u8; 1];
    // Latched silence = replug required, reported as Disconnected (not retryable, fail immediately)
    assert_eq!(dev.read(&mut b), Err(PortError::Disconnected));
    assert!(dev.silent, "silence must be latched (until replug)");
    assert_eq!(dev.read(&mut b), Err(PortError::Disconnected));
    // Recover after replug (and calm the environment to verify replug clears the latch flag, not the chaos config itself)
    dev.replug();
    dev.chaos.as_mut().unwrap().cfg.silence_permille = 0;
    dev.out.push_back(0x5A);
    let n = dev.read(&mut b).unwrap();
    assert_eq!(
        (n, b[0]),
        (1, 0x5A),
        "bytes should be recovered after replug"
    );
}

#[test]
fn chaos_glitch_is_transient_not_latched() {
    let cfg = ChaosConfig {
        seed: 1,
        glitch_permille: 1000,
        ..ChaosConfig::default()
    };
    let mut dev = VirtualDevice::from_preset("v5-clean")
        .unwrap()
        .with_chaos(cfg);
    dev.out.push_back(0x5A);
    let mut b = [0u8; 1];
    assert_eq!(dev.read(&mut b), Err(PortError::Timeout));
    assert!(!dev.silent, "a transient timeout must not be latched");
    assert_eq!(dev.chaos_counts().3, 1);
}

/// Acceptance: real silence (link down) must fail **immediately**, never retry and wait in vain on a dead device.
#[test]
fn chaos_silence_fails_fast_without_retry() {
    use crate::da::engine::{DaEngine, EngineError};
    let cfg = ChaosConfig {
        seed: 1,
        silence_permille: 1000,
        ..ChaosConfig::default()
    };
    let mut dev = VirtualDevice::from_preset("v5-clean")
        .unwrap()
        .with_chaos(cfg);
    let mut e = DaEngine::new();
    let start = std::time::Instant::now();
    let err = e.connect(&mut dev).unwrap_err();
    assert!(
        matches!(err, EngineError::Port(PortError::Disconnected)),
        "silence should report a disconnect, got {:?}",
        err
    );
    assert!(
        start.elapsed() < std::time::Duration::from_secs(1),
        "silence must fail immediately (no backoff retry)"
    );
}

/// Acceptance: when a data block loses bytes (length mismatch), recover by clearing the input buffer + resending the
/// whole READ_DATA command — byte-level resume cannot recover lost bytes.
#[test]
fn chaos_drop_recovers_via_read_command_retry() {
    use crate::da::engine::DaEngine;
    let cfg = ChaosConfig {
        seed: 3,
        drop_permille: 60,
        ..ChaosConfig::default()
    };
    let mut dev = VirtualDevice::from_preset("v5-clean")
        .unwrap()
        .with_chaos(cfg);
    let mut e = DaEngine::new();
    e.connect(&mut dev).unwrap();
    e.load_da(&mut dev, &[0xAB; 256]).unwrap();
    let data = e
        .read_flash(&mut dev, 0, 32768)
        .expect("after a dropped packet, recovery should retry the whole READ_DATA");
    assert_eq!(data.len(), 32768);
    assert!(
        dev.chaos_counts().1 > 0,
        "this case must have actually injected a dropped packet"
    );
}

/// Acceptance: chaos transient timeouts are absorbed by bounded retries; DA loading must not be interrupted by a single glitch.
#[test]
fn chaos_glitch_is_absorbed_by_bounded_retry() {
    use crate::da::engine::DaEngine;
    let cfg = ChaosConfig {
        seed: 7,
        glitch_permille: 30,
        ..ChaosConfig::default()
    };
    let mut dev = VirtualDevice::from_preset("v5-clean")
        .unwrap()
        .with_chaos(cfg);
    let mut e = DaEngine::new();
    e.connect(&mut dev)
        .expect("the handshake should survive a transient timeout");
    e.load_da(&mut dev, &[0xAB; 256])
        .expect("DA load should survive a transient timeout");
    assert!(
        dev.chaos_counts().3 > 0,
        "this case must have actually injected a transient timeout, otherwise retries are not tested"
    );
}

#[test]
fn chaos_drop_truncates_read_and_loses_tail() {
    let cfg = ChaosConfig {
        seed: 3,
        drop_permille: 1000,
        ..ChaosConfig::default()
    };
    let mut dev = VirtualDevice::from_preset("v5-clean")
        .unwrap()
        .with_chaos(cfg);
    for i in 0..16u8 {
        dev.out.push_back(i);
    }
    let mut buf = [0u8; 16];
    let n = dev.read(&mut buf).unwrap();
    assert!(
        (1..16).contains(&n),
        "a dropped packet should truncate the return, got {}",
        n
    );
    assert_eq!(
        dev.out.len(),
        0,
        "trailing dropped bytes should really be discarded (true packet loss)"
    );
    assert!(buf[..n].iter().enumerate().all(|(i, b)| *b == i as u8));
}

#[test]
fn chaos_off_keeps_read_intact() {
    let mut dev = VirtualDevice::from_preset("v5-clean")
        .unwrap()
        .with_chaos(ChaosConfig::default());
    for i in 0..8u8 {
        dev.out.push_back(i);
    }
    let mut buf = [0u8; 8];
    let n = dev.read(&mut buf).unwrap();
    assert_eq!(n, 8);
    assert_eq!(buf, [0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(dev.chaos_counts(), (0, 0, 0, 0));
}

/// End-to-end: the bit flip happens after the checksum passes, corrupting data on disk,
/// detectable only through host-side read-back verification — proving "silent corruption never passes as success".
#[test]
fn chaos_bitflip_corrupts_after_checksum_accepted() {
    use crate::da::engine::DaEngine;
    let cfg = ChaosConfig {
        seed: 9,
        bitflip_permille: 1000,
        ..ChaosConfig::default()
    };
    let mut dev = VirtualDevice::from_preset("v5-clean")
        .unwrap()
        .with_chaos(cfg);
    let mut e = DaEngine::new();
    e.connect(&mut dev).unwrap();
    e.load_da(&mut dev, &[0xAB; 256]).unwrap();
    e.begin_write(&mut dev, 0x100000, 512, 1, 8).unwrap();

    let data = [0x11u8; 512];
    let sum = (data.iter().map(|b| *b as u32).sum::<u32>()) & 0xFFFF;
    let hdr = |len: usize| {
        let mut h = Vec::new();
        h.extend_from_slice(&wire::XFLASH_MAGIC.to_le_bytes());
        h.extend_from_slice(&wire::XFLASH_TYPE_FLOW.to_le_bytes());
        h.extend_from_slice(&(len as u32).to_le_bytes());
        h
    };
    let mut pkt = Vec::new();
    pkt.extend(hdr(4));
    pkt.extend(0u32.to_le_bytes());
    pkt.extend(hdr(4));
    pkt.extend(sum.to_le_bytes());
    pkt.extend(hdr(data.len()));
    pkt.extend(data);
    dev.write(&pkt).unwrap();

    // The checksum itself passes (device returns status=0); the on-disk bit flip happens afterwards.
    let mut st = [0u8; 64];
    let n = dev.read(&mut st).unwrap();
    let status = u32::from_le_bytes(st[n - 4..n].try_into().unwrap());
    assert_eq!(
        status, 0,
        "the checksum should be accepted (the flip is after it)"
    );

    let back = dev.read_window(0x100000, 512);
    assert_ne!(
        back,
        data.to_vec(),
        "a bit flip must make the stored data differ from what was written"
    );
    assert_eq!(dev.chaos_counts().0, 1, "should flip exactly once");
}

#[test]
fn all_presets_are_loadable_and_unique() {
    // T2: the exported preset list is the single source of truth for CLI hints.
    // Every name must actually resolve, and there must be no duplicates.
    let mut seen = std::collections::HashSet::new();
    assert!(
        DeviceProfile::ALL_PRESETS.len() >= 15,
        "preset list looks truncated"
    );
    for name in DeviceProfile::ALL_PRESETS {
        assert!(seen.insert(*name), "duplicate preset name: {name}");
        let p = DeviceProfile::preset(name)
            .unwrap_or_else(|| panic!("listed preset '{name}' failed to load"));
        assert!(!p.name.is_empty(), "preset '{name}' has no display name");
    }
    // The boot_to fault presets must be advertised (they reproduce the user's
    // real "boot to error -> extension not enabled" chain).
    assert!(DeviceProfile::ALL_PRESETS.contains(&"v5-daext-reject"));
    assert!(DeviceProfile::ALL_PRESETS.contains(&"v5-daext-noack"));
}

/// M8 acceptance matrix: every fault class × fixed seeds must replay with an
/// identical fault sequence and outcome, and must never silently pass as success.
#[test]
fn chaos_matrix_is_reproducible_across_fixed_seeds() {
    use crate::da::engine::DaEngine;

    let seeds = [1u64, 0x5EED_1234, 0xDEAD_BEEF, u64::MAX];
    let cases: [(&str, ChaosConfig); 4] = [
        (
            "bitflip",
            ChaosConfig {
                bitflip_permille: 1000,
                ..ChaosConfig::default()
            },
        ),
        (
            "drop",
            ChaosConfig {
                drop_permille: 200,
                ..ChaosConfig::default()
            },
        ),
        (
            "silence",
            ChaosConfig {
                silence_permille: 1000,
                ..ChaosConfig::default()
            },
        ),
        (
            "glitch",
            ChaosConfig {
                glitch_permille: 200,
                ..ChaosConfig::default()
            },
        ),
    ];

    for (name, template) in cases {
        for seed in seeds {
            let cfg = ChaosConfig { seed, ..template };
            let run = || -> ((u64, u64, u64, u64), bool) {
                let mut dev = VirtualDevice::from_preset("v5-clean")
                    .unwrap()
                    .with_chaos(cfg);
                let mut e = DaEngine::new();
                let outcome = e
                    .connect(&mut dev)
                    .and_then(|_| e.load_da(&mut dev, &[0xAB; 256]))
                    .and_then(|_| e.read_flash(&mut dev, 0, 32768));
                (dev.chaos_counts(), outcome.is_ok())
            };
            let first = run();
            let second = run();
            assert_eq!(
                first, second,
                "chaos matrix not reproducible: fault={name} seed={seed}"
            );
            if name == "silence" {
                assert!(!first.1, "latched silence must fail fast: seed={seed}");
                assert!(first.0.2 > 0, "silence fault must be counted: seed={seed}");
            }
        }
    }
}
