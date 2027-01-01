//! Host+device chaos tests moved from the in-repo VM to the companion crate era.
//!
//! They drive the production `DaEngine` against `mtkvdev::VirtualDevice` with
//! deterministic fault injection, so the retry/disconnect semantics stay covered
//! even though the device emulator now lives in `mtkvdev-rs`.

use crate::transport::{PortError, StreamPort, wire};
use mtkvdev::{ChaosConfig, VirtualDevice};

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
