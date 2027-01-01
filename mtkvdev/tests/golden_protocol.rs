//! Golden byte-stream replay: the exact host→device bytes recorded from a
//! device session (`tests/fixtures_brom.txt`) must still produce the exact
//! device→host bytes. Any change to the byte-level protocol breaks this test
//! before it can reach a real phone.

use mtkvdev::{PortError, StreamPort, VirtualDevice};

fn hex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    assert!(b.len().is_multiple_of(2), "odd hex length: {s}");
    (0..b.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn golden_brom_startup_transcript_replays_byte_for_byte() {
    let text = include_str!("fixtures_brom.txt");
    let mut dev = VirtualDevice::from_preset("v5-clean").unwrap();
    let mut steps = 0;
    for (lineno, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let name = parts.next().unwrap();
        let host = hex(parts.next().unwrap_or(""));
        let expect = hex(parts.next().unwrap_or(""));
        assert!(parts.next().is_none(), "line {}: extra field", lineno + 1);
        dev.write_all(&host)
            .unwrap_or_else(|e| panic!("{name}: write failed: {e}"));
        let mut got = Vec::new();
        let mut buf = [0u8; 256];
        // Read until the device has nothing more pending for this step.
        while got.len() < expect.len() {
            match dev.read(&mut buf) {
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(PortError::Timeout) => break,
                Err(e) => panic!("{name}: read failed: {e}"),
            }
        }
        assert_eq!(
            got,
            expect,
            "{name} (line {}): device reply drifted from golden transcript",
            lineno + 1
        );
        steps += 1;
    }
    assert!(steps >= 8, "fixture unexpectedly short");
}

#[test]
fn golden_transcript_reports_da_sync_signal() {
    // Covered by the fixture, but assert the semantic landmark explicitly so a
    // failure message is self-explanatory.
    let text = include_str!("fixtures_brom.txt");
    assert!(text.contains("sync_fe fe 03"), "FE sync must answer 0x03");
    assert!(
        text.contains("c53594e43") || text.contains("53594e43"),
        "JUMP_DA must emit the DA SYNC signal"
    );
}
