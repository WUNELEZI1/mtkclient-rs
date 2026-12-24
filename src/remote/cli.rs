//! `remote` — offline verification of the M5 reliability protocol (no network).
//!
//! Subcommands:
//!   remote status     show protocol constants and boundary statements
//!   remote selftest   run a fault-injected chunk transfer over MemLink
//!
//! This does NOT flash any device or open any socket. It proves that the
//! framing, session handshake and idempotent chunk channel recover from
//! drops, corruption, duplicates and link disconnects before a real USB-IP /
//! TCP control plane is wired up.

use crate::output::{Envelope, Json, OutputFormat, emit, json_object};
use crate::style::Label;

use super::channel::{receive_chunks, send_chunks};
use super::frame::{FRAME_MAGIC, FRAME_VERSION, HEADER_LEN, MAX_PAYLOAD};
use super::link::{FaultConfig, MemLink};
use super::session::Session;

fn format_from(args: &[String], root: OutputFormat) -> OutputFormat {
    if let Some(v) = args
        .iter()
        .position(|a| a == "--format")
        .and_then(|i| args.get(i + 1))
    {
        return OutputFormat::parse(v).unwrap_or(root);
    }
    if let Some(a) = args.iter().find(|a| a.starts_with("--format=")) {
        return OutputFormat::parse(&a["--format=".len()..]).unwrap_or(root);
    }
    root
}

fn status_text() -> String {
    format!(
        "M5 reliability protocol (offline stub): magic={}, version={}, header={}B, max_payload={}B\n\
         transport: MemLink only (no socket); reconnect requires 16-byte DA session token\n\
         boundary: no device I/O, no authorization decisions, checkpoint remains resume authority",
        String::from_utf8_lossy(&FRAME_MAGIC),
        FRAME_VERSION,
        HEADER_LEN,
        MAX_PAYLOAD
    )
}

fn status_json() -> String {
    json_object(&[
        ("magic".into(), Json::s("MTR5")),
        ("version".into(), Json::n(FRAME_VERSION)),
        ("header_len".into(), Json::n(HEADER_LEN)),
        ("max_payload".into(), Json::n(MAX_PAYLOAD)),
        ("network".into(), Json::b(false)),
        ("device_io".into(), Json::b(false)),
    ])
}

/// Run a deterministic fault-injected transfer between two in-memory endpoints.
fn run_selftest() -> Result<(String, bool), String> {
    let src: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 1024]).collect();
    let a_to_b = FaultConfig {
        drop: vec![2, 6],
        corrupt: vec![4],
        duplicate: vec![3],
        disconnect_after: vec![9],
    };
    let (mut a, mut b) = MemLink::pair(a_to_b, FaultConfig::default());
    let mut tx = Session::with_token([0x5Au8; 16], 5);
    let mut rx = Session::with_token([0x5Au8; 16], 5);
    tx.activate()?;
    rx.activate()?;
    let expected = src.len();
    let sender = std::thread::spawn(move || send_chunks(&mut a, &mut tx, &src, 3, 5));
    let received = receive_chunks(&mut b, &mut rx, expected, 5000)?;
    let stats = sender.join().map_err(|_| "sender panicked".to_string())??;
    let exact = received.chunks == (0..8u8).map(|i| vec![i; 1024]).collect::<Vec<_>>();
    let json = json_object(&[
        ("exact_match".into(), Json::b(exact)),
        ("sender_stats".into(), Json::raw(stats.to_json())),
        ("receiver_stats".into(), Json::raw(received.stats.to_json())),
        (
            "faults".into(),
            Json::s("drop,corrupt,duplicate,disconnect"),
        ),
    ]);
    Ok((json, exact))
}

/// Main entry for `remote`.
pub fn cmd_remote(args: &[String], root_format: OutputFormat) -> Result<(), String> {
    let format = format_from(args, root_format);
    let sub = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(String::as_str)
        .unwrap_or("selftest");

    match sub {
        "status" => {
            emit::data(
                &Envelope::ok("remote-status").data("status", Json::raw(status_json())),
                format,
                &status_text(),
            );
            Ok(())
        }
        "selftest" => {
            let (json, exact) = run_selftest()?;
            if !exact {
                eprintln!("{}", Label::Error.plain("selftest: chunk mismatch"));
                emit::error(
                    "remote-selftest",
                    "fault-injected transfer mismatch",
                    format,
                );
                return Ok(());
            }
            emit::data(
                &Envelope::ok("remote-selftest").data("selftest", Json::raw(json.clone())),
                format,
                &format!("M5 selftest passed (fault-injected, exact delivery): {json}"),
            );
            Ok(())
        }
        other => {
            emit::error("remote", &format!("unknown subcommand: {other}"), format);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_recovers_exact_chunks() {
        let (json, exact) = run_selftest().unwrap();
        assert!(exact);
        assert!(json.contains("\"exact_match\":true"));
        assert!(json.contains("\"retransmits\":"));
    }

    #[test]
    fn status_reports_offline_boundary() {
        let s = status_json();
        assert!(s.contains("\"network\":false"));
        assert!(s.contains("\"device_io\":false"));
    }
}
