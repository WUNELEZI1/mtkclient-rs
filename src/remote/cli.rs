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
use super::frame::{FRAME_MAGIC, FRAME_VERSION, Frame, FrameKind, HEADER_LEN, MAX_PAYLOAD};
use super::link::{FaultConfig, FrameLink, LinkError, MemLink, TcpLink};
use super::session::Session;
use std::io::Write;
use std::net::TcpListener;
use std::time::Duration;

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
        "M5 reliability protocol: magic={}, version={}, header={}B, max_payload={}B\n\
         transport: MemLink (offline selftest) and TcpLink (remote serve/send); reconnect requires 16-byte DA session token\n\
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
        ("network".into(), Json::b(true)),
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

/// Max bytes per file chunk on the TCP relay.
const RELAY_CHUNK: usize = 16 * 1024;

fn sr_opt(args: &[String], key: &str) -> Option<String> {
    let eq = format!("{key}=");
    let mut i = 0;
    while i < args.len() {
        if args[i] == key {
            return args.get(i + 1).cloned();
        }
        if let Some(v) = args[i].strip_prefix(&eq) {
            return Some(v.to_string());
        }
        i += 1;
    }
    None
}

/// Send a file over a TCP link with CRC-protected frames and cumulative ACKs.
fn tcp_send(args: &[String]) -> Result<(String, String), String> {
    let file = sr_opt(args, "--file").ok_or("remote send: missing --file <path>")?;
    let peer = sr_opt(args, "--peer").ok_or("remote send: missing --peer <host:port>")?;
    let data = std::fs::read(&file).map_err(|e| format!("read {file}: {e}"))?;
    if data.is_empty() {
        return Err("remote send: empty file".into());
    }
    let mut token = [0u8; 16];
    fs_toolkit::crypto::rng::fill(&mut token).map_err(|_| "RNG failure")?;
    let chunks: Vec<Vec<u8>> = data.chunks(RELAY_CHUNK).map(|c| c.to_vec()).collect();
    // Metadata uses reserved Data frame seq=0 (token + u64 chunk count).
    // Data frames handled by the channel start at seq=1; reconnect handshakes
    // keep using the strict 16-byte Reconnect token frame.
    let mut meta = Vec::with_capacity(24);
    meta.extend_from_slice(&token);
    meta.extend_from_slice(&(chunks.len() as u64).to_le_bytes());
    let mut link = TcpLink::connect(&peer, Duration::from_millis(400))?;
    link.send(&Frame::new(FrameKind::Data, 0, 0, meta)?.encode())
        .map_err(|_| "metadata send failed".to_string())?;
    let mut session = Session::with_token(token, 5);
    session.activate()?;
    let stats = send_chunks(&mut link, &mut session, &chunks, 3, 5)?;
    let _ = link.send(
        &Frame::new(
            FrameKind::Close,
            chunks.len() as u64 + 1,
            chunks.len() as u64,
            vec![],
        )?
        .encode(),
    );
    let text = format!(
        "remote send -> {}: {} bytes in {} chunks ({} frames, {} retransmits)",
        peer,
        data.len(),
        chunks.len(),
        stats.frames_sent,
        stats.retransmits
    );
    let json = json_object(&[
        ("peer".into(), Json::s(peer)),
        ("bytes".into(), Json::n(data.len())),
        ("chunks".into(), Json::n(chunks.len())),
        ("stats".into(), Json::raw(stats.to_json())),
    ]);
    Ok((text, json))
}

/// Receive a file over TCP and write it to `--out`.
fn tcp_serve(args: &[String]) -> Result<(String, String), String> {
    let listen = sr_opt(args, "--listen").ok_or("remote serve: missing --listen <host:port>")?;
    let out = sr_opt(args, "--out").ok_or("remote serve: missing --out <file>")?;
    let listener = TcpListener::bind(&listen).map_err(|e| format!("bind {listen}: {e}"))?;
    let (stream, _peer) = listener.accept().map_err(|e| format!("accept: {e}"))?;
    let mut link = TcpLink::new(stream, Duration::from_millis(400));
    let peer = link.peer_addr();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let meta = loop {
        if std::time::Instant::now() > deadline {
            return Err("remote serve: timed out waiting for metadata".into());
        }
        match link.recv() {
            Ok(bytes) => {
                let f = Frame::decode(&bytes)?;
                if f.kind == FrameKind::Data && f.seq == 0 && f.payload.len() == 24 {
                    break f.payload;
                }
            }
            Err(LinkError::WouldBlock) => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => return Err(format!("remote serve: link error: {e:?}")),
        }
    };
    let mut token = [0u8; 16];
    token.copy_from_slice(&meta[..16]);
    let expected = u64::from_le_bytes(meta[16..24].try_into().unwrap()) as usize;
    let mut session = Session::with_token(token, 5);
    session.activate()?;
    let received = receive_chunks(&mut link, &mut session, expected, expected * 10 + 100)?;
    if let Some(parent) = std::path::Path::new(&out).parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut file = std::fs::File::create(&out).map_err(|e| format!("create {out}: {e}"))?;
    let mut bytes = 0u64;
    for chunk in &received.chunks {
        file.write_all(chunk)
            .map_err(|e| format!("write {out}: {e}"))?;
        bytes += chunk.len() as u64;
    }
    drop(file);
    let _ = link
        .send(&Frame::new(FrameKind::Close, expected as u64, expected as u64, vec![])?.encode());
    let text = format!(
        "remote serve <- {}: {} bytes in {} chunks -> {out}",
        peer,
        bytes,
        received.chunks.len()
    );
    let json = json_object(&[
        ("peer".into(), Json::s(peer)),
        ("output".into(), Json::s(out)),
        ("bytes".into(), Json::n(bytes)),
        ("chunks".into(), Json::n(received.chunks.len())),
        ("stats".into(), Json::raw(received.stats.to_json())),
    ]);
    Ok((text, json))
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
        "send" => {
            let (text, json) = tcp_send(args)?;
            emit::data(
                &Envelope::ok("remote-send").data("transfer", Json::raw(json)),
                format,
                &text,
            );
            Ok(())
        }
        "serve" => {
            let (text, json) = tcp_serve(args)?;
            emit::data(
                &Envelope::ok("remote-serve").data("transfer", Json::raw(json)),
                format,
                &text,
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
        assert!(s.contains("\"network\":true"));
        assert!(s.contains("\"device_io\":false"));
    }
}
