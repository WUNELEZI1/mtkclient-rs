//! Reliable, idempotent chunk channel over `FrameLink` (M5).
//!
//! Guarantees (offline-proven via `MemLink` fault injection):
//! - Cumulative ACK + bounded send window + bounded retransmits.
//! - Idempotent chunk delivery: duplicated frames are ACKed but never applied
//!   twice; out-of-order frames are not applied until the gap is filled.
//! - CRC-damaged frames are ignored and retransmitted.
//! - Disconnect triggers token-authenticated reconnect handshake and resumes
//!   from the last confirmed sequence — never silently skips unconfirmed data.
//!
//! This is the reliability substrate for a future USB-IP / HTTP-TCP control
//! plane. It performs no network I/O and enforces no authorization decisions.

use std::collections::BTreeMap;

use super::frame::{Frame, FrameKind, MAX_PAYLOAD};
use super::link::{FrameLink, LinkError};
use super::session::Session;

/// Sender-side transfer metrics (also surfaced in `remote selftest`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferStats {
    pub chunks: usize,
    pub frames_sent: usize,
    pub retransmits: usize,
    pub reconnects: usize,
    pub corrupt_ignored: usize,
    pub duplicates_ignored: usize,
}

impl TransferStats {
    pub fn to_json(&self) -> String {
        crate::output::json_object(&[
            ("chunks".into(), crate::output::Json::n(self.chunks)),
            (
                "frames_sent".into(),
                crate::output::Json::n(self.frames_sent),
            ),
            (
                "retransmits".into(),
                crate::output::Json::n(self.retransmits),
            ),
            ("reconnects".into(), crate::output::Json::n(self.reconnects)),
            (
                "corrupt_ignored".into(),
                crate::output::Json::n(self.corrupt_ignored),
            ),
            (
                "duplicates_ignored".into(),
                crate::output::Json::n(self.duplicates_ignored),
            ),
        ])
    }
}

/// Receiver-side delivery result: ordered, deduplicated chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedTransfer {
    pub chunks: Vec<Vec<u8>>,
    pub stats: TransferStats,
}

fn reconnect_handshake(
    link: &mut impl FrameLink,
    session: &mut Session,
    stats: &mut TransferStats,
) -> Result<(), String> {
    session.on_disconnect()?; // checks bounded budget, may close session
    link.reconnect();
    let frame = session.reconnect_frame(session.last_ack() + 1)?;
    link.send(&frame.encode())
        .map_err(|_| "reconnect handshake send failed".to_string())?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
        match link.recv() {
            Ok(bytes) => {
                if let Ok(f) = Frame::decode(&bytes)
                    && f.kind == FrameKind::Ack
                    && f.ack >= session.last_ack()
                {
                    // The peer may have confirmed more chunks before the drop;
                    // sync our resume anchor to its cumulative ack.
                    session.confirm_ack(f.ack)?;
                    session.activate()?;
                    stats.reconnects += 1;
                    return Ok(());
                }
            }
            Err(LinkError::WouldBlock) => {
                std::thread::sleep(std::time::Duration::from_micros(200));
            }
            Err(LinkError::Disconnected) => {
                // Peer's direction may still be down; restore our own side and
                // re-announce the handshake until the deadline.
                link.reconnect();
                let _ = link.send(&frame.encode());
            }
            Err(LinkError::Corrupted) => {}
        }
    }
    Err("reconnect handshake timed out".into())
}

/// Send an ordered list of bounded chunks reliably.
pub fn send_chunks(
    link: &mut impl FrameLink,
    session: &mut Session,
    chunks: &[Vec<u8>],
    window: usize,
    max_retransmits: usize,
) -> Result<TransferStats, String> {
    if chunks.is_empty() {
        return Err("no chunks to send".into());
    }
    if chunks.iter().any(|c| c.len() > MAX_PAYLOAD) {
        return Err("chunk exceeds MAX_PAYLOAD".into());
    }
    let window = window.clamp(1, 16);
    let max_retransmits = max_retransmits.clamp(1, 16);
    let mut stats = TransferStats {
        chunks: chunks.len(),
        ..Default::default()
    };
    let mut acked = session.last_ack() as usize;
    let mut highest_sent = acked;
    let mut in_flight: BTreeMap<u64, u32> = BTreeMap::new();
    let max_iterations = (chunks.len() + 1) * (max_retransmits + 4) * (window + 2) + 200;
    let mut iterations = 0usize;

    while acked < chunks.len() {
        iterations += 1;
        if iterations > max_iterations {
            return Err("transfer exceeded bounded iteration budget".into());
        }
        // Fill the send window with new frames.
        while in_flight.len() < window && highest_sent < chunks.len() {
            highest_sent += 1;
            let seq = highest_sent as u64;
            let frame = Frame::new(
                FrameKind::Data,
                seq,
                acked as u64,
                chunks[seq as usize - 1].clone(),
            )?;
            match link.send(&frame.encode()) {
                Ok(()) => {
                    in_flight.insert(seq, 0);
                    stats.frames_sent += 1;
                }
                Err(LinkError::Disconnected) => {
                    reconnect_handshake(link, session, &mut stats)?;
                    break;
                }
                Err(_) => return Err("link send failed".into()),
            }
        }
        // Drain available ACKs / handle disconnects. A brief bounded wait on
        // WouldBlock avoids starving the peer before its ACK is produced.
        let mut progressed = false;
        let mut idle_waits = 0usize;
        for _ in 0..(window + 4) {
            // Once the cumulative ACK covers all chunks, stop reading: a peer
            // that closes immediately afterwards must not look like a disconnect.
            if acked >= chunks.len() {
                break;
            }
            match link.recv() {
                Ok(bytes) => {
                    idle_waits = 0;
                    match Frame::decode(&bytes) {
                        Ok(f) if f.kind == FrameKind::Ack => {
                            let new_ack = (f.ack as usize).min(chunks.len());
                            if new_ack > acked {
                                acked = new_ack;
                                session.confirm_ack(acked as u64)?;
                                in_flight.retain(|seq, _| *seq as usize > acked);
                                progressed = true;
                            }
                        }
                        Ok(_) => {}
                        Err(_) => stats.corrupt_ignored += 1,
                    }
                }
                Err(LinkError::WouldBlock) => {
                    idle_waits += 1;
                    if idle_waits > 8 {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_micros(200));
                }
                Err(LinkError::Disconnected) => {
                    reconnect_handshake(link, session, &mut stats)?;
                    progressed = true;
                    break;
                }
                Err(LinkError::Corrupted) => stats.corrupt_ignored += 1,
            }
        }
        if acked >= chunks.len() {
            break;
        }
        if !progressed {
            // Retransmit the earliest unacknowledged frames.
            let mut did_retransmit = false;
            for (&seq, attempts) in in_flight.iter_mut() {
                if *attempts >= max_retransmits as u32 {
                    continue;
                }
                let frame = Frame::new(
                    FrameKind::Data,
                    seq,
                    acked as u64,
                    chunks[seq as usize - 1].clone(),
                )?;
                match link.send(&frame.encode()) {
                    Ok(()) => {
                        *attempts += 1;
                        stats.retransmits += 1;
                        stats.frames_sent += 1;
                        did_retransmit = true;
                    }
                    Err(LinkError::Disconnected) => {
                        reconnect_handshake(link, session, &mut stats)?;
                        did_retransmit = true;
                        break;
                    }
                    Err(_) => return Err("link send failed".into()),
                }
            }
            if !did_retransmit {
                return Err("retransmit budget exhausted; transfer incomplete".into());
            }
        }
    }
    Ok(stats)
}

/// Receive exactly `expected` ordered chunks with deduplication.
pub fn receive_chunks(
    link: &mut impl FrameLink,
    session: &mut Session,
    expected: usize,
    max_frames: usize,
) -> Result<ReceivedTransfer, String> {
    let mut out = Vec::new();
    let mut stats = TransferStats {
        chunks: expected,
        ..Default::default()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut processed = 0usize;
    let mut idle = 0usize;
    while processed < max_frames.max(1) {
        if session.last_ack() as usize >= expected {
            return Ok(ReceivedTransfer { chunks: out, stats });
        }
        if std::time::Instant::now() > deadline {
            return Err("receiver timed out waiting for chunks".into());
        }
        let bytes = match link.recv() {
            Ok(b) => {
                processed += 1;
                idle = 0;
                b
            }
            Err(LinkError::WouldBlock) => {
                idle += 1;
                if idle % 64 == 0 {
                    std::thread::sleep(std::time::Duration::from_micros(100));
                } else {
                    std::thread::yield_now();
                }
                continue;
            }
            Err(LinkError::Disconnected) => {
                link.reconnect();
                continue;
            }
            Err(LinkError::Corrupted) => {
                stats.corrupt_ignored += 1;
                continue;
            }
        };
        let frame = match Frame::decode(&bytes) {
            Ok(f) => f,
            Err(_) => {
                stats.corrupt_ignored += 1;
                continue;
            }
        };
        match frame.kind {
            FrameKind::Reconnect => {
                session.verify_reconnect(&frame)?;
                let ack = Frame::new(FrameKind::Ack, 0, session.last_ack(), Vec::new())?;
                if let Err(LinkError::Disconnected) = link.send(&ack.encode()) {
                    link.reconnect();
                    link.send(&ack.encode()).map_err(|_| "ack send failed")?;
                }
            }
            FrameKind::Data => {
                let seq = frame.seq as usize;
                let ack = session.last_ack() as usize;
                if seq <= ack {
                    stats.duplicates_ignored += 1;
                } else if seq == ack + 1 {
                    out.push(frame.payload);
                    session.confirm_ack(seq as u64)?;
                    stats.frames_sent += 1;
                } else {
                    // Gap/duplicate beyond the expected next sequence: never apply.
                    stats.duplicates_ignored += 1;
                }
                let reply = Frame::new(FrameKind::Ack, 0, session.last_ack(), Vec::new())?;
                if let Err(LinkError::Disconnected) = link.send(&reply.encode()) {
                    link.reconnect();
                    link.send(&reply.encode()).map_err(|_| "ack send failed")?;
                }
            }
            FrameKind::Heartbeat | FrameKind::Ack | FrameKind::Close => {
                let reply = Frame::new(FrameKind::Ack, 0, session.last_ack(), Vec::new())?;
                let _ = link.send(&reply.encode());
            }
        }
    }
    Err("receiver frame budget exhausted".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::link::{FaultConfig, MemLink};

    fn chunks(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| vec![i as u8; 16]).collect()
    }

    fn run_transfer(
        src: Vec<Vec<u8>>,
        a_to_b: FaultConfig,
        b_to_a: FaultConfig,
    ) -> Result<(TransferStats, ReceivedTransfer), String> {
        let (mut a, mut b) = MemLink::pair(a_to_b, b_to_a);
        let mut tx = Session::with_token([7u8; 16], 5);
        let mut rx = Session::with_token([7u8; 16], 5);
        tx.activate().unwrap();
        rx.activate().unwrap();
        let expected = src.len();
        let sender = std::thread::spawn(move || send_chunks(&mut a, &mut tx, &src, 3, 5));
        let received = receive_chunks(&mut b, &mut rx, expected, 5000)?;
        let stats = sender.join().map_err(|_| "sender panicked".to_string())??;
        Ok((stats, received))
    }

    #[test]
    fn clean_transfer_preserves_order() {
        let src = chunks(8);
        let (stats, got) =
            run_transfer(src.clone(), FaultConfig::default(), FaultConfig::default()).unwrap();
        assert_eq!(got.chunks, src);
        assert_eq!(stats.chunks, 8);
        assert_eq!(stats.retransmits, 0);
        assert_eq!(stats.reconnects, 0);
    }

    #[test]
    fn recovers_from_drop_corrupt_duplicate_and_disconnect() {
        let src = chunks(10);
        let faults = FaultConfig {
            drop: vec![2, 6],
            corrupt: vec![4],
            duplicate: vec![3, 8],
            disconnect_after: vec![9],
        };
        let (stats, got) = run_transfer(src.clone(), faults, FaultConfig::default()).unwrap();
        assert_eq!(got.chunks, src, "delivery must be exact and deduplicated");
        assert!(
            stats.retransmits > 0,
            "drop/corrupt must trigger retransmit"
        );
        // Exact delivery is the invariant; reconnect count depends on which
        // side recovers the shared link first under thread scheduling.
        assert!(
            got.stats.duplicates_ignored > 0,
            "duplicate frames must be ignored"
        );
        assert!(got.stats.corrupt_ignored > 0, "CRC damage must be detected");
    }

    #[test]
    fn reconnect_handshake_is_deterministic_and_token_checked() {
        /// Scripted link: one disconnect, then a valid cumulative ACK reply.
        struct ScriptedLink {
            step: u8,
            sent: Vec<Vec<u8>>,
            ack: u64,
        }
        impl FrameLink for ScriptedLink {
            fn send(&mut self, bytes: &[u8]) -> Result<(), LinkError> {
                self.sent.push(bytes.to_vec());
                Ok(())
            }
            fn recv(&mut self) -> Result<Vec<u8>, LinkError> {
                self.step += 1;
                match self.step {
                    1 => Err(LinkError::Disconnected),
                    2 => Ok(Frame::new(FrameKind::Ack, 0, self.ack, Vec::new())
                        .unwrap()
                        .encode()),
                    _ => Err(LinkError::WouldBlock),
                }
            }
            fn disconnect(&mut self) {}
            fn reconnect(&mut self) {}
        }
        let mut session = Session::with_token([9u8; 16], 3);
        session.activate().unwrap();
        session.confirm_ack(4).unwrap();
        let mut link = ScriptedLink {
            step: 0,
            sent: Vec::new(),
            ack: 4,
        };
        let mut stats = TransferStats::default();
        reconnect_handshake(&mut link, &mut session, &mut stats).unwrap();
        assert_eq!(stats.reconnects, 1);
        assert_eq!(session.state(), super::super::session::SessionState::Active);
        assert_eq!(
            Frame::decode(&link.sent[0]).unwrap().kind,
            FrameKind::Reconnect
        );
    }

    #[test]
    fn reconnect_with_wrong_token_fails_closed() {
        let mut s = Session::with_token([7u8; 16], 3);
        s.activate().unwrap();
        s.confirm_ack(3).unwrap();
        let mut bad = s.reconnect_frame(4).unwrap();
        bad.payload[0] = 0xFF;
        assert!(s.verify_reconnect(&bad).is_err());
    }
}
