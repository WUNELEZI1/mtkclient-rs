//! In-memory frame link with deterministic fault injection for M5 tests.
//!
//! No sockets and no dependencies: `FrameLink` is the seam where a future
//! USB-IP / TCP control plane plugs in, while `MemLink` lets us prove
//! disconnect/reconnect, duplicate suppression and CRC recovery offline.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

/// Link-level error. `Disconnected` must trigger session reconnect, not retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkError {
    Disconnected,
    #[allow(dead_code)] // Contract for a future real transport that reports corruption early.
    Corrupted,
    WouldBlock,
}

/// Transport seam for raw encoded frames.
pub trait FrameLink {
    fn send(&mut self, bytes: &[u8]) -> Result<(), LinkError>;
    fn recv(&mut self) -> Result<Vec<u8>, LinkError>;
    #[allow(dead_code)] // Explicit peer disconnect for the future control plane.
    fn disconnect(&mut self);
    fn reconnect(&mut self);
}

/// Deterministic fault plan indexed by 1-based send count on that direction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FaultConfig {
    /// Drop these sends entirely.
    pub drop: Vec<u64>,
    /// Corrupt one byte of the payload/header on these sends.
    pub corrupt: Vec<u64>,
    /// Deliver these sends twice (tests idempotent chunk handling).
    pub duplicate: Vec<u64>,
    /// Simulate a link drop right after these sends (both sides disconnect).
    pub disconnect_after: Vec<u64>,
}

#[derive(Debug)]
struct SharedLink {
    a_to_b: VecDeque<Vec<u8>>,
    b_to_a: VecDeque<Vec<u8>>,
    connected: bool,
    faults_a_to_b: FaultConfig,
    faults_b_to_a: FaultConfig,
    send_a: u64,
    send_b: u64,
}

/// One endpoint of an in-memory bidirectional link.
#[derive(Debug, Clone)]
pub struct MemLink {
    side: Side,
    shared: Arc<Mutex<SharedLink>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    A,
    B,
}

impl MemLink {
    /// Create a connected link pair with per-direction fault plans.
    pub fn pair(faults_a_to_b: FaultConfig, faults_b_to_a: FaultConfig) -> (Self, Self) {
        let shared = Arc::new(Mutex::new(SharedLink {
            a_to_b: VecDeque::new(),
            b_to_a: VecDeque::new(),
            connected: true,
            faults_a_to_b,
            faults_b_to_a,
            send_a: 0,
            send_b: 0,
        }));
        (
            Self {
                side: Side::A,
                shared: shared.clone(),
            },
            Self {
                side: Side::B,
                shared,
            },
        )
    }
}

impl FrameLink for MemLink {
    fn send(&mut self, bytes: &[u8]) -> Result<(), LinkError> {
        let mut s = self.shared.lock().map_err(|_| LinkError::Disconnected)?;
        let is_a = self.side == Side::A;
        if !s.connected {
            return Err(LinkError::Disconnected);
        }
        let n = if is_a {
            s.send_a += 1;
            s.send_a
        } else {
            s.send_b += 1;
            s.send_b
        };
        let faults = if is_a {
            s.faults_a_to_b.clone()
        } else {
            s.faults_b_to_a.clone()
        };
        let queue = if is_a { &mut s.a_to_b } else { &mut s.b_to_a };
        if faults.drop.contains(&n) {
            return Ok(());
        }
        let mut frame = bytes.to_vec();
        if faults.corrupt.contains(&n)
            && let Some(last) = frame.last_mut()
        {
            *last ^= 0x01;
        }
        queue.push_back(frame.clone());
        if faults.duplicate.contains(&n) {
            queue.push_back(frame);
        }
        if faults.disconnect_after.contains(&n) {
            s.connected = false;
        }
        Ok(())
    }

    fn recv(&mut self) -> Result<Vec<u8>, LinkError> {
        let mut s = self.shared.lock().map_err(|_| LinkError::Disconnected)?;
        if !s.connected {
            return Err(LinkError::Disconnected);
        }
        let queue = match self.side {
            Side::A => &mut s.b_to_a,
            Side::B => &mut s.a_to_b,
        };
        queue.pop_front().ok_or(LinkError::WouldBlock)
    }

    fn disconnect(&mut self) {
        if let Ok(mut s) = self.shared.lock() {
            s.connected = false;
        }
    }

    fn reconnect(&mut self) {
        if let Ok(mut s) = self.shared.lock() {
            s.connected = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn faults_are_deterministic_and_disconnect_blocks_io() {
        let faults = FaultConfig {
            drop: vec![2],
            corrupt: vec![3],
            duplicate: vec![4],
            disconnect_after: vec![5],
        };
        let (mut a, mut b) = MemLink::pair(faults, FaultConfig::default());
        for i in 1..=4 {
            a.send(&[i]).unwrap();
        }
        assert_eq!(b.recv().unwrap(), vec![1]);
        // Send 2 was dropped; send 3 was corrupted (last byte flipped).
        let mut third = b.recv().unwrap();
        third[0] ^= 0x01;
        assert_eq!(third, vec![3]);
        assert_eq!(b.recv().unwrap(), vec![4]);
        assert_eq!(b.recv().unwrap(), vec![4]); // duplicate

        // A link drop drops in-flight frames and blocks both endpoints.
        a.send(&[5]).unwrap();
        assert!(matches!(a.send(&[6]), Err(LinkError::Disconnected)));
        assert!(matches!(b.recv(), Err(LinkError::Disconnected)));
        b.reconnect();
        assert_eq!(b.recv().unwrap(), vec![5]); // queued before the link drop
        assert!(a.send(&[7]).is_ok());
        assert_eq!(b.recv().unwrap(), vec![7]);
    }
}

// ---------------------------------------------------------------------------
// Real TCP link (M5 control plane)
// ---------------------------------------------------------------------------

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use super::frame::{FRAME_MAGIC, HEADER_LEN, MAX_PAYLOAD, OFF_LEN};

/// Frame-oriented TCP link implementing [`FrameLink`].
///
/// Frames are length-prefixed by the MTR5 header itself (32 bytes + payload),
/// so no extra framing layer is needed; CRC and magic are validated on receive
/// and surfaced as `LinkError::Corrupted` so the channel can ignore them.
pub struct TcpLink {
    stream: TcpStream,
}

impl TcpLink {
    /// Wrap an accepted or connected TCP stream.
    pub fn new(stream: TcpStream, read_timeout: Duration) -> Self {
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(read_timeout));
        Self { stream }
    }

    /// Connect to a remote relay (`host:port`).
    pub fn connect(addr: &str, read_timeout: Duration) -> Result<Self, String> {
        let stream = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
        Ok(Self::new(stream, read_timeout))
    }

    pub fn peer_addr(&self) -> String {
        self.stream
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "unknown".into())
    }
}

fn map_io(e: std::io::Error) -> LinkError {
    match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => LinkError::WouldBlock,
        _ => LinkError::Disconnected,
    }
}

impl FrameLink for TcpLink {
    fn send(&mut self, bytes: &[u8]) -> Result<(), LinkError> {
        self.stream.write_all(bytes).map_err(map_io)?;
        self.stream.flush().map_err(map_io)
    }

    fn recv(&mut self) -> Result<Vec<u8>, LinkError> {
        let mut out = vec![0u8; HEADER_LEN];
        self.stream.read_exact(&mut out).map_err(map_io)?;
        if out[0..4] != FRAME_MAGIC {
            return Err(LinkError::Corrupted);
        }
        let len = u32::from_le_bytes(out[OFF_LEN..OFF_LEN + 4].try_into().expect("4-byte slice"))
            as usize;
        if len > MAX_PAYLOAD {
            return Err(LinkError::Corrupted);
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            self.stream.read_exact(&mut payload).map_err(map_io)?;
        }
        out.extend_from_slice(&payload);
        // Validate header/payload CRC before handing bytes to the channel.
        if super::frame::Frame::decode(&out).is_err() {
            return Err(LinkError::Corrupted);
        }
        Ok(out)
    }

    fn disconnect(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }

    fn reconnect(&mut self) {
        // A TCP stream cannot be reconnected in place; the channel creates a
        // fresh TcpLink and reconstructs the session from the token.
    }
}

#[cfg(test)]
mod tcp_tests {
    use super::*;
    use crate::remote::frame::{Frame, FrameKind};
    use std::net::TcpListener;

    #[test]
    fn tcp_link_roundtrips_a_crc_validated_frame() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut link = TcpLink::new(s, Duration::from_millis(500));
            let got = link.recv().unwrap();
            let frame = Frame::decode(&got).unwrap();
            assert_eq!(frame.payload, b"hello");
            link.send(&Frame::new(FrameKind::Ack, 1, 1, vec![]).unwrap().encode())
                .unwrap();
        });
        let mut client = TcpLink::connect(&addr.to_string(), Duration::from_millis(500)).unwrap();
        client
            .send(
                &Frame::new(FrameKind::Data, 1, 0, b"hello".to_vec())
                    .unwrap()
                    .encode(),
            )
            .unwrap();
        let ack = Frame::decode(&client.recv().unwrap()).unwrap();
        assert_eq!(ack.kind, FrameKind::Ack);
        assert_eq!(ack.ack, 1);
        server.join().unwrap();
    }
}
