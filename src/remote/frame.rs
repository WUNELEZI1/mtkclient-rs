//! Bounded, checksummed control/data frames for remote flashing (M5).
//!
//! Wire format (little-endian, fixed 32-byte header):
//!   magic(4) = "MTR5", version(2) = 1, flags(2), seq(8), ack(8), len(4), crc(4)
//! where crc covers header (with crc field zeroed) + payload.
//!
//! Design rules:
//! - CRC32 detects corruption before any byte reaches the upper layer.
//! - Sequence numbers are monotonic u64; `ack` confirms the highest
//!   contiguous sequence received.
//! - Payload is bounded (64 KiB) so a broken peer cannot exhaust memory.

use crate::ops::checkpoint::crc32;

pub const FRAME_MAGIC: [u8; 4] = *b"MTR5";
pub const FRAME_VERSION: u16 = 1;
pub const HEADER_LEN: usize = 32;
pub const MAX_PAYLOAD: usize = 64 * 1024;

const OFF_VERSION: usize = 4;
const OFF_FLAGS: usize = 6;
const OFF_SEQ: usize = 8;
const OFF_ACK: usize = 16;
pub const OFF_LEN: usize = 24;
const OFF_CRC: usize = 28;

/// Frame kind (encoded in the flags field).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    /// Idempotent data chunk (may be retransmitted safely).
    Data,
    /// Cumulative acknowledgement of `ack` sequence.
    Ack,
    /// Session heartbeat (no payload).
    Heartbeat,
    /// Reconnect handshake carrying the session token.
    Reconnect,
    /// Graceful close.
    Close,
}

impl FrameKind {
    pub const fn code(self) -> u16 {
        match self {
            Self::Data => 1,
            Self::Ack => 2,
            Self::Heartbeat => 3,
            Self::Reconnect => 4,
            Self::Close => 5,
        }
    }

    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            1 => Some(Self::Data),
            2 => Some(Self::Ack),
            3 => Some(Self::Heartbeat),
            4 => Some(Self::Reconnect),
            5 => Some(Self::Close),
            _ => None,
        }
    }
}

/// One decoded frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: FrameKind,
    pub seq: u64,
    pub ack: u64,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(kind: FrameKind, seq: u64, ack: u64, payload: Vec<u8>) -> Result<Self, String> {
        if payload.len() > MAX_PAYLOAD {
            return Err(format!(
                "frame payload {} exceeds {MAX_PAYLOAD}",
                payload.len()
            ));
        }
        if kind != FrameKind::Data && kind != FrameKind::Reconnect && !payload.is_empty() {
            return Err("only Data/Reconnect frames may carry payload".into());
        }
        if kind == FrameKind::Reconnect && payload.len() != 16 {
            return Err("Reconnect frame must carry a 16-byte session token".into());
        }
        Ok(Self {
            kind,
            seq,
            ack,
            payload,
        })
    }

    /// Encode into a single wire buffer with CRC32 protection.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.extend_from_slice(&FRAME_MAGIC);
        out.extend_from_slice(&FRAME_VERSION.to_le_bytes());
        out.extend_from_slice(&self.kind.code().to_le_bytes());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&self.ack.to_le_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // CRC placeholder
        out.extend_from_slice(&self.payload);
        let crc = crc32(&out);
        out[OFF_CRC..OFF_CRC + 4].copy_from_slice(&crc.to_le_bytes());
        out
    }

    /// Decode and validate magic, version, kind, length and CRC.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < HEADER_LEN {
            return Err("frame shorter than header".into());
        }
        if bytes[0..4] != FRAME_MAGIC {
            return Err("bad frame magic".into());
        }
        let version = u16::from_le_bytes([bytes[OFF_VERSION], bytes[OFF_VERSION + 1]]);
        if version != FRAME_VERSION {
            return Err(format!("unsupported frame version {version}"));
        }
        let kind =
            FrameKind::from_code(u16::from_le_bytes([bytes[OFF_FLAGS], bytes[OFF_FLAGS + 1]]))
                .ok_or("unknown frame kind")?;
        let seq = u64::from_le_bytes(bytes[OFF_SEQ..OFF_SEQ + 8].try_into().unwrap());
        let ack = u64::from_le_bytes(bytes[OFF_ACK..OFF_ACK + 8].try_into().unwrap());
        let len = u32::from_le_bytes(bytes[OFF_LEN..OFF_LEN + 4].try_into().unwrap()) as usize;
        let crc = u32::from_le_bytes(bytes[OFF_CRC..OFF_CRC + 4].try_into().unwrap());
        if len > MAX_PAYLOAD || bytes.len() != HEADER_LEN + len {
            return Err("bad frame length".into());
        }
        if kind != FrameKind::Data && kind != FrameKind::Reconnect && len != 0 {
            return Err("non-Data frame carries payload".into());
        }
        if kind == FrameKind::Reconnect && len != 16 {
            return Err("Reconnect frame must carry a 16-byte session token".into());
        }
        let mut check = bytes[..HEADER_LEN].to_vec();
        check[OFF_CRC..OFF_CRC + 4].fill(0);
        check.extend_from_slice(&bytes[HEADER_LEN..]);
        if crc32(&check) != crc {
            return Err("frame CRC mismatch".into());
        }
        Ok(Self {
            kind,
            seq,
            ack,
            payload: bytes[HEADER_LEN..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_and_crc() {
        let f = Frame::new(FrameKind::Data, 7, 6, vec![1, 2, 3, 4]).unwrap();
        let bytes = f.encode();
        assert_eq!(bytes.len(), HEADER_LEN + 4);
        let decoded = Frame::decode(&bytes).unwrap();
        assert_eq!(decoded, f);
        assert_eq!(decoded.seq, 7);
        assert_eq!(decoded.ack, 6);
        let mut bad = bytes.clone();
        bad[HEADER_LEN] ^= 0x01;
        assert!(Frame::decode(&bad).is_err());
    }

    #[test]
    fn rejects_oversized_and_invalid_frames() {
        assert!(Frame::new(FrameKind::Data, 1, 0, vec![0; MAX_PAYLOAD + 1]).is_err());
        assert!(Frame::new(FrameKind::Ack, 1, 0, vec![1]).is_err());
        assert!(Frame::decode(&[0u8; 4]).is_err());
        let mut f = Frame::new(FrameKind::Data, 1, 0, vec![1]).unwrap().encode();
        f[0] = b'X';
        assert!(Frame::decode(&f).is_err());
    }
}
