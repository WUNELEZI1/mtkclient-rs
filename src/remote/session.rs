//! DA session state and reconnect handshake (M5).
//!
//! The relay keeps a DA session token across transient link drops. Reconnect
//! requires proving possession of the token and agreeing on the last
//! acknowledged sequence; it never silently resumes past unconfirmed chunks.
//! The existing write checkpoint (`ops/checkpoint`) remains the authority for
//! "is it safe to resume writing at this offset" — this module only guards the
//! transport session.

use super::frame::{Frame, FrameKind};

/// Session lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Handshaking,
    Active,
    Reconnecting,
    Closed,
}

/// Bounded DA relay session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    token: [u8; 16],
    state: SessionState,
    /// Highest contiguously acknowledged data sequence (resume anchor).
    last_ack: u64,
    reconnect_attempts: u32,
    max_reconnect_attempts: u32,
    heartbeat_misses: u32,
    max_heartbeat_misses: u32,
}

impl Session {
    #[allow(dead_code)] // Production session constructor for the future control plane.
    pub fn new(max_reconnect_attempts: u32, max_heartbeat_misses: u32) -> Self {
        let mut token = [0u8; 16];
        fs_toolkit::crypto::rng::fill(&mut token).expect("CSPRNG failure generating session token");
        Self {
            token,
            state: SessionState::Handshaking,
            last_ack: 0,
            reconnect_attempts: 0,
            max_reconnect_attempts,
            heartbeat_misses: 0,
            max_heartbeat_misses: max_heartbeat_misses.max(1),
        }
    }

    /// Construct an explicit token (for deterministic tests and handshake replay).
    pub fn with_token(token: [u8; 16], max_reconnect_attempts: u32) -> Self {
        Self {
            token,
            state: SessionState::Handshaking,
            last_ack: 0,
            reconnect_attempts: 0,
            max_reconnect_attempts,
            heartbeat_misses: 0,
            max_heartbeat_misses: 3,
        }
    }

    #[allow(dead_code)] // Public session API for the future control plane.
    pub const fn state(&self) -> SessionState {
        self.state
    }

    pub const fn last_ack(&self) -> u64 {
        self.last_ack
    }

    #[allow(dead_code)] // Public session API for the future control plane.
    pub const fn token(&self) -> [u8; 16] {
        self.token
    }

    /// Build a Reconnect frame proving token possession and resume anchor.
    pub fn reconnect_frame(&self, seq: u64) -> Result<Frame, String> {
        Frame::new(
            FrameKind::Reconnect,
            seq,
            self.last_ack,
            self.token.to_vec(),
        )
    }

    /// Verify a peer's Reconnect frame. Fails closed on token mismatch or an
    /// ack that tries to advance beyond what we confirmed.
    pub fn verify_reconnect(&self, frame: &Frame) -> Result<(), String> {
        if frame.kind != FrameKind::Reconnect {
            return Err("expected Reconnect frame".into());
        }
        if frame.payload.as_slice() != self.token {
            return Err("session token mismatch".into());
        }
        if frame.ack > self.last_ack {
            return Err("reconnect ack exceeds confirmed sequence".into());
        }
        Ok(())
    }

    /// Transition to Active after a successful handshake or reconnect.
    pub fn activate(&mut self) -> Result<(), String> {
        if !matches!(
            self.state,
            SessionState::Handshaking | SessionState::Reconnecting
        ) {
            return Err(format!("cannot activate session in {:?} state", self.state));
        }
        self.state = SessionState::Active;
        self.reconnect_attempts = 0;
        self.heartbeat_misses = 0;
        Ok(())
    }

    /// Record cumulative acknowledgement; ack must never go backwards.
    pub fn confirm_ack(&mut self, ack: u64) -> Result<(), String> {
        if ack > self.last_ack {
            self.last_ack = ack;
        }
        Ok(())
    }

    /// Record a link drop. Returns Err when reconnect budget is exhausted.
    pub fn on_disconnect(&mut self) -> Result<(), String> {
        if self.state == SessionState::Closed {
            return Err("session already closed".into());
        }
        self.reconnect_attempts += 1;
        if self.reconnect_attempts > self.max_reconnect_attempts {
            self.state = SessionState::Closed;
            return Err("reconnect attempt budget exhausted".into());
        }
        self.state = SessionState::Reconnecting;
        Ok(())
    }

    /// Heartbeat response received; clears miss counter.
    #[allow(dead_code)] // Public session API for the future control plane.
    pub fn heartbeat_ok(&mut self) {
        self.heartbeat_misses = 0;
    }

    /// Heartbeat timeout tick; disconnects after `max_heartbeat_misses`.
    #[allow(dead_code)] // Public session API for the future control plane.
    pub fn heartbeat_missed(&mut self) -> Result<(), String> {
        self.heartbeat_misses += 1;
        if self.heartbeat_misses >= self.max_heartbeat_misses {
            return self.on_disconnect();
        }
        Ok(())
    }

    #[allow(dead_code)] // Public session API for the future control plane.
    pub fn close(&mut self) {
        self.state = SessionState::Closed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_requires_token_and_valid_ack() {
        let mut s = Session::with_token([7u8; 16], 3);
        s.activate().unwrap();
        s.confirm_ack(5).unwrap();
        s.on_disconnect().unwrap();
        assert_eq!(s.state(), SessionState::Reconnecting);
        let ok = s.reconnect_frame(9).unwrap();
        s.verify_reconnect(&ok).unwrap();
        s.activate().unwrap();
        assert_eq!(s.state(), SessionState::Active);
        assert_eq!(s.last_ack(), 5);

        let mut bad_token = ok.clone();
        bad_token.payload[0] ^= 0x01;
        assert!(s.verify_reconnect(&bad_token).is_err());
        let mut bad_ack = ok.clone();
        bad_ack.ack = 6;
        assert!(s.verify_reconnect(&bad_ack).is_err());
    }

    #[test]
    fn reconnect_budget_is_bounded() {
        let mut s = Session::with_token([1u8; 16], 1);
        s.activate().unwrap();
        assert!(s.on_disconnect().is_ok());
        assert!(s.on_disconnect().is_err());
        assert_eq!(s.state(), SessionState::Closed);
    }

    #[test]
    fn heartbeat_misses_trigger_disconnect() {
        let mut s = Session::with_token([2u8; 16], 2);
        s.activate().unwrap();
        assert!(s.heartbeat_missed().is_ok());
        s.heartbeat_ok();
        assert!(s.heartbeat_missed().is_ok());
        assert!(s.heartbeat_missed().is_ok());
        assert!(s.heartbeat_missed().is_ok());
        assert_eq!(s.state(), SessionState::Reconnecting);
    }
}
