//! Remote flashing reliability substrate (M5).
//!
//! Implements the transport-independent half of M5 without any network or
//! real parameters: bounded CRC-protected frames, DA session token +
//! reconnect handshake, and an idempotent chunk channel with cumulative ACK,
//! bounded window/retransmits and disconnect recovery. The existing
//! `ops/checkpoint` write checkpoint remains the authority for safe resume
//! offsets; this layer never silently resumes or bypasses M0 authorization.
//!
//! A future USB-IP / HTTP-TCP control plane implements `link::FrameLink` and
//! plugs into `channel::send_chunks` / `receive_chunks` unchanged.

pub mod channel;
pub mod cli;
pub mod frame;
pub mod link;
pub mod session;
