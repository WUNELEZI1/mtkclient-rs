//! Authorization sandbox: role-based, operation-aware, confidence-driven access
//! control for every state-changing device operation.
//!
//! This module evolved from `confirm`. It deliberately contains only pure,
//! dependency-free logic so identification and policy can be exhaustively unit
//! tested offline. The interactive prompt (`confirm::DangerConfirm`) and future
//! token/hardware backends plug in later as authorization *backends*; the
//! decision of *what level is required* is owned exclusively by `policy`.
//!
//! Roadmap: M0 lands the vocabulary + identification + policy. M0-F mirrors the
//! safety invariants in Lean 4. Later milestones route every write/erase/format
//! through a single `Authorizer::check(capability)` entry point.

// This is newly-landed M0 foundation. Its types are exercised by unit tests and
// will be wired into command handlers in the same milestone; until then the
// compiler would flag the not-yet-consumed surface as dead code.
#![allow(dead_code)]
#![allow(unused_imports)]

pub mod authorizer;
pub mod content;
pub mod identify;
pub mod overrides;
pub mod policy;
pub mod role;

// Real-device regression corpus (ZYB firmware library). Test-only: the fixture
// data has no production cost and never ships in the release binary.
#[cfg(test)]
mod zyb_regression;

pub use authorizer::{
    AuthBackend, AuthError, AuthGrant, Authorizer, DenyBackend, authorize_direct, deny_authorizer,
    direct_confirmation, scope_key,
};
pub use identify::{Identification, Signal, SignalStrength, classify};
pub use policy::{apply_override, capability_for, required_level};
pub use role::{AuthLevel, Capability, Confidence, Operation, Resource, Role};
