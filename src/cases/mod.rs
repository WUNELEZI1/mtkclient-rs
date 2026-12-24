//! Case reasoning layer (M6): offline, deterministic recommendation engine.
//!
//! Consumes the de-identified `CaseRecord` JSONL produced by M4.1 telemetry,
//! applies bounded weighted field matching, and emits explainable path
//! recommendations with confidence and sample counts. No network, no AI, no
//! credentials; low-sample and synthetic seed evidence is always disclosed.
//!
//! See develop/INNOVATION_PLAN.md sections 3, 22.2 and 26.

pub mod cli;
pub mod infer;
mod json;
pub mod model;
pub mod store;
