//! Observability and failure replay (Phase 3 skeleton).
//!
//! Dependency direction: `trace` is a pure data layer, referencing no `da` / `transport` / `usb`,
//! so it can be written by Executor and read by log/replay without breaking layering.
//!
//! Currently landed: `ring` (fixed-capacity ring buffer, full implementation + tests).
//! Phase 3.2 adds `fail_trace` / `replay` here.

pub mod log_entry;
pub mod replay;
pub mod ring;

#[allow(unused_imports)] // used by Phase 3.2 replay and diagnostic export
pub use log_entry::{EntryLevel, EntryParseError, LogEntry};
#[allow(unused_imports)]
// Phase 3 skeleton API, for later fail_trace/Replay and diagnostic commands
pub use ring::{RingBuffer, RingError, Sequenced};
