//! Observability and failure replay.
//!
//! Dependency direction: `trace` is a pure data layer, referencing no `da` / `transport` / `usb`,
//! so it can be written by Executor and read by log/replay without breaking layering.
//!
//! Currently landed: `ring` (fixed-capacity ring buffer, full implementation + tests).
//! `fail_trace` / `replay` are added here.

pub mod log_entry;
pub mod replay;
pub mod ring;

#[allow(unused_imports)] // used by replay and diagnostic export
pub use log_entry::{EntryLevel, EntryParseError, LogEntry};
#[allow(unused_imports)]
// Skeleton API, for later fail_trace/replay and diagnostic commands
pub use ring::{RingBuffer, RingError, Sequenced};
