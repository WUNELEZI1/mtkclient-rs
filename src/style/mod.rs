//! Unified CLI presentation style (M3).
//!
//! Goal: one consistent visual language for help, errors, progress and audit
//! lines, without pulling in a TUI/GUI dependency. This module is pure and
//! testable; it renders strings and never performs I/O. `output::emit` and the
//! help/audit renderers are the only places that print them.
//!
//! Design:
//! - [`Label`] is a semantic status (ok/warn/error/info/hint) with one stable
//!   tag (`[error]`, `[warn]`, …) and an uppercase form for audit lines. Every
//!   diagnostic uses this vocabulary, so status words never drift between
//!   commands. `Label::plain` is ANSI-free, hence safe for JSON and logs.
//! - [`colors_enabled`] honours the industry-standard `NO_COLOR` convention
//!   (any non-empty value disables ANSI) and non-TTY stdout, so pipes, logs and
//!   GUI callers never receive escape sequences. `color::paint` consults it.

mod label;

pub use label::{Label, colors_enabled, disable_colors};
