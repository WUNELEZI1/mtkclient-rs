//! Command specification registry — the single source of truth for command names,
//! aliases, grouping and audience.
//!
//! Design notes:
//! - The canonical names are the short mtkclient-compatible tokens (`r`, `w`, `e`,
//!   `printgpt`, ...). They keep byte-for-byte compatibility with the existing
//!   dispatcher — this module does NOT change command behaviour.
//! - Human-friendly long aliases (`read`, `write`, `erase`, `generatekeys`, ...)
//!   are resolved to the canonical token before dispatch, so novices and scripts
//!   can use descriptive names while developers keep the terse ones.
//! - `zyb` / `xml` / `rpmb` remain two-level command families; their sub-commands
//!   are validated by the existing `validate_command`, not duplicated here.
//! - Pure data + pure functions only: no I/O, no device access, cheap to unit-test.
//!
//! File layout (each file stays well under the 500-line rule):
//! - `schema.rs`   — `CommandGroup` / `RiskTier` / `Audience` / `CommandSpec`
//! - `registry.rs` — the `COMMANDS` data table
//! - `parse.rs`    — lookup / canonicalize / suggest helpers
//! - `render.rs`   — JSON and human-readable table rendering
//! - `tests.rs`    — unit tests
//!
//! `dead_code` is allowed in every submodule: C1 establishes the registry first, and
//! C2 (alias normalization) / C3 (layered help) consume these APIs in follow-up
//! commits. This is intentional staged rollout, not abandoned code.

#[path = "spec/schema.rs"]
mod schema;

#[path = "spec/registry.rs"]
mod registry;

#[path = "spec/parse.rs"]
mod parse;

#[path = "spec/render.rs"]
mod render;

#[cfg(test)]
#[path = "spec/tests.rs"]
mod tests;

// Re-exports keep the historical `crate::cmd::spec::<item>` paths stable after the
// split. `unused_imports` is allowed for the same reason as `dead_code` above: the
// registry is a staged-rollout API whose consumers land in follow-up commits.
#[allow(unused_imports)]
pub use parse::{by_group, canonicalize, canonicalize_ref, is_known, lookup, suggest};
#[allow(unused_imports)]
pub use registry::COMMANDS;
#[allow(unused_imports)]
pub use render::{
    audience_token, audience_visible, format_table, format_table_filtered, to_json,
    to_json_filtered,
};
#[allow(unused_imports)]
pub use schema::{Audience, CommandGroup, CommandSpec, RiskTier};

// Only the tests reach the escaping helper directly; it stays crate-private.
#[cfg(test)]
pub(crate) use render::json_escape;
