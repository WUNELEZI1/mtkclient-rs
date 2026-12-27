//! In-house WinUSB driver installation primitives (replaces `wdi-rs` / libwdi).
//!
//! - `inf`: pure-text WinUSB INF generation with strict hardware-ID validation.
//! - `enumerate`: SetupAPI enumeration of the BROM hardware ID.
//! - `catalog`: self-signed code-signing certificate + Authenticode `.cat`
//!   creation via WinTrust / mssign32, with private key destruction afterwards.
//!
//! Everything uses Windows built-in APIs or pure Rust; no MSVC static library,
//! no bundled third-party binary, and no external signing tool is required.

pub(crate) mod inf;

#[cfg(target_os = "windows")]
pub(crate) mod catalog;
#[cfg(target_os = "windows")]
pub(crate) mod cert;
#[cfg(target_os = "windows")]
pub(crate) mod enumerate;
#[cfg(target_os = "windows")]
pub(crate) mod ffi;

#[cfg(target_os = "windows")]
pub(crate) use catalog::create_signed_catalog;
#[cfg(target_os = "windows")]
pub(crate) use enumerate::find_brom_hardware_id;
pub(crate) use inf::{CAT_NAME, INF_NAME};
