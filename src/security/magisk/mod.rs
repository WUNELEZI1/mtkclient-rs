//! Experimental Magisk boot patcher (in-house magiskboot via `fs_toolkit`).
//!
//! - `builtin`: checksum-validated compressed bundle of the latest stable components.
//! - `release`: latest stable release lookup on GitHub with China-friendly proxies.
//! - `payload`: strict allowlist extraction of arm64 injectable binaries from the APK.
//! - `http`: minimal WinHTTP HTTPS GET (system trust store, no redirects).
//! - `boot`: boot v0~v4 inspection, ramdisk injection and deterministic repack.

pub mod boot;
pub mod boot_meta;
pub mod builtin;
pub mod extras;
pub mod http;
pub mod payload;
pub mod release;
