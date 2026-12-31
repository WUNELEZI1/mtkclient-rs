//! System-level support: chip catalog, compression, configuration, paths and
//! on-device data (`sdata.json`) resolution.
//!
//! - `chips_generated` — auto-generated chip table from mtkclient's `brom_config.py`
//!   (do not edit by hand); maps `hw_code` → DA loader, watchdog, SEJ base and pointer pairs.
//! - `config` — `ChipConfig` and related configuration types.
//! - `sdata` — resolves chip-specific payload paths from on-device data, with a
//!   fallback to the built-in `chip.loader`.
//! - `compress` / `paths` — compression helpers and path conventions.

pub mod chips_generated;
pub mod compress;
pub mod config;
pub mod paths;
pub mod profile;
pub mod sdata;
