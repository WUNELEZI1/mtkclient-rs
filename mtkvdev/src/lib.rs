//! `mtkvdev` — offline MediaTek virtual device (software emulation of MTK firmware).
//!
//! This crate is the **device side** of the BROM / Preloader / XFlash protocol.
//! It parses host bytes with an explicit byte-at-a-time state machine and
//! produces device responses, so a host tool (mtkclient-rs) can complete the full
//! `connect → DA upload → storage open → read/write/erase` flow with no hardware.
//!
//! Layout:
//! - [`vdev`]: virtual device, profiles, byte-stream port, chaos/fault injection;
//! - [`emu`]: CPU/GPU accelerated kernels used for bulk checksums and pattern
//!   fills (the "compute inside the emulated firmware" part);
//! - [`bridge`]: expose a device over stdio/TCP (`mtkvdev serve`), so the
//!   emulator can run out-of-process.
//!
//! The crate is deliberately independent of mtkclient-rs: it owns its wire
//! constants, image builders and hashing helpers.

pub mod bridge;
pub mod emu;
pub mod os;
pub mod port;
pub mod synthetic;
mod util;
pub mod vdev;
pub mod wire;

pub use port::{PortError, StreamPort};
pub use vdev::{
    ChaosConfig, DeviceFault, DeviceProfile, StorageProfile, VirtualDevice, exploit_id,
};
