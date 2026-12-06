//! Compatibility re-export of [`FsError`].
//!
//! The canonical definition now lives in [`crate::error::FsError`]. It was
//! moved out of `fskit` to fix a dependency inversion: the pure crypto/partition
//! layers use this structured error but must not depend on the filesystem-toolkit
//! namespace. This module keeps the old path (`crate::fskit::error::FsError`)
//! source-compatible for the contract stubs and any external call sites.

pub use crate::error::FsError;
