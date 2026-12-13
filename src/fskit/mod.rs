//! Filesystem-toolkit consumer contract (`fskit`).
//!
//! This module is the **consumer side** of the future FsToolkit-rs integration.
//! It deliberately does not depend on the frozen `crate::fs` module (which only
//! generates minimal ext4/f2fs images for `erase_data`); instead it defines the
//! capabilities mtkclient-rs needs from a filesystem/container library, the
//! absolute-defense rules those capabilities must obey, and a stub backend that
//! fails loudly instead of fabricating success.
//!
//! Status: contract + guards + stub are live. No behaviour of existing commands
//! changes while the real FsToolkit backend is not wired as a dependency; the
//! default backend reports every capability as `Unsupported` and never
//! fabricates success. Note that `fs_toolkit-rs` has since implemented the raw
//! ext4/fscrypt hooks (commit `5fee88fa`); this layer stays a stub only because
//! no build-time dependency on it exists yet (see `fscrypt_resolver` docs).
//!
//! Dependency direction: `fskit` depends on the neutral [`mod@crate::error`] module
//! (where `FsError` now lives) and pure helpers (`crate::crypto::hash`,
//! `crate::util`); it never touches USB / DA / Session. `crate::fskit::error`
//! remains a compatibility re-export of `crate::error::FsError`.
//!
//! `dead_code` is allowed at module scope: the contract, guards and stub are
//! established first (with their own tests); the CLI / simulator wiring that
//! consumes them lands in a follow-up phase. This is intentional staged rollout,
//! not abandoned code — same convention as `cmd::spec` and `dynpart`.

#![allow(dead_code)]

pub mod backend;
pub mod capability;
pub mod error;
pub mod fs_backend;
pub mod fscrypt_resolver;
pub mod guard;
pub mod key_provider;
pub mod resolver;
pub mod static_key;
pub mod stub;
pub mod toolkit;
pub mod types;

#[cfg(test)]
mod tests;

#[allow(unused_imports)]
pub use backend::FsToolkitBackend;
#[allow(unused_imports)]
pub use capability::FsToolkit;
#[allow(unused_imports)]
pub use error::FsError;
#[allow(unused_imports)]
pub use fs_backend::{FsBackend, UnimplementedFsBackend};
#[allow(unused_imports)]
pub use fscrypt_resolver::{FscryptResolver, UnimplementedFscryptResolver};
#[allow(unused_imports)]
pub use key_provider::{KeyProvider, UnimplementedKeyProvider};
#[allow(unused_imports)]
pub use resolver::FsToolkitFscryptResolver;
#[allow(unused_imports)]
pub use static_key::StaticKeyProvider;
#[allow(unused_imports)]
pub use stub::UnimplementedToolkit;
#[allow(unused_imports)]
pub use toolkit::FsToolkitApi;
