//! V3 plaintext structure types — re-exported from `fs_toolkit::image::mtk::seccfg`.

#[allow(unused_imports)]
pub use fs_toolkit::image::mtk::seccfg::{
    IMG_ENTRY_SIZE, LockState, PLAIN_HEAD_LEN, STATUS_COMPLETE, SecCfgPlain as Plain,
};
/// `seccfg_ext` length used by the V3 plaintext writer.
#[allow(dead_code)]
pub(crate) const EXT_LEN: usize = 0x1004;
