//! SecCfg V4 structure — parsing delegated to `fs_toolkit::image::mtk::seccfg`.

use fs_toolkit::image::mtk::seccfg as tk;

/// SecCfg V4 parsing facade matching the legacy project type.
pub(crate) struct SecCfgV4 {
    pub(crate) magic: u32,
    pub(crate) seccfg_ver: u32,
    pub(crate) seccfg_size: u32,
    pub(crate) lock_state: u32,
    pub(crate) dm_verity_state: u32,
    pub(crate) sboot_runtime: u32,
    pub(crate) endflag: u32,
    pub(crate) hwtype: String,
}

impl SecCfgV4 {
    pub(crate) const MAGIC: u32 = tk::SECCFG_V4_MAGIC;
    #[allow(dead_code)]
    pub(crate) const ENDFLAG: u32 = tk::SECCFG_ENDFLAG;

    pub(crate) fn parse(data: &[u8]) -> Result<SecCfgV4, String> {
        let v4 = tk::SecCfgV4::parse(data).map_err(|e| e.to_string())?;
        Ok(SecCfgV4 {
            magic: v4.magic,
            seccfg_ver: v4.seccfg_ver,
            seccfg_size: v4.seccfg_size,
            lock_state: v4.lock_state,
            dm_verity_state: v4.dm_verity_state,
            sboot_runtime: v4.sboot_runtime,
            endflag: v4.endflag,
            hwtype: v4.hwtype,
        })
    }
}
