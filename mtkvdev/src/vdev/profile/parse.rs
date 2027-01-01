//! `key=value` profile text parser and its numeric helpers.

use super::DeviceFault;
use super::DeviceProfile;
use super::layout::default_partitions;

impl DeviceProfile {
    /// Parse from `key=value` text (one per line, `#` starts a comment).
    ///
    /// Partitions use `partition=name:start_lba:size_bytes`; faults use `fault=silent:24`.
    pub fn from_text(text: &str) -> Result<Self, String> {
        let mut p = DeviceProfile::default();
        p.partitions.clear();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| format!("Line {} is missing '=': {}", i + 1, line))?;
            let (k, v) = (k.trim(), v.trim());
            match k {
                "name" => p.name = v.to_string(),
                "hw_code" => p.hw_code = num(v)?.as_num::<u16>(k)?,
                "hw_sub" => p.hw_sub = num(v)?.as_num::<u16>(k)?,
                "hw_ver" => p.hw_ver = num(v)?.as_num::<u16>(k)?,
                "sw_ver" => p.sw_ver = num(v)?.as_num::<u16>(k)?,
                "da_code" => p.da_code = num(v)?.as_num::<u16>(k)?,
                "proto" => p.v6 = matches!(v, "v6" | "V6" | "xml"),
                "safety" => p.safety = num(v)?.as_num::<u32>(k)?,
                "sla" => p.sla_required = truthy(v),
                "brom_auth" => p.brom_auth = truthy(v),
                "preloader_patched" => p.preloader_patched = truthy(v),
                "da_sig_failed" => p.da_sig_failed = truthy(v),
                "emmc_info" => p.emmc_info = truthy(v),
                // EXT_CSD health bytes (JEDEC JESD84-B51). Raw encodings, e.g. 0x01/0x0B.
                "ext_csd.pre_eol" => p.ext_csd_pre_eol = Some(num(v)?.as_num::<u8>(k)?),
                "ext_csd.life_a" => p.ext_csd_life_a = Some(num(v)?.as_num::<u8>(k)?),
                "ext_csd.life_b" => p.ext_csd_life_b = Some(num(v)?.as_num::<u8>(k)?),
                "storage.boot1" => p.storage.boot1 = num(v)?.0,
                "storage.boot2" => p.storage.boot2 = num(v)?.0,
                "storage.user" => p.storage.user = num(v)?.0,
                "storage.rpmb" => p.storage.rpmb = num(v)?.0,
                "storage.block" => p.storage.block = num(v)?.as_num::<u32>(k)?,
                "storage.type" => {
                    p.storage.emmc_type = match v {
                        "emmc" => 0,
                        "ufs" => 1,
                        "sd" => 2,
                        "mmc" => 3,
                        "ufs_card" => 6,
                        other => return Err(format!("Unknown storage.type: {}", other)),
                    }
                }
                "partition" => {
                    let parts: Vec<&str> = v.split(':').collect();
                    if parts.len() != 3 {
                        return Err(format!("partition requires name:start:size: {}", v));
                    }
                    let start = num(parts[1])?.0;
                    let size = num(parts[2])?.0;
                    p.partitions.push((parts[0].to_string(), start, size));
                }
                "fault" => {
                    let parts: Vec<&str> = v.split(':').collect();
                    if parts.len() != 2 {
                        return Err(format!("fault requires kind:at: {}", v));
                    }
                    let at = num(parts[1])?.0;
                    match parts[0] {
                        "silent" => p.faults.push((at as usize, DeviceFault::Silent)),
                        "dead" => p.faults.push((at as usize, DeviceFault::Dead)),
                        "write_dead" => p.faults.push((0, DeviceFault::WriteDead(at))),
                        "write_silent" => p.faults.push((0, DeviceFault::WriteSilent(at))),
                        other => return Err(format!("Unknown fault type: {}", other)),
                    }
                }
                "exploit" => p.exploits.push(v.to_string()),
                "slot" => {
                    p.slot = match v {
                        "none" | "off" | "-" => None,
                        "a" | "A" => Some('a'),
                        "b" | "B" => Some('b'),
                        other => return Err(format!("slot must be a/b/none: {}", other)),
                    }
                }
                "bootctrl" => p.bootctrl = truthy(v),
                "seccfg.lock_state" => p.seccfg_lock_state = num(v)?.as_num::<u32>(k)?,
                "seccfg.dm_verity" => p.seccfg_dm_verity = num(v)?.as_num::<u32>(k)?,
                "seccfg.v3" => p.seccfg_v3 = truthy(v),
                "da1_hardened" => p.da1_hardened = truthy(v),
                // CVE-2022-20069; `cve_20435.*` is a compatibility alias for the historical mistaken id.
                "cve_20069.affected" | "cve_20435.affected" => p.cve_20069_affected = truthy(v),
                "cve_20069.patched" | "cve_20435.patched" => p.cve_20069_patched = truthy(v),
                // DA extensions boot_to status1 injection + acceptance toggle
                "daext.boot_to_status1" => {
                    p.daext_boot_to_status1 = Some(num(v)?.as_num::<u32>(k)?)
                }
                "daext.accept" => p.daext_accept = truthy(v),
                other => return Err(format!("Unknown config item: {}", other)),
            }
        }
        if p.partitions.is_empty() {
            p.partitions = default_partitions();
        }
        p.fit_storage();
        Ok(p)
    }
}

fn truthy(v: &str) -> bool {
    matches!(v, "1" | "true" | "yes" | "on")
}

struct ParsedNum(u64);
impl ParsedNum {
    fn as_num<T: TryFrom<u64>>(&self, key: &str) -> Result<T, String> {
        T::try_from(self.0).map_err(|_| format!("{} value out of range: {}", key, self.0))
    }
}

fn num(v: &str) -> Result<ParsedNum, String> {
    let s = v.trim();
    let h = crate::util::strip_hex_prefix(s);
    let out = if h.len() < s.len() {
        u64::from_str_radix(&h.replace('_', ""), 16).map_err(|e| format!("{}: {}", s, e))?
    } else {
        s.replace('_', "")
            .parse::<u64>()
            .map_err(|e| format!("{}: {}", s, e))?
    };
    Ok(ParsedNum(out))
}
