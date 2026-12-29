//! Extract only the injectable arm64 Magisk components from an official APK.
//!
//! The full Magisk APK (~10 MiB) contains DEX code, resources, four ABI trees,
//! and a bundled `libmagiskboot.so`. We deliberately ignore all of those:
//! `fs_toolkit::image::bootimg` + `archive::cpio` is our own magiskboot, and
//! only three arm64 binaries are actually placed into the boot ramdisk.

use fs_toolkit::archive::zip::ZipArchive;
use fs_toolkit::fs_toolkit_base::Zeroize;
use fs_toolkit::io::MemImage;

use super::builtin;
use super::release::{
    MAX_APK_BYTES, MagiskRelease, download_apk, download_candidates, fetch_latest_release,
    stable_tag_is_newer,
};
use crate::crypto::hash::Sha256;

/// Strict allowlist of APK entries that may be extracted for injection.
const ENTRY_MAGISKINIT: &str = "lib/arm64-v8a/libmagiskinit.so";
const ENTRY_MAGISK: &str = "lib/arm64-v8a/libmagisk.so";
const ENTRY_INIT_LD: &str = "lib/arm64-v8a/libinit-ld.so";

pub(super) const MIN_COMPONENT: usize = 1024;
pub(super) const MAX_COMPONENT: usize = 4 * 1024 * 1024;

/// The three arm64 binaries needed by Magisk's ramdisk init chain.
#[derive(Debug, Clone)]
pub struct MagiskPayload {
    /// Replaces `/init` in the ramdisk (0750).
    pub magiskinit: Vec<u8>,
    /// Stored as `overlay.d/sbin/magisk.xz` (0644).
    pub magisk: Vec<u8>,
    /// Stored as `overlay.d/sbin/init-ld.xz` (0644).
    pub init_ld: Vec<u8>,
    /// Release tag or local APK label for reporting.
    pub source: String,
}

impl Drop for MagiskPayload {
    fn drop(&mut self) {
        // "Clean binaries after patching": payload bytes live only in memory and
        // are wiped as soon as patching no longer needs them.
        self.magiskinit.zeroize_self();
        self.magisk.zeroize_self();
        self.init_ld.zeroize_self();
    }
}

fn read_checked(
    archive: &ZipArchive,
    io: &mut MemImage<&[u8]>,
    name: &str,
) -> Result<Vec<u8>, String> {
    let entry = archive
        .find(name)
        .ok_or_else(|| format!("Magisk APK is missing {name}"))?;
    let size = entry.uncompressed_size as usize;
    if !(MIN_COMPONENT..=MAX_COMPONENT).contains(&size) {
        return Err(format!(
            "Unexpected size for {name}: {size} bytes (expected {MIN_COMPONENT}..{MAX_COMPONENT})"
        ));
    }
    archive
        .read(io, name, true)
        .map_err(|e| format!("Failed to decompress {name}: {e}"))
}

/// Extract the three injectable components from raw APK bytes.
pub fn from_apk_bytes(bytes: &[u8], source: impl Into<String>) -> Result<MagiskPayload, String> {
    if bytes.len() > MAX_APK_BYTES {
        return Err("Magisk APK exceeds size limit".into());
    }
    let mut io = MemImage::new(bytes);
    let archive =
        ZipArchive::open(&mut io).map_err(|e| format!("Invalid Magisk APK (ZIP): {e}"))?;
    let magiskinit = read_checked(&archive, &mut io, ENTRY_MAGISKINIT)?;
    let magisk = read_checked(&archive, &mut io, ENTRY_MAGISK)?;
    let init_ld = read_checked(&archive, &mut io, ENTRY_INIT_LD)?;
    Ok(MagiskPayload {
        magiskinit,
        magisk,
        init_ld,
        source: source.into(),
    })
}

/// Load from a local APK file supplied by the user (`--magisk-apk`).
pub fn from_apk_file(path: &std::path::Path) -> Result<MagiskPayload, String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("Cannot read Magisk APK {}: {e}", path.display()))?;
    let label = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "local-apk".into());
    from_apk_bytes(&bytes, label)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn builtin_fallback(note: &str) -> Result<MagiskPayload, String> {
    let mut payload = builtin::load()
        .map_err(|e| format!("{note}; embedded Magisk bundle fallback also failed: {e}"))?;
    payload.source = format!("builtin:{} ({note})", builtin::BUILTIN_TAG);
    Ok(payload)
}

fn resolve_online<F, G>(fetch: F, download: G) -> Result<MagiskPayload, String>
where
    F: FnOnce() -> Result<MagiskRelease, String>,
    G: FnOnce(&MagiskRelease) -> Result<Vec<u8>, String>,
{
    let builtin_tag = builtin::BUILTIN_TAG;
    let release = match fetch() {
        Ok(release) => release,
        Err(_) => return builtin_fallback("github check failed"),
    };
    if !stable_tag_is_newer(&release.tag, builtin_tag) {
        let mut payload =
            builtin::load().map_err(|e| format!("embedded Magisk bundle invalid: {e}"))?;
        payload.source = if release.tag == builtin_tag {
            format!("builtin:{builtin_tag} (latest)")
        } else {
            format!("builtin:{builtin_tag} (github={})", release.tag)
        };
        return Ok(payload);
    }

    match download(&release) {
        Ok(mut bytes) => {
            if release.size > 0 && bytes.len() as u64 != release.size {
                let len = bytes.len();
                bytes.zeroize_self();
                return builtin_fallback(&format!(
                    "newer {} APK size mismatch (expected {}, got {len})",
                    release.tag, release.size
                ));
            }
            if let Some(expected) = &release.sha256 {
                let actual = hex(&Sha256::digest(&bytes));
                if !actual.eq_ignore_ascii_case(expected) {
                    bytes.zeroize_self();
                    return builtin_fallback(&format!("newer {} APK digest mismatch", release.tag));
                }
            }
            let extracted = from_apk_bytes(&bytes, &release.tag);
            bytes.zeroize_self();
            match extracted {
                Ok(payload) => Ok(payload),
                Err(_) => builtin_fallback("newer release APK extraction failed"),
            }
        }
        Err(_) => builtin_fallback("newer release download failed"),
    }
}

/// Resolve a payload in this order:
/// 1. `--magisk-apk` local file;
/// 2. GitHub latest stable release: only if strictly newer than the embedded
///    bundle is the APK downloaded (with mirrored fallback);
/// 3. otherwise the validated embedded bundle (also used when GitHub or a
///    newer download is unreachable, so patching stays deterministic/offline-capable).
pub fn resolve(
    apk_path: Option<&std::path::Path>,
    timeout_ms: u64,
) -> Result<MagiskPayload, String> {
    if let Some(path) = apk_path {
        return from_apk_file(path);
    }
    resolve_online(
        || fetch_latest_release(timeout_ms),
        |release| download_apk(&download_candidates(&release.apk_url), timeout_ms),
    )
}

#[cfg(test)]
mod tests {
    use super::super::release::MagiskRelease;
    use super::*;

    fn build_test_apk(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        for (name, data) in entries {
            let crc = crate::util::crc32(data);
            let name_bytes = name.as_bytes();
            buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes()); // local header
            buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
            buf.extend_from_slice(&0u16.to_le_bytes()); // flags
            buf.extend_from_slice(&0u16.to_le_bytes()); // stored
            buf.extend_from_slice(&0u16.to_le_bytes()); // time
            buf.extend_from_slice(&0u16.to_le_bytes()); // date
            buf.extend_from_slice(&crc.to_le_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes()); // extra
            buf.extend_from_slice(name_bytes);
            buf.extend_from_slice(data);
        }
        let cd_start = buf.len() as u32;
        let mut offsets = Vec::new();
        let mut cur = 0u32;
        for (name, data) in entries {
            offsets.push(cur);
            cur += 30 + name.len() as u32 + data.len() as u32;
        }
        for (idx, (name, data)) in entries.iter().enumerate() {
            let crc = crate::util::crc32(data);
            let name_bytes = name.as_bytes();
            buf.extend_from_slice(&0x0201_4b50u32.to_le_bytes()); // central dir
            buf.extend_from_slice(&20u16.to_le_bytes());
            buf.extend_from_slice(&20u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&crc.to_le_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&offsets[idx].to_le_bytes());
            buf.extend_from_slice(name_bytes);
        }
        let cd_size = buf.len() as u32 - cd_start;
        buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes()); // EOCD
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_start.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf
    }

    #[test]
    fn extracts_only_allowlisted_components() {
        let init = vec![0x11u8; 2048];
        let magisk = vec![0x22u8; 4096];
        let ld = vec![0x33u8; 1024];
        let apk = build_test_apk(&[
            ("assets/boot_patch.sh", &[b'#'; 2048]),
            (ENTRY_MAGISKINIT, &init),
            (ENTRY_MAGISK, &magisk),
            (ENTRY_INIT_LD, &ld),
            ("lib/armeabi-v7a/libmagisk.so", &[0x44; 2048]),
        ]);
        let payload = from_apk_bytes(&apk, "v31.1").unwrap();
        assert_eq!(payload.magiskinit, init);
        assert_eq!(payload.magisk, magisk);
        assert_eq!(payload.init_ld, ld);
        assert_eq!(payload.source, "v31.1");
    }

    #[test]
    fn rejects_missing_or_undersized_components() {
        let apk = build_test_apk(&[(ENTRY_MAGISKINIT, &[0x11; 2048])]);
        assert!(from_apk_bytes(&apk, "test").is_err());
        let small = build_test_apk(&[
            (ENTRY_MAGISKINIT, &[0x11; 10]),
            (ENTRY_MAGISK, &[0x22; 2048]),
            (ENTRY_INIT_LD, &[0x33; 1024]),
        ]);
        assert!(from_apk_bytes(&small, "test").is_err());
    }

    fn test_release(tag: &str, size: u64) -> MagiskRelease {
        MagiskRelease {
            tag: tag.into(),
            apk_name: format!("Magisk-{tag}.apk"),
            apk_url: format!(
                "https://github.com/topjohnwu/Magisk/releases/download/{tag}/Magisk-{tag}.apk"
            ),
            size,
            sha256: None,
        }
    }

    fn test_apk() -> Vec<u8> {
        build_test_apk(&[
            (ENTRY_MAGISKINIT, &vec![0x11u8; 2048]),
            (ENTRY_MAGISK, &vec![0x22u8; 4096]),
            (ENTRY_INIT_LD, &vec![0x33u8; 1024]),
        ])
    }

    #[test]
    fn uses_builtin_when_github_has_same_or_older_release() {
        let same = test_release(builtin::BUILTIN_TAG, 0);
        let payload =
            resolve_online(|| Ok(same), |_| panic!("must not download same version")).unwrap();
        assert!(payload.source.starts_with("builtin:v31.1"));
        assert_eq!(payload.magiskinit.len(), 184_376);

        let older = test_release("v31.0", 0);
        let payload =
            resolve_online(|| Ok(older), |_| panic!("must not download older version")).unwrap();
        assert!(payload.source.contains("builtin:v31.1"));
    }

    #[test]
    fn downloads_only_a_strictly_newer_release() {
        let apk = test_apk();
        let rel = test_release("v32.0", apk.len() as u64);
        let payload = resolve_online(|| Ok(rel), |_| Ok(apk.clone())).unwrap();
        assert_eq!(payload.source, "v32.0");
        assert_eq!(payload.magisk.len(), 4096);
    }

    #[test]
    fn falls_back_to_builtin_when_check_or_newer_download_fails() {
        let payload = resolve_online(|| Err("offline".into()), |_| panic!("no download")).unwrap();
        assert!(
            payload
                .source
                .contains("builtin:v31.1 (github check failed)")
        );

        let rel = test_release("v32.0", 100);
        let payload = resolve_online(|| Ok(rel), |_| Err("mirror down".into())).unwrap();
        assert!(
            payload
                .source
                .contains("builtin:v31.1 (newer release download failed)")
        );

        let rel = test_release("v32.0", 123);
        let payload = resolve_online(|| Ok(rel), |_| Ok(test_apk())).unwrap();
        assert!(payload.source.contains("size mismatch"));

        let rel = test_release("v32.0", 3);
        let payload = resolve_online(|| Ok(rel), |_| Ok(b"bad".to_vec())).unwrap();
        assert!(payload.source.contains("extraction failed"));

        let apk = test_apk();
        let mut rel = test_release("v32.0", apk.len() as u64);
        rel.sha256 = Some("0".repeat(64));
        let payload = resolve_online(|| Ok(rel), |_| Ok(apk.clone())).unwrap();
        assert!(payload.source.contains("digest mismatch"));
    }
}
