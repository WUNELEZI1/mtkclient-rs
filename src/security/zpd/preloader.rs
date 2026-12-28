//! MediaTek preloader fingerprint extraction and known ZPD fingerprints.
//!
//! Preloaders carry a `MTK_BLOADER_INFO_vNN` block, the board name, and the
//! compile pipeline's workspace/build-time strings (for example
//! `Hera_release`, `20251027-125300`). Combined with the full-image SHA-256
//! these identify a firmware far more precisely than a board name alone.

use crate::crypto::hash::Sha256;

/// One exact preloader fingerprint with its verified ZPD model mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreloaderFingerprint {
    pub sha256: &'static str,
    pub board: &'static str,
    pub project: &'static str,
    pub build_time: &'static str,
    pub models: &'static [&'static str],
}

/// Known preloader fingerprints from the ZPD firmware corpus.
pub const KNOWN_FINGERPRINTS: &[PreloaderFingerprint] = &[
    PreloaderFingerprint {
        sha256: "5acf155ae4c2ac820f7a9ea5c87501b061e1794a50b50f0cece6ddad35ff2cb7",
        board: "tb8788p1_64_bsp_k419",
        project: "ZPD12_release",
        build_time: "20240611-144409",
        models: &["ZPD1201"],
    },
    PreloaderFingerprint {
        sha256: "f6e46616548cd8eb871d50f5f20528262e5a438c40e35f6630fba0c85eb98e59",
        board: "tb8788p1_64_bsp_k419",
        project: "ZPD12_release",
        build_time: "20251203-012301",
        models: &["ZPD1201"],
    },
    PreloaderFingerprint {
        sha256: "91a0417e4a8d8c6817e421b53fafa42e7b944228a9102240ac4683cf28cad329",
        board: "tb8788p1_64_wifi_k419",
        project: "ZEUS_release",
        build_time: "20251203-011933",
        models: &["ZPD1202", "ZPD1221"],
    },
    PreloaderFingerprint {
        sha256: "42cf79b1d8921f957e4a0d3173144ad84c2533a6669c726de065e1d3d98adb7d",
        board: "tb8788p1_64_wifi_k419",
        project: "ZEUS_release",
        build_time: "20260212-160006",
        models: &["ZPD1202", "ZPD1221"],
    },
    PreloaderFingerprint {
        sha256: "e5e8d56e23d891d682b296da399197167785cfe21afe3d84cfa4089ba6c1f0dc",
        board: "k69v1_64_k419",
        project: "Hera_release",
        build_time: "20251027-125300",
        models: &["ZPD1203"],
    },
    PreloaderFingerprint {
        sha256: "fb28f04eff9c00cb5e37e222de9eaa5927806c5ee37731ba85408d2771620f96",
        board: "tb8786p1_64_k510_wifi",
        project: "Musepromax_release",
        build_time: "20250225-153509",
        models: &["ZPD1272"],
    },
    PreloaderFingerprint {
        sha256: "6ab6ad11b85267ca07475083cdb5c9151a5462d4eb37b332cde41cfc05ea8cc5",
        board: "tb8786p1_64_k510_wifi",
        project: "Musepromax_release",
        build_time: "20260226-151312",
        models: &["ZPD1272"],
    },
    PreloaderFingerprint {
        sha256: "209fb1d177081d64f35649ff55744f139addf77b3c6548dde6e01855f092f93f",
        board: "tb8786p1_64_k510_wifi",
        project: "Metis_release",
        build_time: "20260206-134851",
        models: &["ZPD1321"],
    },
    PreloaderFingerprint {
        sha256: "a98bcf55acc0ec0ed93aaf182a711da08b9244dc6f2092d97a678447f6177a31",
        board: "tb8786p1_64_k510_wifi",
        project: "Metis_release",
        build_time: "20260417-094437",
        models: &["ZPD1274"],
    },
    PreloaderFingerprint {
        sha256: "0640590a5fc7241c8ff7b6253e02da8c70057e3317a66db3aa94826ad79c7551",
        board: "tb8788p1_64_bsp_k419",
        project: "ZPD13_release",
        build_time: "20260507-151431",
        models: &["ZPD1301"],
    },
    PreloaderFingerprint {
        sha256: "bdf2d85c0cb67c6cb56e882ad69ca075596e32fe83e6ac6b33d91f1c287e96fd",
        board: "tb8788p1_64_bsp_k419",
        project: "Apollo_release",
        build_time: "20260212-204932",
        models: &["ZPD1401"],
    },
    PreloaderFingerprint {
        sha256: "2877685d0858412141560da1c62f2baff3a3f68c521f19c739e4d11768da1e2c",
        board: "tb8788p1_64_bsp_k419",
        project: "Apollo_A_release",
        build_time: "20260202-131633",
        models: &["ZPD1401"],
    },
];

/// Extracted build metadata from a MediaTek preloader image.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreloaderInfo {
    pub bloader_info: Option<String>,
    pub image_name: Option<String>,
    pub board: Option<String>,
    pub build_time: Option<String>,
    pub build_project: Option<String>,
    pub sha256: String,
    pub matched_models: Vec<&'static str>,
    pub matched_project: Option<&'static str>,
    pub matched_build_time: Option<&'static str>,
}

fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(H[(b >> 4) as usize] as char);
        out.push(H[(b & 0x0f) as usize] as char);
    }
    out
}

/// Find `needle` in `haystack` and return its index.
pub fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    find_bytes(haystack, needle).is_some()
}

/// Whether the bytes look like a MediaTek preloader image.
pub fn looks_like(bytes: &[u8]) -> bool {
    bytes.starts_with(b"MMM\x01") || contains_bytes(bytes, b"MTK_BLOADER_INFO_v")
}

fn cstr_at(data: &[u8], start: usize, max: usize) -> Option<String> {
    let slice = data.get(start..(start + max).min(data.len()))?;
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    if end == 0 {
        return None;
    }
    let s = String::from_utf8_lossy(&slice[..end]).trim().to_string();
    if s.is_empty() || !s.is_ascii() {
        None
    } else {
        Some(s)
    }
}

/// Extract printable ASCII strings of at least `min` bytes (bounded to first 4 MiB).
fn ascii_strings(data: &[u8], min: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, &b) in data.iter().enumerate() {
        if (0x20..0x7f).contains(&b) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take()
            && i - s >= min
        {
            out.push(std::str::from_utf8(&data[s..i]).unwrap_or(""));
        }
    }
    if let Some(s) = start
        && data.len() - s >= min
    {
        out.push(std::str::from_utf8(&data[s..]).unwrap_or(""));
    }
    out
}

fn is_build_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 15
        && b[8] == b'-'
        && b[..8].iter().all(|c| c.is_ascii_digit())
        && b[9..].iter().all(|c| c.is_ascii_digit())
        && (s.starts_with("20") || s.starts_with("19"))
}

fn extract_project(s: &str) -> Option<String> {
    // Typical path: /home/homework/jenkins/workspace/Hera_release/vendor/...
    let marker = "/workspace/";
    let start = s.find(marker)? + marker.len();
    let rest = &s[start..];
    let end = rest.find('/')?;
    let name = &rest[..end];
    if !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Some(name.to_string())
    } else {
        None
    }
}

/// Extract build/fingerprint metadata from a preloader image.
pub fn inspect(data: &[u8]) -> PreloaderInfo {
    let digest = hex(&Sha256::digest(data));
    let mut info = PreloaderInfo {
        sha256: digest.clone(),
        ..PreloaderInfo::default()
    };

    if let Some(pos) = find_bytes(data, b"MTK_BLOADER_INFO_v")
        && let Some(v) = cstr_at(data, pos, 32)
    {
        // The image name follows the NUL-padded info string.
        let mut p = pos + v.len();
        while data.get(p) == Some(&0) {
            p += 1;
        }
        info.bloader_info = Some(v);
        if let Some(name) = cstr_at(data, p, 64)
            && name.ends_with(".bin")
        {
            info.image_name = Some(name);
        }
    }

    let strings = ascii_strings(&data[..data.len().min(4 * 1024 * 1024)], 6);
    for s in &strings {
        if info.build_time.is_none() && is_build_time(s) {
            info.build_time = Some((*s).to_string());
        }
        if info.build_project.is_none() {
            info.build_project = extract_project(s);
        }
        if info.board.is_none() && is_board_token(s) {
            info.board = Some((*s).to_string());
        }
        if info.build_time.is_some() && info.build_project.is_some() && info.board.is_some() {
            break;
        }
    }
    if info.board.is_none() {
        for s in &strings {
            if let Some(tok) = find_board_substr(s) {
                info.board = Some(tok.to_string());
                break;
            }
        }
    }
    if info.image_name.is_none() {
        for s in &strings {
            let base = s.rsplit('/').next().unwrap_or(s);
            if base.starts_with("preloader") && base.ends_with(".bin") && base.len() <= 80 {
                info.image_name = Some(base.to_string());
                break;
            }
        }
    }

    if let Some(fp) = by_sha256(&info.sha256) {
        info.matched_models = fp.models.to_vec();
        info.matched_project = Some(fp.project);
        info.matched_build_time = Some(fp.build_time);
    } else if let (Some(project), Some(time)) = (&info.build_project, &info.build_time) {
        for fp in KNOWN_FINGERPRINTS {
            if fp.project == project && fp.build_time == time {
                info.matched_models = fp.models.to_vec();
                info.matched_project = Some(fp.project);
                info.matched_build_time = Some(fp.build_time);
                break;
            }
        }
        if info.matched_models.is_empty()
            && let Some(models) = project_hint_models(project)
        {
            info.matched_models = models.to_vec();
        }
    } else if let Some(project) = &info.build_project
        && let Some(models) = project_hint_models(project)
    {
        info.matched_models = models.to_vec();
    }
    info
}

fn is_board_token(s: &str) -> bool {
    let s = s.trim();
    s.len() >= 8
        && s.len() <= 48
        && (s.starts_with("tb878") || s.starts_with("k69v") || s.starts_with("tb876"))
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && s.contains('_')
}

fn find_board_substr(s: &str) -> Option<&str> {
    for prefix in ["tb8788p1_64_", "tb8786p1_64_", "k69v1_64_", "tb8768p1_64_"] {
        if let Some(pos) = s.find(prefix) {
            let rest = &s[pos..];
            let end = rest
                .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
                .unwrap_or(rest.len());
            return Some(&rest[..end]);
        }
    }
    None
}

/// Map a Jenkins workspace project name to candidate ZPD models when the exact
/// preloader hash is not in the table.
pub fn project_hint_models(project: &str) -> Option<&'static [&'static str]> {
    match project {
        "Hera_release" => Some(&["ZPD1203"]),
        "ZPD12_release" => Some(&["ZPD1201"]),
        "ZPD13_release" => Some(&["ZPD1301"]),
        "Apollo_release" | "Apollo_A_release" => Some(&["ZPD1401"]),
        "ZEUS_release" => Some(&["ZPD1202", "ZPD1221"]),
        "Metis_release" => Some(&["ZPD1274", "ZPD1321"]),
        "Musepromax_release" => Some(&["ZPD1272"]),
        _ => None,
    }
}

/// Exact fingerprint lookup by full SHA-256 hex.
pub fn by_sha256(hex_digest: &str) -> Option<&'static PreloaderFingerprint> {
    let lower = hex_digest.trim().to_ascii_lowercase();
    KNOWN_FINGERPRINTS.iter().find(|fp| fp.sha256 == lower)
}

/// Render the known-fingerprint table for `zpd preloaders`.
pub fn render_table() -> String {
    let mut out = String::from(
        "sha256                                                           board                     project            build_time        models\n",
    );
    for fp in KNOWN_FINGERPRINTS {
        out.push_str(&format!(
            "{} {:<25} {:<18} {:<17} {}\n",
            fp.sha256,
            fp.board,
            fp.project,
            fp.build_time,
            fp.models.join("/")
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_preloader() -> Vec<u8> {
        let mut d = b"MMM\x01\x38\x00\x00\x00FILE_INFO".to_vec();
        d.extend_from_slice(&[0u8; 64]);
        d.extend_from_slice(
            b"/home/homework/jenkins/workspace/Hera_release/zpd_mt8788_android12/vendor/preloader/platform/mt6768/src/core/main.c\0",
        );
        d.extend_from_slice(b"20251027-125300\0");
        d.extend_from_slice(b"k69v1_64_k419\0");
        d.extend_from_slice(b"MTK_BLOADER_INFO_v40\0");
        d.extend_from_slice(b"preloader_k69v1_64_k419.bin\0");
        d
    }

    #[test]
    fn extracts_preloader_metadata_and_project_hint() {
        let info = inspect(&fake_preloader());
        assert_eq!(info.bloader_info.as_deref(), Some("MTK_BLOADER_INFO_v40"));
        assert_eq!(info.board.as_deref(), Some("k69v1_64_k419"));
        assert_eq!(info.build_time.as_deref(), Some("20251027-125300"));
        assert_eq!(info.build_project.as_deref(), Some("Hera_release"));
        assert_eq!(
            info.image_name.as_deref(),
            Some("preloader_k69v1_64_k419.bin")
        );
        assert_eq!(info.matched_models, vec!["ZPD1203"]);
        assert_eq!(info.matched_project, Some("Hera_release"));
    }

    #[test]
    fn known_hash_table_maps_zpd1203_and_shared_zeus() {
        let info =
            by_sha256("E5E8D56E23D891D682B296DA399197167785CFE21AFE3D84CFA4089BA6C1F0DC").unwrap();
        assert_eq!(info.models, &["ZPD1203"]);
        assert_eq!(info.project, "Hera_release");
        let zeus =
            by_sha256("91a0417e4a8d8c6817e421b53fafa42e7b944228a9102240ac4683cf28cad329").unwrap();
        assert_eq!(zeus.models, &["ZPD1202", "ZPD1221"]);
        assert!(by_sha256("deadbeef").is_none());
        assert_eq!(KNOWN_FINGERPRINTS.len(), 12);
    }

    #[test]
    fn recognizes_preloader_magic_and_rejects_other_images() {
        assert!(looks_like(&fake_preloader()));
        assert!(looks_like(b"xxxxMTK_BLOADER_INFO_v36xxxx".as_ref()));
        assert!(!looks_like(b"ANDROID!"));
        assert!(!looks_like(b""));
    }
}
