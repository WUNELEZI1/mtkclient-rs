//! Discover the latest stable Magisk release on GitHub and choose a reachable
//! mirror for mainland China users.
//!
//! Direct GitHub API/CDN access is tried first, then public acceleration
//! proxies. Only the `Magisk-v*.apk` asset is selected; the full APK is treated
//! as a temporary download and reduced to the few injectable binaries.

use super::http::https_get;

/// GitHub API for the latest non-prerelease Magisk release.
pub const LATEST_API: &str = "https://api.github.com/repos/topjohnwu/Magisk/releases/latest";
/// Maximum accepted release JSON size (256 KiB).
pub const MAX_JSON_BYTES: usize = 256 * 1024;
/// Maximum accepted Magisk APK size (64 MiB).
pub const MAX_APK_BYTES: usize = 64 * 1024 * 1024;

/// Proxy prefixes that forward `api.github.com` (verified reachable in CN).
pub const API_PROXIES: &[&str] = &["", "https://gh-proxy.com/"];
/// Proxy prefixes that forward `github.com` release asset downloads.
pub const DOWNLOAD_PROXIES: &[&str] = &[
    "",
    "https://gh-proxy.com/",
    "https://ghproxy.net/",
    "https://mirror.ghproxy.com/",
];

/// Minimal release metadata needed to obtain the official APK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MagiskRelease {
    pub tag: String,
    pub apk_name: String,
    pub apk_url: String,
    pub size: u64,
    /// Optional GitHub asset digest (`sha256:<64 hex>`) for local verification.
    pub sha256: Option<String>,
}

/// Parse a stable numeric Magisk tag (`v31.1` → `[31, 1]`).
/// Prerelease suffixes (`-alpha`), prefixes without `v`, and non-numeric
/// segments are rejected so they can never replace the embedded stable bundle.
fn parse_stable_tag(tag: &str) -> Option<Vec<u64>> {
    let rest = tag.strip_prefix('v')?;
    if rest.is_empty() || rest.contains('-') {
        return None;
    }
    let mut parts = Vec::new();
    for segment in rest.split('.') {
        if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts.push(segment.parse::<u64>().ok()?);
    }
    Some(parts)
}

/// True only when `candidate` is a valid stable tag newer than `baseline`.
pub fn stable_tag_is_newer(candidate: &str, baseline: &str) -> bool {
    let (Some(mut a), Some(mut b)) = (parse_stable_tag(candidate), parse_stable_tag(baseline))
    else {
        return false;
    };
    let len = a.len().max(b.len());
    a.resize(len, 0);
    b.resize(len, 0);
    a > b
}

/// Parse `GET /repos/topjohnwu/Magisk/releases/latest` JSON without serde.
///
/// Looks for `tag_name` and the `browser_download_url` / `size` of the
/// `Magisk-v*.apk` asset (excludes `app-debug.apk` and prereleases).
pub fn parse_latest_release_json(json: &str) -> Result<MagiskRelease, String> {
    let tag = json_string_field(json, "tag_name").ok_or("release JSON missing tag_name")?;
    if tag.is_empty() || !tag.starts_with('v') {
        return Err(format!("unexpected Magisk release tag: {tag}"));
    }
    if tag.contains('-') {
        return Err(format!("latest release is a prerelease: {tag}"));
    }

    // Find the assets array, then the object whose name matches Magisk-v*.apk.
    let assets_pos = json
        .find("\"assets\"")
        .ok_or("release JSON missing assets")?;
    let array_start = json[assets_pos..]
        .find('[')
        .map(|i| assets_pos + i)
        .ok_or("release JSON assets is not an array")?;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escaped = false;
    let mut objects: Vec<&str> = Vec::new();
    let mut obj_start: Option<usize> = None;
    for (rel, ch) in json[array_start..].char_indices() {
        let idx = array_start + rel;
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => {
                if depth == 0 {
                    obj_start = Some(idx);
                }
                depth += 1;
            }
            '}' => {
                depth -= 1;
                if depth == 0
                    && let Some(start) = obj_start.take()
                {
                    objects.push(&json[start..=idx]);
                }
            }
            ']' if depth == 0 => break,
            _ => {}
        }
    }

    for obj in objects {
        let Some(name) = json_string_field(obj, "name") else {
            continue;
        };
        if !name.starts_with("Magisk-v") || !name.ends_with(".apk") {
            continue;
        }
        let Some(url) = json_string_field(obj, "browser_download_url") else {
            continue;
        };
        if !url.starts_with("https://github.com/") {
            return Err(format!("unexpected APK host: {url}"));
        }
        let size = json_number_field(obj, "size").unwrap_or(0);
        if size > MAX_APK_BYTES as u64 {
            return Err(format!("Magisk APK too large: {size} bytes"));
        }
        let sha256 = match json_string_field(obj, "digest") {
            Some(digest) if digest.starts_with("sha256:") => {
                let hex = digest.trim_start_matches("sha256:");
                if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!("invalid release asset digest: {digest}"));
                }
                Some(hex.to_ascii_lowercase())
            }
            _ => None,
        };
        return Ok(MagiskRelease {
            tag,
            apk_name: name,
            apk_url: url,
            size,
            sha256,
        });
    }
    Err("release JSON has no Magisk-v*.apk asset".to_string())
}

/// Extract a top-level JSON string field (first occurrence, escape-aware).
fn json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let mut i = pos + needle.len();
    let bytes = json.as_bytes();
    while i < bytes.len()
        && (bytes[i] == b' ' || bytes[i] == b'\n' || bytes[i] == b'\r' || bytes[i] == b':')
    {
        i += 1;
    }
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    let mut out = String::new();
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if i + 1 < bytes.len() => {
                let esc = bytes[i + 1];
                match esc {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    _ => {
                        out.push('\\');
                        out.push(esc as char);
                    }
                }
                i += 2;
            }
            b'"' => return Some(out),
            _ => {
                out.push(bytes[i] as char);
                i += 1;
            }
        }
    }
    None
}

fn json_number_field(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let mut i = pos + needle.len();
    let bytes = json.as_bytes();
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b':' || bytes[i] == b'\n') {
        i += 1;
    }
    let start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        None
    } else {
        json[start..i].parse().ok()
    }
}

/// Build candidate URLs for an API GET, direct first then China-friendly proxies.
pub fn api_candidates(api: &str) -> Vec<String> {
    API_PROXIES.iter().map(|p| format!("{p}{api}")).collect()
}

/// Build candidate download URLs for a GitHub release asset.
pub fn download_candidates(apk_url: &str) -> Vec<String> {
    if let Some(rest) = apk_url.strip_prefix("https://github.com/") {
        DOWNLOAD_PROXIES
            .iter()
            .map(|p| format!("{p}https://github.com/{rest}"))
            .collect()
    } else {
        vec![apk_url.to_string()]
    }
}

/// Query GitHub for the latest stable Magisk release via direct + proxy fallback.
pub fn fetch_latest_release(timeout_ms: u64) -> Result<MagiskRelease, String> {
    let mut errors = Vec::new();
    for url in api_candidates(LATEST_API) {
        match https_get(&url, MAX_JSON_BYTES, timeout_ms) {
            Ok(body) => match parse_latest_release_json(&String::from_utf8_lossy(&body)) {
                Ok(release) => return Ok(release),
                Err(e) => errors.push(format!("{url}: {e}")),
            },
            Err(e) => errors.push(format!("{url}: {e}")),
        }
    }
    Err(format!(
        "Cannot fetch latest Magisk stable release; tried direct + {} proxies. Last errors: {}",
        API_PROXIES.len() - 1,
        errors.last().map(|s| s.as_str()).unwrap_or("none")
    ))
}

/// Download the APK from direct + proxy candidates, verifying a ZIP local header.
pub fn download_apk(urls: &[String], timeout_ms: u64) -> Result<Vec<u8>, String> {
    let mut errors = Vec::new();
    for url in urls {
        match https_get(url, MAX_APK_BYTES, timeout_ms) {
            Ok(bytes) if bytes.len() > 4 && bytes[0..4] == [b'P', b'K', 0x03, 0x04] => {
                return Ok(bytes);
            }
            Ok(_) => errors.push(format!("{url}: not a ZIP/APK")),
            Err(e) => errors.push(format!("{url}: {e}")),
        }
    }
    Err(format!(
        "Cannot download Magisk APK from any mirror: {}",
        errors.last().map(|s| s.as_str()).unwrap_or("no candidates")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "tag_name": "v31.1",
      "prerelease": false,
      "assets": [
        {"name": "app-debug.apk", "size": 123, "browser_download_url": "https://github.com/topjohnwu/Magisk/releases/download/v31.1/app-debug.apk"},
        {"name": "Magisk-v31.1.apk", "size": 10679283, "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "browser_download_url": "https://github.com/topjohnwu/Magisk/releases/download/v31.1/Magisk-v31.1.apk"}
      ]
    }"#;

    #[test]
    fn parses_latest_stable_apk_asset() {
        let r = parse_latest_release_json(SAMPLE).unwrap();
        assert_eq!(r.tag, "v31.1");
        assert_eq!(r.apk_name, "Magisk-v31.1.apk");
        assert_eq!(r.size, 10679283);
        assert!(r.apk_url.ends_with("/Magisk-v31.1.apk"));
        assert_eq!(r.sha256.as_deref(), Some("a".repeat(64).as_str()));
    }

    #[test]
    fn compares_stable_versions_numerically() {
        assert!(stable_tag_is_newer("v31.2", "v31.1"));
        assert!(stable_tag_is_newer("v31.10", "v31.2"));
        assert!(stable_tag_is_newer("v32", "v31.1"));
        assert!(!stable_tag_is_newer("v31.1", "v31.1"));
        assert!(!stable_tag_is_newer("v31.0", "v31.1"));
        assert!(!stable_tag_is_newer("v31.2-alpha", "v31.1"));
        assert!(!stable_tag_is_newer("31.2", "v31.1"));
        assert!(!stable_tag_is_newer("v31", "v31.0"));
    }

    #[test]
    fn rejects_prerelease_and_missing_asset() {
        assert!(parse_latest_release_json(&SAMPLE.replace("v31.1", "v31.2-alpha")).is_err());
        assert!(parse_latest_release_json(r#"{"tag_name":"v31.1","assets":[]}"#).is_err());
    }

    #[test]
    fn proxy_candidates_keep_direct_first() {
        let api = api_candidates(LATEST_API);
        assert_eq!(api[0], LATEST_API);
        assert!(api.len() > 1 && api[1].contains("gh-proxy.com"));
        assert!(api.len() < download_candidates("https://github.com/a/b").len());
        let dl = download_candidates(
            "https://github.com/topjohnwu/Magisk/releases/download/v31.1/Magisk-v31.1.apk",
        );
        assert_eq!(
            dl[0],
            "https://github.com/topjohnwu/Magisk/releases/download/v31.1/Magisk-v31.1.apk"
        );
        assert!(dl[1].contains("gh-proxy.com/https://github.com/"));
    }
}
