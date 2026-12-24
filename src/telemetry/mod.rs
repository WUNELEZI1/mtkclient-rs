//! Telemetry subsystem (M4.1): opt-in, local-first, encrypted case records.
//!
//! M4.1 is fully offline: it builds redacted case records, renders them for
//! local review, and seals them into ECIES envelopes for export. No network,
//! no config files, no credentials. The transport (Worker proxy → data repo)
//! lands in a later milestone once the backend is configured.
//!
//! Privacy: default OFF. Nothing is collected or exported unless the user
//! opts in explicitly. See develop/INNOVATION_PLAN.md sections 5, 19-22.

pub mod cli;
mod crypto;
mod model;
mod redact;
mod store;
mod summary;
pub mod transport;

// Public surface of the telemetry layer: `open`/`Environment`/`RedactError`/
// `from_plan` are used by the aggregator side and tests; kept as API even
// though the client build only calls a subset (matches core/mod.rs convention).
#[allow(unused_imports)]
pub use crypto::{
    DEFAULT_KID, SealedEnvelope, fingerprint, generate_keypair, open, parse_key_hex, seal,
    seal_with_kid, validate_kid,
};
#[allow(unused_imports)]
pub use model::{CaseRecord, CaseTitle, Environment, HostOs, Outcome};
#[allow(unused_imports)]
pub use redact::{RedactError, current_environment, validate};
#[allow(unused_imports)]
pub use summary::{from_command, from_plan};

/// Environment variable carrying the recipient public key (hex, 32 bytes).
/// In production the developer embeds their own key via `telemetry keygen`;
/// this override lets the key be supplied without recompiling.
pub const PUBKEY_ENV: &str = "MTK_TELEMETRY_PUBKEY";
/// Environment variable selecting the active key id for rotation.
pub const KID_ENV: &str = "MTK_TELEMETRY_PUBKEY_KID";
/// Environment variable carrying a key ring as `kid=hex,kid=hex`.
pub const KEYRING_ENV: &str = "MTK_TELEMETRY_PUBKEYS";

/// Placeholder recipient public key (all zero bytes). It is intentionally
/// NOT a usable recipient: sealing works for tests, but only the matching
/// (unknown) private key could decrypt. The developer MUST replace it with a
/// key from `telemetry keygen` before enabling real collection.
pub const PLACEHOLDER_PUBKEY_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Resolve the active recipient key id (validated safe ASCII token).
pub fn recipient_kid() -> Result<String, String> {
    let kid = std::env::var(KID_ENV).unwrap_or_else(|_| DEFAULT_KID.to_string());
    validate_kid(&kid)?;
    Ok(kid)
}

/// Parse `kid=hex,kid=hex` key ring text (pure, environment-independent).
pub fn parse_keyring(raw: &str) -> Result<Vec<(String, [u8; 32])>, String> {
    let mut out = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (kid, hex) = entry
            .split_once('=')
            .ok_or("invalid keyring entry: expected kid=hex")?;
        let kid = kid.trim();
        let hex = hex.trim();
        validate_kid(kid)?;
        let pk = parse_key_hex(hex)?;
        out.push((kid.to_string(), pk));
    }
    Ok(out)
}

/// Parse `kid=hex,kid=hex` key ring from the environment.
pub fn keyring_from_env() -> Result<Vec<(String, [u8; 32])>, String> {
    match std::env::var(KEYRING_ENV) {
        Ok(raw) => parse_keyring(&raw),
        Err(_) => Ok(Vec::new()),
    }
}

/// Resolve the recipient public key: explicit env override, key ring entry for
/// the active kid, else the embedded placeholder.
pub fn recipient_pubkey() -> Result<[u8; 32], String> {
    if let Ok(hex) = std::env::var(PUBKEY_ENV) {
        return parse_key_hex(&hex);
    }
    let kid = recipient_kid()?;
    for (k, pk) in keyring_from_env()? {
        if k == kid {
            return Ok(pk);
        }
    }
    parse_key_hex(PLACEHOLDER_PUBKEY_HEX)
}

/// Short public fingerprint of the active recipient key for pinning docs.
pub fn recipient_fingerprint() -> Result<String, String> {
    Ok(fingerprint(&recipient_pubkey()?))
}

/// Whether the resolved key is the non-production placeholder.
pub fn using_placeholder_key() -> bool {
    std::env::var(PUBKEY_ENV)
        .map(|v| v.eq_ignore_ascii_case(PLACEHOLDER_PUBKEY_HEX))
        .unwrap_or(true)
}

/// Assemble and validate a case record from structured parts, then seal it.
///
/// Returns `Err` if the record fails redaction or if sealing fails. The
/// caller is responsible for the opt-in check — this function never decides
/// whether collection is allowed.
pub fn build_and_seal(record: &CaseRecord) -> Result<SealedEnvelope, String> {
    validate(record).map_err(|e| e.to_string())?;
    let plaintext = record.to_json();
    let pk = recipient_pubkey()?;
    let kid = recipient_kid()?;
    seal_with_kid(plaintext.as_bytes(), &pk, &kid)
}

/// Build a UTC timestamp pair: unix seconds + minute-precision ISO-8601.
/// Uses only the standard library (no chrono dependency).
pub fn now_timestamps() -> (u64, String) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (secs, format_utc_minute(secs))
}

/// Format Unix seconds as `YYYY-MM-DDTHH:MM:00Z` (civil-from-days algorithm).
/// Minute precision reduces identifiability; seconds are dropped in the ISO
/// form but retained in `timestamp_unix` for coarse ordering.
pub fn format_utc_minute(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:00Z")
}

/// Howard Hinnant's civil_from_days algorithm (proleptic Gregorian).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    y += if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_format_known_value() {
        // 2023-11-14T22:13:20Z
        assert_eq!(format_utc_minute(1_700_000_000), "2023-11-14T22:13:00Z");
    }

    #[test]
    fn utc_format_epoch() {
        assert_eq!(format_utc_minute(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn placeholder_detection() {
        assert!(using_placeholder_key());
        assert!(recipient_pubkey().is_ok());
        assert_eq!(recipient_fingerprint().unwrap(), fingerprint(&[0u8; 32]));
    }

    #[test]
    fn keyring_parser_accepts_multiple_keys() {
        let (_, pk_a) = generate_keypair();
        let (_, pk_b) = generate_keypair();
        let raw = format!("k1={pk_a}, rot_2026={pk_b}");
        let ring = parse_keyring(&raw).unwrap();
        assert_eq!(ring.len(), 2);
        assert_eq!(ring[0].0, "k1");
        assert_eq!(ring[0].1, parse_key_hex(&pk_a).unwrap());
        assert_eq!(ring[1].0, "rot_2026");
        assert_eq!(ring[1].1, parse_key_hex(&pk_b).unwrap());
    }

    #[test]
    fn keyring_parser_rejects_bad_entries() {
        assert!(parse_keyring("just_a_hex").is_err());
        assert!(parse_keyring("bad!kid=00").is_err());
        assert!(parse_keyring("k1=nothex").is_err());
    }
}
