//! ECIES sealed envelopes for telemetry (M4.1/M4.3): X25519 + HKDF + AES-256-GCM.
//!
//! Flow (see develop/INNOVATION_PLAN.md sections 21, 25):
//! - Client generates an ephemeral X25519 key each time (forward secrecy),
//!   derives a shared secret with the embedded recipient public key, runs
//!   HKDF-SHA256 to get a 32-byte AES key, and encrypts with AES-256-GCM.
//! - The envelope carries only the key id, ephemeral public key, nonce, and
//!   ciphertext; the recipient private key never appears in the client binary.
//! - `tag` verification detects tampering; AAD binds schema version and `kid`
//!   so a ciphertext cannot be replayed under another key id.
//! - v1 envelopes (no `kid`, AAD `[1]`) remain decryptable for compatibility.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey, SharedSecret, StaticSecret};

/// Fresh CSPRNG source: getrandom 0.4 SysRng wrapped to satisfy CryptoRng.
fn rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

/// Current envelope format version (v2 binds `kid` into AAD).
const ENVELOPE_VERSION: u8 = 2;
/// Legacy version without key id, still accepted on decrypt.
const V1_VERSION: u8 = 1;
/// HKDF info string domain-separating telemetry from other HKDF uses.
const HKDF_INFO: &[u8] = b"mtkclient-telemetry-v1";
const EPK_LEN: usize = 32;
const NONCE_LEN: usize = 12;
/// Default key id for the single-key configuration.
pub const DEFAULT_KID: &str = "k1";
const MAX_KID_LEN: usize = 32;

/// Result of sealing: everything the recipient needs, all public.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEnvelope {
    pub version: u8,
    /// Recipient key identifier, bound into AAD in v2.
    pub kid: String,
    /// Ephemeral public key (32 bytes, hex).
    pub epk_hex: String,
    /// GCM nonce (12 bytes, hex).
    pub nonce_hex: String,
    /// Ciphertext || tag (hex).
    pub ciphertext_hex: String,
}

impl SealedEnvelope {
    /// Serialize as a single-line JSON object for the JSONL export.
    pub fn to_json(&self) -> String {
        crate::output::json_object(&[
            ("v".into(), crate::output::Json::n(self.version)),
            ("kid".into(), crate::output::Json::s(&self.kid)),
            ("epk".into(), crate::output::Json::s(&self.epk_hex)),
            ("nonce".into(), crate::output::Json::s(&self.nonce_hex)),
            ("ct".into(), crate::output::Json::s(&self.ciphertext_hex)),
        ])
    }

    /// Parse a previously serialized envelope, validating lengths/hex.
    pub fn from_json(line: &str) -> Result<Self, String> {
        let v = json_field(line, "v").ok_or("missing v")?;
        let version: u8 = v.parse().map_err(|_| "invalid v")?;
        let kid = match json_field(line, "kid") {
            Some(k) => k,
            None if version == V1_VERSION => DEFAULT_KID.to_string(),
            None => return Err("missing kid".into()),
        };
        validate_kid(&kid)?;
        let epk_hex = json_field(line, "epk").ok_or("missing epk")?;
        let nonce_hex = json_field(line, "nonce").ok_or("missing nonce")?;
        let ciphertext_hex = json_field(line, "ct").ok_or("missing ct")?;
        if epk_hex.len() != EPK_LEN * 2 || nonce_hex.len() != NONCE_LEN * 2 {
            return Err("bad epk/nonce length".into());
        }
        if ciphertext_hex.is_empty() || ciphertext_hex.len() % 2 != 0 {
            return Err("bad ciphertext length".into());
        }
        if hex_decode(&epk_hex).is_none()
            || hex_decode(&nonce_hex).is_none()
            || hex_decode(&ciphertext_hex).is_none()
        {
            return Err("invalid hex".into());
        }
        Ok(Self {
            version,
            kid,
            epk_hex,
            nonce_hex,
            ciphertext_hex,
        })
    }
}

/// Reject kid values that are empty, oversized, or outside a safe ASCII token
/// alphabet (prevents JSON/protocol injection through the environment).
pub fn validate_kid(kid: &str) -> Result<(), String> {
    if kid.is_empty() || kid.len() > MAX_KID_LEN {
        return Err("invalid kid length".into());
    }
    if !kid
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("invalid kid character".into());
    }
    Ok(())
}

/// Build the AAD that authenticates version and (for v2) the key id.
fn aad_for(version: u8, kid: &str) -> Vec<u8> {
    if version == V1_VERSION {
        return vec![V1_VERSION];
    }
    let mut aad = Vec::with_capacity(1 + kid.len());
    aad.push(version);
    aad.extend_from_slice(kid.as_bytes());
    aad
}

/// Short public-key fingerprint (SHA-256, first 8 bytes hex) for out-of-band
/// pinning. Publish this in README/docs so a tampered binary is detectable.
pub fn fingerprint(pk: &[u8; 32]) -> String {
    let digest = Sha256::digest(pk);
    hex_encode(&digest[..8])
}

/// Minimal JSON string-field extractor (strict JSON produced by our own
/// `json_object`, so a targeted scan is sufficient and dependency-free).
fn json_field(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":");
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    let trimmed = rest.trim_start();
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        let end = after_quote.find('"')?;
        Some(after_quote[..end].to_string())
    } else {
        // numeric value (v)
        let end = trimmed.find([',', '}']).unwrap_or(trimmed.len());
        Some(trimmed[..end].trim().to_string())
    }
}

/// Derive a 32-byte AES key from an X25519 shared secret via HKDF-SHA256.
fn derive_key(shared: &SharedSecret) -> Result<[u8; 32], String> {
    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut key = [0u8; 32];
    hk.expand(HKDF_INFO, &mut key)
        .map_err(|_| "HKDF expand failed".to_string())?;
    Ok(key)
}

/// Seal plaintext for a recipient public key using the default key id.
#[allow(dead_code)] // Public telemetry API surface; production uses seal_with_kid.
pub fn seal(plaintext: &[u8], recipient_pk: &[u8; 32]) -> Result<SealedEnvelope, String> {
    seal_with_kid(plaintext, recipient_pk, DEFAULT_KID)
}

/// Seal plaintext for a specific recipient key id, binding `kid` into AAD.
pub fn seal_with_kid(
    plaintext: &[u8],
    recipient_pk: &[u8; 32],
    kid: &str,
) -> Result<SealedEnvelope, String> {
    validate_kid(kid)?;
    let recipient = PublicKey::from(*recipient_pk);
    let esk = EphemeralSecret::random_from_rng(&mut rng());
    let epk = PublicKey::from(&esk);
    let shared = esk.diffie_hellman(&recipient);
    let key = derive_key(&shared)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "AES key init failed".to_string())?;

    // Fresh random 96-bit nonce per message.
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes).map_err(|_| "RNG failure".to_string())?;
    let nonce = Nonce::from(nonce_bytes);

    // AAD binds version and kid so an envelope cannot be replayed under another key.
    let aad = aad_for(ENVELOPE_VERSION, kid);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| "AES-GCM encrypt failed".to_string())?;

    Ok(SealedEnvelope {
        version: ENVELOPE_VERSION,
        kid: kid.to_string(),
        epk_hex: hex_encode(epk.as_bytes()),
        nonce_hex: hex_encode(&nonce_bytes),
        ciphertext_hex: hex_encode(&ciphertext),
    })
}

/// Open a sealed envelope with the matching recipient private key (32 bytes raw).
/// Provided for the aggregator side and for round-trip tests; the client never
/// holds a private key. Legacy v1 envelopes are accepted with their original AAD.
#[allow(dead_code)]
pub fn open(envelope: &SealedEnvelope, recipient_sk: &[u8; 32]) -> Result<Vec<u8>, String> {
    if envelope.version != ENVELOPE_VERSION && envelope.version != V1_VERSION {
        return Err(format!("unsupported envelope version {}", envelope.version));
    }
    validate_kid(&envelope.kid)?;
    let epk_bytes: [u8; EPK_LEN] = hex_decode(&envelope.epk_hex)
        .and_then(|v| v.try_into().ok())
        .ok_or("bad epk")?;
    let nonce_bytes: [u8; NONCE_LEN] = hex_decode(&envelope.nonce_hex)
        .and_then(|v| v.try_into().ok())
        .ok_or("bad nonce")?;
    let ciphertext = hex_decode(&envelope.ciphertext_hex).ok_or("bad ciphertext")?;

    let sk = StaticSecret::from(*recipient_sk);
    let epk = PublicKey::from(epk_bytes);
    let shared = sk.diffie_hellman(&epk);
    let key = derive_key(&shared)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "AES key init failed".to_string())?;
    let nonce = Nonce::from(nonce_bytes);
    let aad = aad_for(envelope.version, &envelope.kid);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| "AES-GCM tag verification failed".to_string())
}

/// Generate a fresh X25519 keypair for the aggregator (keygen command).
/// Returns (private_hex, public_hex). The private key must be stored only in
/// the developer's secrets store, never in the binary or repository.
pub fn generate_keypair() -> (String, String) {
    let sk = StaticSecret::random_from_rng(&mut rng());
    let pk = PublicKey::from(&sk);
    (hex_encode(&sk.to_bytes()), hex_encode(pk.as_bytes()))
}

/// Parse a 32-byte key from hex.
pub fn parse_key_hex(s: &str) -> Result<[u8; 32], String> {
    if s.len() != EPK_LEN * 2 {
        return Err("key must be 32 bytes hex".into());
    }
    hex_decode(s)
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| "invalid key hex".to_string())
}

/// Lowercase hex encode.
pub fn hex_encode(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(H[(b >> 4) as usize] as char);
        out.push(H[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode hex into bytes; returns None on any invalid nibble.
fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_seal_open() {
        let (sk_hex, pk_hex) = generate_keypair();
        let sk = parse_key_hex(&sk_hex).unwrap();
        let pk = parse_key_hex(&pk_hex).unwrap();
        let sealed = seal(b"hello telemetry", &pk).unwrap();
        let plain = open(&sealed, &sk).unwrap();
        assert_eq!(plain, b"hello telemetry");
    }

    #[test]
    fn envelope_json_roundtrip() {
        let (_, pk_hex) = generate_keypair();
        let pk = parse_key_hex(&pk_hex).unwrap();
        let sealed = seal(b"data", &pk).unwrap();
        let json = sealed.to_json();
        let parsed = SealedEnvelope::from_json(&json).unwrap();
        assert_eq!(parsed, sealed);
    }

    #[test]
    fn wrong_key_fails_tag() {
        let (_, pk_hex) = generate_keypair();
        let pk = parse_key_hex(&pk_hex).unwrap();
        let sealed = seal(b"secret", &pk).unwrap();
        let (other_sk, _) = generate_keypair();
        let wrong = parse_key_hex(&other_sk).unwrap();
        assert!(open(&sealed, &wrong).is_err());
    }

    #[test]
    fn tampered_ciphertext_rejected() {
        let (sk_hex, pk_hex) = generate_keypair();
        let sk = parse_key_hex(&sk_hex).unwrap();
        let pk = parse_key_hex(&pk_hex).unwrap();
        let mut sealed = seal(b"secret", &pk).unwrap();
        // Flip the first hex nibble so the byte always changes.
        let first = sealed.ciphertext_hex.as_bytes()[0];
        let flipped = if first == b'0' { '1' } else { '0' };
        sealed
            .ciphertext_hex
            .replace_range(0..1, &flipped.to_string());
        assert!(open(&sealed, &sk).is_err());
    }

    #[test]
    fn ephemeral_keys_are_fresh() {
        let (_, pk_hex) = generate_keypair();
        let pk = parse_key_hex(&pk_hex).unwrap();
        let a = seal(b"x", &pk).unwrap();
        let b = seal(b"x", &pk).unwrap();
        assert_ne!(a.epk_hex, b.epk_hex);
        assert_ne!(a.nonce_hex, b.nonce_hex);
    }

    #[test]
    fn kid_is_bound_to_aad() {
        let (sk_hex, pk_hex) = generate_keypair();
        let sk = parse_key_hex(&sk_hex).unwrap();
        let pk = parse_key_hex(&pk_hex).unwrap();
        let mut env = seal_with_kid(b"rotation", &pk, "k2").unwrap();
        assert_eq!(env.version, ENVELOPE_VERSION);
        assert_eq!(env.kid, "k2");
        assert_eq!(open(&env, &sk).unwrap(), b"rotation");
        env.kid = "k1".into();
        assert!(open(&env, &sk).is_err(), "kid tamper must fail GCM tag");
    }

    #[test]
    fn legacy_v1_envelope_still_opens() {
        let (sk_hex, pk_hex) = generate_keypair();
        let sk = parse_key_hex(&sk_hex).unwrap();
        let pk = parse_key_hex(&pk_hex).unwrap();
        let esk = EphemeralSecret::random_from_rng(&mut rng());
        let epk = PublicKey::from(&esk);
        let key = derive_key(&esk.diffie_hellman(&PublicKey::from(pk))).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).unwrap();
        let ct = cipher
            .encrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: b"legacy",
                    aad: &[V1_VERSION],
                },
            )
            .unwrap();
        let legacy = SealedEnvelope {
            version: V1_VERSION,
            kid: DEFAULT_KID.to_string(),
            epk_hex: hex_encode(epk.as_bytes()),
            nonce_hex: hex_encode(&nonce_bytes),
            ciphertext_hex: hex_encode(&ct),
        };
        let parsed = SealedEnvelope::from_json(&legacy.to_json()).unwrap();
        assert_eq!(parsed, legacy);
        assert_eq!(open(&parsed, &sk).unwrap(), b"legacy");
    }

    #[test]
    fn invalid_kid_is_rejected() {
        assert!(validate_kid("").is_err());
        assert!(validate_kid("k1:evil").is_err());
        assert!(validate_kid(&"a".repeat(MAX_KID_LEN + 1)).is_err());
        assert!(validate_kid("rot_2026-Q1").is_ok());
    }

    #[test]
    fn fingerprint_is_stable_and_short() {
        let (_, pk_hex) = generate_keypair();
        let pk = parse_key_hex(&pk_hex).unwrap();
        let fp = fingerprint(&pk);
        assert_eq!(fp.len(), 16);
        assert_eq!(fp, fingerprint(&pk));
        assert_ne!(fp, fingerprint(&[0u8; 32]));
    }
}
