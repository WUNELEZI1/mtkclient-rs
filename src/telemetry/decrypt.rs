//! Local decryption of sealed telemetry envelopes (maintainer side only).
//!
//! Plaintext never leaves the machine: this helper runs offline on envelopes
//! fetched from KV or the local JSONL. The private key is supplied by the
//! caller (env or key file) and is never printed.

use super::SealedEnvelope;
use super::{open, parse_key_hex};

/// Decrypt one JSONL envelope stream with a 32-byte hex private key.
/// Empty lines are skipped; any malformed line or failed AEAD tag aborts.
pub fn decrypt_envelopes(text: &str, private_key_hex: &str) -> Result<Vec<String>, String> {
    let sk = parse_key_hex(private_key_hex.trim())?;
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let envelope = SealedEnvelope::from_json(line)
            .map_err(|e| format!("invalid envelope at line {}: {e}", index + 1))?;
        let plain = open(&envelope, &sk)
            .map_err(|e| format!("cannot decrypt envelope at line {}: {e}", index + 1))?;
        let text = String::from_utf8(plain)
            .map_err(|_| format!("decrypted payload at line {} is not UTF-8", index + 1))?;
        out.push(text);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::{generate_keypair, seal};

    #[test]
    fn decrypts_roundtrip_and_rejects_wrong_key() {
        let (sk_hex, pk_hex) = generate_keypair();
        let pk = parse_key_hex(&pk_hex).unwrap();
        let env = seal(b"{\"ok\":true}", &pk).unwrap();
        let rows = decrypt_envelopes(&env.to_json(), &sk_hex).unwrap();
        assert_eq!(rows, vec!["{\"ok\":true}".to_string()]);
        let (other_sk, _) = generate_keypair();
        assert!(decrypt_envelopes(&env.to_json(), &other_sk).is_err());
    }
}
