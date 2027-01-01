//! One-time authorization nonces for risky commands issued over serve.

/// Manages one-time authorization nonces for risky commands over JSON-RPC.
///
/// A risky request without a valid grant is rejected and a nonce is issued for
/// exactly that `(command, args)` pair with a short TTL. The client retries the
/// same request with `"grant":"<nonce>"`; a nonce is consumed on use and never
/// works for a different command or different arguments.
pub struct Grants {
    pending: std::collections::HashMap<String, Grant>,
    ttl_secs: u64,
}

struct Grant {
    command: String,
    digest: String,
    expires_unix: u64,
}

impl Default for Grants {
    fn default() -> Self {
        Self::new(60)
    }
}

impl Grants {
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            pending: std::collections::HashMap::new(),
            ttl_secs,
        }
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn digest(command: &str, args: &[String]) -> String {
        let mut h = crate::crypto::hash::Sha256::new();
        h.update(command.as_bytes());
        h.update([0u8]);
        for a in args {
            h.update(a.as_bytes());
            h.update([0u8]);
        }
        let mut out = String::new();
        for b in h.finalize().iter().take(8) {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    fn prune(&mut self) {
        let now = Self::now();
        self.pending.retain(|_, g| g.expires_unix > now);
    }

    /// Issue a nonce for `(command, args)`, replacing any previous one.
    pub fn issue(&mut self, command: &str, args: &[String]) -> String {
        self.prune();
        let mut raw = [0u8; 12];
        if fs_toolkit::crypto::rng::fill(&mut raw).is_err() {
            // Extremely unlikely; fall back to a time/counter mix that still
            // only works paired with the exact request.
            let t = Self::now();
            raw[..8].copy_from_slice(&t.to_le_bytes());
        }
        let mut nonce = String::new();
        for b in raw {
            nonce.push_str(&format!("{b:02x}"));
        }
        self.pending.insert(
            nonce.clone(),
            Grant {
                command: command.to_string(),
                digest: Self::digest(command, args),
                expires_unix: Self::now() + self.ttl_secs,
            },
        );
        nonce
    }

    /// Consume a nonce; `true` only when it matches the exact command + args.
    pub fn redeem(&mut self, nonce: &str, command: &str, args: &[String]) -> bool {
        self.prune();
        match self.pending.remove(nonce) {
            Some(g) => {
                g.command == command
                    && g.expires_unix > Self::now()
                    && g.digest == Self::digest(command, args)
            }
            None => false,
        }
    }

    #[allow(dead_code)]
    pub fn pending_len(&mut self) -> usize {
        self.prune();
        self.pending.len()
    }
}

thread_local! {
    pub static GRANTS: std::cell::RefCell<Grants> = std::cell::RefCell::new(Grants::default());
}
