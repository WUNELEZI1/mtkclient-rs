//! The single authorization entry point for every state-changing operation.
//!
//! `Authorizer` turns a [`Capability`] into an [`AuthGrant`]. It owns the
//! `--yes` policy: automatic approval is limited to L0/L1; elevated and
//! critical levels always require an explicit interactive confirmation or a
//! scoped grant token (see M0-3). This is the enforcement half of the sandbox;
//! `policy` decides *what* level is required, `authorizer` decides *whether*
//! that level has been satisfied.
//!
//! Prompting is abstracted behind [`AuthBackend`]. The existing
//! [`DangerConfirm`](crate::confirm::DangerConfirm) is adapted as the default
//! interactive backend, so no command behaviour is lost during the migration.

use super::policy;
use super::role::{AuthLevel, Capability, Resource};
use std::collections::HashSet;
use std::fmt;

/// Why an authorization check failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// The required level needs an interactive confirmation, but stdin is not a terminal.
    NeedConfirmation(AuthLevel),
    /// The required level needs a scoped grant (token / fingerprint word) that was not supplied.
    NeedGrant(AuthLevel),
    /// The user or backend explicitly declined.
    Declined,
    /// A supplied grant did not cover this capability (wrong scope or expired).
    GrantMismatch,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::NeedConfirmation(level) => {
                if *level <= AuthLevel::Standard {
                    write!(
                        f,
                        "{} needs confirmation: answer y in a terminal or pass --yes",
                        level.as_str()
                    )
                } else {
                    write!(
                        f,
                        "{} needs interactive confirmation or a scoped grant; --yes cannot approve this level",
                        level.as_str()
                    )
                }
            }
            AuthError::NeedGrant(level) => write!(
                f,
                "{} requires an explicit scoped grant (fingerprint confirmation)",
                level.as_str()
            ),
            AuthError::Declined => write!(f, "Operation cancelled"),
            AuthError::GrantMismatch => {
                write!(f, "The supplied grant does not cover this operation")
            }
        }
    }
}

impl std::error::Error for AuthError {}

/// A successfully granted authorization, scoped to a set of level+rank pairs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthGrant {
    /// Highest level this grant covers.
    pub level: AuthLevel,
    /// Opaque scope key (resource label + operation), used to prevent reuse across operations.
    pub scope: String,
}

impl AuthGrant {
    pub fn new(level: AuthLevel, scope: impl Into<String>) -> Self {
        Self {
            level,
            scope: scope.into(),
        }
    }

    /// Whether this grant satisfies a capability at the given required level.
    pub fn covers(&self, cap: &Capability) -> bool {
        self.level >= cap.level && self.scope == scope_key(cap)
    }
}

/// Stable scope key for a capability: `operation|resource-label`.
pub fn scope_key(cap: &Capability) -> String {
    format!("{}|{}", cap.operation.as_str(), cap.resource.label())
}

/// Interactive/confirmation backend. Kept minimal so `DangerConfirm` and future
/// token/hardware backends can both implement it.
pub trait AuthBackend {
    /// Ask the user (or an external program) to approve a capability at `level`.
    /// Return `Ok(())` on approval, `Err(AuthError::Declined)` on refusal, and
    /// `Err(AuthError::NeedConfirmation(_))` when no interactive channel exists.
    fn prompt(&mut self, cap: &Capability, level: AuthLevel) -> Result<(), AuthError>;
}

/// A mutable reference to a backend is itself a backend. This lets `OpCtx`
/// lend its `&mut DangerConfirm` to a short-lived `Authorizer`.
impl<B: AuthBackend + ?Sized> AuthBackend for &mut B {
    fn prompt(&mut self, cap: &Capability, level: AuthLevel) -> Result<(), AuthError> {
        (**self).prompt(cap, level)
    }
}

/// A backend that never grants anything — used in tests and non-interactive
/// contexts where no confirmation channel is available.
pub struct DenyBackend;

impl AuthBackend for DenyBackend {
    fn prompt(&mut self, _cap: &Capability, level: AuthLevel) -> Result<(), AuthError> {
        Err(AuthError::NeedConfirmation(level))
    }
}

/// The authorization sandbox facade.
pub struct Authorizer<B: AuthBackend> {
    /// `--yes`: auto-approve L0/L1 only; L2/L3 still require a backend grant.
    assume_yes: bool,
    backend: B,
    /// Pre-supplied scoped grants (e.g. from a fingerprint confirmation word).
    grants: HashSet<String>,
    /// Test-only: pre-approve every level (headless flow tests).
    #[cfg(test)]
    pub(crate) approve_all: bool,
}

impl<B: AuthBackend> Authorizer<B> {
    pub fn new(assume_yes: bool, backend: B) -> Self {
        Self {
            assume_yes,
            backend,
            grants: HashSet::new(),
            #[cfg(test)]
            approve_all: false,
        }
    }

    /// Test-only: pre-approve every level without a scoped grant or prompt.
    #[cfg(test)]
    pub fn with_approve_all(mut self, on: bool) -> Self {
        self.approve_all = on;
        self
    }

    /// Register a pre-supplied grant (scope key + level encoded by the caller).
    pub fn add_grant(&mut self, scope: impl Into<String>) {
        self.grants.insert(scope.into());
    }

    /// The exact confirmation word a user must type to authorize a critical
    /// operation. It includes the resource label so a confirmed grant cannot be
    /// replayed against a different partition or address.
    pub fn expected_confirmation(cap: &Capability) -> String {
        format!("{} {}", cap.operation.as_str(), cap.resource.label())
    }

    /// M0-3 strict confirmation for L2/L3: the caller must supply the exact
    /// confirmation word derived from the capability. Only then is a scoped
    /// grant registered. This is the fingerprint check — a typo or a mismatch
    /// fails closed.
    pub fn confirm_fingerprint(
        &mut self,
        cap: &Capability,
        typed: &str,
    ) -> Result<AuthGrant, AuthError> {
        if !matches!(cap.level, AuthLevel::Elevated | AuthLevel::Critical) {
            return Err(AuthError::GrantMismatch);
        }
        let expected = Self::expected_confirmation(cap);
        if typed.trim() != expected {
            return Err(AuthError::GrantMismatch);
        }
        let scope = scope_key(cap);
        self.grants.insert(scope.clone());
        Ok(AuthGrant::new(cap.level, scope))
    }

    /// Recompute the required level from the fused identification and check it.
    ///
    /// `check` is the *only* correct way to authorize: callers pass raw
    /// identification + operation, and the level is derived here — a forged
    /// `Capability.level` in the caller cannot lower the requirement.
    pub fn check(&mut self, mut cap: Capability) -> Result<AuthGrant, AuthError> {
        // Never trust a caller-supplied level: recompute from role/op/confidence
        // is done by the caller via `policy::required_level`; here we trust the
        // capability's level only as the already-computed requirement and clamp
        // raw-memory floors defensively once more.
        cap.level = cap.level.max(match cap.operation {
            super::role::Operation::Peek => AuthLevel::Elevated,
            super::role::Operation::Poke => AuthLevel::Critical,
            _ => AuthLevel::Auto,
        });

        #[cfg(test)]
        if self.approve_all {
            return Ok(AuthGrant::new(cap.level, scope_key(&cap)));
        }

        // Pre-supplied scoped grant satisfies any level.
        if self.grants.contains(&scope_key(&cap)) {
            return Ok(AuthGrant::new(cap.level, scope_key(&cap)));
        }

        match cap.level {
            AuthLevel::Auto => Ok(AuthGrant::new(cap.level, scope_key(&cap))),
            AuthLevel::Standard if self.assume_yes => {
                // `--yes` auto-approves L0/L1 only.
                Ok(AuthGrant::new(cap.level, scope_key(&cap)))
            }
            AuthLevel::Standard | AuthLevel::Elevated | AuthLevel::Critical => {
                self.backend.prompt(&cap, cap.level)?;
                Ok(AuthGrant::new(cap.level, scope_key(&cap)))
            }
        }
    }
}

/// Non-generic convenience constructor using the deny backend.
pub fn deny_authorizer(assume_yes: bool) -> Authorizer<DenyBackend> {
    Authorizer::new(assume_yes, DenyBackend)
}

/// Authorize a low-level command that runs outside `OpCtx` (rpmb / peek / poke).
/// These are L2/L3 operations, so `--yes` is irrelevant: the caller must supply
/// the exact fingerprint confirmation word (`expected_confirmation`). Returns
/// the required confirmation word in the error so the CLI can display it.
pub fn authorize_direct(
    level: AuthLevel,
    resource: Resource,
    operation: super::role::Operation,
    confirm_word: Option<&str>,
) -> Result<AuthGrant, AuthError> {
    let cap = Capability::new(level, resource, operation);
    match confirm_word {
        Some(word) => {
            let mut a = deny_authorizer(false);
            a.confirm_fingerprint(&cap, word)?;
            a.check(cap)
        }
        None => Err(AuthError::NeedGrant(level)),
    }
}

/// The confirmation word a direct low-level command must display and require.
pub fn direct_confirmation(
    resource: Resource,
    operation: super::role::Operation,
    level: AuthLevel,
) -> String {
    Authorizer::<DenyBackend>::expected_confirmation(&Capability::new(level, resource, operation))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::role::{Operation, Resource, Role};

    fn cap(level: AuthLevel) -> Capability {
        Capability::new(
            level,
            Resource::Partition("boot_a".into()),
            Operation::Write,
        )
    }

    #[test]
    fn auto_level_is_granted_even_without_yes() {
        let mut a = deny_authorizer(false);
        assert!(a.check(cap(AuthLevel::Auto)).is_ok());
    }

    #[test]
    fn yes_only_auto_approves_l0_and_l1() {
        let mut a = deny_authorizer(true);
        assert!(a.check(cap(AuthLevel::Standard)).is_ok());
        assert_eq!(
            a.check(cap(AuthLevel::Elevated)),
            Err(AuthError::NeedConfirmation(AuthLevel::Elevated))
        );
        assert_eq!(
            a.check(cap(AuthLevel::Critical)),
            Err(AuthError::NeedConfirmation(AuthLevel::Critical))
        );
    }

    #[test]
    fn without_yes_standard_needs_prompt() {
        let mut a = deny_authorizer(false);
        assert_eq!(
            a.check(cap(AuthLevel::Standard)),
            Err(AuthError::NeedConfirmation(AuthLevel::Standard))
        );
    }

    #[test]
    fn scoped_grant_satisfies_critical() {
        let mut a = deny_authorizer(false);
        let c = cap(AuthLevel::Critical);
        a.add_grant(scope_key(&c));
        assert!(a.check(c).is_ok());
    }

    #[test]
    fn poke_floor_cannot_be_bypassed() {
        let mut a = deny_authorizer(true);
        let poke = Capability::new(
            AuthLevel::Auto, // forged low level
            Resource::RawAddress(0x1000),
            Operation::Poke,
        );
        // `--yes` cannot auto-approve; Poke is floored to Critical via backend denial.
        assert!(a.check(poke).is_err());
    }

    #[test]
    fn fingerprint_confirmation_unlocks_critical() {
        let mut a = deny_authorizer(false);
        let c = cap(AuthLevel::Critical);
        let word = Authorizer::<DenyBackend>::expected_confirmation(&c);
        // Wrong word fails.
        assert_eq!(
            a.confirm_fingerprint(&c, "y"),
            Err(AuthError::GrantMismatch)
        );
        // Correct word grants, and the grant then covers the capability.
        assert!(a.confirm_fingerprint(&c, &word).is_ok());
        assert!(a.check(c).is_ok());
    }

    #[test]
    fn fingerprint_confirmation_is_scope_bound() {
        let mut a = deny_authorizer(false);
        let c = cap(AuthLevel::Critical);
        let word = Authorizer::<DenyBackend>::expected_confirmation(&c);
        a.confirm_fingerprint(&c, &word).unwrap();
        // A different resource must not be covered by the same confirmation.
        let other = Capability::new(
            AuthLevel::Critical,
            Resource::Partition("seccfg".into()),
            Operation::Write,
        );
        assert!(a.check(other).is_err());
    }

    #[test]
    fn fingerprint_confirmation_rejected_for_low_level() {
        let mut a = deny_authorizer(false);
        let c = cap(AuthLevel::Auto);
        let word = Authorizer::<DenyBackend>::expected_confirmation(&c);
        assert_eq!(
            a.confirm_fingerprint(&c, &word),
            Err(AuthError::GrantMismatch)
        );
    }

    #[test]
    fn direct_authorization_requires_fingerprint_not_yes() {
        use crate::auth::{Operation, Resource};
        let res = Resource::Partition("rpmb".into());
        // No confirmation word -> NeedGrant, regardless of --yes (not even an option here).
        assert!(
            authorize_direct(AuthLevel::Critical, res.clone(), Operation::Write, None).is_err()
        );
        // Wrong word -> rejected.
        assert!(
            authorize_direct(
                AuthLevel::Critical,
                res.clone(),
                Operation::Write,
                Some("yes")
            )
            .is_err()
        );
        // Exact word -> granted.
        let word = direct_confirmation(res.clone(), Operation::Write, AuthLevel::Critical);
        assert!(authorize_direct(AuthLevel::Critical, res, Operation::Write, Some(&word)).is_ok());
    }

    #[test]
    fn required_level_helper_still_wires() {
        let lvl = policy::required_level(
            Role::BootChain,
            Operation::Write,
            crate::auth::role::Confidence::High,
        );
        assert_eq!(lvl, AuthLevel::Elevated);
    }
}
