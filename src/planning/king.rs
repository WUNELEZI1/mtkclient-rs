//! M10 "KING" meta-planner: bounded, deterministic model selection (no AI).
//!
//! KING does not invent capabilities or touch a device. Given a structured
//! observation, it selects (and optionally composes) one of the already
//! verified decision models in a finite space, with confidence, evidence,
//! alternatives and a validation verdict. Unknown / out-of-bound situations
//! return `Manual` ("no verified model") instead of guessing.
//!
//! Safety red line: KING never bypasses the M0 authorization sandbox. It only
//! decides *which model* plans the next step, and any high-risk write signal
//! forces `M0Conservative` as the primary model.

use crate::output::{Json, json_object};

use super::PlanDomain;

/// Verified decision models in the bounded action space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelKind {
    Exploit,
    Fs,
    OsAdapt,
    /// M0 conservative capability-sandbox / role-identification model.
    M0Conservative,
    /// No verified model covers this observation; human/community support needed.
    Manual,
}

impl ModelKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exploit => "exploit",
            Self::Fs => "fs",
            Self::OsAdapt => "os-adapt",
            Self::M0Conservative => "m0-conservative",
            Self::Manual => "manual",
        }
    }

    pub const fn domain(self) -> Option<PlanDomain> {
        match self {
            Self::Exploit => Some(PlanDomain::Exploit),
            Self::Fs => Some(PlanDomain::Fs),
            Self::OsAdapt => Some(PlanDomain::OsAdapt),
            Self::M0Conservative | Self::Manual => None,
        }
    }
}

/// Bounded observation signals — no free-form user strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Signal {
    KnownChip,
    UnknownChip,
    DaLoaded,
    BromOnly,
    PreloaderLoop,
    KnownPartitionRole,
    MisleadingPartitionName,
    UnknownPartition,
    VerifiedImage,
    UnverifiedImage,
    HighRiskWrite,
    ReadOnlyProbe,
}

impl Signal {
    pub fn parse(token: &str) -> Option<Self> {
        match token.to_ascii_lowercase().replace('-', "_").as_str() {
            "known_chip" => Some(Self::KnownChip),
            "unknown_chip" => Some(Self::UnknownChip),
            "da_loaded" => Some(Self::DaLoaded),
            "brom_only" => Some(Self::BromOnly),
            "preloader_loop" => Some(Self::PreloaderLoop),
            "known_partition_role" => Some(Self::KnownPartitionRole),
            "misleading_partition_name" => Some(Self::MisleadingPartitionName),
            "unknown_partition" => Some(Self::UnknownPartition),
            "verified_image" => Some(Self::VerifiedImage),
            "unverified_image" => Some(Self::UnverifiedImage),
            "high_risk_write" => Some(Self::HighRiskWrite),
            "read_only_probe" => Some(Self::ReadOnlyProbe),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KnownChip => "known-chip",
            Self::UnknownChip => "unknown-chip",
            Self::DaLoaded => "da-loaded",
            Self::BromOnly => "brom-only",
            Self::PreloaderLoop => "preloader-loop",
            Self::KnownPartitionRole => "known-partition-role",
            Self::MisleadingPartitionName => "misleading-partition-name",
            Self::UnknownPartition => "unknown-partition",
            Self::VerifiedImage => "verified-image",
            Self::UnverifiedImage => "unverified-image",
            Self::HighRiskWrite => "high-risk-write",
            Self::ReadOnlyProbe => "read-only-probe",
        }
    }
}

/// Structured observation fed to KING. Signals are sorted and deduplicated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub signals: Vec<Signal>,
    pub chip_family: Option<String>,
}

impl Observation {
    pub fn new(mut signals: Vec<Signal>) -> Self {
        signals.sort_unstable();
        signals.dedup();
        Self {
            signals,
            chip_family: None,
        }
    }

    fn has(&self, s: Signal) -> bool {
        self.signals.contains(&s)
    }
}

/// Explainable meta-decision with explicit validation boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelDecision {
    pub primary: ModelKind,
    /// Underlying specialized planner domain, if the selected model is one.
    pub primary_domain: Option<PlanDomain>,
    pub companion: Option<ModelKind>,
    pub confidence: u32,
    pub evidence: Vec<&'static str>,
    pub alternatives: Vec<(&'static str, u32)>,
    pub validation: &'static str,
    pub explanation: String,
    pub no_model: bool,
}

impl ModelDecision {
    pub fn to_json(&self) -> String {
        let sigs: Vec<String> = self
            .evidence
            .iter()
            .map(|s| Json::s(*s).to_json_string())
            .collect();
        let alts: Vec<String> = self
            .alternatives
            .iter()
            .map(|(name, score)| {
                json_object(&[
                    ("model".into(), Json::s(*name)),
                    ("score".into(), Json::n(*score)),
                ])
            })
            .collect();
        json_object(&[
            ("primary".into(), Json::s(self.primary.as_str())),
            (
                "primary_domain".into(),
                match self.primary_domain {
                    Some(d) => Json::s(d.label()),
                    None => Json::raw("null"),
                },
            ),
            (
                "companion".into(),
                match self.companion {
                    Some(m) => Json::s(m.as_str()),
                    None => Json::raw("null"),
                },
            ),
            ("confidence".into(), Json::n(self.confidence)),
            (
                "evidence".into(),
                Json::raw(format!("[{}]", sigs.join(","))),
            ),
            (
                "alternatives".into(),
                Json::raw(format!("[{}]", alts.join(","))),
            ),
            ("validation".into(), Json::s(self.validation)),
            ("explanation".into(), Json::s(&self.explanation)),
            ("no_model".into(), Json::b(self.no_model)),
            ("sandbox_bypass".into(), Json::b(false)),
        ])
    }
}

/// One deterministic, bounded meta-rule.
struct Rule {
    id: &'static str,
    primary: ModelKind,
    companion: Option<ModelKind>,
    base: u32,
    validation: &'static str,
    test: fn(&Observation) -> bool,
}

const MIN_CONFIDENCE: u32 = 40;

fn rules() -> [Rule; 7] {
    [
        Rule {
            id: "high-risk-write-requires-m0",
            primary: ModelKind::M0Conservative,
            companion: None,
            base: 95,
            validation: "requires-checkpoint-and-auth",
            test: |o| o.has(Signal::HighRiskWrite),
        },
        Rule {
            id: "misleading-or-unknown-role-conservative",
            primary: ModelKind::M0Conservative,
            companion: Some(ModelKind::Fs),
            base: 88,
            validation: "verified-invariants",
            test: |o| o.has(Signal::MisleadingPartitionName) || o.has(Signal::UnknownPartition),
        },
        Rule {
            id: "preloader-loop-exploit",
            primary: ModelKind::Exploit,
            companion: Some(ModelKind::M0Conservative),
            base: 86,
            validation: "requires-sim",
            test: |o| o.has(Signal::PreloaderLoop),
        },
        Rule {
            id: "da-loaded-known-fs",
            primary: ModelKind::Fs,
            companion: None,
            base: 80,
            validation: "verified-invariants",
            test: |o| o.has(Signal::DaLoaded) && o.has(Signal::KnownPartitionRole),
        },
        Rule {
            id: "verified-image-exploit",
            primary: ModelKind::Exploit,
            companion: Some(ModelKind::M0Conservative),
            base: 74,
            validation: "requires-sim",
            test: |o| o.has(Signal::VerifiedImage) && o.has(Signal::BromOnly),
        },
        Rule {
            id: "read-only-unknown-chip-conservative",
            primary: ModelKind::M0Conservative,
            companion: Some(ModelKind::Fs),
            base: 65,
            validation: "verified-invariants",
            test: |o| o.has(Signal::ReadOnlyProbe) && o.has(Signal::UnknownChip),
        },
        Rule {
            id: "os-adapt-known-chip",
            primary: ModelKind::OsAdapt,
            companion: None,
            base: 50,
            validation: "verified-invariants",
            test: |o| o.has(Signal::KnownChip) && o.has(Signal::ReadOnlyProbe),
        },
    ]
}

/// Deterministically choose a model (or refuse with `Manual`).
pub fn decide(obs: &Observation) -> ModelDecision {
    let all_rules = rules();
    let mut scored: Vec<(&Rule, u32)> = Vec::new();
    for rule in &all_rules {
        if (rule.test)(obs) {
            let mut score = rule.base;
            if obs.has(Signal::KnownChip) {
                score = score.saturating_add(2);
            }
            if obs.has(Signal::VerifiedImage) {
                score = score.saturating_add(2);
            }
            if obs.has(Signal::UnverifiedImage) {
                score = score.saturating_sub(10);
            }
            scored.push((rule, score.clamp(0, 100)));
        }
    }
    // Deterministic tie-break: score desc, then rule id asc.
    scored.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.id.cmp(b.0.id)));

    let alternatives: Vec<(&'static str, u32)> = scored
        .iter()
        .skip(1)
        .map(|(r, s)| (r.id, *s))
        .take(3)
        .collect();
    let evidence: Vec<&'static str> = obs.signals.iter().map(|s| s.as_str()).collect();

    match scored.first() {
        Some((rule, score)) if *score >= MIN_CONFIDENCE => {
            // Safety invariant: high-risk writes can never select a non-M0 primary.
            let (primary, companion, validation) = if obs.has(Signal::HighRiskWrite)
                && rule.primary != ModelKind::M0Conservative
            {
                (ModelKind::M0Conservative, None, "requires-checkpoint-and-auth")
            } else {
                (rule.primary, rule.companion, rule.validation)
            };
            ModelDecision {
                primary,
                primary_domain: primary.domain(),
                companion: if companion == Some(primary) {
                    None
                } else {
                    companion
                },
                confidence: *score,
                evidence,
                alternatives,
                validation,
                explanation: format!(
                    "KING selected {} via '{}' (confidence {}/100); model space is bounded and M0 authorization is never bypassed",
                    primary.as_str(),
                    rule.id,
                    score
                ),
                no_model: false,
            }
        }
        _ => ModelDecision {
            primary: ModelKind::Manual,
            primary_domain: None,
            companion: None,
            confidence: 0,
            evidence,
            alternatives,
            validation: "manual-review-required",
            explanation:
                "No verified decision model covers this observation; human/community support required (no capability fabricated)"
                    .into(),
            no_model: true,
        },
    }
}

/// `strategy king [--signal <token>]... [--format text|json]` — offline meta-decision.
pub fn cmd_king(args: &[String], root_format: crate::output::OutputFormat) -> Result<(), String> {
    let mut signals = Vec::new();
    let mut json = root_format == crate::output::OutputFormat::Json;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "king" => i += 1, // canonical subcommand token itself
            "--signal" => {
                let token = args
                    .get(i + 1)
                    .ok_or("strategy king: --signal requires a token")?;
                signals.push(
                    Signal::parse(token)
                        .ok_or_else(|| format!("strategy king: unknown signal '{token}'"))?,
                );
                i += 2;
            }
            "--format" => {
                let v = args
                    .get(i + 1)
                    .ok_or("strategy king: --format requires a value")?;
                json = matches!(v.as_str(), "json");
                i += 2;
            }
            other => return Err(format!("strategy king: unknown argument '{other}'")),
        }
    }
    let decision = decide(&Observation::new(signals));
    if json {
        print!(
            "{}",
            crate::output::Envelope::ok("strategy-king")
                .data("decision", Json::raw(decision.to_json()))
                .render_json()
        );
    } else {
        println!("KING meta-decision (bounded model space, no device I/O):");
        println!("  primary: {}", decision.primary.as_str());
        if let Some(c) = decision.companion {
            println!("  companion: {}", c.as_str());
        }
        println!("  confidence: {}/100", decision.confidence);
        println!("  validation: {}", decision.validation);
        println!("  explanation: {}", decision.explanation);
        if !decision.evidence.is_empty() {
            println!("  evidence: {}", decision.evidence.join(", "));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn high_risk_write_always_selects_m0() {
        let obs = Observation::new(vec![
            Signal::KnownChip,
            Signal::DaLoaded,
            Signal::HighRiskWrite,
        ]);
        let d = decide(&obs);
        assert_eq!(d.primary, ModelKind::M0Conservative);
        assert!(!d.no_model);
        assert_eq!(d.validation, "requires-checkpoint-and-auth");
    }

    #[test]
    fn misleading_name_is_overridden_by_conservative_model() {
        let obs = Observation::new(vec![
            Signal::KnownChip,
            Signal::MisleadingPartitionName,
            Signal::DaLoaded,
        ]);
        let d = decide(&obs);
        assert_eq!(d.primary, ModelKind::M0Conservative);
        assert_eq!(d.companion, Some(ModelKind::Fs));
        assert!(d.to_json().contains("\"sandbox_bypass\":false"));
    }

    #[test]
    fn unknown_scenario_returns_manual_no_model() {
        let obs = Observation::new(vec![Signal::UnknownChip, Signal::UnverifiedImage]);
        let d = decide(&obs);
        assert!(d.no_model);
        assert_eq!(d.primary, ModelKind::Manual);
        assert_eq!(d.confidence, 0);
    }

    #[test]
    fn decision_is_deterministic() {
        let obs = Observation::new(vec![
            Signal::KnownChip,
            Signal::DaLoaded,
            Signal::KnownPartitionRole,
            Signal::VerifiedImage,
        ]);
        assert_eq!(decide(&obs), decide(&obs));
        assert_eq!(decide(&obs).primary, ModelKind::Fs);
    }

    #[test]
    fn signal_parser_covers_all_variants() {
        for s in [
            Signal::KnownChip,
            Signal::UnknownChip,
            Signal::DaLoaded,
            Signal::BromOnly,
            Signal::PreloaderLoop,
            Signal::KnownPartitionRole,
            Signal::MisleadingPartitionName,
            Signal::UnknownPartition,
            Signal::VerifiedImage,
            Signal::UnverifiedImage,
            Signal::HighRiskWrite,
            Signal::ReadOnlyProbe,
        ] {
            assert_eq!(Signal::parse(s.as_str()), Some(s));
        }
        assert_eq!(Signal::parse("bogus"), None);
    }
}
