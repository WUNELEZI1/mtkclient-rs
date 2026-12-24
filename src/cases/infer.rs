//! Deterministic case inference (M6): similar-chip path recommendation.
//!
//! No AI, no randomness, no network. Every recommendation comes from bounded
//! field matching over de-identified `CaseEntry` records and carries an
//! explainable evidence list, a confidence score and sample counts. Low-sample
//! or seed-only evidence is explicitly disclosed so the engine never pretends
//! to know more than the library contains.

use std::collections::BTreeMap;

use crate::telemetry::Outcome;

use super::model::{CaseEntry, CaseQuery, CaseSource, Evidence, Recommendation};

/// Weight table (sum = 106; normalized to 0..100).
const W_CHIP: u32 = 40;
const W_CHIP_FAMILY: u32 = 10;
const W_COMMAND: u32 = 20;
const W_OUTCOME: u32 = 10;
const W_ERROR: u32 = 12;
const W_PRELOADER: u32 = 6;
const W_DA: u32 = 6;
const W_HOST_OS: u32 = 4;
const W_TITLE: u32 = 8;
const MAX_WEIGHT: u32 =
    W_CHIP + W_COMMAND + W_OUTCOME + W_ERROR + W_PRELOADER + W_DA + W_HOST_OS + W_TITLE;

/// Score one case against a query; returns raw points and explainable evidence.
fn score_case(case: &CaseEntry, q: &CaseQuery) -> (u32, Vec<Evidence>) {
    let mut points = 0u32;
    let mut ev = Vec::new();

    if let Some(chip) = q.chip.as_deref() {
        if case.chip.eq_ignore_ascii_case(chip) {
            points += W_CHIP;
            ev.push(Evidence {
                field: "chip",
                detail: format!("exact {}", case.chip),
                points: W_CHIP,
            });
        } else if chip_family(&case.chip) == chip_family(chip) && chip_family(chip).len() >= 4 {
            points += W_CHIP_FAMILY;
            ev.push(Evidence {
                field: "chip",
                detail: format!("family {}", case.chip),
                points: W_CHIP_FAMILY,
            });
        }
    }
    if let Some(cmd) = q.command_path.as_deref()
        && case.command_path == cmd
    {
        points += W_COMMAND;
        ev.push(Evidence {
            field: "command_path",
            detail: cmd.to_string(),
            points: W_COMMAND,
        });
    }
    if let Some(outcome) = q.outcome.as_deref()
        && case.outcome.as_str() == outcome
    {
        points += W_OUTCOME;
        ev.push(Evidence {
            field: "outcome",
            detail: outcome.to_string(),
            points: W_OUTCOME,
        });
    }
    if let Some(code) = q.error_code.as_deref()
        && case.error_code.as_deref() == Some(code)
    {
        points += W_ERROR;
        ev.push(Evidence {
            field: "error_code",
            detail: code.to_string(),
            points: W_ERROR,
        });
    }
    if let Some(pre) = case.preloader_ver.as_deref() {
        points += W_PRELOADER;
        ev.push(Evidence {
            field: "preloader_ver",
            detail: pre.to_string(),
            points: W_PRELOADER,
        });
    }
    if let Some(da) = case.da_ver.as_deref() {
        points += W_DA;
        ev.push(Evidence {
            field: "da_ver",
            detail: da.to_string(),
            points: W_DA,
        });
    }
    if q.chip.is_some() {
        points += W_HOST_OS;
        ev.push(Evidence {
            field: "host_os",
            detail: case.host_os.as_str().to_string(),
            points: W_HOST_OS,
        });
    }
    if let Some(chip) = q.chip.as_deref() {
        let overlap = token_overlap(&case.title, chip);
        if overlap > 0 {
            let p = (overlap * W_TITLE).min(W_TITLE);
            points += p;
            ev.push(Evidence {
                field: "title",
                detail: format!("{overlap} shared token(s)"),
                points: p,
            });
        }
    }
    (points, ev)
}

/// MT6768 -> "MT67", MT6877 -> "MT68"; used only for weak family affinity.
fn chip_family(chip: &str) -> String {
    chip.chars().take(4).collect()
}

/// Count meaningful tokens from `title` also present in `chip` (case-insensitive).
fn token_overlap(title: &str, chip: &str) -> u32 {
    let chip_lower = chip.to_ascii_lowercase();
    title
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() >= 3)
        .filter(|t| chip_lower.contains(&t.to_ascii_lowercase()))
        .count() as u32
}

/// Cluster key kept as a sorted BTreeMap so iteration order is deterministic.
type ClusterKey = (String, String);

/// Produce up to `q.limit_or_default()` deterministic recommendations.
/// Empty query input returns no recommendations (fail closed, never fabricate).
pub fn recommend(cases: &[CaseEntry], q: &CaseQuery) -> Vec<Recommendation> {
    if q.chip.is_none() && q.command_path.is_none() && q.outcome.is_none() && q.error_code.is_none()
    {
        return Vec::new();
    }
    let mut groups: BTreeMap<ClusterKey, Vec<(u32, &CaseEntry)>> = BTreeMap::new();
    for case in cases {
        let (points, _) = score_case(case, q);
        if points == 0 {
            continue;
        }
        let key = (
            case.command_path.clone(),
            case.error_code.clone().unwrap_or_default(),
        );
        groups.entry(key).or_default().push((points, case));
    }

    let mut out: Vec<Recommendation> = Vec::new();
    for ((path, code), mut members) in groups {
        // Deterministic member order: score desc, then timestamp asc.
        members.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then(a.1.timestamp_unix.cmp(&b.1.timestamp_unix))
        });
        let n = members.len();
        let top_k = n.min(5);
        let avg_points: u32 = members[..top_k].iter().map(|(p, _)| *p).sum::<u32>() / top_k as u32;
        // Confidence measures match quality; `low_sample` and `sample_count`
        // disclose evidence strength separately instead of obscuring both.
        let confidence = ((avg_points as f64 / MAX_WEIGHT as f64) * 100.0)
            .round()
            .clamp(0.0, 100.0) as u32;
        let success_count = members
            .iter()
            .filter(|(_, c)| c.outcome == Outcome::Success)
            .count();
        let all_seed = members.iter().all(|(_, c)| c.source == CaseSource::Seed);
        let low_sample = n < 3 || all_seed;
        let (_, ev) = score_case(members[0].1, q);
        let mut blockers: Vec<String> = Vec::new();
        for (_, c) in &members {
            if c.outcome == Outcome::Failed && !blockers.contains(&c.title) {
                blockers.push(c.title.clone());
                if blockers.len() >= 3 {
                    break;
                }
            }
        }
        let explanation = format!(
            "{n} similar case(s), {success_count} success; confidence {confidence}/100 from {} matched signals{}{}",
            ev.len(),
            if low_sample {
                "; low sample / seed evidence"
            } else {
                ""
            },
            if all_seed {
                " (synthetic seed only)"
            } else {
                ""
            }
        );
        out.push(Recommendation {
            command_path: path,
            error_code: if code.is_empty() { None } else { Some(code) },
            confidence,
            sample_count: n,
            success_count,
            evidence: ev,
            explanation,
            top_blockers: blockers,
            low_sample,
        });
    }
    // Deterministic order: confidence desc, sample_count desc, successes desc,
    // path asc, code asc.
    out.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then(b.sample_count.cmp(&a.sample_count))
            .then(b.success_count.cmp(&a.success_count))
            .then(a.command_path.cmp(&b.command_path))
            .then(a.error_code.cmp(&b.error_code))
    });
    out.truncate(q.limit_or_default());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::{Json, json_object};

    fn entry(
        chip: &str,
        cmd: &str,
        outcome: &str,
        code: Option<&str>,
        source: CaseSource,
    ) -> CaseEntry {
        let fields = vec![
            ("schema_version".into(), Json::n(1)),
            ("timestamp_unix".into(), Json::n(1_700_000_000u64)),
            ("timestamp_utc".into(), Json::s("2023-11-14T22:13:00Z")),
            ("tool_version".into(), Json::s("0.1.6")),
            ("host_os".into(), Json::s("windows")),
            ("arch".into(), Json::s("x86_64")),
            ("locale".into(), Json::s("en-US")),
            ("expert_mode".into(), Json::b(false)),
            ("chip".into(), Json::s(chip)),
            ("preloader_ver".into(), Json::raw("null")),
            ("da_ver".into(), Json::raw("null")),
            ("layout_digest".into(), Json::raw("null")),
            ("command_path".into(), Json::s(cmd)),
            ("outcome".into(), Json::s(outcome)),
            (
                "error_code".into(),
                match code {
                    Some(c) => Json::s(c),
                    None => Json::raw("null"),
                },
            ),
            ("elapsed_ms".into(), Json::n(120)),
            (
                "case_title".into(),
                Json::raw(json_object(&[
                    (
                        "title".into(),
                        Json::s(format!("{outcome} · {chip} · {cmd}")),
                    ),
                    ("summary".into(), Json::s("1 step / 120ms")),
                ])),
            ),
            ("source".into(), Json::s(source.as_str())),
        ];
        CaseEntry::from_json(&json_object(&fields), source).unwrap()
    }

    #[test]
    fn empty_query_returns_no_recommendations() {
        let cases = vec![entry("MT6768", "doctor", "failed", None, CaseSource::Local)];
        assert!(recommend(&cases, &CaseQuery::default()).is_empty());
    }

    #[test]
    fn exact_chip_match_beats_family_match() {
        let cases = vec![
            entry("MT6768", "doctor", "failed", Some("E1"), CaseSource::Local),
            entry("MT6771", "flash_w", "success", None, CaseSource::Local),
        ];
        let q = CaseQuery {
            chip: Some("MT6768".into()),
            ..Default::default()
        };
        let recs = recommend(&cases, &q);
        assert_eq!(recs[0].command_path, "doctor");
        assert!(recs[0].confidence > 40);
        assert!(recs.len() < 2 || recs[0].confidence > recs[1].confidence);
        assert!(
            recs[0]
                .evidence
                .iter()
                .any(|e| e.field == "chip" && e.points == W_CHIP)
        );
    }

    #[test]
    fn ranking_is_deterministic() {
        let cases = vec![
            entry("MT6768", "doctor", "failed", None, CaseSource::Local),
            entry("MT6768", "flash_w", "success", None, CaseSource::Local),
            entry("MT6768", "unlock", "success", None, CaseSource::Local),
        ];
        let q = CaseQuery {
            chip: Some("MT6768".into()),
            ..Default::default()
        };
        let a = recommend(&cases, &q);
        let b = recommend(&cases, &q);
        assert_eq!(a, b);
    }

    #[test]
    fn seed_only_evidence_is_flagged_low_sample() {
        let cases = vec![entry("MT6768", "doctor", "failed", None, CaseSource::Seed)];
        let q = CaseQuery {
            chip: Some("MT6768".into()),
            ..Default::default()
        };
        let recs = recommend(&cases, &q);
        assert!(recs[0].low_sample);
        assert!(recs[0].explanation.contains("seed"));
    }

    #[test]
    fn limits_are_bounded() {
        let cases = vec![entry("MT6768", "doctor", "failed", None, CaseSource::Local)];
        let q = CaseQuery {
            chip: Some("MT6768".into()),
            limit: 999,
            ..Default::default()
        };
        assert_eq!(q.limit_or_default(), 20);
        assert_eq!(recommend(&cases, &q).len(), 1);
    }
}
