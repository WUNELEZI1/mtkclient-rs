//! Deterministic case title/summary generation (M4.1, section 22.2).
//!
//! The tool's planners already emit structured decisions (`DrivenPlan`,
//! `Candidate`, `Step`). We render those into a short human title + summary by
//! pure string templating — no AI, no randomness, fully unit-testable. This
//! keeps the "deterministic engine" philosophy and avoids leaking any free-form
//! user text (paths, names) into the telemetry record.

use crate::planning::{DrivenPlan, PlanDomain};
use crate::telemetry::model::CaseTitle;

/// Maximum characters kept from any structured token in the title/summary.
const MAX_TOKEN: usize = 48;

fn clamp_token(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= MAX_TOKEN {
        trimmed.to_string()
    } else {
        trimmed.chars().take(MAX_TOKEN).collect()
    }
}

/// Generate a title/summary from a driven planner result.
///
/// - title: `[ok|blocked] {chip} · {domain} · {first step key}`
/// - summary: `{N} steps / {elapsed}ms, goal {met|unmet}; first blocker: {reason}`
///
/// Used once a real run captures a `DrivenPlan`; M4.1 uses `from_command`.
#[allow(dead_code)]
pub fn from_plan(plan: &DrivenPlan, chip: &str) -> CaseTitle {
    let status = if plan.goal_met { "ok" } else { "blocked" };
    let domain: PlanDomain = plan
        .steps
        .first()
        .map(|s| s.candidate.domain)
        .unwrap_or(PlanDomain::Exploit);
    let first_key = plan
        .steps
        .first()
        .map(|s| s.candidate.key.as_str())
        .unwrap_or("no-step");

    let title = format!(
        "{} · {} · {} · {}",
        status,
        clamp_token(chip),
        domain.label(),
        clamp_token(first_key)
    );

    let goal_word = if plan.goal_met { "met" } else { "unmet" };
    let blocker = plan
        .stopped_reason
        .as_deref()
        .or_else(|| plan.steps.first().map(|s| s.reason.as_str()))
        .unwrap_or("none");
    let summary = format!(
        "{} steps / {}ms, goal {}; first blocker: {}",
        plan.steps.len(),
        plan.elapsed_ms,
        goal_word,
        clamp_token(blocker)
    );

    CaseTitle { title, summary }
}

/// Fallback for commands with no planner participation (plain read/write):
/// title `{command} · {role}`, summary records outcome and elapsed time.
pub fn from_command(command: &str, role: &str, elapsed_ms: u32) -> CaseTitle {
    CaseTitle {
        title: format!("{} · {}", clamp_token(command), clamp_token(role)),
        summary: format!("no planner; {}ms", elapsed_ms),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::planning::{Step, TriWeights};

    #[test]
    fn from_plan_renders_blocked_title() {
        let plan = DrivenPlan {
            steps: vec![Step {
                candidate: crate::planning::Candidate::new(
                    "carbonara:trigger",
                    PlanDomain::Exploit,
                    "trigger",
                    TriWeights::new(90, 20, 80),
                    10,
                    true,
                    "DA1 patched",
                ),
                score: 3,
                reason: "DA1 patched".into(),
            }],
            elapsed_ms: 1240,
            goal_met: false,
            stopped_reason: Some("DA1 patched, no exploit path".into()),
        };
        let t = from_plan(&plan, "MT6768");
        assert!(t.title.contains("blocked"));
        assert!(t.title.contains("MT6768"));
        assert!(t.title.contains("exploit"));
        assert!(t.summary.contains("1240ms"));
        assert!(t.summary.contains("unmet"));
    }

    #[test]
    fn from_plan_ok_title() {
        let plan = DrivenPlan {
            steps: vec![],
            elapsed_ms: 5,
            goal_met: true,
            stopped_reason: None,
        };
        let t = from_plan(&plan, "MT6771");
        assert!(t.title.starts_with("ok"));
        assert!(t.summary.contains("met"));
    }

    #[test]
    fn from_command_fallback() {
        let t = from_command("flash_w", "BootImage", 42);
        assert_eq!(t.title, "flash_w · BootImage");
        assert!(t.summary.contains("42ms"));
    }

    #[test]
    fn clamps_long_tokens() {
        let long = "A".repeat(200);
        let t = from_command(&long, "role", 1);
        assert!(t.title.chars().count() <= 60);
    }
}
