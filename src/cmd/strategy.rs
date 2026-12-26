//! `strategy <domain> [op]` — offline multi-planner decision trace.
//!
//! Show, step by step, which continuation each specialised planner picks and
//! why, using the shared three-dimensional weights (trigger/process/result) and
//! the stability-first policy. Domains: `exploit`, `fs`, `os`, `all`.
//!
//! Read-only: builds a device snapshot from optional flags, never touches a
//! device, never executes an exploit, never fabricates a capability.

use crate::core::capability::{Capability, CapabilitySet};
use crate::core::device::{DeviceState, ProtocolVersion};
use crate::core::plan::Mode;
use crate::planning::fs::BackendMode;
use crate::planning::m0;
use crate::planning::os::{HostOs, OsAdaptPlanner};
use crate::planning::{
    Candidate, ExploitPlanner, Frame, FsPlanner, PlannerRegistry, StrategyPlanner, drive, render,
};

/// Command entry point. `args` e.g. `["exploit", "printgpt", "--chip", "0x6768"]`.
pub fn cmd_strategy(
    args: &[String],
    root_format: crate::output::OutputFormat,
) -> Result<(), String> {
    if args.is_empty() {
        return Err(usage());
    }
    if args[0].eq_ignore_ascii_case("king") {
        return crate::planning::king::cmd_king(args, root_format);
    }
    let domain = args[0].to_ascii_lowercase();
    let op = args
        .get(1)
        .map(|s| s.as_str())
        .filter(|s| !s.starts_with("--"));

    let required = match op {
        Some(o) => {
            crate::ops::required_caps(o).ok_or_else(|| crate::i18n::tr("plan_unknown_op", &[o]))?
        }
        None => goal_for_domain(&domain),
    };

    let state = build_state(args);
    let mode = Mode::Auto;
    println!(
        "[strategy] domain={} mode={} device: {}",
        domain,
        mode.label(),
        state.summary()
    );
    println!(
        "[strategy] target capability=[{}]",
        required.names().join(",")
    );
    println!(
        "[strategy] three-axis weights: trigger=certainty | process=risk/cost (lower is safer) | result=capability gain; stability first\n"
    );

    match domain.as_str() {
        "exploit" => {
            let planner =
                ExploitPlanner::new(crate::exploit::registry::ExploitRegistry::builtin(), mode);
            run(&planner, &state, required, "ExploitPlanner");
        }
        "fs" => {
            let backend = if flag(args, "--attached") {
                BackendMode::Attached
            } else {
                BackendMode::ContractOnly
            };
            let planner = FsPlanner::new(backend);
            run(&planner, &state, required, "FsPlanner");
        }
        "os" => {
            let planner = OsAdaptPlanner::new(HostOs::current());
            println!("[strategy] host OS={}", planner.host().label());
            // OS adaptation grants no device capability; drive with an empty goal
            // to display its weighted read-only decisions.
            run(&planner, &state, CapabilitySet::EMPTY, "OsAdaptPlanner");
        }
        "all" => {
            // Registry-backed cross-domain decision: all planners share one
            // capability state space and the same stability-first policy, so a
            // single best step is chosen across domains (not per-domain in turn).
            let backend = if flag(args, "--attached") {
                BackendMode::Attached
            } else {
                BackendMode::ContractOnly
            };
            let host = HostOs::current();
            let registry = PlannerRegistry::builtin(mode, backend, host);

            println!("[strategy] registered domains: {}", {
                let d: Vec<&str> = registry.domains().iter().map(|x| x.label()).collect();
                d.join(", ")
            });
            let probe_frame = Frame::new(&state, CapabilitySet::EMPTY, required, 0);
            for domain in registry.domains() {
                println!(
                    "[strategy]   {}: {} candidate(s)",
                    domain.label(),
                    registry.candidates_in(&probe_frame, domain).len()
                );
            }

            // Show each domain's own trace (unchanged, zero regression) …
            let ep =
                ExploitPlanner::new(crate::exploit::registry::ExploitRegistry::builtin(), mode);
            run(&ep, &state, required, "ExploitPlanner");
            println!();
            let fp = FsPlanner::new(BackendMode::ContractOnly);
            run(&fp, &state, required, "FsPlanner");
            println!();
            let op = OsAdaptPlanner::new(HostOs::current());
            println!("[strategy] host OS={}", op.host().label());
            run(&op, &state, CapabilitySet::EMPTY, "OsAdaptPlanner");

            // … then the unified cross-domain plan from the registry.
            println!("\n── Unified cross-domain plan (PlannerRegistry) ──");
            let mut frame = Frame::new(&state, CapabilitySet::EMPTY, required, 0);
            let plan = registry.drive_all(&mut frame, required, 6);
            print!("{}", render(&plan));
        }
        "m0" => {
            println!(
                "[strategy] deterministic pessimistic planner (SSP + exponential utility, no belief, write-class excluded from auto-planning)\n"
            );
            // `--verify` runs the G1–G5 / AS1–AS6 acceptance audit instead of a plan.
            if flag(args, "--verify") {
                let checks = m0::audit(required, mode, &state);
                print!("{}", m0::render_audit(&checks));
                if checks.iter().all(|c| c.ok) {
                    println!("M0 acceptance verdict: all checks passed");
                } else {
                    println!("M0 acceptance verdict: there are failing checks");
                }
            } else {
                let result = m0::plan(&state, required, mode);
                print!("{}", m0::render(&result));
            }
        }
        _ => return Err(usage()),
    }
    Ok(())
}

fn run<P: StrategyPlanner>(planner: &P, state: &DeviceState, goal: CapabilitySet, title: &str) {
    println!("── {} ({}) ──", title, planner.domain().label());
    let mut frame = Frame::new(state, CapabilitySet::EMPTY, goal, 0);
    // Print the full weighted candidate table (feasible + excluded) for auditability.
    let cands: Vec<Candidate> = planner.candidates(&frame);
    println!("  candidate steps ({}):", cands.len());
    for c in &cands {
        println!(
            "    {:<28} {:<7} trg{:>3} prc{:>3} res{:>3} {} {}",
            c.key,
            c.phase,
            c.weights.trigger,
            c.weights.process,
            c.weights.result,
            if c.feasible {
                "[FEASIBLE]"
            } else {
                "[EXCLUDED]"
            },
            c.why
        );
    }
    let plan = drive(planner, &mut frame, goal, 6);
    print!("{}", render(&plan));
}

fn goal_for_domain(domain: &str) -> CapabilitySet {
    match domain {
        "exploit" | "m0" => CapabilitySet::from(Capability::DaAuthBypass),
        "fs" => CapabilitySet::from(Capability::StorageRead),
        // OS adaptation grants nothing: an empty goal means "show decisions".
        _ => CapabilitySet::EMPTY,
    }
}

fn build_state(args: &[String]) -> DeviceState {
    let code = arg_value(args, "--chip")
        .and_then(|s| parse_u16(&s))
        .unwrap_or(0);
    let safety = arg_value(args, "--safety")
        .and_then(|s| parse_u32(&s))
        .unwrap_or(0);
    let mut state = DeviceState {
        da_code: code,
        protocol: ProtocolVersion::Unknown,
        safety: crate::core::safety::SafetyFlags::from_raw(safety),
        ..Default::default()
    };
    state.name = if code != 0 {
        format!("0x{:04X}", code)
    } else {
        String::new()
    };
    state
}

fn usage() -> String {
    "Usage: strategy <exploit|fs|os|all|m0|king> [op|options] [--chip 0x6768] [--safety 0x6] [--attached] [--verify]\n  m0 --verify: run the G1-G5/AS1-AS6 acceptance audit (read-only)\n  king --signal <token>: M10 bounded meta-model selection (--format text|json)".to_string()
}

fn flag(args: &[String], key: &str) -> bool {
    args.iter().any(|a| a == key)
}

fn arg_value(args: &[String], key: &str) -> Option<String> {
    let pos = args.iter().position(|a| a == key)?;
    args.get(pos + 1).cloned()
}

fn parse_u16(s: &str) -> Option<u16> {
    let s = s.trim();
    let hex = crate::util::strip_hex_prefix(s);
    if hex.len() < s.len() {
        u16::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}

fn parse_u32(s: &str) -> Option<u32> {
    let s = s.trim();
    let hex = crate::util::strip_hex_prefix(s);
    if hex.len() < s.len() {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn goal_per_domain() {
        assert!(goal_for_domain("exploit").contains(Capability::DaAuthBypass));
        assert!(goal_for_domain("fs").contains(Capability::StorageRead));
        assert!(goal_for_domain("os").is_empty());
    }

    #[test]
    fn parse_helpers() {
        assert_eq!(parse_u16("0x6768"), Some(0x6768));
        assert_eq!(parse_u32("0x6"), Some(6));
        assert_eq!(parse_u16("zzz"), None);
        let args: Vec<String> = ["all", "--chip", "0x6768", "--attached"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(arg_value(&args, "--chip").as_deref(), Some("0x6768"));
        assert!(flag(&args, "--attached"));
    }

    #[test]
    fn bad_domain_rejected() {
        let args: Vec<String> = vec!["nonsense".into()];
        assert!(cmd_strategy(&args, crate::output::OutputFormat::Text).is_err());
    }

    #[test]
    fn registry_builds_all_three_domains() {
        // The unified `all` path constructs a registry-backed planner set;
        // assert the three built-in domains are present and M0 stays outside it.
        let reg =
            PlannerRegistry::builtin(Mode::Auto, BackendMode::ContractOnly, HostOs::current());
        let domains = reg.domains();
        assert_eq!(domains.len(), 3);
        assert!(domains.contains(&crate::planning::PlanDomain::Exploit));
        assert!(domains.contains(&crate::planning::PlanDomain::Fs));
        assert!(domains.contains(&crate::planning::PlanDomain::OsAdapt));
    }
}
