//! `recipe` command-line surface (M1).
//!
//! Subcommands:
//! - `recipe list`                 — list built-in declarative recipes;
//! - `recipe plan <name>`          — render the plan + capability audit (offline);
//! - `recipe dry-run <name>`       — alias of `plan` (no execution, no device);
//! - `recipe apply <name> [--yes]` — run the transaction through the M0 sandbox;
//! - `recipe status <name>`        — show a freshly-built plan’s audit summary;
//! - `recipe rollback <name>`      — demonstrate the undo order for reversible steps.
//!
//! Honest boundary: this CLI drives the transaction engine with an in-memory
//! [`RecordingSink`]. It *enforces* the same authorization decisions as device
//! writes, but performs no USB I/O — a real ops sink is a later milestone
//! (device-backed execution, M5). Output never claims the device was flashed.

use super::builtin;
use super::engine::{Plan, Transaction};
use super::model::Recipe;
use super::{ApprovalBackend, RecordingSink};
use crate::auth::{Authorizer, DenyBackend};

fn usage() -> String {
    String::from(
        "Usage: mtkclient recipe <list|plan|dry-run|apply|status|rollback> [name] [--yes] [--format text|json]\n\
         Commands:\n\
           list                    list built-in recipes\n\
           plan <name>             show ordered steps + required auth levels (offline)\n\
           dry-run <name>          alias of plan\n\
           apply <name> [--yes]    run the transaction under the M0 sandbox (no device I/O)\n\
           status <name>           show plan audit summary\n\
           rollback <name>         show undo order for reversible steps\n",
    )
}

fn json_escape(s: &str) -> String {
    s.chars()
        .flat_map(|c| match c {
            '"' => "\\\\\"".chars().collect::<Vec<_>>(),
            '\\' => "\\\\\\\\".chars().collect::<Vec<_>>(),
            '\n' => "\\\\n".chars().collect::<Vec<_>>(),
            other => vec![other],
        })
        .collect()
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn format_is_json(args: &[String]) -> bool {
    args.iter().any(|a| a == "--format") && args.iter().any(|a| a == "json")
}

fn positional(args: &[String]) -> Option<String> {
    args.iter()
        .find(|a| !a.starts_with('-') && *a != "text" && *a != "json")
        .cloned()
}

fn resolve(name: &str) -> Result<Recipe, String> {
    builtin::get(name).ok_or_else(|| {
        format!("Unknown recipe '{name}'. Run `mtkclient recipe list` for built-in recipes.")
    })
}

fn plan_json(recipe: &Recipe, plan: &Plan) -> String {
    let steps: Vec<String> = plan
        .steps
        .iter()
        .zip(recipe.steps.iter())
        .map(|(p, s)| {
            format!(
                "{{\"id\":\"{}\",\"level\":\"{}\",\"reversible\":{},\"command\":\"{}\"}}",
                json_escape(&p.id),
                p.capability.level.as_str(),
                p.reversible,
                json_escape(&s.command),
            )
        })
        .collect();
    format!(
        "{{\"recipe\":\"{}\",\"max_level\":\"{}\",\"resources\":[{}],\"steps\":[{}]}}\n",
        json_escape(&recipe.name),
        plan.max_level.as_str(),
        plan.resources
            .iter()
            .map(|r| format!("\"{}\"", json_escape(r)))
            .collect::<Vec<_>>()
            .join(","),
        steps.join(","),
    )
}

/// Entry point called from `app::startup` before any device handshake.
pub fn cmd_recipe(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    let rest = if args.is_empty() { &[] } else { &args[1..] };
    match sub {
        "list" => {
            for r in builtin::all() {
                println!("  {:<22} {} ({} steps)", r.name, r.summary, r.steps.len());
            }
            Ok(())
        }
        "plan" | "dry-run" => {
            let name = positional(rest).ok_or_else(usage)?;
            let recipe = resolve(&name)?;
            let plan = Plan::build(&recipe).map_err(|e| e.to_string())?;
            let tx = Transaction::new(plan);
            if format_is_json(rest) {
                print!("{}", plan_json(&recipe, &tx.plan));
            } else {
                print!("{}", tx.render_plan(&recipe));
                println!("Note: dry-run only — no device was contacted, no write was performed.");
            }
            Ok(())
        }
        "apply" => {
            let name = positional(rest).ok_or_else(usage)?;
            let recipe = resolve(&name)?;
            let plan = Plan::build(&recipe).map_err(|e| e.to_string())?;
            let mut tx = Transaction::new(plan);
            let mut sink = RecordingSink::default();

            // Authorization: `--yes` uses a backend that auto-approves only what
            // the M0 authorizer allows (L0/L1); L2/L3 need an explicit grant, so
            // we use an approval backend capped at the level `--yes` unlocks.
            // Without `--yes`, use the deny backend: a non-interactive batch
            // cannot silently authorize elevated/critical steps.
            let assume_yes = flag(rest, "--yes");
            let summary;
            if assume_yes {
                let mut auth = Authorizer::new(
                    true,
                    ApprovalBackend {
                        max_level: crate::auth::AuthLevel::Standard,
                    },
                );
                match tx.apply(&recipe, &mut sink, &mut auth) {
                    Ok(()) => summary = tx.status(),
                    Err(e) => {
                        println!("{}", tx.status());
                        return Err(format!("apply aborted: {e}"));
                    }
                }
            } else {
                let mut auth = Authorizer::new(false, DenyBackend);
                match tx.apply(&recipe, &mut sink, &mut auth) {
                    Ok(()) => summary = tx.status(),
                    Err(e) => {
                        println!("{}", tx.status());
                        return Err(format!(
                            "apply aborted: {e}. Re-run with --yes to auto-approve L0/L1; elevated/critical steps need an interactive grant."
                        ));
                    }
                }
            }
            println!("{summary}");
            println!("Executed steps (in-memory sink): {:?}", sink.executed);
            println!(
                "Note: transaction engine enforced M0 authorization; no device I/O was performed."
            );
            Ok(())
        }
        "status" | "rollback" => {
            let name = positional(rest).ok_or_else(usage)?;
            let recipe = resolve(&name)?;
            let plan = Plan::build(&recipe).map_err(|e| e.to_string())?;
            let mut tx = Transaction::new(plan);
            if sub == "status" {
                println!("{}", tx.status());
            } else {
                // Show the order in which reversible steps would be undone.
                let reversible: Vec<&str> = recipe
                    .steps
                    .iter()
                    .rev()
                    .filter(|s| s.is_reversible())
                    .map(|s| s.id.as_str())
                    .collect();
                let mut sink = RecordingSink::default();
                let _ = tx.rollback(&recipe, &mut sink);
                println!("{}", tx.status());
                println!("Undo order (reversible steps): {:?}", reversible);
            }
            Ok(())
        }
        "" | "help" => {
            print!("{}", usage());
            Ok(())
        }
        other => Err(format!("Unknown recipe subcommand '{other}'.\n{}", usage())),
    }
}
