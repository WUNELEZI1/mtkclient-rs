//! `recipe` command-line surface (M1) + M2 machine-readable output reference.
//!
//! Subcommands:
//! - `recipe list`                 — list built-in declarative recipes;
//! - `recipe plan <name>`          — render the plan + capability audit (offline);
//! - `recipe dry-run <name>`       — alias of `plan` (no execution, no device);
//! - `recipe apply <name> [--yes]` — run the transaction through the M0 sandbox;
//! - `recipe status <name>`        — show a freshly-built plan's audit summary;
//! - `recipe rollback <name>`      — demonstrate the undo order for reversible steps.
//!
//! This is the reference implementation of the M2 output contract: with
//! `--format json` stdout carries exactly one strict-JSON envelope (schema,
//! command, status, data, warnings) and every progress/warning/diagnostic goes
//! to stderr via [`crate::output::emit`]. Without it, human text stays on stdout.
//!
//! Honest boundary: this CLI drives the transaction engine with an in-memory
//! [`RecordingSink`]. It *enforces* the same authorization decisions as device
//! writes, but performs no USB I/O — a real ops sink is a later milestone (M5).
//! Output never claims the device was flashed.

use super::builtin;
use super::engine::{Plan, Transaction};
use super::model::Recipe;
use super::{ApprovalBackend, RecordingSink};
use crate::auth::{AuthLevel, Authorizer, DenyBackend};
use crate::output::{Envelope, Json, OutputFormat, Warning, emit, json_object, json_string_array};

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

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn positional(args: &[String]) -> Option<String> {
    args.iter()
        .find(|a| {
            !a.starts_with('-') && *a != "text" && *a != "json" && !a.starts_with("--format=")
        })
        .cloned()
}

fn resolve(name: &str) -> Result<Recipe, String> {
    builtin::get(name).ok_or_else(|| {
        format!("Unknown recipe '{name}'. Run `mtkclient recipe list` for built-in recipes.")
    })
}

/// Effective format: command-level `--format` wins over the injected root value.
fn format_of(args: &[String], root: OutputFormat) -> Result<OutputFormat, String> {
    if args
        .iter()
        .any(|a| a == "--format" || a.starts_with("--format="))
    {
        OutputFormat::from_args(args)
    } else {
        Ok(root)
    }
}

fn to_warnings(recipe: &Recipe) -> Vec<Warning> {
    recipe
        .warnings()
        .into_iter()
        .map(|(step, text)| Warning::new(step, text))
        .collect()
}

fn state_str(state: crate::recipe::TxState) -> &'static str {
    match state {
        crate::recipe::TxState::Planned => "planned",
        crate::recipe::TxState::Applied => "applied",
        crate::recipe::TxState::Failed => "failed",
        crate::recipe::TxState::RolledBack => "rolled_back",
        crate::recipe::TxState::PartialRollback => "partial_rollback",
    }
}

/// Build the `plan` data object. Uses `Recipe::max_level` as an independent
/// cross-check of the engine's aggregated level (both must agree).
fn plan_data(recipe: &Recipe, plan: &Plan) -> Json {
    let steps: Vec<String> = plan
        .steps
        .iter()
        .zip(recipe.steps.iter())
        .map(|(p, s)| {
            json_object(&[
                ("id".into(), Json::s(&p.id)),
                ("level".into(), Json::s(p.capability.level.as_str())),
                ("reversible".into(), Json::b(p.reversible)),
                ("command".into(), Json::s(&s.command)),
                (
                    "warning".into(),
                    s.warning.as_deref().map(Json::s).unwrap_or(Json::s("")),
                ),
            ])
        })
        .collect();
    Json::raw(json_object(&[
        ("recipe".into(), Json::s(&recipe.name)),
        ("summary".into(), Json::s(&recipe.summary)),
        ("max_level".into(), Json::s(plan.max_level.as_str())),
        (
            "declared_max_level".into(),
            Json::s(recipe.max_level().as_str()),
        ),
        ("steps".into(), Json::n(steps.len())),
        (
            "resources".into(),
            Json::raw(json_string_array(&plan.resources)),
        ),
        (
            "step_detail".into(),
            Json::raw(format!("[{}]", steps.join(","))),
        ),
    ]))
}

/// Entry point called from `app::startup` before any device handshake.
/// `root_format` is the resolved top-level `--format` (M2).
pub fn cmd_recipe(args: &[String], root_format: OutputFormat) -> Result<(), String> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    let rest = if args.is_empty() { &[] } else { &args[1..] };
    let fmt = format_of(rest, root_format)?;

    match sub {
        "list" => {
            let recipes = builtin::all();
            if fmt.is_json() {
                let items: Vec<String> = recipes
                    .iter()
                    .map(|r| {
                        json_object(&[
                            ("name".into(), Json::s(&r.name)),
                            ("summary".into(), Json::s(&r.summary)),
                            ("steps".into(), Json::n(r.steps.len())),
                            ("max_level".into(), Json::s(r.max_level().as_str())),
                        ])
                    })
                    .collect();
                emit::data(
                    &Envelope::ok("recipe-list")
                        .data("recipes", Json::raw(format!("[{}]", items.join(",")))),
                    fmt,
                    "",
                );
            } else {
                let mut text = String::new();
                for r in &recipes {
                    text.push_str(&format!(
                        "  {:<22} {} ({} steps)\n",
                        r.name,
                        r.summary,
                        r.steps.len()
                    ));
                }
                emit::data(&Envelope::ok("recipe-list"), fmt, &text);
            }
            Ok(())
        }
        "plan" | "dry-run" => {
            let name = positional(rest).ok_or_else(usage)?;
            let recipe = resolve(&name)?;
            let plan = Plan::build(&recipe).map_err(|e| e.to_string())?;
            // Plan::build validates first; assert the invariant so is_valid stays
            // load-bearing (an invalid recipe can never reach this point).
            debug_assert!(recipe.is_valid(), "Plan::build must validate first");
            emit::warnings(&to_warnings(&recipe), fmt);
            if fmt.is_json() {
                let env = Envelope::ok("recipe-plan")
                    .data("plan", plan_data(&recipe, &plan))
                    .warnings(to_warnings(&recipe));
                emit::data(&env, fmt, "");
            } else {
                let mut text = Transaction::new(plan).render_plan(&recipe);
                text.push_str(
                    "Note: dry-run only — no device was contacted, no write was performed.\n",
                );
                emit::data(&Envelope::ok("recipe-plan"), fmt, &text);
            }
            Ok(())
        }
        "apply" => {
            let name = positional(rest).ok_or_else(usage)?;
            let recipe = resolve(&name)?;
            let plan = Plan::build(&recipe).map_err(|e| e.to_string())?;
            let mut tx = Transaction::new(plan);
            let mut sink = RecordingSink::default();

            // Informed consent: data-loss warnings go to stderr BEFORE any step
            // is authorized, and are embedded structurally in the JSON envelope.
            emit::warnings(&to_warnings(&recipe), fmt);

            // `--yes` uses a backend capped at Standard (L0/L1); L2/L3 need an
            // explicit grant. Without it, a non-interactive batch uses DenyBackend
            // so elevated/critical steps can never be silently authorized.
            let assume_yes = flag(rest, "--yes");
            let apply_result = if assume_yes {
                let mut auth = Authorizer::new(
                    true,
                    ApprovalBackend {
                        max_level: AuthLevel::Standard,
                    },
                );
                tx.apply(&recipe, &mut sink, &mut auth)
            } else {
                let mut auth = Authorizer::new(false, DenyBackend);
                tx.apply(&recipe, &mut sink, &mut auth)
            };

            let summary = tx.status();
            let state = state_str(tx.state);
            let data = json_object(&[
                ("recipe".into(), Json::s(&recipe.name)),
                ("state".into(), Json::s(state)),
                (
                    "executed".into(),
                    Json::raw(json_string_array(&sink.executed)),
                ),
                ("summary".into(), Json::s(&summary)),
            ]);

            match apply_result {
                Ok(()) => {
                    emit::progress(
                        "Transaction enforced M0 authorization; no device I/O performed.",
                        fmt,
                    );
                    let env = Envelope::ok("recipe-apply").data("result", Json::raw(data));
                    if fmt.is_json() {
                        emit::data(&env, fmt, "");
                    } else {
                        let text = format!(
                            "{summary}\nExecuted steps (in-memory sink): {:?}\n",
                            sink.executed
                        );
                        emit::data(&env, fmt, &text);
                    }
                    Ok(())
                }
                Err(e) => {
                    let hint = if assume_yes {
                        ""
                    } else {
                        " Re-run with --yes to auto-approve L0/L1; elevated/critical steps need an interactive grant."
                    };
                    let message = format!("apply aborted: {e}.{hint}");
                    emit::error("recipe-apply", &message, fmt);
                    Err(message)
                }
            }
        }
        "status" | "rollback" => {
            let name = positional(rest).ok_or_else(usage)?;
            let recipe = resolve(&name)?;
            let plan = Plan::build(&recipe).map_err(|e| e.to_string())?;
            let mut tx = Transaction::new(plan);
            if sub == "status" {
                let summary = tx.status();
                if fmt.is_json() {
                    let env = Envelope::ok("recipe-status").data(
                        "status",
                        Json::raw(json_object(&[
                            ("state".into(), Json::s(state_str(tx.state))),
                            ("summary".into(), Json::s(&summary)),
                        ])),
                    );
                    emit::data(&env, fmt, "");
                } else {
                    emit::data(&Envelope::ok("recipe-status"), fmt, &format!("{summary}\n"));
                }
            } else {
                // Reversible steps are those carrying an undo command.
                let reversible: Vec<&str> = recipe
                    .steps
                    .iter()
                    .rev()
                    .filter(|s| s.is_reversible())
                    .map(|s| s.id.as_str())
                    .collect();
                let mut sink = RecordingSink::default();
                let _ = tx.rollback(&recipe, &mut sink);
                if fmt.is_json() {
                    let order: Vec<String> = reversible.iter().map(|s| s.to_string()).collect();
                    let env = Envelope::ok("recipe-rollback").data(
                        "rollback",
                        Json::raw(json_object(&[
                            ("undo_order".into(), Json::raw(json_string_array(&order))),
                            ("has_warnings".into(), Json::b(recipe.has_warnings())),
                        ])),
                    );
                    emit::data(&env, fmt, "");
                } else {
                    let text = format!(
                        "{}\nUndo order (reversible steps): {:?}\n",
                        tx.status(),
                        reversible
                    );
                    emit::data(&Envelope::ok("recipe-rollback"), fmt, &text);
                }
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
