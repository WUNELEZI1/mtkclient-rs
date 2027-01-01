//! Flash-family dispatch: printgpt / r / rl / w / wl / e.
//!
//! Each helper is reached only for the commands routed to it by `dispatch_cmd`, so the inner
//! `match` keeps the original per-command behaviour byte-for-byte.

use crate::da::DAXFlash;
use crate::system::config::AppConfig;

use super::run::run_op;
use super::state::{mode_label, real_device_state};
use crate::cmd::io;
use crate::cmd::partition_table;

pub(crate) fn dispatch_printgpt(
    da: &mut DAXFlash,
    log_level: u8,
    app_config: &AppConfig,
) -> Result<(), crate::error::AppError> {
    // Capability-driven entry: plan → execute → verify capabilities, no hard-coded flow.
    // DA was uploaded by handle_command's initial handshake, so RealSession directly declares
    // DaLoaded and the Planner only plans "open storage → parse GPT".
    let state = real_device_state(da);
    let mode = crate::core::plan::Mode::parse(mode_label(app_config))
        .unwrap_or(crate::core::plan::Mode::Auto);
    let mut session = crate::session::RealSession::new(da, state, true);
    crate::exec::Executor::new(mode)
        .with_assume_yes(app_config.assume_yes)
        .with_interactive(app_config.interactive)
        .execute(
            &crate::ops::printgpt::PrintGptOp,
            &mut session,
            true,
            log_level,
        )?;
    Ok(())
}

pub(crate) fn dispatch_read(
    da: &mut DAXFlash,
    cmd: &str,
    args: &[String],
    log_level: u8,
    app_config: &AppConfig,
) -> Result<(), crate::error::AppError> {
    match cmd {
        "r" => {
            if args.first().map(|s| s.as_str()) == Some("gpt") {
                let dir = args.get(1).ok_or(crate::i18n::t("usage_r_gpt"))?;
                partition_table::cmd_read_gpt(da, dir, log_level)?;
            } else if args.iter().any(|a| a == "--dp") {
                // Dynamic super partition reads need super metadata parsing, so use the existing implementation
                io::cmd_read(da, args)?;
            } else {
                let part = args.first().ok_or("Usage: mtkclient r <part> <file>")?;
                let out = args.get(1).ok_or("Usage: mtkclient r <part> <file>")?;
                run_op(
                    da,
                    &crate::ops::read::ReadOp {
                        part: part.clone(),
                        out: out.clone(),
                    },
                    app_config,
                    log_level,
                )?;
            }
        }
        "rl" => {
            let dir = args.first().ok_or(crate::i18n::t("usage_rl"))?;
            partition_table::cmd_read_all(da, dir, app_config)?;
        }
        other => {
            return Err(crate::error::AppError::Protocol(format!(
                "unexpected read subcommand '{other}' (expected r/rl)"
            )));
        }
    }
    Ok(())
}

pub(crate) fn dispatch_write(
    da: &mut DAXFlash,
    cmd: &str,
    args: &[String],
    verify: bool,
    log_level: u8,
    app_config: &AppConfig,
) -> Result<(), crate::error::AppError> {
    match cmd {
        "wl" => {
            let dir = args.first().ok_or(crate::i18n::t("usage_wl"))?;
            partition_table::cmd_write_all(da, dir, verify)?;
        }
        "w" => {
            if args.first().map(|s| s.as_str()) == Some("gpt") {
                let file = args.get(1).ok_or(crate::i18n::t("usage_w_gpt"))?;
                partition_table::cmd_write_gpt(da, file)?;
            } else {
                // Optional `--spans <plan.json>`: online incremental write of
                // only the blocks that differ (from `twin plan --spans-out`).
                let spans_file = args
                    .iter()
                    .position(|a| a == "--spans")
                    .and_then(|i| args.get(i + 1))
                    .cloned()
                    .or_else(|| {
                        args.iter()
                            .find_map(|a| a.strip_prefix("--spans=").map(str::to_string))
                    });
                let clean: Vec<String> = {
                    let mut out = Vec::new();
                    let mut i = 0;
                    while i < args.len() {
                        if args[i] == "--spans" {
                            i += 2;
                            continue;
                        }
                        if args[i].starts_with("--spans=") {
                            i += 1;
                            continue;
                        }
                        out.push(args[i].clone());
                        i += 1;
                    }
                    out
                };
                let part = clean.first().ok_or("Usage: mtkclient w <part> <file>")?;
                let file = clean.get(1).ok_or("Usage: mtkclient w <part> <file>")?;
                if let Some(spans_path) = spans_file {
                    let text = std::fs::read_to_string(&spans_path).map_err(|e| {
                        crate::error::AppError::Protocol(format!("read {spans_path}: {e}"))
                    })?;
                    let spans = crate::ops::delta_write::parse_spans_json(&text)
                        .map_err(crate::error::AppError::Protocol)?;
                    run_op(
                        da,
                        &crate::ops::delta_write::DeltaWriteOp {
                            part: part.clone(),
                            file: file.clone(),
                            spans,
                            verify,
                        },
                        app_config,
                        log_level,
                    )?;
                } else {
                    run_op(
                        da,
                        &crate::ops::write::WriteOp {
                            part: part.clone(),
                            file: file.clone(),
                            verify,
                        },
                        app_config,
                        log_level,
                    )?;
                }
            }
        }
        "e" => {
            let part = args.first().ok_or("Usage: mtkclient e <part>")?;
            run_op(
                da,
                &crate::ops::erase::EraseOp {
                    part: part.clone(),
                    check: true,
                },
                app_config,
                log_level,
            )?;
        }
        other => {
            return Err(crate::error::AppError::Protocol(format!(
                "unexpected write/erase subcommand '{other}' (expected w/wl/e)"
            )));
        }
    }
    Ok(())
}
