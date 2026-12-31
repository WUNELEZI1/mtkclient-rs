//! `--print-config`: dump the effective resolved configuration.

use crate::output::{Envelope, Json, OutputFormat};

pub fn print_effective(
    cli: &crate::cmd::cli::Cli,
    cfg: &crate::system::config::AppConfig,
    format: OutputFormat,
) -> Result<(), String> {
    let mode = match cfg.work_mode {
        crate::system::config::WorkMode::Brom => "brom",
        crate::system::config::WorkMode::Preloader => "preloader",
        crate::system::config::WorkMode::Auto => "auto",
    };
    let fields = vec![
        (
            "command".to_string(),
            Json::s(cfg.command.clone().unwrap_or_default()),
        ),
        (
            "args".to_string(),
            Json::raw(crate::output::json_string_array(&cfg.cmd_args)),
        ),
        (
            "format".to_string(),
            Json::s(if cfg.output_format.is_json() {
                "json"
            } else {
                "text"
            }),
        ),
        ("log_level".to_string(), Json::n(cli.log_level)),
        ("quiet".to_string(), Json::b(cli.quiet)),
        ("expert".to_string(), Json::b(cfg.expert)),
        ("yes".to_string(), Json::b(cfg.assume_yes)),
        ("interactive".to_string(), Json::b(cfg.interactive)),
        ("no_color".to_string(), Json::b(cli.no_color)),
        (
            "progress".to_string(),
            Json::s(cfg.progress.clone().unwrap_or_else(|| "text".into())),
        ),
        ("mode".to_string(), Json::s(mode)),
        (
            "da".to_string(),
            Json::s(cli.loader_path.clone().unwrap_or_default()),
        ),
        (
            "da2".to_string(),
            Json::s(cli.da2_path.clone().unwrap_or_default()),
        ),
        (
            "preloader".to_string(),
            Json::s(cli.preloader_path.clone().unwrap_or_default()),
        ),
        (
            "data_dir".to_string(),
            Json::s(cli.data_dir.clone().unwrap_or_default()),
        ),
        (
            "threads".to_string(),
            Json::n(
                cfg.threads
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "auto".into()),
            ),
        ),
        ("max_retries".to_string(), Json::n(cfg.max_retries)),
        ("verify".to_string(), Json::b(cfg.verify)),
        ("patch_da".to_string(), Json::b(cli.patch_da)),
        ("da_x_speed".to_string(), Json::n(cfg.da_x_speed)),
        (
            "sim".to_string(),
            Json::s(cli.sim.clone().unwrap_or_default()),
        ),
        (
            "sim_state".to_string(),
            Json::s(cfg.sim_state.clone().unwrap_or_default()),
        ),
        ("sim_chaos".to_string(), Json::b(cfg.sim_chaos)),
        ("language".to_string(), Json::s(lang_token())),
    ];
    match format {
        OutputFormat::Json => {
            let obj = crate::output::json_object(&fields);
            let env = Envelope::ok("config").data("config", Json::raw(obj));
            print!("{}", env.render_json());
        }
        OutputFormat::Text => {
            for (k, v) in &fields {
                println!("{k} = {}", v.to_json_string());
            }
        }
    }
    Ok(())
}

fn lang_token() -> &'static str {
    match crate::i18n::lang() {
        crate::i18n::Lang::En => "en",
        crate::i18n::Lang::ZhCn => "zh-CN",
        crate::i18n::Lang::Fr => "fr",
        crate::i18n::Lang::Ru => "ru",
        crate::i18n::Lang::Es => "es",
        crate::i18n::Lang::Ar => "ar",
    }
}
