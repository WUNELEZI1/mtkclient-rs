//! `zpd` — offline lookup for built-in Zuoyebang ZPD device profiles.
//!
//! Subcommands:
//!   zpd list                 show all bundled profiles
//!   zpd show <model|alias|board|hw:0x0707|cid:..|sej:..>
//!   zpd preloaders           list known preloader SHA-256 fingerprints
//!   zpd match <file>         inspect an LK/boot/preloader image and match
//!
//! Read-only; never connects to a device or performs network I/O.

use std::path::Path;

use crate::output::{Envelope, Json, OutputFormat, emit};
use crate::security::{lk, magisk::boot, zpd};

fn usage() -> String {
    "zpd <list|show <query>|preloaders|match <file>> [--format text|json]\n\
     \n\
     Built-in 作业帮 ZPD (学习机) profiles: board, SoC/hw code, preloader CID,\n\
     SEJ profiles, LK geometry and normal-boot target (boot vs vendor_boot).\n\
     Offline and read-only.\n\
     \n\
     Examples:\n\
       zpd list\n\
       zpd show ZPD1203\n       zpd show hw:0x0788 | cid:EC29004133344D38 | sej:<sha256>\n\
       zpd preloaders\n\
       zpd match preloader_k69v1_64_k419.bin\n\
       zpd match lk_b.img\n\
       zpd match vendor_boot_a.img"
        .to_string()
}

fn profile_json(p: &zpd::ZpdProfile) -> String {
    let lk = match p.lk {
        Some(lk) => format!(
            "{{\"load_addr\":{},\"image_size\":{},\"partition\":{},\"partition_size\":{}}}",
            lk.load_addr,
            lk.image_size,
            jstr(lk.partition),
            lk.partition_size
        ),
        None => "null".into(),
    };
    let sej = match p.sej {
        Some(s) => format!(
            "{{\"locked_sha256\":{},\"unlocked_sha256\":{}}}",
            jstr(s.locked_sha256),
            jstr(s.unlocked_sha256)
        ),
        None => "null".into(),
    };
    let aliases: Vec<String> = p.aliases.iter().map(|a| jstr(a)).collect();
    format!(
        "{{\"model\":{},\"aliases\":[{}],\"soc\":{},\"hw_code\":{},\"board\":{},\"preloader\":{},\"preloader_cid_prefix\":{},\"recovery_as_boot\":{},\"boot_target\":{},\"lk\":{},\"lk_rules_hint\":{},\"sej\":{},\"notes\":{}}}",
        jstr(p.model),
        aliases.join(","),
        jstr(p.soc),
        p.hw_code
            .map(|h| h.to_string())
            .unwrap_or_else(|| "null".into()),
        opt_str(p.board),
        opt_str(p.preloader),
        opt_str(p.preloader_cid_prefix),
        p.recovery_as_boot,
        jstr(p.boot_target.as_str()),
        lk,
        opt_str(p.lk_rules_hint),
        sej,
        jstr(p.notes)
    )
}

fn opt_str(v: Option<&str>) -> String {
    v.map(jstr).unwrap_or_else(|| "null".into())
}

fn emit_out(format: OutputFormat, command: &str, text: String, data: Option<(&str, Json)>) {
    let mut env = Envelope::ok(command);
    if let Some((k, v)) = data {
        env = env.data(k, v);
    }
    emit::data(&env, format, &text);
}

pub fn cmd_zpd(args: &[String], root_format: OutputFormat) -> Result<(), String> {
    let mut format = root_format;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                let v = args.get(i + 1).ok_or("--format needs text|json")?;
                format = OutputFormat::parse(v).map_err(|e| format!("invalid --format: {e}"))?;
                i += 2;
            }
            a if a.starts_with("--format=") => {
                let v = &a["--format=".len()..];
                format = OutputFormat::parse(v).map_err(|e| format!("invalid --format: {e}"))?;
                i += 1;
            }
            other if !other.starts_with('-') => {
                positional.push(other.to_string());
                i += 1;
            }
            other => return Err(format!("unknown argument: {other}\n\n{}", usage())),
        }
    }
    match positional.first().map(|s| s.as_str()) {
        Some("list") | None => {
            let rows: Vec<String> = zpd::PROFILES.iter().map(profile_json).collect();
            emit_out(
                format,
                "zpd-list",
                zpd::list_text(),
                Some(("profiles", Json::raw(format!("[{}]", rows.join(","))))),
            );
            Ok(())
        }
        Some("show") => {
            let query = positional
                .get(1)
                .ok_or("Usage: zpd show <model|alias|board|hw:0x0707|cid:<prefix>|sej:<sha256>>")?;
            let lower = query.to_ascii_lowercase();
            if let Some(cid) = lower.strip_prefix("cid:") {
                let p = zpd::by_preloader_cid(cid)
                    .ok_or_else(|| format!("no ZPD profile has preloader CID prefix '{cid}'"))?;
                return show_one(p, format);
            }
            if let Some(hash) = lower.strip_prefix("sej:") {
                let (p, locked) = zpd::by_sej_hash(hash)
                    .ok_or_else(|| format!("no ZPD profile has SEJ digest '{hash}'"))?;
                let mut text = zpd::describe(p);
                text.push_str(&format!(
                    "SEJ match    : {} digest\n",
                    if locked { "locked" } else { "unlocked" }
                ));
                emit_out(
                    format,
                    "zpd-show",
                    text,
                    Some(("profile", Json::raw(profile_json(p)))),
                );
                return Ok(());
            }
            if let Some(hex) = lower.strip_prefix("hw:")
                && let Ok(code) = u16::from_str_radix(hex.trim_start_matches("0x"), 16)
            {
                let matches = zpd::by_hw(code);
                if matches.is_empty() {
                    return Err(format!("no ZPD profile uses hw code 0x{code:04X}"));
                }
                let text = matches
                    .iter()
                    .map(|p| zpd::describe(p))
                    .collect::<Vec<_>>()
                    .join("\n");
                let rows: Vec<String> = matches.iter().map(|p| profile_json(p)).collect();
                emit_out(
                    format,
                    "zpd-show",
                    text,
                    Some(("profiles", Json::raw(format!("[{}]", rows.join(","))))),
                );
                return Ok(());
            }
            let p = zpd::find(query)
                .ok_or_else(|| format!("no bundled ZPD profile matches '{query}'"))?;
            show_one(p, format)
        }
        Some("preloaders") => {
            let rows: Vec<String> = zpd::preloader::KNOWN_FINGERPRINTS
                .iter()
                .map(|fp| {
                    let models: Vec<String> = fp.models.iter().map(|m| jstr(m)).collect();
                    format!(
                        "{{\"sha256\":{},\"board\":{},\"project\":{},\"build_time\":{},\"models\":[{}]}}",
                        jstr(fp.sha256),
                        jstr(fp.board),
                        jstr(fp.project),
                        jstr(fp.build_time),
                        models.join(",")
                    )
                })
                .collect();
            emit_out(
                format,
                "zpd-preloaders",
                zpd::preloader::render_table(),
                Some(("preloaders", Json::raw(format!("[{}]", rows.join(","))))),
            );
            Ok(())
        }
        Some("match") => {
            let file = positional.get(1).ok_or("Usage: zpd match <file>")?;
            match_file(file, format)
        }
        Some(other) => Err(format!("unknown zpd subcommand: {other}\n\n{}", usage())),
    }
}

fn show_one(p: &zpd::ZpdProfile, format: OutputFormat) -> Result<(), String> {
    emit_out(
        format,
        "zpd-show",
        zpd::describe(p),
        Some(("profile", Json::raw(profile_json(p)))),
    );
    Ok(())
}

fn match_file(file: &str, format: OutputFormat) -> Result<(), String> {
    let mut lines = vec![format!("file         : {file}")];
    let mut path_profile = zpd::from_path(file);
    let mut matched_json: Option<String> = None;
    let mut extra_fields = String::new();

    if Path::new(file).is_file() {
        let bytes = std::fs::read(file).map_err(|e| format!("cannot read {file}: {e}"))?;
        if bytes.len() >= 4
            && u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) == lk::MTK_HEADER_MAGIC
        {
            let header = lk::inspect_header(&bytes)?
                .ok_or_else(|| format!("{file}: MTK header magic present but parse failed"))?;
            lines.push(format!(
                "LK header    : name={} data_offset=0x{:X} data_size=0x{:X} load=0x{:X} cert2={}",
                header.name,
                header.data_offset,
                header.data_size,
                header.load_addr,
                header.has_cert2
            ));
            let lk_match = zpd::match_lk(header.load_addr, Some(header.data_size));
            if lk_match.is_some() {
                path_profile = lk_match;
            }
            extra_fields = format!(
                ",\"lk_header\":{{\"name\":{},\"data_offset\":{},\"data_size\":{},\"load_addr\":{},\"cert2\":{}}}",
                jstr(&header.name),
                header.data_offset,
                header.data_size,
                header.load_addr,
                header.has_cert2
            );
        } else if zpd::preloader::looks_like(&bytes) {
            let info = zpd::preloader::inspect(&bytes);
            lines.push(format!(
                "preloader    : {}",
                info.image_name.as_deref().unwrap_or("-")
            ));
            if let Some(v) = &info.bloader_info {
                lines.push(format!("bloader info : {v}"));
            }
            if let Some(v) = &info.board {
                lines.push(format!("board        : {v}"));
            }
            if let Some(v) = &info.build_time {
                lines.push(format!("build time   : {v}"));
            }
            if let Some(v) = &info.build_project {
                lines.push(format!("build project: {v}"));
            }
            lines.push(format!("sha256       : {}", info.sha256));
            if !info.matched_models.is_empty() {
                lines.push(format!(
                    "fingerprint  : known ({})",
                    info.matched_models.join("/")
                ));
            } else {
                lines.push("fingerprint  : no exact match in known preloader table".into());
            }
            if path_profile.is_none() && info.matched_models.len() == 1 {
                path_profile = zpd::find(info.matched_models[0]);
            }
            let models: Vec<String> = info.matched_models.iter().map(|m| jstr(m)).collect();
            let sopt = |v: &Option<String>| v.as_deref().map(jstr).unwrap_or_else(|| "null".into());
            extra_fields = format!(
                ",\"preloader\":{{\"sha256\":{},\"bloader_info\":{},\"image_name\":{},\"board\":{},\"build_time\":{},\"build_project\":{},\"matched_models\":[{}]}}",
                jstr(&info.sha256),
                sopt(&info.bloader_info),
                sopt(&info.image_name),
                sopt(&info.board),
                sopt(&info.build_time),
                sopt(&info.build_project),
                models.join(",")
            );
        } else if bytes.starts_with(b"ANDROID!") {
            let info = boot::inspect(&bytes)?;
            lines.push(format!(
                "boot         : version={} page={} ramdisk={} entries={} state={:?} recovery_style={}",
                info.version,
                info.page_size,
                info.ramdisk_format,
                info.cpio_entries,
                info.state,
                info.recovery_style
            ));
            if info.recovery_style {
                lines.push(
                    "warning      : recovery-as-boot style ramdisk; normal boot likely uses vendor_boot (do not root this boot partition)."
                        .into(),
                );
            }
            let m = &info.metadata;
            let sopt = |v: &Option<String>| v.as_deref().map(jstr).unwrap_or_else(|| "null".into());
            if let Some(v) = &m.android_version {
                lines.push(format!("android      : {v}"));
            }
            if let Some(v) = &m.build_fingerprint {
                lines.push(format!("fingerprint  : {v}"));
            }
            if let Some(v) = &m.build_incremental {
                lines.push(format!("build id     : {v}"));
            }
            if let Some(v) = &m.product_model {
                lines.push(format!("product      : {v}"));
            }
            if let Some(v) = &m.product_device {
                lines.push(format!("device       : {v}"));
            }
            if let Some(v) = &m.hardware {
                lines.push(format!("hardware     : {v}"));
            }
            if let Some(v) = &m.slot_suffix {
                lines.push(format!("slot suffix  : {v}"));
            }
            if path_profile.is_none() {
                path_profile = m
                    .product_model
                    .as_deref()
                    .and_then(zpd::find)
                    .or_else(|| m.product_device.as_deref().and_then(zpd::find));
            }
            extra_fields = format!(
                ",\"boot\":{{\"version\":{},\"ramdisk_format\":{},\"entries\":{},\"recovery_style\":{},\"meta\":{{\"android_version\":{},\"build_fingerprint\":{},\"build_incremental\":{},\"product_model\":{},\"product_device\":{},\"hardware\":{},\"slot_suffix\":{}}}}}",
                jstr(&info.version),
                jstr(&info.ramdisk_format),
                info.cpio_entries,
                info.recovery_style,
                sopt(&m.android_version),
                sopt(&m.build_fingerprint),
                sopt(&m.build_incremental),
                sopt(&m.product_model),
                sopt(&m.product_device),
                sopt(&m.hardware),
                sopt(&m.slot_suffix)
            );
        }
    }

    match path_profile {
        Some(p) => {
            lines.push(format!(
                "zpd profile  : {} ({} / {})",
                p.model,
                p.aliases.join("/"),
                p.soc
            ));
            lines.push(format!(
                "boot target  : {} (recovery_as_boot={})",
                p.boot_target.as_str(),
                p.recovery_as_boot
            ));
            if let Some(w) = zpd::lk_slot_warning(p, file) {
                lines.push(format!("warning      : {w}"));
            }
            lines.push(format!("notes        : {}", p.notes));
            matched_json = Some(profile_json(p));
        }
        None => lines.push("zpd profile  : no match in bundled profiles".into()),
    }

    let json = format!(
        "{{\"matched\":{},\"profile\":{}{}}}",
        matched_json.is_some(),
        matched_json.unwrap_or_else(|| "null".into()),
        extra_fields
    );
    emit_out(
        format,
        "zpd-match",
        lines.join("\n") + "\n",
        Some(("match", Json::raw(json))),
    );
    Ok(())
}

fn jstr(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}
