//! Help text printing

use crate::cmd::spec::CommandGroup;

pub fn print_help() {
    use crate::color::Colorize;

    println!("{}", "mtkclient-rs — Low-level MTK flashing tool".bold());
    println!(
        "{} {} | {}",
        "Version:".dimmed(),
        env!("CARGO_PKG_VERSION").yellow(),
        "87 MediaTek chipsets supported".green()
    );
    println!(
        "{} {}",
        "Requirements:".dimmed(),
        "Windows 10/11 64-bit | Administrator rights".cyan()
    );
    println!();
    println!("{}", "Usage:".bold());
    println!("  mtkclient-rs.exe [global options] <command> [args...]");
    println!();
    println!("{}", "Global options:".bold());
    println!("  --mode <mode>         mode: brom (default, full BROM flow + Kamakiri2 bypass)");
    println!(
        "                              preloader (connect to Preloader VCOM directly, skip bypass)"
    );
    println!("  --preloader <file>    specify preloader file (default: dump from device)");
    println!("  --da <file>           specify DA loader file (default: MTK_DA_V5.bin)");
    println!("  --da2 <file>          specify DA2 file");
    println!(
        "  --da_x_speed <1-3>    DA load speed: 1=full 2=fast 3=fastest + USB high-speed reconnect"
    );
    println!("  --log <level>         log level: 1=INFO 2=DEBUG 3=TRACE (incl. raw hex dump)");
    println!("  --quiet               quiet mode (suppress info output)");
    println!("  --quiet_dump          quiet dump (no progress bar)");
    println!("  --usb_log             enable USB traffic trace log (writes usb_debug.log)");
    println!("  --no_elevate          skip administrator rights check");
    println!("  --expert              reveal full command details and developer commands");
    println!(
        "                              (also set MTK_EXPERT=1; help is filtered by audience otherwise)"
    );
    println!();
    println!("{}", "Beginner helpers (intent layer):".bold());
    println!(
        "  doctor [--format json]       read-only health report: problem -> cause -> suggested fix"
    );
    println!(
        "  fix <symptom> [--format json] advisory recipe: primitive commands + authorization hints"
    );
    println!(
        "  help <group>                 layered help; add --expert for the full developer list"
    );
    println!();
    println!("{}", "Partition operations:".bold());
    println!(
        "  printgpt                     print GPT table + eMMC info + super dynamic partition tree"
    );
    println!(
        "  r <partition> <file|dir>     read a partition to a file (dynamic partitions auto-detected; a directory writes <dir>/<partition>.img)"
    );
    println!("       r boot boot.img          read the boot partition");
    println!("       r boot1 boot1.bin        read eMMC boot1 (special partition)");
    println!("       r system system.img      auto-read a dynamic partition from super");
    println!(
        "       r super --dp system_b system_b.img   read a dynamic partition in super (explicit slot)"
    );
    println!("       r gpt <dir>              dump raw GPT data to a directory");
    println!("  w gpt <file>              write raw GPT data back (inverse of r gpt, eMMC)");
    println!("  rl <dir> [--skip <part,...>]  read all partitions into a directory");
    println!(
        "  w <partition> <file>         write a file to a partition (dynamic partitions auto-detected)"
    );
    println!("       w super super.img          write the super partition directly");
    println!("       w system system.img        auto-write a dynamic partition inside super");
    println!(
        "  wl <dir>                     restore all partitions from a directory (matches .bin/.img)"
    );
    println!("  e <partition>                erase a partition");
    println!();
    println!("{}", "Information queries:".bold());
    println!("  zyb get_build_prop [part]   read build.prop (default: system partition)");
    println!("  slot show/a/b                 show / switch the A/B slot");
    println!();
    println!("{}", "Security & unlock:".bold());
    println!(
        "  zyb seccfg unlock             unlock bootloader (seccfg V3/V4 + auto-disable vbmeta)"
    );
    println!("  zyb seccfg lock               lock bootloader (seccfg V3/V4)");
    println!(
        "  zyb seccfg info [file]        inspect seccfg state (hwtype / lock state / image list, offline-capable)"
    );
    println!("  zyb oem unlock                FRP OEM unlock (flip the frp partition flag)");
    println!("  zyb oem lock                  FRP OEM re-lock (flip the frp partition flag)");
    println!("  zyb vbmeta <mode>             patch vbmeta (0=disable 1=enable 2/3=preserve)");
    println!("  zyb erase_data                clear user data + metadata (factory reset)");
    println!("  frp                           FRP OEM unlock (alias of zyb oem unlock)");
    println!();
    println!("{}", "Reboot control:".bold());
    println!("  reboot                        normal reboot into the system");
    println!("  reboot fastboot               reboot to bootloader (lk fastboot, BROM mode only)");
    println!("  reboot recovery               reboot to recovery");
    println!("  reboot fastbootd              reboot to fastbootd (userspace fastboot)");
    println!("  reboot meta                   reboot to META mode");
    println!(
        "  reboot <mode> --via misc      set bootloader_message via the misc partition (default)"
    );
    println!("  reboot <mode> --via para      set boot_mode via the para partition");
    println!(
        "  reboot <mode> --via da        reboot via the DA CMD_RESET command (misc/para must be written first)"
    );
    println!("  reboot <mode> --via xml       reboot via XML DA SET-BOOT-MODE (new platforms)");
    println!(
        "  reboot fastboot --via preloader  reboot to bootloader via the Preloader Pattern protocol"
    );
    println!();
    println!("{}", "Other:".bold());
    println!(
        "  dumppreloader                 dump the Preloader from RAM (direct read in DA mode / BROM exploit fallback)"
    );
    println!("  adb                           enable ADB in DA mode and reboot");
    println!(
        "  peek <addr> [size]            read device memory (4 bytes default), print a hex dump"
    );
    println!("  poke <addr> <hex_data>        write data to device memory (hex format)");
    println!("  fs_shell                      interactively browse the filesystem inside super");
    println!(
        "  plan <op>                     show the offline plan result (>=2 paths + selection rationale, no device connection)"
    );
    println!(
        "  rpmb info|init|read|write     RPMB key provisioning and partition I/O (writes are L3: --confirm <word>)"
    );
    println!("  multi \"<cmd1>;<cmd2>;...\"    run several commands in one DA session");
    println!("  run <script.json>             run commands in batch from a JSON script file");
    println!();
    println!("{}", "Offline image parsing (no device needed):".bold());
    println!(
        "  boot <boot.img> [--extract <dir>]   parse a boot/recovery image: header info, extract kernel/ramdisk/dtbo/dtb,"
    );
    println!(
        "                                     decompress ramdisk, list cpio entries, auto-detect boot vs recovery"
    );
    println!(
        "  proinfo <proinfo.bin>          parse an MTK proinfo partition (magic block table + heuristic scan)"
    );
    println!();
    println!("{}", "XML (V6) DA (new platforms MT6789+):".bold());
    println!(
        "  xml init [host-id]            initialize an XML session (host info + runtime parameters)"
    );
    println!("  xml hw-info / prop <key>      read hardware info / system property");
    println!("  xml efuse-read                read efuse");
    println!("  xml efuse-write <hex>         write efuse (hex byte string)");
    println!("  xml security <dev-fw-info|flash-policy <file>|allinone-sig <file>>");
    println!("                               read firmware security info / send policy / sign");
    println!("  xml r/w/e <part> [file]       whole-partition read / write / erase over XML");
    println!("  xml rb/wb/eb <section> <off> <size> [file]  read / write / erase by address");
    println!("  xml reboot [disconnect] / boot-mode <mode>  reboot / set boot mode");
    println!("  xml flash-update              enter the scatter flashing flow");
    println!();
    println!("{}", "Quick-start examples:".dimmed().bold());
    println!(
        "  {}                                    show the device partition table",
        "mtkclient-rs printgpt".cyan()
    );
    println!(
        "  {}                     back up the boot partition",
        "mtkclient-rs r boot boot.img".cyan()
    );
    println!(
        "  {}              unlock the bootloader (auto-disable dm-verity)",
        "mtkclient-rs zyb seccfg unlock".cyan()
    );
    println!(
        "  {}                          factory reset",
        "mtkclient-rs zyb erase_data".cyan()
    );
    println!(
        "  {}                      flash a modified boot",
        "mtkclient-rs w boot magisk_patched.img".cyan()
    );
    println!(
        "  {}                    reboot into fastboot",
        "mtkclient-rs reboot fastboot".cyan()
    );
    println!();
    println!("{}", "Development examples (cargo):".dimmed());
    println!("  cargo run -- --mode brom printgpt");
    println!("  cargo run -- --mode brom r boot_a boot_a.img");
    println!("  cargo run -- --mode brom zyb seccfg unlock");
    println!("  cargo run -- --mode preloader reboot fastboot");
    println!();
    println!("{}", "Author's note:".dimmed().bold());
    println!("  {}  wunelezi (github.com/WUNELEZI1)", "Author:".dimmed());
    println!(
        "  {}  https://github.com/WUNELEZI1/mtkclient-rs/releases",
        "Updates:".dimmed()
    );
    println!(
        "  {}",
        "This tool is completely free. Do not pay for it. Reselling, cracking, or removing author info is forbidden."
            .red()
            .dimmed()
    );
    println!(
        "  {}",
        "Open source under GPL-3.0-or-later; derivative works must remain GPLv3+.".dimmed()
    );
    println!();
    println!("{}", "Acknowledgements & references:".dimmed().bold());
    println!(
        "  {}  mtkclient by bkerler — {}",
        "Protocol reference:".dimmed(),
        "https://github.com/bkerler/mtkclient".blue()
    );
    println!(
        "  {}  GeekFlashTool (C# implementation)",
        "Tool reference:".dimmed()
    );
    println!(
        "  {}  payload / DA / EMI resource files come from the mtkclient project (bkerler)",
        "Resources:".dimmed()
    );
    println!(
        "  {}",
        "This project is an independent Rust implementation; no code is reused from the projects above.".dimmed()
    );
}

/// Extended options cheat sheet (`helpall`).
///
/// Lists newer/diagnostic flags not covered by `print_help()`; pure data table, easy to test for completeness.
pub(crate) const EXTENDED_OPTIONS: &[(&str, &str)] = &[
    (
        "--exploit <KIND>",
        "exploit method: kamakiri2|carbonara|heapb8 (default kamakiri2)",
    ),
    (
        "--trace_capacity <N>",
        "in-process ring-log capacity (default 20000 entries ≈ 5 MB)",
    ),
    (
        "--dump_trace <FILE>",
        "export the ring log to JSONL at exit (use with the replay command)",
    ),
    (
        "replay <FILE> [--filter <K>]",
        "offline JSONL trace analysis: level stats / sequence gaps / error location",
    ),
    (
        "serial",
        "list local COM / serial devices (VID:PID + MTK signature)",
    ),
    ("helpall", "print this extended-options cheat sheet"),
    ("--log_file <FILE>", "tee all logs to a file (append mode)"),
    ("--usb_log", "USB traffic trace log (usb_debug.log)"),
    (
        "--sim <SPEC>",
        "offline simulation: preset name or .sim profile or mock://<SPEC>",
    ),
    (
        "--sim-state <FILE>",
        "simulation flash state file (persist writes/erases across processes)",
    ),
    (
        "--sim-chaos",
        "chaos simulation: random drops / timeouts / bit flips (off by default)",
    ),
    (
        "--sim-chaos-seed <N>",
        "fixed chaos seed to reproduce the same fault sequence",
    ),
    (
        "--max-retries <N>",
        "bounded retries for transient timeouts (default 3, read direction only)",
    ),
    (
        "--da_x_speed <1-3>",
        "DA load speed: 1=full 2=fast 3=fastest (default 3)",
    ),
    (
        "--threads <N>",
        "worker threads for order-preserving CPU work (0..=1024; 0=auto; or MTK_THREADS)",
    ),
    (
        "--data-dir <DIR>",
        "data directory (containing payload/ and bin/, passed by the GUI)",
    ),
    (
        "--yes",
        "allow dangerous operations without interactive confirmation (scripted use)",
    ),
    (
        "--expert",
        "reveal developer commands in help/commands (or set MTK_EXPERT=1)",
    ),
    (
        "doctor [--format json]",
        "read-only health check with problem / cause / suggested fix",
    ),
    (
        "fix <symptom> [--format json]",
        "advisory symptom-to-recipe map; prints primitives but never executes them",
    ),
];

/// `helpall`: print basic help + extended-options cheat sheet.
pub fn print_help_all() {
    print_help();
    use crate::color::Colorize;
    println!();
    println!("{}", "Extended options cheat sheet (helpall)".bold().cyan());
    for (flag, desc) in EXTENDED_OPTIONS {
        println!("  {:<30} {}", flag.cyan(), desc.dimmed());
    }
}

// --- Progressive disclosure: help filtering by Audience ----------------------
//
// The registry is the single source of truth. A non-expert (novice) sees only
// `Novice`/`Both` commands; `--expert` (or MTK_EXPERT=1, resolved by AppConfig)
// additionally reveals `Developer` commands. This filters *display only* and
// never gates execution — both audiences may run every command.

fn audience_visible(audience: crate::cmd::spec::Audience, expert: bool) -> bool {
    expert
        || matches!(
            audience,
            crate::cmd::spec::Audience::Novice | crate::cmd::spec::Audience::Both
        )
}

/// Audience-filtered human table. Mirrors `spec::format_table` but hides
/// developer commands unless `expert` is set.
fn format_table_expert(group: Option<CommandGroup>, show_group: bool, expert: bool) -> String {
    use crate::cmd::spec::{RiskTier, by_group};
    let groups: Vec<CommandGroup> = match group {
        Some(g) => vec![g],
        None => CommandGroup::ALL.to_vec(),
    };
    let mut out = String::new();
    for g in groups {
        let specs = by_group(g);
        out.push_str(&format!("[{}] {}\n", g.token(), g.label()));
        for spec in specs {
            if !audience_visible(spec.audience, expert) {
                continue;
            }
            let alias_hint = if spec.aliases.is_empty() {
                String::new()
            } else {
                format!("  (alias: {})", spec.aliases.join(", "))
            };
            let prefix = if show_group {
                format!("{:<12}", format!("{} {}", g.token(), spec.name))
            } else {
                format!("{:<12}", spec.name)
            };
            out.push_str(&format!(
                "  {}{}  {}{}\n",
                prefix,
                if spec.risk == RiskTier::Danger {
                    "(!) "
                } else {
                    "    "
                },
                spec.summary,
                alias_hint
            ));
        }
        out.push('\n');
    }
    out
}

/// Audience-filtered strict-JSON inventory. Mirrors `spec::to_json`.
fn to_json_expert(group: Option<CommandGroup>, expert: bool) -> String {
    use crate::cmd::spec::{COMMANDS, audience_token, by_group};
    let specs: Vec<_> = match group {
        Some(g) => by_group(g),
        None => COMMANDS.iter().collect(),
    }
    .into_iter()
    .filter(|s| audience_visible(s.audience, expert))
    .collect();
    let mut out = String::from("[\n");
    for (i, spec) in specs.iter().enumerate() {
        let aliases: Vec<String> = spec.aliases.iter().map(|a| format!("\"{}\"", a)).collect();
        out.push_str(&format!(
            "  {{\"name\":\"{}\",\"aliases\":[{}],\"group\":\"{}\",\"risk\":\"{}\",\"audience\":\"{}\",\"summary\":\"{}\"}}{}\n",
            spec.name,
            aliases.join(","),
            spec.group.token(),
            spec.risk.token(),
            audience_token(spec.audience),
            spec.summary,
            if i + 1 == specs.len() { "" } else { "," }
        ));
    }
    out.push_str("]\n");
    out
}

fn parse_group(group_token: Option<&str>) -> Result<Option<CommandGroup>, String> {
    match group_token {
        Some(t) => Ok(Some(CommandGroup::parse(t).ok_or_else(|| {
            format!(
                "unknown group '{}' (valid: {})",
                t,
                CommandGroup::ALL
                    .iter()
                    .map(|g| g.token())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?)),
        None => Ok(None),
    }
}

/// C3: `commands [--group G] [--json]` — developer-facing command inventory.
/// Kept for internal compatibility; uses the unfiltered (full) inventory.
#[allow(dead_code)]
pub fn cmd_commands(group_token: Option<&str>, json: bool) -> Result<(), String> {
    cmd_commands_expert(group_token, json, false)
}

/// Expert-aware variant of [`cmd_commands`].
pub fn cmd_commands_expert(
    group_token: Option<&str>,
    json: bool,
    expert: bool,
) -> Result<(), String> {
    let group = parse_group(group_token)?;
    if json {
        // Machine-readable tooling keeps the full inventory: progressive
        // disclosure widens the human help view, not a script's data feed.
        print!("{}", to_json_expert(group, true));
    } else {
        print!("{}", format_table_expert(group, true, expert));
    }
    Ok(())
}

/// C3: `help <group>` — layered, beginner-friendly help for one command group.
/// Kept for internal compatibility; uses the novice (unfiltered) audience.
#[allow(dead_code)]
pub fn print_group_help(group_token: &str) -> Result<(), String> {
    print_group_help_expert(group_token, false)
}

/// Expert-aware variant of [`print_group_help`].
pub fn print_group_help_expert(group_token: &str, expert: bool) -> Result<(), String> {
    let group = parse_group(Some(group_token))?.ok_or_else(|| "no group".to_string())?;
    println!("Command group: {} — {}", group.token(), group.label());
    println!();
    print!("{}", format_table_expert(Some(group), false, expert));
    println!(
        "Tip: (!) marks irreversible / high-risk operations; confirm your backup before running."
    );
    if !expert {
        println!("Tip: pass --expert (or set MTK_EXPERT=1) to reveal developer commands.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_options_cover_new_flags() {
        let flags: Vec<&str> = EXTENDED_OPTIONS.iter().map(|(f, _)| *f).collect();
        assert!(flags.contains(&"--dump_trace <FILE>"));
        assert!(flags.contains(&"replay <FILE> [--filter <K>]"));
        assert!(flags.contains(&"serial"));
        assert!(flags.contains(&"--exploit <KIND>"));
        assert!(flags.contains(&"--expert"));
        assert!(flags.contains(&"--threads <N>"));
        assert!(flags.contains(&"doctor [--format json]"));
        assert!(flags.contains(&"fix <symptom> [--format json]"));
    }

    #[test]
    fn novice_help_hides_developer_commands() {
        let novice = format_table_expert(Some(CommandGroup::Info), false, false);
        assert!(novice.contains("doctor"), "{novice}");
        assert!(novice.contains("guide"), "{novice}");
        assert!(
            !novice.contains("dumpbrom"),
            "novice leaked developer: {novice}"
        );
        let expert = format_table_expert(Some(CommandGroup::Info), false, true);
        assert!(expert.contains("dumpbrom"), "{expert}");
    }

    #[test]
    fn novice_json_hides_developer_commands() {
        let novice = to_json_expert(Some(CommandGroup::Info), false);
        assert!(novice.contains("\"name\":\"doctor\""), "{novice}");
        assert!(
            !novice.contains("\"name\":\"dumpbrom\""),
            "novice leaked developer: {novice}"
        );
        let expert = to_json_expert(Some(CommandGroup::Info), true);
        assert!(expert.contains("\"name\":\"dumpbrom\""), "{expert}");
    }
}
