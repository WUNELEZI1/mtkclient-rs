//! Command pre-validation (before DA is loaded)

use super::{io, print_help};
use crate::color::Colorize;
use log::error;

/// Top-level commands handled directly in `main.rs` before any DA/handshake;
/// they never reach `validate_command` or `dispatch_cmd`. Kept as data so the
/// routing-coverage test can prove every registered command is reachable.
#[cfg(test)]
pub(crate) const OFFLINE_TOKENS: &[&str] = &[
    "zpd",
    "patch",
    "heapb8",
    "genkey",
    "cryptinfo",
    "imgcheck",
    "inspect",
    "diff",
    "preflight",
    "exploit",
    "strategy",
    "guide",
    "recipe",
    "telemetry",
    "cases",
    "remote",
    "serial",
    "commands",
    "boot",
    "proinfo",
    "plan",
    "avb",
    "replay",
    "helpall",
    "capabilities",
    "twin",
    "snapshot",
    "devdb",
    "diagpack",
    "serve",
];

/// Validate a command before DA is loaded.
/// Returns Ok(()) when the command format is valid, Err when the command is unknown or its arguments are invalid
pub(crate) fn validate_command(
    cmd: &str,
    args: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        "printgpt" | "dumppreloader" | "adb" | "fs_shell" | "frp" | "boot" | "proinfo"
        | "serve" => {}
        "rpmb" => {
            if args.is_empty() {
                return Err("Usage: mtkclient rpmb info|init|set-key|read|write".into());
            }
            match args[0].as_str() {
                "info" | "init" => {}
                "set-key" | "setkey" => {
                    if args.len() < 2 {
                        return Err("Usage: rpmb set-key <32-byte hex|random> --yes".into());
                    }
                    if args[1] != "random" {
                        // Validate the key up front so format errors surface before DA is loaded
                        crate::da::xflash::protocol::rpmb::parse_key_hex(&args[1])?;
                    }
                }
                "read" | "r" | "write" | "w" => {
                    if args.len() < 2 {
                        return Err("Usage: rpmb read|write <file> [--sector N] [--yes]".into());
                    }
                }
                other => {
                    return Err(format!(
                        "Unknown rpmb subcommand: {} (available: info/init/set-key/read/write)",
                        other
                    )
                    .into());
                }
            }
        }
        "peek" => {
            if args.is_empty() {
                return Err("Usage: peek <addr> [size]".into());
            }
            // Validate addr and size up front so argument errors surface before DA is loaded
            let _addr = io::parse_addr(&args[0])?;
            if args.len() >= 2 {
                let size = io::parse_size(&args[1])?;
                if size == 0 {
                    return Err("size cannot be 0".into());
                }
                if size > 0x100000 {
                    return Err("size cannot exceed 1 MB (peek is for small memory reads)".into());
                }
            }
        }
        "poke" => {
            if args.len() < 2 {
                return Err("Usage: poke <addr> <hex_data>".into());
            }
            let _addr = io::parse_addr(&args[0])?;
            let _data = crate::util::parse_hex(&args[1])
                .map_err(|e| format!("hex data parse failed: {}", e))?;
        }
        "r" => {
            if args.is_empty() {
                return Err("Usage: mtkclient r <partition> <file>".into());
            }
        }
        "rl" => {
            if args.is_empty() {
                return Err("Usage: mtkclient rl <directory>".into());
            }
        }
        "w" => {
            if args.len() < 2 {
                return Err("Usage: mtkclient w <partition> <file>".into());
            }
        }
        "wl" => {
            if args.is_empty() {
                return Err("Usage: mtkclient wl <directory>".into());
            }
        }
        "e" => {
            if args.is_empty() {
                return Err("Usage: mtkclient e <partition>".into());
            }
        }
        "reboot" => {}
        "slot" => {
            if args.is_empty() {
                return Err("Usage: mtkclient slot show|a|b".into());
            }
            // Validate the slot sub-operation up front: on a typo, return usage hints directly
            // without loading DA or resetting the session (as the user expects: a bad command just reports usage)
            match args[0].as_str() {
                "show" | "a" | "b" => {}
                other => {
                    return Err(format!(
                        "Usage: mtkclient slot show|a|b (unknown slot operation: {})",
                        other
                    )
                    .into());
                }
            }
        }
        "zyb" => {
            if args.is_empty() {
                return Err("Usage: mtkclient zyb <subcmd> [args]".into());
            }
            match args[0].as_str() {
                "seccfg" => {
                    if args.len() < 2 || !matches!(args[1].as_str(), "unlock" | "lock" | "info") {
                        return Err("Usage: mtkclient zyb seccfg unlock|lock|info [file]".into());
                    }
                }
                "oem" => {
                    if args.len() < 2 || !matches!(args[1].as_str(), "unlock" | "lock") {
                        return Err("Usage: mtkclient zyb oem unlock|lock".into());
                    }
                }
                "vbmeta" => {
                    if args.len() < 2 {
                        return Err("Usage: mtkclient zyb vbmeta <0-3>".into());
                    }
                }
                "erase_data" | "get_build_prop" => {}
                _ => {
                    return Err(format!(
                        "Unknown zyb subcommand: {} (available: seccfg/oem/vbmeta/erase_data/get_build_prop)",
                        args[0]
                    )
                    .into());
                }
            }
        }
        "xml" => {
            if args.is_empty() {
                return Err(
                    "Usage: mtkclient xml <init|hw-info|prop|efuse-read|efuse-write|boot|flash-update|security|r|w|e|rb|wb|eb|reboot|boot-mode> ..."
                        .into(),
                );
            }
        }
        "multi" => {
            if args.is_empty() {
                return Err("Usage: mtkclient multi \"<cmd1>;<cmd2>\"".into());
            }
        }
        "run" => {
            if args.is_empty() {
                return Err("Usage: mtkclient run <script.json>".into());
            }
        }
        _ => {
            error!("{}", format!("Unknown command: {}", cmd).red());
            print_help();
            return Err(format!("Unknown command: {}", cmd).into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    // --- Routing coverage: no registered command is unreachable ----------------

    #[test]
    fn every_registered_command_is_reachable() {
        let offline = OFFLINE_TOKENS;
        let dispatched = super::super::dispatch::dispatched_tokens();
        for spec in crate::cmd::spec::COMMANDS {
            let name = spec.name;
            let reachable = offline.contains(&name)
                || dispatched.contains(&name)
                || validate_command(name, &[]).is_ok()
                // commands that require args still count as "known" if the
                // error is a usage error rather than "unknown command"
                || {
                    let e = validate_command(name, &[]).unwrap_err().to_string();
                    !e.contains("Unknown command")
                };
            assert!(
                reachable,
                "registered command '{name}' has no routing entry"
            );
        }
    }

    #[test]
    fn offline_and_dispatched_overlap_is_only_known_legacy() {
        // `genkey` and `patch` are intentional legacy overlaps: main.rs
        // intercepts them offline, while the handler registry keeps a DA-session
        // variant reachable from `multi`/`script`. Any *new* overlap would be
        // ambiguous routing and must fail this test.
        const KNOWN_OVERLAP: &[&str] = &["genkey", "patch"];
        for t in OFFLINE_TOKENS {
            if super::super::dispatch::dispatched_tokens().contains(t) {
                assert!(
                    KNOWN_OVERLAP.contains(t),
                    "new ambiguous routing: token '{t}' is both offline and dispatched"
                );
            }
        }
    }

    // --- Absolute-defense argument boundaries ----------------------------------

    #[test]
    fn peek_rejects_bad_addr_and_zero_or_huge_size() {
        assert!(validate_command("peek", &args(&["zzz"])).is_err());
        assert!(validate_command("peek", &args(&["0x1000", "0"])).is_err()); // size 0
        assert!(validate_command("peek", &args(&["0x1000", "0x100001"])).is_err()); // >1MB
        assert!(validate_command("peek", &args(&["0x1000", "0x10"])).is_ok());
    }

    #[test]
    fn poke_rejects_missing_or_invalid_hex() {
        assert!(validate_command("poke", &args(&["0x1000"])).is_err()); // missing data
        assert!(validate_command("poke", &args(&["bad", "AABB"])).is_err()); // bad addr
        assert!(validate_command("poke", &args(&["0x1000", "ZZZZ"])).is_err()); // bad hex
        assert!(validate_command("poke", &args(&["0x1000", "AABBCCDD"])).is_ok());
    }

    #[test]
    fn slot_and_zyb_reject_unknown_subcommands() {
        assert!(validate_command("slot", &args(&["shwo"])).is_err());
        assert!(validate_command("slot", &args(&["show"])).is_ok());
        assert!(validate_command("zyb", &args(&["bogus"])).is_err());
        assert!(validate_command("zyb", &args(&["seccfg"])).is_err()); // missing action
        assert!(validate_command("zyb", &args(&["seccfg", "unlock"])).is_ok());
    }

    #[test]
    fn rpmb_key_prevalidated_before_da_load() {
        assert!(validate_command("rpmb", &args(&[])).is_err());
        assert!(validate_command("rpmb", &args(&["set-key", "nothex"])).is_err());
        assert!(validate_command("rpmb", &args(&["set-key", "random"])).is_ok());
    }

    #[test]
    fn numeric_parsers_reject_overflow_and_accept_hex() {
        assert!(io::parse_addr("0x1000").is_ok());
        assert!(io::parse_addr("4096").is_ok());
        assert!(io::parse_addr("0xFFFFFFFFFFFFFFFFF").is_err()); // u64 overflow
        assert!(io::parse_size("0xFFFFFFFF").is_ok());
        assert!(io::parse_size("0x100000000").is_err()); // u32 overflow
    }
}
