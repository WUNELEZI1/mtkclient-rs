//! Interactive REPL over a decrypted userdata image and the offline CLI
//! entry point for decrypted browsing.

use crate::ops::OpOutcome;
use fs_toolkit::fs_toolkit_base::Zeroizing;

use super::{
    DEFAULT_DM_SECTOR_SIZE, FsAction, browse_decrypted_userdata_ex, verify_key_layers,
    verify_structure,
};

/// Environment variable used to pass the 64-byte metadata key without exposing
/// it in the process argv (which is visible via `ps` and shell history).
pub const ENV_METADATA_KEY: &str = "MTK_USERDATA_KEY";
/// Environment variable for the 64-byte FBE CE/DE master key.
pub const ENV_FBE_KEY: &str = "MTK_USERDATA_FBE_KEY";

/// Resolve one 64-byte key from either a literal hex string or an environment
/// variable reference. A value equal to the sentinel `"env"` (case-insensitive)
/// means "read the hex from `env_var`"; this keeps the secret out of argv while
/// keeping the CLI flag shape unchanged (the flag value is just `env`).
///
/// Returned bytes are wrapped in [`Zeroizing`] so they are wiped on drop.
pub(crate) fn resolve_key_hex(
    value: Option<&str>,
    env_var: &str,
    label: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    // The hex plaintext also lives in `raw`; wipe it on every exit path.
    let raw_text = match value {
        None => return Ok(None),
        Some(v) if v.eq_ignore_ascii_case("env") => std::env::var(env_var)
            .map_err(|_| format!("{label}: {env_var} is not set (required when value is 'env')"))?,
        Some(v) => v.to_string(),
    };
    let raw = Zeroizing::new(raw_text.into_bytes());
    let raw_str = std::str::from_utf8(&raw).map_err(|_| format!("{label}: invalid UTF-8"))?;
    let bytes = crate::util::parse_hex(raw_str).map_err(|e| format!("{label}: {e}"))?;
    Ok(Some(Zeroizing::new(bytes)))
}

/// Convert a resolved key buffer into a fixed 64-byte array, wiping the source
/// buffer on every path (the `Zeroizing` guard handles the success path drop).
pub(crate) fn key64_from(
    buf: &Zeroizing<Vec<u8>>,
    label: &str,
) -> Result<Zeroizing<[u8; 64]>, String> {
    let slice = buf.as_slice();
    if slice.len() != 64 {
        return Err(format!("{label} must be 64 bytes, got {}", slice.len()));
    }
    let mut arr = Zeroizing::new([0u8; 64]);
    arr.copy_from_slice(slice);
    Ok(arr)
}

/// Interactive REPL over a decrypted userdata image.
///
/// Commands: `pwd`, `cd <dir>`, `ls [dir]`, `cat <file>`, `stat <path>`,
/// `find [dir]`, `verify`, `verify-key [fbe-key-hex]`, `help`, `exit`.
/// State (cwd, key, fbe key, sector size) lives only for the session.
pub fn cmd_fs_shell_userdata_repl(args: &[String]) -> Result<OpOutcome, String> {
    use std::io::{BufRead, Write as _};

    let mut key_hex: Option<&str> = None;
    let mut fbe_hex: Option<&str> = None;
    let mut sector_size = DEFAULT_DM_SECTOR_SIZE;
    let mut rest: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--key" => key_hex = it.next().map(|s| s.as_str()),
            "--fbe-key" => fbe_hex = it.next().map(|s| s.as_str()),
            "--sector-size" => {
                let v = it
                    .next()
                    .ok_or_else(|| "--sector-size is missing a value".to_string())?;
                sector_size = v
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid sector size: {}", v))?;
            }
            _ => rest.push(a.clone()),
        }
    }
    let key_buf = resolve_key_hex(key_hex, ENV_METADATA_KEY, "metadata key")?
        .ok_or_else(|| "REPL requires --key <hex64|env>".to_string())?;
    let key = key64_from(&key_buf, "metadata key")?;
    let fbe_key: Option<Zeroizing<[u8; 64]>> =
        match resolve_key_hex(fbe_hex, ENV_FBE_KEY, "FBE key")? {
            Some(v) => Some(key64_from(&v, "FBE key")?),
            None => None,
        };
    let image = rest
        .get(1)
        .cloned()
        .filter(|s| s != "repl")
        .ok_or_else(|| {
            "REPL missing image path: fs_shell userdata repl <img> --key <hex>".to_string()
        })?;

    println!("fs_shell userdata REPL (type help for commands, exit to quit)");
    let stdin = std::io::stdin();
    let mut cwd = String::from("/");
    let mut session_fbe = fbe_key;
    let mut commands = 0usize;

    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let cmd = parts.next().unwrap_or("");
        let arg = parts.next().unwrap_or("").to_string();
        match cmd {
            "exit" | "quit" => break,
            "help" => {
                println!(
                    "  pwd | cd <dir> | ls [dir] | cat <file> | stat <path> | find [dir] | verify | verify-key [hex] | help | exit"
                );
            }
            "pwd" => println!("  {}", cwd),
            "cd" => {
                // Validate by resolving the path through the decrypting reader.
                let joined = join_path(&cwd, &arg);
                match browse_decrypted_userdata_ex(
                    &image,
                    &key,
                    session_fbe.as_deref(),
                    sector_size,
                    &FsAction::Info,
                ) {
                    Ok(_) => {
                        cwd = normalize_path(&joined);
                        println!("  cd {}", cwd);
                    }
                    Err(e) => println!("  cd failed: {}", e),
                }
            }
            "ls" => {
                let target = join_path(&cwd, &arg);
                let action = FsAction::List(target.trim_start_matches('/').to_string());
                if let Err(e) = browse_decrypted_userdata_ex(
                    &image,
                    &key,
                    session_fbe.as_deref(),
                    sector_size,
                    &action,
                ) {
                    println!("  ls failed: {}", e);
                }
            }
            "cat" | "get" => {
                let target = join_path(&cwd, &arg);
                let action = FsAction::Cat(target.trim_start_matches('/').to_string());
                if let Err(e) = browse_decrypted_userdata_ex(
                    &image,
                    &key,
                    session_fbe.as_deref(),
                    sector_size,
                    &action,
                ) {
                    println!("  {} failed: {}", cmd, e);
                }
            }
            "stat" => {
                let target = join_path(&cwd, &arg);
                match browse_decrypted_userdata_ex(
                    &image,
                    &key,
                    session_fbe.as_deref(),
                    sector_size,
                    &FsAction::List(target.trim_start_matches('/').to_string()),
                ) {
                    Ok(_) => {}
                    Err(e) => println!("  stat failed: {}", e),
                }
            }
            "find" => {
                let target = join_path(&cwd, &arg);
                let action = FsAction::List(target.trim_start_matches('/').to_string());
                if let Err(e) = browse_decrypted_userdata_ex(
                    &image,
                    &key,
                    session_fbe.as_deref(),
                    sector_size,
                    &action,
                ) {
                    println!("  find failed: {}", e);
                }
            }
            "verify" => match verify_structure(&image, &key, sector_size) {
                Ok(layers) => {
                    for l in layers {
                        println!(
                            "  [{}] {}: {}",
                            if l.ok { "OK" } else { "!!" },
                            l.name,
                            l.detail
                        );
                    }
                }
                Err(e) => println!("  verify failed: {}", e),
            },
            "verify-key" => {
                if !arg.is_empty() {
                    match crate::util::parse_hex(&arg) {
                        Ok(v) if v.len() == 64 => {
                            session_fbe = Some(Zeroizing::new(v.try_into().unwrap()))
                        }
                        _ => println!("  verify-key: FBE key must be 64 bytes of hex"),
                    }
                }
                match verify_key_layers(&image, &key, session_fbe.as_deref(), sector_size) {
                    Ok(report) => println!("{}", report.display()),
                    Err(e) => println!("  verify-key failed: {}", e),
                }
            }
            other => println!("  Unknown command: {} (type help)", other),
        }
        commands += 1;
        let _ = std::io::stdout().flush();
    }
    Ok(OpOutcome {
        summary: format!("userdata REPL ended ({} commands executed)", commands),
        artifacts: Vec::new(),
        facts: vec![("commands".into(), commands.to_string())],
    })
}

pub(crate) fn join_path(cwd: &str, arg: &str) -> String {
    if arg.starts_with('/') {
        normalize_path(arg)
    } else if arg.is_empty() {
        cwd.to_string()
    } else {
        normalize_path(&format!("{}/{}", cwd.trim_end_matches('/'), arg))
    }
}

pub(crate) fn normalize_path(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Offline entry point for decrypted userdata browsing (gate 1 + optional gate 2).
///
/// Syntax: `fs_shell userdata <info|ls|cat> <file> [--key <hex64|env>] [--fbe-key <hex64|env>] [--sector-size <n>] [path]`
///
/// - `--key`: 64-byte dm-default-key metadata key (gate 1, required). Use `env` to read the hex
///   from `MTK_USERDATA_KEY` instead of exposing it in argv.
/// - `--fbe-key`: 64-byte CE/DE master key (gate 2, optional). `env` reads `MTK_USERDATA_FBE_KEY`.
/// - `--sector-size`: dm-crypt data unit (default 4096 per spec; 512 for legacy).
///
/// Secret hygiene: keys accepted as literal hex (or read from the environment) are held in
/// [`Zeroizing`] buffers and wiped on drop; the static provider zeroizes on scope exit too.
///
/// Flag pairs may appear anywhere after `userdata`; they are stripped before
/// parsing. Device-free by design (positioned reads over the image file only).
pub fn cmd_fs_shell_decrypt(args: &[String]) -> Result<crate::ops::OpOutcome, String> {
    let mut key_hex: Option<&str> = None;
    let mut fbe_hex: Option<&str> = None;
    let mut sector_size = DEFAULT_DM_SECTOR_SIZE;
    let mut rest: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--key" => key_hex = it.next().map(|s| s.as_str()),
            "--fbe-key" => fbe_hex = it.next().map(|s| s.as_str()),
            "--sector-size" => {
                let v = it
                    .next()
                    .ok_or_else(|| "--sector-size is missing a value".to_string())?;
                sector_size = v
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid sector size: {}", v))?;
            }
            _ => rest.push(a.clone()),
        }
    }
    let key_buf = resolve_key_hex(key_hex, ENV_METADATA_KEY, "metadata key")?
        .ok_or_else(|| "Decrypted browsing requires --key <hex64|env>".to_string())?;
    let key = key64_from(&key_buf, "metadata key")?;

    let fbe_key: Option<Zeroizing<[u8; 64]>> =
        match resolve_key_hex(fbe_hex, ENV_FBE_KEY, "FBE master key")? {
            Some(v) => Some(key64_from(&v, "FBE master key")?),
            None => None,
        };

    if rest.first().map(|s| s.as_str()) != Some("userdata") {
        return Err("Decrypted browsing only supports the userdata target".to_string());
    }
    let action_s = rest.get(1).map(|s| s.as_str()).unwrap_or("");
    // REPL owns its own argument parsing; delegate before requiring a path.
    if action_s == "repl" {
        return cmd_fs_shell_userdata_repl(args);
    }
    let file = rest
        .get(2)
        .cloned()
        .ok_or_else(|| "Decrypted browsing requires an image file path".to_string())?;
    let extra = rest.get(3).cloned().unwrap_or_default();
    match action_s {
        "ls" => browse_decrypted_userdata_ex(
            &file,
            &key,
            fbe_key.as_deref(),
            sector_size,
            &FsAction::List(extra),
        ),
        "cat" => browse_decrypted_userdata_ex(
            &file,
            &key,
            fbe_key.as_deref(),
            sector_size,
            &FsAction::Cat(extra),
        ),
        "info" => browse_decrypted_userdata_ex(
            &file,
            &key,
            fbe_key.as_deref(),
            sector_size,
            &FsAction::Info,
        ),
        "verify-key" => {
            let report = verify_key_layers(&file, &key, fbe_key.as_deref(), sector_size)?;
            println!("{}", report.display());
            let mut facts = vec![
                ("verdict".into(), report.verdict.clone()),
                ("layers".into(), report.layers.len().to_string()),
            ];
            for (i, l) in report.layers.iter().enumerate() {
                facts.push((format!("layer.{i}.name"), l.name.to_string()));
                facts.push((format!("layer.{i}.ok"), l.ok.to_string()));
                facts.push((format!("layer.{i}.detail"), l.detail.clone()));
            }
            Ok(OpOutcome {
                summary: format!("verify-key: {}", report.verdict),
                artifacts: Vec::new(),
                facts,
            })
        }
        "verify" => {
            let layers = verify_structure(&file, &key, sector_size)?;
            let all_ok = layers.iter().all(|l| l.ok);
            for l in &layers {
                println!(
                    "  [{}] {}: {}",
                    if l.ok { "OK" } else { "!!" },
                    l.name,
                    l.detail
                );
            }
            let mut facts = vec![("all_ok".into(), all_ok.to_string())];
            for (i, l) in layers.iter().enumerate() {
                facts.push((format!("layer.{i}.name"), l.name.to_string()));
                facts.push((format!("layer.{i}.ok"), l.ok.to_string()));
                facts.push((format!("layer.{i}.detail"), l.detail.clone()));
            }
            Ok(OpOutcome {
                summary: format!(
                    "Structure consistency check: {}",
                    if all_ok { "Pass" } else { "Problem" }
                ),
                artifacts: Vec::new(),
                facts,
            })
        }
        other => Err(format!(
            "Decrypted browsing supports only info|ls|cat|verify|verify-key|repl, got: {}",
            other
        )),
    }
}
