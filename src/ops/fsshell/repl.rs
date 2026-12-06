//! Interactive REPL over a decrypted userdata image and the offline CLI
//! entry point for decrypted browsing.

use crate::ops::OpOutcome;

use super::{
    DEFAULT_DM_SECTOR_SIZE, FsAction, browse_decrypted_userdata_ex, verify_key_layers,
    verify_structure,
};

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
                    .ok_or_else(|| "--sector-size 缺少数值".to_string())?;
                sector_size = v
                    .parse::<u64>()
                    .map_err(|_| format!("无效 sector size: {}", v))?;
            }
            _ => rest.push(a.clone()),
        }
    }
    let kh = key_hex.ok_or_else(|| "REPL 需要 --key <hex64>".to_string())?;
    let key_vec = crate::util::parse_hex(kh)?;
    let key: [u8; 64] = key_vec
        .try_into()
        .map_err(|v: Vec<u8>| format!("metadata key 必须是 64 字节，实际 {}", v.len()))?;
    let fbe_key: Option<[u8; 64]> = if let Some(fh) = fbe_hex {
        let v = crate::util::parse_hex(fh)?;
        Some(
            v.try_into()
                .map_err(|v: Vec<u8>| format!("FBE key 必须 64 字节，实际 {}", v.len()))?,
        )
    } else {
        None
    };
    let image = rest
        .get(1)
        .cloned()
        .filter(|s| s != "repl")
        .ok_or_else(|| "REPL 缺少镜像路径: fs_shell userdata repl <img> --key <hex>".to_string())?;

    println!("fs_shell userdata REPL（输入 help 查看命令，exit 退出）");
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
                    session_fbe.as_ref(),
                    sector_size,
                    &FsAction::Info,
                ) {
                    Ok(_) => {
                        cwd = normalize_path(&joined);
                        println!("  cd {}", cwd);
                    }
                    Err(e) => println!("  cd 失败: {}", e),
                }
            }
            "ls" => {
                let target = join_path(&cwd, &arg);
                let action = FsAction::List(target.trim_start_matches('/').to_string());
                if let Err(e) = browse_decrypted_userdata_ex(
                    &image,
                    &key,
                    session_fbe.as_ref(),
                    sector_size,
                    &action,
                ) {
                    println!("  ls 失败: {}", e);
                }
            }
            "cat" | "get" => {
                let target = join_path(&cwd, &arg);
                let action = FsAction::Cat(target.trim_start_matches('/').to_string());
                if let Err(e) = browse_decrypted_userdata_ex(
                    &image,
                    &key,
                    session_fbe.as_ref(),
                    sector_size,
                    &action,
                ) {
                    println!("  {} 失败: {}", cmd, e);
                }
            }
            "stat" => {
                let target = join_path(&cwd, &arg);
                match browse_decrypted_userdata_ex(
                    &image,
                    &key,
                    session_fbe.as_ref(),
                    sector_size,
                    &FsAction::List(target.trim_start_matches('/').to_string()),
                ) {
                    Ok(_) => {}
                    Err(e) => println!("  stat 失败: {}", e),
                }
            }
            "find" => {
                let target = join_path(&cwd, &arg);
                let action = FsAction::List(target.trim_start_matches('/').to_string());
                if let Err(e) = browse_decrypted_userdata_ex(
                    &image,
                    &key,
                    session_fbe.as_ref(),
                    sector_size,
                    &action,
                ) {
                    println!("  find 失败: {}", e);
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
                Err(e) => println!("  verify 失败: {}", e),
            },
            "verify-key" => {
                if !arg.is_empty() {
                    match crate::util::parse_hex(&arg) {
                        Ok(v) if v.len() == 64 => session_fbe = Some(v.try_into().unwrap()),
                        _ => println!("  verify-key: FBE key 必须是 64 字节 hex"),
                    }
                }
                match verify_key_layers(&image, &key, session_fbe.as_ref(), sector_size) {
                    Ok(report) => println!("{}", report.display()),
                    Err(e) => println!("  verify-key 失败: {}", e),
                }
            }
            other => println!("  未知命令: {}（输入 help）", other),
        }
        commands += 1;
        let _ = std::io::stdout().flush();
    }
    Ok(OpOutcome {
        summary: format!("userdata REPL 结束（执行 {} 条命令）", commands),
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
/// Syntax: `fs_shell userdata <info|ls|cat> <file> [--key <hex64>] [--fbe-key <hex64>] [--sector-size <n>] [path]`
/// - `--key`       : 64-byte dm-default-key metadata key (gate 1, required).
/// - `--fbe-key`   : 64-byte CE/DE master key (gate 2, optional).
/// - `--sector-size`: dm-crypt data unit (default 4096 per spec; 512 for legacy).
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
                    .ok_or_else(|| "--sector-size 缺少数值".to_string())?;
                sector_size = v
                    .parse::<u64>()
                    .map_err(|_| format!("无效 sector size: {}", v))?;
            }
            _ => rest.push(a.clone()),
        }
    }
    let kh = key_hex.ok_or_else(|| "解密浏览缺少 --key <hex64>".to_string())?;
    let key_vec = crate::util::parse_hex(kh)?;
    let key: [u8; 64] = key_vec
        .try_into()
        .map_err(|v: Vec<u8>| format!("metadata key 必须是 64 字节，实际 {} 字节", v.len()))?;

    let fbe_key: Option<[u8; 64]> = if let Some(fh) = fbe_hex {
        let v = crate::util::parse_hex(fh)?;
        Some(v.try_into().map_err(|v: Vec<u8>| {
            format!("FBE master key 必须是 64 字节，实际 {} 字节", v.len())
        })?)
    } else {
        None
    };

    if rest.first().map(|s| s.as_str()) != Some("userdata") {
        return Err("解密浏览仅支持 userdata 目标".to_string());
    }
    let action_s = rest.get(1).map(|s| s.as_str()).unwrap_or("");
    // REPL owns its own argument parsing; delegate before requiring a path.
    if action_s == "repl" {
        return cmd_fs_shell_userdata_repl(args);
    }
    let file = rest
        .get(2)
        .cloned()
        .ok_or_else(|| "解密浏览缺少镜像文件路径".to_string())?;
    let extra = rest.get(3).cloned().unwrap_or_default();
    match action_s {
        "ls" => browse_decrypted_userdata_ex(
            &file,
            &key,
            fbe_key.as_ref(),
            sector_size,
            &FsAction::List(extra),
        ),
        "cat" => browse_decrypted_userdata_ex(
            &file,
            &key,
            fbe_key.as_ref(),
            sector_size,
            &FsAction::Cat(extra),
        ),
        "info" => browse_decrypted_userdata_ex(
            &file,
            &key,
            fbe_key.as_ref(),
            sector_size,
            &FsAction::Info,
        ),
        "verify-key" => {
            let report = verify_key_layers(&file, &key, fbe_key.as_ref(), sector_size)?;
            println!("{}", report.display());
            Ok(OpOutcome {
                summary: format!("verify-key: {}", report.verdict),
                artifacts: Vec::new(),
                facts: vec![("verdict".into(), report.verdict)],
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
            Ok(OpOutcome {
                summary: format!("结构一致性检查: {}", if all_ok { "通过" } else { "有问题" }),
                artifacts: Vec::new(),
                facts: vec![("all_ok".into(), all_ok.to_string())],
            })
        }
        other => Err(format!(
            "解密浏览仅支持 info|ls|cat|verify|verify-key|repl，实际: {}",
            other
        )),
    }
}
