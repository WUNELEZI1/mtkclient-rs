use super::Explorer;
use super::ext4::{
    Ext4Superblock, ROOT_INODE, get_inode_mode, parse_dir, read_ext4_superblock, read_inode,
    read_inode_data, resolve_path,
};
use super::is_dir_mode;
use super::lp::LpTranslator;
use crate::color::Colorize;
use std::fs;

impl Explorer {
    /// cp [-r] [--depth N] <partition/path> <local_path> — extract to a local path
    ///   -r          recursively copy directories (by default only files are copied; a directory raises an error)
    ///   --depth N   limit recursion depth (1=current directory files only, 2=include subdirectories, etc.)
    fn cmd_cp<F>(&self, read_fn: &mut F, arg: &str) -> Result<(), String>
    where
        F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
    {
        // parse arguments
        let tokens: Vec<&str> = arg.split_whitespace().collect();
        let mut recursive = false;
        let mut max_depth: Option<usize> = None;
        let mut src_idx = 0usize;
        let mut dst_idx = tokens.len().saturating_sub(1);

        let mut i = 0;
        while i < tokens.len() {
            match tokens[i] {
                "-r" | "-R" | "--recursive" => {
                    recursive = true;
                    i += 1;
                }
                "-d" | "--depth" => {
                    if i + 1 < tokens.len() {
                        max_depth = tokens[i + 1].parse().ok();
                        i += 2;
                    } else {
                        return Err("--depth is missing a value".into());
                    }
                }
                _ => {
                    if src_idx == 0 && !tokens[i].starts_with('-') {
                        src_idx = i;
                    }
                    dst_idx = i;
                    i += 1;
                }
            }
        }

        if src_idx >= tokens.len() || dst_idx >= tokens.len() || src_idx == dst_idx {
            return Err("Usage: cp [-r] [--depth N] <partition/path> <local_path>".into());
        }

        let src_raw = tokens[src_idx];
        let dst_raw = tokens[dst_idx];

        let (part_name, sub_path) = self.split_target(src_raw)?;
        if part_name.is_empty() || sub_path.is_empty() {
            return Err("Usage: cp [-r] [--depth N] <partition/path> <local_path>".into());
        }

        let part_idx = self.find_partition(&part_name)?;
        let lp = self.make_translator(part_idx)?;
        let sb = read_ext4_superblock(read_fn, &lp)?;

        let inode_num = resolve_path(read_fn, &lp, &sb, ROOT_INODE, &sub_path)?;
        let inode_data = read_inode(read_fn, &lp, &sb, inode_num)?;
        let mode = get_inode_mode(&inode_data);

        // construct the destination path
        let dst = if dst_raw.ends_with('\\') || dst_raw.ends_with('/') {
            // the destination is a directory
            let file_name = sub_path.rsplit('/').next().unwrap_or("unknown");
            let sep = if dst_raw.ends_with('\\') { "\\" } else { "/" };
            format!("{}{}{}", dst_raw, sep, file_name)
        } else {
            dst_raw.to_string()
        };

        if is_dir_mode(mode) {
            if !recursive {
                return Err(format!(
                    "{} is a directory; use -r to copy recursively",
                    src_raw
                ));
            }
            // recursively copy the directory, applying max_depth
            let effective_max = max_depth.unwrap_or(usize::MAX);
            println!(
                "Recursive copy: {} -> {} (max_depth={})",
                src_raw, dst, effective_max
            );
            self.cp_recurse_depth(
                read_fn,
                &lp,
                &sb,
                inode_num,
                &dst,
                &sub_path,
                0,
                effective_max,
            )?;
        } else {
            // copy a file
            println!("Extracted: {} -> {}", src_raw, dst);
            let file_data = read_inode_data(read_fn, &lp, &sb, &inode_data)?;
            fs::write(&dst, &file_data).map_err(|e| format!("Write failed: {}", e))?;
            println!("Done: {} ({} bytes)", dst, file_data.len());
        }

        Ok(())
    }

    // Recursive directory-copy worker: the 9 parameters are the reader context
    // (read_fn/lp/sb) plus per-node state (inode/dst/src/depth/max_depth), mirroring
    // the flatten structure of the Python mtkclient explorer. Grouping them into a
    // struct would add indirection without reducing real complexity.
    #[allow(clippy::too_many_arguments)]
    fn cp_recurse_depth<F>(
        &self,
        read_fn: &mut F,
        lp: &LpTranslator,
        sb: &Ext4Superblock,
        inode_num: u32,
        dst_dir: &str,
        src_prefix: &str,
        depth: usize,
        max_depth: usize,
    ) -> Result<(), String>
    where
        F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
    {
        // stop recursion when the user-specified max depth is reached; create an empty directory as a placeholder
        if depth >= max_depth {
            if max_depth < usize::MAX {
                println!(
                    "  [depth={}/{}] max depth reached, skipping subdirectory: {}",
                    depth, max_depth, src_prefix
                );
            }
            let _ = fs::create_dir_all(dst_dir);
            return Ok(());
        }

        // hardcoded safety limit: ext4 max depth is about 4000+
        const MAX_DEPTH_HARD: usize = 256;
        if depth > MAX_DEPTH_HARD {
            eprintln!(
                "  [skipped] directory too deep (>{}) skipping recursion: {}",
                MAX_DEPTH_HARD, src_prefix
            );
            let _ = fs::create_dir_all(dst_dir);
            return Ok(());
        }

        if let Err(e) = fs::create_dir_all(dst_dir) {
            eprintln!("  [warning] failed to create directory {}: {}", dst_dir, e);
            return Ok(());
        }

        let inode_data = match read_inode(read_fn, lp, sb, inode_num) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("  [skipped] failed to read inode {}: {}", inode_num, e);
                return Ok(());
            }
        };

        let dir_data = match read_inode_data(read_fn, lp, sb, &inode_data) {
            Ok(d) => d,
            Err(e) => {
                eprintln!(
                    "  [skipped] failed to read directory data {}: {}",
                    src_prefix, e
                );
                return Ok(());
            }
        };

        let entries = parse_dir(&dir_data);

        for entry in &entries {
            if entry.inode == 0 || entry.name == "." || entry.name == ".." {
                continue;
            }

            let entry_path = format!("{}/{}", src_prefix, entry.name);
            let dst_path = format!("{}/{}", dst_dir, entry.name);

            let entry_inode_data = match read_inode(read_fn, lp, sb, entry.inode) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!(
                        "  [skipped] cannot read {} (inode={}): {}",
                        entry_path, entry.inode, e
                    );
                    // create an empty file as a placeholder
                    let _ = fs::write(&dst_path, b"");
                    continue;
                }
            };

            let mode = get_inode_mode(&entry_inode_data);

            if is_dir_mode(mode) {
                if let Err(e) = self.cp_recurse_depth(
                    read_fn,
                    lp,
                    sb,
                    entry.inode,
                    &dst_path,
                    &entry_path,
                    depth + 1,
                    max_depth,
                ) {
                    eprintln!("  [warning] subdirectory copy failed {}: {}", entry_path, e);
                }
            } else {
                match read_inode_data(read_fn, lp, sb, &entry_inode_data) {
                    Ok(file_data) => {
                        if let Err(e) = fs::write(&dst_path, &file_data) {
                            eprintln!("  [skipped] write failed {}: {}", dst_path, e);
                            // create an empty file as a placeholder
                            let _ = fs::write(&dst_path, b"");
                        } else {
                            println!("  extracted: {} ({} bytes)", entry_path, file_data.len());
                        }
                    }
                    Err(e) => {
                        eprintln!("  [skipped] failed to read file {}: {}", entry_path, e);
                        // create an empty file as a placeholder
                        let _ = fs::write(&dst_path, b"");
                    }
                }
            }
        }

        Ok(())
    }

    /// help
    fn print_help() {
        println!("Command:");
        println!("  ls [super]                 list the super partition table");
        println!("  ls [part[/path]]           list directory contents");
        println!("  cat <part/path>            show file contents");
        println!("  cp [-r] [--depth N] <part/path> <local>  extract file/directory to local disk");
        println!("      -r        recursively copy directories");
        println!("      --depth N limit recursion depth (1=current dir, 2=one subdir level...)");
        println!("  cd <part>[/path]           change current partition/directory");
        println!("  pwd                        show current path");
        println!("  tree <part>[/path] [depth] display as a tree (default depth 3)");
        println!("  info <part>                partition details");
        println!("  help                       help");
        println!("  quit / exit                exit");
    }
}

impl Explorer {
    pub fn run_interactive<F>(&mut self, read_fn: &mut F)
    where
        F: FnMut(u64, u64) -> Result<Vec<u8>, String>,
    {
        println!("\n{}", "zyb fs_shell - super.img browser".bold());
        println!("Type 'help' for commands\n");

        loop {
            // check the Ctrl+C status
            if crate::cancel::force_requested() {
                println!("\nForce-exiting fs_shell.");
                crate::cancel::reset();
                break;
            }
            if crate::cancel::requested() {
                println!("\n(cancelled; type help for commands, press Ctrl+C again to force exit)");
                crate::cancel::reset();
                continue;
            }

            // prompt
            match &self.current_partition {
                None => print!("{}", "zyb> ".cyan()),
                Some(part) => {
                    if self.current_path.is_empty() {
                        print!("{}", format!("zyb:/{}/> ", part).cyan());
                    } else {
                        print!(
                            "{}",
                            format!("zyb:/{}/{}> ", part, self.current_path).cyan()
                        );
                    }
                }
            };
            use std::io::Write;
            std::io::stdout().flush().unwrap();

            let mut input = String::new();
            match std::io::stdin().read_line(&mut input) {
                Ok(0) => {
                    // EOF / Ctrl+D
                    println!("\nGoodbye!");
                    break;
                }
                Ok(_) => {}
                Err(_) => {
                    println!("Failed to read input");
                    break;
                }
            }

            // also check cancel after read_line
            if crate::cancel::force_requested() {
                println!("\nForce-exiting fs_shell.");
                crate::cancel::reset();
                break;
            }
            if crate::cancel::requested() {
                crate::cancel::reset();
                continue;
            }

            let line = input.trim();
            if line.is_empty() {
                continue;
            }

            // split the command and arguments
            let (cmd, arg) = if let Some(pos) = line.find(' ') {
                (&line[..pos], line[pos + 1..].trim())
            } else {
                (line, "")
            };

            match cmd {
                "ls" => {
                    if let Err(e) = self.cmd_ls(read_fn, arg) {
                        println!("{}", format!("Error: {}", e).red());
                    }
                }
                "cat" => {
                    if let Err(e) = self.cmd_cat(read_fn, arg) {
                        println!("{}", format!("Error: {}", e).red());
                    }
                }
                "cp" => {
                    if let Err(e) = self.cmd_cp(read_fn, arg) {
                        println!("{}", format!("Error: {}", e).red());
                    }
                }
                "cd" => {
                    if let Err(e) = self.cmd_cd(read_fn, arg) {
                        println!("{}", format!("Error: {}", e).red());
                    }
                }
                "pwd" => {
                    self.cmd_pwd();
                }
                "tree" => {
                    if let Err(e) = self.cmd_tree(read_fn, arg) {
                        println!("{}", format!("Error: {}", e).red());
                    }
                }
                "info" => {
                    if let Err(e) = self.cmd_info(read_fn, arg) {
                        println!("{}", format!("Error: {}", e).red());
                    }
                }
                "help" | "?" => {
                    Self::print_help();
                }
                "quit" | "exit" | "q" => {
                    println!("Goodbye!");
                    break;
                }
                _ => {
                    println!(
                        "{}",
                        format!("Unknown command: {} (type help for help)", cmd).red()
                    );
                }
            }
        }
    }
}
