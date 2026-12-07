//! `guide [goal]`: beginner-friendly, offline command recipes.
//!
//! The tool is powerful but a newcomer should not have to learn every flag.
//! `guide` answers "what do I type to do X" with copy-pasteable commands that
//! rely on the smart defaults (auto mode, verified loaders, safe confirmations).
//! It never touches the device and never weakens a safety gate.

/// Command entry point.
pub fn cmd_guide(args: &[String]) -> Result<(), String> {
    match args.first().map(|s| s.to_ascii_lowercase()).as_deref() {
        None | Some("start") | Some("quickstart") => guide_start(),
        Some("backup") | Some("dump") => guide_backup(),
        Some("unlock") => guide_unlock(),
        Some("flash") | Some("write") => guide_flash(),
        Some("decrypt") | Some("userdata") => guide_decrypt(),
        Some("explore") | Some("browse") => guide_explore(),
        Some("sim") | Some("test") => guide_sim(),
        Some("help") => guide_index(),
        Some(other) => Err(format!(
            "未知主题 '{other}'。运行 `guide` 查看全部主题，或 `guide help`。"
        )),
    }
}

fn print_header(title: &str) {
    println!("\n════ {title} ════");
    println!("提示: 默认 --mode auto 会自动探测 BROM/Preloader，小白无需手动选择。\n");
}

fn guide_index() -> Result<(), String> {
    println!("可用向导主题（mtkclient guide <主题>）:");
    for (name, desc) in [
        ("start", "第一次使用：连接设备、确认驱动、验证连通"),
        ("backup", "完整备份分区（最安全的得起手式）"),
        ("unlock", "解锁 Bootloader / 关闭校验"),
        ("flash", "写回镜像（含刷前预检，防变砖）"),
        ("decrypt", "userdata 离线解密与浏览"),
        ("explore", "只读浏览分区 / 文件系统"),
        ("sim", "无真机演练（离线仿真）"),
    ] {
        println!("  {:<10} {}", name, desc);
    }
    Ok(())
}

fn guide_start() -> Result<(), String> {
    print_header("第一次使用 · 连接设备");
    println!("1) 关机，按住 音量上+电源（或音量下+电源）再插 USB，进入 BROM/Preloader 模式。");
    println!("2) Windows 需先装 MTK USB / WinUSB 驱动（见 README）。Linux 通常免驱。");
    println!("3) 枚举端口，确认电脑看到设备:");
    println!("       mtkclient serial");
    println!("4) 只读探测分区表（不写任何东西，最安全的连通性测试）:");
    println!("       mtkclient printgpt");
    println!("   默认 auto 模式会自动选路；若失败，看智能诊断:");
    println!("       mtkclient plan printgpt        # 离线查看有哪些路径与理由");
    println!("       mtkclient exploit probe        # 逐项证据：为什么某个漏洞可用/不可用");
    println!(
        "\n遇到 'unknown' 或 no-solution？先跑 `exploit probe`，它会告诉你要补什么（如 --da）。"
    );
    Ok(())
}

fn guide_backup() -> Result<(), String> {
    print_header("完整备份（强烈建议刷机前先做）");
    println!("1) 备份全部分区到目录（只读操作）:");
    println!("       mtkclient rl backup/");
    println!("2) 单独备份关键分区:");
    println!("       mtkclient r boot boot.img");
    println!("       mtkclient r recovery recovery.img");
    println!("       mtkclient r metadata metadata.img");
    println!("3) 提取 Preloader 与 BROM（救砖保险）:");
    println!("       mtkclient dumppreloader");
    println!("       mtkclient dumpbrom");
    println!("\n备份完成后再考虑解锁/写入。所有备份都是离线文件，可长期保存。");
    Ok(())
}

fn guide_unlock() -> Result<(), String> {
    print_header("解锁 Bootloader");
    println!("1) 一键解锁（seccfg unlock + 关闭 vbmeta 校验）:");
    println!("       mtkclient unlock");
    println!("   交互确认会提示风险；脚本中可用 --yes 跳过（请确保你已备份）。");
    println!("2) 只想离线处理 vbmeta 镜像（不连接设备）:");
    println!("       mtkclient avb disable vbmeta.img");
    println!("\n解锁会清除用户数据。操作前请先 `mtkclient guide backup`。");
    Ok(())
}

fn guide_flash() -> Result<(), String> {
    print_header("写回镜像（防变砖流程）");
    println!("1) 刷前预检：确认镜像类型与头结构正确、算出 SHA256:");
    println!("       mtkclient imgcheck boot.img --hash");
    println!("   预检失败（坏头/类型不符）会直接拒绝，不要强行继续。");
    println!("2) 写单个分区（默认写后校验请加 --verify）:");
    println!("       mtkclient w boot boot.img --verify");
    println!("3) 从目录批量写回:");
    println!("       mtkclient wl backup/");
    println!("\n危险分区（seccfg/vbmeta/userdata）会二次确认；脚本环境用 --yes 显式放行。");
    Ok(())
}

fn guide_decrypt() -> Result<(), String> {
    print_header("userdata 离线解密与浏览");
    println!("1) 先看加密分诊（判断 FBE/metadata 方案，无需解密）:");
    println!("       mtkclient cryptinfo --fstab fstab.img");
    println!("2) 预览密钥链/规划（离线）:");
    println!("       mtkclient plan fs_shell --loader DA.bin");
    println!("3) 浏览文件系统（gate1 块层 + gate2 FBE，按提示提供 CE/DE 密钥）:");
    println!("       mtkclient fs_shell userdata info");
    println!("       mtkclient fs_shell userdata ls /");
    println!("       mtkclient fs_shell userdata cat /path/to/file");
    println!(
        "\n密码学在本工具内完成；文件系统底层由 fs_toolkit-rs 提供原始字节。缺 key 时绝不伪造明文。"
    );
    Ok(())
}

fn guide_explore() -> Result<(), String> {
    print_header("只读浏览");
    println!("• 分区表:      mtkclient printgpt");
    println!("• boot ramdisk: mtkclient fs_shell boot        （交互式 ls/cat/extract）");
    println!("• super 分区:   mtkclient fs_shell");
    println!("• proinfo:      mtkclient fs_shell proinfo show");
    println!("• 设备内存:     mtkclient peek 0x<addr> [size]");
    println!("\n以上均为只读，不会影响设备内容。");
    Ok(())
}

fn guide_sim() -> Result<(), String> {
    print_header("无真机演练（离线仿真）");
    println!("• 对着虚拟 MTK 设备跑只读命令:");
    println!("       mtkclient --sim v5-clean printgpt");
    println!("       mtkclient --sim v6 printgpt");
    println!("• 查看有哪些预设与规划差异:");
    println!("       mtkclient plan printgpt");
    println!("       mtkclient exploit probe");
    println!("\n仿真无需 USB/驱动，适合先熟悉命令再上真机。");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_topics_are_available() {
        for topic in [
            "start", "backup", "unlock", "flash", "decrypt", "explore", "sim", "help",
        ] {
            assert!(cmd_guide(&[topic.into()]).is_ok(), "主题 {topic} 应可用");
        }
        assert!(cmd_guide(&[]).is_ok());
    }

    #[test]
    fn unknown_topic_is_rejected() {
        assert!(cmd_guide(&["bogus".into()]).is_err());
    }
}
