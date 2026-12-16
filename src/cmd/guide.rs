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
        Some("doctor") | Some("checkup") => guide_doctor(),
        Some("fix") | Some("repair") => guide_fix(),
        Some("explore") | Some("browse") => guide_explore(),
        Some("sim") | Some("test") => guide_sim(),
        Some("help") => guide_index(),
        Some(other) => Err(format!(
            "Unknown topic '{other}'. Run `guide` to list all topics, or `guide help`."
        )),
    }
}

fn print_header(title: &str) {
    println!("\n════ {title} ════");
    println!(
        "Tip: the default --mode auto detects BROM/Preloader automatically; beginners need not choose manually.\n"
    );
}

fn guide_index() -> Result<(), String> {
    println!("Available guide topics (mtkclient guide <topic>):");
    for (name, desc) in [
        (
            "start",
            "first use: connect device, verify driver, check connectivity",
        ),
        ("backup", "full partition backup (the safest first step)"),
        ("unlock", "unlock bootloader / disable verification"),
        (
            "flash",
            "write images back (with pre-flash checks, anti-brick)",
        ),
        ("decrypt", "offline userdata decryption and browsing"),
        (
            "doctor",
            "read-only health check: problem / cause / suggested fix",
        ),
        (
            "fix",
            "symptom to advisory recipe (prints commands, never runs them)",
        ),
        ("explore", "read-only partition / filesystem browsing"),
        ("sim", "rehearse without real hardware (offline simulation)"),
    ] {
        println!("  {:<10} {}", name, desc);
    }
    Ok(())
}

fn guide_start() -> Result<(), String> {
    print_header("First use · Connecting the device");
    println!(
        "1) Power off, hold Volume Up + Power (or Volume Down + Power), then plug in USB to enter BROM/Preloader mode."
    );
    println!(
        "2) On Windows, install the MTK USB / WinUSB driver first (see README). Linux usually needs no driver."
    );
    println!("3) Enumerate ports and confirm the PC sees the device:");
    println!("       mtkclient serial");
    println!(
        "4) Probe the partition table read-only (writes nothing, the safest connectivity test):"
    );
    println!("       mtkclient printgpt");
    println!("   The default auto mode routes itself; if it fails, inspect the smart diagnostics:");
    println!("       mtkclient plan printgpt        # offline: list available paths and reasons");
    println!(
        "       mtkclient exploit probe        # per-item evidence: why an exploit is usable or not"
    );
    println!(
        "\nSee 'unknown' or no-solution? Run `exploit probe` first; it tells you what is missing (e.g. --da)."
    );
    Ok(())
}

fn guide_backup() -> Result<(), String> {
    print_header("Full backup (strongly recommended before flashing)");
    println!("1) Back up all partitions into a directory (read-only):");
    println!("       mtkclient rl backup/");
    println!("2) Back up critical partitions individually:");
    println!("       mtkclient r boot boot.img");
    println!("       mtkclient r recovery recovery.img");
    println!("       mtkclient r metadata metadata.img");
    println!("3) Dump the Preloader and BROM (brick-recovery insurance):");
    println!("       mtkclient dumppreloader");
    println!("       mtkclient dumpbrom");
    println!(
        "\nOnly consider unlock/write after backup is complete. All backups are offline files and can be kept long-term."
    );
    Ok(())
}

fn guide_unlock() -> Result<(), String> {
    print_header("Unlock bootloader");
    println!("1) One-shot unlock (seccfg unlock + disable vbmeta verification):");
    println!("       mtkclient unlock");
    println!(
        "   Interactive confirmation explains the risk; scripts may pass --yes to skip (make sure you have a backup)."
    );
    println!("2) Only patch a vbmeta image offline (no device connection):");
    println!("       mtkclient avb disable vbmeta.img");
    println!("\nUnlocking wipes user data. Run `mtkclient guide backup` first.");
    Ok(())
}

fn guide_flash() -> Result<(), String> {
    print_header("Writing images back (anti-brick flow)");
    println!("1) Pre-flash check: verify image type and header, compute SHA256:");
    println!("       mtkclient imgcheck boot.img --hash");
    println!(
        "   A failed pre-check (bad header / wrong type) is rejected outright — do not force it."
    );
    println!("2) Write a single partition (add --verify for post-write verification):");
    println!("       mtkclient w boot boot.img --verify");
    println!("3) Write back a whole directory:");
    println!("       mtkclient wl backup/");
    println!(
        "\nDangerous partitions (seccfg/vbmeta/userdata) require a second confirmation; scripts pass --yes explicitly."
    );
    Ok(())
}

fn guide_decrypt() -> Result<(), String> {
    print_header("Offline userdata decryption and browsing");
    println!(
        "1) First run encryption triage (determine FBE/metadata scheme, no decryption needed):"
    );
    println!("       mtkclient cryptinfo --fstab fstab.img");
    println!("2) Preview the key chain / plan (offline):");
    println!("       mtkclient plan fs_shell --loader DA.bin");
    println!(
        "3) Browse the filesystem (gate1 block layer + gate2 FBE; supply CE/DE keys as prompted):"
    );
    println!("       mtkclient fs_shell userdata info");
    println!("       mtkclient fs_shell userdata ls /");
    println!("       mtkclient fs_shell userdata cat /path/to/file");
    println!(
        "\nCryptography runs inside this tool; the filesystem backend supplies raw bytes via fs_toolkit-rs. No plaintext is ever fabricated when a key is missing."
    );
    Ok(())
}

fn guide_doctor() -> Result<(), String> {
    print_header("Health check (read-only, no device)");
    println!("1) Run the doctor report (Unknown is not 'healthy'):");
    println!("       mtkclient doctor");
    println!("2) Machine-readable output for scripts:");
    println!("       mtkclient doctor --format json");
    println!("3) Decode a previously captured EXT_CSD dump for real health bytes:");
    println!("       mtkclient doctor --extcsd extcsd.bin --part-size <bytes>");
    println!(
        "\nDoctor never connects to a device. Remedies are suggestions only; run `mtkclient fix <symptom>` for the primitive command list."
    );
    Ok(())
}

fn guide_fix() -> Result<(), String> {
    print_header("Symptom to advisory recipe (no writes performed)");
    println!("1) List common symptoms and pick one:");
    println!("       mtkclient fix --list");
    println!("2) Print the recipe and its primitive commands:");
    println!("       mtkclient fix no-port");
    println!("       mtkclient fix locked --format json");
    println!(
        "\nfix is advisory-only in this phase: it never executes a command. Write/erase/unlock steps still require the authorization sandbox (explicit confirmation), and every operation is audited via --dump_trace."
    );
    Ok(())
}

fn guide_explore() -> Result<(), String> {
    print_header("Read-only browsing");
    println!("• Partition table: mtkclient printgpt");
    println!("• boot ramdisk:    mtkclient fs_shell boot        (interactive ls/cat/extract)");
    println!("• super partition: mtkclient fs_shell");
    println!("• proinfo:         mtkclient fs_shell proinfo show");
    println!("• Device memory:   mtkclient peek 0x<addr> [size]");
    println!("\nAll of the above are read-only and do not alter device contents.");
    Ok(())
}

fn guide_sim() -> Result<(), String> {
    print_header("Rehearsal without hardware (offline simulation)");
    println!("• Run read-only commands against a virtual MTK device:");
    println!("       mtkclient --sim v5-clean printgpt");
    println!("       mtkclient --sim v6 printgpt");
    println!("• See which presets exist and how plans differ:");
    println!("       mtkclient plan printgpt");
    println!("       mtkclient exploit probe");
    println!(
        "\nSimulation needs no USB/driver; ideal for learning commands before touching real hardware."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_topics_are_available() {
        for topic in [
            "start", "backup", "unlock", "flash", "decrypt", "doctor", "fix", "explore", "sim",
            "help",
        ] {
            assert!(
                cmd_guide(&[topic.into()]).is_ok(),
                "topic {topic} should be available"
            );
        }
        assert!(cmd_guide(&[]).is_ok());
    }

    #[test]
    fn unknown_topic_is_rejected() {
        assert!(cmd_guide(&["bogus".into()]).is_err());
    }
}
