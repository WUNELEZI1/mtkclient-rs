//! `xml` subcommand — XML (V6) DA protocol operations (new platforms MT6789+)
//!
//! Parallel to the XFlash path, for explicit use on new-platform devices:
//!
//! ```text
//! xml init [host id]                 report host info + run parameters, initialize an XML session
//! xml hw-info                        read storage/hardware info
//! xml prop <key>                     read a device system property
//! xml efuse-read                     read efuse
//! xml efuse-write <hex>              write efuse (hex byte string)
//! xml boot <at_addr> <jmp_addr>      BOOT-TO jump execution
//! xml flash-update                   enter the scatter flash flow
//! xml security dev-fw-info           read firmware security info
//! xml security flash-policy `<file>`   send flash policy (local file)
//! xml security allinone-sig `<file>`   send all-in-one signature (local file)
//! xml r `<part>` `<file>`                READ-PARTITION full partition read-back
//! xml w `<part>` `<file>`                WRITE-PARTITION full partition write
//! xml e `<part>`                       ERASE-PARTITION format partition
//! xml rb <section> <off> `<size>` `<file>`   READ-FLASH read by address
//! xml wb <section> <off> `<size>` `<file>`   WRITE-FLASH write by address
//! xml eb <section> <off> `<size>`          ERASE-FLASH erase by address
//! xml reboot [disconnect]            REBOOT (disconnect = reboot while disconnecting)
//! xml boot-mode `<mode>`               SET-BOOT-MODE (e.g. FASTBOOT / META)
//! ```

use std::fs::File;
use std::io::{BufWriter, Read, Write};

use log::info;

use crate::color::Colorize;
use crate::da::DAXFlash;
use crate::da::xml::XmlSession;

/// Parse an address/length (hex with a `0x` prefix, or decimal)
fn parse_num(s: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let s = s.trim();
    let hex = crate::util::strip_hex_prefix(s);
    let v = if hex.len() < s.len() {
        u64::from_str_radix(hex, 16)?
    } else {
        s.parse::<u64>()?
    };
    Ok(v)
}

/// Read a local file as a byte string (for efuse / security uploads)
fn read_input_file(path: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut f = File::open(path).map_err(|e| format!("Failed to open file {}: {}", path, e))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

/// Percentage progress logging (one line per 10% to avoid flooding)
fn progress_logger() -> impl FnMut(usize, usize) {
    let mut last = usize::MAX;
    move |done: usize, total: usize| {
        if total == 0 {
            return;
        }
        // Widen before multiplying: `done * 100` overflows usize on 32-bit
        // hosts once a large partition reports progress past ~43 MB.
        let pct = (((done as u128) * 100) / total as u128).min(100) as usize;
        if pct / 10 != last / 10 {
            last = pct;
            info!("  progress: {}% ({}/{})", pct, done, total);
        }
    }
}

/// `xml` subcommand entry point
pub fn handle_xml_command(
    da: &mut DAXFlash,
    args: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    let sub = args
        .first()
        .map(|s| s.as_str())
        .ok_or("Usage: mtkclient xml <init|hw-info|prop|efuse-read|efuse-write|boot|flash-update|security|r|w|e|rb|wb|eb|reboot|boot-mode> ...")?;

    // The read/write/erase commands (r/w/e) of --via xml reuse this session too, so build it here
    let mut session = XmlSession::new(&mut *da.preloader.device);

    match sub {
        "init" => {
            let host = args.get(1).map(|s| s.as_str()).unwrap_or("mtkclient-rs");
            session
                .initialize(host, "INFO", "USB", system_os())
                .map_err(|e| format!("XML initialization failed: {}", e))?;
            info!("{}", "XML DA session initialized".green());
        }
        "hw-info" => {
            let text = session
                .get_hw_info()
                .map_err(|e| format!("Failed to read hardware info: {}", e))?;
            info!("{}", "Hardware info:".bold());
            println!("{}", text);
        }
        "prop" => {
            let key = args.get(1).ok_or("Usage: xml prop <key>")?;
            let text = session
                .get_sys_property(key)
                .map_err(|e| format!("Failed to read property {}: {}", key, e))?;
            println!("{}", text);
        }
        "efuse-read" => {
            let text = session
                .read_efuse()
                .map_err(|e| format!("Failed to read efuse: {}", e))?;
            println!("{}", text);
        }
        "efuse-write" => {
            let hex = args.get(1).ok_or("Usage: xml efuse-write <hex>")?;
            let data =
                crate::util::parse_hex(hex).map_err(|e| format!("hex parse failed: {}", e))?;
            let n = session
                .write_efuse(&data)
                .map_err(|e| format!("Failed to write efuse: {}", e))?;
            info!("{}", format!("Wrote {} bytes to efuse", n).green());
        }
        "boot" => {
            let at = parse_num(args.get(1).ok_or("Usage: xml boot <at_addr> <jmp_addr>")?)?;
            let jmp = parse_num(args.get(2).ok_or("Usage: xml boot <at_addr> <jmp_addr>")?)?;
            session
                .boot_to(at, jmp)
                .map_err(|e| format!("BOOT-TO failed: {}", e))?;
            info!(
                "{}",
                format!("Jumped to execution: at=0x{:X} jmp=0x{:X}", at, jmp).green()
            );
        }
        "flash-update" => {
            session
                .flash_update()
                .map_err(|e| format!("FLASH-UPDATE failed: {}", e))?;
            info!("{}", "Entered the scatter flashing flow".green());
        }
        "security" => match args.get(1).map(|s| s.as_str()) {
            Some("dev-fw-info") => {
                let text = session
                    .security_get_dev_fw_info()
                    .map_err(|e| format!("Failed to read firmware security info: {}", e))?;
                println!("{}", text);
            }
            Some("flash-policy") => {
                let file = args
                    .get(2)
                    .ok_or("Usage: xml security flash-policy <file>")?;
                let data = read_input_file(file)?;
                let n = session
                    .security_set_flash_policy(&data)
                    .map_err(|e| format!("Failed to send flash policy: {}", e))?;
                info!("{}", format!("Sent flash policy ({} bytes)", n).green());
            }
            Some("allinone-sig") => {
                let file = args
                    .get(2)
                    .ok_or("Usage: xml security allinone-sig <file>")?;
                let data = read_input_file(file)?;
                let n = session
                    .security_set_allinone_signature(&data)
                    .map_err(|e| format!("Failed to send signature: {}", e))?;
                info!(
                    "{}",
                    format!("Sent all-in-one signature ({} bytes)", n).green()
                );
            }
            _ => {
                return Err(
                    "Usage: xml security <dev-fw-info|flash-policy <file>|allinone-sig <file>>"
                        .into(),
                );
            }
        },
        "r" => {
            let part = args.get(1).ok_or("Usage: xml r <part> <file>")?;
            let out = args.get(2).ok_or("Usage: xml r <part> <file>")?;
            let f = File::create(out).map_err(|e| format!("Failed to create {}: {}", out, e))?;
            let mut w = BufWriter::new(f);
            let mut progress = progress_logger();
            let n = session
                .read_partition(part, &mut w, &mut progress)
                .map_err(|e| format!("READ-PARTITION failed: {}", e))?;
            w.flush()?;
            info!("{}", format!("{} -> {} ({} bytes)", part, out, n).green());
        }
        "w" => {
            let part = args.get(1).ok_or("Usage: xml w <part> <file>")?;
            let path = args.get(2).ok_or("Usage: xml w <part> <file>")?;
            let data = read_input_file(path)?;
            let mut progress = progress_logger();
            let mut reader = &data[..];
            session
                .write_partition(part, data.len(), &mut reader, &mut progress)
                .map_err(|e| format!("WRITE-PARTITION failed: {}", e))?;
            info!(
                "{}",
                format!("{} -> {} ({} bytes)", path, part, data.len()).green()
            );
        }
        "e" => {
            let part = args.get(1).ok_or("Usage: xml e <part>")?;
            let mut progress = progress_logger();
            session
                .format_partition(part, &mut progress)
                .map_err(|e| format!("ERASE-PARTITION failed: {}", e))?;
            info!("{}", format!("Partition {} formatted", part).green());
        }
        "rb" => {
            let section = args
                .get(1)
                .ok_or("Usage: xml rb <section> <off> <size> <file>")?;
            let off = parse_num(args.get(2).ok_or("Missing offset")?)?;
            let size = parse_num(args.get(3).ok_or("Missing length")?)? as usize;
            let out = args.get(4).ok_or("Missing output file")?;
            let f = File::create(out).map_err(|e| format!("Failed to create {}: {}", out, e))?;
            let mut w = BufWriter::new(f);
            let mut progress = progress_logger();
            let n = session
                .read_flash(section, off, size, &mut w, &mut progress)
                .map_err(|e| format!("READ-FLASH failed: {}", e))?;
            w.flush()?;
            info!(
                "{}",
                format!("{} @0x{:X} -> {} ({} bytes)", section, off, out, n).green()
            );
        }
        "wb" => {
            let section = args
                .get(1)
                .ok_or("Usage: xml wb <section> <off> <size> <file>")?;
            let off = parse_num(args.get(2).ok_or("Missing offset")?)?;
            let size = parse_num(args.get(3).ok_or("Missing length")?)? as usize;
            let path = args.get(4).ok_or("Missing input file")?;
            let data = read_input_file(path)?;
            let mut progress = progress_logger();
            let mut reader = &data[..];
            let n = session
                .write_flash(section, off, size, &mut reader, &mut progress)
                .map_err(|e| format!("WRITE-FLASH failed: {}", e))?;
            info!(
                "{}",
                format!("{} -> {} @0x{:X} ({} bytes)", path, section, off, n).green()
            );
        }
        "eb" => {
            let section = args.get(1).ok_or("Usage: xml eb <section> <off> <size>")?;
            let off = parse_num(args.get(2).ok_or("Missing offset")?)?;
            let size = parse_num(args.get(3).ok_or("Missing length")?)? as usize;
            let mut progress = progress_logger();
            session
                .erase_flash(section, off, size, &mut progress)
                .map_err(|e| format!("ERASE-FLASH failed: {}", e))?;
            info!("{}", format!("{} @0x{:X} erased", section, off).green());
        }
        "reboot" => {
            let disconnect = matches!(args.get(1).map(|s| s.as_str()), Some("disconnect"));
            session
                .reboot(disconnect)
                .map_err(|e| format!("REBOOT failed: {}", e))?;
            info!("{}", "Device is rebooting".green());
        }
        "boot-mode" => {
            let mode = args.get(1).ok_or("Usage: xml boot-mode <mode>")?;
            session
                .set_boot_mode(mode, "USB", "ON", "ON")
                .map_err(|e| format!("SET-BOOT-MODE failed: {}", e))?;
            info!("{}", format!("Next boot mode set to {}", mode).green());
        }
        other => {
            return Err(format!("Unknown xml subcommand: {} (see mtkclient --help)", other).into());
        }
    }

    Ok(())
}

/// Current host OS identifier (matching the DA's system_os values)
fn system_os() -> &'static str {
    if cfg!(windows) {
        "WINDOWS"
    } else if cfg!(target_os = "macos") {
        "MACOS"
    } else {
        "LINUX"
    }
}
