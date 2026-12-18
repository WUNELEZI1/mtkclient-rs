//! Dump-family dispatch: dumppreloader / dumpbrom.

use log::info;

use crate::cmd::dump;
use crate::color::Colorize;
use crate::da::DAXFlash;

pub(super) fn dispatch_dump(
    da: &mut DAXFlash,
    cmd: &str,
    args: &[String],
) -> Result<(), crate::error::AppError> {
    match cmd {
        "dumppreloader" => {
            // In a DA-mode session: cmd_dumppreloader reads directly via XFlash read_data (fast and stable);
            // on failure it reports an error instead of silently hinting "run in BROM mode".
            dump::cmd_dumppreloader(da, None)?;
        }
        "dumpbrom" => {
            // Extract the BROM itself (0xD1 BROM read path, same chain as dumppreloader)
            let out = args.first().cloned().unwrap_or_else(|| "brom.bin".into());
            // Optional second argument: explicit length (hex or decimal); defaults to the 128 KiB entry point
            let result = match args.get(1) {
                None => da.preloader.dump_brom(),
                Some(v) => {
                    let v = v.trim();
                    let h = crate::util::strip_hex_prefix(v);
                    let n = if h.len() < v.len() {
                        usize::from_str_radix(h, 16)
                    } else {
                        v.parse::<usize>()
                    };
                    let size = n.map_err(|_| {
                        crate::error::AppError::Protocol(format!("Invalid length: {}", v))
                    })?;
                    da.preloader.dump_brom_with_size(size)
                }
            };
            match result {
                Ok((data, name)) => {
                    let path = if args.is_empty() { name } else { out };
                    std::fs::write(&path, &data).map_err(|e| {
                        crate::error::AppError::Protocol(format!("Write-out failed: {e}"))
                    })?;
                    info!(
                        "{}",
                        format!("BROM extracted: {} ({} bytes)", path, data.len()).green()
                    );
                }
                Err(e) => {
                    return Err(crate::error::AppError::Protocol(format!(
                        "BROM extraction failed: {e}"
                    )));
                }
            }
        }
        other => {
            return Err(crate::error::AppError::Protocol(format!(
                "unexpected dump subcommand '{other}' (expected dumppreloader/dumpbrom)"
            )));
        }
    }
    Ok(())
}
