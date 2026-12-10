use crate::color::Colorize;
use crate::da::DAXFlash;
use log::{info, warn};

/// Erase user data (factory reset)
///
/// **erase + format**: first erase the userdata, md_udc and metadata partitions,
/// then flash a minimal f2fs image to userdata (in-house generator, no mke2fs dependency),
/// so the partition stays mountable (some bootloaders do not rebuild the filesystem automatically).
///
/// Notes:
///   - The metadata partition stores dynamic-partition metadata; erasing it clears the super_metadata cache.
///   - The next dynamic-partition read will re-read metadata from the device.
///   - The bootloader rebuilds the metadata partition after reboot.
///   - Order: erase userdata → format userdata (f2fs) → erase md_udc → erase metadata.
pub fn cmd_erase_data(da: &mut DAXFlash) -> Result<(), Box<dyn std::error::Error>> {
    let partitions = ["userdata", "md_udc", "metadata"];

    warn!(
        "{}",
        "═══════════════════════════════════════════════"
            .yellow()
            .bold()
    );
    warn!("{}", "  Factory reset is about to run!".yellow().bold());
    warn!(
        "{}",
        "  Will erase: userdata, md_udc, metadata".yellow().bold()
    );
    warn!(
        "{}",
        "  after metadata is erased, the super_metadata cache will be cleared"
            .yellow()
            .bold()
    );
    warn!(
        "{}",
        "  bootloader will rebuild metadata after reboot"
            .yellow()
            .bold()
    );
    warn!(
        "{}",
        "═══════════════════════════════════════════════"
            .yellow()
            .bold()
    );

    for &part in &partitions {
        info!("{}", crate::i18n::tr("log_erase_start", &[part]));
        da.erase_partition(part)
            .map_err(|e| format!("Failed to erase {}: {}", part, e))?;
        info!("{}", crate::i18n::tr("log_erased", &[part]).green());

        // format: flash a minimal f2fs to userdata after erasing (erase + format belt and braces)
        if part == "userdata" {
            info!("{}", crate::i18n::tr("log_format_start", &[part]));
            let fmt = da
                .find_partition_addr(part)
                .map_err(|e| format!("Failed to find {}: {}", part, e))
                .and_then(|(addr, size)| {
                    crate::fs::format_image_for(part, size)
                        .map(|img| (addr, img))
                        .ok_or_else(|| "Formatting is not supported for this partition".to_string())
                });
            match fmt {
                Ok((addr, img)) => match da.write_flash_data(addr, &img, 1, 8) {
                    Ok(()) => info!("{}", crate::i18n::tr("log_format_done", &[part]).green()),
                    Err(e) => warn!(
                        "Format {} failed (already erased, skipping format): {}",
                        part, e
                    ),
                },
                Err(e) => warn!("Failed to generate {} format image: {}", part, e),
            }
        }
    }

    // After erasing metadata, drop the super_metadata cache and re-read it on demand
    da.super_metadata = None;
    info!(
        "{}",
        "super_metadata cache cleared (will be re-read automatically when needed)".dimmed()
    );

    info!(
        "{}",
        "Factory reset complete! Please reboot the device."
            .green()
            .bold()
    );
    info!("Tip: after reboot, run the reboot command to let the device boot into the system");
    Ok(())
}
