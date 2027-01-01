//! Stage 4: real device connection, command execution and telemetry.

use crate::color::Colorize;
use crate::connection::ConnectionManager;
use crate::usb::UsbContext;
use log::{debug, error, info, warn};

use super::config::Setup;
use super::json_wrap;

/// Connect to a BROM/Preloader device, run the command and record telemetry.
pub fn run(setup: &Setup, json_mode: bool) -> Result<(), Box<dyn std::error::Error>> {
    let Setup {
        cli, app_config, ..
    } = setup;

    let usb_context = UsbContext::new().inspect_err(|e| {
        error!("{}", e);
    })?;

    // COM port pre-handshake + libusb for subsequent communication
    let mut conn_mgr = ConnectionManager::new();

    // Work mode: brom / preloader / auto
    let work_mode = app_config.work_mode;
    debug!("[MAIN] working mode: {:?}", work_mode);

    // === DA session reuse is fully disabled ===
    // MTK device DA sessions do not survive across processes: whether BROM (PID=0x0003) or Preloader (PID=0x2000),
    // process exit resets the device and kills the DA; but the PID stays the same (BROM always 0x0003, Preloader always
    // 0x2000). The old logic used .state(da_loaded) + device_online() comparing only PID strings to decide reuse,
    // inevitably hitting a dead DA session and sending the next command to a device without a DA -> failure/hang.
    // So all modes uniformly go through smart_init re-handshake + DA reload; .state is kept only as cache metadata
    // (gpt_cache / optional_query_failures / preloader_path) and no longer reuses DA session connections.
    // See the smart_init_preloader comment in reconnect.rs and the device_online implementation in session.rs.
    // DA session reuse is fully disabled (see the comment above); all modes use smart_init re-handshake + DA reload.
    let (mut preloader, _mode) = conn_mgr.smart_init(&usb_context, work_mode)?;

    // Restore the preloader path cache from .state (unrelated to DA session reuse; only a default data source when the user specifies none).
    let restored_preloader_path = match crate::connection::SessionState::load() {
        Some(state) => match state.preloader_path {
            Some(ref path) if std::path::Path::new(path).exists() => {
                debug!("[MAIN] restored preloader path from .state: {}", path);
                Some(path.clone())
            }
            Some(ref path) => {
                warn!("[MAIN] preloader path in .state does not exist: {}", path);
                None
            }
            None => None,
        },
        None => None,
    };

    match work_mode {
        crate::system::config::WorkMode::Preloader => {
            info!("{}", crate::i18n::t("connected_preloader").green().bold());
        }
        _ => {
            info!("{}", crate::i18n::t("connected_brom").green().bold());
        }
    }

    // preloader_path determines the subsequent strategy:
    //   - Some(path): use the user-specified file as the EMI data source, skipping dump + bypass
    //   - None: force one preloader dump from the device (overwriting same-named files), then bypass as needed
    //
    // Note: dump + load + bypass + upload_da are all delegated to cmd::handle_command for unified handling,
    // avoiding double execution in main.rs and handle_command (previously it dumped twice).
    let final_preloader_path = app_config.preloader_path.clone().unwrap_or_default();
    if !final_preloader_path.is_empty() {
        debug!(
            "Using the specified preloader file: {}",
            final_preloader_path
        );
    } else {
        debug!("{}", crate::i18n::t("no_preloader_forced_dump").yellow());
    }

    // Pass the user-specified DA file path to preloader (for background-thread pre-parsing and upload_da)
    preloader.da_path = app_config.da_path.clone().unwrap_or_default();

    let mut da = crate::da::DAXFlash::new(&mut preloader);
    da.patch_da = cli.patch_da;
    da.da_x_speed = app_config.da_x_speed;

    // DA session reuse is disabled (see the comment above): upload_da inside handle_command always uses a fresh DA path.

    // preloader path priority: user-specified > restored from .state > dump from device
    let effective_preloader_path = if !final_preloader_path.is_empty() {
        final_preloader_path.clone()
    } else if let Some(ref path) = restored_preloader_path {
        path.clone()
    } else {
        String::new()
    };

    // dump + load + bypass + upload_da are all handled inside handle_command
    let handle_started = std::time::Instant::now();
    let handle_result = json_wrap::capture_result(&setup.cmd, json_mode, || {
        crate::cmd::handle_command(
            &mut da,
            app_config,
            cli.log_level,
            cli.quiet_dump,
            &effective_preloader_path,
            &usb_context,
        )
    });
    let handle_err = handle_result.as_ref().err().map(|e| e.to_string());
    let facts = crate::telemetry::facts::from_da(&da);
    crate::telemetry::record_command_event(
        &setup.cmd,
        "device",
        app_config.expert,
        handle_started.elapsed().as_millis() as u64,
        handle_result.is_ok(),
        handle_err.as_deref(),
        &facts,
    );
    handle_result?;

    Ok(())
}
