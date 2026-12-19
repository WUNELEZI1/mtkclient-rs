//! Persistent DA session for the Android JNI front-end.
//!
//! The JNI bridge runs one CLI command per `run_with_args` call inside the same
//! process. Without keeping the DA session alive, every command would try a
//! fresh BROM/Preloader handshake — yet after the first command the device is
//! already sitting in the running DA (USB PID `0x2001`), which cannot answer a
//! BROM handshake. The reference Android tool keeps its XFlash DA session
//! across UI operations; this module does the same for the Rust core:
//!
//! - [`run_new`] takes over the `Preloader`/`DAXFlash` created by the normal
//!   startup flow and, when the command leaves the device in DA mode, stores it
//!   in a process-global slot for the next command.
//! - [`try_run`] reuses that stored session. If no session exists but the
//!   registered device is already a DA VCOM (`0x2001`, e.g. after the app was
//!   restarted while the device stayed in DA), it adopts the running DA through
//!   the registered file descriptor instead of attempting a BROM handshake.
//! - [`partitions_json`] exposes the last parsed GPT table to the UI.
//! - [`clear`] drops the stored session when Kotlin hands over a new fd.

use crate::cmd::{handle_command, is_transport_error};
use crate::da::DAXFlash;
use crate::partition::GptInfo;
use crate::preloader::Preloader;
use crate::system::config::AppConfig;
use crate::usb::UsbContext;
use crate::usb::context::{AndroidUsbDevice, get_android_usb_device};
use log::{error, info, warn};
use std::sync::Mutex;

/// A live DA session. `DAXFlash` borrows the leaked `Preloader` box, so the
/// raw pointer is only used to reclaim the allocation when the session ends.
struct Session {
    da: Option<DAXFlash<'static>>,
    preloader: *mut Preloader,
    generation: u64,
}

// Every command is serialized by the JNI `RUNNING` gate, so the session is
// only ever touched from one thread at a time. `nusb` handles themselves are
// Send; marking the wrapper Send is what lets the slot live in a `Mutex`.
unsafe impl Send for Session {}

impl Session {
    fn da_mut(&mut self) -> &mut DAXFlash<'static> {
        self.da.as_mut().expect("session DA is present until drop")
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Drop DAXFlash first: it holds `&'static mut Preloader`.
        self.da.take();
        // SAFETY: `preloader` was produced by `Box::into_raw` and is reclaimed once here.
        unsafe {
            drop(Box::from_raw(self.preloader));
        }
    }
}

static SESSION: Mutex<Option<Session>> = Mutex::new(None);
static LAST_PARTITIONS_JSON: Mutex<Option<String>> = Mutex::new(None);

fn lock_session() -> std::sync::MutexGuard<'static, Option<Session>> {
    SESSION.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Drop the stored session (does nothing while a command owns it).
pub fn clear() {
    let taken = lock_session().take();
    if let Some(session) = taken {
        info!(
            "[android] DA session cleared (generation {})",
            session.generation
        );
        drop(session);
    }
}

/// Run a freshly-initialized command and keep the DA session when possible.
///
/// Called by `startup.rs` after the normal `smart_init` + `Preloader` setup.
pub fn run_new(
    preloader: Preloader,
    app_config: &AppConfig,
    log_level: u8,
    quiet_dump: bool,
    preloader_file: &str,
    patch_da: bool,
    da_x_speed: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    let preloader_ptr = Box::into_raw(Box::new(preloader));
    // SAFETY: the box lives inside `Session` until it is stored or dropped,
    // including when a panic unwinds out of `handle_command`.
    let preloader_ref: &'static mut Preloader = unsafe { &mut *preloader_ptr };
    let mut da = DAXFlash::new(preloader_ref);
    da.patch_da = patch_da;
    da.da_x_speed = da_x_speed;
    let mut session = Session {
        da: Some(da),
        preloader: preloader_ptr,
        generation: 0,
    };

    let context = match UsbContext::new() {
        Ok(ctx) => ctx,
        Err(e) => return Err(e.into()),
    };
    let result = {
        let da = session.da_mut();
        handle_command(da, app_config, log_level, quiet_dump, preloader_file, &context)
    };

    let cmd = app_config.command.as_deref().unwrap_or("");
    // `daext` means the DA extensions acknowledged; `da2_data` is filled as
    // soon as DA2 was uploaded. Either proves the device is running our DA
    // (the early `dumppreloader` BROM branch returns before any DA upload).
    let da_loaded = session
        .da
        .as_ref()
        .is_some_and(|da| da.daext || !da.da2_data.is_empty());
    let keep = keep_session(cmd, &app_config.cmd_args, &result) && da_loaded;

    if keep && let Some(current) = get_android_usb_device() {
        // The device may have re-enumerated during DA1 -> DA2; the transport
        // already reopened on the newest registered fd, so track that generation.
        if let Some(da) = session.da.as_mut() {
            da.daext = true;
            da.preloader.is_preloader_mode = true;
            refresh_partitions_cache(da);
        }
        session.generation = current.generation;
        info!(
            "[android] DA session kept for reuse (generation {}, PID 0x{:04X})",
            current.generation, current.pid
        );
        store_session(session);
    } else {
        info!(
            "[android] DA session released after '{}' (da_loaded={}, keep={})",
            cmd, da_loaded, keep
        );
        drop(session);
    }

    result
}

/// Reuse the stored DA session, or adopt an already-running DA VCOM.
///
/// Returns `None` when no reusable/adoptable DA exists, telling the caller to
/// run the normal BROM/Preloader handshake path.
pub fn try_run(
    app_config: &AppConfig,
    log_level: u8,
    quiet_dump: bool,
) -> Option<Result<(), Box<dyn std::error::Error>>> {
    let dev = get_android_usb_device()?;
    let cmd = app_config.command.as_deref().unwrap_or("");
    if cmd.is_empty() {
        return None;
    }

    let mut session = {
        let mut slot = lock_session();
        match slot.take() {
            Some(session) if session.generation == dev.generation => Some(session),
            Some(stale) => {
                warn!(
                    "[android] USB hand-off changed (session gen {} -> {}); dropping stale DA session",
                    stale.generation, dev.generation
                );
                drop(stale);
                None
            }
            None => None,
        }
    };

    if session.is_none() {
        if dev.pid != 0x2001 {
            return None;
        }
        match adopt_running_da(dev) {
            Ok(adopted) => {
                info!(
                    "[android] adopted running DA on PID 0x2001 (generation {})",
                    dev.generation
                );
                session = Some(adopted);
            }
            Err(e) => {
                error!("[android] cannot adopt running DA: {}", e);
                return Some(Err(format!(
                    "设备当前处于 DA VCOM（PID 0x2001），接管会话失败：{}。请长按电源键关机后重新插入数据线。",
                    e
                )
                .into()));
            }
        }
    }

    let mut session = session.expect("session was reused or adopted");
    let context = match UsbContext::new() {
        Ok(ctx) => ctx,
        Err(e) => return Some(Err(e.into())),
    };
    // Pass an empty preloader path: the DA is already running, EMI must not be
    // re-parsed/re-sent, and `is_preloader_mode` makes handle_command skip it.
    let result = {
        let da = session.da_mut();
        handle_command(da, app_config, log_level, quiet_dump, "", &context)
    };

    let keep = keep_session(cmd, &app_config.cmd_args, &result);
    if keep && let Some(current) = get_android_usb_device() {
        session.generation = current.generation;
        if let Some(da) = session.da.as_ref() {
            refresh_partitions_cache(da);
        }
        info!(
            "[android] DA session ready for the next command (generation {})",
            session.generation
        );
        store_session(session);
    } else {
        info!("[android] DA session closed after '{}'", cmd);
        drop(session);
    }

    Some(result)
}

/// Open the registered fd as a running DA (`PID 0x2001`) and wrap it in an
/// XFlash session marked `daext = true`.
fn adopt_running_da(dev: AndroidUsbDevice) -> Result<Session, String> {
    let context = UsbContext::new()?;
    let usb_device = crate::usb::UsbDevice::from_android_fd(&context, dev.fd, dev.vid, dev.pid)?;
    let mut preloader = Preloader::new(Box::new(usb_device));
    preloader.is_preloader_mode = true;
    // Clear any residual IN data left by the previous command/process.
    preloader.device.drain_pipes();

    let preloader_ptr = Box::into_raw(Box::new(preloader));
    // SAFETY: the box stays alive until the Session is dropped.
    let preloader_ref: &'static mut Preloader = unsafe { &mut *preloader_ptr };
    let mut da = DAXFlash::new(preloader_ref);
    da.daext = true;
    Ok(Session {
        da: Some(da),
        preloader: preloader_ptr,
        generation: dev.generation,
    })
}

fn store_session(session: Session) {
    let old = {
        let mut slot = lock_session();
        slot.replace(session)
    };
    drop(old);
}

/// Decide whether the DA session is still usable after `cmd`.
fn keep_session(
    cmd: &str,
    args: &[String],
    result: &Result<(), Box<dyn std::error::Error>>,
) -> bool {
    match result {
        Ok(()) => !command_ends_session(cmd, args),
        Err(e) => {
            let transport = is_transport_error(&**e);
            let cancelled = crate::cancel::requested() || crate::cancel::force_requested();
            !transport && !cancelled
        }
    }
}

/// Commands that reboot or reset the target leave no DA to reuse.
fn command_ends_session(cmd: &str, args: &[String]) -> bool {
    match cmd {
        "reboot" | "adb" | "unlock" => true,
        // seccfg/oem writes may trigger a reset on some vendors; drop to re-sync.
        "zyb" => matches!(
            args.first().map(|s| s.as_str()),
            Some("oem") | Some("seccfg")
        ),
        _ => false,
    }
}

fn refresh_partitions_cache(da: &DAXFlash<'_>) {
    if let Some(data) = da.last_gpt_data.as_ref()
        && let Some(json) = gpt_json(data)
    {
        if let Ok(mut slot) = LAST_PARTITIONS_JSON.lock() {
            *slot = Some(json);
        }
    }
}

/// JSON array of GPT partitions for the UI: `[{"index","name","start","size"}]`.
///
/// Reads the live session first, then the last cached result, then the GPT
/// cache file left by an earlier command/process.
pub fn partitions_json() -> String {
    {
        let slot = lock_session();
        if let Some(session) = slot.as_ref()
            && let Some(da) = session.da.as_ref()
            && let Some(data) = da.last_gpt_data.as_ref()
            && let Some(json) = gpt_json(data)
        {
            if let Ok(mut cache) = LAST_PARTITIONS_JSON.lock() {
                *cache = Some(json.clone());
            }
            return json;
        }
    }

    if let Some(json) = LAST_PARTITIONS_JSON
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
    {
        return json;
    }

    if let Some(path) = crate::connection::session::get_gpt_cache_path()
        && let Ok(data) = std::fs::read(&path)
        && let Some(json) = gpt_json(&data)
    {
        if let Ok(mut cache) = LAST_PARTITIONS_JSON.lock() {
            *cache = Some(json.clone());
        }
        return json;
    }

    "[]".to_string()
}

fn gpt_json(data: &[u8]) -> Option<String> {
    let info = GptInfo::parse(data).ok()?;
    let parts = info.partitions();
    let mut out = String::with_capacity(parts.len() * 64 + 2);
    out.push('[');
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"index\":");
        out.push_str(&(i + 1).to_string());
        out.push_str(",\"name\":\"");
        json_escape_into(&mut out, &part.name);
        out.push_str("\",\"start\":");
        out.push_str(&part.start_addr.to_string());
        out.push_str(",\"size\":");
        out.push_str(&part.size.to_string());
        out.push('}');
    }
    out.push(']');
    Some(out)
}

fn json_escape_into(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpt_json_escapes_names_and_reports_indexes() {
        assert_eq!(json_escape_into_for_test("a\"b\\c"), "a\\\"b\\\\c");
    }

    fn json_escape_into_for_test(text: &str) -> String {
        let mut out = String::new();
        json_escape_into(&mut out, text);
        out
    }

    #[test]
    fn keep_session_drops_on_reboot_and_keeps_on_business_error() {
        let err: Result<(), Box<dyn std::error::Error>> =
            Err(std::io::Error::new(std::io::ErrorKind::Other, "partition not found").into());
        assert!(keep_session("r", &[], &err));
        assert!(!keep_session("reboot", &[], &Ok(())));
        assert!(!keep_session("adb", &[], &Ok(())));
        assert!(!keep_session(
            "zyb",
            &["seccfg".to_string()],
            &Ok(())
        ));
        assert!(keep_session("printgpt", &[], &Ok(())));
    }
}
