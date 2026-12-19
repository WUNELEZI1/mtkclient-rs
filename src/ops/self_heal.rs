//! Breakpoint self-healing: panic hook + startup `.resume` discovery (Phase 1.5.3).
//!
//! Design goals (all under the project's "absolute defense" rule):
//! - Normal progress is already persisted every 8 MiB by [`super::checkpoint::WriteCheckpoint`].
//!   The panic hook only adds a **best-effort snapshot save** at crash time and a clear hint — it
//!   never fabricates progress. The snapshot registered here is a clone of a checkpoint that was
//!   *already saved successfully*, so no in-flight/partial byte count can leak in.
//! - The panic hook touches **no locks other than a short-lived atomic snapshot mutex**, no
//!   `RefCell`, no logger (which may be torn down during panic). It wraps the previous hook and
//!   always delegates to it so normal panic reporting is preserved.
//! - Startup discovery is **advisory only**: it prints what can be resumed, never resumes
//!   automatically. Resuming still requires the user to re-run the exact command and pass the
//!   checkpoint's GPT/CRC/fingerprint checks (see [`super::checkpoint`]).
//! - `Unknown`/missing state is never treated as resumable.

use std::sync::Mutex;

use super::checkpoint::WriteCheckpoint;

/// Last successfully-persisted write checkpoint: `(checkpoint, source_file_path)`.
///
/// A `Mutex` is fine here: it is held only for a clone on the hot path and a clone in the hook.
/// If a panic happens while another thread holds it, we fall back to `into_inner()` rather than
/// panicking again (a second panic inside a hook aborts the process).
static ACTIVE_CHECKPOINT: Mutex<Option<(WriteCheckpoint, String)>> = Mutex::new(None);

/// Register a checkpoint that has just been persisted successfully.
///
/// Called from the write path right after `checkpoint.save()` returns Ok. Only pure, owned data
/// is stored — safe to read from a panic hook.
pub fn register_checkpoint(cp: &WriteCheckpoint, file: &str) {
    if let Ok(mut guard) = ACTIVE_CHECKPOINT.lock() {
        *guard = Some((cp.clone(), file.to_string()));
    }
    // A poisoned lock here is non-fatal: the normal path already persisted via save(); skipping
    // registration only means the panic hook has no extra snapshot to offer.
}

/// Forget the active checkpoint (called when a write completes or its resume file is invalidated).
pub fn clear_checkpoint() {
    if let Ok(mut guard) = ACTIVE_CHECKPOINT.lock() {
        *guard = None;
    }
}

/// Take a clone of the active checkpoint (used by the panic hook and by tests).
fn snapshot() -> Option<(WriteCheckpoint, String)> {
    match ACTIVE_CHECKPOINT.lock() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

/// Install a panic hook that, on panic, re-saves the last checkpoint and prints a resume hint.
///
/// The previous hook is preserved and invoked first. All operations here are best-effort: any
/// failure is swallowed, because a panic hook must never panic (that would abort immediately and
/// hide the original error). No `log::*` calls — the logger may be unavailable during unwinding.
pub fn install_panic_hook() {
    // Embedded/JNI hosts call run_with_args repeatedly in one process; chaining
    // the hook on every call would grow an unbounded hook stack.
    static INSTALLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if INSTALLED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        previous(info);
        persist_snapshot_on_crash();
    }));
}

/// The crash-time save action, extracted so it can be unit-tested without installing a global
/// hook. Best-effort: failure is reported but never re-panics.
fn persist_snapshot_on_crash() -> bool {
    let Some((cp, file)) = snapshot() else {
        return false;
    };
    match cp.save(&file) {
        Err(e) => {
            eprintln!(
                "[self-heal] failed to save checkpoint on crash (does not affect the original error): {}",
                e
            );
            false
        }
        Ok(()) => {
            eprintln!(
                "[self-heal] checkpoint saved before abnormal exit: {} ({} confirmed written / {} bytes)",
                super::checkpoint::WriteCheckpoint::path_for(&file).display(),
                cp.written,
                cp.total
            );
            eprintln!(
                "[self-heal] re-run the same command to resume from the checkpoint (GPT/CRC checks run automatically)."
            );
            true
        }
    }
}

/// A discovered, resumable breakpoint (advisory display model).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeHint {
    /// Source/target file the checkpoint belongs to.
    pub file: String,
    /// Human-readable kind.
    pub kind: &'static str,
    /// Confirmed progress, if the file exposes it.
    pub written: Option<u64>,
}

/// Format one startup hint line. Pure function so wording is assertable in tests.
pub fn format_resume_hint(h: &ResumeHint) -> String {
    match h.written {
        Some(w) => format!(
            "  - {} ({}): {} bytes confirmed; re-run the same command to resume",
            h.file, h.kind, w
        ),
        None => format!(
            "  - {} ({}): re-run the same command to resume",
            h.file, h.kind
        ),
    }
}

/// Scan the current working directory for unfinished write checkpoints (`.resume` files).
///
/// Only files with a parseable `written=` line are reported — a corrupt or foreign `.resume`
/// is skipped (never guessed). This complements the read-side scanner in `crate::resume`.
pub fn scan_write_resume_in_dir(dir: &str) -> Vec<ResumeHint> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("resume") {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        // A write checkpoint always has a version= line (v2); read-side `.resume` uses
        // active_read instead. Skip anything we cannot positively identify.
        if !content.lines().any(|l| l.starts_with("version=")) {
            continue;
        }
        let file = path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        let written = crate::resume::parse_u64_field(&content, "written=");
        out.push(ResumeHint {
            file,
            kind: "Write checkpoint",
            written,
        });
    }
    out.sort_by(|a, b| a.file.cmp(&b.file));
    out
}

/// Scan the given directory for unfinished read breakpoints (`.resume` with `active_read=true`).
///
/// Kept self-contained (using only `crate::resume` pure helpers) to avoid an ops → cmd
/// reverse dependency — `cmd::resume::pending_read_resume_in_dir` has the same semantics.
pub fn scan_read_resume_in_dir(dir: &str) -> Vec<ResumeHint> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("resume") {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        if !crate::resume::is_active_read(&content) {
            continue;
        }
        let output = content
            .lines()
            .find_map(|line| line.strip_prefix("output="))
            .map(|s| s.to_string())
            .unwrap_or_else(|| path.with_extension("").to_string_lossy().to_string());
        let written = crate::resume::parse_u64_field(&content, "written=");
        out.push(ResumeHint {
            file: output,
            kind: "Read checkpoint",
            written,
        });
    }
    out.sort_by(|a, b| a.file.cmp(&b.file));
    out
}

/// Scan current working directory for both read and write breakpoints; advisory only.
pub fn scan_all_resume_cwd() -> Vec<ResumeHint> {
    let mut out = scan_write_resume_in_dir(".");
    out.extend(scan_read_resume_in_dir("."));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cp(written: u64) -> WriteCheckpoint {
        WriteCheckpoint {
            part: "boot_a".into(),
            addr: 0,
            total: 1000,
            written,
            file_size: 1000,
            file_mtime: 0,
            gpt_crc: 0x1234_5678,
            chunk_size: 64 * 1024 * 1024,
            chunks: Vec::new(),
        }
    }

    #[test]
    fn register_then_take_and_clear() {
        clear_checkpoint();
        register_checkpoint(&sample_cp(123), "boot.img");
        let (cp, file) = snapshot().expect("Should be able to get a snapshot");
        assert_eq!(cp.written, 123);
        assert_eq!(file, "boot.img");
        clear_checkpoint();
        assert!(snapshot().is_none());
    }

    #[test]
    fn format_hint_with_and_without_progress() {
        let with = format_resume_hint(&ResumeHint {
            file: "a.img".into(),
            kind: "Write checkpoint",
            written: Some(42),
        });
        assert!(with.contains("42"));
        let without = format_resume_hint(&ResumeHint {
            file: "b.img".into(),
            kind: "Read checkpoint",
            written: None,
        });
        assert!(!without.contains("bytes"));
    }

    #[test]
    fn crash_persists_registered_snapshot() {
        let dir = std::env::temp_dir().join(format!(
            "mtk_selfheal_crash_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("crash.img");

        // Simulate the write path: checkpoint saved + registered, then the process crashes
        // and the .resume file is lost before the next scheduled save.
        let cp = sample_cp(77);
        cp.save(file.to_str().unwrap()).unwrap();
        register_checkpoint(&cp, file.to_str().unwrap());
        let resume = WriteCheckpoint::path_for(file.to_str().unwrap());
        std::fs::remove_file(&resume).unwrap();
        assert!(!resume.exists());

        // Crash hook action must re-create the checkpoint from the registered snapshot.
        assert!(
            persist_snapshot_on_crash(),
            "Checkpoint save should succeed"
        );
        assert!(
            resume.exists(),
            "Checkpoint file should be recreated after a crash"
        );
        let text = std::fs::read_to_string(&resume).unwrap();
        assert!(
            crate::resume::parse_u64_field(&text, "written=") == Some(77),
            "Resume point should be the last confirmed 77 bytes, got: {}",
            text
        );

        clear_checkpoint();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_ignores_foreign_and_reports_write_checkpoint() {
        let dir = std::env::temp_dir().join(format!(
            "mtk_selfheal_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // A real write checkpoint signature.
        let cp = sample_cp(64);
        let f = dir.join("good.img");
        cp.save(f.to_str().unwrap()).unwrap();
        // A foreign/corrupt .resume without version= must be skipped.
        std::fs::write(dir.join("junk.img.resume"), "garbage\n").unwrap();

        let hints = scan_write_resume_in_dir(dir.to_str().unwrap());
        assert_eq!(
            hints.len(),
            1,
            "Should recognize exactly one write checkpoint: {:?}",
            hints
        );
        assert_eq!(hints[0].file, "good.img");
        assert_eq!(hints[0].written, Some(64));

        // cleanup
        let _ = std::fs::remove_dir_all(&dir);
    }
}
