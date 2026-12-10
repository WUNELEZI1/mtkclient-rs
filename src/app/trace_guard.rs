//! Ring-log export on normal exit.

/// Phase 3.1: RAII guard that exports the in-process ring log to JSONL on normal main exit (including `?` propagation).
/// The `std::process::exit` path skips Drop, which is expected (those branches are deliberate failure exits).
pub(crate) struct TraceDumpGuard {
    pub(crate) path: Option<std::path::PathBuf>,
}

impl Drop for TraceDumpGuard {
    fn drop(&mut self) {
        let Some(ref path) = self.path else {
            return;
        };
        let jsonl = crate::app::log_ring::to_jsonl();
        match std::fs::write(path, jsonl.as_bytes()) {
            Ok(()) => eprintln!(
                "[trace] ring-log exported: {} ({} entries)",
                path.display(),
                jsonl.lines().count()
            ),
            Err(e) => eprintln!("[trace] ring-log export failed: {}", e),
        }
    }
}
