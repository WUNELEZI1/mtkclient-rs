//! Scoped stdout capture for in-process command execution (serve mode).
//!
//! Redirects fd 1 to a temporary file while a closure runs, then restores the
//! original stdout and returns everything written through `println!`/`print!`.
//! Single-threaded use only (serve executes one request at a time).

#[cfg(unix)]
use std::io::Write;

/// Run `f` while capturing process stdout; returns `(result, captured_text)`.
#[cfg(unix)]
pub fn with_stdout_capture<R>(f: impl FnOnce() -> R) -> (R, String) {
    use std::os::unix::io::AsRawFd;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);

    unsafe extern "C" {
        fn dup(fd: i32) -> i32;
        fn dup2(old: i32, new: i32) -> i32;
        fn close(fd: i32) -> i32;
    }

    let _ = std::io::stdout().flush();
    let path = std::env::temp_dir().join(format!(
        "mtk_serve_cap_{}_{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let Ok(file) = std::fs::File::create(&path) else {
        // Cannot create the capture file: degrade to running without capture.
        return (f(), String::new());
    };
    let saved = unsafe { dup(1) };
    if saved < 0 {
        drop(file);
        let _ = std::fs::remove_file(&path);
        return (f(), String::new());
    }
    unsafe {
        dup2(file.as_raw_fd(), 1);
    }
    drop(file);
    let result = f();
    let _ = std::io::stdout().flush();
    unsafe {
        dup2(saved, 1);
        close(saved);
    }
    let captured = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::remove_file(&path);
    (result, captured)
}

/// Non-Unix fallback: run without redirecting (device serve is Linux-first;
/// Windows uses the isolated child-process runner instead).
#[cfg(not(unix))]
pub fn with_stdout_capture<R>(f: impl FnOnce() -> R) -> (R, String) {
    (f(), String::new())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn captures_println_output_and_restores_stdout() {
        // Write directly to the process stdout handle (libtest captures the
        // `println!` macro itself, so the raw handle is the right probe here).
        let (value, text) = with_stdout_capture(|| {
            let mut out = std::io::stdout();
            let _ = out.write_all(b"captured-line\n");
            let _ = out.flush();
            42
        });
        assert_eq!(value, 42);
        assert_eq!(text.trim(), "captured-line");
        // Subsequent capture works too (stdout restored correctly).
        let (_, second) = with_stdout_capture(|| {
            let mut out = std::io::stdout();
            let _ = out.write_all(b"again\n");
            let _ = out.flush();
        });
        assert!(second.contains("again"), "{second}");
    }
}
