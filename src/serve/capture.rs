//! Scoped stdout capture for in-process command execution (serve mode).
//!
//! Redirects fd 1 to a temporary file while a closure runs, then restores the
//! original stdout and returns everything written through `println!`/`print!`.
//! Single-threaded use only (serve executes one request at a time).

#[cfg(any(unix, windows))]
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

/// Windows implementation: swap `STD_OUTPUT_HANDLE` with a temporary file
/// handle via `SetStdHandle`; Rust std fetches the handle on every write, so
/// `println!` output from in-process commands is captured and stdout is
/// restored afterwards.
#[cfg(windows)]
pub fn with_stdout_capture<R>(f: impl FnOnce() -> R) -> (R, String) {
    use std::os::windows::ffi::OsStrExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);

    type Handle = *mut std::ffi::c_void;
    const STD_OUTPUT_HANDLE: i32 = -11;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;
    const CREATE_ALWAYS: u32 = 2;
    const FILE_ATTRIBUTE_TEMPORARY: u32 = 0x100;

    unsafe extern "system" {
        fn GetStdHandle(id: i32) -> Handle;
        fn SetStdHandle(id: i32, handle: Handle) -> i32;
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut std::ffi::c_void,
            creation: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
    }

    let _ = std::io::stdout().flush();
    let path = std::env::temp_dir().join(format!(
        "mtk_serve_cap_{}_{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let file = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null_mut(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_TEMPORARY,
            std::ptr::null_mut(),
        )
    };
    if file == INVALID_HANDLE_VALUE || file.is_null() {
        return (f(), String::new());
    }
    let saved = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    unsafe {
        SetStdHandle(STD_OUTPUT_HANDLE, file);
    }
    let result = f();
    let _ = std::io::stdout().flush();
    unsafe {
        SetStdHandle(STD_OUTPUT_HANDLE, saved);
        CloseHandle(file);
    }
    let captured = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::remove_file(&path);
    (result, captured)
}

/// Non-Unix, non-Windows fallback: run without redirecting.
#[cfg(not(any(unix, windows)))]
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
