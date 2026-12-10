//! Unit tests for the cmd module

use super::*;
use crate::error::AppError;

#[test]
fn transport_error_detection() {
    // A real transport-layer failure → session reset required
    assert!(
        is_transport_error(&AppError::Usb("device disconnected".into())),
        "AppError::Usb must be classified as a transport error"
    );
    assert!(
        is_transport_error(&AppError::Protocol("read data: read err: timeout".into())),
        "A USB read timeout (including read err/timeout) must be classified as a transport error"
    );
    assert!(
        is_transport_error(&AppError::Protocol("Write timeout".into())),
        "A write timeout (including timeout) must be classified as a transport error"
    );

    // Business/command/argument/file/parse/security errors → no session reset
    assert!(
        !is_transport_error(&AppError::Protocol(
            "Usage: mtkclient slot show|a|b (unknown slot operation: shwo)".into()
        )),
        "A misspelled command must not reset the session"
    );
    assert!(
        !is_transport_error(&AppError::Parse("GPT parse failed: ...".into())),
        "A parse error must not reset the session"
    );
    assert!(
        !is_transport_error(&AppError::Security("Security error: ...".into())),
        "A security error must not reset the session"
    );
    assert!(
        !is_transport_error(&AppError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "os error 2"
        ))),
        "File-not-found (os error 2) must not reset the session"
    );
    assert!(
        !is_transport_error(&AppError::Protocol(
            "super partition not found in GPT".into()
        )),
        "A missing partition must not reset the session"
    );
}

#[test]
fn active_read_resume_detects_sidecar_file() {
    let output = std::env::temp_dir().join(format!("cmd_active_resume_{}.img", std::process::id()));
    let output = output.to_string_lossy().to_string();

    // written=4096, file=4096 → exact match, should be detected
    std::fs::write(
        format!("{}.resume", output),
        "active_read=true\nwritten=4096\n",
    )
    .unwrap();
    std::fs::write(&output, vec![0u8; 4096]).unwrap();
    assert!(active_read_resume_exists(&[
        "boot_b".to_string(),
        output.clone()
    ]));

    // written=8192, file=4096 → BufWriter not fully flushed, should be detected (relaxed check)
    std::fs::write(
        format!("{}.resume", output),
        "active_read=true\nwritten=8192\n",
    )
    .unwrap();
    assert!(active_read_resume_exists(&[
        "boot_b".to_string(),
        output.clone()
    ]));

    // written=200MB, file=0 → gap 200MB > 128MB tolerance, should not be detected
    std::fs::write(
        format!("{}.resume", output),
        format!("active_read=true\nwritten={}\n", 200 * 1024 * 1024),
    )
    .unwrap();
    std::fs::write(&output, vec![0u8; 0]).unwrap();
    assert!(!active_read_resume_exists(&[
        "boot_b".to_string(),
        output.clone()
    ]));

    let _ = std::fs::remove_file(&output);
    let _ = std::fs::remove_file(format!("{}.resume", output));
}

#[test]
fn pending_read_resume_in_dir_detects_active_only() {
    let dir = std::env::temp_dir().join(format!("pending_read_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);

    // 1) active_read=true → should be detected
    let out1 = dir.join("super.img");
    std::fs::write(
        dir.join("super.img.resume"),
        "output=super.img\nsize=10737418240\nwritten=11403264\nactive_read=true\n",
    )
    .unwrap();

    // 2) active_read=false (read failed) → should not be detected
    let out2 = dir.join("expdb.img");
    std::fs::write(
        dir.join("expdb.img.resume"),
        "output=expdb.img\nsize=10485760\nwritten=4096\nactive_read=false\n",
    )
    .unwrap();

    // 3) non-resume file → ignored
    std::fs::write(dir.join("note.txt"), "hello").unwrap();

    let pending = pending_read_resume_in_dir(dir.to_str().unwrap());
    assert_eq!(
        pending.len(),
        1,
        "Should only detect tasks with active_read=true"
    );
    assert_eq!(pending[0].output, "super.img");
    assert_eq!(pending[0].size, 10737418240);
    assert_eq!(pending[0].written, 11403264);

    let _ = std::fs::remove_file(out1);
    let _ = std::fs::remove_file(dir.join("super.img.resume"));
    let _ = std::fs::remove_file(out2);
    let _ = std::fs::remove_file(dir.join("expdb.img.resume"));
    let _ = std::fs::remove_file(dir.join("note.txt"));
    let _ = std::fs::remove_dir(&dir);
}

#[test]
fn is_transport_error_precise_by_variant() {
    use crate::error::AppError;
    use std::io;

    // 1) Usb variant: exact match, must reset the session
    assert!(is_transport_error(&AppError::Usb(
        "Device disconnected".into()
    )));

    // 2) Parse/Security: must not reset even if the message contains transport keywords (regression: older versions misjudged by keyword)
    assert!(!is_transport_error(&AppError::Parse(
        "Read timeout: partition table verification failed".into()
    )));
    assert!(!is_transport_error(&AppError::Security(
        "Unlock timeout".into()
    )));

    // 3) Protocol/Io: still fall back to keyword matching (timeout/endpoint etc., case-insensitive)
    assert!(is_transport_error(&AppError::Protocol(
        "DA endpoint error: timeout".into()
    )));
    let io_err = AppError::Io(io::Error::new(io::ErrorKind::NotFound, "device not found"));
    assert!(is_transport_error(&io_err));

    // 4) Ordinary Protocol business error (no transport keywords) → no reset
    assert!(!is_transport_error(&AppError::Protocol(
        "Unknown command: foo".into()
    )));
}
