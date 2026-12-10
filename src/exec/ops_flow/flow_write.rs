use super::*;

#[test]
fn write_needs_confirmation_for_critical_partition() {
    let dir = tmpdir("confirm");
    let img = dir.join("boot.img");
    std::fs::write(&img, vec![0x5Au8; 4096]).unwrap();
    let mut s = sim("v5-clean");
    // Default (non-interactive, no --yes): must reject
    let err = Executor::new(Mode::Auto)
        .execute(
            &WriteOp {
                part: "boot_a".into(),
                file: img.to_str().unwrap().into(),
                verify: false,
            },
            &mut s,
            false,
            0,
        )
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("needs confirmation"), "actual: {}", msg);
    assert!(
        msg.contains("--yes"),
        "The hint should give a solution: {}",
        msg
    );
}

#[test]
fn write_rejects_image_larger_than_partition() {
    let dir = tmpdir("toobig");
    let img = dir.join("huge.img");
    // vbmeta_a is only 0x8000; writing 1MB must be rejected
    std::fs::write(&img, vec![0u8; 1024 * 1024]).unwrap();
    let mut s = sim("v5-clean");
    let err = exec_yes()
        .execute(
            &WriteOp {
                part: "vbmeta_a".into(),
                file: img.to_str().unwrap().into(),
                verify: false,
            },
            &mut s,
            false,
            0,
        )
        .unwrap_err()
        .to_string();
    assert!(err.contains("refusing to write"), "actual: {}", err);
}

/// Phase 1.2: when the checkpoint prefix CRC does not match the device's actual content, it must **abort with an error**,
/// never continuing to write after bad data ("absolute defense").
#[test]
fn resume_rejects_corrupted_prefix() {
    use crate::ops::checkpoint::WriteCheckpoint;
    let dir = tmpdir("resume-bad");
    let img = dir.join("big.img");
    let payload: Vec<u8> = (0..(20 * 1024 * 1024)).map(|i| (i % 253) as u8).collect();
    std::fs::write(&img, &payload).unwrap();
    let file = img.to_str().unwrap().to_string();

    let mut s = sim("flaky-write");
    let _ = exec_yes()
        .execute(
            &WriteOp {
                part: "boot_b".into(),
                file: file.clone(),
                verify: false,
            },
            &mut s,
            false,
            0,
        )
        .unwrap_err();
    assert!(
        WriteCheckpoint::exists(&file),
        "A .resume file should be written"
    );

    // After reconnect, tamper with the already-written prefix (simulating "flashed by someone else / switched machines in between")
    s.replug();
    s.load_da().unwrap();
    s.open_storage().unwrap();
    let span = s.find_partition("boot_b").unwrap();
    s.write_flash(span.addr, &[0xFFu8; 512]).unwrap();

    let err = exec_yes()
        .execute(
            &WriteOp {
                part: "boot_b".into(),
                file: file.clone(),
                verify: true,
            },
            &mut s,
            false,
            0,
        )
        .unwrap_err()
        .to_string();
    assert!(err.contains("Checkpoint data corrupt"), "actual: {}", err);
    assert!(
        WriteCheckpoint::exists(&file),
        "The checkpoint must be kept; the user decides whether to delete and rewrite (never silently discard it)"
    );
    WriteCheckpoint::clear(&file);
}

#[test]
fn flaky_write_resumes_from_checkpoint_after_replug() {
    let dir = tmpdir("resume");
    let img = dir.join("big.img");
    // 20 MiB: exceeds flaky-write's 10 MiB checkpoint
    let payload: Vec<u8> = (0..(20 * 1024 * 1024)).map(|i| (i % 253) as u8).collect();
    std::fs::write(&img, &payload).unwrap();

    let mut s = sim("flaky-write");
    let first = exec_yes().execute(
        &WriteOp {
            part: "boot_b".into(),
            file: img.to_str().unwrap().into(),
            verify: false,
        },
        &mut s,
        false,
        0,
    );
    let err = first.unwrap_err().to_string();
    assert!(
        err.contains("Checkpoint") || err.contains("Disconnect"),
        "Should report checkpoint/disconnect: {}",
        err
    );
    // checkpoint has been persisted
    assert!(
        crate::ops::checkpoint::WriteCheckpoint::exists(img.to_str().unwrap()),
        "A .resume file should be written"
    );

    // Simulate unplug/replug reconnect: flash content is retained, fault cleared
    s.replug();

    let second = exec_yes()
        .execute(
            &WriteOp {
                part: "boot_b".into(),
                file: img.to_str().unwrap().into(),
                verify: true,
            },
            &mut s,
            false,
            0,
        )
        .unwrap();
    let resumed: u64 = second
        .outcome
        .facts
        .iter()
        .find(|(k, _)| k == "resumed_from")
        .map(|(_, v)| v.parse().unwrap())
        .unwrap();
    assert!(
        resumed > 0,
        "The second run must resume from the checkpoint, not write from the start"
    );

    // Device content exactly matches the source file (including the 10MB written the first time)
    let span = s.find_partition("boot_b").unwrap();
    let got = s.read_flash(span.addr, payload.len() as u64).unwrap();
    assert_eq!(
        got, payload,
        "After resume, content must match the source file"
    );
    // checkpoint deleted after success
    assert!(!crate::ops::checkpoint::WriteCheckpoint::exists(
        img.to_str().unwrap()
    ));
}
