//! End-to-end TCP relay transfer using the binary's `remote serve/send`.
#![cfg(feature = "vdev")]

use std::net::TcpListener;
use std::process::Command;
use std::time::Duration;

#[test]
fn remote_send_and_serve_transfer_exact_file() {
    let bin = env!("CARGO_BIN_EXE_mtkclient-rs");
    let dir = std::env::temp_dir().join(format!("mtk_remote_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("src.bin");
    let out = dir.join("out.bin");
    let data: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&src, &data).unwrap();
    // Reserve a free port before spawning the receiver.
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let addr = format!("127.0.0.1:{port}");
    let server = Command::new(bin)
        .args([
            "--json",
            "remote",
            "serve",
            "--listen",
            &addr,
            "--out",
            out.to_str().unwrap(),
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(250));
    let client = Command::new(bin)
        .args([
            "--json",
            "remote",
            "send",
            "--peer",
            &addr,
            "--file",
            src.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let srv_out = server.wait_with_output().unwrap();
    assert!(
        client.status.success(),
        "send: {}",
        String::from_utf8_lossy(&client.stderr)
    );
    assert!(
        srv_out.status.success(),
        "serve: {}",
        String::from_utf8_lossy(&srv_out.stderr)
    );
    assert_eq!(std::fs::read(&out).unwrap(), data);
    let _ = std::fs::remove_dir_all(&dir);
}
