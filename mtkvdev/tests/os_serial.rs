//! OS-level check: the emulated device is reachable through a real POSIX tty.
#![cfg(all(feature = "serial", any(target_os = "linux", target_os = "android")))]

use std::io::{Read, Write};
use std::time::Duration;

#[test]
fn virtual_serial_pty_answers_brom_handshake() {
    let dev = mtkvdev::VirtualDevice::from_preset("v5-clean").unwrap();
    let serial = mtkvdev::os::serial::VirtualSerial::new(dev).unwrap();
    let path = serial.slave.clone();
    assert!(path.exists(), "slave tty missing: {}", path.display());

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open pty slave");
        f.write_all(&[0xA0]).expect("write handshake byte");
        let mut b = [0u8; 1];
        f.read_exact(&mut b).expect("read reply");
        let _ = tx.send(b[0]);
    });
    let reply = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("device did not answer on pty");
    assert_eq!(reply, !0xA0);
}
