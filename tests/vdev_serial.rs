//! OS-level integration: the emulated MTK device is reachable through a real
//! serial port opened with the same `serialport` crate the Preloader transport
//! uses (termios baud/raw configuration on the pty slave).
#![cfg(all(feature = "vdev", any(target_os = "linux", target_os = "android")))]

use std::io::{Read, Write};
use std::time::Duration;

#[test]
fn serialport_opens_the_virtual_serial_port() {
    let dev = mtkvdev::VirtualDevice::from_preset("v5-clean").unwrap();
    let serial = mtkvdev::os::serial::VirtualSerial::new(dev).unwrap();
    let mut port = serialport::new(serial.slave.to_string_lossy(), 115200)
        .timeout(Duration::from_millis(1500))
        .open()
        .expect("serialport must open the pty slave");
    for b in [0xA0u8, 0x0A, 0x50, 0x05] {
        port.write_all(&[b]).unwrap();
        let mut echo = [0u8; 1];
        port.read_exact(&mut echo).expect("device echo");
        assert_eq!(echo[0], !b, "BROM handshake echo mismatch");
    }
}
