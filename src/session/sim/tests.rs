use super::*;
use crate::session::Session;
use crate::transport::vdev::VirtualDevice;

fn da_bytes() -> Vec<u8> {
    let mut v = vec![0xAAu8; 256];
    v[0..8].copy_from_slice(b"MTK_DA_v");
    v
}

#[test]
fn clean_device_enables_da_extensions() {
    let dev = VirtualDevice::from_preset("v5-clean").unwrap();
    let mut s = SimSession::new(dev).with_da(da_bytes());
    s.load_da().unwrap();
    assert!(s.daext(), "A clean device should enable DA extensions");
    let r = s.boot_to_result().expect("boot_to should be recorded");
    assert_eq!(r.status1, 0);
}

#[test]
fn boot_to_status1_error_disables_da_extensions() {
    // Reproduce the user's device: boot to status1 error -> extension not enabled (MT6768, no SLA/DAA, eMMC)
    let dev = VirtualDevice::from_preset("v5-daext-reject").unwrap();
    let mut s = SimSession::new(dev).with_da(da_bytes());
    s.load_da().unwrap();
    assert!(
        !s.daext(),
        "DA extensions should not be enabled when status1 reports an error"
    );
    let r = s.boot_to_result().expect("boot_to should be recorded");
    assert_eq!(r.status1, 0xC001_0004);
    assert!(!r.accepted());
}

#[test]
fn custom_ack_reject_disables_da_extensions() {
    let dev = VirtualDevice::from_preset("v5-daext-noack").unwrap();
    let mut s = SimSession::new(dev).with_da(da_bytes());
    s.load_da().unwrap();
    assert!(
        !s.daext(),
        "DA extensions should not be enabled when CUSTOM_ACK is rejected"
    );
    let r = s.boot_to_result().unwrap();
    assert!(r.accepted(), "boot_to itself succeeded");
}
