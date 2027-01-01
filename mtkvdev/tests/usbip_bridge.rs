//! USB/IP protocol-level test: without the kernel `vhci-hcd` driver we still
//! verify the server side of the wire protocol: device listing, import and
//! URB submit/return, including the BROM handshake byte crossing the bridge.
#![cfg(feature = "usbip")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;
use usbip::UsbIpServer;
use usbip::usbip_protocol::{UsbIpCommand, UsbIpHeaderBasic};

fn read_exact<const N: usize>(c: &mut TcpStream) -> [u8; N] {
    let mut b = [0u8; N];
    c.read_exact(&mut b).expect("read");
    b
}

fn submit(
    c: &mut TcpStream,
    seq: u32,
    direction: u32,
    ep: u32,
    data: Vec<u8>,
    len: u32,
) -> (u32, Vec<u8>) {
    let cmd = UsbIpCommand::UsbIpCmdSubmit {
        header: UsbIpHeaderBasic {
            command: 1, // USBIP_CMD_SUBMIT
            seqnum: seq,
            devid: 0,
            direction,
            ep,
        },
        transfer_flags: 0,
        transfer_buffer_length: len,
        start_frame: 0,
        number_of_packets: 0,
        interval: 0,
        setup: [0; 8],
        data,
        iso_packet_descriptor: vec![],
    };
    c.write_all(&cmd.to_bytes()).unwrap();
    let mut hdr = [0u8; 48];
    c.read_exact(&mut hdr).expect("urb reply header");
    let status = u32::from_be_bytes(hdr[20..24].try_into().unwrap());
    let actual = u32::from_be_bytes(hdr[24..28].try_into().unwrap());
    // For OUT transfers the response carries no buffer even though
    // actual_length mirrors the number of bytes the device consumed.
    let mut payload = vec![0u8; if direction == 1 { actual as usize } else { 0 }];
    if !payload.is_empty() {
        c.read_exact(&mut payload).expect("urb payload");
    }
    (status, payload)
}

#[test]
fn usbip_devlist_import_and_brom_handshake_roundtrip() {
    let server = Arc::new(UsbIpServer::new_simulated(vec![
        mtkvdev::os::usbip::build_device("v5-clean").unwrap(),
    ]));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            if let Ok((mut sock, _)) = tokio::net::TcpListener::from_std(listener)
                .unwrap()
                .accept()
                .await
            {
                let _ = usbip::handler(&mut sock, server).await;
            }
        });
    });
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.set_write_timeout(Some(Duration::from_secs(5))).unwrap();

    // 1. Device list: one device with MediaTek VID/PID.
    c.write_all(&UsbIpCommand::OpReqDevlist { status: 0 }.to_bytes())
        .unwrap();
    let head = read_exact::<8>(&mut c);
    assert_eq!(u16::from_be_bytes([head[2], head[3]]), 0x0005);
    let ndev = u32::from_be_bytes(read_exact::<4>(&mut c));
    assert_eq!(ndev, 1);
    // Device record (312 bytes) + one 4-byte interface descriptor.
    let dev = read_exact::<316>(&mut c);
    let vid = u16::from_be_bytes([dev[300], dev[301]]);
    let pid = u16::from_be_bytes([dev[302], dev[303]]);
    assert_eq!(
        (vid, pid),
        (0x0E8D, 0x0003),
        "unexpected ids in devlist record"
    );

    // 2. Import the device.
    let mut busid = [0u8; 32];
    busid[..3].copy_from_slice(b"1-1");
    c.write_all(&UsbIpCommand::OpReqImport { status: 0, busid }.to_bytes())
        .unwrap();
    let head = read_exact::<8>(&mut c);
    assert_eq!(u16::from_be_bytes([head[2], head[3]]), 0x0003);
    let status = u32::from_be_bytes(head[4..8].try_into().unwrap());
    assert_eq!(status, 0, "import rejected");
    let _dev = read_exact::<312>(&mut c);

    // 3. BROM handshake byte goes OUT ep1, inverted echo comes back on IN ep1.
    let (st, _) = submit(&mut c, 1, 0, 1, vec![0xA0], 1);
    assert_eq!(st, 0);
    let (st, reply) = submit(&mut c, 2, 1, 1, vec![], 64);
    assert_eq!(st, 0);
    assert_eq!(reply, vec![!0xA0u8]);
}
