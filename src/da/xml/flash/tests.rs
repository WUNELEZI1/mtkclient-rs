use super::*;
use crate::da::xflash::protocol::{CMD_MAGIC, DATA_TYPE_FLOW, DATA_TYPE_MESSAGE};
use crate::da::xml::protocol::XmlPacketHeader;
use crate::preloader::transport::BromTransport;
use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

/// Scriptable mock port (scripted reads + recorded writes)
struct MockPort {
    read_buf: Vec<u8>,
    pos: usize,
    written: Rc<RefCell<Vec<u8>>>,
    timeout: Duration,
}

impl MockPort {
    fn new(read_buf: Vec<u8>) -> Self {
        MockPort {
            read_buf,
            pos: 0,
            written: Rc::new(RefCell::new(Vec::new())),
            timeout: Duration::from_millis(1000),
        }
    }

    /// Shared write-buffer handle; take it before borrowing the port for later assertions
    fn written_handle(&self) -> Rc<RefCell<Vec<u8>>> {
        Rc::clone(&self.written)
    }
}

impl BromTransport for MockPort {
    fn write(&mut self, data: &[u8]) -> Result<usize, String> {
        self.written.borrow_mut().extend_from_slice(data);
        Ok(data.len())
    }
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        if self.pos + buf.len() > self.read_buf.len() {
            return Err("mock: read out of bounds / timeout".to_string());
        }
        buf.copy_from_slice(&self.read_buf[self.pos..self.pos + buf.len()]);
        self.pos += buf.len();
        Ok(buf.len())
    }
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        if self.pos >= self.read_buf.len() {
            return Ok(0);
        }
        let n = buf.len().min(self.read_buf.len() - self.pos);
        buf[..n].copy_from_slice(&self.read_buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
    fn set_timeout(&mut self, duration: Duration) {
        self.timeout = duration;
    }
    fn get_timeout(&self) -> Duration {
        self.timeout
    }
    fn do_handshake(&mut self) -> Result<bool, String> {
        Ok(true)
    }
    fn is_libusb(&self) -> bool {
        false
    }
}

fn flow(payload: &[u8]) -> Vec<u8> {
    let mut v = XmlPacketHeader::flow(payload.len() as u32)
        .to_bytes()
        .to_vec();
    v.extend_from_slice(payload);
    v
}

#[test]
fn read_flash_drives_upload_and_end() {
    // Script: CMD:START → command ACK → UPLOAD-FILE → OK@size → data → CMD:END
    let mut scripted = Vec::new();
    scripted.extend_from_slice(&flow(b"<command>CMD:START</command>"));
    scripted.extend_from_slice(&flow(b"OK\0"));
    scripted.extend_from_slice(&flow(
        b"<da><command>CMD:UPLOAD-FILE</command>\
          <arg><packet_length>0x4</packet_length></arg></da>",
    ));
    scripted.extend_from_slice(&flow(b"OK@0x4\0"));
    scripted.extend_from_slice(&flow(b"OK\0")); // ACK before the chunk
    scripted.extend_from_slice(&flow(b"DATA"));
    scripted.extend_from_slice(&flow(b"<command>CMD:END</command>"));

    let mut port = MockPort::new(scripted);
    let handle = port.written_handle();
    let mut xml = XmlProtocol::new(&mut port);
    let mut out = Vec::new();
    let mut progress = |_: usize, _: usize| {};

    let n = read_flash(&mut xml, "boot", 0x0, 4, &mut out, &mut progress).unwrap();
    assert_eq!(n, 4);
    assert_eq!(out, b"DATA");
    // The command body should be READ-FLASH
    assert!(contains(&handle.borrow(), b"CMD:READ-FLASH"));
}

#[test]
fn read_next_flow_header_skips_message_packet() {
    let mut msg_payload = vec![0u8, 0, 0, 0];
    msg_payload.extend_from_slice(b"da log");
    let mut scripted = XmlPacketHeader {
        magic: CMD_MAGIC,
        data_type: DATA_TYPE_MESSAGE,
        length: msg_payload.len() as u32,
    }
    .to_bytes()
    .to_vec();
    scripted.extend_from_slice(&msg_payload);
    scripted.extend_from_slice(&flow(b"<command>CMD:END</command>"));

    let mut port = MockPort::new(scripted);
    let mut xml = XmlProtocol::new(&mut port);
    let resp = xml.read_data().unwrap();
    assert!(contains(&resp, &cmd::cmd_end()));
    assert_eq!(DATA_TYPE_FLOW, 1);
}

#[test]
fn check_end_result_maps_message() {
    assert!(check_end_result(b"<arg><result>OK</result></arg>").is_ok());
    let err = check_end_result(b"<arg><result>ERR</result><message>ERR!CANCEL</message></arg>")
        .unwrap_err();
    assert!(err.to_string().contains("cancelled"), "{}", err);
}

#[test]
fn write_flash_runs_prescribed_sequence() {
    // WRITE-FLASH: CMD:START/ACK → FILE-SYS-OP → PROGRESS-REPORT → DOWNLOAD-FILE → CMD:END
    let mut scripted = Vec::new();
    scripted.extend_from_slice(&flow(b"<command>CMD:START</command>"));
    scripted.extend_from_slice(&flow(b"OK\0"));
    scripted.extend_from_slice(&flow(
        b"<da><command>CMD:FILE-SYS-OPERATION</command><arg><key>1F40</key></arg></da>",
    ));
    scripted.extend_from_slice(&flow(
        b"<da><command>CMD:PROGRESS-REPORT</command><arg><message>erase</message></arg></da>",
    ));
    scripted.extend_from_slice(&flow(b"OK!EOT\0"));
    scripted.extend_from_slice(&flow(
        b"<da><command>CMD:DOWNLOAD-FILE</command>\
          <arg><packet_length>0x4</packet_length></arg></da>",
    ));
    // Chunk handshake: host ack(size) → device OK → host ack(0) → device OK → data → device OK
    scripted.extend_from_slice(&flow(b"OK\0"));
    scripted.extend_from_slice(&flow(b"OK\0"));
    scripted.extend_from_slice(&flow(b"OK\0"));
    scripted.extend_from_slice(&flow(b"<command>CMD:END</command>"));

    let mut port = MockPort::new(scripted);
    let handle = port.written_handle();
    let mut xml = XmlProtocol::new(&mut port);
    let data = [0xAAu8; 4];
    let mut reader = &data[..];
    let mut progress = |_: usize, _: usize| {};

    let sent = write_flash(&mut xml, "boot", 0, 4, &mut reader, &mut progress).unwrap();
    assert_eq!(sent, 4);
    assert!(contains(&handle.borrow(), b"CMD:WRITE-FLASH"));
}

#[test]
fn write_partition_loop_handles_download_then_end() {
    // DOWNLOAD-FILE first, then CMD:END
    let mut scripted = Vec::new();
    scripted.extend_from_slice(&flow(b"<command>CMD:START</command>"));
    scripted.extend_from_slice(&flow(b"OK\0"));
    scripted.extend_from_slice(&flow(
        b"<da><command>CMD:DOWNLOAD-FILE</command>\
          <arg><packet_length>0x2</packet_length></arg></da>",
    ));
    scripted.extend_from_slice(&flow(b"OK\0")); // reply size
    scripted.extend_from_slice(&flow(b"OK\0")); // reply ack(0)
    scripted.extend_from_slice(&flow(b"OK\0")); // confirm after data
    scripted.extend_from_slice(&flow(
        b"<arg><result>OK</result></arg><command>CMD:END</command>",
    ));

    let mut port = MockPort::new(scripted);
    let handle = port.written_handle();
    let mut xml = XmlProtocol::new(&mut port);
    let data = [0x11u8, 0x22];
    let mut reader = &data[..];
    let mut progress = |_: usize, _: usize| {};

    write_partition(&mut xml, "boot", 2, &mut reader, &mut progress).unwrap();
    assert!(contains(&handle.borrow(), b"CMD:WRITE-PARTITION"));
}

#[test]
fn format_partition_sends_erase_and_progress() {
    let mut scripted = Vec::new();
    scripted.extend_from_slice(&flow(b"<command>CMD:START</command>"));
    scripted.extend_from_slice(&flow(b"OK\0"));
    scripted.extend_from_slice(&flow(
        b"<da><command>CMD:PROGRESS-REPORT</command><arg><message>format</message></arg></da>",
    ));
    scripted.extend_from_slice(&flow(b"OK!EOT\0"));
    scripted.extend_from_slice(&flow(b"<command>CMD:END</command>"));

    let mut port = MockPort::new(scripted);
    let handle = port.written_handle();
    let mut xml = XmlProtocol::new(&mut port);
    let mut progress = |_: usize, _: usize| {};

    format_partition(&mut xml, "userdata", &mut progress).unwrap();
    assert!(contains(&handle.borrow(), b"CMD:ERASE-PARTITION"));
    assert!(contains(&handle.borrow(), b"userdata"));
}
