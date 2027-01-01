//! USB/IP server: expose the virtual MTK device as a real USB device.
//!
//! On a Linux host with the kernel `vhci-hcd` driver loaded, attaching with
//! `usbip attach -r <host> -b 1-1` creates a `/dev/bus/usb/...` node that
//! `nusb` enumerates as MediaTek VID 0x0E8D / PID 0x0003, so the host tool can
//! open it through the regular USB transport (handshake, bulk transfers).
//!
//! The handler bridges USB bulk OUT/IN URBs to the virtual device byte stream;
//! standard control requests (descriptors, configuration) are answered by the
//! `usbip` crate from the device/interface description built below.

use crate::{StreamPort, VirtualDevice, port::PortError};
use anyhow::{Result, anyhow};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use usbip::{SetupPacket, UsbDevice, UsbEndpoint, UsbInterface, UsbInterfaceHandler, UsbIpServer};

/// Bus id advertised to `usbip attach -b <busid>`.
pub const BUS_ID: &str = "1-1";
/// MediaTek BROM vendor/product id.
pub const VID: u16 = 0x0E8D;
pub const PID: u16 = 0x0003;

struct MtkHandler {
    dev: VirtualDevice,
}

impl std::fmt::Debug for MtkHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtkHandler").finish_non_exhaustive()
    }
}

impl UsbInterfaceHandler for MtkHandler {
    fn get_class_specific_descriptor(&self) -> Vec<u8> {
        Vec::new()
    }

    fn handle_urb(
        &mut self,
        _interface: &UsbInterface,
        ep: UsbEndpoint,
        transfer_buffer_length: u32,
        _setup: SetupPacket,
        req: &[u8],
    ) -> io::Result<Vec<u8>> {
        let is_in = ep.address & 0x80 != 0;
        if !is_in {
            // Host -> device (bulk OUT): feed the bytes to the protocol state machine.
            if !req.is_empty() {
                self.dev.write(req).map_err(io_err)?;
            }
            return Ok(Vec::new());
        }
        // Device -> host (bulk IN): return whatever the device has queued.
        let want = (transfer_buffer_length as usize).max(1);
        let mut buf = vec![0u8; want];
        match self.dev.read(&mut buf) {
            Ok(n) => {
                buf.truncate(n.min(want));
                Ok(buf)
            }
            // No reply yet: complete the URB with zero length; the host retries.
            Err(PortError::Timeout) => Ok(Vec::new()),
            Err(e) => Err(io_err(e)),
        }
    }

    fn as_any(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

fn io_err(e: PortError) -> io::Error {
    io::Error::other(e.to_string())
}

/// Build the USB device description for `profile` (preset name or profile text file).
/// Build a single exported USB device. `index` selects its bus id (`1-1`, `1-2`, ...).
pub fn build_device_at(profile: &str, index: usize) -> Result<UsbDevice> {
    let dev = if std::path::Path::new(profile).is_file() {
        let text = std::fs::read_to_string(profile)?;
        VirtualDevice::profile_text(&text).map_err(anyhow::Error::msg)?
    } else {
        VirtualDevice::from_preset(profile)
            .ok_or_else(|| anyhow!("unknown profile `{profile}` (see `mtkvdev list`)"))?
    };
    let handler = Arc::new(Mutex::new(
        Box::new(MtkHandler { dev }) as Box<dyn UsbInterfaceHandler + Send>
    ));
    let endpoints = vec![
        UsbEndpoint {
            address: 0x01,
            attributes: 0x02, // bulk
            max_packet_size: 512,
            interval: 0,
        },
        UsbEndpoint {
            address: 0x81,
            attributes: 0x02, // bulk IN
            max_packet_size: 512,
            interval: 0,
        },
    ];
    let mut d =
        UsbDevice::new(0).with_interface(0xFF, 0x00, 0x00, Some("MTK BROM"), endpoints, handler);
    d.vendor_id = VID;
    d.product_id = PID;
    let bus_id = format!("1-{}", index + 1);
    d.bus_id = bus_id.clone();
    d.path = format!("/sys/devices/platform/vhci_hcd.0/usb1/{bus_id}");
    d.bus_num = 1;
    d.dev_num = (index + 2) as u32;
    d.device_bcd = 0x0100u16.into();
    d.usb_version = 0x0200u16.into();
    d.device_class = 0;
    d.device_subclass = 0;
    d.device_protocol = 0;
    d.set_manufacturer_name("MediaTek");
    d.set_product_name("MTK BROM (mtkvdev)");
    d.set_serial_number("MTKVDEV0001");
    Ok(d)
}

/// Build a single device at bus id `1-1`.
pub fn build_device(profile: &str) -> Result<UsbDevice> {
    build_device_at(profile, 0)
}

/// Build several independent virtual devices (one per profile) for concurrent
/// `usbip attach` sessions on distinct bus ids.
pub fn build_devices(profiles: &[String]) -> Result<Vec<UsbDevice>> {
    if profiles.is_empty() {
        return Err(anyhow!("no profiles specified"));
    }
    profiles
        .iter()
        .enumerate()
        .map(|(i, p)| build_device_at(p, i))
        .collect()
}

/// Run the USB/IP server on `addr` until the process is stopped.
pub fn run(profiles: &[String], addr: SocketAddr) -> Result<()> {
    let devices = build_devices(profiles)?;
    let server = Arc::new(UsbIpServer::new_simulated(devices));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move { usbip::server(addr, server).await });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiple_devices_get_distinct_bus_ids() {
        let ds = build_devices(&["v5-clean".into(), "v5-sla".into()]).unwrap();
        assert_eq!(ds.len(), 2);
        assert_eq!(ds[0].bus_id, "1-1");
        assert_eq!(ds[1].bus_id, "1-2");
        assert_eq!(ds[1].vendor_id, VID);
        assert_eq!(ds[1].product_id, PID);
        assert!(build_devices(&[]).is_err());
    }

    #[test]
    fn device_description_matches_mtk_brom_ids() {
        let d = build_device("v5-clean").unwrap();
        assert_eq!(d.vendor_id, 0x0E8D);
        assert_eq!(d.product_id, 0x0003);
        assert_eq!(d.bus_id, BUS_ID);
        assert_eq!(d.interfaces.len(), 1);
        assert!(d.interfaces[0].endpoints.iter().any(|e| e.address == 0x81));
    }

    #[test]
    fn handler_bridges_bulk_bytes_to_the_virtual_device() {
        let dev = VirtualDevice::from_preset("v5-clean").unwrap();
        let mut h = MtkHandler { dev };
        let ep_out = UsbEndpoint {
            address: 0x01,
            attributes: 0x02,
            max_packet_size: 512,
            interval: 0,
        };
        let ep_in = UsbEndpoint {
            address: 0x81,
            attributes: 0x02,
            max_packet_size: 512,
            interval: 0,
        };
        let empty_intf = UsbInterface {
            interface_class: 0xFF,
            interface_subclass: 0,
            interface_protocol: 0,
            endpoints: vec![],
            string_interface: 0,
            class_specific_descriptor: vec![],
            handler: Arc::new(Mutex::new(Box::new(MtkHandler {
                dev: VirtualDevice::from_preset("v5-clean").unwrap(),
            }))),
        };
        let setup = SetupPacket {
            request_type: 0,
            request: 0,
            value: 0,
            index: 0,
            length: 0,
        };
        // Handshake byte A0 -> device echoes 5F on the IN endpoint.
        h.handle_urb(&empty_intf, ep_out, 1, setup, &[0xA0])
            .unwrap();
        let reply = h.handle_urb(&empty_intf, ep_in, 64, setup, &[]).unwrap();
        assert_eq!(reply, vec![0x5F]);
    }
}
