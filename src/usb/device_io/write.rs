use crate::usb::device::UsbDevice;
use crate::usb::log::usb_trace;
use log::trace;
use std::time::Duration;

use nusb::MaybeFuture;
use nusb::transfer::{ControlType, Recipient};

/// Get the OUT endpoint address
fn out_ep_addr(device: &UsbDevice) -> u8 {
    device.out_ep
}

impl UsbDevice {
    pub fn write(&mut self, data: &[u8]) -> Result<usize, String> {
        let timeout = self.timeout;
        let ep_out = self
            .out_endpoint_mut()
            .ok_or("Output endpoint not initialized")?;

        if data.is_empty() {
            // ZLP (Zero Length Packet)
            usb_trace("TX", "UsbDevice::write ZLP", &[]);
            let buf: nusb::transfer::Buffer = Vec::<u8>::new().into();
            ep_out.submit(buf);
            let result = ep_out
                .wait_next_complete(timeout)
                .ok_or("ZLP write timeout")?;
            result
                .status
                .map_err(|e| format!("write ZLP err: {:?}", e))?;
            return Ok(0);
        }

        usb_trace("TX", "UsbDevice::write", data);

        let buf: nusb::transfer::Buffer = data.to_vec().into();
        ep_out.submit(buf);
        let result = match ep_out.wait_next_complete(timeout) {
            Some(r) => r,
            None => {
                trace!(
                    "[USB WRITE] timeout after {:?}ms, len={}",
                    timeout.as_millis(),
                    data.len()
                );
                // After a timeout the OUT endpoint pending transfers must be drained, otherwise
                // later submits are appended to the queue while WinUSB still waits on the first
                // (already failed) transfer
                Self::drain_out_pending(ep_out);
                return Err("Write timeout".to_string());
            }
        };
        if let Err(ref e) = result.status {
            trace!("[USB WRITE] err: {:?}, len={}", e, data.len());
        }
        result.status.map_err(|e| format!("write err: {:?}", e))?;
        Ok(result.actual_len)
    }

    /// Drain all pending transfers on the OUT endpoint (must be called after a timeout)
    fn drain_out_pending(ep_out: &mut nusb::Endpoint<nusb::transfer::Bulk, nusb::transfer::Out>) {
        let pending = ep_out.pending();
        if pending > 0 {
            trace!(
                "[USB] drain_out_pending: cancelled {} pending OUT transfers",
                pending
            );
            ep_out.cancel_all();
            for _ in 0..pending {
                let _ = ep_out.wait_next_complete(Duration::from_millis(100));
            }
        }
    }

    pub fn clear_halt_out(&mut self) -> Result<(), String> {
        let ep_addr = out_ep_addr(self);
        trace!("[USB] clear_halt_out ep=0x{:02X}", ep_addr);
        let interface = self.interface_mut().ok_or("Device not initialized")?;
        let control = nusb::transfer::ControlOut {
            control_type: ControlType::Standard,
            recipient: Recipient::Endpoint,
            request: 0x01,
            value: 0x00,
            index: ep_addr as u16,
            data: &[],
        };
        interface
            .control_out(control, Duration::from_millis(100))
            .wait()
            .map_err(|e| {
                trace!("[USB] clear_halt_out ep=0x{:02X} err: {:?}", ep_addr, e);
                format!("clear_halt ep_out err: {:?}", e)
            })?;
        trace!("[USB] clear_halt_out ep=0x{:02X} ok", ep_addr);
        Ok(())
    }
}
