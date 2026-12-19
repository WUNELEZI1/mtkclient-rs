use crate::error::UsbError;
use crate::usb::device::UsbDevice;
use crate::usb::log::usb_trace;
use log::trace;
use nusb::MaybeFuture;
use nusb::transfer::{ControlIn, ControlOut, ControlType, Recipient};
use std::time::Duration;

use super::control_index_for_recipient;

impl UsbDevice {
    pub fn ctrl_in(&mut self, rt: u8, r: u8, v: u16, i: u16, len: u16) -> Result<Vec<u8>, String> {
        trace!(
            "[CTRL] IN rt=0x{:02X} r=0x{:02X} v=0x{:04X} i=0x{:04X} len={}",
            rt, r, v, i, len
        );

        let timeout = self.timeout;
        let index = control_index_for_recipient(rt, i, self.control_iface_num);
        let interface = self
            .control_iface()
            .ok_or("Control interface not initialized")?;

        let control = ControlIn {
            control_type: Self::convert_ctrl_type(rt),
            recipient: Self::convert_receiver(rt),
            request: r,
            value: v,
            index,
            length: len,
        };

        let result = interface
            .control_in(control, timeout)
            .wait()
            .map_err(|e| format!("{}: {:?}", UsbError::CtrlTransferFailed, e))?;

        usb_trace("RX", "UsbDevice::control transfer IN", &result);
        Ok(result)
    }

    pub fn ctrl_out(
        &mut self,
        rt: u8,
        r: u8,
        v: u16,
        i: u16,
        data: &[u8],
    ) -> Result<usize, String> {
        trace!(
            "[CTRL] OUT rt=0x{:02X} r=0x{:02X} v=0x{:04X} i=0x{:04X} len={}",
            rt,
            r,
            v,
            i,
            data.len()
        );
        usb_trace("TX", "UsbDevice::control transfer OUT", data);

        let timeout = self.timeout;
        let index = control_index_for_recipient(rt, i, self.control_iface_num);
        let interface = self
            .control_iface()
            .ok_or("Control interface not initialized")?;

        let control = ControlOut {
            control_type: Self::convert_ctrl_type(rt),
            recipient: Self::convert_receiver(rt),
            request: r,
            value: v,
            index,
            data,
        };

        interface
            .control_out(control, timeout)
            .wait()
            .map_err(|e| format!("{}: {:?}", UsbError::CtrlTransferFailed, e))?;

        Ok(data.len())
    }

    /// Control OUT with an explicit `wIndex` and timeout.
    ///
    /// Android USB Host does not issue CDC-ACM class requests on behalf of an
    /// app, so the MediaTek Preloader VCOM only starts its download handshake
    /// after `SET_LINE_CODING` / `SET_CONTROL_LINE_STATE` arrive inside its
    /// 1–2 s window. Those requests carry the CDC communication interface
    /// number directly in `wIndex`, and must not be rewritten to the claimed
    /// control interface, hence this variant bypasses
    /// [`control_index_for_recipient`].
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    pub(crate) fn ctrl_out_timed(
        &mut self,
        rt: u8,
        r: u8,
        v: u16,
        index: u16,
        data: &[u8],
        timeout: Duration,
    ) -> Result<usize, String> {
        trace!(
            "[CTRL] OUT rt=0x{:02X} r=0x{:02X} v=0x{:04X} i=0x{:04X} len={} timeout={}ms",
            rt,
            r,
            v,
            index,
            data.len(),
            timeout.as_millis()
        );
        usb_trace("TX", "UsbDevice::control transfer OUT", data);

        let interface = self
            .control_iface()
            .ok_or("Control interface not initialized")?;

        let control = ControlOut {
            control_type: Self::convert_ctrl_type(rt),
            recipient: Self::convert_receiver(rt),
            request: r,
            value: v,
            index,
            data,
        };

        interface
            .control_out(control, timeout)
            .wait()
            .map_err(|e| format!("{}: {:?}", UsbError::CtrlTransferFailed, e))?;

        Ok(data.len())
    }

    /// Convert libusb bmRequestType to nusb ControlType
    pub(crate) fn convert_ctrl_type(bm_request_type: u8) -> ControlType {
        let typ = (bm_request_type >> 5) & 0x03;
        match typ {
            0 => ControlType::Standard,
            1 => ControlType::Class,
            2 => ControlType::Vendor,
            _ => ControlType::Standard,
        }
    }

    /// Convert libusb bmRequestType to nusb Recipient
    pub(crate) fn convert_receiver(bm_request_type: u8) -> Recipient {
        let rec = bm_request_type & 0x1F;
        match rec {
            0 => Recipient::Device,
            1 => Recipient::Interface,
            2 => Recipient::Endpoint,
            3 => Recipient::Other,
            _ => Recipient::Device,
        }
    }
}
