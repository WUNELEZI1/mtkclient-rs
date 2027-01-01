//! Bridge between the companion `mtkvdev` device and the host transport
//! traits. The device implementation itself lives in the separate
//! `mtkvdev-rs` project; this crate only adapts its byte-stream interface and
//! error type.

use super::{PortError, StreamPort};

impl StreamPort for mtkvdev::VirtualDevice {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, PortError> {
        mtkvdev::StreamPort::read(self, buf).map_err(map_err)
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize, PortError> {
        mtkvdev::StreamPort::write(self, buf).map_err(map_err)
    }

    fn flush(&mut self) -> Result<(), PortError> {
        mtkvdev::StreamPort::flush(self).map_err(map_err)
    }

    fn drain(&mut self) -> Result<(), PortError> {
        mtkvdev::StreamPort::drain(self).map_err(map_err)
    }
}

fn map_err(e: mtkvdev::PortError) -> PortError {
    match e {
        mtkvdev::PortError::Timeout => PortError::Timeout,
        mtkvdev::PortError::Disconnected => PortError::Disconnected,
        mtkvdev::PortError::NotSupported(op) => PortError::NotSupported(op),
        mtkvdev::PortError::Io(msg) => PortError::Io(msg),
    }
}
