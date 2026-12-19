//! USB device construction and lifecycle (open / close / reopen)
//!
//! - `UsbDevice::new`            — find the first available device in SUPPORTED_DEVICES order
//! - `UsbDevice::open_by_vid_pid` — open by the given VID/PID
//! - `UsbDevice::close`          — release interfaces + close handles
//! - `UsbDevice::reopen`         — reopen the device (to recover after a BROM↔DA switch)
//!
//! Uses the pure-Rust nusb library, communicating via the WinUSB backend on Windows.

use super::context::UsbContext;
use super::context::UsbStage;
use crate::error::UsbError;
use crate::system::config::DeviceType;
#[cfg(not(target_os = "android"))]
use crate::system::config::SUPPORTED_DEVICES;
use log::{debug, info, trace, warn};
use nusb::MaybeFuture;
use nusb::descriptors::TransferType;
use std::time::Duration;

/// Paired IN/OUT bulk endpoints for a USB interface.
type BulkEndpointPair = (
    nusb::Endpoint<nusb::transfer::Bulk, nusb::transfer::In>,
    nusb::Endpoint<nusb::transfer::Bulk, nusb::transfer::Out>,
);

/// Default USB bulk endpoints (used when discovery fails)
const DEFAULT_OUT_EP: u8 = 0x01;
const DEFAULT_IN_EP: u8 = 0x81;
const DEFAULT_MAX_PACKET_SIZE: u16 = 512;
// Default bulk read/write timeout: tightened from 5000ms to 1500ms.
// DA/BROM status and data responses usually arrive within milliseconds; this timeout only caps "no first byte for a transfer".
// Tightening cuts the idle cost of a read miss caused by buffer pollution from 5s to 1.5s (write timeouts were fixed by drain_pending,
// so misses should approach zero; this is a safety net). Steps that genuinely need longer, such as EMI/BOOT_TO, call set_timeout(5000) explicitly.
const DEFAULT_TIMEOUT_MS: u64 = 1500;
/// Reconnect poll interval (ms): after a DA reboot, USB re-enumeration usually takes 1~3s,
/// and a single fixed wait tends to fail before the device is ready. Poll and retry at this interval instead.
/// Follows penumbra `reenumerate` (200ms interval / 10s total timeout).
const REOPEN_POLL_INTERVAL_MS: u64 = 200;
/// Total reconnect timeout (ms): fail if the device is still not enumerated after this.
const REOPEN_TIMEOUT_MS: u64 = 10_000;

mod reopen;

#[allow(unused_imports)]
pub(crate) use reopen::reopen_should_retry;

#[cfg(test)]
mod tests;

pub struct UsbDevice {
    /// nusb device interface (the claimed interface)
    interface: Option<nusb::Interface>,
    /// CDC/WinUSB control transfer interface
    control_interface: Option<nusb::Interface>,
    /// Cached bulk IN endpoint handle
    in_ep_handle: Option<nusb::Endpoint<nusb::transfer::Bulk, nusb::transfer::In>>,
    /// Cached bulk OUT endpoint handle
    out_ep_handle: Option<nusb::Endpoint<nusb::transfer::Bulk, nusb::transfer::Out>>,
    /// nusb device handle (dropped and reopened on reopen)
    device: Option<nusb::Device>,
    pub vid: u16,
    pub pid: u16,
    pub stage: UsbStage,
    pub(crate) device_type: DeviceType,
    pub out_ep: u8,
    pub in_ep: u8,
    pub(crate) iface_num: u8,
    pub(crate) control_iface_num: u8,
    out_ep_max_packet: u16,
    pub in_ep_max_packet_size: u16,
    pub(crate) in_buf: Vec<u8>,
    pub(crate) timeout: Duration,
    /// Whether already closed (prevents double close after drop)
    closed: bool,
}

impl UsbDevice {
    /// Find and open the first supported device
    #[cfg(not(target_os = "android"))]
    pub fn new(_context: &UsbContext) -> Result<Self, String> {
        let devices = nusb::list_devices()
            .wait()
            .map_err(|e| format!("USB device enumeration failed: {}", e))?;

        let mut found_dev_type = DeviceType::Unknown;
        let mut target_dev_info: Option<nusb::DeviceInfo> = None;

        for dev in devices {
            for dev_config in SUPPORTED_DEVICES {
                if dev.vendor_id() == dev_config.vid && dev.product_id() == dev_config.pid {
                    info!(
                        "[USB] connected:{} - {} (VID:0x{:04X} PID:0x{:04X})",
                        dev_config.name, dev_config.description, dev_config.vid, dev_config.pid
                    );
                    found_dev_type = dev_config.device_type;
                    target_dev_info = Some(dev);
                    break;
                }
            }
            if target_dev_info.is_some() {
                break;
            }
        }

        let dev_info = target_dev_info.ok_or_else(|| UsbError::NotFound.to_string())?;

        // Get vid/pid from DeviceInfo (nusb::Device does not expose these)
        let vid = dev_info.vendor_id();
        let pid = dev_info.product_id();

        // Open the device and claim its interface
        let device = dev_info
            .open()
            .wait()
            .map_err(|e| UsbError::OpenFailed(e.to_string()).to_string())?;

        // Scan endpoints (from the active_configuration)
        let (out_ep_addr, in_ep_addr, out_ep_max_packet, in_ep_max_packet, bulk_iface_num) =
            Self::scan_endpoints_from_device(&device);

        let (interface, iface_num, control_interface, control_iface_num) =
            Self::claim_bulk_and_control_interfaces(&device, bulk_iface_num)?;
        let (in_ep_handle, out_ep_handle) =
            Self::open_bulk_endpoints(&interface, in_ep_addr, out_ep_addr)?;

        info!(
            "[USB] EP_OUT=0x{:02X} wMaxPacketSize={} EP_IN=0x{:02X}",
            out_ep_addr, out_ep_max_packet, in_ep_addr
        );

        let stage = UsbStage::from_pid(pid);

        Ok(UsbDevice {
            interface: Some(interface),
            control_interface: Some(control_interface),
            in_ep_handle: Some(in_ep_handle),
            out_ep_handle: Some(out_ep_handle),
            device: Some(device),
            vid,
            pid,
            stage,
            device_type: found_dev_type,
            out_ep: out_ep_addr,
            in_ep: in_ep_addr,
            iface_num,
            control_iface_num,
            out_ep_max_packet,
            in_ep_max_packet_size: in_ep_max_packet,
            in_buf: Vec::new(),
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            closed: false,
        })
    }

    /// Open the device with the given VID/PID
    #[cfg(not(target_os = "android"))]
    pub fn open_by_vid_pid(_context: &UsbContext, vid: u16, pid: u16) -> Result<Self, String> {
        let devices = nusb::list_devices()
            .wait()
            .map_err(|e| format!("USB device enumeration failed: {}", e))?;

        let dev_info = devices
            .into_iter()
            .find(|d| d.vendor_id() == vid && d.product_id() == pid)
            .ok_or_else(|| format!("{}（VID={:04X} PID={:04X}）", UsbError::NotFound, vid, pid))?;

        let device = dev_info
            .open()
            .wait()
            .map_err(|e| UsbError::OpenFailed(e.to_string()).to_string())?;

        // Scan endpoints
        let (out_ep_addr, in_ep_addr, out_ep_max_packet, in_ep_max_packet, bulk_iface_num) =
            Self::scan_endpoints_from_device(&device);

        let (interface, iface_num, control_interface, control_iface_num) =
            Self::claim_bulk_and_control_interfaces(&device, bulk_iface_num)?;
        let (in_ep_handle, out_ep_handle) =
            Self::open_bulk_endpoints(&interface, in_ep_addr, out_ep_addr)?;

        let stage = UsbStage::from_pid(pid);
        trace!(
            "[USB] opened by VID_PID OK: VID={:04X} PID={:04X} stage={:?}",
            vid, pid, stage
        );

        Ok(UsbDevice {
            interface: Some(interface),
            control_interface: Some(control_interface),
            in_ep_handle: Some(in_ep_handle),
            out_ep_handle: Some(out_ep_handle),
            device: Some(device),
            vid,
            pid,
            stage,
            device_type: DeviceType::from_vid_pid(vid, pid),
            out_ep: out_ep_addr,
            in_ep: in_ep_addr,
            iface_num,
            control_iface_num,
            out_ep_max_packet,
            in_ep_max_packet_size: in_ep_max_packet,
            in_buf: Vec::new(),
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            closed: false,
        })
    }

    /// Android: "find" the device by taking the fd registered by the host.
    #[cfg(target_os = "android")]
    pub fn new(context: &UsbContext) -> Result<Self, String> {
        let dev = crate::usb::context::get_android_usb_device()
            .ok_or_else(|| "no USB device registered by the host process".to_string())?;
        Self::from_android_fd(context, dev.fd, dev.vid, dev.pid)
    }

    /// Android: reopen through the fd registered by the host process.
    ///
    /// The Kotlin side re-registers a fresh fd every time the device
    /// re-enumerates, so reconnect loops simply poll the registry.
    #[cfg(target_os = "android")]
    pub fn open_by_vid_pid(_context: &UsbContext, vid: u16, pid: u16) -> Result<Self, String> {
        let dev = crate::usb::context::get_android_usb_device()
            .ok_or_else(|| "no USB device registered by the host process".to_string())?;
        if dev.vid != vid {
            return Err(format!(
                "registered device VID mismatch: expected 0x{:04X}, got 0x{:04X}",
                vid, dev.vid
            ));
        }
        let _ = pid;
        Self::from_android_fd(_context, dev.fd, dev.vid, dev.pid)
    }

    /// Open the device from a file descriptor handed over by the host process
    /// (Android `UsbDeviceConnection.getFileDescriptor()`, or an `usbfs` fd on
    /// Linux).
    ///
    /// The caller keeps ownership of the original fd; `nusb` duplicates it.
    #[cfg(any(target_os = "android"))]
    #[allow(dead_code)]
    pub fn from_android_fd(
        _context: &UsbContext,
        fd: i32,
        vid: u16,
        pid: u16,
    ) -> Result<Self, String> {
        use std::os::fd::BorrowedFd;

        if fd < 0 {
            return Err("invalid USB file descriptor".to_string());
        }
        // The descriptor belongs to the Kotlin `UsbDeviceConnection`; duplicating
        // it keeps that object authoritative. Closing our copy never invalidates
        // the app's connection.
        // SAFETY: `fd` is a live descriptor owned by the host process for the
        // duration of the call.
        let owned_fd = unsafe { BorrowedFd::borrow_raw(fd) }
            .try_clone_to_owned()
            .map_err(|e| format!("dup USB fd failed: {}", e))?;
        let device = nusb::Device::from_fd(owned_fd)
            .wait()
            .map_err(|e| format!("open USB device from fd failed: {}", e))?;

        let (out_ep_addr, in_ep_addr, out_ep_max_packet, in_ep_max_packet, bulk_iface_num) =
            Self::scan_endpoints_from_device(&device);
        let (interface, iface_num, control_interface, control_iface_num) =
            Self::claim_bulk_and_control_interfaces(&device, bulk_iface_num)?;
        let (in_ep_handle, out_ep_handle) =
            Self::open_bulk_endpoints(&interface, in_ep_addr, out_ep_addr)?;

        // MediaTek VCOM devices (Preloader 0x2000 / DA 0x2001) are CDC-ACM
        // gadgets. Android's USB Host stack does not send class requests for
        // the app, so we must configure the line ourselves before the first
        // bulk transfer (the Preloader waits only 1-2 s for a handshake).
        let cdc_comm_iface = if pid == 0x2000 || pid == 0x2001 {
            Self::find_cdc_comm_interface(&device).or(Some(control_iface_num))
        } else {
            None
        };

        let stage = UsbStage::from_pid(pid);
        info!(
            "[USB] opened from fd: VID={:04X} PID={:04X} stage={:?} EP_OUT=0x{:02X} EP_IN=0x{:02X}",
            vid, pid, stage, out_ep_addr, in_ep_addr
        );

        let mut dev = UsbDevice {
            interface: Some(interface),
            control_interface: Some(control_interface),
            in_ep_handle: Some(in_ep_handle),
            out_ep_handle: Some(out_ep_handle),
            device: Some(device),
            vid,
            pid,
            stage,
            device_type: DeviceType::from_vid_pid(vid, pid),
            out_ep: out_ep_addr,
            in_ep: in_ep_addr,
            iface_num,
            control_iface_num,
            out_ep_max_packet,
            in_ep_max_packet_size: in_ep_max_packet,
            in_buf: Vec::new(),
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            closed: false,
        };
        if let Some(comm_iface) = cdc_comm_iface {
            dev.configure_cdc_acm_vcom(comm_iface);
        }
        Ok(dev)
    }

    /// Find the CDC communication interface (`bInterfaceClass = 0x02`) in the
    /// active configuration.
    #[cfg(target_os = "android")]
    fn find_cdc_comm_interface(device: &nusb::Device) -> Option<u8> {
        let config = device.active_configuration().ok()?;
        for iface in config.interfaces() {
            let alt = iface.first_alt_setting();
            if alt.class() == 0x02 {
                return Some(alt.interface_number());
            }
        }
        None
    }

    /// Configure a MediaTek CDC-ACM VCOM port (921600 8N1, DTR + RTS).
    ///
    /// Mirrors the reference implementation: both requests use an 80 ms
    /// timeout so permission handling never eats the Preloader's short window.
    /// Failures are logged but never block opening the device (the device may
    /// already be past the handshake or not be a real CDC gadget).
    #[cfg(target_os = "android")]
    fn configure_cdc_acm_vcom(&mut self, comm_iface: u8) {
        // 921600 baud = 0x000E1000, 1 stop bit, no parity, 8 data bits.
        const LINE_CODING_921600_8N1: [u8; 7] = [0x00, 0x10, 0x0E, 0x00, 0x00, 0x00, 0x08];
        let timeout = Duration::from_millis(80);
        match self.ctrl_out_timed(
            0x21,
            0x20, // SET_LINE_CODING
            0,
            u16::from(comm_iface),
            &LINE_CODING_921600_8N1,
            timeout,
        ) {
            Ok(_) => debug!(
                "[USB] CDC-ACM: SET_LINE_CODING 921600 8N1 sent (comm iface {})",
                comm_iface
            ),
            Err(e) => warn!(
                "[USB] CDC-ACM: SET_LINE_CODING failed on iface {}: {}",
                comm_iface, e
            ),
        }
        match self.ctrl_out_timed(
            0x21,
            0x22, // SET_CONTROL_LINE_STATE
            0x0003,
            u16::from(comm_iface),
            &[],
            timeout,
        ) {
            Ok(_) => debug!(
                "[USB] CDC-ACM: SET_CONTROL_LINE_STATE DTR|RTS sent (comm iface {})",
                comm_iface
            ),
            Err(e) => warn!(
                "[USB] CDC-ACM: SET_CONTROL_LINE_STATE failed on iface {}: {}",
                comm_iface, e
            ),
        }
    }

    /// Scan bulk endpoints from the Device's active_configuration
    fn scan_endpoints_from_device(device: &nusb::Device) -> (u8, u8, u16, u16, u8) {
        let mut out_ep_addr: u8 = DEFAULT_OUT_EP;
        let mut in_ep_addr: u8 = DEFAULT_IN_EP;
        let mut out_ep_max_packet: u16 = DEFAULT_MAX_PACKET_SIZE;
        let mut in_ep_max_packet: u16 = DEFAULT_MAX_PACKET_SIZE;
        let mut bulk_iface_num: u8 = 1;

        trace!("[USB] scanning endpoints from active_configuration...");

        if let Ok(config) = device.active_configuration() {
            for iface_desc in config.interfaces() {
                let alt_setting = iface_desc.first_alt_setting();
                trace!(
                    "[USB] interface {} num_endpoints={}",
                    alt_setting.interface_number(),
                    alt_setting.endpoints().count()
                );
                let iface_num = alt_setting.interface_number();
                for ep in alt_setting.endpoints() {
                    let addr = ep.address();
                    let direction = if addr & 0x80 != 0 { "IN" } else { "OUT" };
                    let ep_type = match ep.transfer_type() {
                        TransferType::Bulk => "Bulk",
                        TransferType::Control => "Control",
                        TransferType::Interrupt => "Interrupt",
                        TransferType::Isochronous => "Isochronous",
                    };
                    let max_packet = ep.max_packet_size();
                    trace!(
                        "[USB]   EP: 0x{:02X} dir={} type={} size={}",
                        addr, direction, ep_type, max_packet
                    );
                    if direction == "OUT" && ep_type == "Bulk" {
                        out_ep_addr = addr;
                        out_ep_max_packet = max_packet as u16;
                        bulk_iface_num = iface_num;
                    }
                    if direction == "IN" && ep_type == "Bulk" {
                        in_ep_addr = addr;
                        in_ep_max_packet = max_packet as u16;
                        bulk_iface_num = iface_num;
                    }
                }
            }
        } else {
            info!("[USB] WARNING: cannot read the active configuration; using default endpoints");
        }

        (
            out_ep_addr,
            in_ep_addr,
            out_ep_max_packet,
            in_ep_max_packet,
            bulk_iface_num,
        )
    }

    fn claim_bulk_and_control_interfaces(
        device: &nusb::Device,
        bulk_iface_num: u8,
    ) -> Result<(nusb::Interface, u8, nusb::Interface, u8), String> {
        let interface = device.claim_interface(bulk_iface_num).wait().map_err(|e| {
            format!(
                "{}（claim bulk interface {}）: {}",
                UsbError::InterfaceNotFound,
                bulk_iface_num,
                e
            )
        })?;
        trace!("[USB] claimed bulk interface {}", bulk_iface_num);

        if bulk_iface_num == 0 {
            return Ok((interface.clone(), bulk_iface_num, interface, 0));
        }

        match device.claim_interface(0).wait() {
            Ok(control_interface) => {
                trace!("[USB] claimed control interface 0");
                Ok((interface, bulk_iface_num, control_interface, 0))
            }
            Err(e) => {
                trace!(
                    "[USB] claim control interface 0 failed ({}); reusing bulk interface {}",
                    e, bulk_iface_num
                );
                Ok((interface.clone(), bulk_iface_num, interface, bulk_iface_num))
            }
        }
    }

    fn open_bulk_endpoints(
        interface: &nusb::Interface,
        in_ep_addr: u8,
        out_ep_addr: u8,
    ) -> Result<BulkEndpointPair, String> {
        let in_ep_handle = interface
            .endpoint::<nusb::transfer::Bulk, nusb::transfer::In>(in_ep_addr)
            .map_err(|e| {
                format!(
                    "{} (IN endpoint 0x{:02X}): {}",
                    UsbError::InterfaceNotFound,
                    in_ep_addr,
                    e
                )
            })?;
        let out_ep_handle = interface
            .endpoint::<nusb::transfer::Bulk, nusb::transfer::Out>(out_ep_addr)
            .map_err(|e| {
                format!(
                    "{} (OUT endpoint 0x{:02X}): {}",
                    UsbError::InterfaceNotFound,
                    out_ep_addr,
                    e
                )
            })?;
        Ok((in_ep_handle, out_ep_handle))
    }

    /// Get the max packet size of EP_OUT
    pub fn out_ep_max_packet_size(&self) -> u16 {
        self.out_ep_max_packet
    }

    pub fn set_timeout(&mut self, duration: Duration) {
        self.timeout = duration;
    }

    pub fn get_timeout(&self) -> Duration {
        self.timeout
    }

    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.cancel_pending_transfers();
        // nusb: dropping the interface releases it; dropping the device closes it
        self.in_ep_handle = None;
        self.out_ep_handle = None;
        self.interface = None;
        self.control_interface = None;
        self.device = None;
        self.closed = true;
        trace!("[USB] device closed");
    }

    pub fn cancel_pending_transfers(&mut self) {
        if let Some(ep_in) = self.in_ep_handle.as_mut()
            && ep_in.pending() > 0
        {
            trace!("[USB] cancelled {} pending IN transfers", ep_in.pending());
            ep_in.cancel_all();
            while ep_in.pending() > 0 {
                let _ = ep_in.wait_next_complete(Duration::from_millis(10));
            }
        }
        if let Some(ep_out) = self.out_ep_handle.as_mut()
            && ep_out.pending() > 0
        {
            trace!("[USB] cancelled {} pending OUT transfers", ep_out.pending());
            ep_out.cancel_all();
            while ep_out.pending() > 0 {
                let _ = ep_out.wait_next_complete(Duration::from_millis(10));
            }
        }
    }

    /// Clear pending IN data so leftovers from reads do not disturb later writes
    pub fn drain_pending(&mut self) {
        self.in_buf.clear();
        if let Some(ep_in) = self.in_ep_handle.as_mut()
            && ep_in.pending() > 0
        {
            trace!(
                "[USB] drain_pending: cancelled {} pending IN transfers",
                ep_in.pending()
            );
            ep_in.cancel_all();
            while ep_in.pending() > 0 {
                let _ = ep_in.wait_next_complete(Duration::from_millis(10));
            }
        }
        // Read once with a short timeout to clear possible leftover IN data
        let orig_timeout = self.timeout;
        self.timeout = Duration::from_millis(50);
        let mut tmp = [0u8; 512];
        let _ = self.read(&mut tmp);
        self.timeout = orig_timeout;
    }

    /// Drain leftover IN pipe data in a loop (without resetting HALT, preserving the USB data toggle sequence)
    /// For DA session reuse: a new process must drain leftovers from the previous process after opening USB,
    /// but must not clear_halt (it resets the data toggle and misaligns later reads).
    pub fn drain_pipes(&mut self) {
        self.in_buf.clear();

        // First cancel pending IN transfers
        if let Some(ep_in) = self.in_ep_handle.as_mut()
            && ep_in.pending() > 0
        {
            trace!(
                "[USB] drain_pipes: cancelled {} pending IN transfers",
                ep_in.pending()
            );
            ep_in.cancel_all();
            while ep_in.pending() > 0 {
                let _ = ep_in.wait_next_complete(Duration::from_millis(10));
            }
        }

        // Drain leftover IN pipe data in a loop (500ms timeout, until no data remains)
        let orig_timeout = self.timeout;
        self.timeout = Duration::from_millis(500);
        let mut drain_count = 0;
        loop {
            let mut tmp = [0u8; 512];
            match self.read(&mut tmp) {
                Ok(0) => {
                    break; // timeout with no data: drained
                }
                Ok(n) => {
                    drain_count += 1;
                    trace!(
                        "[USB] drain_pipes: drained {} bytes of residual data (attempt {})",
                        n, drain_count
                    );
                    continue;
                }
                Err(_) => break,
            }
        }
        self.timeout = orig_timeout;

        if drain_count > 0 {
            debug!(
                "[USB] drain_pipes: drained IN residual data {} times",
                drain_count
            );
        } else {
            trace!("[USB] drain_pipes: no residual data");
        }
    }

    /// USB bus reset (matching Python device.reset())
    /// Note: nusb has no direct reset_device API,
    /// so this is emulated by closing and reopening
    pub fn reset_device(&mut self) -> Result<(), String> {
        // nusb has no libusb_reset_device equivalent
        // USB reset is usually handled by set_usb_speed + close + reopen in DA reinit
        warn!("[USB] nusb does not support a USB bus reset; skipping (handled by the reinit flow)");
        Ok(())
    }

    /// Get a mutable reference to the nusb Interface
    pub(crate) fn interface_mut(&mut self) -> Option<&mut nusb::Interface> {
        self.interface.as_mut()
    }

    /// Get the cached bulk IN endpoint
    pub(crate) fn in_endpoint_mut(
        &mut self,
    ) -> Option<&mut nusb::Endpoint<nusb::transfer::Bulk, nusb::transfer::In>> {
        self.in_ep_handle.as_mut()
    }

    /// Get the cached bulk OUT endpoint
    pub(crate) fn out_endpoint_mut(
        &mut self,
    ) -> Option<&mut nusb::Endpoint<nusb::transfer::Bulk, nusb::transfer::Out>> {
        self.out_ep_handle.as_mut()
    }

    /// Get a reference to the control transfer Interface
    pub(crate) fn control_iface(&self) -> Option<&nusb::Interface> {
        self.control_interface.as_ref()
    }
}

impl Drop for UsbDevice {
    fn drop(&mut self) {
        self.close();
    }
}
