//! Operating-system level device simulation.
//!
//! - `serial` (default feature): a POSIX pseudo-terminal that behaves like a
//!   real serial port (termios, `serialport` crate, `/dev/pts/N` or a symlink
//!   such as `/dev/ttyACM9`), backed by the virtual MTK device.
//! - `usbip` (optional feature): a USB/IP server exposing the virtual device
//!   as a real USB device (VID 0x0E8D) that the kernel `vhci-hcd` driver can
//!   attach (`usbip attach -r <host> -b <busid>`).

#[cfg(all(feature = "serial", any(target_os = "linux", target_os = "android")))]
pub mod serial;
#[cfg(feature = "usbip")]
pub mod usbip;
