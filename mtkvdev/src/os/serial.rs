//! Virtual serial port backed by a pseudo-terminal.
//!
//! The slave side is a real tty: `serialport::new(slave, 115200)` (or any
//! termios-based reader) can open it and exchange bytes with the emulated
//! device, exactly like a Preloader/DA serial port. When the process can
//! write to `/dev`, an optional symlink (e.g. `/dev/ttyACM9`) gives it a
//! conventional serial port name.

use crate::{StreamPort, VirtualDevice, port::PortError};
use anyhow::{Context, Result, anyhow};
use nix::fcntl::{OFlag, open};
use nix::poll::{PollFd, PollFlags, poll};
use nix::pty::{PtyMaster, grantpt, posix_openpt, ptsname_r, unlockpt};
use nix::sys::stat::Mode;
use nix::sys::termios::{SetArg, cfmakeraw, tcgetattr, tcsetattr};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

/// A running virtual serial port.
pub struct VirtualSerial {
    /// Path of the slave tty (`/dev/pts/N`), ready to be opened by `serialport`.
    pub slave: PathBuf,
    stop: Arc<AtomicBool>,
    pump: Option<JoinHandle<()>>,
}

impl VirtualSerial {
    /// Create a pty pair and start serving `dev` on the slave side.
    pub fn new(dev: VirtualDevice) -> Result<Self> {
        let master = posix_openpt(OFlag::O_RDWR | OFlag::O_NOCTTY)
            .context("posix_openpt failed (is /dev/ptmx available?)")?;
        grantpt(&master).context("grantpt failed")?;
        unlockpt(&master).context("unlockpt failed")?;
        let slave = PathBuf::from(ptsname_r(&master).context("ptsname failed")?);
        // Put the slave into raw mode so bytes are not line-buffered or echoed
        // by the tty layer (the device protocol is binary).
        let slave_fd = open(
            slave.as_os_str(),
            OFlag::O_RDWR | OFlag::O_NOCTTY,
            Mode::empty(),
        )
        .with_context(|| format!("open slave {}", slave.display()))?;
        if let Ok(mut termios) = tcgetattr(slave_fd) {
            cfmakeraw(&mut termios);
            let _ = tcsetattr(slave_fd, SetArg::TCSANOW, &termios);
        }
        let _ = nix::unistd::close(slave_fd);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let pump = thread::Builder::new()
            .name("mtkvdev-serial".into())
            .spawn(move || pump(&master, dev, &stop_thread))
            .context("spawn serial pump")?;
        Ok(Self {
            slave,
            stop,
            pump: Some(pump),
        })
    }

    /// Create the pty and also expose it under a conventional device name
    /// (e.g. `/dev/ttyACM9`) via a symlink. Returns the symlink path used.
    pub fn with_link(dev: VirtualDevice, link: &Path) -> Result<(Self, PathBuf)> {
        let me = Self::new(dev)?;
        if link.exists() || link.symlink_metadata().is_ok() {
            let _ = std::fs::remove_file(link);
        }
        std::os::unix::fs::symlink(&me.slave, link)
            .with_context(|| format!("symlink {} -> {}", link.display(), me.slave.display()))?;
        Ok((me, link.to_path_buf()))
    }
}

impl Drop for VirtualSerial {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.pump.take() {
            let _ = h.join();
        }
    }
}

fn pump(master: &PtyMaster, mut dev: VirtualDevice, stop: &AtomicBool) {
    let mut host_buf = [0u8; 4096];
    let mut dev_buf = [0u8; 4096];
    while !stop.load(Ordering::SeqCst) {
        let mut fds = [PollFd::new(master.as_raw_fd(), PollFlags::POLLIN)];
        if let Ok(n) = poll(&mut fds, 50)
            && n > 0
            && fds[0]
                .revents()
                .unwrap_or(PollFlags::empty())
                .intersects(PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR)
            && let Ok(n) = nix::unistd::read(master.as_raw_fd(), &mut host_buf)
            && n > 0
        {
            let _ = dev.write(&host_buf[..n]);
        }
        // Always drain whatever the device produced (replies to this or an
        // earlier request).
        loop {
            match dev.read(&mut dev_buf) {
                Ok(m) if m > 0 => {
                    if nix::unistd::write(master.as_raw_fd(), &dev_buf[..m]).is_err() {
                        return;
                    }
                }
                Err(PortError::Timeout) => break,
                Err(_) => break,
                Ok(_) => break,
            }
        }
    }
}

/// Convenience: list the slave path for a freshly created pty without a device.
pub fn probe_slave() -> Result<PathBuf> {
    let master = posix_openpt(OFlag::O_RDWR | OFlag::O_NOCTTY)
        .ok()
        .ok_or_else(|| anyhow!("posix_openpt failed"))?;
    let name = ptsname_r(&master).context("ptsname failed")?;
    Ok(PathBuf::from(name))
}
