//! `mtkvdev` — run the virtual MTK device standalone.
//!
//! ```text
//! mtkvdev list
//! mtkvdev info --profile v5-clean
//! mtkvdev serve --profile v5-clean --listen 127.0.0.1:5555
//! mtkvdev serial --profile v5-clean [--link /dev/ttyACM99]
//! mtkvdev usbip --profile v5-clean --listen 0.0.0.0:3240
//! ```

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use mtkvdev::{DeviceProfile, VirtualDevice};
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "mtkvdev", version, about = "Offline MediaTek virtual device")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List built-in device profiles
    List,
    /// Print a profile summary
    Info {
        #[arg(long, default_value = "v5-clean")]
        profile: String,
    },
    /// Serve the byte-stream protocol over TCP or stdio
    Serve {
        #[arg(long, default_value = "v5-clean")]
        profile: String,
        /// Listen address (TCP); omit for stdio mode
        #[arg(long)]
        listen: Option<String>,
        /// Persist flash contents to this file across sessions
        #[arg(long)]
        state: Option<PathBuf>,
    },
    /// Expose the device as a virtual serial port (POSIX pty)
    Serial {
        #[arg(long, default_value = "v5-clean")]
        profile: String,
        /// Optional symlink such as /dev/ttyACM99 (needs write access to the directory)
        #[arg(long)]
        link: Option<PathBuf>,
        /// Keep running until Ctrl-C
        #[arg(long)]
        hold: bool,
    },
    /// Expose one or more virtual USB devices over USB/IP (needs kernel vhci-hcd on the client)
    Usbip {
        /// Repeat --profile to export multiple devices concurrently (busid 1-1, 1-2, ...)
        #[arg(long, default_value = "v5-clean")]
        profile: Vec<String>,
        #[arg(long, default_value = "0.0.0.0:3240")]
        listen: SocketAddr,
    },
}

fn load_profile(profile: &str) -> Result<VirtualDevice> {
    if std::path::Path::new(profile).is_file() {
        let text = std::fs::read_to_string(profile).with_context(|| format!("read {profile}"))?;
        VirtualDevice::profile_text(&text).map_err(anyhow::Error::msg)
    } else {
        VirtualDevice::from_preset(profile)
            .ok_or_else(|| anyhow::anyhow!("unknown profile `{profile}` (see `mtkvdev list`)"))
    }
}

fn apply_state(dev: &mut VirtualDevice, state: &Option<PathBuf>) -> Result<()> {
    if let Some(p) = state
        && p.is_file()
    {
        dev.load_state(&p.to_string_lossy())
            .map_err(anyhow::Error::msg)?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::List => {
            for name in DeviceProfile::ALL_PRESETS {
                println!("{name}");
            }
        }
        Cmd::Info { profile } => {
            let dev = load_profile(&profile)?;
            let p = &dev.profile;
            println!(
                "name={} chip=0x{:04X} hw_sub=0x{:04X} v6={} safety=0x{:X} user_bytes={} partitions={}",
                p.name,
                p.hw_code,
                p.hw_sub,
                p.v6,
                p.safety,
                p.storage.user,
                p.partitions.len()
            );
        }
        Cmd::Serve {
            profile,
            listen,
            state,
        } => {
            let mut dev = load_profile(&profile)?;
            apply_state(&mut dev, &state)?;
            match listen {
                Some(addr) => {
                    let listener = std::net::TcpListener::bind(&addr)
                        .with_context(|| format!("bind {addr}"))?;
                    let bound = listener.local_addr().map(|a| a.to_string()).unwrap_or(addr);
                    eprintln!("mtkvdev: listening on {bound} (profile {profile})");
                    mtkvdev::bridge::serve_tcp(listener, move || {
                        let mut d = load_profile(&profile).map_err(|e| e.to_string())?;
                        apply_state(&mut d, &state).map_err(|e| e.to_string())?;
                        Ok(d)
                    })
                    .context("serve_tcp")?;
                }
                None => {
                    let mut stdin = std::io::stdin().lock();
                    let mut stdout = std::io::stdout().lock();
                    let stats = mtkvdev::bridge::pump(&mut dev, &mut stdin, &mut stdout)
                        .context("stdio pump")?;
                    if let Some(p) = &state {
                        let _ = dev.save_state(&p.to_string_lossy());
                    }
                    eprintln!(
                        "mtkvdev: session closed ({} bytes in, {} bytes out)",
                        stats.host_to_device, stats.device_to_host
                    );
                }
            }
        }
        Cmd::Serial {
            profile,
            link,
            hold,
        } => {
            let dev = load_profile(&profile)?;
            #[cfg(all(feature = "serial", any(target_os = "linux", target_os = "android")))]
            {
                let (serial, link_path) = match &link {
                    Some(l) => {
                        let (s, p) = mtkvdev::os::serial::VirtualSerial::with_link(dev, l)
                            .with_context(|| {
                                format!("create virtual serial link {}", l.display())
                            })?;
                        (s, Some(p))
                    }
                    None => {
                        let s = mtkvdev::os::serial::VirtualSerial::new(dev)
                            .context("create virtual serial port")?;
                        (s, None)
                    }
                };
                println!("slave={}", serial.slave.display());
                if let Some(p) = &link_path {
                    println!("link={}", p.display());
                }
                eprintln!(
                    "mtkvdev: serial port ready on {} (profile {profile})",
                    serial.slave.display()
                );
                if hold {
                    loop {
                        std::thread::sleep(std::time::Duration::from_secs(60));
                    }
                }
                drop(serial);
            }
            #[cfg(not(all(feature = "serial", any(target_os = "linux", target_os = "android"))))]
            {
                let _ = (dev, link, hold);
                anyhow::bail!("mtkvdev virtual serial is only available on unix-like hosts");
            }
        }
        Cmd::Usbip { profile, listen } => {
            #[cfg(feature = "usbip")]
            {
                let busids: Vec<String> = (1..=profile.len()).map(|i| format!("1-{i}")).collect();
                eprintln!(
                    "mtkvdev: USB/IP server on {listen} ({} device(s), busid {}, VID 0x{:04X} PID 0x{:04X}) — attach with `usbip attach -r <host> -b <busid>`",
                    profile.len(),
                    busids.join(","),
                    mtkvdev::os::usbip::VID,
                    mtkvdev::os::usbip::PID
                );
                mtkvdev::os::usbip::run(&profile, listen).context("usbip server")?;
            }
            #[cfg(not(feature = "usbip"))]
            {
                let _ = (profile, listen);
                anyhow::bail!("mtkvdev was built without the `usbip` feature");
            }
        }
    }
    Ok(())
}
