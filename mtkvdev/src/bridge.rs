//! Transport bridges: expose a [`VirtualDevice`] over stdio or TCP so the
//! emulator can run as a separate process (`mtkvdev serve`).

use crate::{StreamPort, VirtualDevice};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

/// Result of a bridge session (bytes in/out).
#[derive(Debug, Default, Clone, Copy)]
pub struct BridgeStats {
    pub host_to_device: u64,
    pub device_to_host: u64,
}

/// Pump bytes between `input`/`output` and `dev` until `input` reaches EOF.
/// Device output is flushed after every input chunk so a blocked host always
/// makes progress.
pub fn pump<R: Read, W: Write>(
    dev: &mut VirtualDevice,
    input: &mut R,
    output: &mut W,
) -> std::io::Result<BridgeStats> {
    let mut stats = BridgeStats::default();
    let mut buf = [0u8; 4096];
    let mut out = [0u8; 4096];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        stats.host_to_device += n as u64;
        if dev.write(&buf[..n]).is_err() {
            break;
        }
        loop {
            match dev.read(&mut out) {
                Ok(m) if m > 0 => {
                    output.write_all(&out[..m])?;
                    output.flush()?;
                    stats.device_to_host += m as u64;
                }
                _ => break,
            }
        }
    }
    Ok(stats)
}

/// Serve a device on a TCP listener; every accepted connection gets a fresh
/// virtual device from `make`. Blocks forever.
pub fn serve_tcp<F>(listener: TcpListener, make: F) -> std::io::Result<()>
where
    F: Fn() -> Result<VirtualDevice, String> + Clone + Send + Sync + 'static,
{
    for conn in listener.incoming() {
        let stream = match conn {
            Ok(s) => s,
            Err(_) => continue,
        };
        let make = make.clone();
        std::thread::spawn(move || {
            let _ = handle_conn(stream, make);
        });
    }
    Ok(())
}

fn handle_conn<F>(stream: TcpStream, make: F) -> std::io::Result<()>
where
    F: Fn() -> Result<VirtualDevice, String>,
{
    let mut dev = match make() {
        Ok(d) => d,
        Err(_) => return Ok(()),
    };
    let mut input = stream.try_clone()?;
    let mut output = stream;
    pump(&mut dev, &mut input, &mut output).map(|_| ())
}
