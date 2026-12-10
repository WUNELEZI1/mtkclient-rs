//! `serial`: enumerate local serial/COM ports (offline command, no phone connection).
//!
//! Useful for diagnosing "device not in BROM/Preloader mode", "COM port in use", "ghost ports", etc.
//! Data mapping and formatting are pure functions (unit-testable); real serialport enumeration touches the system only in `list_ports()`.

/// Serial port type (aligned with the serialport enum, defined independently for unit tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortKind {
    Usb,
    Bluetooth,
    Pci,
    Other,
}

impl PortKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Usb => "USB",
            Self::Bluetooth => "BT",
            Self::Pci => "PCI",
            Self::Other => "?",
        }
    }
}

/// Displayable information for one serial port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortInfo {
    pub name: String,
    pub kind: PortKind,
    pub vid: Option<u16>,
    pub pid: Option<u16>,
    pub product: Option<String>,
}

impl PortInfo {
    /// Whether it is an MTK BROM/Preloader device (VID=0x0E8D).
    pub fn is_mtk(&self) -> bool {
        self.vid == Some(0x0E8D)
    }

    /// Whether it is an MTK Preloader VCOM (VID=0x0E8D, PID=0x2000).
    pub fn is_mtk_preloader(&self) -> bool {
        self.vid == Some(0x0E8D) && self.pid == Some(0x2000)
    }
}

/// Map from serialport enumeration results to a testable structure (pure function).
pub fn map_serialport_ports(ports: &[serialport::SerialPortInfo]) -> Vec<PortInfo> {
    ports
        .iter()
        .map(|p| match &p.port_type {
            serialport::SerialPortType::UsbPort(info) => PortInfo {
                name: p.port_name.clone(),
                kind: PortKind::Usb,
                vid: Some(info.vid),
                pid: Some(info.pid),
                product: info.product.clone(),
            },
            serialport::SerialPortType::BluetoothPort => PortInfo {
                name: p.port_name.clone(),
                kind: PortKind::Bluetooth,
                vid: None,
                pid: None,
                product: None,
            },
            serialport::SerialPortType::PciPort => PortInfo {
                name: p.port_name.clone(),
                kind: PortKind::Pci,
                vid: None,
                pid: None,
                product: None,
            },
            _ => PortInfo {
                name: p.port_name.clone(),
                kind: PortKind::Other,
                vid: None,
                pid: None,
                product: None,
            },
        })
        .collect()
}

/// Actually enumerate system serial ports.
pub fn list_ports() -> Result<Vec<PortInfo>, String> {
    let ports = serialport::available_ports()
        .map_err(|e| format!("Serial port enumeration failed: {}", e))?;
    Ok(map_serialport_ports(&ports))
}

/// Format as table text (pure function, unit-testable).
pub fn format_port_table(ports: &[PortInfo]) -> String {
    let mut out = String::new();
    if ports.is_empty() {
        out.push_str("No serial devices found.\n");
        out.push_str("Tip: make sure the device is in BROM (Volume+Power) or Preloader mode and drivers are installed.\n");
        return out;
    }
    out.push_str(&format!("Found {} serial port(s):\n", ports.len()));
    out.push_str("  Port            Type  VID:PID      ID                         MTK\n");
    for p in ports {
        let vidpid = match (p.vid, p.pid) {
            (Some(v), Some(pid)) => format!("{:04X}:{:04X}", v, pid),
            _ => "—".to_string(),
        };
        let product = p.product.as_deref().unwrap_or("");
        let mtk = if p.is_mtk_preloader() {
            "Preloader"
        } else if p.is_mtk() {
            "MTK"
        } else {
            ""
        };
        out.push_str(&format!(
            "  {:<16} {:<4} {:<12} {:<24} {}\n",
            p.name,
            p.kind.as_str(),
            vidpid,
            product,
            mtk
        ));
    }
    out
}

/// Command entry.
pub fn cmd_serial() -> Result<(), Box<dyn std::error::Error>> {
    let ports = list_ports()?;
    print!("{}", format_port_table(&ports));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtk_detection() {
        let preloader = PortInfo {
            name: "COM3".into(),
            kind: PortKind::Usb,
            vid: Some(0x0E8D),
            pid: Some(0x2000),
            product: Some("MTK USB Modem".into()),
        };
        assert!(preloader.is_mtk());
        assert!(preloader.is_mtk_preloader());

        let brom = PortInfo {
            pid: Some(0x0003),
            ..preloader.clone()
        };
        assert!(brom.is_mtk());
        assert!(!brom.is_mtk_preloader());

        let other = PortInfo {
            vid: Some(0x1234),
            ..preloader
        };
        assert!(!other.is_mtk());
    }

    #[test]
    fn format_empty_ports() {
        let text = format_port_table(&[]);
        assert!(text.contains("No serial devices found"));
        assert!(text.contains("drivers are installed"));
    }

    #[test]
    fn format_table_shows_mtk_tag() {
        let ports = vec![PortInfo {
            name: "COM7".into(),
            kind: PortKind::Usb,
            vid: Some(0x0E8D),
            pid: Some(0x2000),
            product: Some("Preloader".into()),
        }];
        let text = format_port_table(&ports);
        assert!(text.contains("COM7"));
        assert!(text.contains("0E8D:2000"));
        assert!(text.contains("Preloader"));
    }
}
