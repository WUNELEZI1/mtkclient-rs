//! `serial`：列举本机串口/COM 设备（离线命令，无需连接手机）。
//!
//! 用途：排查"设备没进 BROM/Preloader 模式"、"COM 口被占用"、"幽灵口"等问题。
//! 数据映射与格式化是纯函数，可单测；真正的 serialport 枚举只在 `list_ports()` 触达系统。

/// 串口类型（与 serialport 的枚举对齐，但独立定义以便单测）。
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

/// 一个串口的可展示信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortInfo {
    pub name: String,
    pub kind: PortKind,
    pub vid: Option<u16>,
    pub pid: Option<u16>,
    pub product: Option<String>,
}

impl PortInfo {
    /// 是否为 MTK BROM/Preloader 设备（VID=0x0E8D）。
    pub fn is_mtk(&self) -> bool {
        self.vid == Some(0x0E8D)
    }

    /// 是否为 MTK Preloader VCOM（VID=0x0E8D, PID=0x2000）。
    pub fn is_mtk_preloader(&self) -> bool {
        self.vid == Some(0x0E8D) && self.pid == Some(0x2000)
    }
}

/// 从 serialport 的枚举结果映射到可测试结构（纯函数）。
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

/// 真正枚举系统串口。
pub fn list_ports() -> Result<Vec<PortInfo>, String> {
    let ports = serialport::available_ports().map_err(|e| format!("枚举串口失败: {}", e))?;
    Ok(map_serialport_ports(&ports))
}

/// 格式化为表格文本（纯函数，单测可验证）。
pub fn format_port_table(ports: &[PortInfo]) -> String {
    let mut out = String::new();
    if ports.is_empty() {
        out.push_str("未发现任何串口设备。\n");
        out.push_str("提示：确认设备已进入 BROM（音量键+电源）或 Preloader 模式，且驱动已安装。\n");
        return out;
    }
    out.push_str(&format!("发现 {} 个串口：\n", ports.len()));
    out.push_str("  端口            类型  VID:PID      标识                       MTK\n");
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

/// 命令入口。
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
        assert!(text.contains("未发现任何串口"));
        assert!(text.contains("驱动已安装"));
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
