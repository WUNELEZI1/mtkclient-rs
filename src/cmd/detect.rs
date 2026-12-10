//! Preloader serial-port sniffing mode.
//!
//! `zyb detect` — wait for the Preloader COM port, then dump all serial data to the screen.
//! Used to analyze the MTK Preloader UART protocol (e.g. MABT's CMD BootAsFASTBOOT).

use log::info;
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::preloader::transport::{BromPortResult, SerialPortTransport};

/// Known MTK Preloader command bytes (matches the mtk_preloader.py Cmd enum)
const KNOWN_CMDS: &[(&str, u8)] = &[
    ("SEND_PARTITION_DATA", 0x70),
    ("JUMP_TO_PARTITION", 0x71),
    ("CHECK_USB_CMD", 0x72),
    ("STAY_STILL", 0x80),
    ("CMD_88", 0x88),
    ("CMD_READ16_A2", 0xA2),
    ("I2C_INIT", 0xB0),
    ("I2C_DEINIT / JUMP_MAUI", 0xB1),
    ("I2C_WRITE8", 0xB2),
    ("I2C_READ8", 0xB3),
    ("I2C_SET_SPEED", 0xB4),
    ("I2C_INIT_EX", 0xB6),
    ("I2C_WRITE8_EX / READY", 0xB8),
    ("I2C_READ8_EX", 0xB9),
    ("I2C_SET_SPEED_EX", 0xBA),
    ("GET_MAUI_FW_VER", 0xBF),
    ("OLD_SLA_SEND_AUTH", 0xC1),
    ("OLD_SLA_GET_RN", 0xC2),
    ("OLD_SLA_VERIFY_RN", 0xC3),
    ("PWR_INIT", 0xC4),
    ("PWR_DEINIT", 0xC5),
    ("PWR_READ16", 0xC6),
    ("PWR_WRITE16", 0xC7),
    ("CMD_C8 / EXT_CMD_GATE", 0xC8),
    ("READ16", 0xD0),
    ("READ32", 0xD1),
    ("WRITE16", 0xD2),
    ("WRITE16_NO_ECHO", 0xD3),
    ("WRITE32", 0xD4),
    ("JUMP_DA", 0xD5),
    ("JUMP_BL", 0xD6),
    ("SEND_DA", 0xD7),
    ("GET_TARGET_CONFIG", 0xD8),
    ("SEND_ENV_PREPARE", 0xD9),
    ("BROM_REG_ACCESS", 0xDA),
    ("UART1_LOG_EN", 0xDB),
    ("UART1_SET_BAUDRATE", 0xDC),
    ("BROM_DEBUGLOG", 0xDD),
    ("JUMP_DA64", 0xDE),
    ("GET_BROM_LOG_NEW", 0xDF),
    ("SEND_CERT", 0xE0),
    ("GET_ME_ID", 0xE1),
    ("SEND_AUTH", 0xE2),
    ("SLA", 0xE3),
    ("CMD_E4", 0xE4),
    ("CMD_E5", 0xE5),
    ("CMD_E6", 0xE6),
    ("GET_SOC_ID", 0xE7),
    ("CMD_E8", 0xE8),
    ("ZEROIZATION", 0xF0),
    ("GET_PL_CAP", 0xFB),
    ("CMD_FA", 0xFA),
    ("GET_HW_SW_VER", 0xFC),
    ("GET_HW_CODE", 0xFD),
    ("GET_BL_VER", 0xFE),
    ("GET_VERSION", 0xFF),
];

fn describe_cmd(byte: u8) -> String {
    for (name, cmd) in KNOWN_CMDS {
        if *cmd == byte {
            return format!("0x{:02X} ({})", byte, name);
        }
    }
    format!("0x{:02X} (unknown)", byte)
}

/// Sniffing mode: wait for the Preloader COM port and capture all serial data
pub fn cmd_detect() -> Result<(), Box<dyn std::error::Error>> {
    info!("=== Preloader serial probe mode ===");
    info!("Waiting for MTK Preloader device (VID=0E8D, PID=2000)...");

    let port_result = loop {
        match SerialPortTransport::find_brom_port() {
            Some(r) => break r,
            None => {
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    };

    let port_name = match port_result {
        BromPortResult::SerialPort(name) => name,
        BromPortResult::WinUsbDevice => {
            return Err("WinUSB device detected; detect requires Preloader serial mode".into());
        }
    };

    info!("Found Preloader device: {}", port_name);
    info!("Baud rate: 115200, 8N1, no flow control");
    info!("");
    info!("=== Capturing serial data (Ctrl+C to exit) ===");
    info!("Receiving data: << HEX | ASCII");
    info!("");
    info!("Interactive keys:");
    info!("  Enter     = send Preloader handshake (0xA0,0x0A,0x50,0x05)");
    info!("  h         = send 0xD6 (JUMP_BL)");
    info!("  f         = send 0xD6 (JUMP_BL) - same as h");
    info!("  d         = send 0xD5 (JUMP_DA)");
    info!("  b         = send 0xD7 (SEND_DA)");
    info!("  8         = send 0xC8 (EXT_CMD_GATE)");
    info!("  q / Ctrl+C = exit");
    info!("Tip: you can use MTK Bypass Tool to send commands and observe protocol frames");
    info!(
        "      Note: the serial port is exclusive; MABT and this tool cannot open the same COM port at once"
    );

    let mut port = serialport::new(&port_name, 115200)
        .timeout(Duration::from_millis(50))
        .data_bits(serialport::DataBits::Eight)
        .stop_bits(serialport::StopBits::One)
        .parity(serialport::Parity::None)
        .flow_control(serialport::FlowControl::None)
        .open()
        .map_err(|e| format!("Cannot open serial port {}: {}", port_name, e))?;

    let mut read_buf = [0u8; 4096];
    let exit_flag = Arc::new(AtomicBool::new(false));

    // stdin reader thread
    let exit_clone = Arc::clone(&exit_flag);
    let stdin_thread = std::thread::spawn(move || {
        let mut stdin_buf = [0u8; 1];
        let stdin = std::io::stdin();
        let mut stdin_lock = stdin.lock();
        loop {
            if exit_clone.load(Ordering::Relaxed) {
                break;
            }
            match stdin_lock.read(&mut stdin_buf) {
                Ok(1) => {
                    let ch = stdin_buf[0];
                    // Pass the keypress to the main thread via a channel.
                    // Simplified: send to the serial port here directly
                    // (the port cannot be shared across threads, hence the global stdin_cmd)
                    STDIN_CMD.store(ch, Ordering::Release);
                }
                _ => break,
            }
        }
    });

    loop {
        // Non-blocking serial read
        match port.read(&mut read_buf) {
            Ok(n) if n > 0 => {
                let data = &read_buf[..n];
                let hex: Vec<String> = data.iter().map(|b| format!("{:02X}", b)).collect();
                let ascii: String = data
                    .iter()
                    .map(|&b| {
                        if b.is_ascii_graphic() || b == b' ' {
                            b as char
                        } else {
                            '.'
                        }
                    })
                    .collect();
                eprintln!("<< [{}] {} | {}", n, hex.join(" "), ascii);
                // Try to parse a known command
                if n == 1 {
                    eprintln!("   parse: {}", describe_cmd(data[0]));
                }
            }
            _ => {}
        }

        // Check stdin input
        let cmd_byte = STDIN_CMD.swap(0, Ordering::AcqRel);
        if cmd_byte != 0 {
            match cmd_byte {
                b'\r' | b'\n' => {
                    let handshake = [0xA0u8, 0x0A, 0x50, 0x05];
                    eprintln!(
                        ">> send Preloader handshake: {}",
                        handshake
                            .iter()
                            .map(|b| format!("{:02X}", b))
                            .collect::<Vec<_>>()
                            .join(" ")
                    );
                    let _ = port.write_all(&handshake);
                    let _ = port.flush();
                }
                b'h' | b'f' => {
                    eprintln!(">> send 0xD6 (JUMP_BL)");
                    let _ = port.write_all(&[0xD6]);
                    let _ = port.flush();
                }
                b'd' => {
                    eprintln!(">> send 0xD5 (JUMP_DA)");
                    let _ = port.write_all(&[0xD5]);
                    let _ = port.flush();
                }
                b'b' => {
                    eprintln!(">> send 0xD7 (SEND_DA)");
                    let _ = port.write_all(&[0xD7]);
                    let _ = port.flush();
                }
                b'8' => {
                    eprintln!(">> send 0xC8 (EXT_CMD_GATE)");
                    let _ = port.write_all(&[0xC8]);
                    let _ = port.flush();
                }
                b'q' => {
                    eprintln!("\nexiting probe mode");
                    break;
                }
                other => {
                    // User types an arbitrary hex byte pair, e.g. "DC" sends 0xDC
                    eprintln!(
                        "   Unknown key 0x{:02X} ('{}'); ignoring",
                        other, other as char
                    );
                }
            }
        }

        // Ctrl+C detection
        if crate::cancel::requested() {
            eprintln!("\nCtrl+C detected; exiting probe mode");
            break;
        }

        std::thread::sleep(Duration::from_millis(1));
    }

    exit_flag.store(true, Ordering::Relaxed);
    let _ = stdin_thread.join();

    Ok(())
}

/// Global stdin keypress handoff (stdin thread → main thread)
static STDIN_CMD: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
