//! Serial-port pre-handshake fallback: open COM, init, release, switch to WinUSB.

use super::*;

impl ConnectionManager {
    /// COM port pre-handshake → release → WinUSB takes over
    pub(super) fn serial_handshake_and_switch(
        &self,
        port_name: &str,
        context: &UsbContext,
    ) -> Result<Preloader, String> {
        // 1. Open the serial port
        let transport = SerialPortTransport::new(port_name, 115200)?;
        let mut serial_preloader = Preloader::new(Box::new(transport));

        // 2. Full init: handshake + disable watchdog + fetch hw_code + set chip
        if !serial_preloader
            .init()
            .map_err(|e| format!("Serial init failed: {}", e))?
        {
            return Err("Serial handshake failed".to_string());
        }

        let chip = serial_preloader.chip;
        info!(
            "COM port init succeeded, chip={:?}",
            chip.map(|c| c.hw_code)
        );

        // 3. Release the COM port
        drop(serial_preloader);
        info!("COM port released");

        // 4. wdi-rs switches to WinUSB (uninstall usbser.sys, install WinUSB)
        crate::connection::driver::switch_to_winusb()
            .map_err(|e| format!("Failed to switch to the WinUSB driver: {}", e))?;

        // 5. Wait for re-enumeration (the device re-enumerates after the driver switch)
        std::thread::sleep(Duration::from_secs(USB_REENUM_DELAY_SECS));

        // 6. Open the device via libusb1-sys (poll for 10 seconds)
        let usb_device = self.reconnect_loop(context, UsbStage::Brom)?;
        info!(
            "WinUSB opened: VID={:04X} PID={:04X}",
            usb_device.vid, usb_device.pid
        );

        // 7. Build the Preloader (chip already obtained from the COM port, brom_initialized=true)
        let mut preloader = Preloader::new(Box::new(usb_device));
        preloader.chip = chip;
        preloader.brom_initialized = true;

        Ok(preloader)
    }
}
