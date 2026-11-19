//! US-08 (ТЗ 2.1, 7.6, «Ж»): phones (MTP and other portable devices), Bluetooth and drives that write discs. They do not
//! appear as volumes, so the watch of removable volumes does not see them. The agent looks at the present devices of
//! these classes every few seconds and tells the server of each one that came or went: «device.connected» and
//! «device.disconnected» with the kind, the name and the identifier of the device. Devices present when the agent starts
//! are taken as the starting point, not reported. Registration only: refusing such a device needs the restriction of
//! device installation of Windows and its acceptance test, as for removable disks.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{json, Value};

use dlp_core::stop::StopToken;
use dlp_core::Emit;

/// How often the present devices are looked at.
const LOOK: Duration = Duration::from_secs(10);
/// How often a source that cannot be read is tried again.
const RETRY: Duration = Duration::from_secs(300);

/// A present device of a watched class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub id: String,
    pub name: String,
    /// The class of Windows: WPD, Bluetooth, CDROM.
    pub class: String,
}

/// What a class of Windows is called in the events.
pub fn kind(class: &str) -> Option<&'static str> {
    match class.to_ascii_lowercase().as_str() {
        "wpd" => Some("phone"),
        "bluetooth" => Some("bluetooth"),
        "cdrom" => Some("optical"),
        _ => None,
    }
}

/// Where the present devices come from: the instrumentation of Windows, or another source in the tests.
pub trait DeviceSource: Send + Sync {
    fn present(&self) -> Result<Vec<Device>, String>;
}

fn details(device: &Device) -> Value {
    json!({"device_kind": kind(&device.class).unwrap_or("other"), "device_class": device.class, "device_name": device.name, "device_id": device.id})
}

/// The devices that came and went between two looks.
pub fn changes(before: &BTreeMap<String, Device>, now: &BTreeMap<String, Device>) -> (Vec<Device>, Vec<Device>) {
    let came = now.iter().filter(|(id, _)| !before.contains_key(*id)).map(|(_, device)| device.clone()).collect();
    let went = before.iter().filter(|(id, _)| !now.contains_key(*id)).map(|(_, device)| device.clone()).collect();
    (came, went)
}

/// Whether a present entity is a device a person connects. Bluetooth lists, besides the paired devices themselves
/// («BTHENUM\DEV_…», «BTHLE\DEV_…»), the adapter, its enumerators and a dozen services and profiles of each device:
/// those are left out, so one pair of headphones is one event, not ten.
pub fn watched(device: &Device) -> bool {
    match kind(&device.class) {
        Some("bluetooth") => {
            let id = device.id.to_ascii_uppercase();
            id.starts_with("BTHENUM\\DEV_") || id.starts_with("BTHLE\\DEV_")
        }
        Some(_) => true,
        None => false,
    }
}

fn snapshot(devices: Vec<Device>) -> BTreeMap<String, Device> {
    devices.into_iter().filter(watched).map(|device| (device.id.clone(), device)).collect()
}

/// Watches the devices until `stop`.
pub fn run(source: &dyn DeviceSource, emit: Emit, stop: &StopToken) {
    watch(source, emit, stop, LOOK)
}

fn watch(source: &dyn DeviceSource, emit: Emit, stop: &StopToken, look: Duration) {
    let mut reported = false;
    let mut known = loop {
        match source.present() {
            Ok(devices) => break snapshot(devices),
            Err(error) => {
                if !reported {
                    log::warn!("Phones, Bluetooth and disc drives cannot be watched: {error}");
                    emit("agent.capability_error", json!({"channel": "usb", "reason": "device_watch_unavailable"}), None);
                    reported = true;
                }
                if stop.wait(RETRY) {
                    return;
                }
            }
        }
    };
    while !stop.wait(look) {
        let now = match source.present() {
            Ok(devices) => snapshot(devices),
            Err(error) => {
                log::warn!("Phones, Bluetooth and disc drives could not be looked at: {error}");
                continue;
            }
        };
        let (came, went) = changes(&known, &now);
        for device in &came {
            emit("device.connected", details(device), None);
        }
        for device in &went {
            emit("device.disconnected", details(device), None);
        }
        known = now;
    }
}

#[cfg(windows)]
pub use windows_source::WindowsDevices;

#[cfg(windows)]
mod windows_source {
    use serde::Deserialize;
    use wmi::{COMLibrary, WMIConnection, WMIError, WMIResult};

    use super::{Device, DeviceSource};

    /// The answer of COM to a thread that already uses it in its other mode (`RPC_E_CHANGED_MODE`).
    const OTHER_MODE: i32 = 0x8001_0106_u32 as i32;

    fn com() -> WMIResult<COMLibrary> {
        match COMLibrary::new() {
            // SAFETY: the refusal itself says COM is initialised on this thread; it stays so for the one query made here.
            Err(WMIError::HResultError { hres }) if hres == OTHER_MODE => Ok(unsafe { COMLibrary::assume_initialized() }),
            other => other,
        }
    }

    #[derive(Deserialize)]
    struct Entity {
        #[serde(rename = "DeviceID")]
        id: Option<String>,
        #[serde(rename = "Name")]
        name: Option<String>,
        #[serde(rename = "PNPClass")]
        class: Option<String>,
    }

    /// The present devices of this computer, as the instrumentation of Windows lists them.
    pub struct WindowsDevices;

    impl DeviceSource for WindowsDevices {
        fn present(&self) -> Result<Vec<Device>, String> {
            let system = WMIConnection::new(com().map_err(|error| error.to_string())?).map_err(|error| error.to_string())?;
            let found: Vec<Entity> = system
                .raw_query("SELECT DeviceID,Name,PNPClass FROM Win32_PnPEntity WHERE PNPClass='WPD' OR PNPClass='Bluetooth' OR PNPClass='CDROM'")
                .map_err(|error| error.to_string())?;
            Ok(found
                .into_iter()
                .filter_map(|entity| {
                    Some(Device { id: entity.id?, name: entity.name.unwrap_or_default().trim().to_string(), class: entity.class.unwrap_or_default() })
                })
                .collect())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct Script(Mutex<Vec<Vec<Device>>>);

    impl DeviceSource for Script {
        fn present(&self) -> Result<Vec<Device>, String> {
            let mut steps = self.0.lock().unwrap();
            Ok(if steps.len() > 1 { steps.remove(0) } else { steps[0].clone() })
        }
    }

    fn device(id: &str, class: &str) -> Device {
        Device { id: id.into(), name: format!("Device {id}"), class: class.into() }
    }

    #[test]
    fn a_device_that_comes_or_goes_is_told_and_the_starting_ones_are_not() {
        let before = snapshot(vec![
            device("BTHENUM\\DEV_AFE6B279A306\\9&BFCBF6&0&BLUETOOTHDEVICE_AFE6B279A306", "Bluetooth"),
            device("BTHLEDEVICE\\{0000180F-0000-1000-8000-00805F9B34FB}_DEV_VID&010075", "Bluetooth"),
            device("BTH\\MS_RFCOMM\\8&182CDD2&0&0", "Bluetooth"),
            device("DISK", "DiskDrive"),
        ]);
        assert_eq!(before.len(), 1, "services, enumerators and classes that are not watched are left out");
        let now = snapshot(vec![device("PHONE", "WPD"), device("CD", "CDROM")]);
        let (came, went) = changes(&before, &now);
        assert_eq!(came.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(), ["CD", "PHONE"]);
        assert_eq!(went.len(), 1);
        assert!(went[0].id.starts_with("BTHENUM"));
        assert_eq!(details(&came[1])["device_kind"], "phone");
        assert_eq!(details(&came[0])["device_kind"], "optical");
    }

    #[test]
    fn the_watch_reports_changes_only() {
        let headphones = || device("BTHLE\\DEV_446A302DCB2B\\9&AA77C27&0&446A302DCB2B", "Bluetooth");
        let source = Arc::new(Script(Mutex::new(vec![vec![headphones()], vec![headphones(), device("PHONE", "WPD")], vec![device("PHONE", "WPD")]])));
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = seen.clone();
        let emit: Emit = Arc::new(move |kind: &str, details: Value, _| sink.lock().unwrap().push(format!("{kind}:{}", details["device_id"].as_str().unwrap_or(""))));
        let stop = StopToken::new();
        let watcher = {
            let (source, stop) = (source.clone(), stop.clone());
            std::thread::spawn(move || watch(source.as_ref(), emit, &stop, Duration::from_millis(50)))
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while seen.lock().unwrap().len() < 2 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        stop.stop();
        watcher.join().unwrap();
        assert_eq!(*seen.lock().unwrap(), ["device.connected:PHONE".to_string(), format!("device.disconnected:{}", headphones().id)]);
    }
}
