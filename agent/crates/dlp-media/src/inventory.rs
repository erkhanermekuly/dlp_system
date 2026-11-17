//! What is known of the medium behind a volume (US-01): the serial number, the model and the device path of its
//! disk, and whether it is connected by USB — as the management instrumentation of Windows (WMI) tells it.
//!
//! The trusted list and the access grants of the server are keyed by these very strings, so they are read with
//! the queries of the C# agent and trimmed the same way: a medium trusted before the upgrade stays trusted.
//! Nothing is inferred: a medium the system tells nothing about has no serial number and is «unknown».

use serde_json::{Map, Value};

/// The description every medium starts with; `path` is the volume as the caller named it («E:\»).
fn unknown(volume: &str) -> Map<String, Value> {
    let mut device = Map::new();
    device.insert("path".into(), volume.into());
    device.insert("device_type".into(), "removable_storage".into());
    device.insert("transport".into(), "unknown".into());
    device.insert("trust_status".into(), "unknown".into());
    device.insert("enforcement_status".into(), "audit".into());
    device
}

/// «usb» for a disk the system says is connected by USB; anything else is not vouched for.
#[cfg(any(windows, test))]
fn transport(interface: Option<&str>) -> &'static str {
    if interface.is_some_and(|interface| interface.eq_ignore_ascii_case("USB")) {
        "usb"
    } else {
        "unverified"
    }
}

/// Whether a logical disk of the system («E:») is the volume the caller asked about («e:\»).
#[cfg(any(windows, test))]
fn same_volume(logical_disk: &str, volume: &str) -> bool {
    let (logical_disk, volume) = (logical_disk.trim_end_matches('\\'), volume.trim_end_matches('\\'));
    crate::rules::lower(logical_disk) == crate::rules::lower(volume)
}

#[cfg(windows)]
mod imp {
    use serde::Deserialize;
    use serde_json::{Map, Value};
    use wmi::{COMLibrary, WMIConnection, WMIError, WMIResult};

    use super::{same_volume, transport};

    /// The answer of COM to a thread that already uses it in its other mode (`RPC_E_CHANGED_MODE`).
    const OTHER_MODE: i32 = 0x8001_0106_u32 as i32;

    /// COM for the calling thread: every thread that asks the instrumentation has to have it.
    fn com() -> WMIResult<COMLibrary> {
        match COMLibrary::new() {
            // SAFETY: the refusal itself says COM is initialised on this thread, by whoever owns the thread; it
            // stays so for the time of the one query made here. The instrumentation answers in either mode.
            Err(WMIError::HResultError { hres }) if hres == OTHER_MODE => Ok(unsafe { COMLibrary::assume_initialized() }),
            other => other,
        }
    }

    /// Where an object of the instrumentation is, for asking what is associated with it. An object read with
    /// chosen properties only (the disks) carries no full path, only the path relative to its namespace.
    fn place<'a>(full: &'a Option<String>, relative: &'a Option<String>) -> Option<&'a str> {
        full.as_deref().or(relative.as_deref()).filter(|path| !path.is_empty())
    }

    #[derive(Deserialize)]
    struct Disk {
        #[serde(rename = "__PATH")]
        full_path: Option<String>,
        #[serde(rename = "__RELPATH")]
        relative_path: Option<String>,
        #[serde(rename = "SerialNumber")]
        serial: Option<String>,
        #[serde(rename = "Model")]
        model: Option<String>,
        #[serde(rename = "InterfaceType")]
        interface: Option<String>,
        #[serde(rename = "PNPDeviceID")]
        pnp_device_id: Option<String>,
    }

    #[derive(Deserialize)]
    struct Partition {
        #[serde(rename = "__PATH")]
        full_path: Option<String>,
        #[serde(rename = "__RELPATH")]
        relative_path: Option<String>,
    }

    #[derive(Deserialize)]
    struct LogicalDisk {
        #[serde(rename = "DeviceID")]
        device_id: Option<String>,
    }

    /// The disk whose partition carries the volume: disks, their partitions, the logical disks of each — the walk
    /// the C# agent made through the same associations.
    fn find(volume: &str, device: &mut Map<String, Value>) -> WMIResult<()> {
        let system = WMIConnection::new(com()?)?;
        let disks: Vec<Disk> = system.raw_query("SELECT DeviceID,SerialNumber,Model,InterfaceType,PNPDeviceID FROM Win32_DiskDrive")?;
        for disk in disks {
            let Some(disk_path) = place(&disk.full_path, &disk.relative_path) else { continue };
            let partitions: Vec<Partition> = system.raw_query(format!("ASSOCIATORS OF {{{disk_path}}} WHERE ResultClass = Win32_DiskPartition"))?;
            for partition in partitions {
                let Some(partition_path) = place(&partition.full_path, &partition.relative_path) else { continue };
                let logical: Vec<LogicalDisk> = system.raw_query(format!("ASSOCIATORS OF {{{partition_path}}} WHERE ResultClass = Win32_LogicalDisk"))?;
                if !logical.iter().any(|disk| disk.device_id.as_deref().is_some_and(|id| same_volume(id, volume))) {
                    continue;
                }
                device.insert("model".into(), disk.model.as_deref().unwrap_or("").trim().into());
                device.insert("serial".into(), disk.serial.as_deref().unwrap_or("").trim().into());
                device.insert("pnp_device_id".into(), disk.pnp_device_id.as_deref().unwrap_or("").into());
                device.insert("transport".into(), transport(disk.interface.as_deref()).into());
                return Ok(());
            }
        }
        Ok(())
    }

    pub fn fill(volume: &str, device: &mut Map<String, Value>) {
        if let Err(error) = find(volume, device) {
            // The instrumentation service is stopped or refuses: the medium stays «unknown», which no list trusts.
            log::warn!("The medium behind a volume could not be described ({error})");
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use serde_json::{Map, Value};

    // Stage 2 (Linux, macOS) brings what those systems tell about a medium; until then it stays «unknown».
    pub fn fill(_volume: &str, _device: &mut Map<String, Value>) {}
}

/// What the system tells about the medium behind a volume («E:\»): `path`, `device_type`, `transport` («usb»,
/// «unverified», «unknown»), `trust_status`, `enforcement_status` and, when the disk was found, `model`,
/// `serial`, `pnp_device_id`. The details of the event «usb.volume_connected» are exactly this.
pub fn describe(volume: &str) -> Map<String, Value> {
    let mut device = unknown(volume);
    imp::fill(volume, &mut device);
    device
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_volume_the_system_tells_nothing_about_is_unknown_and_has_no_serial() {
        let device = describe(r"?:\");
        assert_eq!(
            Value::Object(device),
            json!({"path": r"?:\", "device_type": "removable_storage", "transport": "unknown", "trust_status": "unknown", "enforcement_status": "audit"})
        );
    }

    #[test]
    fn only_a_disk_the_system_calls_usb_is_reported_as_usb() {
        assert_eq!(transport(Some("USB")), "usb");
        assert_eq!(transport(Some("usb")), "usb");
        assert_eq!(transport(Some("SCSI")), "unverified");
        assert_eq!(transport(None), "unverified");
    }

    #[test]
    fn a_volume_is_recognised_with_or_without_its_backslash_and_in_any_case() {
        assert!(same_volume("E:", r"E:\"));
        assert!(same_volume("E:", "e:"));
        assert!(!same_volume("E:", r"F:\"));
    }

    /// The disk of the system drive is a disk like any other for the instrumentation: its description is read the
    /// way the description of a medium is. (A removable medium itself cannot be plugged in by a test.)
    #[cfg(windows)]
    #[test]
    fn the_disk_behind_the_system_drive_is_described_by_the_instrumentation_of_windows() {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let device = describe(&format!("{drive}\\"));
        assert_eq!(device["path"], json!(format!("{drive}\\")));
        assert_eq!(device["device_type"], json!("removable_storage"));
        let model = device.get("model").and_then(Value::as_str).expect("the disk of the system drive was not found");
        assert!(!model.is_empty() && model == model.trim());
        assert!(device["pnp_device_id"].as_str().is_some_and(|id| id.contains('\\')));
        assert!(device["serial"].is_string());
        assert!(matches!(device["transport"].as_str(), Some("usb" | "unverified")));
        // The order of the fields is the one the C# agent sent: what was known at once first, the disk after it.
        let names: Vec<&str> = device.keys().map(String::as_str).collect();
        assert_eq!(names, ["path", "device_type", "transport", "trust_status", "enforcement_status", "model", "serial", "pnp_device_id"]);
    }
}
