//! US-02, US-04: «only allowed media» refused by Windows itself. Under a published rule that keeps media that are
//! not allowed away from this computer ([`crate::media_lock`]), the agent writes the documented device installation
//! restrictions of Group Policy: Windows does not install a USB storage device (compatible identifiers
//! `USBSTOR\Disk`, `USBSTOR\RAW`) unless its instance identifier is on the list of allowed devices, and the agent
//! keeps on that list exactly the devices whose serial number the server allows here now. A medium that is not
//! allowed is never mounted — no volume, no second to copy anything — and the person is asked whether to request
//! access, as when a medium is ejected. A device installed before keeps its installation: such a medium is still
//! ejected at once, and its record is removed once it is unplugged, so that the next time it is plugged in Windows
//! asks the policy again.
//!
//! Only with the switch chosen at installation (`DLP_USB_ENFORCEMENT_ENABLED`), as the removable-storage policy.
//! What the agent wrote and what was there before is kept under the protection of the computer, and comes back
//! when the rule is withdrawn; a value somebody else wrote meanwhile is a «conflict» and is not overwritten.

use std::io;
use std::path::Path;

use serde_json::Value;
use time::OffsetDateTime;

use crate::media_lock;

/// The key of the restrictions under `HKEY_LOCAL_MACHINE`.
pub const KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions";
/// The file that remembers what was in the registry before the agent wrote there.
pub const BACKUP_NAME: &str = "device-install-original.bin";
/// How the mechanism is named in events.
pub const MECHANISM: &str = "windows.device_install";
/// The compatible identifiers of USB mass storage the restriction refuses.
pub const DENIED: [&str; 2] = [r"USBSTOR\Disk", r"USBSTOR\RAW"];

/// A USB storage device Windows knows: its instance identifier and whether it is attached now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    pub id: String,
    pub present: bool,
}

/// The serial number in an instance identifier: `USBSTOR\DISK&VEN_X&PROD_Y&REV_1.00\0123ABC&0` → `0123ABC`. A device
/// without a serial number of its own gets an identifier Windows makes up («7&2a1b3c4d&0»): "".
pub fn serial_of(id: &str) -> String {
    let last = id.rsplit('\\').next().unwrap_or("");
    if last.as_bytes().get(1) == Some(&b'&') {
        return String::new();
    }
    match last.rsplit_once('&') {
        Some((serial, index)) if !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()) => serial.to_string(),
        _ => last.to_string(),
    }
}

/// The maker and the product an instance identifier names: `DISK&VEN_KINGSTON&PROD_DATATRAVELER_3.0` → «Kingston
/// DataTraveler 3.0» as written there, with spaces for underscores.
pub fn model_of(id: &str) -> String {
    let middle = id.split('\\').nth(1).unwrap_or("");
    let field = |name: &str| middle.split('&').find_map(|part| part.strip_prefix(name)).unwrap_or("").replace('_', " ").trim().to_string();
    [field("VEN_"), field("PROD_")].into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join(" ")
}

/// What the restrictions must say: whether USB storage is refused, and the instances allowed (sorted).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub deny: bool,
    pub allow: Vec<String>,
}

/// The restrictions the rules ask for, over the devices Windows knows.
pub fn plan(policies: &[Value], instances: &[Instance], now: OffsetDateTime) -> Plan {
    if !policies.iter().any(media_lock::denies) {
        return Plan::default();
    }
    let mut allow: Vec<String> = instances
        .iter()
        .filter(|instance| {
            let serial = serial_of(&instance.id);
            !serial.is_empty() && !media_lock::refused(policies, &serial, &instance.id, now)
        })
        .map(|instance| instance.id.clone())
        .collect();
    allow.sort();
    allow.dedup();
    Plan { deny: true, allow }
}

/// Brings the restrictions of this computer in line with the plan; the state as [`crate::storage_policy::apply`]
/// tells it.
pub fn apply(plan: &Plan, data_root: &Path) -> io::Result<&'static str> {
    match crate::storage_policy::enforcement_setting() {
        Some(true) => imp::apply_to_system(plan, data_root),
        Some(false) => imp::apply_to_system(&Plan::default(), data_root).map(|state| if state == "audit" { "unsupported" } else { state }),
        None => Ok(if data_root.join(BACKUP_NAME).try_exists()? { "restore_required" } else { "unsupported" }),
    }
}

#[cfg(windows)]
pub use imp::{apply_to, instances, remove_device, rescan};

#[cfg(windows)]
mod imp {
    use std::io;
    use std::path::Path;

    use dlp_core::fsx;
    use serde::{Deserialize, Serialize};
    use serde_json::{Map, Value};
    use windows::core::PCWSTR;
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Get_Device_ID_ListW, CM_Get_Device_ID_List_SizeW, CM_Locate_DevNodeW, CM_GETIDLIST_FILTER_ENUMERATOR, CM_LOCATE_DEVNODE_NORMAL, CR_SUCCESS,
    };
    use windows::Win32::System::Registry::{RegFlushKey, HKEY};
    use winreg::enums::{RegType, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
    use winreg::types::ToRegValue;
    use winreg::RegKey;

    use super::{Instance, Plan, BACKUP_NAME, DENIED, KEY};

    /// The switches of the restrictions and the value the agent needs: the allowed devices win over the refused
    /// identifiers (layered evaluation, Windows 10 2004 and later), identifiers are refused, instances are allowed.
    const SWITCHES: [(&str, u32); 3] = [("AllowDenyLayered", 1), ("DenyDeviceIDs", 1), ("AllowDeviceInstanceIDs", 1)];
    /// Refusing only what is installed from now on: a device in use is never pulled away by the policy itself.
    const RETROACTIVE: &str = "DenyDeviceIDsRetroactive";

    #[derive(Default, Serialize, Deserialize)]
    struct State {
        /// The switches the agent wrote and their value before (null: there was none).
        original: Map<String, Value>,
        /// The names of the values the agent added to the list of refused identifiers, and to the list of allowed
        /// instances, with what it wrote there.
        denied: Map<String, Value>,
        allowed: Map<String, Value>,
    }

    #[derive(Clone, Copy)]
    enum DeviceList {
        Denied,
        Allowed,
    }

    impl DeviceList {
        fn registry_name(self) -> &'static str {
            match self {
                Self::Denied => "DenyDeviceIDs",
                Self::Allowed => "AllowDeviceInstanceIDs",
            }
        }

        fn saved_entries(self, state: &mut State) -> &mut Map<String, Value> {
            match self {
                Self::Denied => &mut state.denied,
                Self::Allowed => &mut state.allowed,
            }
        }
    }

    fn read(backup: &Path) -> io::Result<Option<State>> {
        let Some(bytes) = fsx::read_protected(backup)? else { return Ok(None) };
        serde_json::from_slice(&bytes).map(Some).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    fn write(backup: &Path, state: &State) -> io::Result<()> {
        let bytes = serde_json::to_vec(state).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        fsx::write_protected(backup, &bytes)
    }

    /// A switch as a number; `Err(())` for a value of another kind.
    fn number(key: &RegKey, name: &str) -> io::Result<Result<Option<u32>, ()>> {
        match key.get_raw_value(name) {
            Ok(value) if matches!(value.vtype, RegType::REG_DWORD) && value.bytes.len() == 4 => {
                Ok(Ok(Some(u32::from_le_bytes([value.bytes[0], value.bytes[1], value.bytes[2], value.bytes[3]]))))
            }
            Ok(_) => Ok(Err(())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Ok(None)),
            Err(error) => Err(error),
        }
    }

    fn delete_value(key: &RegKey, name: &str) -> io::Result<()> {
        match key.delete_value(name) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    fn open_existing(hive: &RegKey, path: &str) -> io::Result<Option<RegKey>> {
        match hive.open_subkey_with_flags(path, KEY_READ | KEY_WRITE) {
            Ok(key) => Ok(Some(key)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn restore_list(key: &RegKey, name: &str, mine: &mut Map<String, Value>) -> io::Result<()> {
        if mine.is_empty() {
            return Ok(());
        }
        let Some(list) = open_existing(key, name)? else {
            mine.clear();
            return Ok(());
        };
        for (entry, written) in mine.clone() {
            let expected = written.as_str().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid saved device identifier"))?.to_reg_value();
            match list.get_raw_value(&entry) {
                Ok(value) if value.vtype == expected.vtype && value.bytes == expected.bytes => delete_value(&list, &entry)?,
                Ok(_) => continue,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            mine.remove(&entry);
        }
        Ok(())
    }

    /// Restore each restriction we still own. Leave other values and empty list keys in place.
    fn restore(hive: &RegKey, path: &str, backup: &Path) -> io::Result<&'static str> {
        let Some(mut state) = read(backup)? else { return Ok("audit") };
        let mut originals = Vec::new();
        for (name, before) in &state.original {
            let written = SWITCHES.iter().chain(&[(RETROACTIVE, 0)]).find(|(known, _)| *known == name).map(|(_, value)| *value);
            let written = written.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unknown device-installation switch"))?;
            let before = match before {
                Value::Null => None,
                value => Some(value.as_u64().and_then(|value| u32::try_from(value).ok()).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid original device-installation switch"))?),
            };
            originals.push((name.clone(), written, before));
        }
        if let Some(key) = open_existing(hive, path)? {
            for list in [DeviceList::Denied, DeviceList::Allowed] {
                restore_list(&key, list.registry_name(), list.saved_entries(&mut state))?;
            }
            for (name, written, before) in originals {
                let current = number(&key, &name)?;
                if current != Ok(before) {
                    if current != Ok(Some(written)) {
                        continue;
                    }
                    match before {
                        Some(value) => key.set_value(&name, &value)?,
                        None => delete_value(&key, &name)?,
                    }
                }
                state.original.remove(&name);
            }
            // SAFETY: `key` owns a valid registry handle until this call returns.
            let _ = unsafe { RegFlushKey(HKEY(key.raw_handle() as _)) };
        } else {
            state.original.retain(|_, before| !before.is_null());
            state.denied.clear();
            state.allowed.clear();
        }
        if !state.original.is_empty() || !state.denied.is_empty() || !state.allowed.is_empty() {
            write(backup, &state)?;
            return Ok("conflict");
        }
        fsx::remove(backup)?;
        log::info!("Restored the saved USB device installation restrictions");
        Ok("audit")
    }

    /// Makes `wanted` the entries of the agent in a list: removes its entries no longer wanted, adds the missing ones
    /// under free numbers. Entries of an administrator stay. Err(()) when an entry of the agent was changed by somebody.
    fn sync_list(key: &RegKey, kind: DeviceList, wanted: &[String], state: &mut State, backup: &Path) -> io::Result<Result<(), ()>> {
        let (list, _) = key.create_subkey_with_flags(kind.registry_name(), KEY_READ | KEY_WRITE)?;
        let present: Vec<(String, String)> = list.enum_values().filter_map(Result::ok).map(|(name, value)| (name, value.to_string())).collect();
        let mine = kind.saved_entries(state);
        for (entry, written) in mine.clone() {
            let written = written.as_str().unwrap_or("").to_string();
            match present.iter().find(|(name, _)| *name == entry) {
                Some((_, value)) if *value != written => return Ok(Err(())),
                Some(_) if !wanted.iter().any(|id| id.eq_ignore_ascii_case(&written)) => {
                    delete_value(&list, &entry)?;
                    mine.remove(&entry);
                }
                None => {
                    mine.remove(&entry);
                }
                _ => {}
            }
        }
        let held: Vec<String> = list.enum_values().filter_map(Result::ok).map(|(_, value)| value.to_string()).collect();
        let mut number = 1u32;
        for id in wanted {
            if held.iter().any(|value| value.eq_ignore_ascii_case(id)) {
                continue;
            }
            let entry = loop {
                let entry = number.to_string();
                match list.get_raw_value(&entry) {
                    Ok(_) => number += 1,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => break entry,
                    Err(error) => return Err(error),
                }
            };
            // Persist ownership before Windows can see this entry, just as for the top-level switches.
            kind.saved_entries(state).insert(entry.clone(), Value::from(id.clone()));
            write(backup, state)?;
            list.set_value(entry, id)?;
            number += 1;
        }
        Ok(Ok(()))
    }

    /// The same logic against an explicit place in the registry; the tests run it in a sandbox key of the user.
    pub fn apply_to(hive: &RegKey, path: &str, plan: &Plan, data_root: &Path) -> io::Result<&'static str> {
        let backup = data_root.join(BACKUP_NAME);
        if !plan.deny {
            return restore(hive, path, &backup);
        }
        let (key, _) = hive.create_subkey_with_flags(path, KEY_READ | KEY_WRITE)?;
        for (name, _) in SWITCHES.iter().chain([(RETROACTIVE, 0)].iter()) {
            if number(&key, name)?.is_err() {
                return Ok("conflict");
            }
        }
        let mut state = read(&backup)?.unwrap_or_default();
        for (name, value) in SWITCHES {
            let current = number(&key, name)?.ok().flatten();
            if current != Some(value) && !state.original.contains_key(name) {
                state.original.insert(name.to_string(), current.map_or(Value::Null, Value::from));
            }
        }
        if number(&key, RETROACTIVE)?.ok().flatten().is_none() && !state.original.contains_key(RETROACTIVE) {
            state.original.insert(RETROACTIVE.to_string(), Value::Null);
        }
        write(&backup, &state)?; // the record of what to restore exists before the registry is touched
        for (name, value) in SWITCHES {
            key.set_value(name, &value)?;
        }
        if state.original.contains_key(RETROACTIVE) {
            key.set_value(RETROACTIVE, &0u32)?;
        }
        let denied: Vec<String> = DENIED.iter().map(|id| id.to_string()).collect();
        if sync_list(&key, DeviceList::Denied, &denied, &mut state, &backup)?.is_err()
            || sync_list(&key, DeviceList::Allowed, &plan.allow, &mut state, &backup)?.is_err()
        {
            write(&backup, &state)?;
            return Ok("conflict");
        }
        write(&backup, &state)?;
        Ok("configured_pending_test")
    }

    pub fn apply_to_system(plan: &Plan, data_root: &Path) -> io::Result<&'static str> {
        apply_to(&RegKey::predef(HKEY_LOCAL_MACHINE), KEY, plan, data_root)
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    /// The USB storage devices Windows knows, attached now or not.
    pub fn instances() -> Vec<Instance> {
        let filter = wide("USBSTOR");
        let mut size = 0u32;
        // SAFETY: a zero-ended filter and a size to fill.
        if unsafe { CM_Get_Device_ID_List_SizeW(&mut size, PCWSTR(filter.as_ptr()), CM_GETIDLIST_FILTER_ENUMERATOR) } != CR_SUCCESS || size == 0 {
            return Vec::new();
        }
        let mut buffer = vec![0u16; size as usize];
        // SAFETY: the buffer is as large as asked.
        if unsafe { CM_Get_Device_ID_ListW(PCWSTR(filter.as_ptr()), &mut buffer, CM_GETIDLIST_FILTER_ENUMERATOR) } != CR_SUCCESS {
            return Vec::new();
        }
        buffer
            .split(|unit| *unit == 0)
            .filter(|id| !id.is_empty())
            .map(|id| {
                let id = String::from_utf16_lossy(id);
                let mut node = 0u32;
                // SAFETY: a zero-ended identifier; a device not attached now is not found «normally».
                let present = unsafe { CM_Locate_DevNodeW(&mut node, PCWSTR(wide(&id).as_ptr()), CM_LOCATE_DEVNODE_NORMAL) } == CR_SUCCESS;
                Instance { id, present }
            })
            .collect()
    }

    fn pnputil(arguments: &[&str]) -> bool {
        let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        std::process::Command::new(std::path::Path::new(&system).join(r"System32\pnputil.exe"))
            .args(arguments)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    /// Asks Windows to install again the devices it holds back: an allowed medium plugged in before it was allowed
    /// is installed without being plugged in again.
    pub fn rescan() -> bool {
        pnputil(&["/scan-devices"])
    }

    /// Forgets the installation of a USB storage device that is not attached: plugged in again it is installed anew,
    /// and the restrictions decide.
    pub fn remove_device(id: &str) -> bool {
        id.to_ascii_uppercase().starts_with(r"USBSTOR\") && pnputil(&["/remove-device", id])
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;
    use std::path::Path;

    use super::Plan;

    pub fn apply_to_system(_plan: &Plan, _data_root: &Path) -> io::Result<&'static str> {
        Ok("unsupported")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KINGSTON: &str = r"USBSTOR\DISK&VEN_KINGSTON&PROD_DATATRAVELER_3.0&REV_PMAP\E0D55EA573DCF450E97C0B1E&0";

    #[test]
    fn the_serial_number_and_the_model_are_read_from_the_instance_identifier() {
        assert_eq!(serial_of(KINGSTON), "E0D55EA573DCF450E97C0B1E");
        assert_eq!(serial_of(r"USBSTOR\DISK&VEN_GENERIC&PROD_FLASH_DISK&REV_8.07\7&2A1B3C4D&0"), "");
        assert_eq!(serial_of(r"USBSTOR\DISK&VEN_X&PROD_Y\ABC123&1"), "ABC123");
        assert_eq!(model_of(KINGSTON), "KINGSTON DATATRAVELER 3.0");
    }

    #[test]
    fn the_plan_allows_exactly_the_media_the_server_allows_here_now() {
        let now = time::macros::datetime!(2026-11-24 10:00 UTC);
        let rule = json!({"channel": "usb", "mode": "block", "condition": "untrusted",
            "trusted_media": [{"serial": "E0D55EA573DCF450E97C0B1E", "expires_at": "2026-12-01T00:00:00+00:00"},
                              {"serial": "EXPIRED01", "expires_at": "2026-11-01T00:00:00+00:00"}]});
        let instances = [
            Instance { id: KINGSTON.into(), present: true },
            Instance { id: r"USBSTOR\DISK&VEN_X&PROD_Y\EXPIRED01&0".into(), present: false },
            Instance { id: r"USBSTOR\DISK&VEN_X&PROD_Y\OTHER99&0".into(), present: true },
            Instance { id: r"USBSTOR\DISK&VEN_X&PROD_Y\7&1A&0".into(), present: true },
        ];
        assert_eq!(plan(std::slice::from_ref(&rule), &instances, now), Plan { deny: true, allow: vec![KINGSTON.to_string()] });
        // No rule keeps media away: nothing is restricted.
        assert_eq!(plan(&[json!({"channel": "usb", "mode": "audit", "condition": "untrusted"})], &instances, now), Plan::default());
    }
}

#[cfg(all(test, windows))]
mod system_tests {
    use super::*;
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    struct Sandbox {
        key: String,
        folder: std::path::PathBuf,
    }

    impl Sandbox {
        fn new() -> Sandbox {
            let id = uuid::Uuid::new_v4();
            let folder = std::env::temp_dir().join(format!("dlp-media-install-{id}"));
            std::fs::create_dir_all(&folder).unwrap();
            Sandbox { key: format!(r"Software\UniversityDlpSelfTest\install-{id}"), folder }
        }

        fn hive() -> RegKey {
            RegKey::predef(HKEY_CURRENT_USER)
        }

        fn apply(&self, plan: &Plan) -> &'static str {
            apply_to(&Self::hive(), &self.key, plan, &self.folder).unwrap()
        }

        fn number(&self, name: &str) -> Option<u32> {
            Self::hive().open_subkey(&self.key).ok()?.get_value(name).ok()
        }

        fn list(&self, name: &str) -> Vec<(String, String)> {
            let Ok(list) = Self::hive().open_subkey(format!(r"{}\{}", self.key, name)) else { return Vec::new() };
            let mut entries: Vec<(String, String)> = list.enum_values().filter_map(Result::ok).map(|(name, value)| (name, value.to_string())).collect();
            entries.sort();
            entries
        }

        fn key(&self) -> RegKey {
            Self::hive().create_subkey(&self.key).unwrap().0
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = Self::hive().delete_subkey_all(&self.key);
            let _ = Self::hive().delete_subkey(r"Software\UniversityDlpSelfTest");
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }

    fn deny(allow: &[&str]) -> Plan {
        Plan { deny: true, allow: allow.iter().map(|id| id.to_string()).collect() }
    }

    #[test]
    fn the_restrictions_are_written_narrowed_and_rolled_back_to_what_the_administrator_had() {
        let sandbox = Sandbox::new();
        // An administrator already refuses a printer and allows a scanner, and evaluates the lists in layers.
        sandbox.key().set_value("AllowDenyLayered", &1u32).unwrap();
        let (deny_list, _) = sandbox.key().create_subkey("DenyDeviceIDs").unwrap();
        deny_list.set_value("1", &r"USBPRINT\Printer").unwrap();
        let (allow_list, _) = sandbox.key().create_subkey("AllowDeviceInstanceIDs").unwrap();
        allow_list.set_value("1", &r"USB\VID_04A9&PID_1909\SCANNER").unwrap();

        assert_eq!(sandbox.apply(&deny(&[r"USBSTOR\DISK&VEN_A\S1&0"])), "configured_pending_test");
        assert_eq!((sandbox.number("AllowDenyLayered"), sandbox.number("DenyDeviceIDs"), sandbox.number("AllowDeviceInstanceIDs"), sandbox.number("DenyDeviceIDsRetroactive")), (Some(1), Some(1), Some(1), Some(0)));
        assert_eq!(
            sandbox.list("DenyDeviceIDs"),
            vec![("1".into(), r"USBPRINT\Printer".into()), ("2".into(), r"USBSTOR\Disk".into()), ("3".into(), r"USBSTOR\RAW".into())]
        );
        assert_eq!(sandbox.list("AllowDeviceInstanceIDs"), vec![("1".into(), r"USB\VID_04A9&PID_1909\SCANNER".into()), ("2".into(), r"USBSTOR\DISK&VEN_A\S1&0".into())]);

        // Another medium is allowed, the first one no longer.
        assert_eq!(sandbox.apply(&deny(&[r"USBSTOR\DISK&VEN_B\S2&0"])), "configured_pending_test");
        assert_eq!(sandbox.list("AllowDeviceInstanceIDs"), vec![("1".into(), r"USB\VID_04A9&PID_1909\SCANNER".into()), ("2".into(), r"USBSTOR\DISK&VEN_B\S2&0".into())]);

        // The rule is withdrawn: what the administrator had is all that is left.
        assert_eq!(sandbox.apply(&Plan::default()), "audit");
        assert_eq!((sandbox.number("AllowDenyLayered"), sandbox.number("DenyDeviceIDs"), sandbox.number("AllowDeviceInstanceIDs"), sandbox.number("DenyDeviceIDsRetroactive")), (Some(1), None, None, None));
        assert_eq!(sandbox.list("DenyDeviceIDs"), vec![("1".into(), r"USBPRINT\Printer".into())]);
        assert_eq!(sandbox.list("AllowDeviceInstanceIDs"), vec![("1".into(), r"USB\VID_04A9&PID_1909\SCANNER".into())]);
        assert!(!sandbox.folder.join(BACKUP_NAME).exists());
    }

    #[test]
    fn an_entry_of_the_agent_somebody_changed_is_a_conflict() {
        let sandbox = Sandbox::new();
        assert_eq!(sandbox.apply(&deny(&[])), "configured_pending_test");
        let (deny_list, _) = sandbox.key().create_subkey("DenyDeviceIDs").unwrap();
        deny_list.set_value("1", &r"USB\Something\Else").unwrap();
        assert_eq!(sandbox.apply(&Plan::default()), "conflict");
        assert_eq!(sandbox.list("DenyDeviceIDs")[0].1, r"USB\Something\Else");
        // A switch of another kind is a conflict before anything is written.
        sandbox.key().set_value("DenyDeviceIDs", &"text").unwrap();
        assert_eq!(sandbox.apply(&deny(&[])), "conflict");
    }

    #[test]
    fn rollback_recovers_owned_switches_and_entries_without_overwriting_foreign_values() {
        let sandbox = Sandbox::new();
        assert_eq!(sandbox.apply(&Plan::default()), "audit");
        assert!(Sandbox::hive().open_subkey(&sandbox.key).is_err());
        sandbox.key().set_value("AllowDenyLayered", &0u32).unwrap();
        assert_eq!(sandbox.apply(&deny(&[])), "configured_pending_test");

        let key = sandbox.key();
        key.set_value("DenyDeviceIDs", &7u32).unwrap();
        let (list, _) = key.create_subkey("DenyDeviceIDs").unwrap();
        list.set_value("1", &r"USB\Something\Else").unwrap();
        assert_eq!(sandbox.apply(&Plan::default()), "conflict");
        assert_eq!(sandbox.number("DenyDeviceIDs"), Some(7));
        assert_eq!(sandbox.number("AllowDenyLayered"), Some(0));
        assert_eq!(sandbox.number("AllowDeviceInstanceIDs"), None);
        assert_eq!(sandbox.number("DenyDeviceIDsRetroactive"), None);
        assert_eq!(sandbox.list("DenyDeviceIDs"), vec![("1".into(), r"USB\Something\Else".into())]);
        assert!(sandbox.folder.join(BACKUP_NAME).exists());

        // A second attempt sees the already restored values and only resolves what remains.
        key.delete_value("DenyDeviceIDs").unwrap();
        list.delete_value("1").unwrap();
        assert_eq!(sandbox.apply(&Plan::default()), "audit");
        assert_eq!(sandbox.number("AllowDenyLayered"), Some(0));
        assert!(!sandbox.folder.join(BACKUP_NAME).exists());
    }

    #[test]
    fn the_devices_windows_knows_can_be_listed_without_rights() {
        // Read only: whatever USB storage this computer has seen, each is a USBSTOR instance.
        for instance in instances() {
            assert!(instance.id.to_ascii_uppercase().starts_with(r"USBSTOR\"), "{instance:?}");
        }
    }
}
