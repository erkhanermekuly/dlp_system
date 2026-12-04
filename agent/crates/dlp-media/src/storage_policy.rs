//! The removable-storage policy of Windows for removable disks (US-02, US-04): the documented values of Group
//! Policy in the registry. «deny_write» sets `Deny_Write`; «deny_all» sets `Deny_Write` and `Deny_Read`. Both
//! apply to every removable disk: there is no exception for one device in this mechanism. Writing a value is
//! configuration, not proof of blocking — the state says «configured_pending_test», never «blocked».
//!
//! What the agent changed and what was there before is kept under the protection of the computer next to the
//! queue (`usb-policy-original.bin`, the file of the C# agent), so the values of an administrator come back when
//! the policy is withdrawn — also after a restart, also after an upgrade from the C# agent. A value somebody else
//! wrote meanwhile is never overwritten: that is a «conflict» for a person to resolve.

use std::io;
use std::path::Path;

use serde_json::Value;

/// The key of the policy under `HKEY_LOCAL_MACHINE`.
pub const KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";
/// The file that remembers what was in the registry before the agent wrote there.
pub const BACKUP_NAME: &str = "usb-policy-original.bin";
/// The local switch grants enforcement when true and authorizes restoration of saved values when false.
pub const ENFORCEMENT_SWITCH: &str = "DLP_USB_ENFORCEMENT_ENABLED";

#[cfg(any(windows, test))]
const DENY_WRITE: &str = "Deny_Write";
#[cfg(any(windows, test))]
const DENY_READ: &str = "Deny_Read";

/// The values the policies ask for, each once, in the order they are written.
#[cfg(any(windows, test))]
fn desired(policies: &[Value]) -> Vec<&'static str> {
    let mut names = Vec::new();
    for policy in policies {
        if dlp_core::json::text(policy, "channel") != "usb" || dlp_core::json::text(policy, "mode") != "block" {
            continue;
        }
        let action = dlp_core::json::text(policy, "usb_action");
        if matches!(action, "deny_write" | "deny_all") && !names.contains(&DENY_WRITE) {
            names.push(DENY_WRITE);
        }
        if action == "deny_all" && !names.contains(&DENY_READ) {
            names.push(DENY_READ);
        }
    }
    names
}

/// Unspecified settings do not authorize changing the system policy.
pub(crate) fn enforcement_setting() -> Option<bool> {
    parse_setting(std::env::var(ENFORCEMENT_SWITCH).ok().as_deref())
}

fn parse_setting(value: Option<&str>) -> Option<bool> {
    value.and_then(|value| value.parse().ok())
}

/// Whether the agent is authorized to enforce the removable-storage policy of this computer.
pub fn enforcement_enabled() -> bool {
    enforcement_setting() == Some(true)
}

/// Brings the policy of this computer in line with the rules and tells the state: «unsupported» (enforcement
/// is disabled), «restore_required» (the setting is unknown and a backup still needs attention),
/// «audit» (nothing is restricted), «configured_pending_test», «conflict», «failed». An error means the registry
/// or the record of the former values could not be read or written.
pub fn apply(policies: &[Value], data_root: &Path) -> io::Result<&'static str> {
    match enforcement_setting() {
        Some(true) => imp::apply_to_system(policies, data_root),
        Some(false) => imp::restore_to_system(data_root),
        None => Ok(if data_root.join(BACKUP_NAME).try_exists()? { "restore_required" } else { "unsupported" }),
    }
}

#[cfg(windows)]
pub use imp::apply_to;

#[cfg(windows)]
mod imp {
    use std::io;
    use std::path::Path;

    use dlp_core::fsx;
    use serde::{Deserialize, Serialize};
    use serde_json::{Map, Value};
    use windows::Win32::System::Registry::{RegFlushKey, HKEY};
    use winreg::enums::{RegType, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    use super::{desired, BACKUP_NAME, DENY_READ, DENY_WRITE, KEY};

    const NAMES: [&str; 2] = [DENY_WRITE, DENY_READ];

    /// What the agent changed and what was there before; the field names are those the C# agent wrote.
    #[derive(Default, Serialize, Deserialize)]
    struct State {
        /// The value before the agent wrote its own: a number, or null when there was none.
        #[serde(rename = "Original", default)]
        original: Map<String, Value>,
        #[serde(rename = "Applied", default)]
        applied: Vec<String>,
    }

    fn read(backup: &Path) -> io::Result<Option<State>> {
        let Some(bytes) = fsx::read_protected(backup)? else { return Ok(None) };
        let kept: Value = serde_json::from_slice(&bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        // Agents up to 0.2.2 stored only the previous Deny_Write value.
        if let Some(existed) = kept.get("existed") {
            let before = if existed.as_bool().unwrap_or(false) { kept.get("value").cloned().unwrap_or(Value::Null) } else { Value::Null };
            return Ok(Some(State { original: Map::from_iter([(DENY_WRITE.to_string(), before)]), applied: vec![DENY_WRITE.to_string()] }));
        }
        serde_json::from_value(kept).map(Some).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    fn write(backup: &Path, state: &State) -> io::Result<()> {
        let bytes = serde_json::to_vec(state).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        fsx::write_protected(backup, &bytes)
    }

    /// A value of the policy as a number; `Err(())` for a value of a kind the policy never has.
    fn number(key: &RegKey, name: &str) -> io::Result<Result<Option<i32>, ()>> {
        match key.get_raw_value(name) {
            Ok(value) if matches!(value.vtype, RegType::REG_DWORD) && value.bytes.len() == 4 => {
                Ok(Ok(Some(i32::from_le_bytes([value.bytes[0], value.bytes[1], value.bytes[2], value.bytes[3]]))))
            }
            Ok(_) => Ok(Err(())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Ok(None)),
            Err(error) => Err(error),
        }
    }

    /// Whether the value is the one the agent wrote. Called after the kinds of both values were checked.
    fn set_by_agent(key: &RegKey, name: &str) -> io::Result<bool> {
        Ok(number(key, name)? == Ok(Some(1)))
    }

    fn restore(key: &RegKey, name: &str, original: Option<&Value>) -> io::Result<()> {
        match original.and_then(Value::as_i64) {
            Some(before) => key.set_value(name, &(before as u32)),
            None => match key.delete_value(name) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
                _ => Ok(()),
            },
        }
    }

    fn flush(key: &RegKey) {
        // SAFETY: the handle is the open key held by `key` for the duration of the call.
        // A failure to flush is not a failure to configure: the system writes the hive by itself a moment later.
        let _ = unsafe { RegFlushKey(HKEY(key.raw_handle() as _)) };
    }

    /// Restore each value we still own. Recognize values already restored before an interruption.
    pub(super) fn restore_when_disabled(hive: &RegKey, path: &str, data_root: &Path) -> io::Result<&'static str> {
        let backup = data_root.join(BACKUP_NAME);
        let Some(mut state) = read(&backup)? else { return Ok("unsupported") };
        let mut originals = Vec::new();
        for name in &state.applied {
            let before = match state.original.get(name) {
                Some(Value::Null) => None,
                Some(value) if matches!(value.as_i64(), Some(0 | 1)) => value.as_i64().map(|value| value as i32),
                _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid original removable-storage value")),
            };
            if !NAMES.contains(&name.as_str()) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "unknown removable-storage value"));
            }
            originals.push((name, before));
        }
        let key = match hive.open_subkey_with_flags(path, KEY_READ | KEY_WRITE) {
            Ok(key) => Some(key),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let mut remaining = Vec::new();
        for (name, before) in originals {
            let current = match &key {
                Some(key) => number(key, name)?,
                None => Ok(None),
            };
            if current == Ok(before) {
                continue;
            }
            if current == Ok(Some(1)) {
                if let Some(key) = &key {
                    restore(key, name, state.original.get(name))?;
                }
            } else {
                remaining.push(name.clone());
            }
        }
        if let Some(key) = &key {
            flush(key);
        }
        if !remaining.is_empty() {
            state.applied = remaining;
            write(&backup, &state)?;
            return Ok("conflict");
        }
        fsx::remove(&backup)?;
        log::info!("Restored the saved removable-storage values after disabling USB registry enforcement");
        Ok("unsupported")
    }

    /// The same logic against an explicit place in the registry; the tests run it in a sandbox key of the user.
    pub fn apply_to(hive: &RegKey, path: &str, policies: &[Value], data_root: &Path) -> io::Result<&'static str> {
        let desired = desired(policies);
        let backup = data_root.join(BACKUP_NAME);
        let (key, _) = hive.create_subkey_with_flags(path, KEY_READ | KEY_WRITE)?;
        for name in NAMES {
            // Anything but an absent value, 0 or 1 was written by somebody who uses this policy differently.
            if !matches!(number(&key, name)?, Ok(None | Some(0 | 1))) {
                return Ok("conflict");
            }
        }
        let state = read(&backup)?;
        if !desired.is_empty() {
            let mut state = state.unwrap_or_default();
            // A value this agent set earlier but the policy no longer asks for returns to what was there before.
            for name in state.applied.clone() {
                if desired.contains(&name.as_str()) {
                    continue;
                }
                if !set_by_agent(&key, &name)? {
                    return Ok("conflict");
                }
                restore(&key, &name, state.original.get(&name))?;
                state.applied.retain(|applied| *applied != name);
                write(&backup, &state)?;
            }
            for name in &desired {
                if !state.applied.iter().any(|applied| applied == name) {
                    let before = number(&key, name)?.ok().flatten().map_or(Value::Null, Value::from);
                    state.original.insert(name.to_string(), before);
                    state.applied.push(name.to_string());
                }
            }
            write(&backup, &state)?; // the record of what to restore exists before the registry is touched
            for name in &desired {
                key.set_value(name, &1u32)?;
            }
            flush(&key);
            for name in &desired {
                if !set_by_agent(&key, name)? {
                    return Ok("failed");
                }
            }
            return Ok("configured_pending_test");
        }
        if let Some(state) = state {
            // Never overwrite an unexpected value written by a different administrator or management plane.
            for name in &state.applied {
                if !set_by_agent(&key, name)? {
                    return Ok("conflict");
                }
            }
            for name in &state.applied {
                restore(&key, name, state.original.get(name))?;
            }
            flush(&key);
            fsx::remove(&backup)?;
        }
        Ok("audit")
    }

    pub fn apply_to_system(policies: &[Value], data_root: &Path) -> io::Result<&'static str> {
        apply_to(&RegKey::predef(HKEY_LOCAL_MACHINE), KEY, policies, data_root)
    }

    pub fn restore_to_system(data_root: &Path) -> io::Result<&'static str> {
        restore_when_disabled(&RegKey::predef(HKEY_LOCAL_MACHINE), KEY, data_root)
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;
    use std::path::Path;

    use serde_json::Value;

    // Stage 2 (Linux, macOS) brings the mechanisms of those systems; until then nothing is claimed.
    pub fn apply_to_system(_policies: &[Value], _data_root: &Path) -> io::Result<&'static str> {
        Ok("unsupported")
    }

    pub fn restore_to_system(_data_root: &Path) -> io::Result<&'static str> {
        Ok("unsupported")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_explicit_false_authorizes_rollback() {
        assert_eq!(parse_setting(Some("true")), Some(true));
        assert_eq!(parse_setting(Some("false")), Some(false));
        for unknown in [None, Some(""), Some("off"), Some("invalid")] {
            assert_eq!(parse_setting(unknown), None);
        }
    }

    #[test]
    fn the_rules_ask_for_each_value_once() {
        let rule = |mode: &str, action: &str| json!({"channel": "usb", "mode": mode, "usb_action": action});
        assert_eq!(desired(&[rule("block", "deny_write")]), vec![DENY_WRITE]);
        assert_eq!(desired(&[rule("block", "deny_all"), rule("block", "deny_write")]), vec![DENY_WRITE, DENY_READ]);
        assert!(desired(&[rule("audit", "deny_all"), rule("block", "observe"), json!({"channel": "usb", "mode": "block"})]).is_empty());
        assert!(desired(&[json!({"channel": "file", "mode": "block", "usb_action": "deny_all"})]).is_empty());
    }
}

#[cfg(all(test, windows))]
mod system_tests {
    use super::*;
    use dlp_core::fsx;
    use serde_json::json;
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    /// A key of the user that stands in for the policy of the computer, and a folder for the record of the former
    /// values; both are removed when the test ends, however it ends.
    struct Sandbox {
        key: String,
        folder: std::path::PathBuf,
    }

    impl Sandbox {
        fn new() -> Sandbox {
            let id = uuid::Uuid::new_v4();
            let folder = std::env::temp_dir().join(format!("dlp-media-usb-{id}"));
            std::fs::create_dir_all(&folder).unwrap();
            Sandbox { key: format!(r"Software\UniversityDlpSelfTest\{id}"), folder }
        }

        fn hive() -> RegKey {
            RegKey::predef(HKEY_CURRENT_USER)
        }

        fn apply(&self, mode: &str, action: &str) -> &'static str {
            apply_to(&Self::hive(), &self.key, &[json!({"channel": "usb", "mode": mode, "usb_action": action})], &self.folder).unwrap()
        }

        fn value(&self, name: &str) -> Option<u32> {
            Self::hive().open_subkey(&self.key).ok()?.get_value(name).ok()
        }

        fn set(&self, name: &str, value: u32) {
            Self::hive().create_subkey(&self.key).unwrap().0.set_value(name, &value).unwrap();
        }

        fn disable(&self) -> &'static str {
            imp::restore_when_disabled(&Self::hive(), &self.key, &self.folder).unwrap()
        }

        fn backup(&self) -> std::path::PathBuf {
            self.folder.join(BACKUP_NAME)
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = Self::hive().delete_subkey_all(&self.key);
            // The parent is shared by the tests that run at the same moment: it goes only when it is empty.
            let _ = Self::hive().delete_subkey(r"Software\UniversityDlpSelfTest");
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }

    #[test]
    fn the_policy_is_applied_narrowed_and_rolled_back_to_what_the_administrator_had() {
        let sandbox = Sandbox::new();
        sandbox.set("Deny_Write", 0); // a value set earlier by an administrator
        assert_eq!(sandbox.apply("block", "deny_write"), "configured_pending_test");
        assert_eq!((sandbox.value("Deny_Write"), sandbox.value("Deny_Read")), (Some(1), None));
        assert!(sandbox.backup().exists());

        assert_eq!(sandbox.apply("block", "deny_all"), "configured_pending_test");
        assert_eq!((sandbox.value("Deny_Write"), sandbox.value("Deny_Read")), (Some(1), Some(1)));

        // Narrowing deny_all to deny_write gives Deny_Read back: there was none before.
        assert_eq!(sandbox.apply("block", "deny_write"), "configured_pending_test");
        assert_eq!((sandbox.value("Deny_Write"), sandbox.value("Deny_Read")), (Some(1), None));

        // The policy is withdrawn: the value of the administrator returns and nothing is left to restore.
        assert_eq!(sandbox.apply("audit", "observe"), "audit");
        assert_eq!((sandbox.value("Deny_Write"), sandbox.value("Deny_Read")), (Some(0), None));
        assert!(!sandbox.backup().exists());
        assert_eq!(sandbox.apply("audit", "observe"), "audit");
    }

    #[test]
    fn a_value_somebody_else_changed_is_a_conflict_and_is_never_overwritten() {
        let sandbox = Sandbox::new();
        assert_eq!(sandbox.apply("block", "deny_all"), "configured_pending_test");
        sandbox.set("Deny_Read", 0); // another management plane intervenes
        assert_eq!(sandbox.apply("audit", "observe"), "conflict");
        assert_eq!((sandbox.value("Deny_Write"), sandbox.value("Deny_Read")), (Some(1), Some(0)));
        assert!(sandbox.backup().exists());
        // Narrowing meets the same foreign value.
        assert_eq!(sandbox.apply("block", "deny_write"), "conflict");
        assert_eq!(sandbox.value("Deny_Read"), Some(0));

        // A value of a kind the policy never has is a conflict before anything is read or written.
        Sandbox::hive().create_subkey(&sandbox.key).unwrap().0.set_value("Deny_Write", &"text").unwrap();
        assert_eq!(sandbox.apply("block", "deny_write"), "conflict");
        sandbox.set("Deny_Write", 7);
        assert_eq!(sandbox.apply("block", "deny_write"), "conflict");
        assert_eq!(sandbox.value("Deny_Write"), Some(7));
    }

    #[test]
    fn disabling_restores_owned_values_and_preserves_an_administrators_change() {
        let sandbox = Sandbox::new();
        assert_eq!(sandbox.disable(), "unsupported");
        assert!(Sandbox::hive().open_subkey(&sandbox.key).is_err());
        sandbox.set(DENY_WRITE, 0);
        assert_eq!(sandbox.apply("block", "deny_all"), "configured_pending_test");
        sandbox.set(DENY_READ, 7);
        assert_eq!(sandbox.disable(), "conflict");
        assert_eq!((sandbox.value(DENY_WRITE), sandbox.value(DENY_READ)), (Some(0), Some(7)));
        assert!(sandbox.backup().exists());

        // The operator removes the foreign value. A retry recognizes both values as restored.
        Sandbox::hive().open_subkey_with_flags(&sandbox.key, winreg::enums::KEY_WRITE).unwrap().delete_value(DENY_READ).unwrap();
        assert_eq!(sandbox.disable(), "unsupported");
        assert!(!sandbox.backup().exists());
    }

    #[test]
    fn disabling_restores_the_legacy_backup() {
        let sandbox = Sandbox::new();
        sandbox.set(DENY_WRITE, 1);
        fsx::write_protected(&sandbox.backup(), br#"{"existed":true,"value":0}"#).unwrap();
        assert_eq!(sandbox.disable(), "unsupported");
        assert_eq!(sandbox.value(DENY_WRITE), Some(0));
        assert!(!sandbox.backup().exists());
    }

    #[test]
    fn the_record_of_the_former_values_is_the_one_of_the_agent_it_replaces() {
        let sandbox = Sandbox::new();
        sandbox.set("Deny_Read", 0);
        assert_eq!(sandbox.apply("block", "deny_all"), "configured_pending_test");
        let kept: Value = serde_json::from_slice(&fsx::read_protected(&sandbox.backup()).unwrap().unwrap()).unwrap();
        assert_eq!(kept, json!({"Original": {"Deny_Write": null, "Deny_Read": 0}, "Applied": ["Deny_Write", "Deny_Read"]}));
        assert_eq!(sandbox.apply("audit", "observe"), "audit");
        assert_eq!((sandbox.value("Deny_Write"), sandbox.value("Deny_Read")), (None, Some(0)));

        // Agents up to 0.2.2 kept only the former Deny_Write: their record is still honoured.
        sandbox.set("Deny_Write", 1);
        fsx::write_protected(&sandbox.backup(), br#"{"existed":true,"value":0}"#).unwrap();
        assert_eq!(sandbox.apply("audit", "observe"), "audit");
        assert_eq!(sandbox.value("Deny_Write"), Some(0));
        sandbox.set("Deny_Write", 1);
        fsx::write_protected(&sandbox.backup(), br#"{"existed":false,"value":0}"#).unwrap();
        assert_eq!(sandbox.apply("audit", "observe"), "audit");
        assert_eq!(sandbox.value("Deny_Write"), None);
    }

    #[test]
    fn a_record_that_was_altered_fails_and_leaves_the_registry_alone() {
        let sandbox = Sandbox::new();
        assert_eq!(sandbox.apply("block", "deny_write"), "configured_pending_test");
        std::fs::write(sandbox.backup(), b"not ours").unwrap();
        let rules = [json!({"channel": "usb", "mode": "audit", "usb_action": "observe"})];
        assert!(apply_to(&Sandbox::hive(), &sandbox.key, &rules, &sandbox.folder).is_err());
        assert_eq!(sandbox.value("Deny_Write"), Some(1));
    }
}
