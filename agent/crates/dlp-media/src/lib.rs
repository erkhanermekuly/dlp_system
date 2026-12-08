//! Removable media of the University DLP agent (ТЗ 2.1, US-01 … US-05, PL-04).
//!
//! * [`storage_policy`] — the removable-storage policy of Windows: every removable disk read-only, or no
//!   removable disk at all; what was there before comes back when the rule is withdrawn (US-02, US-04);
//! * [`inventory`] — what the system tells about a medium: serial number, model, device path (US-01);
//! * [`media_lock`] — media closed by default: which medium is refused, until when an allowed one stays, and
//!   ejecting a device (US-02, US-03);
//! * [`block`], [`quarantine`] — a file a policy does not allow on a medium: the decision, made as the server
//!   makes it, and the move into quarantine on this computer (US-05, PL-04);
//! * [`scanner`] — files written to a volume, found by comparing listings;
//! * [`debounce`] — one report and one inspection per burst of changes;
//! * [`feedback`] — the receipt for each policy: how it is carried out here, said truthfully;
//! * [`rules`] — the comparisons every rule decision shares; [`volumes`] — which volumes are removable.
//!
//! The policy logic of the agent reaches the mechanisms through the interception interface (AR-03,
//! `dlp_core::intercept`): [`StandardStorage`] and [`StandardWrites`] put the standard mechanisms of Windows
//! behind it. They act after the operation ([`Timing::AfterOperation`]); a kernel driver of stage 2 takes their
//! place behind the same traits. The decisions — pure functions over the policies as the server sent them —
//! stay the same whatever carries them out.
//!
//! The files on disk are those of the C# agent this crate replaces (`agent-windows`): the record of the former
//! removable-storage policy, the quarantine folder and the record beside each quarantined file.

pub mod block;
pub mod cloud;
pub mod debounce;
pub mod devices;
pub mod feedback;
pub mod install_policy;
pub mod inventory;
pub mod media_lock;
pub mod quarantine;
pub mod rules;
pub mod scanner;
pub mod storage_policy;
pub mod volumes;

use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use dlp_core::intercept::{Kept, RemovableStorage, Returned, Taken, Timing, VolumeWatch, WriteControl};
use serde_json::{Map, Value};

/// Control of removable storage by the standard mechanisms of Windows: the removable-storage policy of the
/// system for all media at once, ejecting the device for one medium.
#[derive(Default)]
pub struct StandardStorage {
    /// Why the last [`RemovableStorage::apply`] answered «failed», as events name it.
    failure: Mutex<Option<&'static str>>,
}

impl StandardStorage {
    pub fn new() -> StandardStorage {
        StandardStorage::default()
    }
}

impl RemovableStorage for StandardStorage {
    fn mechanism(&self) -> &'static str {
        "windows.removable_storage.deny_write"
    }

    fn apply(&self, policies: &[Value], data_root: &Path) -> String {
        let (state, failure) = match storage_policy::apply(policies, data_root) {
            Ok(state) => (state, None),
            Err(error) => {
                // The record of the former values is kept under the protection of the computer: what cannot be
                // read back from it was altered or comes from another computer.
                let name = if error.kind() == std::io::ErrorKind::InvalidData { "CryptographicException" } else { quarantine::failure_name(&error) };
                log::warn!("The removable-storage policy could not be applied ({})", error.kind());
                ("failed", Some(name))
            }
        };
        *self.failure.lock().unwrap_or_else(|e| e.into_inner()) = failure;
        state.to_string()
    }

    /// «UnauthorizedAccessException»: the agent has no right to write the policy; «CryptographicException»: the
    /// record of the former values was altered; «IOException».
    fn last_failure(&self) -> Option<&'static str> {
        *self.failure.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn describe(&self, volume: &str) -> Map<String, Value> {
        inventory::describe(volume)
    }

    fn eject(&self, device: &Map<String, Value>) -> Result<(), String> {
        let pnp_device_id = device.get("pnp_device_id").and_then(Value::as_str).unwrap_or("");
        media_lock::eject(pnp_device_id).map_err(str::to_string)
    }
}

/// Control of what is written to removable media by the standard mechanisms of Windows: listings of the volume
/// compared after the write, the file moved into quarantine.
#[derive(Clone, Copy, Debug, Default)]
pub struct StandardWrites;

impl WriteControl for StandardWrites {
    fn timing(&self) -> Timing {
        Timing::AfterOperation
    }

    fn watch(&self, volume: &str) -> Box<dyn VolumeWatch> {
        Box::new(scanner::VolumeScanner::new(volume))
    }

    fn take(&self, file: &Path, data_root: &Path, about: &Value) -> Taken {
        quarantine::take(file, data_root, about)
    }

    fn purge(&self, data_root: &Path, keep_days: u32) -> usize {
        quarantine::purge(data_root, Duration::from_secs(u64::from(keep_days) * 24 * 60 * 60), SystemTime::now())
    }

    fn kept(&self, id: &str, data_root: &Path) -> Option<Kept> {
        quarantine::kept(data_root, id)
    }

    fn give_back(&self, id: &str, data_root: &Path) -> Returned {
        quarantine::give_back(data_root, id)
    }
}

/// The serial number of a medium as [`RemovableStorage::describe`] tells it; "" for a medium without one.
pub fn serial(device: &Map<String, Value>) -> &str {
    device.get("serial").and_then(Value::as_str).unwrap_or("")
}

/// Marks the details of an event as being about a file or a volume on a removable medium and names the medium:
/// the server decides by these fields whether the medium is trusted and which rules on media apply.
pub fn add_medium(details: &mut Map<String, Value>, device: &Map<String, Value>) {
    details.insert("removable".into(), true.into());
    for name in ["serial", "model", "pnp_device_id", "transport", "lab_volume"] {
        if let Some(value) = device.get(name) {
            details.insert(name.into(), value.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dlp_core::intercept::Interception;
    use serde_json::json;
    use std::fs;
    use std::sync::Arc;

    #[test]
    fn the_standard_mechanisms_stand_behind_the_interception_interface() {
        let storage: Arc<dyn RemovableStorage> = Arc::new(StandardStorage::new());
        let writes: Arc<dyn WriteControl> = Arc::new(StandardWrites);
        assert_eq!(storage.mechanism(), "windows.removable_storage.deny_write");
        assert_eq!(writes.timing(), Timing::AfterOperation);
        assert_eq!(storage.describe(r"?:\")["transport"], json!("unknown"));
        assert_eq!(storage.eject(&Map::new()), Err("unknown_device".to_string()));
        let stranger = json!({"pnp_device_id": r"USBSTOR\DISK&VEN_NONE&PROD_NONE&REV_0\000000000000&0", "serial": "S-1"});
        let stranger = stranger.as_object().unwrap();
        assert_eq!(storage.eject(stranger), Err("unknown_device".to_string()));
        assert_eq!(serial(stranger), "S-1");
        assert_eq!(serial(&Map::new()), "");
        // An event about the medium names it by what the description told, and by nothing else of it.
        let mut details = json!({"path": r"E:\a.txt"}).as_object().cloned().unwrap();
        let mut device = storage.describe(r"?:\");
        device.insert("serial".into(), "S-1".into());
        device.insert("lab_volume".into(), true.into());
        add_medium(&mut details, &device);
        assert_eq!(Value::Object(details), json!({"path": r"E:\a.txt", "removable": true, "serial": "S-1", "transport": "unknown", "lab_volume": true}));
        // The stage the agent names to the server follows from the mechanisms, as the interface defines it.
        struct NoPrograms;
        impl dlp_core::intercept::ProgramControl for NoPrograms {
            fn timing(&self) -> Timing {
                Timing::AfterOperation
            }
            fn sweep(&self, _policies: &[Value]) -> Vec<dlp_core::intercept::ProgramFinding> {
                Vec::new()
            }
        }
        struct OpenNetwork;
        impl dlp_core::intercept::NetworkWatch for OpenNetwork {
            fn agent_blocked(&self) -> bool {
                false
            }
        }
        let interception = Interception { storage, writes, programs: Arc::new(NoPrograms), network: Arc::new(OpenNetwork) };
        assert_eq!(interception.stage(), "standard");
    }

    #[cfg(windows)]
    #[test]
    fn a_file_is_watched_taken_and_purged_through_the_interface() {
        let root = std::env::temp_dir().join(format!("dlp-media-interface-{}", uuid::Uuid::new_v4()));
        let stick = root.join("stick");
        fs::create_dir_all(&stick).unwrap();
        let writes: Arc<dyn WriteControl> = Arc::new(StandardWrites);
        let mut watch = writes.watch(&format!("{}{}", stick.display(), std::path::MAIN_SEPARATOR));
        assert!(watch.changes().is_empty());
        fs::write(stick.join("список.txt"), "ИИН 900515300018").unwrap();
        assert!(watch.changes().is_empty());
        let written = watch.changes();
        assert_eq!(written.len(), 1);

        let taken = writes.take(&written[0].path, &root, &json!({"policies": ["ИИН"]}));
        assert_eq!(taken.status, "quarantined");
        assert!(!written[0].path.exists());
        assert!(quarantine::folder(&root).join(format!("{}.bin", taken.id)).exists());
        // The file was taken, not written: the watch has nothing more to tell.
        assert!(watch.changes().is_empty());
        assert_eq!(writes.purge(&root, 30), 0);
        assert_eq!(writes.purge(&root, 0), 1);
        assert_eq!(fs::read_dir(quarantine::folder(&root)).unwrap().count(), 0);
        fs::remove_dir_all(&root).unwrap();
    }

    /// The one test that reads and changes the switches of the installation in the environment of the process.
    #[test]
    fn without_the_switch_of_the_installation_the_policy_of_the_system_is_never_touched() {
        let folder = std::env::temp_dir().join(format!("dlp-media-switch-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&folder).unwrap();
        let prior = std::env::var_os(storage_policy::ENFORCEMENT_SWITCH);
        let prior_days = std::env::var_os(quarantine::KEEP_DAYS_SWITCH);
        let prior_seconds = std::env::var_os(scanner::INTERVAL_SWITCH);
        std::env::set_var(storage_policy::ENFORCEMENT_SWITCH, "false");

        let storage = StandardStorage::new();
        let deny = [json!({"channel": "usb", "mode": "block", "usb_action": "deny_all"})];
        assert_eq!(storage.apply(&deny, &folder), "unsupported");
        assert_eq!(install_policy::apply(&install_policy::Plan { deny: true, allow: Vec::new() }, &folder).unwrap(), "unsupported");
        // Invalid settings leave backups pending and do not authorize registry writes.
        std::env::set_var(storage_policy::ENFORCEMENT_SWITCH, "unknown");
        fs::write(folder.join(storage_policy::BACKUP_NAME), "synthetic pending restore marker").unwrap();
        fs::write(folder.join(install_policy::BACKUP_NAME), "synthetic pending restore marker").unwrap();
        assert_eq!(storage.apply(&[], &folder), "restore_required");
        assert_eq!(install_policy::apply(&install_policy::Plan::default(), &folder).unwrap(), "restore_required");
        assert_eq!(storage.last_failure(), None);
        assert_eq!(feedback::status(&json!({"channel": "usb", "mode": "audit"}), &storage.apply(&[], &folder), false), "failed");
        #[cfg(windows)]
        {
            std::env::set_var(storage_policy::ENFORCEMENT_SWITCH, "false");
            assert_eq!(storage.apply(&deny, &folder), "failed");
            assert_eq!(storage.last_failure(), Some("CryptographicException"));
            assert_eq!(install_policy::apply(&install_policy::Plan::default(), &folder).unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        }

        for (days, kept) in [("7", 7), ("0", 1), ("9000", 365), ("soon", 30), ("", 30)] {
            std::env::set_var(quarantine::KEEP_DAYS_SWITCH, days);
            assert_eq!(quarantine::keep_days(), kept);
        }
        let blocking = [json!({"channel": "file", "mode": "block", "location": "removable", "condition": "any"})];
        let watching = [json!({"channel": "file", "mode": "audit", "location": "removable", "condition": "any"})];
        for (seconds, pause) in [("10", 10), ("1", 2), ("600", 60), ("often", 5)] {
            std::env::set_var(scanner::INTERVAL_SWITCH, seconds);
            assert_eq!(scanner::interval(&watching), Duration::from_secs(pause));
            // While a rule blocks files on media the listings are compared every second, whatever was chosen.
            assert_eq!(scanner::interval(&blocking), Duration::from_secs(1));
        }

        match prior {
            Some(value) => std::env::set_var(storage_policy::ENFORCEMENT_SWITCH, value),
            None => std::env::remove_var(storage_policy::ENFORCEMENT_SWITCH),
        }
        for (name, prior) in [(quarantine::KEEP_DAYS_SWITCH, prior_days), (scanner::INTERVAL_SWITCH, prior_seconds)] {
            match prior {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
        fs::remove_dir_all(&folder).unwrap();
    }
}
