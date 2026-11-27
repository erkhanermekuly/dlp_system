//! The interface between the logic of the policies and the mechanisms that watch and stop operations
//! (ТЗ 2.1, AR-03).
//!
//! The policy logic — which medium is refused, which file must not stay on it, which program must not run —
//! knows nothing of how that is carried out. It asks through the traits of this module. Stage 1 implements them
//! with the standard mechanisms of Windows (`dlp-media`, `dlp-protect`): the removable-storage policy of the
//! system, ejecting a device, comparing listings of a volume after a write and moving a file into quarantine,
//! closing a forbidden program after it started. Stage 2 puts a kernel driver (a file-system minifilter and WFP,
//! section 13.2 of the specification) behind the same traits: [`Timing::BeforeOperation`] instead of
//! [`Timing::AfterOperation`], and nothing above this module changes.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Map, Value};

/// When a mechanism acts on an operation a policy forbids.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Timing {
    /// The operation happened and is undone within moments (stage 1: the standard mechanisms of Windows).
    AfterOperation,
    /// The operation is refused before it completes (stage 2: the kernel driver).
    BeforeOperation,
}

/// A file found written, changed or removed on a controlled volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileChange {
    pub path: PathBuf,
    /// «created», «modified» or «deleted».
    pub operation: String,
    pub size: u64,
}

/// What became of a file a policy does not allow to stay where it was written.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Taken {
    /// «quarantined» when the file is off the medium and kept on the computer; «failed» otherwise.
    pub status: String,
    /// The identifier of the file in quarantine.
    pub id: String,
    pub sha256: String,
    /// Why it failed («file_in_use», «hash_mismatch»…); empty on success.
    pub reason: String,
}

/// A file kept in quarantine: where it was taken from and the medium it was on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Kept {
    pub path: PathBuf,
    /// The serial number of the medium; "" when it had none.
    pub serial: String,
    /// The client of cloud storage whose folder the file was taken out of («onedrive»…); "" for a file of a medium.
    pub cloud_provider: String,
    pub size: u64,
    pub sha256: String,
}

/// What became of a kept file the officer decided to give back.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Returned {
    /// «restored» when the file is back where it was taken from; «failed» otherwise.
    pub status: String,
    /// Why it failed («gone», «medium_absent», «exists»…); empty on success.
    pub reason: String,
}

/// Control of removable storage as a whole (US-02, US-04) and of one medium.
pub trait RemovableStorage: Send + Sync {
    /// The name of the mechanism in events («windows.removable_storage.deny_write»…).
    fn mechanism(&self) -> &'static str;

    /// Brings the restriction of the computer in line with the policies (no restriction, read-only, no storage at
    /// all) and tells what state it is in now, as the agent reports it: «unsupported», «audit», «configured»,
    /// «configured_pending_test», «conflict», «restore_required», «failed».
    fn apply(&self, policies: &[Value], data_root: &Path) -> String;

    /// The kind of error behind the last «failed» of [`RemovableStorage::apply`], for the «reason» of the event
    /// «agent.enforcement_failed»; `None` when the last call did not fail with an error.
    fn last_failure(&self) -> Option<&'static str> {
        None
    }

    /// What is known of the medium behind a volume («E:\»): serial number, model, device path, transport.
    fn describe(&self, volume: &str) -> Map<String, Value>;

    /// Takes a medium away from the person. `Err` carries the reason the system gave.
    fn eject(&self, device: &Map<String, Value>) -> Result<(), String>;
}

/// The changes on one controlled volume.
pub trait VolumeWatch: Send {
    fn root(&self) -> &str;
    /// The files written, changed or removed since the last call.
    fn changes(&mut self) -> Vec<FileChange>;
    /// True when the volume holds more files than are followed; the rest is not watched and that is reported.
    fn truncated(&self) -> bool;
}

/// Control of what is written to removable media (US-05, US-07) — and, at stage 2, anywhere (FL-04).
pub trait WriteControl: Send + Sync {
    fn timing(&self) -> Timing;

    /// Starts to follow a volume.
    fn watch(&self, volume: &str) -> Box<dyn VolumeWatch>;

    /// Takes a file a policy forbids off the medium and keeps it on the computer; `about` (the policies, the
    /// person, the medium) is kept beside it for the officer.
    fn take(&self, file: &Path, data_root: &Path, about: &Value) -> Taken;

    /// Removes files kept longer than `keep_days`; returns how many.
    fn purge(&self, data_root: &Path, keep_days: u32) -> usize;

    /// What is kept under an identifier [`WriteControl::take`] gave; `None` when nothing is.
    fn kept(&self, _id: &str, _data_root: &Path) -> Option<Kept> {
        None
    }

    /// Gives a kept file back to where it was taken from, when the officer decided so. Nothing is overwritten: a
    /// file that stands there now stays, and the kept one stays kept.
    fn give_back(&self, _id: &str, _data_root: &Path) -> Returned {
        Returned { status: "failed".into(), reason: "unsupported".into() }
    }
}

/// What a sweep of the running programs found and did.
#[derive(Clone, Debug, PartialEq)]
pub struct ProgramFinding {
    /// «app.launch_blocked», «app.launched», «app.file_transfer».
    pub event_type: String,
    pub details: Value,
    /// A notice for the person: title and text, when the policy asks for one or a program was closed.
    pub notice: Option<(String, String)>,
}

/// Control of programs a policy forbids to run (MS-03) and registration of what they send (MS-02).
pub trait ProgramControl: Send + Sync {
    fn timing(&self) -> Timing;

    /// Looks at the programs running now against the policies of the channel «app»: closes those forbidden,
    /// registers those watched. Called every second or two and at once when the policies change.
    fn sweep(&self, policies: &[Value]) -> Vec<ProgramFinding>;
}

/// Watching the network access of the agent itself (SP-04).
pub trait NetworkWatch: Send + Sync {
    /// Whether a rule of the firewall of this computer blocks the agent.
    fn agent_blocked(&self) -> bool;
}

/// The mechanisms in force. Built once at the start of the agent; the policy logic holds only this.
#[derive(Clone)]
pub struct Interception {
    pub storage: Arc<dyn RemovableStorage>,
    pub writes: Arc<dyn WriteControl>,
    pub programs: Arc<dyn ProgramControl>,
    pub network: Arc<dyn NetworkWatch>,
}

impl Interception {
    /// The capabilities the agent names to the server for these mechanisms.
    pub fn stage(&self) -> &'static str {
        match self.writes.timing() {
            Timing::AfterOperation => "standard",
            Timing::BeforeOperation => "driver",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct NoStorage;
    impl RemovableStorage for NoStorage {
        fn mechanism(&self) -> &'static str {
            "test"
        }
        fn apply(&self, _policies: &[Value], _data_root: &Path) -> String {
            "unsupported".into()
        }
        fn describe(&self, volume: &str) -> Map<String, Value> {
            json!({"path": volume}).as_object().cloned().unwrap_or_default()
        }
        fn eject(&self, _device: &Map<String, Value>) -> Result<(), String> {
            Err("unsupported".into())
        }
    }

    struct Listing(Timing);
    impl WriteControl for Listing {
        fn timing(&self) -> Timing {
            self.0
        }
        fn watch(&self, volume: &str) -> Box<dyn VolumeWatch> {
            struct Empty(String);
            impl VolumeWatch for Empty {
                fn root(&self) -> &str {
                    &self.0
                }
                fn changes(&mut self) -> Vec<FileChange> {
                    Vec::new()
                }
                fn truncated(&self) -> bool {
                    false
                }
            }
            Box::new(Empty(volume.to_string()))
        }
        fn take(&self, _file: &Path, _data_root: &Path, _about: &Value) -> Taken {
            Taken { status: "failed".into(), reason: "test".into(), ..Taken::default() }
        }
        fn purge(&self, _data_root: &Path, _keep_days: u32) -> usize {
            0
        }
    }

    struct NoPrograms;
    impl ProgramControl for NoPrograms {
        fn timing(&self) -> Timing {
            Timing::AfterOperation
        }
        fn sweep(&self, _policies: &[Value]) -> Vec<ProgramFinding> {
            Vec::new()
        }
    }

    struct OpenNetwork;
    impl NetworkWatch for OpenNetwork {
        fn agent_blocked(&self) -> bool {
            false
        }
    }

    /// The policy logic sees mechanisms only through the traits: a driver behind them changes the stage, nothing else.
    #[test]
    fn a_driver_takes_the_place_of_the_standard_mechanisms_behind_the_same_interface() {
        let build = |timing| Interception {
            storage: Arc::new(NoStorage),
            writes: Arc::new(Listing(timing)),
            programs: Arc::new(NoPrograms),
            network: Arc::new(OpenNetwork),
        };
        let standard = build(Timing::AfterOperation);
        assert_eq!(standard.stage(), "standard");
        assert_eq!(build(Timing::BeforeOperation).stage(), "driver");
        assert_eq!(standard.storage.describe("E:\\")["path"], json!("E:\\"));
        assert_eq!(standard.writes.watch("E:\\").root(), "E:\\");
        assert!(standard.programs.sweep(&[]).is_empty());
        assert!(!standard.network.agent_blocked());
    }
}
