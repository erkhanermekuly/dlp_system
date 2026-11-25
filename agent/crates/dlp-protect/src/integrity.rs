//! Integrity of the agent (ТЗ 2.1, SP-03): its program files and the configuration of its two services, compared
//! with a baseline.
//!
//! The baseline is kept in the data folder under the protection of the computer and outlives a restart: what was
//! changed while the agent did not run is seen when it starts. The C# agent took a new baseline at every start,
//! so it saw only what changed while it ran; its file (a plain list of files) is taken as «no baseline yet».
//!
//! The settings of the agent live in the value `Environment` of the service key and hold a secret (the enrolment
//! token), so only their SHA-256 is kept and compared: a change is seen, the values are never written anywhere.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use ring::digest;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use dlp_core::{fsx, GUARD_SERVICE_NAME, SERVICE_NAME};

use crate::service::{self, ServiceManager};

const FILE: &str = "integrity-baseline.json";

/// A full reading of every file at least this often; in between, a file is read again only when its size or its
/// time changed. The agent, the content module and the text recognition are tens of megabytes: reading them all
/// every half a minute would cost more than it protects.
const FULL_EVERY_MS: u64 = 4 * 60 * 1000;

/// The services whose configuration is part of the baseline.
pub const SERVICES: [&str; 2] = [SERVICE_NAME, GUARD_SERVICE_NAME];

/// File name → SHA-256 in upper-case hexadecimal, as the C# agent wrote it.
pub type Files = BTreeMap<String, String>;

/// The configuration of a service that matters: what it runs, whether it starts by itself, as whom, with which
/// settings (their SHA-256).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServicePrint {
    pub binary_path: String,
    pub start_type: u32,
    pub account: String,
    pub environment: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub files: Files,
    #[serde(default)]
    pub services: BTreeMap<String, ServicePrint>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

fn sha256_of(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut context = digest::Context::new(&digest::SHA256);
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        context.update(&buffer[..read]);
    }
    Ok(hex(context.finish().as_ref()))
}

/// The files of the agent whose change is watched: the executables and the libraries beside it.
fn program_files(install_dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(listing) = fs::read_dir(install_dir) else { return Vec::new() };
    listing
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .filter(|path| path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("dll")))
        .filter_map(|path| Some((path.file_name()?.to_str()?.to_string(), path)))
        .collect()
}

/// The fingerprint of the program files now. A file that cannot be read is left out.
pub fn fingerprint(install_dir: &Path) -> Files {
    program_files(install_dir).into_iter().filter_map(|(name, path)| Some((name, sha256_of(&path).ok()?))).collect()
}

struct Seen {
    size: u64,
    modified: Option<SystemTime>,
    hash: String,
}

/// The fingerprint of the program files for a watch that asks every half a minute: see [`FULL_EVERY_MS`].
#[derive(Default)]
pub(crate) struct Fingerprinter {
    seen: BTreeMap<String, Seen>,
    last_full: Option<u64>,
}

impl Fingerprinter {
    pub fn current(&mut self, install_dir: &Path, now_ms: u64) -> Files {
        let full = self.last_full.is_none_or(|at| now_ms.saturating_sub(at) >= FULL_EVERY_MS);
        if full {
            self.last_full = Some(now_ms);
        }
        let mut seen = BTreeMap::new();
        for (name, path) in program_files(install_dir) {
            let (size, modified) = fs::metadata(&path).map(|about| (about.len(), about.modified().ok())).unwrap_or((0, None));
            let known = self.seen.remove(&name);
            let unchanged = known.as_ref().is_some_and(|known| known.size == size && known.modified == modified && modified.is_some());
            let hash = if unchanged && !full {
                known.map(|known| known.hash)
            } else {
                // A file held by another program for a moment (an antivirus reading it) is not a removed file:
                // what is known of it stands until it can be read again.
                sha256_of(&path).ok().or(known.map(|known| known.hash))
            };
            if let Some(hash) = hash {
                seen.insert(name, Seen { size, modified, hash });
            }
        }
        self.seen = seen;
        self.seen.iter().map(|(name, seen)| (name.clone(), seen.hash.clone())).collect()
    }
}

/// The files that differ from the baseline: changed, removed or added, each named with what happened to it (in
/// Russian, as the officer reads it in the event). Empty when the agent is intact. File names are compared as
/// Windows compares them, without regard to case.
pub fn changes(baseline: &Files, current: &Files) -> Vec<String> {
    let now: BTreeMap<String, &String> = current.iter().map(|(name, hash)| (name.to_lowercase(), hash)).collect();
    let before: BTreeSet<String> = baseline.keys().map(|name| name.to_lowercase()).collect();
    let mut changed = Vec::new();
    for (name, hash) in baseline {
        match now.get(&name.to_lowercase()) {
            None => changed.push(format!("{name} (удалён)")),
            Some(found) if !found.eq_ignore_ascii_case(hash) => changed.push(format!("{name} (изменён)")),
            Some(_) => {}
        }
    }
    for name in current.keys().filter(|name| !before.contains(&name.to_lowercase())) {
        changed.push(format!("{name} (добавлен)"));
    }
    changed.sort_by_key(|entry| entry.to_lowercase());
    changed
}

/// The configuration of a service now; `None` when there is no such service.
pub fn service_print(services: &dyn ServiceManager, name: &str) -> Option<ServicePrint> {
    let config = services.config(name)?;
    let environment = services
        .environment(name)
        .map(|lines| hex(digest::digest(&digest::SHA256, lines.join("\0").as_bytes()).as_ref()))
        .unwrap_or_default();
    Some(ServicePrint { binary_path: config.binary_path, start_type: config.start_type, account: config.account, environment })
}

/// What differs between two configurations of a service, by the names the events use.
pub fn service_changes(baseline: &ServicePrint, current: &ServicePrint) -> Vec<&'static str> {
    let mut changed = Vec::new();
    if baseline.binary_path != current.binary_path {
        changed.push("binary_path");
    }
    if baseline.start_type != current.start_type {
        changed.push("start_type");
    }
    if baseline.account != current.account {
        changed.push("account");
    }
    if baseline.environment != current.environment {
        changed.push("environment");
    }
    changed
}

/// The configuration of the services of the agent that exist on this computer.
pub(crate) fn service_prints(services: &dyn ServiceManager) -> BTreeMap<String, ServicePrint> {
    SERVICES.iter().filter_map(|name| Some((name.to_string(), service_print(services, name)?))).collect()
}

impl Baseline {
    /// The baseline kept in the data folder. `Ok(None)`: none yet (or the file of the C# agent). An error: the
    /// file is there and cannot be read — somebody changed it.
    pub fn load(root: &Path) -> io::Result<Option<Baseline>> {
        let Some(bytes) = fsx::read_protected(&root.join(FILE))? else { return Ok(None) };
        let kept: Value = serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        // The C# agent kept {file name: hash} and nothing else.
        if kept.as_object().is_some_and(|map| !map.contains_key("files") && map.values().all(Value::is_string)) {
            return Ok(None);
        }
        serde_json::from_value(kept).map(Some).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub fn save(&self, root: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec(self).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        fsx::write_protected(&root.join(FILE), &bytes)
    }
}

/// When the kept baseline was last written, to notice that somebody else wrote it.
pub(crate) fn stamp(root: &Path) -> Option<(u64, SystemTime)> {
    let about = fs::metadata(root.join(FILE)).ok()?;
    Some((about.len(), about.modified().ok()?))
}

/// Takes the program files and the service configuration as they are now for the baseline. The main program calls
/// this after an update whose signature it verified itself and put in place; the running watch takes the new
/// baseline up at its next pass.
pub fn rebaseline(install_dir: &Path, root: &Path) -> io::Result<()> {
    rebaseline_with(install_dir, root, service::system().as_ref())
}

/// [`rebaseline`] with the service manager to ask (the one of Windows, outside the checks).
pub(crate) fn rebaseline_with(install_dir: &Path, root: &Path, services: &dyn ServiceManager) -> io::Result<()> {
    let baseline = Baseline { files: fingerprint(install_dir), services: service_prints(services) };
    baseline.save(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::fake::{Service, Services};
    use crate::service::AUTO_START;
    use crate::testing::Scratch;

    fn program(scratch: &Scratch) -> PathBuf {
        let folder = scratch.path().join("program");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("dlp-agent.exe"), "one").unwrap();
        fs::write(folder.join("helper.dll"), "helper").unwrap();
        fs::write(folder.join("readme.txt"), "not a program").unwrap();
        fs::create_dir_all(folder.join("tessdata.dll")).unwrap();
        folder
    }

    #[test]
    fn a_changed_a_removed_and_an_added_file_of_the_agent_are_noticed() {
        let scratch = Scratch::new("integrity");
        let folder = program(&scratch);
        let baseline = fingerprint(&folder);
        assert_eq!(baseline.keys().collect::<Vec<_>>(), ["dlp-agent.exe", "helper.dll"]);
        // SHA-256 of «one», in the upper case the C# agent wrote.
        assert_eq!(baseline["dlp-agent.exe"], "7692C3AD3540BB803C020B3AEE66CD8887123234EA0C6E7143C0ADD73FF431ED");
        assert!(changes(&baseline, &fingerprint(&folder)).is_empty());

        fs::write(folder.join("dlp-agent.exe"), "two").unwrap();
        fs::remove_file(folder.join("helper.dll")).unwrap();
        fs::write(folder.join("Extra.DLL"), "x").unwrap();
        fs::write(folder.join("notes.txt"), "still not a program").unwrap();
        assert_eq!(changes(&baseline, &fingerprint(&folder)), ["dlp-agent.exe (изменён)", "Extra.DLL (добавлен)", "helper.dll (удалён)"]);

        // A file renamed in its case only is the same file to Windows.
        let renamed: Files = baseline.iter().map(|(name, hash)| (name.to_uppercase(), hash.to_lowercase())).collect();
        assert!(changes(&baseline, &renamed).is_empty());
        assert!(fingerprint(&scratch.path().join("no such folder")).is_empty());
    }

    #[test]
    fn between_full_readings_a_file_is_read_again_only_when_its_size_or_time_changed() {
        let scratch = Scratch::new("fingerprinter");
        let folder = program(&scratch);
        let agent = folder.join("dlp-agent.exe");
        let mut watch = Fingerprinter::default();
        let baseline = watch.current(&folder, 0);
        assert_eq!(baseline, fingerprint(&folder));

        // An ordinary replacement changes the time of the file: seen at the next look.
        fs::write(&agent, "two").unwrap();
        File::options().write(true).open(&agent).unwrap().set_modified(SystemTime::now() + std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(changes(&baseline, &watch.current(&folder, 30_000)), ["dlp-agent.exe (изменён)"]);

        // A replacement of the same size with the old time put back is seen at the next full reading.
        let before = fs::metadata(&agent).unwrap().modified().unwrap();
        let seen = watch.current(&folder, 60_000);
        fs::write(&agent, "six").unwrap();
        File::options().write(true).open(&agent).unwrap().set_modified(before).unwrap();
        assert!(changes(&seen, &watch.current(&folder, 90_000)).is_empty());
        assert_eq!(changes(&seen, &watch.current(&folder, FULL_EVERY_MS + 1)), ["dlp-agent.exe (изменён)"]);

        // A removed file is gone at once.
        fs::remove_file(folder.join("helper.dll")).unwrap();
        assert_eq!(changes(&baseline, &watch.current(&folder, FULL_EVERY_MS + 2)), ["dlp-agent.exe (изменён)", "helper.dll (удалён)"]);
    }

    #[cfg(windows)]
    #[test]
    fn a_file_held_by_another_program_for_a_moment_is_not_reported_as_removed() {
        use std::os::windows::fs::OpenOptionsExt;
        let scratch = Scratch::new("held");
        let folder = program(&scratch);
        let mut watch = Fingerprinter::default();
        let baseline = watch.current(&folder, 0);
        let held = File::options().read(true).share_mode(0).open(folder.join("helper.dll")).unwrap();
        assert!(sha256_of(&folder.join("helper.dll")).is_err());
        assert!(changes(&baseline, &watch.current(&folder, FULL_EVERY_MS)).is_empty());
        drop(held);
        assert!(changes(&baseline, &watch.current(&folder, 2 * FULL_EVERY_MS)).is_empty());
    }

    #[test]
    fn a_change_of_the_service_configuration_is_named_field_by_field() {
        let services = Services::with(&[(SERVICE_NAME, Service::running(r#""C:\Program Files\UniversityDlp\dlp-agent.exe""#))]);
        let baseline = service_print(&services, SERVICE_NAME).unwrap();
        assert_eq!(baseline.start_type, AUTO_START);
        assert_eq!(baseline.account, "LocalSystem");
        // The settings are a fingerprint: the address of the server and the token are not in the baseline.
        assert_eq!(baseline.environment.len(), 64);
        assert!(!format!("{baseline:?}").contains("dlp.example"));
        assert!(service_changes(&baseline, &service_print(&services, SERVICE_NAME).unwrap()).is_empty());

        services.alter(SERVICE_NAME, |service| {
            service.config.start_type = 4;
            service.config.binary_path = r"C:\Temp\other.exe".to_string();
        });
        assert_eq!(service_changes(&baseline, &service_print(&services, SERVICE_NAME).unwrap()), ["binary_path", "start_type"]);
        services.alter(SERVICE_NAME, |service| {
            service.config = Service::running(&baseline.binary_path).config;
            service.config.account = r".\somebody".to_string();
            service.environment = vec!["DLP_SERVER_URL=https://elsewhere.example".to_string()];
        });
        assert_eq!(service_changes(&baseline, &service_print(&services, SERVICE_NAME).unwrap()), ["account", "environment"]);

        // Only the services that exist are part of the baseline.
        assert_eq!(service_prints(&services).keys().collect::<Vec<_>>(), [SERVICE_NAME]);
        assert_eq!(service_print(&services, GUARD_SERVICE_NAME), None);
    }

    #[cfg(windows)]
    #[test]
    fn the_baseline_outlives_a_restart_and_a_changed_one_is_refused() {
        let scratch = Scratch::new("baseline");
        let root = scratch.path();
        let folder = program(&scratch);
        assert_eq!(Baseline::load(root).unwrap(), None);
        assert_eq!(stamp(root), None);

        rebaseline(&folder, root).unwrap();
        let kept = Baseline::load(root).unwrap().unwrap();
        assert_eq!(kept.files, fingerprint(&folder));
        assert!(stamp(root).is_some());
        // Kept under the protection of the computer, not as readable text.
        assert!(!String::from_utf8_lossy(&fs::read(root.join(FILE)).unwrap()).contains("dlp-agent.exe"));

        // The file of the C# agent — a plain list of files, taken anew at each of its starts — is no baseline.
        fsx::write_protected(&root.join(FILE), br#"{"UniversityDlp.Agent.dll":"AB12","helper.dll":"CD34"}"#).unwrap();
        assert_eq!(Baseline::load(root).unwrap(), None);

        // A baseline without services (written before the watchdog was installed) is read.
        fsx::write_protected(&root.join(FILE), br#"{"files":{"dlp-agent.exe":"AB12"}}"#).unwrap();
        assert_eq!(Baseline::load(root).unwrap().unwrap().files["dlp-agent.exe"], "AB12");

        fs::write(root.join(FILE), b"changed").unwrap();
        assert!(Baseline::load(root).is_err());
        fsx::write_protected(&root.join(FILE), br#"{"files":"none"}"#).unwrap();
        assert!(Baseline::load(root).is_err());
    }
}
