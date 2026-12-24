//! A short-lived handoff between LocalSystem processes for an approved removal or a verified update.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use dlp_core::{clock, dpapi, fsx};

const DIRECTORY: &str = "stop-authority";
const FILE: &str = "grant.bin";

/// No mark is ever left for longer; one that claims more was not left by the agent.
pub const LONGEST_MINUTES: u32 = 60;

pub const REMOVE: &str = "remove";
pub const UPDATE: &str = "update";
const PENDING: &str = "pending_removal";

#[derive(Serialize, Deserialize)]
struct Mark {
    until: String,
    purpose: String,
    by: String,
    target: Option<RemovalTarget>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalTarget {
    pub server: String,
    pub ca_file: Option<String>,
    pub endpoint_id: String,
}

/// An authorisation in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub until: OffsetDateTime,
    pub purpose: String,
    pub by: String,
    target: Option<RemovalTarget>,
}

impl Grant {
    /// A grant for the checks of other crates; it is written nowhere.
    #[doc(hidden)]
    pub fn for_check(purpose: &str) -> Grant {
        Grant { until: clock::now(), purpose: purpose.to_string(), by: "check".to_string(), target: None }
    }
}

/// Records that the running service received a removal order. The installer must still claim it from the server.
pub fn stage_removal(root: &Path, target: RemovalTarget) -> io::Result<()> {
    grant_at(root, 5, PENDING, "agent", Some(target), clock::now())
}

pub fn removal_target(root: &Path) -> Option<RemovalTarget> {
    read_at(root, clock::now()).filter(|grant| grant.purpose == PENDING)?.target
}

/// Authorizes a stop after the installer claimed removal or the agent verified its update.
pub fn grant(root: &Path, minutes: u32, purpose: &str, by: &str) -> io::Result<()> {
    if !matches!(purpose, REMOVE | UPDATE) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsupported stop purpose"));
    }
    grant_at(root, minutes, purpose, by, None, clock::now())
}

fn grant_at(root: &Path, minutes: u32, purpose: &str, by: &str, target: Option<RemovalTarget>, now: OffsetDateTime) -> io::Result<()> {
    let until = now + Duration::minutes(i64::from(minutes.clamp(1, LONGEST_MINUTES)));
    let mark = Mark { until: clock::iso(until), purpose: purpose.to_string(), by: by.to_string(), target };
    let bytes = serde_json::to_vec(&mark).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let path = authority_folder(root, true)?.join(FILE);
    fsx::atomic_write(&path, &dpapi::protect_for(&bytes, dpapi::Scope::User)?)?;
    #[cfg(not(test))]
    crate::folder::seal_authority_file(&path)?;
    Ok(())
}

/// The authorisation in force now, if any.
pub fn current(root: &Path) -> Option<Grant> {
    current_at(root, clock::now())
}

fn current_at(root: &Path, now: OffsetDateTime) -> Option<Grant> {
    read_at(root, now).filter(|grant| matches!(grant.purpose.as_str(), REMOVE | UPDATE))
}

fn read_at(root: &Path, now: OffsetDateTime) -> Option<Grant> {
    let path = authority_folder(root, false).ok()?.join(FILE);
    #[cfg(not(test))]
    let bytes = dpapi::unprotect(&crate::folder::read_authority_file(&path).ok()?).ok()?;
    #[cfg(test)]
    let bytes = fsx::read_protected(&path).ok()??;
    let mark: Mark = serde_json::from_slice(&bytes).ok()?;
    let until = clock::parse(&mark.until)?;
    let in_force = until > now && until - now <= Duration::minutes(i64::from(LONGEST_MINUTES));
    in_force.then_some(Grant { until, purpose: mark.purpose, by: mark.by, target: mark.target })
}

fn authority_folder(root: &Path, create: bool) -> io::Result<std::path::PathBuf> {
    let folder = root.join(DIRECTORY);
    #[cfg(not(test))]
    {
        if !dlp_core::session::is_system() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "stop grants are reserved for LocalSystem"));
        }
        crate::folder::system_authority(&folder, create)?;
    }
    #[cfg(test)]
    if create {
        std::fs::create_dir_all(&folder)?;
    }
    Ok(folder)
}

/// Whether a stop of the agent is authorised now. The service asks this when it receives a stop control; the
/// watchdog and the watch ask it before they call something an attack.
pub fn granted(root: &Path) -> bool {
    current(root).is_some()
}

/// Withdraws the authorisation: the maintenance is over, or the agent started again after an update.
pub fn revoke(root: &Path) {
    let Ok(folder) = authority_folder(root, false) else { return };
    if let Err(error) = fsx::remove(&folder.join(FILE)) {
        log::warn!("The authorisation to stop was not withdrawn ({})", error.kind());
    }
}

/// An agent starting again must never reuse the approval from a previous removal.
pub fn revoke_previous_removal(root: &Path) {
    if read_at(root, clock::now()).is_some_and(|grant| matches!(grant.purpose.as_str(), REMOVE | PENDING)) {
        revoke(root);
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::testing::Scratch;

    #[test]
    fn an_authorisation_stands_for_its_minutes_and_no_longer() {
        let scratch = Scratch::new("authorize");
        let root = scratch.path();
        assert!(!granted(root));
        let target = RemovalTarget { server: "https://dlp.example".into(), ca_file: None, endpoint_id: "device-1".into() };
        stage_removal(root, target.clone()).unwrap();
        assert_eq!(removal_target(root), Some(target));
        assert!(!granted(root));
        grant(root, 10, REMOVE, "console_permission").unwrap();
        let now = clock::now();
        let grant = current(root).unwrap();
        assert_eq!((grant.purpose.as_str(), grant.by.as_str()), (REMOVE, "console_permission"));
        assert!(grant.until > now + Duration::minutes(9) && grant.until <= now + Duration::minutes(10));
        assert!(granted(root));
        assert!(removal_target(root).is_none());
        super::grant(root, 15, UPDATE, "agent").unwrap();
        assert!(granted(root));
        super::grant(root, 10, REMOVE, "console_permission").unwrap();
        assert!(current_at(root, now + Duration::minutes(9)).is_some());
        assert_eq!(current_at(root, now + Duration::minutes(11)), None);
        // The mark is not readable text on the disk.
        let kept = std::fs::read(root.join(DIRECTORY).join(FILE)).unwrap();
        assert!(!String::from_utf8_lossy(&kept).contains("console_permission"));
    }

    #[test]
    fn a_withdrawn_authorisation_is_gone() {
        let scratch = Scratch::new("revoke");
        let root = scratch.path();
        grant(root, 15, REMOVE, "console_permission").unwrap();
        assert!(granted(root));
        revoke(root);
        assert!(!granted(root));
        assert!(!root.join(DIRECTORY).join(FILE).exists());
        revoke(root);
    }

    #[test]
    fn a_restarted_agent_clears_old_removal_and_preserves_signed_update_authority() {
        let scratch = Scratch::new("restart");
        let root = scratch.path();
        grant(root, 5, REMOVE, "console_permission").unwrap();
        revoke_previous_removal(root);
        assert!(!granted(root));
        grant(root, 20, UPDATE, "agent").unwrap();
        revoke_previous_removal(root);
        assert_eq!(current(root).unwrap().purpose, UPDATE);
    }

    #[test]
    fn a_changed_or_forged_mark_authorises_nothing() {
        let scratch = Scratch::new("forged");
        let root = scratch.path();
        let file = authority_folder(root, true).unwrap().join(FILE);

        // A mark written by hand, without the protection of the computer.
        let until = clock::iso(clock::now() + Duration::minutes(5));
        std::fs::write(&file, format!(r#"{{"until":"{until}","purpose":"stop","by":"password"}}"#)).unwrap();
        assert!(!granted(root));

        // A real mark with one byte changed.
        grant(root, 10, REMOVE, "console_permission").unwrap();
        let mut bytes = std::fs::read(&file).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        std::fs::write(&file, &bytes).unwrap();
        assert!(!granted(root));

        // A protected mark that claims more time than the agent ever gives, or no time, or nonsense.
        for forged in [
            format!(r#"{{"until":"{}","purpose":"stop","by":"password"}}"#, clock::iso(clock::now() + Duration::days(365))),
            r#"{"until":"","purpose":"stop","by":"password"}"#.to_string(),
            r#"{"until":"tomorrow","purpose":"stop","by":"password"}"#.to_string(),
            r#"{"purpose":"stop"}"#.to_string(),
            "[]".to_string(),
        ] {
            fsx::write_protected(&file, forged.as_bytes()).unwrap();
            assert!(!granted(root), "{forged}");
        }

        // The longest authorisation the agent gives is an hour, whatever is asked.
        grant(root, 100_000, UPDATE, "agent").unwrap();
        let grant = current(root).unwrap();
        assert!(grant.until <= clock::now() + Duration::minutes(i64::from(LONGEST_MINUTES)));
    }
}
