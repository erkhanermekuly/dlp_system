//! The authorisation to stop (ТЗ 2.1, SP-01): a mark in the data folder that says «a stop of the agent passed the
//! password gate», valid for minutes.
//!
//! `--stop` and `--unlock` leave it after the gate let them through. While it stands the service of the agent
//! obeys a stop control, the watchdog leaves a stopped agent alone, and the watch takes changes of the files and
//! of the service configuration for maintenance, not for an attack.
//!
//! The mark is `stop-authorized.bin`: JSON `{until, purpose, by}` under the protection of the computer. The data
//! folder is closed to ordinary users, so they cannot leave one. An administrator of the computer who knows this
//! file can forge it — the protection of the computer encrypts for any process of the computer — and that is the
//! stated limit of stage 1 (kernel-level protection, SP-06, is stage 2); nothing here tries to do better.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use dlp_core::{clock, fsx};

const FILE: &str = "stop-authorized.bin";

/// No mark is ever left for longer; one that claims more was not left by the agent.
pub const LONGEST_MINUTES: u32 = 60;

/// The purpose of `--stop`: the agent is being stopped, to be removed or replaced by an installer.
pub const STOP: &str = "stop";
/// The purpose of `--unlock`: the administrator of DLP works on the installed agent.
pub const MAINTENANCE: &str = "maintenance";

#[derive(Serialize, Deserialize)]
struct Mark {
    until: String,
    purpose: String,
    by: String,
}

/// An authorisation in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub until: OffsetDateTime,
    /// [`STOP`], [`MAINTENANCE`], or what the agent names when it authorises itself («update»).
    pub purpose: String,
    /// By what right: «password», «console_permission», «no_password_set»; «agent» for its own update.
    pub by: String,
}

impl Grant {
    /// Whether the security descriptors of the services are to be opened for the administrators while the
    /// authorisation stands. A person who passed the gate needs that: an installer deletes or reconfigures the
    /// services. An update the agent authorised itself is carried out by the system account, which needs nothing
    /// opened — so nothing is.
    pub fn opens_the_services(&self) -> bool {
        self.purpose == STOP || self.purpose == MAINTENANCE
    }
}

/// Whether an authorisation that opens the services ([`Grant::opens_the_services`]) is in force.
pub(crate) fn services_open(root: &Path) -> bool {
    current(root).is_some_and(|grant| grant.opens_the_services())
}

/// Authorises a stop for some minutes (at most [`LONGEST_MINUTES`]). Called by `--stop` and `--unlock` after the
/// password gate, and by the agent itself — with a purpose of its own, such as «update» — before it hands over
/// to the script that installs an update it verified.
pub fn grant(root: &Path, minutes: u32, purpose: &str, by: &str) -> io::Result<()> {
    grant_at(root, minutes, purpose, by, clock::now())
}

fn grant_at(root: &Path, minutes: u32, purpose: &str, by: &str, now: OffsetDateTime) -> io::Result<()> {
    let until = now + Duration::minutes(i64::from(minutes.clamp(1, LONGEST_MINUTES)));
    let mark = Mark { until: clock::iso(until), purpose: purpose.to_string(), by: by.to_string() };
    let bytes = serde_json::to_vec(&mark).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    fsx::write_protected(&root.join(FILE), &bytes)
}

/// The authorisation in force now, if any.
pub fn current(root: &Path) -> Option<Grant> {
    current_at(root, clock::now())
}

fn current_at(root: &Path, now: OffsetDateTime) -> Option<Grant> {
    // A mark that was changed, or copied from another computer, does not decrypt: it authorises nothing.
    let bytes = fsx::read_protected(&root.join(FILE)).ok()??;
    let mark: Mark = serde_json::from_slice(&bytes).ok()?;
    let until = clock::parse(&mark.until)?;
    let in_force = until > now && until - now <= Duration::minutes(i64::from(LONGEST_MINUTES));
    in_force.then_some(Grant { until, purpose: mark.purpose, by: mark.by })
}

/// Whether a stop of the agent is authorised now. The service asks this when it receives a stop control; the
/// watchdog and the watch ask it before they call something an attack.
pub fn granted(root: &Path) -> bool {
    current(root).is_some()
}

/// Withdraws the authorisation: the maintenance is over, or the agent started again after an update.
pub fn revoke(root: &Path) {
    if let Err(error) = fsx::remove(&root.join(FILE)) {
        log::warn!("The authorisation to stop was not withdrawn ({})", error.kind());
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
        grant(root, 10, "stop", "password").unwrap();
        let now = clock::now();
        let grant = current(root).unwrap();
        assert_eq!((grant.purpose.as_str(), grant.by.as_str()), ("stop", "password"));
        assert!(grant.until > now + Duration::minutes(9) && grant.until <= now + Duration::minutes(10));
        assert!(granted(root));
        // A person who passed the gate has the services opened; the agent's own update does not need that.
        assert!(grant.opens_the_services() && services_open(root));
        super::grant(root, 15, "update", "agent").unwrap();
        assert!(granted(root) && !services_open(root));
        super::grant(root, 10, STOP, "password").unwrap();
        assert!(current_at(root, now + Duration::minutes(9)).is_some());
        assert_eq!(current_at(root, now + Duration::minutes(11)), None);
        // The mark is not readable text on the disk.
        let kept = std::fs::read(root.join(FILE)).unwrap();
        assert!(!String::from_utf8_lossy(&kept).contains("password"));
    }

    #[test]
    fn a_withdrawn_authorisation_is_gone() {
        let scratch = Scratch::new("revoke");
        let root = scratch.path();
        grant(root, 15, "maintenance", "console_permission").unwrap();
        assert!(granted(root));
        revoke(root);
        assert!(!granted(root));
        assert!(!root.join(FILE).exists());
        revoke(root);
    }

    #[test]
    fn a_changed_or_forged_mark_authorises_nothing() {
        let scratch = Scratch::new("forged");
        let root = scratch.path();
        let file = root.join(FILE);

        // A mark written by hand, without the protection of the computer.
        let until = clock::iso(clock::now() + Duration::minutes(5));
        std::fs::write(&file, format!(r#"{{"until":"{until}","purpose":"stop","by":"password"}}"#)).unwrap();
        assert!(!granted(root));

        // A real mark with one byte changed.
        grant(root, 10, "stop", "password").unwrap();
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
        grant(root, 100_000, "maintenance", "password").unwrap();
        let grant = current(root).unwrap();
        assert!(grant.until <= clock::now() + Duration::minutes(i64::from(LONGEST_MINUTES)));
    }
}
