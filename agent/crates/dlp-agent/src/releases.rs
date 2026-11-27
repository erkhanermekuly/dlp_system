//! The decisions of the security officer to give files back from quarantine, as the server sends them with the
//! policies («quarantine_releases»), and which of them this agent has carried out already.
//!
//! The server names a decision until the event about it arrives, and the event may wait in the queue while the
//! connection is down. A decision is therefore carried out once: its identifier is kept on the disk, so a restart
//! between the work and the delivery of its event does not do it — and report it — a second time.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use dlp_core::json;
use serde_json::Value;

/// The file of the identifiers carried out, one per line, the latest last.
const FILE: &str = "quarantine-releases.txt";
/// How many of them are remembered: far more than a server names at once.
const REMEMBERED: usize = 500;
/// How many decisions one answer of the server may carry.
const PER_ANSWER: usize = 100;

/// An identifier as the server makes them: letters, digits and dashes, not longer than a UUID with room to spare.
fn plain(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// The decisions an answer of the server names: the identifier of the decision and of the file in quarantine.
pub fn parse(answer: &Value) -> Vec<(String, String)> {
    json::list(answer, "quarantine_releases")
        .iter()
        .filter_map(|entry| {
            let (request, file) = (json::text(entry, "id"), json::text(entry, "quarantine_id"));
            (plain(request) && plain(file)).then(|| (request.to_string(), file.to_string()))
        })
        .take(PER_ANSWER)
        .collect()
}

/// The decisions carried out.
pub struct Releases {
    file: PathBuf,
    done: VecDeque<String>,
}

impl Releases {
    /// Reads what an earlier run carried out; a file that is not there or cannot be read is an empty list.
    pub fn load(data_root: &Path) -> Releases {
        Releases::kept_in(data_root, FILE)
    }

    /// The same memory of things done once, kept in another file: the decisions on requests for approval the person
    /// was told about.
    pub fn kept_in(data_root: &Path, name: &str) -> Releases {
        let file = data_root.join(name);
        let done = std::fs::read_to_string(&file).map(|text| text.lines().map(str::trim).filter(|line| plain(line)).map(str::to_string).collect()).unwrap_or_default();
        Releases { file, done }
    }

    /// Whether a decision is new. It is remembered at once, before the work: a decision is never carried out twice,
    /// even when the agent is ended in the middle of it.
    pub fn begin(&mut self, request: &str) -> bool {
        if self.done.iter().any(|done| done == request) {
            return false;
        }
        self.done.push_back(request.to_string());
        while self.done.len() > REMEMBERED {
            self.done.pop_front();
        }
        let text: String = self.done.iter().map(|id| format!("{id}\n")).collect();
        if let Err(error) = std::fs::write(&self.file, text) {
            log::warn!("The decisions about quarantined files carried out were not kept ({})", error.kind());
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_decisions_of_an_answer_are_read_and_anything_that_is_not_an_identifier_is_left_out() {
        let answer = json!({"quarantine_releases": [
            {"id": "5f0c1c2e-1111-4222-8333-444455556666", "quarantine_id": "0123456789abcdef0123456789abcdef"},
            {"id": "", "quarantine_id": "0123456789abcdef0123456789abcdef"},
            {"id": "a", "quarantine_id": "..\\..\\file"},
            {"quarantine_id": "0123456789abcdef0123456789abcdef"},
            "text",
        ]});
        assert_eq!(parse(&answer), vec![("5f0c1c2e-1111-4222-8333-444455556666".to_string(), "0123456789abcdef0123456789abcdef".to_string())]);
        assert!(parse(&json!({})).is_empty());
        assert!(parse(&json!({"quarantine_releases": "all"})).is_empty());
    }

    #[test]
    fn a_decision_is_carried_out_once_and_that_survives_a_restart() {
        let folder = std::env::temp_dir().join(format!("dlp-agent-releases-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        let mut releases = Releases::load(&folder);
        assert!(releases.begin("request-1"));
        assert!(!releases.begin("request-1"));
        assert!(releases.begin("request-2"));
        // Another run of the agent knows what the one before did.
        let mut later = Releases::load(&folder);
        assert!(!later.begin("request-1") && !later.begin("request-2") && later.begin("request-3"));
        // Only the latest are remembered.
        for n in 0..REMEMBERED {
            assert!(later.begin(&format!("more-{n}")));
        }
        assert!(later.begin("request-1"), "the oldest are forgotten");
        assert_eq!(std::fs::read_to_string(folder.join(FILE)).unwrap().lines().count(), REMEMBERED);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
