//! The approvals of the security officer for what a rule holds in the browser (ТЗ 2.1, PL-04).
//!
//! A rule of the channel «web» in the mode «approval» does not let a file or a text leave the browser until the
//! officer says it may. An approval names the content by the hash of its bytes (or of its text) and the site it goes
//! to, and lasts until a moment. The approvals of this computer travel with the policies («web_approvals»); they are
//! kept under the protection of the computer (`approvals.bin`), so an agent that starts without the server still knows
//! what was let through — and an approval ends by its term here too, without the server.

use std::io;
use std::path::Path;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use crate::{clock, fsx, json};

/// The file that keeps the approvals beside the policies.
pub const FILE: &str = "approvals.bin";
/// How many approvals an answer of the server may carry.
const MOST: usize = 500;

/// One approval: this content may go to this site until this moment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// The identifier of the decision on the server; an event about what passed names it.
    pub id: String,
    /// SHA-256 of the content, in lower-case hexadecimal.
    pub sha256: String,
    /// The site, in lower case.
    pub site: String,
    /// When it ends, as the server wrote it.
    pub valid_until: String,
}

impl Grant {
    fn in_force(&self, now: OffsetDateTime) -> bool {
        clock::parse(&self.valid_until).is_some_and(|until| until > now)
    }
}

/// A decision of the officer the person who asked is told about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub id: String,
    /// «approved» or «rejected».
    pub status: String,
    /// The name of the file, or what the text was («Сообщение», the subject of a letter).
    pub name: String,
    pub site: String,
    pub valid_until: String,
    /// What the officer wrote.
    pub comment: String,
}

fn hash_shape(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn plain(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// The approvals an answer of the server names; anything that is not one is left out.
pub fn parse(answer: &Value) -> Vec<Grant> {
    json::list(answer, "web_approvals")
        .iter()
        .filter_map(|entry| {
            let grant = Grant {
                id: json::text(entry, "id").to_string(),
                sha256: json::text(entry, "sha256").to_ascii_lowercase(),
                site: json::text(entry, "site").trim().to_lowercase(),
                valid_until: json::text(entry, "valid_until").to_string(),
            };
            (plain(&grant.id) && hash_shape(&grant.sha256) && !grant.site.is_empty() && clock::parse(&grant.valid_until).is_some()).then_some(grant)
        })
        .take(MOST)
        .collect()
}

/// The decisions of the last day an answer of the server names.
pub fn decisions(answer: &Value) -> Vec<Decision> {
    json::list(answer, "web_approval_decisions")
        .iter()
        .filter_map(|entry| {
            let decision = Decision {
                id: json::text(entry, "id").to_string(),
                status: json::text(entry, "status").to_string(),
                name: json::text(entry, "name").chars().take(150).collect(),
                site: json::text(entry, "site").chars().take(255).collect(),
                valid_until: json::text(entry, "valid_until").to_string(),
                comment: json::text(entry, "comment").chars().take(500).collect(),
            };
            (plain(&decision.id) && matches!(decision.status.as_str(), "approved" | "rejected")).then_some(decision)
        })
        .take(MOST)
        .collect()
}

/// The approvals in force on this computer. Cheap to clone: every holder sees what the latest answer of the server set.
#[derive(Clone, Default)]
pub struct Approvals(Arc<RwLock<Vec<Grant>>>);

impl Approvals {
    /// What an earlier exchange with the server kept; nothing when there is no such file or it cannot be read.
    pub fn load(root: &Path) -> Approvals {
        let kept: Vec<Grant> = fsx::read_protected(&root.join(FILE)).ok().flatten().and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default();
        Approvals(Arc::new(RwLock::new(kept)))
    }

    /// Puts the approvals of an answer of the server in force and keeps them. An answer that names none ends them all:
    /// the officer took them back, or their terms ended.
    pub fn replace(&self, answer: &Value, root: &Path) -> io::Result<()> {
        let grants = parse(answer);
        let changed = {
            let mut current = self.0.write().unwrap_or_else(|e| e.into_inner());
            let changed = *current != grants;
            *current = grants.clone();
            changed
        };
        if !changed {
            return Ok(());
        }
        let bytes = serde_json::to_vec(&grants).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        fsx::write_protected(&root.join(FILE), &bytes)
    }

    /// The approval under which this content may go to this site now: its identifier.
    pub fn granted(&self, sha256: &str, site: &str) -> Option<String> {
        self.granted_at(sha256, site, clock::now())
    }

    fn granted_at(&self, sha256: &str, site: &str, now: OffsetDateTime) -> Option<String> {
        let site = site.trim().to_lowercase();
        let current = self.0.read().unwrap_or_else(|e| e.into_inner());
        current.iter().find(|grant| grant.sha256.eq_ignore_ascii_case(sha256) && grant.site == site && grant.in_force(now)).map(|grant| grant.id.clone())
    }

    /// Tests and the self-test: an approval put in force without a server.
    pub fn grant(&self, grant: Grant) {
        self.0.write().unwrap_or_else(|e| e.into_inner()).push(grant);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const HASH: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    fn answer(until: &str) -> Value {
        json!({"web_approvals": [
            {"id": "5f0c1c2e-1111-4222-8333-444455556666", "sha256": HASH.to_uppercase(), "site": "Web.WhatsApp.com", "valid_until": until},
            {"id": "", "sha256": HASH, "site": "a.example", "valid_until": until},
            {"id": "b", "sha256": "not-a-hash", "site": "a.example", "valid_until": until},
            {"id": "c", "sha256": HASH, "site": "", "valid_until": until},
            {"id": "d", "sha256": HASH, "site": "a.example", "valid_until": "soon"},
            "text",
        ]})
    }

    #[test]
    fn an_approval_lets_its_content_through_to_its_site_until_its_term() {
        let folder = std::env::temp_dir().join(format!("dlp-core-approvals-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        let approvals = Approvals::load(&folder);
        assert_eq!(approvals.granted(HASH, "web.whatsapp.com"), None);
        approvals.replace(&answer("2099-01-01T00:00:00.000000+00:00"), &folder).unwrap();
        // Only what is an approval is taken: the other five entries of the answer are not.
        assert_eq!(approvals.0.read().unwrap().len(), 1);
        assert_eq!(approvals.granted(HASH, "web.whatsapp.com").as_deref(), Some("5f0c1c2e-1111-4222-8333-444455556666"));
        assert_eq!(approvals.granted(&HASH.to_uppercase(), " WEB.WhatsApp.com "), approvals.granted(HASH, "web.whatsapp.com"));
        // Another site, another content: not approved.
        assert_eq!(approvals.granted(HASH, "web.telegram.org"), None);
        assert_eq!(approvals.granted(&HASH.replace('9', "8"), "web.whatsapp.com"), None);
        // The term ends on the computer too, whatever the server says later.
        let after = clock::parse("2099-01-01T00:00:01+00:00").unwrap();
        assert_eq!(approvals.granted_at(HASH, "web.whatsapp.com", after), None);

        // Another run of the agent, without the server, still knows it.
        assert_eq!(Approvals::load(&folder).granted(HASH, "web.whatsapp.com").as_deref(), Some("5f0c1c2e-1111-4222-8333-444455556666"));
        // The officer took it back: the answer names none, and it is gone here and on the disk.
        approvals.replace(&json!({}), &folder).unwrap();
        assert_eq!(approvals.granted(HASH, "web.whatsapp.com"), None);
        assert_eq!(Approvals::load(&folder).granted(HASH, "web.whatsapp.com"), None);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn the_decisions_of_an_answer_are_read_for_the_person_who_asked() {
        let told = decisions(&json!({"web_approval_decisions": [
            {"id": "a-1", "status": "approved", "name": "список.xlsx", "site": "web.whatsapp.com", "valid_until": "2099-01-01T00:00:00+00:00", "comment": "Согласовано"},
            {"id": "a-2", "status": "rejected", "name": "Сообщение", "site": "chatgpt.com", "comment": "Нельзя"},
            {"id": "a-3", "status": "pending", "name": "x"},
            {"id": "../x", "status": "approved"},
        ]}));
        assert_eq!(told.len(), 2);
        assert_eq!((told[0].id.as_str(), told[0].status.as_str(), told[0].name.as_str()), ("a-1", "approved", "список.xlsx"));
        assert_eq!((told[1].status.as_str(), told[1].comment.as_str(), told[1].valid_until.as_str()), ("rejected", "Нельзя", ""));
        assert!(decisions(&json!({})).is_empty());
    }
}
