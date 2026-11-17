//! What the rest of the agent asks of the analysis of content (ТЗ 2.1, 5.2, CI-01 … CI-11).
//!
//! The channels — removable media, the browser gate, the search for data at rest — decide by what a file or a
//! text holds. They do not read documents themselves: they ask a [`ContentAnalysis`]. `dlp-content` implements
//! it: the detectors and the reference sets work inside the agent, at once and without the network; documents,
//! archives and pictures are read by the content module in a separate short-lived process with capped time and
//! memory (CI-10). The file never leaves the computer.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use serde_json::{Map, Value};

use crate::stop::StopToken;

/// Classifier of private-key containers: the keys of an electronic digital signature (ЭЦП) and other private keys.
pub const KEY_CLASSIFIER: &str = "eds_key";
/// A found share of a reference document is counted under «fingerprint:<id of the set>».
pub const FINGERPRINT_PREFIX: &str = "fingerprint:";
/// Found rows of an export of exact data are counted under «edm:<id of the set>».
pub const EDM_PREFIX: &str = "edm:";
/// The largest document, or member of an archive, that is read.
pub const MAX_DOCUMENT_BYTES: u64 = 25 << 20;

/// How many times each classifier was found («kz_iin» → 2), each value once.
pub type Counts = BTreeMap<String, i64>;

/// What the analysis says about one file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Inspection {
    /// «inspected» or «not_inspected».
    pub status: String,
    /// Why the file was not read: «encrypted», «damaged», «unsupported_format», «size_limit», «timeout»,
    /// «no_extractable_text», «ocr_unavailable», «access_denied», «unreadable», «parser_failed»…; empty when it was.
    pub reason: String,
    /// The kind of the file told by its bytes: «pdf», «docx», «zip», «picture», «text»…
    pub format: String,
    /// The text for the rules on words and expressions. Never stored, never sent, never logged.
    pub text: String,
    /// The classifiers found over every document of the file (an archive holds many); key containers are among
    /// them under [`KEY_CLASSIFIER`]. Empty when the file was not inspected.
    pub counts: Counts,
    /// The kinds of private-key containers the file is or holds: «pkcs12», «jks», «pem_private_key»…
    pub key_containers: Vec<String>,
    /// The whole answer of the content module, for [`Inspection::describe`].
    pub answer: Value,
}

impl Inspection {
    pub fn inspected(&self) -> bool {
        self.status == "inspected"
    }

    /// An answer for a file that could not be handed to the content module at all.
    pub fn unread(reason: &str) -> Inspection {
        Inspection { status: "not_inspected".into(), reason: reason.into(), format: "unknown".into(), ..Inspection::default() }
    }

    /// Adds to the details of an event what the answer tells about the file and about the parts of it that could
    /// not be read: the format, the documents and members of an archive, what stayed unread and why, whether text
    /// was read from pictures.
    pub fn describe(&self, details: &mut Map<String, Value>) {
        const FIELDS: [&str; 9] =
            ["format", "archive_documents", "archive_members", "partial", "unread_encrypted", "unread_damaged", "unread_limit", "limit", "ocr"];
        for name in FIELDS {
            let Some(value) = self.answer.get(name) else { continue };
            let kept = match value {
                Value::String(_) | Value::Bool(_) => value.clone(),
                Value::Number(number) => number.as_i64().map(Value::from).unwrap_or(Value::Null),
                _ => Value::Null,
            };
            details.insert(if name == "format" { "detected_format".to_string() } else { name.to_string() }, kept);
        }
    }

    /// The classifiers as events carry them: `[{"id": "kz_iin", "count": 2}, …]`.
    pub fn classifications(counts: &Counts) -> Value {
        Value::Array(counts.iter().map(|(id, count)| serde_json::json!({ "id": id, "count": count })).collect())
    }
}

/// The analysis of content as the channels see it.
pub trait ContentAnalysis: Send + Sync {
    /// Reads a file in the separate process of the content module. `low_priority`: the search for data at rest —
    /// the person at the computer comes first, the reading may take longer. Never fails for what is wrong with
    /// the file itself (that is a «not_inspected» answer); an error means the module could not be run.
    fn inspect(&self, file: &Path, low_priority: bool, stop: &StopToken) -> io::Result<Inspection>;

    /// The detectors over a text held in memory (a letter of web mail): the same counts as the server gives.
    fn counts(&self, text: &str) -> Counts;

    /// Adds what the reference documents and the exports of exact data of the university find in a text:
    /// «fingerprint:<id>» → the share found, in percent; «edm:<id>» → the rows found.
    fn add_set_matches(&self, text: &str, counts: &mut Counts);

    /// How a finding of a reference set is named for the person («фрагмент документа «Положение»»), in their
    /// language; `None` when the classification is not one of a set.
    fn set_finding(&self, classification: &str) -> Option<String>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_event_tells_what_could_not_be_read() {
        let inspection = Inspection {
            status: "inspected".into(),
            format: "zip".into(),
            answer: json!({"status": "inspected", "format": "zip", "archive_documents": 3, "archive_members": 5, "partial": true,
                "unread_encrypted": 1, "unread_damaged": 0, "unread_limit": 0, "ocr": false, "text": "must not leak", "classifications": []}),
            ..Inspection::default()
        };
        let mut details = Map::new();
        inspection.describe(&mut details);
        assert_eq!(
            Value::Object(details),
            json!({"detected_format": "zip", "archive_documents": 3, "archive_members": 5, "partial": true,
                "unread_encrypted": 1, "unread_damaged": 0, "unread_limit": 0, "ocr": false})
        );
        let unread = Inspection::unread("access_denied");
        assert!(!unread.inspected());
        let mut nothing = Map::new();
        unread.describe(&mut nothing);
        assert!(nothing.is_empty());
    }

    #[test]
    fn classifiers_travel_as_a_list_of_ids_and_counts() {
        let mut counts = Counts::new();
        counts.insert("kz_iin".into(), 2);
        counts.insert(format!("{FINGERPRINT_PREFIX}set-1"), 40);
        assert_eq!(Inspection::classifications(&counts), json!([{"id": "fingerprint:set-1", "count": 40}, {"id": "kz_iin", "count": 2}]));
    }
}
