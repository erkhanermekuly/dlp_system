//! Reference documents and exports of exact data (ТЗ 2.1, CI-06 and CI-07), as the server keeps them: hashes only.
//! A reference document is the sample of the hashes of its shingles (six words in a row); a text holds a share of
//! it when that share of the sample is found in the text. An export of exact data is the keyed hashes of its
//! values, row by row; a text holds a row when enough values of that row are found in it. The reckoning is that of
//! the server (`server/internal/core/contentsets.go`); the vectors written by the server hold the agent to it.
//!
//! The sets the policies of this computer name come from the server (`GET /api/v1/agents/content-sets`) and are
//! kept on disk, as they came, under the protection of the computer: `content-sets.bin`, the file of the C# agent.
//! What they find is counted among the classifications: «fingerprint:<id>» is the percent of a document found,
//! «edm:<id>» the rows of an export.

use std::collections::HashSet;
use std::io;
use std::path::Path;
use std::sync::{Arc, LazyLock, RwLock};

use base64::Engine;
use dlp_core::content::{Counts, EDM_PREFIX, FINGERPRINT_PREFIX};
use dlp_core::{fsx, json, texts};
use regex::Regex;
use ring::{digest, hmac};
use serde_json::Value;

use crate::text::{expression, lower};

/// The number of words in a shingle.
pub const SHINGLE_WORDS: usize = 6;
/// One shingle hash in this many is kept: the sample is what is stored and compared.
pub const SHINGLE_SAMPLE: u64 = 4;
/// The most hashes kept of one text, the smallest ones: the bound of the server.
pub const MAX_SHINGLES: usize = 50_000;

static WORD: LazyLock<Regex> = LazyLock::new(|| expression(r"[\p{L}\p{Nd}]+"));
static EMAIL: LazyLock<Regex> = LazyLock::new(|| expression(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"));
static DIGIT_GROUPS: LazyLock<Regex> = LazyLock::new(|| expression(r"[0-9][0-9 ()+-]{2,24}[0-9]"));

/// Lower-case words of letters and digits; «ё» is written «е».
pub fn words(text: &str) -> Vec<String> {
    let text = lower(text).replace('ё', "е");
    WORD.find_iter(&text).map(|word| word.as_str().to_string()).collect()
}

fn first_eight(bytes: &[u8]) -> u64 {
    let mut first = [0u8; 8];
    first.copy_from_slice(&bytes[..8]);
    u64::from_be_bytes(first)
}

/// The sampled hashes of the shingles of a text, each once, in ascending order.
pub fn shingles(text: &str) -> Vec<u64> {
    let words = words(text);
    let mut found = HashSet::new();
    for shingle in words.windows(SHINGLE_WORDS) {
        let hash = first_eight(digest::digest(&digest::SHA256, shingle.join(" ").as_bytes()).as_ref());
        if hash.is_multiple_of(SHINGLE_SAMPLE) {
            found.insert(hash);
        }
    }
    let mut sample: Vec<u64> = found.into_iter().collect();
    sample.sort_unstable();
    sample.truncate(MAX_SHINGLES);
    sample
}

/// The form of a value of an export that is hashed, or "" when the value is not of the kind («iin», «phone»,
/// «number», «email», «text»).
pub fn normalize(kind: &str, value: &str) -> String {
    let digits = || value.chars().filter(char::is_ascii_digit).collect::<String>();
    match kind {
        "iin" => Some(digits()).filter(|iin| iin.len() == 12),
        "phone" => Some(digits()).filter(|phone| phone.len() >= 10).map(|phone| phone[phone.len() - 10..].to_string()),
        "number" => Some(digits()).filter(|number| (4..=20).contains(&number.len())),
        "email" => Some(lower(value.trim())).filter(|email| email.contains('@')),
        "text" => Some(words(value)).filter(|words| (1..=3).contains(&words.len())).map(|words| words.join(" ")),
        _ => None,
    }
    .unwrap_or_default()
}

fn keyed(key: &hmac::Key, kind: &str, normalized: &str) -> u64 {
    first_eight(hmac::sign(key, format!("{kind}:{normalized}").as_bytes()).as_ref())
}

/// The keyed hash of a normalised value of a kind: HMAC-SHA-256 with the key of the installation, first 8 bytes.
pub fn keyed_hash(key: &[u8], kind: &str, normalized: &str) -> u64 {
    keyed(&hmac::Key::new(hmac::HMAC_SHA256, key), kind, normalized)
}

/// The keyed hashes of everything in a text that could be a value of an export: runs of 12 digits, phone numbers,
/// numbers, e-mail addresses, and every word, pair and triple of words.
pub fn candidates(key: &[u8], text: &str) -> HashSet<u64> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut found = HashSet::new();
    let mut add = |kind: &str, value: &str| {
        let normalized = normalize(kind, value);
        if !normalized.is_empty() {
            found.insert(keyed(&key, kind, &normalized));
        }
    };
    for run in text.split(|c: char| !c.is_ascii_digit()).filter(|run| !run.is_empty()) {
        add("number", run);
        if run.len() == 12 {
            add("iin", run);
        }
    }
    for group in DIGIT_GROUPS.find_iter(text) {
        add("phone", group.as_str());
        add("number", group.as_str());
    }
    for address in EMAIL.find_iter(text) {
        add("email", address.as_str());
    }
    let words = words(text);
    for start in 0..words.len() {
        for length in 1..=3.min(words.len() - start) {
            found.insert(keyed(&key, "text", &words[start..start + length].join(" ")));
        }
    }
    found
}

#[derive(Debug, Clone, PartialEq)]
struct Set {
    id: String,
    kind: String,
    name: String,
    /// A reference document: the sampled shingles; an export: rows × columns, 0 for an empty cell.
    hashes: Vec<u64>,
    columns: usize,
    minimum_fields: i64,
}

impl Set {
    /// The rows of an export of which enough values are among the candidates.
    fn rows(&self, candidates: &HashSet<u64>) -> i64 {
        let need = self.minimum_fields.min(self.columns as i64).max(1);
        self.hashes.chunks_exact(self.columns).filter(|row| row.iter().filter(|hash| **hash != 0 && candidates.contains(hash)).count() as i64 >= need).count() as i64
    }

    /// The part of a reference document (0…100, whole percent rounded down) whose sampled shingles are in the text.
    fn share(&self, shingles: &HashSet<u64>) -> i64 {
        let hits = self.hashes.iter().filter(|hash| shingles.contains(hash)).count();
        (hits * 100 / self.hashes.len()) as i64
    }
}

/// The sets in force: what the server answered an agent whose policies name them.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct ContentSets {
    version: String,
    sets: Vec<Set>,
    key: Vec<u8>,
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("content sets: {what}"))
}

fn unpack(packed: &str) -> io::Result<Vec<u64>> {
    let bytes = base64::engine::general_purpose::STANDARD.decode(packed).map_err(|_| invalid("the hashes are not base64"))?;
    // Bytes past the last whole hash are not a hash.
    Ok(bytes.as_chunks::<8>().0.iter().map(|hash| u64::from_be_bytes(*hash)).collect())
}

impl ContentSets {
    /// Reads the answer of `GET /api/v1/agents/content-sets`. A set must have its id, its kind and its hashes; an
    /// answer without them is refused whole, so that half a set is never in force.
    pub fn parse(answer: &Value) -> io::Result<ContentSets> {
        let key = match answer.get("edm_key").and_then(Value::as_str) {
            Some(key) => base64::engine::general_purpose::STANDARD.decode(key).map_err(|_| invalid("the key is not base64"))?,
            None => Vec::new(),
        };
        let mut sets = Vec::new();
        for item in json::list(answer, "sets") {
            let field = |name: &str| item.get(name).and_then(Value::as_str).ok_or_else(|| invalid("a set without its id, kind or hashes"));
            let set = Set {
                id: field("id")?.to_string(),
                kind: field("kind")?.to_string(),
                name: json::text(item, "name").to_string(),
                hashes: unpack(field("hashes")?)?,
                columns: usize::try_from(json::number_or(item, "columns", 0)).unwrap_or(0),
                minimum_fields: json::number_or(item, "minimum_fields", 1),
            };
            if matches!(set.kind.as_str(), "fingerprint" | "edm") && !set.id.is_empty() {
                sets.push(set);
            }
        }
        Ok(ContentSets { version: json::text(answer, "version").to_string(), sets, key })
    }

    /// The state of the sets as the server names it; "" when there are none.
    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn any(&self) -> bool {
        !self.sets.is_empty()
    }

    /// The name of a reference document or an export, for a notice to the person; `None` when the classification
    /// is not one of a set in force.
    pub fn describe(&self, classification: &str) -> Option<String> {
        for set in &self.sets {
            if classification.strip_prefix(FINGERPRINT_PREFIX) == Some(set.id.as_str()) {
                return Some(texts::say("фрагмент документа «{0}»", &[&set.name]));
            }
            if classification.strip_prefix(EDM_PREFIX) == Some(set.id.as_str()) {
                return Some(texts::say("данные из выгрузки «{0}»", &[&set.name]));
            }
        }
        None
    }

    /// Adds to the counts what of the sets the text holds; sets not found are left out.
    pub fn add_matches(&self, text: &str, counts: &mut Counts) {
        if self.sets.is_empty() || text.trim().is_empty() {
            return;
        }
        let (mut shingled, mut candidate): (Option<HashSet<u64>>, Option<HashSet<u64>>) = (None, None);
        for set in &self.sets {
            if set.kind == "fingerprint" && !set.hashes.is_empty() {
                let share = set.share(shingled.get_or_insert_with(|| shingles(text).into_iter().collect()));
                if share > 0 {
                    counts.insert(format!("{FINGERPRINT_PREFIX}{}", set.id), share);
                }
            } else if set.kind == "edm" && set.columns > 0 {
                let rows = set.rows(candidate.get_or_insert_with(|| candidates(&self.key, text)));
                if rows > 0 {
                    counts.insert(format!("{EDM_PREFIX}{}", set.id), rows);
                }
            }
        }
    }
}

// ---------------------------------------------------------------- the sets in force on this computer

/// One set of sets for the whole agent: the exchange with the server replaces it, every channel reads it.
/// `None` stands for «no sets», so that the lock can be made before the program starts.
static CURRENT: RwLock<Option<Arc<ContentSets>>> = RwLock::new(None);

fn put(sets: Option<ContentSets>) {
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = sets.map(Arc::new);
}

/// The sets in force; a reader holds a snapshot that does not change under it.
pub fn current() -> Arc<ContentSets> {
    CURRENT.read().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_default()
}

/// Puts the sets of an answer of the server in force and keeps the answer on disk under the protection of the
/// computer. An answer that cannot be read changes nothing.
pub fn replace(answer: &[u8], path: &Path) -> io::Result<()> {
    let parsed: Value = serde_json::from_slice(answer).map_err(|_| invalid("the answer is not JSON"))?;
    put(Some(ContentSets::parse(&parsed)?));
    fsx::write_protected(path, answer)
}

/// No set is named by the policies any more.
pub fn clear(path: &Path) -> io::Result<()> {
    put(None);
    fsx::remove(path)
}

/// Puts in force the sets kept on disk, for a start without the server; `Ok(false)` when none are kept. A file
/// that was altered or cannot be read leaves no sets in force and is an error for the caller to report.
pub fn load(path: &Path) -> io::Result<bool> {
    let kept = fsx::read_protected(path).and_then(|kept| match kept {
        Some(bytes) => {
            let parsed: Value = serde_json::from_slice(&bytes).map_err(|_| invalid("the kept answer is not JSON"))?;
            ContentSets::parse(&parsed).map(Some)
        }
        None => Ok(None),
    });
    match kept {
        Ok(Some(sets)) => {
            put(Some(sets));
            Ok(true)
        }
        Ok(None) => Ok(false),
        Err(error) => {
            put(None);
            Err(error)
        }
    }
}

/// The version of the sets in force, to compare with the one the server names beside the policies.
pub fn version() -> String {
    current().version().to_string()
}

/// Adds to the counts what the sets in force find in a text.
pub fn add_matches(text: &str, counts: &mut Counts) {
    current().add_matches(text, counts);
}

/// How a finding of a set in force is named for the person, in their language.
pub fn describe(classification: &str) -> Option<String> {
    current().describe(classification)
}

/// Tests that touch the sets in force take turns: the sets are one for the whole process.
#[cfg(test)]
pub(crate) static IN_FORCE: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// What the server reckons for the same texts (`server/internal/core/vectors_test.go` writes the file).
    fn vectors() -> Value {
        serde_json::from_str(include_str!("../testdata/sets-vectors.json")).unwrap()
    }

    fn key(vectors: &Value) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD.decode(json::text(vectors, "key")).unwrap()
    }

    fn hex(hashes: impl IntoIterator<Item = u64>) -> Vec<String> {
        let mut hashes: Vec<u64> = hashes.into_iter().collect();
        hashes.sort_unstable();
        hashes.into_iter().map(|hash| format!("{hash:016x}")).collect()
    }

    fn expected(vector: &Value) -> Counts {
        vector["counts"].as_object().unwrap().iter().map(|(id, count)| (id.clone(), count.as_i64().unwrap())).collect()
    }

    #[test]
    fn a_text_is_split_into_words_as_on_the_server() {
        let vectors = vectors();
        let samples = json::list(&vectors, "words");
        assert!(samples.len() >= 10);
        for sample in samples {
            assert_eq!(words(json::text(sample, "text")), json::strings(sample, "words"), "{:?}", json::text(sample, "text"));
        }
    }

    #[test]
    fn shingles_have_the_hashes_of_the_server() {
        let vectors = vectors();
        let samples = json::list(&vectors, "shingles");
        assert!(samples.len() >= 5);
        for sample in samples {
            assert_eq!(hex(shingles(json::text(sample, "text"))), json::strings(sample, "hashes"), "{:?}", json::text(sample, "text"));
        }
        // The numbers the C# agent and the server check in their own tests.
        let reference = shingles(json::text(&samples[0], "text"));
        assert_eq!(format!("{}:{:016x}:{:016x}", reference.len(), reference[0], reference[reference.len() - 1]), "19:05bef2127f12a4cc:ff078ef847e2520c");
    }

    #[test]
    fn values_of_an_export_are_normalised_and_hashed_as_on_the_server() {
        let vectors = vectors();
        let key = key(&vectors);
        let samples = json::list(&vectors, "normalize");
        assert!(samples.len() >= 30);
        for sample in samples {
            let (kind, value) = (json::text(sample, "kind"), json::text(sample, "value"));
            assert_eq!(normalize(kind, value), json::text(sample, "normalized"), "{kind} {value:?}");
        }
        for sample in json::list(&vectors, "keyed") {
            let (kind, normalized) = (json::text(sample, "kind"), json::text(sample, "normalized"));
            assert_eq!(format!("{:016x}", keyed_hash(&key, kind, normalized)), json::text(sample, "hash"), "{kind} {normalized:?}");
        }
        assert_eq!(format!("{:016x}", keyed_hash(&key, "iin", &normalize("iin", "9005 1530 0018"))), "b30ab4b6129a2a08");
    }

    #[test]
    fn everything_in_a_text_that_could_be_a_value_is_a_candidate_as_on_the_server() {
        let vectors = vectors();
        let key = key(&vectors);
        let samples = json::list(&vectors, "candidates");
        assert!(samples.len() >= 5);
        for sample in samples {
            assert_eq!(hex(candidates(&key, json::text(sample, "text"))), json::strings(sample, "hashes"), "{:?}", json::text(sample, "text"));
        }
    }

    #[test]
    fn shares_of_documents_and_rows_of_exports_are_found_as_on_the_server() {
        let vectors = vectors();
        let sets = ContentSets::parse(&vectors["answer"]).unwrap();
        assert!(sets.any());
        assert_eq!(sets.version(), json::text(&vectors["answer"], "version"));
        let matches = json::list(&vectors, "matches");
        assert!(matches.len() >= 10);
        let (mut documents, mut exports) = (0, 0);
        for sample in matches {
            let mut counts = Counts::new();
            counts.insert("kz_iin".into(), 7);
            sets.add_matches(json::text(sample, "text"), &mut counts);
            // What was counted before stays; the sets only add their own.
            assert_eq!(counts.remove("kz_iin"), Some(7));
            assert_eq!(counts, expected(sample), "{}", json::text(sample, "name"));
            documents += counts.keys().filter(|id| id.starts_with(FINGERPRINT_PREFIX)).count();
            exports += counts.keys().filter(|id| id.starts_with(EDM_PREFIX)).count();
        }
        assert!(documents >= 5 && exports >= 5);
    }

    #[test]
    fn an_answer_is_read_whole_or_not_at_all() {
        let none = ContentSets::parse(&json!({"version": "", "sets": []})).unwrap();
        assert!(!none.any() && none.version().is_empty());
        assert_eq!(ContentSets::parse(&json!({})).unwrap(), ContentSets::default());
        // Kinds the agent does not know and sets without an id are left out; the rest is in force.
        let mixed = ContentSets::parse(&json!({"version": "v2", "sets": [
            {"id": "a", "kind": "fingerprint", "name": "Устав", "hashes": "AAAAAAAAAAQ="},
            {"id": "b", "kind": "dictionary", "hashes": ""},
            {"id": "", "kind": "edm", "hashes": "", "columns": 2},
            {"id": "c", "kind": "edm", "hashes": "AAAAAAAAAAQAAAAAAAAACAAAAA==", "columns": 2},
        ]}))
        .unwrap();
        assert_eq!(mixed.sets.iter().map(|set| set.id.as_str()).collect::<Vec<_>>(), ["a", "c"]);
        assert_eq!(mixed.sets[0].hashes, [4]);
        // Bytes past the last whole hash are not a hash; a set of the server never has them.
        assert_eq!((mixed.sets[1].hashes.as_slice(), mixed.sets[1].columns, mixed.sets[1].minimum_fields), (&[4u64, 8][..], 2, 1));
        for broken in [
            json!({"sets": [{"kind": "edm", "hashes": ""}]}),
            json!({"sets": [{"id": "a", "hashes": ""}]}),
            json!({"sets": [{"id": "a", "kind": "edm"}]}),
            json!({"sets": [{"id": "a", "kind": "edm", "hashes": "not base64!"}]}),
            json!({"edm_key": "not base64!", "sets": []}),
        ] {
            assert_eq!(ContentSets::parse(&broken).unwrap_err().kind(), io::ErrorKind::InvalidData, "{broken}");
        }
    }

    #[test]
    fn an_export_without_columns_or_a_document_without_hashes_finds_nothing() {
        let sets = ContentSets::parse(&json!({"sets": [
            {"id": "empty", "kind": "fingerprint", "hashes": ""},
            {"id": "flat", "kind": "edm", "hashes": "AAAAAAAAAAQ=", "columns": 0},
            {"id": "negative", "kind": "edm", "hashes": "AAAAAAAAAAQ=", "columns": -3},
        ]}))
        .unwrap();
        let mut counts = Counts::new();
        sets.add_matches("один два три четыре пять шесть семь восемь", &mut counts);
        assert!(counts.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn the_sets_are_kept_on_disk_and_come_back_after_a_restart() {
        let _turn = IN_FORCE.lock().unwrap_or_else(|e| e.into_inner());
        let vectors = vectors();
        let answer = serde_json::to_vec(&vectors["answer"]).unwrap();
        let sample = &json::list(&vectors, "matches")[0];
        let found = |text: &str| {
            let mut counts = Counts::new();
            add_matches(text, &mut counts);
            counts
        };
        let folder = std::env::temp_dir().join(format!("dlp-content-sets-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("content-sets.bin");

        // Nothing kept: nothing in force.
        put(None);
        assert!(!load(&file).unwrap());
        assert_eq!(version(), "");
        assert!(found(json::text(sample, "text")).is_empty());

        replace(&answer, &file).unwrap();
        assert_eq!(version(), json::text(&vectors["answer"], "version"));
        assert_eq!(found(json::text(sample, "text")), expected(sample));
        // The file is the answer of the server under the protection of the computer, as the C# agent kept it.
        let kept = std::fs::read(&file).unwrap();
        assert!(!kept.windows(8).any(|window| window == b"\"edm_key"));
        assert_eq!(dlp_core::dpapi::unprotect(&kept).unwrap(), answer);
        assert!(!folder.join("content-sets.bin.tmp").exists());

        // A restart: the sets come from the disk.
        put(None);
        assert!(load(&file).unwrap());
        assert_eq!(version(), json::text(&vectors["answer"], "version"));
        assert_eq!(found(json::text(sample, "text")), expected(sample));

        // An answer that cannot be read changes neither the sets in force nor the file.
        assert!(replace(b"{\"sets\": [{\"id\": \"x\"}]}", &file).is_err());
        assert!(replace(b"not json", &file).is_err());
        assert_eq!(version(), json::text(&vectors["answer"], "version"));
        assert_eq!(std::fs::read(&file).unwrap(), kept);

        // An altered file is refused and leaves nothing in force.
        std::fs::write(&file, b"altered").unwrap();
        assert!(load(&file).is_err());
        assert_eq!(version(), "");
        assert!(found(json::text(sample, "text")).is_empty());

        // No set is named by the policies any more.
        replace(&answer, &file).unwrap();
        clear(&file).unwrap();
        assert!(!file.exists());
        assert_eq!(version(), "");
        assert!(found(json::text(sample, "text")).is_empty());
        clear(&file).unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_finding_of_a_set_is_named_for_the_person_in_their_language() {
        let _turn = IN_FORCE.lock().unwrap_or_else(|e| e.into_inner());
        let vectors = vectors();
        let sets = ContentSets::parse(&vectors["answer"]).unwrap();
        let document = format!("{FINGERPRINT_PREFIX}0b5a7c1e-0000-4000-8000-000000000001");
        let export = format!("{EDM_PREFIX}0b5a7c1e-0000-4000-8000-000000000003");
        texts::force(Some("ru"));
        assert_eq!(sets.describe(&document).as_deref(), Some("фрагмент документа «Положение о ПДн»"));
        assert_eq!(sets.describe(&export).as_deref(), Some("данные из выгрузки «Студенты»"));
        texts::force(Some("kk"));
        assert_eq!(sets.describe(&document).as_deref(), Some("«Положение о ПДн» құжатының үзіндісі"));
        texts::force(Some("en"));
        assert_eq!(sets.describe(&export).as_deref(), Some("data from the export «Студенты»"));
        texts::force(None);
        // A classifier is not a set, an unknown set has no name.
        assert_eq!(sets.describe("kz_iin"), None);
        assert_eq!(sets.describe(&format!("{FINGERPRINT_PREFIX}unknown")), None);
        assert_eq!(ContentSets::default().describe(&document), None);
    }
}
