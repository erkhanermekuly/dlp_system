//! Threat and controlled folder access events written by Microsoft Defender Antivirus.
//! The agent observes the Windows journal and leaves remediation to Defender.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dlp_core::queue::{DurableQueue, URGENT};
use dlp_core::stop::StopToken;
use dlp_core::{clock, fsx};
use serde_json::{json, Map, Value};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::printing::{attribute, element, record_number, unescape};

pub const CAPABILITY: &str = "defender.events";
const EVENT: &str = "defender.threat";
const FOLDER_EVENT: &str = "defender.folder_access";
const PROVIDER: &str = "Microsoft-Windows-Windows Defender";
const CHANNEL: &str = "Microsoft-Windows-Windows Defender/Operational";
const CURSOR_FILE: &str = "defender-journal.cursor";
const BATCH: usize = 64;
const POLL: Duration = Duration::from_secs(1);
const RETRY: Duration = Duration::from_secs(10);

struct Evidence {
    record: u64,
    time: OffsetDateTime,
    event_type: &'static str,
    details: Value,
}

impl Evidence {
    fn id(&self, source: Uuid) -> Uuid {
        let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
        hash.update(source.as_bytes());
        hash.update(&self.record.to_be_bytes());
        hash.update(&self.time.unix_timestamp_nanos().to_be_bytes());
        let digest = hash.finish();
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&digest.as_ref()[..16]);
        uuid::Builder::from_custom_bytes(bytes).into_uuid()
    }
}

fn field<'a>(data: &'a str, name: &str) -> Option<&'a str> {
    let element = data.match_indices("<Data ").map(|(start, _)| &data[start..]).find(|tag| attribute(tag, "Data", "Name") == Some(name))?;
    let tag_end = element.find('>')?;
    if element[..tag_end].ends_with('/') {
        return None;
    }
    let contents = &element[tag_end + 1..];
    Some(contents[..contents.find("</Data>")?].trim())
}

fn bounded(value: &str, limit: usize) -> String {
    unescape(value).chars().filter(|character| !character.is_control()).take(limit).collect()
}

fn error_number(value: &str) -> Option<u32> {
    match value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => value.parse().ok(),
    }
}

fn state(event_id: u16, action: Option<u16>, error: Option<u32>) -> &'static str {
    match (event_id, error, action) {
        (1116, _, _) => "detected",
        (1118 | 1119, _, _) => "failed",
        (1117, Some(0), Some(1)) => "cleaned",
        (1117, Some(0), Some(2)) => "quarantined",
        (1117, Some(0), Some(3)) => "removed",
        (1117, Some(0), Some(6)) => "allowed",
        (1117, Some(0), Some(9 | 11)) => "detected",
        (1117, Some(0), Some(10)) => "blocked",
        (1117, Some(error), _) if error != 0 => "failed",
        _ => "action_taken",
    }
}

fn put(details: &mut Map<String, Value>, key: &str, value: Option<impl Into<Value>>) {
    if let Some(value) = value {
        details.insert(key.into(), value.into());
    }
}

fn threat_details(event_id: u16, event_data: &str) -> Option<Value> {
    let name = bounded(field(event_data, "Threat Name").unwrap_or_default(), 160);
    let threat_id = field(event_data, "Threat ID").and_then(|value| value.parse::<u64>().ok()).filter(|value| *value > 0);
    if name.is_empty() && threat_id.is_none() {
        return None;
    }
    let category = bounded(field(event_data, "Category Name").unwrap_or_default(), 100);
    let category_id = field(event_data, "Category ID").and_then(|value| value.parse::<u16>().ok());
    let severity = field(event_data, "Severity ID").and_then(|value| value.parse::<u16>().ok());
    let action = field(event_data, "Action ID").and_then(|value| value.parse::<u16>().ok());
    let error = field(event_data, "Error Code").and_then(error_number);
    let ransomware = category_id == Some(50)
        || category.eq_ignore_ascii_case("Ransomware")
        || name.split_once(':').is_some_and(|(prefix, _)| prefix.eq_ignore_ascii_case("Ransom") || prefix.eq_ignore_ascii_case("Ransomware"));
    let mut details = Map::from_iter([
        ("windows_event_id".into(), json!(event_id)),
        ("defender_state".into(), json!(state(event_id, action, error))),
        ("ransomware".into(), json!(ransomware)),
    ]);
    let detection = field(event_data, "Detection ID")
        .and_then(|value| Uuid::parse_str(value.trim_matches(['{', '}'])).ok())
        .filter(|id| !id.is_nil());
    put(&mut details, "detection_id", detection.map(|id| id.to_string()));
    put(&mut details, "threat_id", threat_id.map(|id| id.to_string()));
    put(&mut details, "threat_name", (!name.is_empty()).then_some(name));
    put(&mut details, "category", (!category.is_empty()).then_some(category));
    put(&mut details, "category_id", category_id);
    put(&mut details, "severity_id", severity);
    put(&mut details, "action_id", action);
    put(&mut details, "error_code", error.map(|code| format!("0x{code:08x}")));
    Some(Value::Object(details))
}

fn folder_details(event_id: u16, event_data: &str) -> Value {
    let mut details = Map::from_iter([("windows_event_id".into(), json!(event_id))]);
    if let Some(process) = field(event_data, "Process Name") {
        let name = bounded(process.rsplit(['\\', '/']).next().unwrap_or_default(), 120);
        put(&mut details, "process", (!name.is_empty()).then_some(name));
    }
    Value::Object(details)
}

fn parse(xml: &str) -> Option<Evidence> {
    let system = element(xml, "System")?;
    if attribute(system, "Provider", "Name") != Some(PROVIDER) || element(system, "Channel")? != CHANNEL {
        return None;
    }
    let event_id: u16 = element(system, "EventID")?.trim().parse().ok()?;
    let event_data = element(xml, "EventData")?;
    let (event_type, details) = match event_id {
        1116..=1119 => (EVENT, threat_details(event_id, event_data)?),
        1123 | 1124 | 1127 | 1128 => (FOLDER_EVENT, folder_details(event_id, event_data)),
        _ => return None,
    };
    Some(Evidence {
        record: record_number(system)?,
        time: clock::parse(attribute(system, "TimeCreated", "SystemTime")?)?,
        event_type,
        details,
    })
}

struct Cursor {
    source: Uuid,
    record: u64,
}

impl Cursor {
    fn load(path: &Path) -> io::Result<Option<Self>> {
        let contents = match std::fs::read_to_string(path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid Defender journal position");
        let (source, record) = contents.trim().split_once(' ').ok_or_else(invalid)?;
        Ok(Some(Self {
            source: Uuid::parse_str(source).map_err(|_| invalid())?,
            record: record.parse().map_err(|_| invalid())?,
        }))
    }

    fn save(&self, path: &Path) -> io::Result<()> {
        fsx::atomic_write(path, format!("{} {}\n", self.source, self.record).as_bytes())
    }
}

type ReadJournal<'a> = dyn Fn(&str, bool, usize) -> Result<Vec<String>, String> + 'a;

fn latest(read: &ReadJournal<'_>) -> Result<u64, String> {
    match read("*", true, 1)?.first() {
        Some(xml) => record_number(xml).ok_or_else(|| "Defender journal did not report a record number".into()),
        None => Ok(0),
    }
}

struct Reader {
    path: PathBuf,
    cursor: Cursor,
}

impl Reader {
    fn open(root: &Path, read: &ReadJournal<'_>) -> Result<Self, String> {
        let path = root.join(CURSOR_FILE);
        let cursor = match Cursor::load(&path).map_err(|error| error.to_string())? {
            Some(cursor) => cursor,
            None => {
                // A first installation starts at the present; a restarted one reads from where it left off.
                let cursor = Cursor { source: Uuid::new_v4(), record: latest(read)? };
                cursor.save(&path).map_err(|error| error.to_string())?;
                cursor
            }
        };
        Ok(Self { path, cursor })
    }

    fn advance(&mut self, record: u64) -> Result<(), String> {
        let next = Cursor { source: self.cursor.source, record };
        next.save(&self.path).map_err(|error| error.to_string())?;
        self.cursor = next;
        Ok(())
    }

    fn events_after(&self, read: &ReadJournal<'_>) -> Result<Vec<String>, String> {
        let query = format!(
            "*[System[Provider[@Name='{PROVIDER}'] and (EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119 or EventID=1123 or EventID=1124 or EventID=1127 or EventID=1128) and EventRecordID > {}]]",
            self.cursor.record,
        );
        read(&query, false, BATCH)
    }

    fn poll(&mut self, read: &ReadJournal<'_>, mut emit: impl FnMut(Uuid, Evidence) -> io::Result<()>) -> Result<bool, String> {
        let newest = latest(read)?;
        if newest < self.cursor.record {
            // Clearing the log restarts numbering. Retain the source UUID to keep replay detection stable.
            self.advance(0)?;
        }
        if newest == self.cursor.record {
            return Ok(false);
        }
        let events = self.events_after(read)?;
        let mut last = self.cursor.record;
        for xml in &events {
            let Some(record) = record_number(xml).filter(|record| *record > last) else { continue };
            if let Some(evidence) = parse(xml) {
                emit(evidence.id(self.cursor.source), evidence).map_err(|error| error.to_string())?;
            }
            last = record;
        }
        let more = events.len() == BATCH;
        if !more {
            // Non-threat records advance the watermark too, so a quiet journal needs only one cheap query.
            last = last.max(newest);
        }
        if last != self.cursor.record {
            self.advance(last)?;
        }
        Ok(more)
    }
}

pub fn run(root: &Path, queue: Arc<DurableQueue>, stop: &StopToken, readiness: Arc<AtomicBool>) {
    let read = |query: &str, newest, limit| crate::printing::read_channel(CHANNEL, query, newest, limit);
    let mut reader: Option<Reader> = None;
    let mut unavailable = false;
    while !stop.stopped() {
        let result = (|| {
            if !crate::printing::channel_enabled(CHANNEL)? {
                return Err("the Defender operational journal is disabled".into());
            }
            if reader.is_none() {
                reader = Some(Reader::open(root, &read)?);
            }
            reader.as_mut().unwrap().poll(&read, |id, evidence| {
                let priority = if evidence.event_type == FOLDER_EVENT && matches!(evidence.details["windows_event_id"].as_u64(), Some(1124 | 1128)) {
                    2
                } else {
                    URGENT
                };
                queue.try_add_observed(id, evidence.time, evidence.event_type, evidence.details, priority)
            })
        })();
        let interval = match result {
            Ok(more) => {
                readiness.store(true, Ordering::Release);
                unavailable = false;
                if more { Duration::from_millis(50) } else { POLL }
            }
            Err(error) => {
                readiness.store(false, Ordering::Release);
                if !unavailable {
                    log::warn!("The Microsoft Defender journal cannot be followed: {error}");
                    queue.add("agent.capability_error", json!({"channel": "defender", "reason": "defender_journal_unavailable"}), None);
                    unavailable = true;
                }
                RETRY
            }
        };
        if stop.wait(interval) {
            break;
        }
    }
    readiness.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn xml(record: u64, event: u16, action: &str, error: &str) -> String {
        format!(r#"<Event><System><Provider Name='{PROVIDER}'/><EventID>{event}</EventID><TimeCreated SystemTime='2026-12-07T10:14:01.1000000Z'/><EventRecordID>{record}</EventRecordID><Channel>{CHANNEL}</Channel></System><EventData>
<Data Name='Detection ID'>{{F14E4A02-A387-4343-B50E-E3EBCAB06ABD}}</Data><Data Name='Threat ID'>2147777777</Data><Data Name='Threat Name'>Ransom:Win32/Synthetic&amp;Fixture</Data>
<Data Name='Severity ID'>5</Data><Data Name='Category ID'>50</Data><Data Name='Category Name'>Ransomware</Data><Data Name='Action ID'>{action}</Data><Data Name='Error Code'>{error}</Data>
<Data Name='Path'>private path</Data><Data Name='Detection User'>private account</Data><Data Name='FWLink'>private url</Data></EventData></Event>"#)
    }

    #[test]
    fn controlled_folder_access_is_independent_of_threat_detections() {
        for id in [1123, 1124, 1127, 1128] {
            let event = format!(r#"<Event><System><Provider Name='{PROVIDER}'/><EventID>{id}</EventID><TimeCreated SystemTime='2026-12-07T10:14:01.1000000Z'/><EventRecordID>42</EventRecordID><Channel>{CHANNEL}</Channel></System><EventData><Data Name='Path'>C:\Private\report.txt</Data><Data Name='Process Name'>C:\Private Tools\fixture.exe</Data><Data Name='User'>private account</Data></EventData></Event>"#);
            let evidence = parse(&event).unwrap();
            assert_eq!(evidence.event_type, FOLDER_EVENT);
            assert_eq!(evidence.details, json!({"windows_event_id": id, "process": "fixture.exe"}));
        }
    }

    #[test]
    fn reports_only_native_defender_threat_metadata() {
        let event = parse(&xml(12, 1116, "2", "0")).unwrap();
        assert_eq!(event.record, 12);
        assert_eq!(event.details, json!({
            "windows_event_id": 1116, "detection_id": "f14e4a02-a387-4343-b50e-e3ebcab06abd", "threat_id": "2147777777",
            "threat_name": "Ransom:Win32/Synthetic&Fixture", "severity_id": 5, "category_id": 50, "category": "Ransomware",
            "action_id": 2, "error_code": "0x00000000", "defender_state": "detected", "ransomware": true,
        }));
        assert!(parse(&xml(12, 1116, "2", "0").replace(PROVIDER, "UnrelatedProvider")).is_none());
        assert!(parse(&xml(12, 5007, "2", "0")).is_none());
    }

    #[test]
    fn an_action_needs_an_explicit_success_to_be_reported_as_remediation() {
        for (event, action, error, expected) in [
            (1117, "1", "0x00000000", "cleaned"),
            (1117, "2", "0", "quarantined"),
            (1117, "3", "0", "removed"),
            (1117, "6", "0", "allowed"),
            (1117, "10", "0", "blocked"),
            (1117, "11", "0", "detected"),
            (1117, "3", "", "action_taken"),
            (1117, "99", "0", "action_taken"),
            (1117, "3", "0x800705b4", "failed"),
            (1118, "3", "0", "failed"),
            (1119, "3", "0", "failed"),
        ] {
            assert_eq!(parse(&xml(1, event, action, error)).unwrap().details["defender_state"], expected);
        }
    }

    #[test]
    fn a_restart_and_a_cleared_journal_preserve_the_cursor_and_replay_identity() {
        let root = std::env::temp_dir().join(format!("dlp-defender-test-{}", Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let journal = RefCell::new(vec![xml(5, 1116, "", "0")]);
        let read = |query: &str, newest: bool, limit: usize| -> Result<Vec<String>, String> {
            let journal = journal.borrow();
            if newest {
                return Ok(journal.iter().rev().take(limit).cloned().collect());
            }
            let past: u64 = query.split_once("EventRecordID > ").unwrap().1.trim_end_matches(']').parse().unwrap();
            Ok(journal.iter().filter(|xml| record_number(xml).unwrap() > past).take(limit).cloned().collect())
        };
        let mut reader = Reader::open(&root, &read).unwrap();
        reader.poll(&read, |_, _| panic!("old records must not be reported on first startup")).unwrap();
        journal.borrow_mut().push(xml(6, 1117, "2", "0"));
        let mut retried = None;
        assert!(reader.poll(&read, |id, _| {
            retried = Some(id);
            Err(io::Error::other("test enqueue error"))
        }).is_err());
        let mut reader = Reader::open(&root, &read).unwrap();
        reader.poll(&read, |id, event| {
            assert_eq!(Some(id), retried);
            assert_eq!(event.details["defender_state"], "quarantined");
            Ok(())
        }).unwrap();
        let mut reader = Reader::open(&root, &read).unwrap();
        reader.poll(&read, |_, _| panic!("the saved position must prevent replay on restart")).unwrap();
        *journal.borrow_mut() = vec![xml(1, 1118, "3", "0x800705b4")];
        reader.poll(&read, |id, event| {
            assert_ne!(Some(id), retried);
            assert_eq!(event.details["defender_state"], "failed");
            Ok(())
        }).unwrap();
        assert_eq!(reader.cursor.record, 1);
        std::fs::remove_dir_all(root).unwrap();
    }
}
