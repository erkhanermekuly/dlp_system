//! PR-01: printing (ТЗ 2.1, 7.12). Windows writes every printed document to the journal of its print service
//! (Microsoft-Windows-PrintService/Operational, event 307): the job, the name of the document, the account that
//! printed it, the computer it came from, the printer and its port, the size and the pages printed. The journal is
//! off in a fresh Windows; the agent, a service of the system, switches it on. It reads the journal every few seconds
//! from where it stopped — the number of the last record read is kept on disk, so a restart neither repeats nor loses
//! a print — and sends each document as «print.document»; the server judges it by the rules of the channel «print»
//! (any print, a word or an extension in the name of the document, exceptions by printer). WT-03: while the person is
//! under special control, a print also asks for a frame of the screen.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use dlp_core::stop::StopToken;
use dlp_core::{fsx, Emit};

/// The journal of the print service.
pub const CHANNEL: &str = "Microsoft-Windows-PrintService/Operational";
/// Where the number of the last record read is kept.
const CURSOR_FILE: &str = "print-journal.txt";
/// How often the journal is read.
const LOOK: Duration = Duration::from_secs(5);
/// How often a journal that cannot be read or switched on is tried again.
const RETRY: Duration = Duration::from_secs(600);
/// At most this many documents are read in one look (a queue of a busy print server comes in parts).
const BATCH: usize = 200;

/// One printed document, as event 307 tells it.
#[derive(Debug, Default, PartialEq)]
pub struct Printed {
    pub record: u64,
    pub at: String,
    pub job: String,
    pub document: String,
    pub owner: String,
    pub client: String,
    pub printer: String,
    pub port: String,
    pub bytes: u64,
    pub pages: u64,
}

/// The text of an XML element or attribute with its entities replaced.
pub(crate) fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some(end) = rest.find(';') else { break };
        let entity = &rest[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .map(|hex| u32::from_str_radix(hex, 16))
                .or_else(|| entity.strip_prefix('#').map(str::parse::<u32>))
                .and_then(Result::ok)
                .and_then(char::from_u32),
        };
        match decoded {
            Some(character) => {
                out.push(character);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The content of the first element `name` («<Param2>…</Param2>»; an empty element gives an empty text).
pub(crate) fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}");
    let mut from = 0;
    while let Some(found) = xml[from..].find(&open) {
        let after = from + found + open.len();
        let next = xml[after..].chars().next()?;
        if next == '>' || next == '/' || next.is_whitespace() {
            let tag_end = after + xml[after..].find('>')?;
            if xml[..tag_end].ends_with('/') {
                return Some("");
            }
            let close = format!("</{name}>");
            let end = tag_end + 1 + xml[tag_end + 1..].find(&close)?;
            return Some(&xml[tag_end + 1..end]);
        }
        from = after; // «<Param1» inside «<Param10»
    }
    None
}

/// The value of an attribute of the first element `name`.
pub(crate) fn attribute<'a>(xml: &'a str, name: &str, attribute: &str) -> Option<&'a str> {
    let open = format!("<{name} ");
    let start = xml.find(&open)? + open.len();
    let tag = &xml[start..start + xml[start..].find('>')?];
    let key = format!("{attribute}=");
    let value = &tag[tag.find(&key)? + key.len()..];
    let quote = value.chars().next()?;
    let value = &value[1..];
    Some(&value[..value.find(quote)?])
}

/// Reads an event of the journal rendered as XML; None for anything but a printed document.
pub fn parse(xml: &str) -> Option<Printed> {
    if element(xml, "EventID")?.trim() != "307" {
        return None;
    }
    let data = element(xml, "DocumentPrinted")?;
    let param = |number: u32| element(data, &format!("Param{number}")).map(unescape).unwrap_or_default().trim().to_string();
    Some(Printed {
        record: element(xml, "EventRecordID")?.trim().parse().ok()?,
        at: attribute(xml, "TimeCreated", "SystemTime").map(unescape).unwrap_or_default(),
        job: param(1),
        document: param(2),
        owner: param(3),
        client: param(4).trim_start_matches('\\').to_string(),
        printer: param(5),
        port: param(6),
        bytes: param(7).parse().unwrap_or(0),
        pages: param(8).parse().unwrap_or(0),
    })
}

/// What the event of a printed document tells the server. The name of the document is also its «filename», so that
/// a rule on a word or an extension finds it as it finds the name of a file.
pub fn details(printed: &Printed) -> Value {
    json!({
        "document": printed.document,
        "filename": printed.document,
        "printer": printed.printer,
        "port": printed.port,
        "pages": printed.pages,
        "size": printed.bytes,
        "owner": printed.owner,
        "client": printed.client,
        "job_id": printed.job,
        "printed_at": printed.at,
        "journal_record": printed.record,
    })
}

/// The query of the printed documents after a record.
fn after(record: u64) -> String {
    format!("*[System[(EventID=307) and (EventRecordID > {record})]]")
}

fn load_cursor(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn save_cursor(path: &Path, record: u64) {
    if let Err(error) = fsx::atomic_write(path, record.to_string().as_bytes()) {
        log::warn!("The position in the print journal cannot be kept ({})", error.kind());
    }
}

/// Where the journal is read from: the journal of Windows, or another source in the tests.
pub trait Journal: Send + Sync {
    /// Switches the journal on; true when it was off.
    fn enable(&self) -> Result<bool, String>;
    /// The events matching an XPath query, oldest first (newest first with `newest_first`), at most `limit`.
    fn read(&self, query: &str, newest_first: bool, limit: usize) -> Result<Vec<String>, String>;
}

/// Reads the journal until `stop`. `frame` asks special control for a frame (WT-03).
pub fn run(root: PathBuf, journal: Arc<dyn Journal>, emit: Emit, frame: Arc<dyn Fn(&str) + Send + Sync>, stop: &StopToken) {
    let cursor_path = root.join(CURSOR_FILE);
    let mut reported = false;
    let mut cursor = loop {
        if stop.stopped() {
            return;
        }
        let ready = journal.enable().and_then(|switched| {
            if switched {
                log::info!("The journal of the print service was switched on");
            }
            match load_cursor(&cursor_path) {
                Some(record) => Ok(record),
                // The first start: prints made before the agent are not its business.
                None => journal.read("*", true, 1).map(|newest| newest.first().and_then(|xml| element(xml, "EventRecordID")?.trim().parse().ok()).unwrap_or(0)),
            }
        });
        match ready {
            Ok(record) => {
                save_cursor(&cursor_path, record);
                break record;
            }
            Err(error) => {
                if !reported {
                    log::warn!("The journal of the print service cannot be read: {error}");
                    emit("agent.capability_error", json!({"channel": "print", "reason": "print_journal_unavailable"}), None);
                    reported = true;
                }
                if stop.wait(RETRY) {
                    return;
                }
            }
        }
    };
    while !stop.wait(LOOK) {
        let events = match journal.read(&after(cursor), false, BATCH) {
            Ok(events) => events,
            Err(error) => {
                log::warn!("The journal of the print service cannot be read: {error}");
                continue;
            }
        };
        let mut moved = false;
        for xml in &events {
            let Some(printed) = parse(xml) else { continue };
            if printed.record <= cursor {
                continue;
            }
            emit("print.document", details(&printed), None);
            frame("print");
            cursor = printed.record;
            moved = true;
        }
        if moved {
            save_cursor(&cursor_path, cursor);
        }
    }
}

/// `dlp-agent --print-journal`: the last printed documents as the agent reads them (a check for the installer).
pub fn show(journal: &dyn Journal) -> i32 {
    match journal.read("*[System[(EventID=307)]]", true, 10) {
        Ok(events) if events.is_empty() => {
            println!("No printed documents in {CHANNEL}");
            0
        }
        Ok(events) => {
            for printed in events.iter().filter_map(|xml| parse(xml)) {
                println!("{}", details(&printed));
            }
            0
        }
        Err(error) => {
            eprintln!("{CHANNEL}: {error}");
            1
        }
    }
}

#[cfg(windows)]
pub use windows_journal::WindowsJournal;
#[cfg(windows)]
pub(crate) use windows_journal::read_channel;

#[cfg(windows)]
mod windows_journal {
    use windows::core::HSTRING;
    use windows::Win32::System::EventLog::{
        EvtChannelConfigEnabled, EvtClose, EvtGetChannelConfigProperty, EvtNext, EvtOpenChannelConfig, EvtQuery, EvtQueryChannelPath,
        EvtQueryForwardDirection, EvtQueryReverseDirection, EvtRender, EvtRenderEventXml, EvtSaveChannelConfig, EvtSetChannelConfigProperty,
        EvtVarTypeBoolean, EVT_HANDLE, EVT_VARIANT,
    };

    use super::{Journal, CHANNEL};

    struct Handle(EVT_HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            if self.0 .0 != 0 {
                // SAFETY: the handle came from the event log API and is closed once.
                unsafe {
                    let _ = EvtClose(self.0);
                }
            }
        }
    }

    fn render(event: EVT_HANDLE) -> Option<String> {
        let (mut used, mut properties) = (0u32, 0u32);
        // SAFETY: the first call only asks for the size; the second writes at most the buffer it is given.
        unsafe {
            let _ = EvtRender(None, event, EvtRenderEventXml.0, 0, None, &mut used, &mut properties);
            if used == 0 {
                return None;
            }
            let mut buffer = vec![0u16; used as usize / 2 + 1];
            EvtRender(None, event, EvtRenderEventXml.0, (buffer.len() * 2) as u32, Some(buffer.as_mut_ptr().cast()), &mut used, &mut properties).ok()?;
            let length = buffer.iter().position(|&unit| unit == 0).unwrap_or(buffer.len());
            Some(String::from_utf16_lossy(&buffer[..length]))
        }
    }

    /// The journal of the print service of this computer.
    pub struct WindowsJournal;

    impl Journal for WindowsJournal {
        fn enable(&self) -> Result<bool, String> {
            // SAFETY: plain calls of the event log API with buffers of the size they are declared with.
            unsafe {
                let config = Handle(EvtOpenChannelConfig(None, &HSTRING::from(CHANNEL), 0).map_err(|error| error.message())?);
                let mut value = EVT_VARIANT::default();
                let mut used = 0u32;
                EvtGetChannelConfigProperty(config.0, EvtChannelConfigEnabled, 0, std::mem::size_of::<EVT_VARIANT>() as u32, Some(&mut value), &mut used)
                    .map_err(|error| error.message())?;
                if value.Anonymous.BooleanVal.as_bool() {
                    return Ok(false);
                }
                let mut on = EVT_VARIANT::default();
                on.Anonymous.BooleanVal = true.into();
                on.Type = EvtVarTypeBoolean.0 as u32;
                EvtSetChannelConfigProperty(config.0, EvtChannelConfigEnabled, 0, &on).map_err(|error| error.message())?;
                EvtSaveChannelConfig(config.0, 0).map_err(|error| error.message())?;
                Ok(true)
            }
        }

        fn read(&self, query: &str, newest_first: bool, limit: usize) -> Result<Vec<String>, String> {
            read_channel(CHANNEL, query, newest_first, limit)
        }
    }

    /// The events of a journal of this computer as XML.
    pub(crate) fn read_channel(channel: &str, query: &str, newest_first: bool, limit: usize) -> Result<Vec<String>, String> {
        let direction = if newest_first { EvtQueryReverseDirection.0 } else { EvtQueryForwardDirection.0 };
        // SAFETY: the result set and every event handle are closed by their guards.
        unsafe {
            let results = Handle(
                EvtQuery(None, &HSTRING::from(channel), &HSTRING::from(query), EvtQueryChannelPath.0 | direction).map_err(|error| error.message())?,
            );
            let mut out = Vec::new();
            while out.len() < limit {
                let mut events = [0isize; 16];
                let mut returned = 0u32;
                if EvtNext(results.0, &mut events, 1000, 0, &mut returned).is_err() || returned == 0 {
                    break; // no more events
                }
                for &raw in &events[..returned as usize] {
                    let event = Handle(EVT_HANDLE(raw));
                    if out.len() < limit {
                        out.extend(render(event.0));
                    }
                }
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn event(record: u64, document: &str, pages: u64) -> String {
        format!(
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-PrintService" Guid="{{747EF6FD-E535-4D16-B510-42C90F6873A1}}"/><EventID>307</EventID><Version>0</Version><Level>4</Level><Task>26</Task><Opcode>11</Opcode><Keywords>0x4000000000000840</Keywords><TimeCreated SystemTime="2026-11-18T06:40:12.1234567Z"/><EventRecordID>{record}</EventRecordID><Correlation/><Execution ProcessID="3364" ThreadID="4120"/><Channel>Microsoft-Windows-PrintService/Operational</Channel><Computer>BUH-01.kaztbu.local</Computer><Security UserID="S-1-5-21-1-2-3-1001"/></System><UserData><DocumentPrinted xmlns="http://manifests.microsoft.com/win/2005/08/windows/printing/spooler/core/events"><Param1>{record}</Param1><Param2>{document}</Param2><Param3>ivanov</Param3><Param4>\\BUH-01</Param4><Param5>HP LaserJet 400 (бухгалтерия)</Param5><Param6>IP_10.1.2.3</Param6><Param7>123456</Param7><Param8>{pages}</Param8></DocumentPrinted></UserData></Event>"#
        )
    }

    #[test]
    fn a_printed_document_is_read_from_event_307() {
        let printed = parse(&event(42, "Microsoft Word - Ведомость &amp; оценки &#x2116;5.docx", 3)).unwrap();
        assert_eq!(
            printed,
            Printed {
                record: 42,
                at: "2026-11-18T06:40:12.1234567Z".into(),
                job: "42".into(),
                document: "Microsoft Word - Ведомость & оценки №5.docx".into(),
                owner: "ivanov".into(),
                client: "BUH-01".into(),
                printer: "HP LaserJet 400 (бухгалтерия)".into(),
                port: "IP_10.1.2.3".into(),
                bytes: 123456,
                pages: 3,
            }
        );
        let sent = details(&printed);
        assert_eq!((sent["filename"].as_str(), sent["pages"].as_u64(), sent["printer"].as_str()), (Some(printed.document.as_str()), Some(3), Some("HP LaserJet 400 (бухгалтерия)")));
    }

    /// The journal API of Windows renders whole events: the newest records of the journal «System» of this computer
    /// come back as XML with their numbers, newest first.
    #[cfg(windows)]
    #[test]
    fn events_of_a_windows_journal_are_rendered_whole() {
        let events = windows_journal::read_channel("System", "*", true, 3).unwrap();
        assert!(!events.is_empty(), "the journal System of a running Windows has records");
        let numbers: Vec<u64> = events.iter().map(|xml| element(xml, "EventRecordID").unwrap().trim().parse().unwrap()).collect();
        assert!(events.iter().all(|xml| xml.starts_with("<Event") && xml.ends_with("</Event>")), "{events:?}");
        assert!(numbers.windows(2).all(|pair| pair[0] > pair[1]), "newest first: {numbers:?}");
        let after = windows_journal::read_channel("System", &format!("*[System[(EventRecordID > {})]]", numbers[1]), false, 10).unwrap();
        assert!(after.iter().any(|xml| element(xml, "EventRecordID").unwrap().trim() == numbers[0].to_string()));
    }

    #[test]
    fn other_events_and_damaged_records_are_left_out() {
        assert!(parse(&event(1, "x", 1).replace("<EventID>307</EventID>", "<EventID>800</EventID>")).is_none());
        assert!(parse("<Event><System><EventID>307</EventID></System></Event>").is_none());
        assert!(parse(&event(1, "x", 1).replace("<EventRecordID>1</EventRecordID>", "<EventRecordID>много</EventRecordID>")).is_none());
        // An empty element and an unknown entity do not break the record.
        let printed = parse(&event(7, "a &unknown; b", 1).replace("<Param6>IP_10.1.2.3</Param6>", "<Param6/>")).unwrap();
        assert_eq!((printed.document.as_str(), printed.port.as_str()), ("a &unknown; b", ""));
    }

    struct FakeJournal {
        events: Mutex<Vec<String>>,
        enabled: Mutex<bool>,
        queries: Mutex<Vec<String>>,
    }

    impl Journal for FakeJournal {
        fn enable(&self) -> Result<bool, String> {
            let mut enabled = self.enabled.lock().unwrap();
            let switched = !*enabled;
            *enabled = true;
            Ok(switched)
        }
        fn read(&self, query: &str, newest_first: bool, limit: usize) -> Result<Vec<String>, String> {
            self.queries.lock().unwrap().push(query.to_string());
            let events = self.events.lock().unwrap();
            let after = query.split("EventRecordID > ").nth(1).and_then(|rest| rest.split(')').next()?.parse::<u64>().ok());
            let mut out: Vec<String> = events.iter().filter(|xml| after.is_none_or(|record| parse(xml).is_some_and(|p| p.record > record))).cloned().collect();
            if newest_first {
                out.reverse();
            }
            out.truncate(limit);
            Ok(out)
        }
    }

    #[test]
    fn prints_after_the_start_are_sent_once_across_a_restart() {
        let root = std::env::temp_dir().join(format!("dlp-print-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let journal = Arc::new(FakeJournal { events: Mutex::new(vec![event(5, "до агента.docx", 1)]), enabled: Mutex::new(false), queries: Mutex::new(Vec::new()) });
        let sent: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
        let frames: Arc<Mutex<Vec<String>>> = Arc::default();
        let start = |journal: Arc<FakeJournal>| {
            let stop = StopToken::new();
            let (sent, frames, root, stopper) = (sent.clone(), frames.clone(), root.clone(), stop.clone());
            let emit: Emit = Arc::new(move |kind: &str, details: Value, _| sent.lock().unwrap().push((kind.to_string(), details)));
            let frame: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |trigger: &str| frames.lock().unwrap().push(trigger.to_string()));
            let thread = std::thread::spawn(move || run(root, journal, emit, frame, &stopper));
            (stop, thread)
        };
        let (stop, thread) = start(journal.clone());
        std::thread::sleep(Duration::from_millis(300));
        assert!(*journal.enabled.lock().unwrap(), "the journal is switched on");
        assert_eq!(load_cursor(&root.join(CURSOR_FILE)), Some(5), "a print made before the agent is not sent");
        journal.events.lock().unwrap().extend([event(6, "Ведомость.xlsx", 2), event(7, "Приказ.pdf", 4)]);
        std::thread::sleep(LOOK + Duration::from_millis(700));
        stop.stop();
        thread.join().unwrap();
        let documents: Vec<String> = sent.lock().unwrap().iter().map(|(kind, details)| format!("{kind} {} {}", details["document"].as_str().unwrap(), details["pages"])).collect();
        assert_eq!(documents, ["print.document Ведомость.xlsx 2", "print.document Приказ.pdf 4"]);
        assert_eq!(*frames.lock().unwrap(), ["print", "print"]);
        assert_eq!(load_cursor(&root.join(CURSOR_FILE)), Some(7));
        // After a restart: only what came since.
        journal.events.lock().unwrap().push(event(8, "Справка.docx", 1));
        let (stop, thread) = start(journal.clone());
        std::thread::sleep(LOOK + Duration::from_millis(700));
        stop.stop();
        thread.join().unwrap();
        assert_eq!(sent.lock().unwrap().len(), 3);
        assert_eq!(sent.lock().unwrap()[2].1["document"], "Справка.docx");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
