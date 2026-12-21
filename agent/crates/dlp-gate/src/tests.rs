//! The gate as the extension meets it: a real listener on a free port of the loopback address, requests written
//! byte by byte as a browser writes them, and a small stand-in for the analysis of content.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dlp_core::content::{ContentAnalysis, Counts, Inspection, KEY_CLASSIFIER};
use dlp_core::policy::Policies;
use dlp_core::stop::StopToken;
use dlp_core::{texts, Emit, AGENT_VERSION};
use serde_json::{json, Value};

use super::*;

const IIN: &str = "900515300018";
const CARD: &str = "4111 1111 1111 1111";
const REFERENCE_SET: &str = "0b0e6f0e-8c35-4d57-9a3b-0d3a1f6d2c11";
const EXTENSION: &str = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
/// The header BouncyCastle writes for a PKCS#12 container (the keys of НУЦ РК).
const KEY_CONTAINER: [u8; 26] =
    [0x30, 0x80, 0x02, 0x01, 0x03, 0x30, 0x80, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, 0xA0, 0x80, 0x24, 0x80, 0x04, 0x82, 0x03, 0xE8];

/// Stands in for the analysis of content: knows one IIN, one card number, one reference document, a key
/// container by its first bytes, and calls a file that is not text unreadable.
struct Detectors;

impl ContentAnalysis for Detectors {
    fn inspect(&self, file: &Path, _low_priority: bool, _stop: &StopToken) -> io::Result<Inspection> {
        let bytes = fs::read(file)?;
        if bytes.starts_with(&KEY_CONTAINER) {
            return Ok(Inspection {
                status: "inspected".into(),
                format: "pkcs12".into(),
                counts: Counts::from([(KEY_CLASSIFIER.to_string(), 1)]),
                key_containers: vec!["pkcs12".into()],
                answer: json!({"status": "inspected", "format": "pkcs12", "ocr": false, "text": ""}),
                ..Inspection::default()
            });
        }
        let Ok(text) = String::from_utf8(bytes) else { return Ok(Inspection::unread("unsupported_format")) };
        if text.starts_with("ENCRYPTED") {
            return Ok(Inspection::unread("encrypted"));
        }
        if text == "FIXTURE PARSER TIMEOUT" {
            return Ok(Inspection::unread("timeout"));
        }
        let mut answer = json!({"status": "inspected", "format": "text", "ocr": false, "text": text});
        if text.starts_with("FIXTURE INCOMPLETE TEXT") {
            answer["partial"] = true.into();
            answer["limit"] = "time_limit".into();
        }
        Ok(Inspection {
            status: "inspected".into(),
            format: "text".into(),
            counts: self.counts(&text),
            answer,
            text,
            ..Inspection::default()
        })
    }

    fn counts(&self, text: &str) -> Counts {
        let mut counts = Counts::new();
        if text.contains(IIN) {
            counts.insert("kz_iin".into(), 1);
        }
        if text.contains(CARD) {
            counts.insert("payment_card".into(), 1);
        }
        counts
    }

    fn add_set_matches(&self, text: &str, counts: &mut Counts) {
        if text.contains("Положение о стипендиях") {
            counts.insert(format!("fingerprint:{REFERENCE_SET}"), 80);
        }
    }

    fn set_finding(&self, classification: &str) -> Option<String> {
        (classification == format!("fingerprint:{REFERENCE_SET}")).then(|| "фрагмент документа «Положение»".to_string())
    }
}

/// A content module that cannot be run at all.
struct NoModule;

impl ContentAnalysis for NoModule {
    fn inspect(&self, _file: &Path, _low_priority: bool, _stop: &StopToken) -> io::Result<Inspection> {
        Err(io::Error::new(io::ErrorKind::NotFound, "dlp-inspect.exe"))
    }

    fn counts(&self, _text: &str) -> Counts {
        Counts::new()
    }

    fn add_set_matches(&self, _text: &str, _counts: &mut Counts) {}

    fn set_finding(&self, _classification: &str) -> Option<String> {
        None
    }
}

type Reported = (String, Value, Option<i32>);

/// A gate that runs on a free port with a data folder of its own; stopped and cleaned up when the test ends.
struct Stand {
    gate: Arc<BrowserGate>,
    stop: StopToken,
    ended: Mutex<mpsc::Receiver<()>>,
    events: Arc<Mutex<Vec<Reported>>>,
    folder: PathBuf,
}

impl Stand {
    fn new(policies: Vec<Value>) -> Stand {
        Stand::with(policies, Arc::new(Detectors), |_| {})
    }

    fn with(policies: Vec<Value>, content: Arc<dyn ContentAnalysis>, configure: impl FnOnce(&mut BrowserGate)) -> Stand {
        texts::force(Some("ru"));
        let folder = std::env::temp_dir().join(format!("dlp-gate-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&folder).unwrap();
        let events: Arc<Mutex<Vec<Reported>>> = Arc::default();
        let emit: Emit = {
            let events = events.clone();
            Arc::new(move |event_type: &str, details: Value, priority: Option<i32>| events.lock().unwrap().push((event_type.to_string(), details, priority)))
        };
        let published = Policies::new();
        published.set(policies);
        let mut gate = BrowserGate::bind(0, &folder, published, emit, content).unwrap();
        configure(&mut gate);
        let gate = Arc::new(gate);
        let stop = StopToken::new();
        let (tell, ended) = mpsc::channel();
        let (running, stopping) = (gate.clone(), stop.clone());
        std::thread::spawn(move || {
            running.run(&stopping);
            let _ = tell.send(());
        });
        Stand { gate, stop, ended: Mutex::new(ended), events, folder }
    }

    /// Sends bytes as they are and reads the answer; `None` when the gate closed the connection unanswered.
    fn send(&self, request: &[u8]) -> Option<(u16, Value)> {
        let mut stream = TcpStream::connect(("127.0.0.1", self.gate.port())).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        // A gate that refuses a request by its head may close before all of it is written; the answer tells.
        let _ = stream.write_all(request);
        let _ = stream.shutdown(Shutdown::Write);
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).ok()?;
        let answer = String::from_utf8(answer).ok()?;
        let (head, body) = answer.split_once("\r\n\r\n")?;
        assert!(head.contains("\r\nConnection: close") && head.contains("\r\nCache-Control: no-store"), "{head}");
        Some((head.split(' ').nth(1)?.parse().ok()?, serde_json::from_str(body).ok()?))
    }

    fn post(&self, path: &str, origin: Option<&str>, headers: &[(&str, &str)], body: &[u8]) -> Option<(u16, Value)> {
        let mut head = format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\n", self.gate.port(), body.len());
        for (name, value) in origin.map(|origin| ("Origin", origin)).iter().chain(headers) {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        self.send(&[head.as_bytes(), body].concat())
    }

    /// A file as the extension sends it: the name escaped, the site, how the page received it.
    fn upload(&self, name: &str, site: &str, content: &[u8], more: &[(&str, &str)]) -> Value {
        let escaped: String = name.bytes().map(|byte| if byte.is_ascii_alphanumeric() || byte == b'.' { char::from(byte).to_string() } else { format!("%{byte:02X}") }).collect();
        let mut headers = vec![("Content-Type", "application/octet-stream"), ("X-DLP-Name", escaped.as_str()), ("X-DLP-Site", site)];
        headers.extend_from_slice(more);
        let (status, answer) = self.post("/v1/inspect", Some(EXTENSION), &headers, content).expect("the gate did not answer");
        assert_eq!(status, 200);
        answer
    }

    fn letter(&self, letter: Value) -> (u16, Value) {
        self.post("/v1/message", Some(EXTENSION), &[("Content-Type", "application/json")], letter.to_string().as_bytes()).expect("the gate did not answer")
    }

    fn events(&self) -> Vec<Reported> {
        self.events.lock().unwrap().clone()
    }

    /// The files kept for inspection right now.
    fn kept(&self) -> usize {
        fs::read_dir(self.folder.join("browser")).map_or(0, |entries| entries.count())
    }
}

/// A refusal without its window, and the window: the window carries the number of the refusal and its moment.
fn split_notice(mut answer: Value) -> (Value, Value) {
    let notice = answer.as_object_mut().and_then(|answer| answer.remove("notice")).expect("a refusal carries its window");
    let reference = notice["reference"].as_str().unwrap_or_default();
    assert!(reference.starts_with("DLP-") && reference.len() == 12, "{reference}");
    assert!(!notice["time"].as_str().unwrap_or_default().is_empty(), "{notice}");
    (answer, notice)
}

impl Drop for Stand {
    fn drop(&mut self) {
        self.stop.stop();
        let _ = self.ended.lock().unwrap().recv_timeout(Duration::from_secs(20));
        let _ = fs::remove_dir_all(&self.folder);
    }
}

fn iin_rule() -> Value {
    json!({"id": "w1", "name": "ИИН в браузере", "version": 1, "channel": "web", "mode": "block",
        "condition": "classifier", "value": "kz_iin", "minimum_matches": 1, "exceptions": ["portal.kaztbu"]})
}

fn outside_rule() -> Value {
    json!({"id": "w3", "name": "ИИН наружу", "version": 4, "channel": "web", "mode": "block",
        "condition": "classifier", "value": "kz_iin", "minimum_matches": 1, "exceptions": ["@kaztbu.edu.kz"]})
}

/// PL-04: a rule that holds what it matches until the security officer approves it.
fn holding_rule() -> Value {
    json!({"id": "w5", "name": "ИИН: согласование", "version": 2, "channel": "web", "mode": "approval",
        "condition": "classifier", "value": "kz_iin", "minimum_matches": 1})
}

fn approved(id: &str, sha256: &str, site: &str) -> Value {
    json!({"web_approvals": [{"id": id, "sha256": sha256, "site": site, "valid_until": "2099-01-01T00:00:00.000000+00:00"}]})
}

#[test]
fn a_file_a_rule_holds_is_asked_for_by_its_number_and_passes_once_the_officer_approved_it() {
    let stand = Stand::new(vec![holding_rule()]);
    let content = format!("Список группы. ИИН {IIN}");
    let (held, notice) = split_notice(stand.upload("список.txt", "Web.WhatsApp.com", content.as_bytes(), &[]));
    let reference = notice["reference"].as_str().unwrap().to_string();
    assert_eq!((held["allowed"].clone(), held["status"].clone(), held["policies"].clone()), (json!(false), json!("approval_required"), json!(["ИИН: согласование"])));
    // The window offers to ask for it, under the number of the refusal.
    assert_eq!(held["approval"], json!({"reference": reference}));
    let message = held["message"].as_str().unwrap();
    assert!(message.contains("«список.txt» задержан") && message.contains("ИИН: согласование") && message.contains("Запросите разрешение"), "{message}");
    let events = stand.events();
    assert_eq!(events.len(), 1);
    let (kind, details, _) = &events[0];
    assert_eq!(kind, "web.upload");
    assert_eq!(
        (details["enforcement_status"].clone(), details["enforcement_mechanism"].clone(), details["blocked_by"].clone(), details["reference"].clone()),
        (json!("approval_pending"), json!("browser.extension"), json!([{"policy_id": "w5", "version": 2}]), json!(reference))
    );
    let hash = details["sha256"].as_str().unwrap().to_string();
    assert_eq!(hash.len(), 64);

    // The request of the person: only what the gate held under that number, and once.
    let ask = |reference: &str, why: &str| {
        let body = json!({"reference": reference, "justification": why}).to_string();
        stand.post("/v1/approval", Some(EXTENSION), &[("Content-Type", "application/json")], body.as_bytes()).expect("the gate did not answer")
    };
    assert_eq!(ask("DLP-00000000", "Нужно"), (200, json!({"requested": false})));
    assert_eq!(stand.post("/v1/approval", Some("https://evil.example"), &[], b"{}").map(|answer| answer.0), Some(403));
    assert_eq!(ask(&reference, "  Нужно\u{7} деканату до конца дня  "), (200, json!({"requested": true})));
    assert_eq!(ask(&reference, "Ещё раз"), (200, json!({"requested": false})));
    let requests: Vec<Reported> = stand.events().into_iter().filter(|(kind, _, _)| kind == "web.approval_requested").collect();
    assert_eq!(requests.len(), 1);
    let asked = &requests[0].1;
    assert_eq!(
        (asked["kind"].clone(), asked["name"].clone(), asked["domain"].clone(), asked["sha256"].clone(), asked["reference"].clone()),
        (json!("file"), json!("список.txt"), json!("web.whatsapp.com"), json!(hash), json!(reference))
    );
    assert_eq!(asked["justification"], json!("Нужно деканату до конца дня"));
    assert_eq!((asked["blocked_by"].clone(), asked["classifications"].clone()), (json!([{"policy_id": "w5", "version": 2}]), json!([{"id": "kz_iin", "count": 1}])));
    // Nothing of the content is in the request but its hash.
    assert!(asked.get("text").is_none() && !asked.to_string().contains(IIN));

    // Not approved yet: held again, under a new number.
    assert_eq!(stand.upload("список.txt", "web.whatsapp.com", content.as_bytes(), &[])["status"], json!("approval_required"));
    // The officer approved it: the same file to the same site passes, and the event names the approval.
    stand.gate.approve(&approved("approval-1", &hash, "web.whatsapp.com")).unwrap();
    let passed = stand.upload("список.txt", "web.whatsapp.com", content.as_bytes(), &[]);
    assert_eq!((passed["allowed"].clone(), passed["status"].clone(), passed.get("approval")), (json!(true), json!("clean"), None));
    let last = stand.events().last().cloned().unwrap();
    assert_eq!(
        (last.0.as_str(), last.1["enforcement_status"].clone(), last.1["approval_id"].clone(), last.1["blocked_by"].clone()),
        ("web.upload", json!("allowed"), json!("approval-1"), json!([]))
    );
    // Another site, another content: held as before.
    assert_eq!(stand.upload("список.txt", "web.telegram.org", content.as_bytes(), &[])["status"], json!("approval_required"));
    assert_eq!(stand.upload("список.txt", "web.whatsapp.com", format!("{content}, дополнено").as_bytes(), &[])["status"], json!("approval_required"));
    // A gate started again without the server still knows the approval.
    let again = BrowserGate::bind(0, &stand.folder, Policies::new(), Arc::new(|_: &str, _: Value, _: Option<i32>| {}), Arc::new(Detectors)).unwrap();
    assert_eq!(again.decider.approvals.granted(&hash, "web.whatsapp.com").as_deref(), Some("approval-1"));
    // The officer took it back: the answer of the server names it no more, and the file is held again.
    stand.gate.approve(&json!({})).unwrap();
    assert_eq!(stand.upload("список.txt", "web.whatsapp.com", content.as_bytes(), &[])["status"], json!("approval_required"));
    assert_eq!(stand.kept(), 0);
}

#[test]
fn a_text_a_rule_holds_is_approved_by_its_words_and_a_rule_that_blocks_is_never_lifted() {
    let stand = Stand::new(vec![holding_rule()]);
    let message = json!({"subject": "", "text": format!("Проверь ИИН {IIN}"), "recipients": [], "site": "chatgpt.com", "kind": "message"});
    let (status, answer) = stand.letter(message.clone());
    assert_eq!(status, 200);
    let (held, notice) = split_notice(answer);
    assert_eq!((held["status"].clone(), held["approval"].clone()), (json!("approval_required"), json!({"reference": notice["reference"]})));
    assert!(held["message"].as_str().unwrap().starts_with("Сообщение задержано"), "{held}");
    let details = stand.events().last().cloned().unwrap().1;
    assert_eq!((details["enforcement_status"].clone(), details["how"].clone()), (json!("approval_pending"), json!("message")));
    let hash = details["sha256"].as_str().unwrap().to_string();
    // The request names what the text was, in the language of the console, and never the text.
    let body = json!({"reference": notice["reference"], "justification": "Проверяю формат номера"}).to_string();
    assert_eq!(stand.post("/v1/approval", Some(EXTENSION), &[], body.as_bytes()).unwrap().1, json!({"requested": true}));
    let asked = stand.events().last().cloned().unwrap();
    assert_eq!((asked.0.as_str(), asked.1["kind"].clone(), asked.1["name"].clone(), asked.1["sha256"].clone()), ("web.approval_requested", json!("text"), json!("Сообщение"), json!(hash)));
    assert!(!asked.1.to_string().contains(IIN));

    stand.gate.approve(&approved("approval-2", &hash, "chatgpt.com")).unwrap();
    // The same words pass however they are sent and whatever the spaces between them.
    let pasted = json!({"subject": "", "text": format!("  Проверь   ИИН\n{IIN} "), "recipients": [], "site": "chatgpt.com", "kind": "paste"});
    assert_eq!(stand.letter(pasted).1["allowed"], json!(true));
    let passed = stand.events().last().cloned().unwrap().1;
    assert_eq!((passed["enforcement_status"].clone(), passed["approval_id"].clone()), (json!("allowed"), json!("approval-2")));
    // Other words, another site, other recipients: held.
    let other = json!({"subject": "", "text": format!("Запомни ИИН {IIN}"), "recipients": [], "site": "chatgpt.com", "kind": "message"});
    assert_eq!(stand.letter(other).1["status"], json!("approval_required"));
    let elsewhere = json!({"subject": "", "text": format!("Проверь ИИН {IIN}"), "recipients": [], "site": "claude.ai", "kind": "message"});
    assert_eq!(stand.letter(elsewhere).1["status"], json!("approval_required"));
    let mailed = json!({"subject": "", "text": format!("Проверь ИИН {IIN}"), "recipients": ["someone@gmail.com"], "site": "chatgpt.com", "kind": "send"});
    assert_eq!(stand.letter(mailed).1["status"], json!("approval_required"));

    // Beside a rule that blocks, nothing is asked for and nothing is lifted: the approval was for what was held.
    let strict = Stand::new(vec![holding_rule(), iin_rule()]);
    strict.gate.approve(&approved("approval-2", &hash, "chatgpt.com")).unwrap();
    let (_, refused) = strict.letter(message);
    assert_eq!((refused["allowed"].clone(), refused["status"].clone(), refused.get("approval")), (json!(false), json!("blocked"), None));
    let details = strict.events().last().cloned().unwrap().1;
    assert_eq!((details["enforcement_status"].clone(), details["blocked_by"].clone(), details.get("approval_id")), (json!("blocked"), json!([{"policy_id": "w1", "version": 1}]), None));
}

#[test]
fn the_gate_answers_extensions_only() {
    let stand = Stand::new(vec![iin_rule()]);
    let file = format!("ИИН {IIN}");
    for origin in [Some("https://evil.example"), None, Some("https://evil.example/chrome-extension://abc"), Some("null")] {
        let refused = stand.post("/v1/inspect", origin, &[("X-DLP-Name", "a.txt")], file.as_bytes());
        assert_eq!(refused, Some((403, json!({"error": "extension_only"}))), "{origin:?}");
    }
    assert_eq!(stand.post("/v1/hello", Some("https://evil.example"), &[], b"").map(|answer| answer.0), Some(403));
    assert!(stand.gate.extension_contacts().is_empty());
    assert!(!stand.gate.extension_present(), "somebody who is not an extension counted as one");
    assert!(stand.events().is_empty());
    assert_eq!(stand.kept(), 0);

    let greeting = stand.post("/v1/hello", Some(EXTENSION), &[], b"").unwrap();
    assert_eq!(greeting, (200, json!({"agent": AGENT_VERSION, "inspect": true, "max_bytes": 25 * 1024 * 1024, "letters": true, "approvals": true})));
    assert!(stand.gate.extension_present());
    assert!(stand.gate.extension_contacts()[0].version.is_none());
    // The extension of Firefox is an extension too.
    assert_eq!(stand.post("/v1/hello", Some("moz-extension://0a1b2c3d-0000-4000-8000-000000000000"), &[], b"").map(|answer| answer.0), Some(200));
}

#[test]
fn without_a_policy_for_the_browser_nothing_is_inspected_and_nothing_is_held() {
    let stand = Stand::new(vec![json!({"id": "f1", "name": "Файлы", "version": 1, "channel": "file", "mode": "block", "location": "removable", "condition": "any"})]);
    let greeting = stand.post("/v1/hello", Some(EXTENSION), &[], b"").unwrap();
    assert_eq!(greeting.1["inspect"], json!(false));
    let passed = json!({"allowed": true, "status": "off", "findings": [], "policies": [], "message": ""});
    assert_eq!(stand.upload("ведомость.txt", "web.whatsapp.com", format!("ИИН {IIN}").as_bytes(), &[]), passed);
    assert_eq!(stand.letter(json!({"subject": "Список", "text": format!("ИИН {IIN}"), "recipients": ["someone@gmail.com"]})), (200, passed));
    assert!(stand.events().is_empty());
    assert_eq!(stand.kept(), 0);
}

#[test]
fn a_file_with_an_iin_is_refused_over_the_loopback_gate_and_a_clean_one_passes() {
    let stand = Stand::new(vec![iin_rule()]);
    let content = format!("Ведомость. Студент, ИИН {IIN}");
    let (refused, notice) = split_notice(stand.upload("ведомость.txt", "Web.WhatsApp.com", content.as_bytes(), &[("X-DLP-How", "drop")]));
    // The window the extension shows: the texts the console set (here those of an installation that set none),
    // what was found and where it was going.
    assert_eq!(
        (notice["title_ru"].clone(), notice["title_kk"].clone(), notice["categories"].clone(), notice["service"].clone(), notice["seconds"].clone()),
        (json!("Действие заблокировано"), json!("Әрекет бұғатталды"), json!(["ИИН"]), json!("web.whatsapp.com"), json!(15))
    );
    assert_eq!(
        refused,
        json!({
            "allowed": false, "status": "blocked", "findings": ["ИИН"], "policies": ["ИИН в браузере"],
            "message": "Файл «ведомость.txt» не отправлен: это запрещено политикой «ИИН в браузере». Найдено: ИИН. Обратитесь в службу информационной безопасности.",
        })
    );
    let clean = stand.upload("заметка.txt", "web.whatsapp.com", "Обычная заметка без данных".as_bytes(), &[]);
    assert_eq!(clean, json!({"allowed": true, "status": "clean", "findings": [], "policies": [], "message": ""}));
    // The same file on its way to a site the rule excepts is let through, with what was found named.
    let excepted = stand.upload("ведомость.txt", "portal.kaztbu.edu.kz", content.as_bytes(), &[]);
    assert_eq!((excepted["allowed"].clone(), excepted["status"].clone(), excepted["findings"].clone()), (json!(true), json!("clean"), json!(["ИИН"])));

    let events = stand.events();
    assert_eq!(events.len(), 1, "only the refusal concerns a rule");
    let (event_type, details, priority) = &events[0];
    assert_eq!((event_type.as_str(), *priority), ("web.upload", Some(2)));
    // WB-02: the file is named by the SHA-256 of what came.
    let mut details = details.clone();
    let hash = details.as_object_mut().unwrap().remove("sha256");
    assert_eq!(hash.as_ref().and_then(Value::as_str).map(str::len), Some(64), "the event names the file by its hash");
    // The number the person was shown is the number of the event.
    assert_eq!(details.as_object_mut().unwrap().remove("reference"), Some(notice["reference"].clone()));
    assert_eq!(
        details,
        json!({
            "filename": "ведомость.txt", "domain": "web.whatsapp.com", "how": "drop", "size": content.len(),
            "inspection_status": "inspected", "reason": "",
            "classifications": [{"id": "kz_iin", "count": 1}], "key_containers": [], "local_rule_matches": [],
            "enforcement_status": "blocked", "enforcement_mechanism": "browser.extension",
            "blocked_by": [{"policy_id": "w1", "version": 1}],
            "detected_format": "text", "ocr": false,
        })
    );
    assert!(!details.to_string().contains(IIN), "the event carries the content of the file");
    assert_eq!(stand.kept(), 0, "the gate kept a file after the inspection");
}

#[test]
fn a_file_with_a_card_number_is_refused_by_a_rule_on_card_numbers() {
    let cards = json!({"id": "w5", "name": "Карты", "version": 2, "channel": "web", "mode": "block", "condition": "classifier", "value": "payment_card", "minimum_matches": 1});
    let stand = Stand::new(vec![cards, iin_rule()]);
    let refused = stand.upload("карта.txt", "web.telegram.org", format!("Карта для зачисления: {CARD}\n").as_bytes(), &[]);
    assert_eq!(refused["allowed"], json!(false));
    assert_eq!(refused["findings"], json!(["номер платёжной карты"]));
    assert_eq!(refused["policies"], json!(["Карты"]));
    // Both rules refuse a file that holds both; the person is told of the first, the event names both.
    let both = stand.upload("всё.txt", "web.telegram.org", format!("ИИН {IIN}, карта {CARD}").as_bytes(), &[]);
    assert_eq!(both["policies"], json!(["Карты", "ИИН в браузере"]));
    assert!(both["message"].as_str().unwrap().contains("политикой «Карты». Найдено: ИИН, номер платёжной карты."));
    assert_eq!(stand.events()[1].1["blocked_by"], json!([{"policy_id": "w5", "version": 2}, {"policy_id": "w1", "version": 1}]));
}

#[test]
fn a_key_of_an_electronic_signature_is_known_by_the_beginning_of_a_file_and_a_document_is_not_read_by_it() {
    let keys = json!({"id": "w6", "name": "Ключи ЭЦП", "version": 1, "channel": "web", "mode": "block", "condition": "classifier", "value": KEY_CLASSIFIER});
    let stand = Stand::new(vec![keys, iin_rule()]);
    let large = [("X-DLP-Truncated", "1"), ("X-DLP-Size", "90000000")];
    let key = stand.upload("отпуск.jpg", "drive.google.com", &KEY_CONTAINER, &large);
    assert_eq!((key["allowed"].clone(), key["findings"].clone()), (json!(false), json!(["ключ ЭЦП"])));
    // Of a large document only the beginning came: what stands there is not counted, and the event says why.
    let document = stand.upload("архив.txt", "drive.google.com", format!("ИИН {IIN}").as_bytes(), &large);
    assert_eq!(document, json!({"allowed": true, "status": "not_inspected", "findings": [], "policies": [], "message": ""}));

    let events = stand.events();
    assert_eq!(events.len(), 2);
    assert_eq!((events[0].1["key_containers"].clone(), events[0].1["size"].clone(), events[0].1["detected_format"].clone()), (json!(["pkcs12"]), json!(90_000_000), json!("pkcs12")));
    let (_, unread, priority) = &events[1];
    assert_eq!(*priority, Some(1));
    assert_eq!((unread["inspection_status"].clone(), unread["reason"].clone()), (json!("not_inspected"), json!("size_limit")));
    assert_eq!((unread["classifications"].clone(), unread["enforcement_status"].clone(), unread["blocked_by"].clone()), (json!([]), json!("audit"), json!([])));
}

#[test]
fn a_file_that_could_not_be_read_is_refused_by_a_rule_on_unread_content_and_the_person_is_told_why() {
    let unread = json!({"id": "w7", "name": "Непроверенное", "version": 1, "channel": "web", "mode": "block", "condition": "uninspected", "value": "encrypted, size_limit"});
    let stand = Stand::new(vec![unread]);
    let locked = stand.upload("архив.7z", "mail.kaztbu.edu.kz", b"ENCRYPTED archive", &[]);
    assert_eq!(
        locked["message"],
        json!("Файл «архив.7z» не отправлен: это запрещено политикой «Непроверенное». Содержимое не проверено: файл или архив защищён паролем. Обратитесь в службу информационной безопасности.")
    );
    let large = stand.upload("фильм.txt", "mail.kaztbu.edu.kz", b"the beginning", &[("X-DLP-Truncated", "1")]);
    assert!(large["message"].as_str().unwrap().contains("Содержимое не проверено: файл слишком большой для проверки."));
    // A reason the rule does not name lets the file through; the event still tells the server it was not read.
    let picture = stand.upload("фото.heic", "mail.kaztbu.edu.kz", &[0xFF, 0xD8, 0xFF, 0xE0], &[]);
    assert_eq!((picture["allowed"].clone(), picture["status"].clone()), (json!(true), json!("not_inspected")));
    let events = stand.events();
    assert_eq!(events.iter().map(|event| event.1["reason"].as_str().unwrap().to_string()).collect::<Vec<_>>(), ["encrypted", "size_limit", "unsupported_format"]);
    assert_eq!(events.iter().map(|event| event.2).collect::<Vec<_>>(), [Some(2), Some(2), Some(1)]);
}

#[test]
fn a_file_the_content_module_could_not_be_run_for_is_reported_as_not_read() {
    let unread = json!({"id": "w7", "name": "Непроверенное", "version": 1, "channel": "web", "mode": "block", "condition": "uninspected", "value": ""});
    let stand = Stand::with(vec![unread], Arc::new(NoModule), |_| {});
    let answer = stand.upload("заметка.txt", "web.whatsapp.com", b"anything", &[]);
    assert_eq!(answer["allowed"], json!(false));
    assert!(answer["message"].as_str().unwrap().contains("Содержимое не проверено: файл не удалось прочитать."));
    let events = stand.events();
    assert_eq!((events[0].1["inspection_status"].clone(), events[0].1["reason"].clone()), (json!("not_inspected"), json!("parser_failed")));
    assert_eq!(stand.kept(), 0);
}

#[test]
fn transient_failures_keep_uploads_for_retry_only_when_an_in_scope_rule_needs_content() {
    let mut block = iin_rule();
    block["site_domains"] = json!(["external.example", "internal.example"]);
    block["exceptions"] = json!(["trusted-", "@internal.example"]);
    let mut approval = iin_rule();
    approval["id"] = "approval".into();
    approval["mode"] = "approval".into();
    approval["site_domains"] = json!(["approval.example"]);
    let mut audit = iin_rule();
    audit["id"] = "audit".into();
    audit["mode"] = "audit".into();
    audit["site_domains"] = json!(["audit.example"]);
    let policies = vec![block, approval, audit];

    let stand = Stand::new(policies.clone());
    for target in ["sub.external.example", "approval.example"] {
        let response = stand.upload("regular.txt", target, b"FIXTURE PARSER TIMEOUT", &[]);
        assert_eq!(response["allowed"], false, "{response}");
        assert_eq!(response["status"], "unavailable", "{response}");
        assert!(response.get("approval").is_none() && response.get("notice").is_none());
    }
    for (name, target) in [("trusted-file.txt", "external.example"), ("regular.txt", "internal.example"),
                           ("regular.txt", "other.example"), ("regular.txt", "audit.example")] {
        let response = stand.upload(name, target, b"FIXTURE PARSER TIMEOUT", &[]);
        assert_eq!(response["allowed"], true, "{response}");
        assert_eq!(response["status"], "not_inspected", "{response}");
    }
    let events = stand.events();
    assert_eq!(events.len(), 6);
    for (_, details, _) in &events[..2] {
        assert_eq!(details["enforcement_status"], "failed");
        assert_eq!(details["reason"], "timeout");
        assert_eq!(details["blocked_by"], json!([]));
    }
    let stand = Stand::with(policies, Arc::new(NoModule), |_| {});
    let response = stand.upload("regular.txt", "external.example", b"any fixture", &[]);
    assert_eq!(response["status"], "unavailable");
    assert_eq!(stand.events()[0].1["reason"], "parser_failed");
    assert_eq!(stand.kept(), 0);
}

#[test]
fn a_partial_inspection_preserves_proven_blocks_and_never_clears_a_time_limit() {
    let stand = Stand::new(vec![iin_rule()]);
    let held = stand.upload("regular.txt", "external.example", b"FIXTURE INCOMPLETE TEXT", &[]);
    assert_eq!(held["allowed"], false);
    assert_eq!(held["status"], "unavailable");
    assert_eq!(stand.events()[0].1["reason"], "time_limit");
    assert_eq!(stand.events()[0].1["partial"], true);
    let refused = stand.upload("regular.txt", "external.example", format!("FIXTURE INCOMPLETE TEXT ИИН {IIN}").as_bytes(), &[]);
    assert_eq!(refused["status"], "blocked");
    assert_eq!(stand.events()[1].1["enforcement_status"], "blocked");
    for contents in [&b"ENCRYPTED file"[..], &[0xff, 0xff][..]] {
        let response = stand.upload("regular.txt", "external.example", contents, &[]);
        assert_eq!(response["status"], "not_inspected");
        assert_eq!(response["allowed"], true);
    }
}

#[test]
fn a_rule_on_words_matched_in_the_content_is_told_to_the_server_which_cannot_see_it() {
    let words = json!({"id": "w8", "name": "Гриф", "version": 3, "channel": "web", "mode": "audit", "condition": "keyword", "value": "секретно"});
    let stand = Stand::new(vec![words]);
    let answer = stand.upload("справка.txt", "web.telegram.org", "Совершенно СЕКРЕТНО".as_bytes(), &[]);
    // A rule that only registers holds nothing back.
    assert_eq!((answer["allowed"].clone(), answer["status"].clone()), (json!(true), json!("clean")));
    let events = stand.events();
    assert_eq!(events[0].1["local_rule_matches"], json!([{"policy_id": "w8", "version": 3}]));
    assert_eq!((events[0].1["enforcement_status"].clone(), events[0].2), (json!("audit"), Some(2)));
}

#[test]
fn a_letter_with_an_iin_is_refused_also_when_it_only_forwards_one_and_a_clean_letter_passes() {
    let stand = Stand::new(vec![iin_rule()]);
    let (status, refused) = stand.letter(json!({
        "subject": "Список", "text": format!("Добрый день.\nСтудент Сейткали Алия\nИИН\n{IIN}"), "html_text": "", "quoted_text": "",
        "recipients": ["Someone@Gmail.com", "someone@gmail.com", "", 7], "site": "Mail.Kaztbu.edu.kz",
    }));
    assert_eq!(status, 200);
    let (refused, notice) = split_notice(refused);
    assert_eq!((notice["categories"].clone(), notice["service"].clone()), (json!(["ИИН"]), json!("mail.kaztbu.edu.kz")));
    assert_eq!(
        refused,
        json!({
            "allowed": false, "status": "blocked", "findings": ["ИИН"], "policies": ["ИИН в браузере"],
            "message": "Письмо «Список» не отправлено: это запрещено политикой «ИИН в браузере». Найдено: ИИН. Обратитесь в службу информационной безопасности.",
        })
    );
    let (_, forwarded) = stand.letter(json!({"subject": "Fwd: заявление", "text": "Пересылаю.", "html_text": "", "quoted_text": format!("ИИН {IIN}"), "recipients": ["someone@gmail.com"], "site": "mail.kaztbu.edu.kz"}));
    assert_eq!(forwarded["allowed"], json!(false));
    let (_, clean) = stand.letter(json!({"subject": "Встреча", "text": "Встречаемся в 15:00 в аудитории 305.", "html_text": "<p>Встречаемся в 15:00</p>", "quoted_text": "", "recipients": ["someone@gmail.com"], "site": "mail.kaztbu.edu.kz"}));
    assert_eq!(clean, json!({"allowed": true, "status": "clean", "findings": [], "policies": [], "message": ""}));
    let (_, untitled) = stand.letter(json!({"subject": " ", "text": format!("ИИН {IIN}"), "recipients": ["someone@gmail.com"], "site": "mail.kaztbu.edu.kz"}));
    assert!(untitled["message"].as_str().unwrap().starts_with("Письмо без темы не отправлено:"));

    let events = stand.events();
    assert_eq!(events.iter().map(|event| event.0.as_str()).collect::<Vec<_>>(), ["web.message"; 3]);
    let (_, details, priority) = &events[0];
    assert_eq!(*priority, Some(2));
    let mut details = details.clone();
    assert_eq!(details.as_object_mut().unwrap().remove("reference"), Some(notice["reference"].clone()));
    assert_eq!(
        details,
        json!({
            "subject": "Список", "domain": "mail.kaztbu.edu.kz", "how": "send",
            "recipients": ["someone@gmail.com"], "recipients_count": 1, "recipients_truncated": false, "forwarded": false,
            "size": "Список".len() + "Добрый день.\nСтудент Сейткали Алия\nИИН\n".len() + IIN.len(),
            "inspection_status": "inspected", "reason": "",
            "classifications": [{"id": "kz_iin", "count": 1}], "key_containers": [], "local_rule_matches": [],
            "enforcement_status": "blocked", "enforcement_mechanism": "browser.extension",
            "blocked_by": [{"policy_id": "w1", "version": 1}],
        })
    );
    assert_eq!(events[1].1["forwarded"], json!(true));
    // The event names the subject, the site, the recipients and what was found — never the text.
    for (_, details, _) in &events {
        assert!(!details.to_string().contains(IIN), "a letter event carries the content of the letter");
        assert!(["text", "html_text", "quoted_text", "body"].iter().all(|field| details.get(field).is_none()));
    }
}

#[test]
fn the_same_letter_to_addresses_of_the_university_only_is_kept_out_of_the_refusals() {
    let stand = Stand::new(vec![outside_rule()]);
    let letter = |recipients: Value, truncated: bool| {
        json!({"subject": "Список", "text": format!("ИИН {IIN}"), "recipients": recipients, "recipients_truncated": truncated, "site": "mail.kaztbu.edu.kz"})
    };
    let (_, outside) = stand.letter(letter(json!(["dean@kaztbu.edu.kz", "someone@gmail.com"]), false));
    assert_eq!(outside["allowed"], json!(false));
    let (_, inside) = stand.letter(letter(json!(["Dean@kaztbu.edu.kz", "hr@KAZTBU.edu.kz"]), false));
    assert_eq!((inside["allowed"].clone(), inside["status"].clone(), inside["findings"].clone()), (json!(true), json!("clean"), json!(["ИИН"])));
    let (_, crafted) = stand.letter(letter(json!(["x@kaztbu.edu.kz.evil.com"]), false));
    assert_eq!(crafted["allowed"], json!(false));
    // A list of recipients that was cut never spares a letter: a dropped address could be an outside one.
    let (_, cut) = stand.letter(letter(json!(["dean@kaztbu.edu.kz"]), true));
    assert_eq!(cut["allowed"], json!(false));
    let many: Vec<String> = (0..1001).map(|number| format!("teacher{number}@kaztbu.edu.kz")).collect();
    let (_, capped) = stand.letter(letter(json!(many), false));
    assert_eq!(capped["allowed"], json!(false));

    let events = stand.events();
    assert_eq!(events.len(), 4, "the letter that stayed inside concerns no rule");
    assert_eq!((events[2].1["recipients_truncated"].clone(), events[2].1["blocked_by"].clone()), (json!(true), json!([{"policy_id": "w3", "version": 4}])));
    assert_eq!((events[3].1["recipients_truncated"].clone(), events[3].1["recipients_count"].clone()), (json!(true), json!(1000)));
}

/// A mailing to a thousand long addresses made an event of half a megabyte; seven of them, a delivery larger than
/// the server reads, refused at every exchange with all events behind it.
#[test]
fn the_event_of_a_letter_to_many_names_a_hundred_recipients_and_says_the_list_is_cut() {
    let stand = Stand::new(vec![outside_rule()]);
    let long = |n: usize| format!("{}{n}@kaztbu.edu.kz", "very-long-name-of-a-teacher.".repeat(10));
    // Judged by all of them: the one outside address is the last.
    let mut recipients: Vec<String> = (0..149).map(long).collect();
    recipients.push("someone@gmail.com".into());
    let letter = |recipients: &[String]| json!({"subject": "Список", "text": format!("ИИН {IIN}"), "recipients": recipients, "site": "mail.kaztbu.edu.kz"});
    let (_, outside) = stand.letter(letter(&recipients));
    assert_eq!(outside["allowed"], json!(false));
    // All of them inside the university: spared, though the event would not have named them all.
    let inside: Vec<String> = (0..150).map(long).collect();
    let (_, spared) = stand.letter(letter(&inside));
    assert_eq!(spared["allowed"], json!(true));
    let (_, mailing) = stand.letter(letter(&(0..1000).map(long).chain(["someone@gmail.com".to_string()]).collect::<Vec<_>>()));
    assert_eq!(mailing["allowed"], json!(false));

    let events = stand.events();
    assert_eq!(events.len(), 2, "the letter that stayed inside concerns no rule");
    let named = |details: &Value| details["recipients"].as_array().unwrap().iter().map(|r| r.as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(named(&events[0].1), recipients[..100]);
    assert_eq!((events[0].1["recipients_count"].clone(), events[0].1["recipients_truncated"].clone()), (json!(150), json!(true)));
    assert_eq!(named(&events[1].1).len(), 100);
    assert_eq!((events[1].1["recipients_count"].clone(), events[1].1["recipients_truncated"].clone()), (json!(1000), json!(true)));
    assert!(events[1].1.to_string().len() < 64 * 1024, "{} bytes", events[1].1.to_string().len());
}

#[test]
fn a_finding_in_the_text_and_in_the_html_of_one_letter_is_counted_once() {
    let stand = Stand::new(vec![iin_rule()]);
    let (_, both) = stand.letter(json!({"subject": "Отчёт", "text": format!("ИИН {IIN}"), "html_text": format!("ИИН {IIN}"), "recipients": ["a@gmail.com"], "site": "mail.kaztbu.edu.kz"}));
    assert_eq!(both["allowed"], json!(false));
    assert_eq!(stand.events()[0].1["classifications"], json!([{"id": "kz_iin", "count": 1}]));
    // A mailer may carry the text only as HTML.
    let (_, html_only) = stand.letter(json!({"subject": "Отчёт", "text": "", "html_text": format!("ИИН {IIN}"), "recipients": ["a@gmail.com"], "site": "mail.kaztbu.edu.kz"}));
    assert_eq!(html_only["allowed"], json!(false));
}

#[test]
fn a_letter_longer_than_the_detectors_take_is_read_by_its_beginning() {
    let stand = Stand::new(vec![iin_rule()]);
    let filler = "а".repeat(MAX_LETTER_TEXT);
    let (_, beyond) = stand.letter(json!({"subject": "", "text": format!("{filler}{IIN}"), "recipients": ["a@gmail.com"], "site": "mail.kaztbu.edu.kz"}));
    assert_eq!((beyond["allowed"].clone(), beyond["status"].clone()), (json!(true), json!("clean")));
    let (_, within) = stand.letter(json!({"subject": "", "text": format!("{IIN}{filler}"), "recipients": ["a@gmail.com"], "site": "mail.kaztbu.edu.kz"}));
    assert_eq!(within["allowed"], json!(false));
}

#[test]
fn a_part_of_a_reference_document_is_found_in_a_file_and_in_a_letter_and_named_for_the_person() {
    let rule = json!({"id": "w9", "name": "Положения", "version": 1, "channel": "web", "mode": "block", "condition": "fingerprint", "value": REFERENCE_SET, "minimum_matches": 50});
    let stand = Stand::new(vec![rule]);
    let text = "Положение о стипендиях. Раздел 1.";
    let file = stand.upload("положение.txt", "web.telegram.org", text.as_bytes(), &[]);
    assert_eq!((file["allowed"].clone(), file["findings"].clone()), (json!(false), json!(["фрагмент документа «Положение»"])));
    let (_, letter) = stand.letter(json!({"subject": "Fwd", "text": "", "quoted_text": text, "recipients": ["a@gmail.com"], "site": "mail.kaztbu.edu.kz"}));
    assert!(letter["message"].as_str().unwrap().contains("Найдено: фрагмент документа «Положение»."));
    for event in stand.events() {
        assert_eq!(event.1["classifications"], json!([{"id": format!("fingerprint:{REFERENCE_SET}"), "count": 80}]));
    }
}

#[test]
fn what_is_not_a_letter_is_told_so_and_what_is_not_json_is_not_answered() {
    let stand = Stand::new(vec![iin_rule()]);
    assert_eq!(stand.letter(json!([1, 2])), (400, json!({"error": "not_a_letter"})));
    assert_eq!(stand.post("/v1/message", Some(EXTENSION), &[], b"{\"subject\": "), None);
    assert_eq!(stand.post("/v1/visit", Some(EXTENSION), &[], b"not json"), None);
    assert!(stand.events().is_empty());
}

#[test]
fn a_page_the_person_opened_reaches_special_control_without_its_query() {
    let visits: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let seen = visits.clone();
    let stand = Stand::with(vec![], Arc::new(Detectors), move |gate| gate.on_visit(move |address, title| seen.lock().unwrap().push((address.to_string(), title.to_string()))));
    let visit = |page: Value| stand.post("/v1/visit", Some(EXTENSION), &[("Content-Type", "application/json")], page.to_string().as_bytes());
    assert_eq!(visit(json!({"url": "https://Mail.Kaztbu.edu.kz/inbox/12?token=secret#top", "title": " Входящие\n— почта "})), Some((200, json!({"ok": true}))));
    assert_eq!(visit(json!({"url": "chrome://settings/passwords", "title": "Настройки"})), Some((200, json!({"ok": true}))));
    assert_eq!(visit(json!({"title": "no address"})), Some((200, json!({"ok": true}))));
    assert_eq!(*visits.lock().unwrap(), vec![("https://mail.kaztbu.edu.kz/inbox/12".to_string(), "Входящие— почта".to_string())]);
    // The address of a page is short; anything long is refused unread.
    let long = json!({"url": format!("https://example.com/{}", "a".repeat(17 * 1024)), "title": ""});
    assert_eq!(visit(long), Some((413, json!({"error": "too_large"}))));
    // A gate nobody asked to pass visits on still answers the extension.
    let plain = Stand::new(vec![]);
    assert_eq!(plain.post("/v1/visit", Some(EXTENSION), &[], br#"{"url": "https://example.com/", "title": "x"}"#), Some((200, json!({"ok": true}))));
}

#[test]
fn special_control_gets_the_file_while_it_is_kept_and_nothing_stays_after() {
    type Shadowed = (String, String, String, bool, Vec<u8>);
    let copies: Arc<Mutex<Vec<Shadowed>>> = Arc::default();
    let taken = copies.clone();
    let stand = Stand::with(vec![iin_rule()], Arc::new(Detectors), move |gate| {
        gate.on_shadow(move |file, name, site, truncated| {
            let kept_as = file.file_name().unwrap().to_string_lossy().into_owned();
            taken.lock().unwrap().push((kept_as, name.to_string(), site.to_string(), truncated, fs::read(file).unwrap()));
        })
    });
    let content = format!("ИИН {IIN}");
    stand.upload("ведомость.DOCX", "web.whatsapp.com", content.as_bytes(), &[]);
    stand.upload("../../evil name.tar.gz", "web.whatsapp.com", b"clean", &[("X-DLP-Truncated", "1")]);
    let copies = copies.lock().unwrap();
    assert_eq!(copies.len(), 2, "a refused file is copied as well as a passed one");
    let (kept_as, name, site, truncated, bytes) = &copies[0];
    assert_eq!((name.as_str(), site.as_str(), *truncated, bytes.as_slice()), ("ведомость.DOCX", "web.whatsapp.com", false, content.as_bytes()));
    // Nothing of the name reaches the disk but a short plain extension.
    assert!(kept_as.len() == 32 + ".docx".len() && kept_as.ends_with(".docx") && kept_as[..32].bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(copies[1].0.ends_with(".gz") && !copies[1].0.contains("evil"));
    assert_eq!((copies[1].1.as_str(), copies[1].3), ("../../evil name.tar.gz", true));
    assert_eq!(stand.kept(), 0);
}

#[test]
fn what_the_extension_says_of_a_file_is_cleaned_before_it_is_reported() {
    let stand = Stand::new(vec![json!({"id": "w2", "name": "Учёт", "version": 1, "channel": "web", "mode": "audit", "condition": "any", "value": ""})]);
    let content = b"ordinary";
    let post = |headers: &[(&str, &str)]| stand.post("/v1/inspect", Some(EXTENSION), headers, content).unwrap();
    assert_eq!(post(&[("X-DLP-Site", " Drive.Google.COM "), ("X-DLP-How", "teleport"), ("X-DLP-Size", "3")]).0, 200);
    assert_eq!(post(&[("X-DLP-Name", "%D0%BE%D1%82%D1%87%D1%91%D1%82%20100%25.pdf"), ("X-DLP-How", "paste"), ("X-DLP-Size", "4096")]).0, 200);
    let events = stand.events();
    let told = |event: &Reported| (event.1["filename"].clone(), event.1["domain"].clone(), event.1["how"].clone(), event.1["size"].clone());
    // No name: «file»; an unknown way: the file dialog; a size smaller than what came: what came.
    assert_eq!(told(&events[0]), (json!("file"), json!("drive.google.com"), json!("picker"), json!(content.len())));
    assert_eq!(told(&events[1]), (json!("отчёт 100%.pdf"), json!(""), json!("paste"), json!(4096)));
    assert_eq!(events[0].2, Some(2));
}

#[test]
fn what_is_too_large_or_unknown_is_refused_by_its_head_alone() {
    let stand = Stand::new(vec![iin_rule()]);
    let declared = |path: &str, length: &str| {
        let length = if length.is_empty() { String::new() } else { format!("Content-Length: {length}\r\n") };
        stand.send(format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {EXTENSION}\r\n{length}\r\n").as_bytes())
    };
    let too_large = Some((413, json!({"error": "too_large"})));
    assert_eq!(declared("/v1/inspect", &(MAX_BODY + 1).to_string()), too_large);
    assert_eq!(declared("/v1/inspect", ""), too_large);
    assert_eq!(declared("/v1/inspect", "-1"), too_large);
    assert_eq!(declared("/v1/message", &(12 * 1024 * 1024 + 1).to_string()), too_large);
    // A length no computer holds costs the agent nothing: the body is never waited for and never given room.
    assert_eq!(declared("/v1/inspect", "999999999999"), too_large);
    assert_eq!(declared("/v1/message", "18446744073709551615"), too_large);
    assert_eq!(declared("/v1/visit", "999999999999"), too_large);

    let not_found = Some((404, json!({"error": "not_found"})));
    assert_eq!(stand.post("/v1/unknown", Some(EXTENSION), &[], b""), not_found);
    assert_eq!(stand.post("/v1/hello?again", Some(EXTENSION), &[], b""), not_found);
    assert_eq!(stand.send(format!("GET /v1/hello HTTP/1.1\r\nOrigin: {EXTENSION}\r\n\r\n").as_bytes()), not_found);
    // A head that never ends, or is not one, is closed unanswered.
    assert_eq!(stand.send(format!("POST /v1/hello HTTP/1.1\r\nOrigin: {EXTENSION}\r\nX-Filler: {}", "a".repeat(40 * 1024)).as_bytes()), None);
    assert_eq!(stand.send(b"hello\r\n\r\n"), None);
    assert_eq!(stand.post("/v1/hello", Some(EXTENSION), &[], b"").map(|answer| answer.0), Some(200), "the gate stopped answering");
    assert!(stand.events().is_empty());
    assert_eq!(stand.kept(), 0);
}

#[test]
fn a_file_that_stops_halfway_is_not_judged_and_leaves_nothing_behind() {
    let stand = Stand::new(vec![iin_rule()]);
    let request = format!("POST /v1/inspect HTTP/1.1\r\nOrigin: {EXTENSION}\r\nContent-Length: 5000\r\nX-DLP-Name: a.txt\r\n\r\nИИН {IIN}");
    assert_eq!(stand.send(request.as_bytes()), None);
    // The browser went away at once; the gate notices within a moment.
    for _ in 0..100 {
        if stand.kept() == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(stand.kept(), 0);
    assert!(stand.events().is_empty());
}

/// The other tests write their requests by hand; here a client library speaks, as a browser does: its own
/// headers, a body that comes in many pieces, the answer read by the length the gate declares.
#[test]
fn a_usual_http_client_sends_a_large_file_in_pieces_and_reads_its_answer() {
    let stand = Stand::new(vec![iin_rule()]);
    let address = |path: &str| format!("http://127.0.0.1:{}{path}", stand.gate.port());
    let greeting: Value = ureq::post(&address("/v1/hello")).set("Origin", EXTENSION).send_bytes(b"").unwrap().into_json().unwrap();
    assert_eq!((greeting["inspect"].clone(), greeting["letters"].clone()), (json!(true), json!(true)));

    let mut content = vec![b' '; 3 * 1024 * 1024];
    content.extend_from_slice(format!("ИИН {IIN}").as_bytes());
    let sent = ureq::post(&address("/v1/inspect"))
        .set("Origin", EXTENSION)
        .set("Content-Type", "application/octet-stream")
        .set("X-DLP-Name", "%D0%B1%D0%B0%D0%B7%D0%B0.txt")
        .set("X-DLP-Site", "web.whatsapp.com")
        .set("X-DLP-How", "picker")
        .set("X-DLP-Size", &content.len().to_string())
        .set("X-DLP-Truncated", "0")
        .send_bytes(&content)
        .unwrap();
    assert_eq!(sent.header("Content-Type"), Some("application/json; charset=utf-8"));
    let answer: Value = sent.into_json().unwrap();
    assert_eq!((answer["allowed"].clone(), answer["policies"].clone()), (json!(false), json!(["ИИН в браузере"])));
    assert!(answer["message"].as_str().unwrap().starts_with("Файл «база.txt» не отправлен"));
    assert_eq!(stand.events()[0].1["size"], json!(content.len()));

    let letter = json!({"subject": "Встреча", "text": "В 15:00.", "recipients": ["a@gmail.com"], "site": "mail.kaztbu.edu.kz"});
    let passed: Value = ureq::post(&address("/v1/message")).set("Origin", EXTENSION).send_json(letter).unwrap().into_json().unwrap();
    assert_eq!(passed["allowed"], json!(true));
    // Without the Origin of an extension the same client is refused.
    assert!(matches!(ureq::post(&address("/v1/hello")).send_bytes(b""), Err(ureq::Error::Status(403, _))));
    assert_eq!(stand.kept(), 0);
}

#[test]
fn several_files_at_once_are_each_answered() {
    let stand = Arc::new(Stand::new(vec![iin_rule()]));
    let senders: Vec<_> = (0..8)
        .map(|number| {
            let stand = stand.clone();
            std::thread::spawn(move || {
                let content = if number % 2 == 0 { format!("ИИН {IIN}") } else { "ничего".to_string() };
                stand.upload(&format!("файл{number}.txt"), "web.whatsapp.com", content.as_bytes(), &[])["allowed"].clone()
            })
        })
        .collect();
    let answers: Vec<Value> = senders.into_iter().map(|sender| sender.join().unwrap()).collect();
    assert_eq!(answers, (0..8).map(|number| json!(number % 2 == 1)).collect::<Vec<_>>());
    assert_eq!(stand.events().len(), 4);
    assert_eq!(stand.kept(), 0);
}

#[test]
fn a_port_that_is_taken_is_reported_to_the_caller() {
    let stand = Stand::new(vec![]);
    let emit: Emit = Arc::new(|_: &str, _: Value, _: Option<i32>| {});
    // A file the running gate is inspecting right now: a second gate that cannot have the port leaves it alone.
    fs::create_dir_all(stand.folder.join("browser")).unwrap();
    fs::write(stand.folder.join("browser").join("in-progress.txt"), "being read").unwrap();
    let second = BrowserGate::bind(stand.gate.port(), &stand.folder, Policies::new(), emit, Arc::new(Detectors));
    assert!(second.is_err(), "two gates share one port");
    assert_eq!(stand.kept(), 1, "a gate that did not open removed the files of the gate that runs");
    assert_ne!(stand.gate.port(), 0);
    assert_ne!(stand.gate.port(), DEFAULT_PORT);
}

/// The agent was killed, or the power went, while a file from a browser was inspected: the file it kept was never
/// removed. Nothing a browser sent may stay on the disk, so the next gate removes it when it opens.
#[test]
fn what_an_agent_ended_in_the_middle_of_an_inspection_left_behind_is_removed_when_the_gate_opens() {
    let folder = std::env::temp_dir().join(format!("dlp-gate-{}", uuid::Uuid::new_v4()));
    let browser = folder.join("browser");
    fs::create_dir_all(&browser).unwrap();
    fs::write(browser.join("0f3c9d2e5a8b4c1d9e7f6a5b4c3d2e1f.xlsx"), format!("Ведомость, ИИН {IIN}")).unwrap();
    fs::write(browser.join("stale.bin"), b"x").unwrap();
    let emit: Emit = Arc::new(|_: &str, _: Value, _: Option<i32>| {});
    let gate = BrowserGate::bind(0, &folder, Policies::new(), emit, Arc::new(Detectors)).unwrap();
    assert_eq!(fs::read_dir(&browser).unwrap().count(), 0, "a file a browser sent stayed on the disk after a restart");
    drop(gate);
    // A data folder without files being inspected is no trouble.
    let fresh = std::env::temp_dir().join(format!("dlp-gate-{}", uuid::Uuid::new_v4()));
    let emit: Emit = Arc::new(|_: &str, _: Value, _: Option<i32>| {});
    assert!(BrowserGate::bind(0, &fresh, Policies::new(), emit, Arc::new(Detectors)).is_ok());
    let _ = fs::remove_dir_all(&folder);
    let _ = fs::remove_dir_all(&fresh);
}

#[test]
fn an_installation_that_names_the_extension_of_the_university_answers_it_alone() {
    assert_eq!(parse_extensions(" ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP,ponmlkjihgfedcbaponmlkjihgfedcba; abcdefghijklmnopabcdefghijklmnop "), [
        "abcdefghijklmnopabcdefghijklmnop",
        "ponmlkjihgfedcbaponmlkjihgfedcba"
    ]);
    // Not set: every extension is answered, as the unpacked copy of a pilot needs (its identifier is its own).
    assert!(parse_extensions("").is_empty() && parse_extensions(" ; ,").is_empty());
    assert!(parse_extensions("chrome-extension://abc/ x").iter().all(|id| !id.contains('/')));

    let ours = "abcdefghijklmnopabcdefghijklmnop".to_string();
    let stand = Stand::with(vec![iin_rule()], Arc::new(Detectors), move |gate| gate.answer_only(vec![ours]));
    // Another extension of the browser is refused like a page, by the head alone, and is not the extension of DLP.
    let other = "chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba";
    let file = format!("ИИН {IIN}");
    assert_eq!(stand.post("/v1/inspect", Some(other), &[("X-DLP-Name", "a.txt")], file.as_bytes()), Some((403, json!({"error": "extension_only"}))));
    assert_eq!(stand.post("/v1/message", Some(other), &[], br#"{"text": "x"}"#), Some((403, json!({"error": "extension_only"}))));
    assert!(!stand.gate.extension_present(), "another extension counted as the extension of DLP");
    assert!(stand.events().is_empty());
    assert_eq!(stand.post("/v1/hello", Some(EXTENSION), &[("X-DLP-Extension-Version", "0.5.8")], b"").map(|answer| answer.0), Some(200));
    assert_eq!(stand.gate.extension_contacts()[0].version.as_deref(), Some("0.5.8"));
    assert_eq!(stand.upload("ведомость.txt", "web.whatsapp.com", file.as_bytes(), &[])["allowed"], json!(false));
    assert!(stand.gate.extension_present());
}

/// A copied file the watch over the clipboard could not open (a drive mapped for the person only, a share closed
/// to the system the helper runs as) is no clean file: it was not read, and the rules on unread content decide.
#[test]
fn a_file_that_could_not_be_opened_is_decided_as_not_read_without_the_content_module() {
    let unread = json!({"id": "w7", "name": "Непроверенное", "version": 1, "channel": "web", "mode": "block", "condition": "uninspected", "value": "access_denied"});
    let stand = Stand::with(vec![unread], Arc::new(NoModule), |_| {});
    let missing = stand.folder.join("H-ведомость.xlsx");
    let upload = |filename: &'static str| Upload { file: &missing, filename, site: "chatgpt.com", how: "clipboard", size: 0, truncated: false, application: None };
    let denied = stand.gate.decider.decide_unread(&upload("ведомость.xlsx"), "access_denied");
    assert!(!denied.allowed);
    assert_eq!(
        denied.message,
        "Файл «ведомость.xlsx» не отправлен: это запрещено политикой «Непроверенное». Содержимое не проверено: нет доступа к файлу. Обратитесь в службу информационной безопасности."
    );
    // A reason the rule does not name lets the file through; the server is told all the same that it was not read.
    let gone = stand.gate.decider.decide_unread(&upload("список.docx"), "unreadable");
    assert_eq!((gone.allowed, gone.status.as_str()), (true, "not_inspected"));
    let events = stand.events();
    assert_eq!(events.len(), 2);
    assert_eq!(events.iter().map(|event| event.1["reason"].as_str().unwrap()).collect::<Vec<_>>(), ["access_denied", "unreadable"]);
    assert!(events.iter().all(|event| event.0 == "web.upload" && event.1["inspection_status"] == "not_inspected" && event.1.get("sha256").is_none()));
    assert_eq!((events[0].2, events[1].2), (Some(2), Some(1)));
    assert_eq!(texts::say_in("en", "файл не удалось открыть", &[]), "the file could not be opened");
}

/// Mass export (owner, 30.11.2026): as many files sent from the browser within the minutes as set are a mass export,
/// also where no rule watches the browser; the file that makes it one and every file after it are refused while the
/// browser stays closed, and the export is told once.
#[test]
fn many_files_sent_from_the_browser_within_minutes_are_a_mass_export_that_closes_the_browser() {
    let events: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
    let emit: Emit = {
        let events = events.clone();
        Arc::new(move |kind: &str, details: Value, _| events.lock().unwrap().push((kind.to_string(), details)))
    };
    let mut counting = dlp_core::bulk::Counting::default();
    counting.set(dlp_core::bulk::Limit { enabled: true, files: 3, minutes: 10, action: "block".into(), channels: vec!["web".into()] });
    let decider = Decider::new(Policies::new(), emit, Arc::new(NoModule)).with_counting(Arc::new(Mutex::new(counting)));
    assert!(decider.watching());
    let file = std::env::temp_dir().join("dlp-нет-такого-файла.docx");
    let send = |filename: &'static str| {
        decider.decide_unread(&Upload { file: &file, filename, site: "drive.google.com", how: "picker", size: 10, truncated: false, application: None }, "unreadable")
    };
    assert!(send("1.docx").allowed && send("2.docx").allowed);
    let third = send("3.docx");
    assert!(!third.allowed);
    assert_eq!(third.policies, ["Массовая выгрузка"]);
    assert!(third.message.contains("Отправка текущего файла отклонена"), "{}", third.message);
    let fourth = send("4.docx");
    assert!(!fourth.allowed);
    assert!(fourth.message.starts_with("Файл «4.docx» не отправлен: массовая выгрузка"), "{}", fourth.message);
    let events = events.lock().unwrap();
    let exports: Vec<&Value> = events.iter().filter(|(kind, _)| kind == "bulk.export").map(|(_, details)| details).collect();
    assert_eq!(exports.len(), 1);
    assert_eq!((exports[0]["channel"].as_str(), exports[0]["files"].as_u64(), exports[0]["domain"].as_str()), (Some("web"), Some(3), Some("drive.google.com")));
    assert_eq!(exports[0]["enforcement_status"], "audit");
    let refused: Vec<&Value> = events.iter().filter(|(kind, details)| kind == "web.upload" && details["bulk_export"] == true).map(|(_, details)| details).collect();
    assert_eq!(refused.len(), 2);
    assert!(refused.iter().all(|details| details["enforcement_status"] == "blocked" && details["enforcement_mechanism"] == "browser.extension"));
}

#[test]
fn the_port_is_the_one_chosen_at_installation_or_the_one_the_extension_knows() {
    let prior = std::env::var_os(PORT_SWITCH);
    std::env::remove_var(PORT_SWITCH);
    assert_eq!(configured_port(), 47600);
    std::env::set_var(PORT_SWITCH, "51234");
    assert_eq!(configured_port(), 51234);
    std::env::set_var(PORT_SWITCH, "seventy");
    assert_eq!(configured_port(), DEFAULT_PORT);
    match prior {
        Some(value) => std::env::set_var(PORT_SWITCH, value),
        None => std::env::remove_var(PORT_SWITCH),
    }
}

#[test]
fn the_gate_stops_with_the_agent_even_while_a_browser_keeps_a_connection_open() {
    let stand = Stand::new(vec![iin_rule()]);
    // A connection that sends half a head and then nothing.
    let mut idle = TcpStream::connect(("127.0.0.1", stand.gate.port())).unwrap();
    idle.write_all(b"POST /v1/inspect HTTP/1.1\r\n").unwrap();
    assert_eq!(stand.post("/v1/hello", Some(EXTENSION), &[], b"").map(|answer| answer.0), Some(200));
    stand.stop.stop();
    assert!(stand.ended.lock().unwrap().recv_timeout(Duration::from_secs(10)).is_ok(), "the gate did not stop");
    // The port is free again once the gate is gone.
    drop(idle);
    let port = stand.gate.port();
    drop(stand);
    assert!(std::net::TcpListener::bind(("127.0.0.1", port)).is_ok());
}

/// An analysis of content with a fault in it.
struct Faulty;

impl ContentAnalysis for Faulty {
    fn inspect(&self, _file: &Path, _low_priority: bool, _stop: &StopToken) -> io::Result<Inspection> {
        panic!("a fault in the analysis of content")
    }

    fn counts(&self, _text: &str) -> Counts {
        Counts::new()
    }

    fn add_set_matches(&self, _text: &str, _counts: &mut Counts) {}

    fn set_finding(&self, _classification: &str) -> Option<String> {
        None
    }
}

#[test]
fn a_fault_while_one_file_is_served_ends_that_request_and_not_the_gate() {
    let stand = Stand::with(vec![iin_rule()], Arc::new(Faulty), |_| {});
    // More requests than inspections may run at once: a fault gives its place back.
    for _ in 0..5 {
        assert_eq!(stand.post("/v1/inspect", Some(EXTENSION), &[("X-DLP-Name", "a.txt")], b"anything"), None);
    }
    assert_eq!(stand.post("/v1/hello", Some(EXTENSION), &[], b"").map(|answer| answer.0), Some(200));
    let (_, letter) = stand.letter(json!({"subject": "Встреча", "text": "В 15:00.", "recipients": ["a@gmail.com"]}));
    assert_eq!(letter["allowed"], json!(true));
    assert_eq!(stand.kept(), 0, "a file stayed on the disk after a fault");
    assert!(stand.events().is_empty());
}

#[test]
fn text_pasted_or_sent_in_a_messenger_is_decided_like_a_letter_and_says_what_it_was() {
    // MS-01, WB-05: the extension hands text pasted into a messenger or an AI service, and a message sent there, as a
    // letter without subject and recipients, with its kind.
    let stand = Stand::new(vec![iin_rule()]);
    let (_, pasted) = stand.letter(json!({"text": format!("Студент ИИН {IIN}"), "recipients": [], "site": "chatgpt.com", "kind": "paste"}));
    assert_eq!(pasted["allowed"], json!(false));
    assert!(pasted["message"].as_str().unwrap().starts_with("Вставленное содержимое не отправлено: это запрещено политикой «ИИН в браузере»."), "{pasted}");
    let (_, sent) = stand.letter(json!({"text": format!("ИИН {IIN}"), "recipients": [], "site": "web.whatsapp.com", "kind": "message"}));
    assert!(sent["message"].as_str().unwrap().starts_with("Сообщение не отправлено:"), "{sent}");
    let (_, clean) = stand.letter(json!({"text": "Подготовь план занятия", "recipients": [], "site": "chatgpt.com", "kind": "paste"}));
    assert_eq!(clean["allowed"], json!(true));
    // Anything else the page might claim is a letter.
    let (_, other) = stand.letter(json!({"text": format!("ИИН {IIN}"), "recipients": [], "site": "chatgpt.com", "kind": "anything"}));
    assert!(other["message"].as_str().unwrap().starts_with("Письмо без темы"));
    let events = stand.events();
    let hows: Vec<&str> = events.iter().map(|event| event.1["how"].as_str().unwrap()).collect();
    assert_eq!(hows, ["paste", "message", "send"]);
    assert_eq!(events[0].1["domain"], json!("chatgpt.com"));
    assert!(events.iter().all(|event| !event.1.to_string().contains(IIN)), "the text itself is never in the event");
}

#[test]
fn an_iin_with_a_changed_control_digit_is_refused_in_a_letter_a_message_and_a_file() {
    // 060203550486: both passes of the control digit give 10 — never issued, yet a date of birth and a person.
    let stand = Stand::new(vec![iin_rule()]);
    let (status, verdict) = stand.letter(json!({"subject": "test", "text": "060203550486", "recipients": ["someone@gmail.com"], "site": "mail.google.com"}));
    assert_eq!((status, verdict["allowed"].clone()), (200, json!(false)), "{verdict}");
    let (_, message) = stand.letter(json!({"subject": "", "text": "ИИН 0602-0355-0486", "recipients": [], "kind": "message", "site": "web.telegram.org"}));
    assert_eq!(message["allowed"], json!(false), "{message}");
    let upload = stand.upload("список.txt", "drive.google.com", "Студент: 060203550486".as_bytes(), &[]);
    assert_eq!(upload["allowed"], json!(false), "{upload}");
    // An order number of twelve digits is no date of birth: it goes.
    let (_, order) = stand.letter(json!({"subject": "Заказ", "text": "Номер заказа 123456789012", "recipients": ["someone@gmail.com"], "site": "mail.google.com"}));
    assert_eq!(order["allowed"], json!(true), "{order}");
}

/// The rules of the forbidden content as the server delivers them (server/internal/core/templates.go): the same
/// expressions decide in the regex of the agent as in RE2 of the server.
fn forbidden(id: &str, condition: &str, value: &str, inside: bool) -> Value {
    let exceptions: Vec<&str> = if inside { vec!["@kaztbu.edu.kz"] } else { vec![] };
    json!({"id": id, "name": id, "version": 1, "channel": "web", "mode": "block", "condition": condition, "value": value,
        "inspect_content": true, "exceptions": exceptions})
}

const ADS: &str = r"(?:^|[^\p{L}\p{N}])(?:реклам\p{L}*|промокод\p{L}*|промо-код\p{L}*|распродаж\p{L}*|акци(?:я|и|ю|ей|ях|ям|ями)|жарнам\p{L}*|advertis\p{L}*|promo\s?code\p{L}*)(?:[^\p{L}\p{N}]|$)";
const MEMO: &str = r"служебн\p{L}*\s+записк\p{L}*|қызметтік\s+(?:жазба|хат)\p{L}*|internal\s+memo\p{L}*|memorandum";
const INVOICE: &str = r"сч[её]т\p{L}*[\s-]*фактур\p{L}*|шот[\s-]*фактур\p{L}*|(?:^|[^\p{L}\p{N}])эсф(?:[^\p{L}\p{N}]|$)|invoice";

#[test]
fn forbidden_content_is_refused_and_memos_go_only_inside_the_university() {
    let stand = Stand::new(vec![
        forbidden("ads", "regex", ADS, false),
        forbidden("gambling", "keyword", "казино,casino,лотере,вы выиграли", false),
        forbidden("memo", "regex", MEMO, true),
        forbidden("invoice", "regex", INVOICE, true),
    ]);
    let send = |text: &str, recipients: Value, site: &str| stand.letter(json!({"subject": "", "text": text, "recipients": recipients, "site": site})).1["allowed"].clone();
    assert_eq!(send("Акция! Скидки только сегодня", json!(["a@gmail.com"]), "mail.google.com"), json!(false));
    assert_eq!(send("Транзакция подтверждена, редакция ответит", json!(["a@gmail.com"]), "mail.google.com"), json!(true));
    assert_eq!(send("Вы выиграли в лотерее", json!([]), "web.telegram.org"), json!(false));
    // A memo: to the university it goes, outside it does not, and an address of the university in the text spares nothing.
    let memo = "Служебная записка о командировке. С уважением, ivanov@kaztbu.edu.kz";
    assert_eq!(send(memo, json!(["dean@kaztbu.edu.kz"]), "mail.kaztbu.edu.kz"), json!(true));
    assert_eq!(send(memo, json!(["partner@gmail.com"]), "mail.kaztbu.edu.kz"), json!(false));
    assert_eq!(send(memo, json!(["dean@kaztbu.edu.kz", "partner@gmail.com"]), "mail.kaztbu.edu.kz"), json!(false));
    assert_eq!(send("Счёт-фактура № 125", json!([]), "chatgpt.com"), json!(false));
    // Files: to a site of the university they go, elsewhere not; a name with the domain in it is no site.
    let file = "Служебная записка".as_bytes();
    assert_eq!(stand.upload("записка.txt", "portal.kaztbu.edu.kz", file, &[])["allowed"], json!(true));
    assert_eq!(stand.upload("записка.txt", "drive.google.com", file, &[])["allowed"], json!(false));
    assert_eq!(stand.upload("записка@kaztbu.edu.kz.txt", "drive.google.com", file, &[])["allowed"], json!(false));
    assert_eq!(stand.upload("записка.txt", "kaztbu.edu.kz.evil.com", file, &[])["allowed"], json!(false));
}

/// Screenshots (the channel «screen»): the text read off the picture decides; a refused screenshot is reported with
/// the program that took it, what was found and the rule — never the picture or its text; a rule of the browser does
/// not concern screenshots, nor one of screenshots the browser.
#[test]
fn a_screenshot_with_an_iin_or_a_card_is_refused_by_the_rules_of_the_screen_only() {
    let folder = std::env::temp_dir().join(format!("dlp-gate-shot-{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir_all(&folder).unwrap();
    let reported: Arc<Mutex<Vec<Reported>>> = Arc::default();
    let emit: Emit = {
        let reported = reported.clone();
        Arc::new(move |kind: &str, details: Value, priority: Option<i32>| reported.lock().unwrap().push((kind.to_string(), details, priority)))
    };
    let policies = Policies::new();
    let decider = Decider::new(policies.clone(), emit, Arc::new(Detectors));
    let shot = |name: &str, content: &str| {
        let path = folder.join(name);
        fs::write(&path, content).unwrap();
        path
    };
    let secret = shot("1.bmp", &format!("Ведомость: Иванов, ИИН {IIN}"));
    let harmless = shot("2.bmp", "График занятий");
    let card = shot("3.bmp", &format!("Оплата картой {CARD}"));
    let stop = StopToken::new();
    let take = |path: &Path| decider.decide_screenshot(&Screenshot { file: path, filename: "снимок экрана", how: "clipboard", program: "SnippingTool.exe", size: 10 }, &stop);
    // No rule for screenshots: nothing is read.
    policies.set(vec![json!({"id": "w1", "name": "ИИН в браузере", "version": 1, "channel": "web", "mode": "block", "condition": "classifier", "value": "kz_iin", "inspect_content": true})]);
    assert!(!decider.watches_screen());
    assert_eq!(take(&secret).status, "off");
    policies.set(vec![
        json!({"id": "s1", "name": "ИИН на снимках экрана", "version": 2, "channel": "screen", "mode": "block", "condition": "classifier", "value": "kz_iin", "inspect_content": true}),
        json!({"id": "s2", "name": "Карты на снимках экрана", "version": 1, "channel": "screen", "mode": "block", "condition": "classifier", "value": "payment_card", "inspect_content": true}),
    ]);
    assert!(decider.watches_screen() && !decider.watching());
    let refused = take(&secret);
    assert!(!refused.allowed && refused.policies == ["ИИН на снимках экрана"] && refused.message.contains("Снимок экрана удалён") && refused.message.contains("ИИН"), "{refused:?}");
    assert!(!take(&card).allowed);
    assert!(take(&harmless).allowed);
    let events = reported.lock().unwrap().clone();
    assert_eq!(events.iter().map(|event| event.0.as_str()).collect::<Vec<_>>(), ["screen.capture", "screen.capture"]);
    let details = &events[0].1;
    assert_eq!((details["program"].clone(), details["how"].clone(), details["enforcement_status"].clone(), details["enforcement_mechanism"].clone()),
        (json!("SnippingTool.exe"), json!("clipboard"), json!("blocked"), json!("agent.screen")));
    assert_eq!(details["blocked_by"], json!([{"policy_id": "s1", "version": 2}]));
    assert!(details["reference"].as_str().is_some_and(|reference| reference.starts_with("DLP-")));
    assert!(!details.to_string().contains(IIN), "the event carries the text of the screenshot");
    // A saved file: the message names it.
    let saved = decider.decide_screenshot(&Screenshot { file: &secret, filename: "Снимок экрана 2026-11-24.png", how: "file", program: "", size: 10 }, &stop);
    assert!(saved.message.contains("«Снимок экрана 2026-11-24.png» удалён"), "{}", saved.message);
    // An exception spares the program named in it (a program of the security service, for one).
    policies.set(vec![json!({"id": "s3", "name": "ИИН на снимках", "version": 1, "channel": "screen", "mode": "block", "condition": "classifier", "value": "kz_iin", "inspect_content": true, "exceptions": ["snippingtool"]})]);
    assert!(take(&secret).allowed);
    let _ = fs::remove_dir_all(&folder);
}
