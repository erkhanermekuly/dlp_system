//! The decision about a file on its way to a site and about a letter sent from web mail: the content is
//! inspected like a file written to a removable medium, the policies of the channel «web» decide, and the event
//! tells the server what was sent, where and what was found — never the text.
//!
//! The same decision is taken for what lies on the clipboard when the desktop application of an AI service comes
//! to the front ([`Desktop`]): the site is the one of that service, the event names the application and the
//! mechanism that carried the refusal out is the clipboard, not the browser.

use std::path::Path;

use dlp_core::bulk;
use dlp_core::content::{Counts, Inspection};
use dlp_core::stop::StopToken;
use dlp_core::{json, policy, texts};
use serde_json::{json, Map, Value};

use crate::rules::{self, Sending};
use crate::text::{clean, clip};
use crate::{BrowserGate, Decider, MAX_LETTER_TEXT};

/// How the mechanism that carries out a refusal in the browser is named in events; the server counts a refusal
/// as a block only with this name (`BrowserMechanism` there).
const MECHANISM: &str = "browser.extension";
/// The mechanism of a refusal for a desktop application: the agent takes the content off the clipboard before it
/// can be pasted (`ClipboardMechanism` on the server).
pub const CLIPBOARD_MECHANISM: &str = "agent.clipboard";
/// The mechanism of a screenshot taken away: the picture is taken off the clipboard, or the file a screenshot tool
/// saved is deleted (`ScreenMechanism` on the server).
pub const SCREEN_MECHANISM: &str = "agent.screen";

/// A clipboard decision carries only classifier counts and policy references. It is reported after the
/// clipboard was actually cleared, never while it still holds refused content.
pub struct ClipboardDecision {
    blocked: bool,
    details: Value,
    pub message: String,
}

impl ClipboardDecision {
    pub fn blocks(&self) -> bool {
        self.blocked
    }
}

/// A screenshot: a picture that reached the clipboard (PrintScreen, Win+Shift+S, the snipping tool, any program), or
/// a file a screenshot tool saved.
#[derive(Clone, Copy, Debug)]
pub struct Screenshot<'a> {
    /// Where its bytes are kept for the time of the inspection.
    pub file: &'a Path,
    /// The name the event and the person see: the name of the saved file, or «снимок экрана».
    pub filename: &'a str,
    /// «clipboard» or «file».
    pub how: &'a str,
    /// The program that put the picture on the clipboard, when Windows tells it.
    pub program: &'a str,
    pub size: u64,
}

/// How many recipients the event of a letter names. The letter is judged by all of them; a mailing to a thousand
/// long addresses would make one event of half a megabyte, and a few such events a delivery the server refuses.
/// The others are counted, and the list is marked as cut: the server then spares the letter by no recipient.
const EVENT_RECIPIENTS: usize = 100;

/// The desktop application of an AI service the content of the clipboard was about to be pasted into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Desktop<'a> {
    /// The identifier of the catalogue of programs («chatgpt»), or the executable an installation named.
    pub id: &'a str,
    /// The name the person is told («ChatGPT»).
    pub name: &'a str,
}

fn mechanism(application: Option<Desktop>) -> &'static str {
    if application.is_some() {
        CLIPBOARD_MECHANISM
    } else {
        MECHANISM
    }
}

/// Adds the application to the details of an event about the clipboard.
fn name_application(details: &mut Map<String, Value>, application: Option<Desktop>) {
    if let Some(application) = application {
        details.insert("application".into(), application.id.into());
        details.insert("application_name".into(), application.name.into());
    }
}

/// What was found, in words for the person who sends it (Russian; said in the language of the person).
const CLASSIFIER_NAMES: [(&str, &str); 12] = [
    ("kz_iin", "ИИН"),
    ("kz_id_document", "удостоверение личности или паспорт"),
    ("iban_kz", "банковский счёт (IBAN)"),
    ("payment_card", "номер платёжной карты"),
    ("credentials", "пароли или ключи доступа"),
    ("eds_key", "ключ ЭЦП"),
    ("student_records", "учебная ведомость"),
    ("confidential_marker", "гриф конфиденциальности"),
    ("kz_bin", "БИН"),
    ("kz_phone", "номер телефона"),
    ("personal_data_marker", "персональные данные"),
    ("medical_data", "медицинские сведения"),
];

/// Why a file could not be read, in words for the person who sends it.
const UNREAD_REASONS: [(&str, &str); 14] = [
    ("encrypted", "файл или архив защищён паролем"),
    ("damaged", "файл повреждён"),
    ("unsupported_format", "формат файла не поддерживается"),
    ("size_limit", "файл слишком большой для проверки"),
    ("archive_limit", "в архиве слишком много файлов"),
    ("archive_depth", "в архиве слишком много вложенных архивов"),
    ("time_limit", "проверка не уложилась во время"),
    ("timeout", "проверка не уложилась во время"),
    ("no_extractable_text", "в файле нет текста"),
    ("ocr_unavailable", "на компьютере не установлено распознавание текста"),
    ("unread_picture", "фото или скан в файле не удалось прочитать"),
    ("parser_failed", "файл не удалось прочитать"),
    ("access_denied", "нет доступа к файлу"),
    ("unreadable", "файл не удалось открыть"),
];

/// What the gate answers the extension about a file or a letter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Answer {
    /// False: the extension never hands the file to the page, the letter does not leave the browser.
    pub allowed: bool,
    /// «off» (no policy), «clean», «not_inspected», «blocked», «approval_required» or «unavailable».
    pub status: String,
    /// What was found, in words for the person.
    pub findings: Vec<String>,
    /// The names of the policies that refuse.
    pub policies: Vec<String>,
    /// What the person is told when the answer is a refusal.
    pub message: String,
    /// The number of the refusal, in its event too («reference»): the person names it to the security officer.
    pub reference: String,
    /// Where it was sent: the site, or the desktop application.
    pub service: String,
    /// What was held for the officer to decide (the status is then «approval_required»): the person may ask for it
    /// under the number of the refusal. `None` for a refusal nobody can lift.
    pub held: Option<Held>,
}

/// A file or a text a rule in the mode «approval» holds, as the request of the person will name it to the officer.
/// Nothing of the content is here but the hash that names it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Held {
    /// «file» or «text».
    pub kind: String,
    /// The name of the file; for a text what it was: the subject of a letter, «Сообщение», «Вставленное содержимое».
    pub name: String,
    pub site: String,
    pub how: String,
    pub sha256: String,
    pub size: u64,
    /// What the detectors counted, as events tell it.
    pub classifications: Value,
    /// The rules that hold it and those that matched by words or expressions, as events tell them.
    pub held_by: Vec<Value>,
    pub local: Vec<Value>,
}

impl Answer {
    fn passed(status: &str, findings: Vec<String>) -> Answer {
        Answer { allowed: true, status: status.to_string(), findings, ..Answer::default() }
    }

    /// The answer as the extension reads it. A refusal carries the window the console set (texts in Russian and
    /// Kazakh, how long it stays) with what was found, where it was sent, when, and its number.
    pub fn to_json(&self) -> Value {
        let mut answer = json!({"allowed": self.allowed, "status": self.status, "findings": self.findings, "policies": self.policies, "message": self.message});
        if self.held.is_some() {
            // The window offers to ask the officer for what was held, under this number.
            answer["approval"] = json!({"reference": self.reference});
        }
        if !self.allowed && self.status != "unavailable" {
            let look = dlp_core::look::current().notice;
            answer["notice"] = json!({
                "title_ru": look.title_ru, "title_kk": look.title_kk, "text_ru": look.text_ru, "text_kk": look.text_kk,
                "warning_ru": look.warning_ru, "warning_kk": look.warning_kk, "seconds": look.seconds,
                "categories": self.findings, "service": self.service, "reference": self.reference, "time": local_moment(),
            });
        }
        answer
    }
}

/// The number of a refusal: «DLP-» and eight letters and digits.
pub fn new_reference() -> String {
    format!("DLP-{}", uuid::Uuid::new_v4().simple().to_string()[..8].to_ascii_uppercase())
}

/// The moment of this computer as a person reads it: «24.11.2026, 15:58:33».
fn local_moment() -> String {
    let now = dlp_core::clock::now();
    let offset = time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC);
    let local = now.to_offset(offset);
    format!("{:02}.{:02}.{}, {:02}:{:02}:{:02}", local.day(), u8::from(local.month()), local.year(), local.hour(), local.minute(), local.second())
}

/// A file a page received and is about to send.
#[derive(Clone, Copy, Debug)]
pub struct Upload<'a> {
    /// Where its bytes are kept for the time of the inspection.
    pub file: &'a Path,
    pub filename: &'a str,
    /// The site it goes to.
    pub site: &'a str,
    /// How the page received it: «picker», «drop», «paste», «upload», «inline», «forward», «attachment»; for a
    /// desktop application «clipboard» (a file copied in Explorer) or «clipboard_image» (a picture, a screenshot).
    pub how: &'a str,
    /// The size of the whole file, which may be more than came.
    pub size: u64,
    /// Only the beginning of a large file came.
    pub truncated: bool,
    /// The desktop application the file was about to be pasted into; `None` for a browser.
    pub application: Option<Desktop<'a>>,
}

/// A letter about to be sent from web mail.
#[derive(Clone, Copy, Debug)]
pub struct Letter<'a> {
    pub subject: &'a str,
    /// The text as the person wrote it.
    pub text: &'a str,
    /// The text as the HTML of the letter shows it; "" when the letter has none.
    pub html_text: &'a str,
    /// The text of a letter this one forwards or answers.
    pub quoted_text: &'a str,
    pub recipients: &'a [String],
    pub site: &'a str,
    /// The list of recipients was cut: there were more than are named.
    pub recipients_truncated: bool,
    /// How the text leaves: "send" (a letter of web mail), "paste" (text pasted into a messenger or an AI service),
    /// "message" (a message sent there with Enter or its send button) — MS-01, WB-05; "clipboard": text on the
    /// clipboard when the desktop application of an AI service is in front.
    pub how: &'a str,
    /// The desktop application the text was about to be pasted into; `None` for a browser.
    pub application: Option<Desktop<'a>>,
}

/// What the event tells of the rules: which matched by words or expressions in the content — the server cannot
/// see the content, so it is told — and which refuse.
fn references(policies: &[&Value]) -> Vec<Value> {
    policies.iter().map(|policy| policy::reference(policy)).collect()
}

fn names(policies: &[&Value]) -> Vec<String> {
    policies.iter().map(|policy| json::text(policy, "name").to_string()).collect()
}

fn decided_by_content(policy: &Value) -> bool {
    matches!(json::text(policy, "condition"), "keyword" | "regex")
}

impl BrowserGate {
    /// See [`Decider::decide_file`].
    pub fn decide_file(&self, upload: &Upload, stop: &StopToken) -> Answer {
        self.decider.decide_file(upload, stop)
    }

    /// See [`Decider::decide_letter`].
    pub fn decide_letter(&self, letter: &Letter) -> Answer {
        self.decider.decide_letter(letter)
    }
}

impl Decider {
    /// What was found, in words for the person who sends it.
    fn finding(&self, classification: &str) -> String {
        match CLASSIFIER_NAMES.iter().find(|(id, _)| *id == classification) {
            Some((_, name)) => texts::say(name, &[]),
            None => self.content.set_finding(classification).unwrap_or_else(|| classification.to_string()),
        }
    }

    fn findings(&self, counts: &Counts) -> Vec<String> {
        counts.keys().map(|classification| self.finding(classification)).collect()
    }

    /// Mass export: a file sent to a site from the browser is counted. The file that makes a burst a mass export, and
    /// every file while the browser is closed after one, is refused when the officer stops such exports; the export is
    /// told as «bulk.export». `None`: the rules decide.
    fn count_upload(&self, upload: &Upload) -> Option<Answer> {
        // What is pasted into a desktop application is not sent from the browser.
        if upload.application.is_some() {
            return None;
        }
        let sent = bulk::Sent {
            path: format!("{}@{}", upload.filename, upload.site),
            name: upload.filename.to_string(),
            size: upload.size,
            at: dlp_core::clock::now_iso(),
            destination: None,
        };
        match self.bulk_count(sent) {
            bulk::Verdict::Pass => None,
            bulk::Verdict::Burst(burst) => {
                let mut details = burst.details(upload.site, 0);
                details["domain"] = upload.site.into();
                (self.emit)(bulk::EVENT, details, Some(dlp_core::queue::URGENT));
                burst.blocks().then(|| self.bulk_refusal(upload, &burst.limit, Some(burst.told(0))))
            }
            bulk::Verdict::Refused(limit) => Some(self.bulk_refusal(upload, &limit, None)),
        }
    }

    /// A file refused by the counting of mass export, told as «web.upload» under the name of that rule.
    fn bulk_refusal(&self, upload: &Upload, limit: &bulk::Limit, message: Option<String>) -> Answer {
        let reference = new_reference();
        let details = json!({
            "filename": upload.filename, "domain": upload.site, "how": upload.how, "size": upload.size,
            "inspection_status": "not_inspected", "reason": "bulk_export", "reference": reference,
            "enforcement_status": "blocked", "enforcement_mechanism": MECHANISM, "blocked_by": [{"name": bulk::NAME}], "bulk_export": true,
        });
        (self.emit)("web.upload", details, Some(2));
        let message = message.unwrap_or_else(|| {
            texts::say(
                "Файл «{0}» не отправлен: массовая выгрузка — слишком много файлов за короткое время. Отправка файлов через браузер закрыта на {1} мин. Обратитесь в службу информационной безопасности.",
                &[upload.filename, &limit.minutes.to_string()],
            )
        });
        Answer { allowed: false, status: "blocked".into(), policies: vec![bulk::NAME.into()], message, reference, service: upload.site.to_string(), ..Answer::default() }
    }

    /// Inspects the file and decides; reports the event «web.upload» when a rule is concerned or the file could
    /// not be read.
    pub fn decide_file(&self, upload: &Upload, stop: &StopToken) -> Answer {
        if let Some(refused) = self.count_upload(upload) {
            return refused;
        }
        let policies = self.policies.get();
        let web: Vec<&Value> = policies.iter().filter(|policy| rules::for_web(policy)).collect();
        if web.is_empty() {
            return Answer::passed("off", Vec::new());
        }
        let inspection = self.content.inspect(upload.file, false, stop).unwrap_or_else(|error| {
            // The content module itself could not be run: the file was not read, and the event says so.
            log::warn!("A file from a browser was not inspected: the content module did not run ({})", error.kind());
            Inspection::unread("parser_failed")
        });
        self.decide_inspection(upload, &web, inspection)
    }

    /// Decides a file that could not even be opened — `reason` says why («access_denied», «unreadable») — as a
    /// file whose content was not read: the rules on content not inspected and on its name apply, and the event
    /// says it was not read. Nothing is asked of the content module.
    pub fn decide_unread(&self, upload: &Upload, reason: &str) -> Answer {
        if let Some(refused) = self.count_upload(upload) {
            return refused;
        }
        let policies = self.policies.get();
        let web: Vec<&Value> = policies.iter().filter(|policy| rules::for_web(policy)).collect();
        if web.is_empty() {
            return Answer::passed("off", Vec::new());
        }
        self.decide_inspection(upload, &web, Inspection::unread(reason))
    }

    /// Decides a file by what its inspection found, under the rules of the channel «web» in force.
    fn decide_inspection(&self, upload: &Upload, web: &[&Value], mut inspection: Inspection) -> Answer {
        let reference = new_reference();
        let mut inspected = inspection.inspected();
        let mut status = if inspection.status.is_empty() { "not_inspected".to_string() } else { inspection.status.clone() };
        let mut reason = inspection.reason.clone();
        // Counted over every document of the file (an archive holds many), key containers included.
        let mut counts = if inspected { inspection.counts.clone() } else { Counts::new() };
        let key_containers = if inspected { inspection.key_containers.clone() } else { Vec::new() };
        let mut content = if inspected { std::mem::take(&mut inspection.text) } else { String::new() };
        if inspected {
            self.content.add_set_matches(&content, &mut counts);
            dlp_core::content::count_iins_by_shape(&mut counts, &content);
        }
        if upload.truncated && key_containers.is_empty() {
            // Only the beginning of a large file came: enough to know a key container, not to read a document.
            inspected = false;
            status = "not_inspected".to_string();
            reason = "size_limit".to_string();
            counts.clear();
            content.clear();
        }
        let sending = Sending {
            filename: upload.filename,
            site: upload.site,
            counts: &counts,
            content: inspected.then_some(content.as_str()),
            recipients: None,
            letter: false,
            unread: (!inspected).then_some(reason.as_str()),
        };
        let matched: Vec<&Value> = web.iter().copied().filter(|policy| rules::matches(policy, &sending)).collect();
        let blocking: Vec<&Value> = matched.iter().copied().filter(|policy| rules::blocks(policy)).collect();
        // PL-04: what only rules in the mode «approval» match is held for the officer to decide — unless the officer
        // has approved this very content for this site, and the term of that has not ended. A rule that blocks is not
        // lifted by an approval.
        let holding: Vec<&Value> = if blocking.is_empty() { matched.iter().copied().filter(|policy| rules::holds(policy)).collect() } else { Vec::new() };
        // WB-02: the file is named by its content, when all of it came.
        let hash = if upload.truncated { None } else { dlp_core::fsx::sha256_hex(upload.file) };
        let approval = if holding.is_empty() { None } else { hash.as_deref().and_then(|hash| self.approvals.granted(hash, upload.site)) };
        let held = !holding.is_empty() && approval.is_none();
        let refusing: &[&Value] = if held { &holding } else { &blocking };
        let partial_timeout = inspected && json::flag(&inspection.answer, "partial") && json::text(&inspection.answer, "limit") == "time_limit";
        // Keep a browser upload for retry when temporary parser failure leaves a protective rule undecided.
        // A confirmed rule refusal still takes its normal path. Permanent reasons stay policy-controlled.
        let unavailable = upload.application.is_none() && refusing.is_empty()
            && (partial_timeout || (!inspected && matches!(reason.as_str(), "timeout" | "time_limit" | "parser_failed")))
            && web.iter().any(|policy| rules::needs_file_content(policy, &sending));
        let local: Vec<&Value> = matched.iter().copied().filter(|policy| decided_by_content(policy)).collect();
        let classifications = Inspection::classifications(&counts);
        if !matched.is_empty() || !inspected || unavailable {
            let mut details = Map::new();
            details.insert("filename".into(), upload.filename.into());
            details.insert("domain".into(), upload.site.into());
            details.insert("how".into(), upload.how.into());
            details.insert("size".into(), upload.size.into());
            if let Some(hash) = &hash {
                details.insert("sha256".into(), hash.as_str().into());
            }
            details.insert("inspection_status".into(), status.into());
            details.insert("reason".into(), if unavailable && partial_timeout { "time_limit" } else { reason.as_str() }.into());
            details.insert("classifications".into(), classifications.clone());
            details.insert("key_containers".into(), key_containers.into());
            details.insert("local_rule_matches".into(), references(&local).into());
            if !refusing.is_empty() {
                details.insert("reference".into(), reference.clone().into());
            }
            let outcome = match (&approval, held, blocking.is_empty()) {
                _ if unavailable => "failed",
                (Some(approval), _, _) => {
                    details.insert("approval_id".into(), approval.as_str().into());
                    "allowed"
                }
                (None, true, _) => "approval_pending",
                (None, false, false) => "blocked",
                (None, false, true) => "audit",
            };
            details.insert("enforcement_status".into(), outcome.into());
            details.insert("enforcement_mechanism".into(), mechanism(upload.application).into());
            details.insert("blocked_by".into(), references(refusing).into());
            name_application(&mut details, upload.application);
            // The type told by the bytes and, for an archive, how many of its documents were read.
            inspection.describe(&mut details);
            (self.emit)("web.upload", Value::Object(details), Some(if matched.is_empty() { 1 } else { 2 }));
        }
        if unavailable {
            return Answer { status: "unavailable".into(), ..Answer::default() };
        }
        let findings = self.findings(&counts);
        let Some(first) = refusing.first() else {
            return Answer::passed(if inspected { "clean" } else { "not_inspected" }, findings);
        };
        let what = if !findings.is_empty() {
            texts::say(" Найдено: {0}.", &[&findings.join(", ")])
        } else if !inspected {
            let cause = UNREAD_REASONS.iter().find(|(id, _)| *id == reason).map_or_else(|| reason.clone(), |(_, words)| texts::say(words, &[]));
            texts::say(" Содержимое не проверено: {0}.", &[&cause])
        } else {
            String::new()
        };
        let policy = json::text(first, "name");
        let message = match upload.application {
            Some(application) if upload.how == "clipboard_image" => texts::say(
                "Изображение убрано из буфера обмена: передавать его в «{0}» запрещено политикой «{1}».{2} Обратитесь в службу информационной безопасности.",
                &[application.name, policy, &what],
            ),
            Some(application) => texts::say(
                "Файл «{0}» убран из буфера обмена: передавать его в «{1}» запрещено политикой «{2}».{3} Обратитесь в службу информационной безопасности.",
                &[upload.filename, application.name, policy, &what],
            ),
            // Held for the officer: the window of the browser lets the person ask for it. What cannot be named by its
            // content (only the beginning of a large file came) cannot be approved, and is refused as before.
            None if held && hash.is_some() => texts::say(
                "Файл «{0}» задержан: отправить его можно с разрешения службы информационной безопасности (политика «{1}»).{2} Запросите разрешение в этом окне.",
                &[upload.filename, policy, &what],
            ),
            None => texts::say(
                "Файл «{0}» не отправлен: это запрещено политикой «{1}».{2} Обратитесь в службу информационной безопасности.",
                &[upload.filename, policy, &what],
            ),
        };
        let service = upload.application.map_or_else(|| upload.site.to_string(), |application| application.name.to_string());
        let asked_for = match (held, upload.application, hash) {
            (true, None, Some(sha256)) => Some(Held {
                kind: "file".into(),
                name: upload.filename.to_string(),
                site: upload.site.to_string(),
                how: upload.how.to_string(),
                sha256,
                size: upload.size,
                classifications,
                held_by: references(refusing),
                local: references(&local),
            }),
            _ => None,
        };
        let status = if asked_for.is_some() { "approval_required" } else { "blocked" };
        Answer { allowed: false, status: status.to_string(), findings, policies: names(refusing), message, reference, service, held: asked_for }
    }

    /// Inspects the text forms of one clipboard update without sending or retaining their contents.
    pub fn check_clipboard(&self, plain: &str, html: &str, partial: bool) -> Option<ClipboardDecision> {
        let policies = self.policies.get();
        let clipboard: Vec<_> = policies.iter().filter(|rule| rules::for_clipboard(rule)).collect();
        if clipboard.is_empty() {
            return None;
        }
        let set_rules = clipboard.iter().any(|rule| matches!(json::text(rule, "condition"), "fingerprint" | "edm"));
        let mut inspected = Vec::new();
        for text in [plain, if html == plain { "" } else { html }] {
            if text.trim().is_empty() {
                continue;
            }
            let mut counts = self.content.counts(text);
            if set_rules {
                self.content.add_set_matches(text, &mut counts);
            }
            inspected.push((text, counts));
        }
        let matched: Vec<_> = clipboard.into_iter().filter(|rule| inspected.iter().any(|(text, counts)| {
            rules::matches_clipboard(rule, &Sending {
                filename: "", site: "", counts, content: Some(text), recipients: None, letter: false, unread: None,
            })
        })).collect();
        if matched.is_empty() {
            return None;
        }
        let blocking: Vec<_> = matched.iter().copied().filter(|rule| json::text(rule, "mode") == "block").collect();
        let mut counts = Counts::new();
        for (_, form) in inspected {
            for (id, count) in form {
                let known = counts.entry(id).or_insert(0);
                *known = (*known).max(count);
            }
        }
        // Detector IDs and counts are sufficient for the console. Do not include copied values, source
        // window titles, paths, filenames, URLs, fingerprints of the text, or a text sample.
        counts.retain(|id, count| *count > 0 && (CLASSIFIER_NAMES.iter().any(|(known, _)| known == id)
            || [dlp_core::content::FINGERPRINT_PREFIX, dlp_core::content::EDM_PREFIX].iter().any(|prefix| {
                id.strip_prefix(prefix).is_some_and(|id| uuid::Uuid::parse_str(id).is_ok())
            })));
        let blocked = !blocking.is_empty();
        let mut details = json!({
            "outcome": if blocked { "blocked" } else { "audit" },
            "inspection_status": "inspected",
            "partial": partial,
            "enforcement_status": if blocked { "blocked" } else { "audit" },
            "enforcement_mechanism": CLIPBOARD_MECHANISM,
            "classifications": Inspection::classifications(&counts),
            "local_rule_matches": references(&matched),
            "blocked_by": references(&blocking),
        });
        let message = if let Some(rule) = blocking.first() {
            details["reference"] = new_reference().into();
            let findings = self.findings(&counts);
            let what = if findings.is_empty() { String::new() } else { texts::say(" Найдено: {0}.", &[&findings.join(", ")]) };
            texts::say(
                "Содержимое удалено из буфера обмена по политике «{0}».{1} Обратитесь в службу информационной безопасности.",
                &[json::text(rule, "name"), &what],
            )
        } else {
            String::new()
        };
        Some(ClipboardDecision { details, blocked, message })
    }

    /// Called only if the clipboard update was inspected and any required clearing succeeded.
    pub fn report_clipboard(&self, decision: ClipboardDecision) {
        (self.emit)("clipboard.copy", decision.details, Some(2));
    }

    /// Whether a rule concerns screenshots at all: without one no picture is looked at.
    pub fn watches_screen(&self) -> bool {
        self.policies.get().iter().any(rules::for_screen)
    }

    /// Reads the text of a screenshot (OCR) and decides by the rules of the channel «screen»; reports the event
    /// «screen.capture» when a rule is concerned. The event names the program, what was found and the rule — never
    /// the picture or its text.
    pub fn decide_screenshot(&self, shot: &Screenshot, stop: &StopToken) -> Answer {
        let policies = self.policies.get();
        let screen: Vec<&Value> = policies.iter().filter(|policy| rules::for_screen(policy)).collect();
        if screen.is_empty() {
            return Answer::passed("off", Vec::new());
        }
        let reference = new_reference();
        let mut inspection = self.content.inspect(shot.file, false, stop).unwrap_or_else(|error| {
            log::warn!("A screenshot was not inspected: the content module did not run ({})", error.kind());
            Inspection::unread("parser_failed")
        });
        let inspected = inspection.inspected();
        let mut counts = if inspected { inspection.counts.clone() } else { Counts::new() };
        let content = if inspected { std::mem::take(&mut inspection.text) } else { String::new() };
        if inspected {
            self.content.add_set_matches(&content, &mut counts);
            dlp_core::content::count_iins_by_shape(&mut counts, &content);
        }
        let name = if shot.program.is_empty() { shot.filename } else { shot.program };
        let sending = Sending {
            filename: name,
            site: "",
            counts: &counts,
            content: inspected.then_some(content.as_str()),
            recipients: None,
            letter: false,
            unread: None,
        };
        let matched: Vec<&Value> = screen.iter().copied().filter(|policy| rules::matches_screen(policy, &sending)).collect();
        let blocking: Vec<&Value> = matched.iter().copied().filter(|policy| rules::blocks_screen(policy)).collect();
        if !matched.is_empty() {
            let local: Vec<&Value> = matched.iter().copied().filter(|policy| decided_by_content(policy)).collect();
            let mut details = Map::new();
            details.insert("filename".into(), shot.filename.into());
            details.insert("how".into(), shot.how.into());
            if !shot.program.is_empty() {
                details.insert("program".into(), shot.program.into());
            }
            details.insert("size".into(), shot.size.into());
            if let Some(hash) = dlp_core::fsx::sha256_hex(shot.file) {
                details.insert("sha256".into(), hash.into());
            }
            details.insert("inspection_status".into(), (if inspected { "inspected" } else { "not_inspected" }).into());
            details.insert("reason".into(), inspection.reason.as_str().into());
            details.insert("classifications".into(), Inspection::classifications(&counts));
            details.insert("local_rule_matches".into(), references(&local).into());
            if !blocking.is_empty() {
                details.insert("reference".into(), reference.clone().into());
            }
            details.insert("enforcement_status".into(), if blocking.is_empty() { "audit" } else { "blocked" }.into());
            details.insert("enforcement_mechanism".into(), SCREEN_MECHANISM.into());
            details.insert("blocked_by".into(), references(&blocking).into());
            (self.emit)("screen.capture", Value::Object(details), Some(2));
        }
        let findings = self.findings(&counts);
        let Some(first) = blocking.first() else {
            return Answer::passed(if inspected { "clean" } else { "not_inspected" }, findings);
        };
        let what = if findings.is_empty() { String::new() } else { texts::say(" На нём: {0}.", &[&findings.join(", ")]) };
        let policy = json::text(first, "name");
        let message = match shot.how {
            "file" => texts::say(
                "Снимок экрана «{0}» удалён.{1} Сохранять такие снимки запрещено политикой «{2}». Обратитесь в службу информационной безопасности.",
                &[shot.filename, &what, policy],
            ),
            _ => texts::say(
                "Снимок экрана удалён из буфера обмена.{0} Делать такие снимки запрещено политикой «{1}». Обратитесь в службу информационной безопасности.",
                &[&what, policy],
            ),
        };
        Answer { allowed: false, status: "blocked".to_string(), findings, policies: names(&blocking), message, reference, service: texts::say("снимок экрана", &[]), held: None }
    }

    /// Decides a letter: its subject and text — as the person wrote it and as the HTML of the letter shows it —
    /// and the text of a letter it forwards. Reports the event «web.message» when a rule is concerned; the event
    /// names the subject, the site, the recipients and what was found, never the text.
    pub fn decide_letter(&self, letter: &Letter) -> Answer {
        let policies = self.policies.get();
        let web: Vec<&Value> = policies.iter().filter(|policy| rules::for_web(policy)).collect();
        if web.is_empty() {
            return Answer::passed("off", Vec::new());
        }
        let reference = new_reference();
        // A letter longer than the detectors take is read by its beginning. The plain text and the HTML of one
        // letter say the same twice: a finding is counted once, by the larger count.
        let plain = format!("{}\n{}\n{}", letter.subject, letter.text, letter.quoted_text);
        let mut counts = self.content.counts(clip(&plain, MAX_LETTER_TEXT));
        if !letter.html_text.is_empty() {
            let shown = format!("{}\n{}\n{}", letter.subject, letter.html_text, letter.quoted_text);
            for (classification, count) in self.content.counts(clip(&shown, MAX_LETTER_TEXT)) {
                let known = counts.entry(classification).or_insert(0);
                *known = (*known).max(count);
            }
        }
        let whole = [letter.subject, letter.text, letter.html_text, letter.quoted_text].join("\n");
        let content = clip(&whole, MAX_LETTER_TEXT);
        // A part of a reference document or rows of an export written into the letter.
        self.content.add_set_matches(content, &mut counts);
        // An ИИН counts by its shape in what a person sends, whatever its control digit.
        dlp_core::content::count_iins_by_shape(&mut counts, content);
        let sending = Sending {
            filename: "",
            site: letter.site,
            counts: &counts,
            content: Some(content),
            // A truncated list of recipients must never spare a letter: a recipient that was dropped could be an
            // outside one.
            recipients: (!letter.recipients_truncated).then_some(letter.recipients),
            letter: true,
            unread: None,
        };
        let matched: Vec<&Value> = web.iter().copied().filter(|policy| rules::matches(policy, &sending)).collect();
        let blocking: Vec<&Value> = matched.iter().copied().filter(|policy| rules::blocks(policy)).collect();
        // PL-04, as for a file: held for the officer unless this very text to these recipients on this site was approved.
        let holding: Vec<&Value> = if blocking.is_empty() { matched.iter().copied().filter(|policy| rules::holds(policy)).collect() } else { Vec::new() };
        let hash = if holding.is_empty() { None } else { Some(fingerprint(letter)) };
        let approval = hash.as_deref().and_then(|hash| self.approvals.granted(hash, letter.site));
        let held = !holding.is_empty() && approval.is_none();
        let refusing: &[&Value] = if held { &holding } else { &blocking };
        let local: Vec<&Value> = matched.iter().copied().filter(|policy| decided_by_content(policy)).collect();
        let classifications = Inspection::classifications(&counts);
        let title = clean(letter.subject, 150);
        if !matched.is_empty() {
            let mut details = json!({
                "subject": title,
                "domain": letter.site,
                "how": letter.how,
                // The server decides the exceptions by every recipient named, as the agent did; a cut list spares
                // nothing there either.
                "recipients": &letter.recipients[..letter.recipients.len().min(EVENT_RECIPIENTS)],
                "recipients_count": letter.recipients.len(),
                "recipients_truncated": letter.recipients_truncated || letter.recipients.len() > EVENT_RECIPIENTS,
                "forwarded": !letter.quoted_text.is_empty(),
                "size": letter.subject.len() + letter.text.len(),
                "inspection_status": "inspected",
                "reason": "",
                "classifications": classifications.clone(),
                "key_containers": [],
                "local_rule_matches": references(&local),
                "enforcement_status": match (&approval, held, blocking.is_empty()) {
                    (Some(_), _, _) => "allowed",
                    (None, true, _) => "approval_pending",
                    (None, false, false) => "blocked",
                    (None, false, true) => "audit",
                },
                "enforcement_mechanism": mechanism(letter.application),
                "blocked_by": references(refusing),
            });
            if !refusing.is_empty() {
                details["reference"] = reference.clone().into();
            }
            // The text is named by its hash only where a rule that holds is concerned: the approval is given by it.
            if let Some(hash) = &hash {
                details["sha256"] = hash.as_str().into();
            }
            if let Some(approval) = &approval {
                details["approval_id"] = approval.as_str().into();
            }
            if let Value::Object(fields) = &mut details {
                name_application(fields, letter.application);
            }
            (self.emit)("web.message", details, Some(2));
        }
        let findings = self.findings(&counts);
        let Some(first) = refusing.first() else {
            return Answer::passed("clean", findings);
        };
        let what = if findings.is_empty() { String::new() } else { texts::say(" Найдено: {0}.", &[&findings.join(", ")]) };
        if let Some(application) = letter.application {
            let message = texts::say(
                "Содержимое буфера обмена убрано: передавать его в «{0}» запрещено политикой «{1}».{2} Обратитесь в службу информационной безопасности.",
                &[application.name, json::text(first, "name"), &what],
            );
            return Answer { allowed: false, status: "blocked".to_string(), findings, policies: names(refusing), message, reference, service: application.name.to_string(), held: None };
        }
        let named = match letter.how {
            "paste" => texts::say("Вставленное содержимое", &[]),
            "message" => texts::say("Сообщение", &[]),
            _ if title.is_empty() => texts::say("Письмо без темы", &[]),
            _ => texts::say("Письмо «{0}»", &[&title]),
        };
        let (status, message, asked_for) = match hash.filter(|_| held) {
            Some(sha256) => (
                "approval_required",
                texts::say(
                    "{0} задержано: отправить его можно с разрешения службы информационной безопасности (политика «{1}»).{2} Запросите разрешение в этом окне.",
                    &[&named, json::text(first, "name"), &what],
                ),
                Some(Held {
                    kind: "text".into(),
                    // For the officer, in the language of the console: what the text was.
                    name: match letter.how {
                        "paste" => "Вставленное содержимое".to_string(),
                        "message" => "Сообщение".to_string(),
                        _ if title.is_empty() => "Письмо без темы".to_string(),
                        _ => format!("Письмо «{title}»"),
                    },
                    site: letter.site.to_string(),
                    how: letter.how.to_string(),
                    sha256,
                    size: (letter.subject.len() + letter.text.len()) as u64,
                    classifications,
                    held_by: references(refusing),
                    local: references(&local),
                }),
            ),
            None => (
                "blocked",
                texts::say(
                    "{0} не отправлено: это запрещено политикой «{1}».{2} Обратитесь в службу информационной безопасности.",
                    &[&named, json::text(first, "name"), &what],
                ),
                None,
            ),
        };
        Answer { allowed: false, status: status.to_string(), findings, policies: names(refusing), message, reference, service: letter.site.to_string(), held: asked_for }
    }
}

/// The hash that names a text for an approval: its subject, its words and its recipients — the same letter sent
/// again is the same text, whatever the spaces between its words and the order of its recipients.
fn fingerprint(letter: &Letter) -> String {
    let words = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    // The text as the person wrote it; a letter that has only HTML is named by what the HTML shows.
    let body = if letter.text.trim().is_empty() { letter.html_text } else { letter.text };
    let mut recipients: Vec<&str> = letter.recipients.iter().map(String::as_str).collect();
    recipients.sort_unstable();
    let whole = format!("{}\n{}\n{}\n{}", words(letter.subject), words(body), words(letter.quoted_text), recipients.join(","));
    dlp_core::fsx::sha256_hex_of(whole.as_bytes())
}
