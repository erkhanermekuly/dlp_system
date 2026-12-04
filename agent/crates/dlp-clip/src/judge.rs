//! The judge of the clipboard: the rules of the channel «web», asked through the decider of the browser gate.
//!
//! A text is judged like text pasted into the site of the service; a file copied in Explorer and a picture like
//! a file on its way to that site. The event carries the site, so a rule limited to «ИИ-сервисы» concerns the
//! application as it concerns the site, and names the application and the clipboard as what stopped the content.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use dlp_core::stop::StopToken;
use dlp_gate::{Answer, ClipboardDecision, Decider, Desktop, Letter, Screenshot, Upload};
use serde_json::Value;

use crate::apps::Application;
use crate::clip::{self, Clip};
use crate::guard::Judge;

/// How many files of one copy are read: the files themselves and those of the folders among them.
pub const MAX_FILES: usize = 200;
/// How deep the folders of a copy are followed.
const MAX_DEPTH: usize = 5;
/// The folder under the data of the agent where a picture of the clipboard is kept while it is read.
const FOLDER: &str = "clipboard";

type RuleCache = Arc<Mutex<Option<(Arc<Vec<Value>>, Option<u64>)>>>;

#[derive(Clone)]
pub struct ContentJudge {
    decider: Decider,
    root: PathBuf,
    stop: StopToken,
    /// The set of rules last seen and its number: counted anew only when the set is another one. The set itself
    /// is kept, so that a later set can never stand at the same place in memory and be taken for it.
    rules: RuleCache,
    copy_rules: RuleCache,
    screen_rules: RuleCache,
}

impl ContentJudge {
    /// `data_root`: where the agent keeps its data; a picture of the clipboard lives in its folder «clipboard»
    /// for the time it is read, never longer.
    pub fn new(decider: Decider, data_root: &Path, stop: StopToken) -> ContentJudge {
        Self::with_spool(decider, data_root.join(FOLDER), stop)
    }

    #[cfg(windows)]
    pub(crate) fn in_session(decider: Decider, data_root: &Path, stop: StopToken, session: u32) -> ContentJudge {
        Self::with_spool(decider, data_root.join(FOLDER).join(session.to_string()), stop)
    }

    fn with_spool(decider: Decider, root: PathBuf, stop: StopToken) -> ContentJudge {
        let judge = ContentJudge { decider, root, stop, rules: RuleCache::default(), copy_rules: RuleCache::default(), screen_rules: RuleCache::default() };
        judge.tidy();
        judge
    }

    fn rule_generation(&self, cache: &RuleCache, applies: fn(&Value) -> bool) -> Option<u64> {
        let rules = self.decider.rules();
        let mut known = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((seen, generation)) = known.as_ref() {
            if Arc::ptr_eq(seen, &rules) {
                return *generation;
            }
        }
        // The same rules may be received anew on every exchange.
        let mut matching = rules.iter().filter(|rule| applies(rule)).peekable();
        let generation = if matching.peek().is_some() {
            let mut hasher = DefaultHasher::new();
            for rule in matching {
                rule.to_string().hash(&mut hasher);
            }
            Some(hasher.finish())
        } else {
            None
        };
        *known = Some((rules, generation));
        generation
    }

    /// Removes what an agent that was ended in the middle of a reading left behind.
    fn tidy(&self) {
        let Ok(entries) = std::fs::read_dir(&self.root) else { return };
        for entry in entries.flatten() {
            let _ = dlp_core::fsx::remove(&entry.path());
        }
    }

    fn file(&self, path: &Path, name: &str, how: &str, application: &Application) -> Answer {
        let size = std::fs::metadata(path).map(|about| about.len()).unwrap_or(0);
        let desktop = Desktop { id: &application.id, name: &application.name };
        self.decider.decide_file(&Upload { file: path, filename: name, site: &application.site, how, size, truncated: false, application: Some(desktop) }, &self.stop)
    }

    fn picture(&self, bitmap: &[u8], application: &Application) -> Option<Answer> {
        let picture = clip::picture_file(bitmap)?;
        std::fs::create_dir_all(&self.root).ok()?;
        let kept = self.root.join(format!("{}.bmp", uuid::Uuid::new_v4().simple()));
        let answer = std::fs::write(&kept, picture).ok().map(|()| self.file(&kept, "clipboard.bmp", "clipboard_image", application));
        if let Err(error) = dlp_core::fsx::remove(&kept) {
            log::warn!("A picture of the clipboard was not removed after its reading ({})", error.kind());
        }
        answer
    }
}

impl ContentJudge {
    /// Judges a screenshot saved as a file (the folder «Снимки экрана»).
    pub fn judge_saved(&self, path: &Path) -> Answer {
        let size = std::fs::metadata(path).map(|about| about.len()).unwrap_or(0);
        let name = name_of(path);
        self.decider.decide_screenshot(&Screenshot { file: path, filename: &name, how: "file", program: "", size }, &self.stop)
    }
}

fn allowed() -> Answer {
    Answer { allowed: true, status: "clean".to_string(), ..Answer::default() }
}

/// A file of a copy, as the watch can take it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Copied {
    /// A file there is to read.
    File(PathBuf),
    /// A file or a folder the watch cannot open, and why («access_denied», «unreadable»): a drive mapped for the
    /// person only, a share closed to the system the helper of the service runs as, a file gone since it was
    /// copied. It is not read, so it is no clean file: the rules on content not inspected decide it.
    Unread(PathBuf, &'static str),
}

/// The name of a copied file, as the person sees it in Explorer.
fn name_of(path: &Path) -> String {
    path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_else(|| path.to_string_lossy().into_owned())
}

/// Why a file cannot be opened, as the content module names it.
fn unread_reason(error: &std::io::Error) -> &'static str {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        "access_denied"
    } else {
        "unreadable"
    }
}

/// The files of a copy: those named, and those inside the folders named — bounded in number and in depth, and
/// never through a link to somewhere else — with those that cannot even be opened.
pub fn files_of(copied: &[PathBuf]) -> Vec<Copied> {
    fn walk(path: &Path, depth: usize, found: &mut Vec<Copied>) {
        if found.len() >= MAX_FILES {
            return;
        }
        let about = match std::fs::symlink_metadata(path) {
            Ok(about) => about,
            Err(error) => return found.push(Copied::Unread(path.to_path_buf(), unread_reason(&error))),
        };
        if about.is_file() {
            found.push(Copied::File(path.to_path_buf()));
        } else if about.is_dir() && depth < MAX_DEPTH {
            let entries = match std::fs::read_dir(path) {
                Ok(entries) => entries,
                Err(error) => return found.push(Copied::Unread(path.to_path_buf(), unread_reason(&error))),
            };
            let mut inside: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
            inside.sort();
            for entry in inside {
                walk(&entry, depth + 1, found);
            }
        }
    }
    let mut found = Vec::new();
    for path in copied {
        walk(path, 0, &mut found);
    }
    found
}

impl Judge for ContentJudge {
    fn watching(&self) -> bool {
        self.decider.watching()
    }

    fn generation(&self) -> u64 {
        self.rule_generation(&self.rules, dlp_gate::rules::for_web).unwrap_or_default()
    }

    fn copy_generation(&self) -> Option<u64> {
        self.rule_generation(&self.copy_rules, dlp_gate::rules::for_clipboard)
    }

    fn judge_copy(&self, plain: &str, html: &str, partial: bool) -> Option<ClipboardDecision> {
        self.decider.check_clipboard(plain, html, partial)
    }

    fn report_copy(&self, decision: ClipboardDecision) {
        self.decider.report_clipboard(decision);
    }

    fn judge(&self, clip: &Clip, application: &Application) -> Answer {
        let desktop = Desktop { id: &application.id, name: &application.name };
        if !clip.text.trim().is_empty() {
            let answer = self.decider.decide_letter(&Letter {
                subject: "",
                text: &clip.text,
                html_text: "",
                quoted_text: "",
                recipients: &[],
                site: &application.site,
                recipients_truncated: false,
                how: "clipboard",
                application: Some(desktop),
            });
            if !answer.allowed {
                return answer;
            }
        }
        for copied in files_of(&clip.files) {
            if self.stop.stopped() {
                break;
            }
            let answer = match &copied {
                Copied::File(file) => self.file(file, &name_of(file), "clipboard", application),
                Copied::Unread(file, reason) => {
                    let name = name_of(file);
                    let upload = Upload { file, filename: &name, site: &application.site, how: "clipboard", size: 0, truncated: false, application: Some(desktop) };
                    self.decider.decide_unread(&upload, reason)
                }
            };
            if !answer.allowed {
                return answer;
            }
        }
        if let Some(answer) = clip.picture().and_then(|bitmap| self.picture(bitmap, application)) {
            if !answer.allowed {
                return answer;
            }
        }
        allowed()
    }

    fn screens(&self) -> bool {
        self.decider.watches_screen()
    }

    fn screen_generation(&self) -> u64 {
        self.rule_generation(&self.screen_rules, dlp_gate::rules::for_screen).unwrap_or_default()
    }

    fn judge_shot(&self, clip: &Clip, program: &str) -> Answer {
        let Some(picture) = clip::picture_file(&clip.image) else { return allowed() };
        if std::fs::create_dir_all(&self.root).is_err() {
            return allowed();
        }
        let kept = self.root.join(format!("{}.bmp", uuid::Uuid::new_v4().simple()));
        let answer = match std::fs::write(&kept, &picture) {
            Ok(()) => self.decider.decide_screenshot(
                &Screenshot { file: &kept, filename: &dlp_core::texts::say("снимок экрана", &[]), how: "clipboard", program, size: picture.len() as u64 },
                &self.stop,
            ),
            Err(_) => allowed(),
        };
        if let Err(error) = dlp_core::fsx::remove(&kept) {
            log::warn!("A screenshot of the clipboard was not removed after its reading ({})", error.kind());
        }
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::{tests::FakeDesk, Guard};
    use dlp_core::content::{ContentAnalysis, Counts, Inspection};
    use dlp_core::policy::Policies;
    use dlp_core::Emit;
    use serde_json::json;
    use std::io;
    use std::time::Instant;

    const IIN: &str = "900515300018";

    /// Finds an IIN where the text holds its digits; a picture «shows» what the check wrote into it.
    struct Reader {
        picture_text: &'static str,
    }

    impl ContentAnalysis for Reader {
        fn inspect(&self, file: &Path, _low_priority: bool, _stop: &StopToken) -> io::Result<Inspection> {
            let bytes = std::fs::read(file)?;
            let (format, text) = if bytes.starts_with(b"BM") { ("picture", self.picture_text.to_string()) } else { ("text", String::from_utf8_lossy(&bytes).into_owned()) };
            let counts = self.counts(&text);
            Ok(Inspection { status: "inspected".into(), format: format.into(), text, counts, answer: json!({"format": format, "ocr": format == "picture"}), ..Inspection::default() })
        }
        fn counts(&self, text: &str) -> Counts {
            let mut counts = Counts::new();
            if text.contains(IIN) {
                counts.insert("kz_iin".into(), 1);
            }
            counts
        }
        fn add_set_matches(&self, _text: &str, _counts: &mut Counts) {}
        fn set_finding(&self, _classification: &str) -> Option<String> {
            None
        }
    }

    struct Stand {
        judge: ContentJudge,
        policies: Policies,
        events: Arc<Mutex<Vec<(String, Value)>>>,
        root: PathBuf,
    }

    impl Stand {
        fn new(picture_text: &'static str) -> Stand {
            dlp_core::texts::force(Some("ru"));
            let root = std::env::temp_dir().join(format!("dlp-clip-judge-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let events = Arc::new(Mutex::new(Vec::new()));
            let emit: Emit = {
                let events = events.clone();
                Arc::new(move |kind: &str, details: Value, _| events.lock().unwrap().push((kind.to_string(), details)))
            };
            let policies = Policies::new();
            let judge = ContentJudge::new(Decider::new(policies.clone(), emit, Arc::new(Reader { picture_text })), &root, StopToken::new());
            Stand { judge, policies, events, root }
        }

        fn events(&self) -> Vec<(String, Value)> {
            self.events.lock().unwrap().clone()
        }
    }

    impl Drop for Stand {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn ai_rule(mode: &str) -> Value {
        json!({"id": "w-ai", "name": "ИИН в ИИ-сервисах", "version": 4, "channel": "web", "mode": mode, "condition": "classifier", "value": "kz_iin",
            "minimum_matches": 1, "inspect_content": true, "site_domains": ["chatgpt.com", "claude.ai"]})
    }

    fn chatgpt() -> Application {
        Application { id: "chatgpt".into(), name: "ChatGPT".into(), site: "chatgpt.com".into() }
    }

    fn clipboard_rule(mode: &str) -> Value {
        json!({"id": "c-iin", "name": "ИИН в буфере обмена", "version": 1, "channel": "clipboard", "mode": mode, "condition": "classifier", "value": "kz_iin", "inspect_content": true})
    }

    #[test]
    fn any_app_copy_blocks_both_text_representations_and_never_restores_them() {
        let stand = Stand::new("");
        stand.policies.set(vec![clipboard_rule("block")]);
        let event_log = stand.events.clone();
        let judge = ContentJudge::new(stand.judge.decider.clone(), &stand.root, StopToken::new());
        let desk = FakeDesk::default();
        let mut guard = Guard::new(desk.clone(), judge, |_| ());
        let now = Instant::now();
        desk.0.borrow_mut().copy(Clip { text: "Обычное сообщение".into(), ..Clip::default() });
        guard.step(now);
        assert_eq!(desk.0.borrow().clip.text, "Обычное сообщение");
        assert!(event_log.lock().unwrap().is_empty());

        desk.0.borrow_mut().copy(Clip { text: format!("ИИН {IIN}"), ..Clip::default() });
        guard.step(now);
        assert!(desk.0.borrow().clip.is_empty());
        guard.release();
        assert!(desk.0.borrow().clip.is_empty());

        let html = format!("<b>{}</b>{}", &IIN[..6], &IIN[6..]);
        desk.0.borrow_mut().copy(Clip { text: "другая текстовая форма".into(), forms: vec![(65000, html.into_bytes())], ..Clip::default() });
        guard.step(now);
        assert!(desk.0.borrow().clip.forms.is_empty());
        assert_eq!(desk.0.borrow().forgotten, 2);
        let events = event_log.lock().unwrap();
        assert_eq!(events.len(), 2);
        for (kind, details) in events.iter() {
            assert_eq!(kind, "clipboard.copy");
            assert_eq!(details["enforcement_status"], "blocked");
            assert_eq!(details["enforcement_mechanism"], "agent.clipboard");
            assert_eq!(details["classifications"], json!([{"id":"kz_iin", "count":1}]));
            assert_eq!(details["local_rule_matches"], json!([{"policy_id":"c-iin", "version":1}]));
            assert!(!details.to_string().contains(IIN));
        }
    }

    #[test]
    fn no_block_is_reported_when_the_clipboard_was_replaced_or_could_not_be_cleared() {
        let stand = Stand::new("");
        stand.policies.set(vec![clipboard_rule("block")]);
        let event_log = stand.events.clone();
        let judge = ContentJudge::new(stand.judge.decider.clone(), &stand.root, StopToken::new());
        let desk = FakeDesk::default();
        let mut guard = Guard::new(desk.clone(), judge, |_| ());
        let now = Instant::now();
        let sensitive = Clip { text: format!("ИИН {IIN}"), ..Clip::default() };
        desk.0.borrow_mut().copy(sensitive.clone());
        desk.0.borrow_mut().after_read = Some(Clip { text: "new copy".into(), ..Clip::default() });
        guard.step(now);
        assert_eq!(desk.0.borrow().clip.text, "new copy");
        assert!(event_log.lock().unwrap().is_empty());

        desk.0.borrow_mut().copy(sensitive);
        desk.0.borrow_mut().clear_fails = true;
        guard.step(now);
        assert!(desk.0.borrow().clip.text.contains(IIN));
        assert!(event_log.lock().unwrap().is_empty());
        desk.0.borrow_mut().clear_fails = false;
        guard.step(now);
        assert!(desk.0.borrow().clip.is_empty());
        guard.step(now);
        assert_eq!(event_log.lock().unwrap().len(), 1);
    }

    #[test]
    fn text_with_personal_data_is_refused_for_the_application_by_the_rule_for_its_site() {
        let stand = Stand::new("");
        stand.policies.set(vec![ai_rule("block")]);
        assert!(stand.judge.watching());
        let answer = stand.judge.judge(&Clip { text: format!("Студент Иванов, ИИН {IIN}"), ..Clip::default() }, &chatgpt());
        assert!(!answer.allowed);
        assert_eq!(answer.policies, ["ИИН в ИИ-сервисах"]);
        assert_eq!(
            answer.message,
            "Содержимое буфера обмена убрано: передавать его в «ChatGPT» запрещено политикой «ИИН в ИИ-сервисах». Найдено: ИИН. Обратитесь в службу информационной безопасности."
        );
        let events = stand.events();
        assert_eq!(events.len(), 1);
        let (kind, details) = &events[0];
        assert_eq!(kind, "web.message");
        assert_eq!(details["domain"], "chatgpt.com");
        assert_eq!(details["how"], "clipboard");
        assert_eq!(details["application"], "chatgpt");
        assert_eq!(details["application_name"], "ChatGPT");
        assert_eq!(details["enforcement_status"], "blocked");
        assert_eq!(details["enforcement_mechanism"], "agent.clipboard");
        assert_eq!(details["blocked_by"], json!([{"policy_id": "w-ai", "version": 4}]));
        assert_eq!(details["classifications"], json!([{"id": "kz_iin", "count": 1}]));
        // The text itself goes nowhere.
        assert!(!details.to_string().contains(IIN) && !details.to_string().contains("Иванов"));

        // Clean text, and the same text for a program whose site the rule does not name.
        assert!(stand.judge.judge(&Clip { text: "Подготовь план занятия".into(), ..Clip::default() }, &chatgpt()).allowed);
        let cursor = Application { id: "cursor.exe".into(), name: "Cursor.exe".into(), site: "cursor.com".into() };
        assert!(stand.judge.judge(&Clip { text: format!("ИИН {IIN}"), ..Clip::default() }, &cursor).allowed);
        assert_eq!(stand.events().len(), 1);
    }

    #[test]
    fn a_rule_that_only_registers_lets_the_text_through_and_reports_it() {
        let stand = Stand::new("");
        stand.policies.set(vec![ai_rule("audit")]);
        let answer = stand.judge.judge(&Clip { text: format!("ИИН {IIN}"), ..Clip::default() }, &chatgpt());
        assert!(answer.allowed);
        let events = stand.events();
        assert_eq!(events[0].1["enforcement_status"], "audit");
        assert_eq!(events[0].1["application"], "chatgpt");
    }

    #[test]
    fn copied_files_and_folders_are_read_and_the_first_forbidden_one_refuses_the_copy() {
        let stand = Stand::new("");
        stand.policies.set(vec![ai_rule("block")]);
        let folder = stand.root.join("копия");
        std::fs::create_dir_all(folder.join("вложенная")).unwrap();
        std::fs::write(folder.join("меню.txt"), "Меню столовой").unwrap();
        std::fs::write(folder.join("вложенная").join("список.txt"), format!("Иванов {IIN}")).unwrap();
        let clean = stand.root.join("план.txt");
        std::fs::write(&clean, "План занятия").unwrap();

        assert!(stand.judge.judge(&Clip { files: vec![clean.clone()], ..Clip::default() }, &chatgpt()).allowed);
        assert!(stand.events().is_empty());
        let answer = stand.judge.judge(&Clip { files: vec![clean, folder.clone()], ..Clip::default() }, &chatgpt());
        assert!(!answer.allowed);
        assert_eq!(
            answer.message,
            "Файл «список.txt» убран из буфера обмена: передавать его в «ChatGPT» запрещено политикой «ИИН в ИИ-сервисах». Найдено: ИИН. Обратитесь в службу информационной безопасности."
        );
        let events = stand.events();
        assert_eq!(events.len(), 1);
        let (kind, details) = &events[0];
        assert_eq!(kind, "web.upload");
        assert_eq!((details["filename"].as_str(), details["how"].as_str(), details["domain"].as_str()), (Some("список.txt"), Some("clipboard"), Some("chatgpt.com")));
        assert_eq!(details["enforcement_mechanism"], "agent.clipboard");
        assert_eq!(details["application"], "chatgpt");
        assert_eq!(details["sha256"].as_str().map(str::len), Some(64));

        // The files of a copy: in order, folders followed, bounded.
        let listed: Vec<String> = files_of(std::slice::from_ref(&folder))
            .iter()
            .map(|copied| match copied {
                Copied::File(file) => name_of(file),
                Copied::Unread(file, reason) => panic!("{file:?} could not be opened ({reason})"),
            })
            .collect();
        assert_eq!(listed, ["список.txt", "меню.txt"]);
        // What cannot be opened is no file to read, and is said to be so.
        assert_eq!(files_of(&[stand.root.join("нет такого")]), [Copied::Unread(stand.root.join("нет такого"), "unreadable")]);
        let many = stand.root.join("много");
        std::fs::create_dir_all(&many).unwrap();
        for number in 0..MAX_FILES + 20 {
            std::fs::write(many.join(format!("{number:04}.txt")), "x").unwrap();
        }
        assert_eq!(files_of(&[many]).len(), MAX_FILES);
    }

    /// Under the service the helper runs as the system in the session of the person: a drive mapped for the person
    /// (H:) or a share closed to the system cannot be opened there. Such a file was not read, so it is never let
    /// through as a clean one: the rules on content not inspected decide it, and the server is told.
    #[test]
    fn a_copied_file_the_watch_cannot_open_is_judged_as_not_read() {
        let stand = Stand::new("");
        let unread = json!({"id": "w-unread", "name": "Непроверенное в ИИ", "version": 2, "channel": "web", "mode": "block", "condition": "uninspected", "value": "",
            "inspect_content": true, "site_domains": ["chatgpt.com"]});
        stand.policies.set(vec![ai_rule("block"), unread]);
        let clean = stand.root.join("план.txt");
        std::fs::write(&clean, "План занятия").unwrap();
        let mapped = stand.root.join("диск H").join("ведомость.xlsx");
        let answer = stand.judge.judge(&Clip { files: vec![clean.clone(), mapped.clone()], ..Clip::default() }, &chatgpt());
        assert!(!answer.allowed, "a copied file that could not be opened was let through");
        assert_eq!(
            answer.message,
            "Файл «ведомость.xlsx» убран из буфера обмена: передавать его в «ChatGPT» запрещено политикой «Непроверенное в ИИ». Содержимое не проверено: файл не удалось открыть. Обратитесь в службу информационной безопасности."
        );
        let events = stand.events();
        assert_eq!(events.len(), 1, "the clean file concerns no rule");
        let (kind, details) = &events[0];
        assert_eq!(kind, "web.upload");
        assert_eq!((details["filename"].as_str(), details["inspection_status"].as_str(), details["reason"].as_str()), (Some("ведомость.xlsx"), Some("not_inspected"), Some("unreadable")));
        assert_eq!((details["how"].as_str(), details["application"].as_str(), details["enforcement_status"].as_str()), (Some("clipboard"), Some("chatgpt"), Some("blocked")));
        assert_eq!(details["blocked_by"], json!([{"policy_id": "w-unread", "version": 2}]));
        // Without a rule on content not inspected the copy may be pasted; the server still learns it was not read.
        stand.policies.set(vec![ai_rule("block")]);
        assert!(stand.judge.judge(&Clip { files: vec![mapped], ..Clip::default() }, &chatgpt()).allowed);
        let events = stand.events();
        assert_eq!((events.len(), events[1].1["inspection_status"].as_str(), events[1].1["enforcement_status"].as_str()), (2, Some("not_inspected"), Some("audit")));
    }

    #[test]
    fn a_screenshot_is_read_as_a_picture_and_nothing_of_it_stays_on_the_disk() {
        let stand = Stand::new("Удостоверение, ИИН 900515300018");
        stand.policies.set(vec![ai_rule("block")]);
        let screenshot = Clip { image: crate::clip::tests::bitmap(8, 8), ..Clip::default() };
        let answer = stand.judge.judge(&screenshot, &chatgpt());
        assert!(!answer.allowed);
        assert_eq!(
            answer.message,
            "Изображение убрано из буфера обмена: передавать его в «ChatGPT» запрещено политикой «ИИН в ИИ-сервисах». Найдено: ИИН. Обратитесь в службу информационной безопасности."
        );
        let events = stand.events();
        assert_eq!((events[0].0.as_str(), events[0].1["how"].as_str()), ("web.upload", Some("clipboard_image")));
        assert_eq!(events[0].1["detected_format"], "picture");
        let left: Vec<_> = std::fs::read_dir(stand.root.join(FOLDER)).unwrap().flatten().collect();
        assert!(left.is_empty(), "a picture of the clipboard stayed on the disk");
        // A picture beside a text is its rendering: the text decides, the picture is not read.
        let cells = Clip { text: "обычная таблица".into(), ..screenshot.clone() };
        assert!(stand.judge.judge(&cells, &chatgpt()).allowed);
        // What is not a bitmap is not a picture to read.
        assert!(stand.judge.judge(&Clip { image: vec![1, 2, 3], ..Clip::default() }, &chatgpt()).allowed);
    }

    #[test]
    fn a_screen_policy_update_rechecks_a_screenshot_already_on_the_clipboard() {
        let stand = Stand::new(IIN);
        let mut rule = json!({"id": "screen", "name": "ИИН на снимках", "version": 1, "channel": "screen", "mode": "audit",
            "condition": "classifier", "value": "kz_iin", "inspect_content": true});
        stand.policies.set(vec![rule.clone()]);
        let desk = FakeDesk::default();
        let screenshot = Clip { image: crate::clip::tests::bitmap(8, 8), ..Clip::default() };
        desk.0.borrow_mut().copy(screenshot.clone());
        let mut guard = Guard::new(desk.clone(), stand.judge.clone(), |_| {});
        let now = Instant::now();
        guard.step(now);
        assert_eq!(desk.0.borrow().clip, screenshot);
        assert_eq!(stand.events()[0].1["enforcement_status"], "audit");
        // On Windows a restored image no longer has the original clipboard owner.
        desk.0.borrow_mut().owner = Some(String::new());

        stand.policies.set(vec![rule.clone()]);
        guard.step(now);
        assert_eq!(stand.events().len(), 1, "the same rule was received anew");

        rule["mode"] = json!("block");
        rule["version"] = json!(2);
        stand.policies.set(vec![rule]);
        guard.step(now);
        assert!(desk.0.borrow().clip.is_empty(), "the current picture must be checked against the new policy");
        let events = stand.events();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].1["program"], "SnippingTool.exe");
        assert_eq!(events[1].1["blocked_by"], json!([{"policy_id": "screen", "version": 2}]));
    }

    #[test]
    fn a_screenshot_allowance_does_not_apply_to_a_different_copying_program() {
        let stand = Stand::new(IIN);
        stand.policies.set(vec![json!({"id": "screen", "name": "ИИН на снимках", "version": 1, "channel": "screen", "mode": "block",
            "condition": "classifier", "value": "kz_iin", "inspect_content": true, "exceptions": ["snippingtool"]})]);
        let desk = FakeDesk::default();
        let screenshot = Clip { image: crate::clip::tests::bitmap(8, 8), ..Clip::default() };
        desk.0.borrow_mut().copy(screenshot.clone());
        let mut guard = Guard::new(desk.clone(), stand.judge.clone(), |_| {});
        let now = Instant::now();
        guard.step(now);
        assert_eq!(desk.0.borrow().clip, screenshot);
        assert!(stand.events().is_empty());

        desk.0.borrow_mut().owner = Some("mspaint.exe".into());
        desk.0.borrow_mut().copy(screenshot);
        guard.step(now);
        assert!(desk.0.borrow().clip.is_empty(), "the prior owner was the only exception");
        assert_eq!(stand.events()[0].1["program"], "mspaint.exe");
    }

    #[test]
    fn the_rules_are_other_rules_only_when_they_read_otherwise() {
        let stand = Stand::new("");
        assert!(!stand.judge.watching());
        stand.policies.set(vec![ai_rule("block")]);
        let first = stand.judge.generation();
        // The same rules given anew by the next exchange with the server.
        stand.policies.set(vec![ai_rule("block")]);
        assert_eq!(stand.judge.generation(), first);
        // A rule of another channel does not concern the clipboard.
        stand.policies.set(vec![ai_rule("block"), json!({"id": "u", "channel": "usb", "mode": "block"})]);
        assert_eq!(stand.judge.generation(), first);
        stand.policies.set(vec![ai_rule("audit")]);
        assert_ne!(stand.judge.generation(), first);
        // Without a rule for the browser nothing is watched.
        stand.policies.set(vec![json!({"id": "u", "channel": "usb", "mode": "block"})]);
        assert!(!stand.judge.watching());
    }
}
