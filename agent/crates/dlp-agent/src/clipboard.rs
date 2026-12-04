//! The watch over the clipboard as the agent runs it (see `dlp-clip`): newly copied text is checked by its own
//! policies, and transfers to desktop AI and messenger applications are checked separately.
//!
//! The clipboard belongs to the session of the person. An agent started by a person watches it on a thread of
//! its own. The service runs in session 0 and cannot see it: it keeps this same program running in signed-in
//! sessions with `--clipboard-guard <number of the agent process>`. That helper reads the rules the agent
//! keeps on disk (`policy.bin`, read anew whenever the agent writes them), puts its events into the queue of the
//! agent and ends when the agent does, giving back whatever it kept off the clipboard.

use std::collections::BTreeMap;
#[cfg(windows)]
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use dlp_core::content::ContentAnalysis;
use dlp_core::policy::Policies;
use dlp_core::queue::{self, DurableQueue};
use dlp_core::stop::StopToken;
use dlp_core::{fsx, json, logging, notice, session, AGENT_VERSION};
use dlp_gate::Decider;
use serde_json::Value;

const NOTICE_TITLE: &str = "University DLP";
type PolicyVersions = BTreeMap<String, i64>;

enum CopyState {
    Pending,
    Failed,
    InProcess,
    Sessions(PolicyVersions),
}

static COPY_STATE: Mutex<CopyState> = Mutex::new(CopyState::Pending);

fn set_copy_state(state: CopyState) {
    *COPY_STATE.lock().unwrap_or_else(|error| error.into_inner()) = state;
}

/// `off`: the clipboard is not watched on this computer.
pub const SWITCH: &str = "DLP_CLIPBOARD_GUARD";

/// Whether the watch is wanted here: it is, unless the installation switched it off.
pub fn enabled() -> bool {
    dlp_clip::available() && !std::env::var(SWITCH).is_ok_and(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "off" | "false" | "0"))
}

/// Tells the person that something was taken off the clipboard. Always
/// told: a paste that silently does nothing would look like a fault of the computer.
pub fn tell(message: &str) {
    // The title and the warning the security officer set in the console, in Russian and Kazakh.
    let look = dlp_core::look::load(&fsx::data_root()).notice;
    let warning = [look.warning_ru.as_str(), look.warning_kk.as_str()].iter().filter(|line| !line.trim().is_empty()).copied().collect::<Vec<_>>().join("\n");
    let text = if warning.is_empty() { message.to_string() } else { format!("{message}\n\n{warning}") };
    let title = match (look.title_ru.trim(), look.title_kk.trim()) {
        ("", "") => NOTICE_TITLE.to_string(),
        (ru, "") => format!("{NOTICE_TITLE}: {ru}"),
        (ru, kk) => format!("{NOTICE_TITLE}: {ru} · {kk}"),
    };
    notice::tell_session(session::current_session(), &title, &text, 60);
}

pub fn copy_receipt(policy: &Value) -> Option<&'static str> {
    if !enabled() {
        return Some("unsupported");
    }
    clipboard_status(policy, &COPY_STATE.lock().unwrap_or_else(|error| error.into_inner()))
}

fn clipboard_status(policy: &Value, state: &CopyState) -> Option<&'static str> {
    let current = json::number_or(policy, "version", 0);
    match state {
        CopyState::Failed => return Some("failed"),
        CopyState::InProcess => {}
        CopyState::Sessions(versions) if versions.get(json::text(policy, "id")) == Some(&current) => {}
        _ => return None,
    }
    Some(if json::text(policy, "mode") == "block" { "clipboard" } else { "audit" })
}

/// An agent started by a person: the clipboard of its own session, until the agent stops.
pub fn run_here(decider: Decider, root: &Path, stop: &StopToken) {
    #[cfg(windows)]
    dlp_clip::run_with_ready(decider, root, tell, stop, || set_copy_state(CopyState::InProcess));
    #[cfg(not(windows))]
    dlp_clip::run(decider, root, tell, stop);
    set_copy_state(CopyState::Pending);
}

#[cfg(windows)]
struct ClipboardHelper {
    process: dlp_watch::Process,
    receipt: PathBuf,
}

#[cfg(windows)]
impl Drop for ClipboardHelper {
    fn drop(&mut self) {
        let _ = fsx::remove(&self.receipt);
    }
}

#[cfg(windows)]
fn receipt_path(root: &Path, nonce: uuid::Uuid) -> PathBuf {
    root.join(format!("clipboard-ready-{nonce}.json"))
}

#[cfg(windows)]
fn common_versions(reports: impl IntoIterator<Item = Option<PolicyVersions>>) -> CopyState {
    let mut reports = reports.into_iter();
    let Some(Some(mut common)) = reports.next() else { return CopyState::Pending };
    for report in reports {
        let Some(report) = report else { return CopyState::Pending };
        common.retain(|id, version| report.get(id) == Some(version));
    }
    CopyState::Sessions(common)
}

/// The service starts one helper in each active signed-in session for clipboard rules. The console session
/// also continues to receive the existing web and screenshot protection. Helpers are restarted after failure.
#[cfg(windows)]
pub fn supervise(root: PathBuf, policies: Policies, stop: &StopToken) {
    let mut helpers: BTreeMap<u32, ClipboardHelper> = BTreeMap::new();
    let mut refused = false;
    while !stop.stopped() {
        let copies = policies.observes("clipboard");
        let console = session::console_session().filter(|id| *id != 0 && !session::session_user(*id).is_empty());
        let mut sessions = BTreeSet::new();
        let mut failed = false;
        if copies || policies.observes("web") || policies.observes("screen") {
            sessions.extend(console);
            if copies {
                match dlp_watch::wts::active_sessions() {
                    Some(active) => sessions.extend(active),
                    None => {
                        if !refused {
                            log::warn!("The active clipboard sessions could not be determined");
                        }
                        failed = true;
                    }
                }
            }
        }
        failed |= sessions.iter().any(|session| helpers.get(session).is_some_and(|helper| helper.process.exit_code().is_some_and(|code| code != 0)));
        helpers.retain(|_, helper| !helper.process.exited());
        for &session in &sessions {
            if helpers.contains_key(&session) {
                continue;
            }
            let nonce = uuid::Uuid::new_v4();
            let arguments = format!("{} {} {nonce}", dlp_clip::HELPER_ARGUMENT, std::process::id());
            match dlp_watch::start_in_session(session, &arguments, Some(&root)) {
                Ok(process) => {
                    log::info!("The watch over the clipboard was started in session {session}");
                    helpers.insert(session, ClipboardHelper { process, receipt: receipt_path(&root, nonce) });
                }
                Err(error) => {
                    if !refused {
                        log::warn!("The watch over the clipboard could not be started in session {session} ({})", error.kind());
                    }
                    failed = true;
                }
            }
        }
        refused = failed;
        let state = if !copies {
            CopyState::Pending
        } else if failed {
            CopyState::Failed
        } else {
            common_versions(sessions.iter().map(|id| {
                let helper = helpers.get(id)?;
                let bytes = fsx::read_protected(&helper.receipt).ok()??;
                serde_json::from_slice::<PolicyVersions>(&bytes).ok()
            }))
        };
        set_copy_state(state);
        stop.wait(Duration::from_secs(1));
    }
    set_copy_state(CopyState::Pending);
}

#[cfg(windows)]
struct HelperReceipt {
    path: PathBuf,
    versions: Option<PolicyVersions>,
}

#[cfg(windows)]
impl HelperReceipt {
    fn update(&mut self, policies: &Policies) {
        let Some(policies) = policies.snapshot() else { return };
        let versions: PolicyVersions = policies
            .iter()
            .filter(|policy| json::text(policy, "channel") == "clipboard")
            .map(|policy| (json::text(policy, "id").to_string(), json::number_or(policy, "version", 0)))
            .collect();
        if self.versions.as_ref() == Some(&versions) {
            return;
        }
        let Ok(bytes) = serde_json::to_vec(&versions) else { return };
        // A failed write is retried on the next pass. No receipt is reported for these versions until it succeeds.
        if fsx::write_protected(&self.path, &bytes).is_ok() {
            self.versions = Some(versions);
        }
    }
}

/// When a file was last written; `None` when it is not there.
fn written(file: &Path) -> Option<SystemTime> {
    std::fs::metadata(file).and_then(|about| about.modified()).ok()
}

/// Reads the rules and the reference sets the agent keeps on disk, when it has written them anew.
struct Kept {
    policies_file: PathBuf,
    sets_file: PathBuf,
    policies_seen: Option<SystemTime>,
    sets_seen: Option<SystemTime>,
}

impl Kept {
    fn new(root: &Path) -> Kept {
        Kept { policies_file: root.join("policy.bin"), sets_file: root.join("content-sets.bin"), policies_seen: None, sets_seen: None }
    }

    fn refresh(&mut self, policies: &Policies) {
        let now = written(&self.policies_file);
        if now != self.policies_seen {
            match policies.load(&self.policies_file) {
                Ok(true) => self.policies_seen = now,
                Ok(false) => {
                    policies.set(Vec::new());
                    self.policies_seen = now;
                }
                // Caught in the middle of being written, or altered: the rules read before stay in force, and the
                // file is read again at the next look.
                Err(error) => log::warn!("The rules kept by the agent could not be read ({})", error.kind()),
            }
        }
        let now = written(&self.sets_file);
        if now != self.sets_seen && dlp_content::sets::load(&self.sets_file).is_ok() {
            self.sets_seen = now;
        }
    }
}

/// The whole of the `--clipboard-guard` mode: the watch inside the session of a person, for the service that
/// started it. Ends with the agent.
#[cfg(windows)]
pub fn helper(agent: u32, nonce: Option<&str>) -> i32 {
    let root = fsx::data_root();
    let current = session::current_session();
    let log = if session::console_session() == Some(current) { "clipboard.log".to_string() } else { format!("clipboard-{current}.log") };
    logging::start(Some(&root), &log, false);
    let Ok(agent) = dlp_watch::Process::open(agent) else {
        log::error!("The agent this watch belongs to does not run");
        return 1;
    };
    let queue = match DurableQueue::open(&root.join("queue.db")) {
        Ok(queue) => Arc::new(queue),
        Err(error) => {
            log::error!("The queue of events cannot be opened ({})", error.kind());
            return 1;
        }
    };
    // Events carry the person of this session, not the account the helper runs as.
    queue.set_user_provider(|| session::session_user(session::current_session()));
    let policies = Policies::new();
    let mut kept = Kept::new(&root);
    kept.refresh(&policies);
    let analysis: Arc<dyn ContentAnalysis> = Arc::new(dlp_content::Analyzer::new(&fsx::install_dir()));
    let decider = Decider::new(policies.clone(), queue::emitter(&queue), analysis);
    log::info!("The watch over the clipboard {AGENT_VERSION} starts in session {}", session::current_session());

    let stop = StopToken::new();
    let watcher_ready = Arc::new(AtomicBool::new(false));
    let receipt = nonce.and_then(|nonce| uuid::Uuid::parse_str(nonce).ok()).map(|nonce| receipt_path(&root, nonce));
    let follow = {
        let stop = stop.clone();
        let watcher_ready = watcher_ready.clone();
        let mut receipt = receipt.clone().map(|path| HelperReceipt { path, versions: None });
        std::thread::spawn(move || {
            while !stop.wait(Duration::from_secs(1)) {
                if agent.exited() {
                    stop.stop();
                    break;
                }
                kept.refresh(&policies);
                if let Some(receipt) = receipt.as_mut().filter(|_| watcher_ready.load(Ordering::Acquire)) {
                    receipt.update(&policies);
                }
            }
        })
    };
    dlp_clip::run_with_ready(decider, &root, tell, &stop, move || watcher_ready.store(true, Ordering::Release));
    stop.stop();
    let _ = follow.join();
    if let Some(receipt) = receipt {
        let _ = fsx::remove(&receipt);
    }
    log::info!("The watch over the clipboard ends");
    0
}

/// `dlp-agent --ai-applications`: the applications of AI services the agent knows, those running now and what is
/// in front (a check for the installer).
#[cfg(windows)]
pub fn show() -> i32 {
    let extras = dlp_clip::Extras::configured();
    println!("watch over the clipboard: {}", if enabled() { "on" } else { "off" });
    println!("history of the clipboard is cleared on a refusal: {}", if dlp_clip::clears_history() { "yes" } else { "no" });
    for folder in session::screenshot_folders() {
        println!("screenshot folder	{}	{}", folder.display(), if folder.is_dir() { "present" } else { "not made yet" });
    }
    for application in dlp_clip::apps::catalogue() {
        println!("known\t{}\t{}\t{}", application.id, application.name, application.site);
    }
    let mut running: BTreeMap<String, (dlp_clip::Application, String)> = BTreeMap::new();
    for process in dlp_protect::programs::running() {
        if let Some(application) = dlp_clip::apps::application(&process, &extras) {
            running.entry(application.id.clone()).or_insert((application, process.path));
        }
    }
    if running.is_empty() {
        println!("running\tnone");
    }
    for (application, path) in running.values() {
        println!("running\t{}\t{}\t{}\t{path}", application.id, application.name, application.site);
    }
    match dlp_clip::front_now() {
        dlp_clip::Front::Ai(application) => println!("in front\t{}\t{}", application.id, application.site),
        dlp_clip::Front::Passing => println!("in front\ta window of Windows or of this program"),
        dlp_clip::Front::Other => println!("in front\tanother program"),
    }
    0
}

#[cfg(not(windows))]
pub fn helper(_agent: u32, _nonce: Option<&str>) -> i32 {
    let _ = (Kept::new(Path::new(".")), queue::emitter, logging::start, fsx::data_root, AGENT_VERSION);
    eprintln!("dlp-agent: the clipboard is watched on Windows only");
    2
}

#[cfg(not(windows))]
pub fn show() -> i32 {
    eprintln!("dlp-agent: the clipboard is watched on Windows only");
    2
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[cfg(windows)]
    #[test]
    fn a_clipboard_rule_is_acknowledged_only_for_the_version_all_sessions_loaded() {
        let rule = json!({"id": "clipboard-rule", "version": 2, "mode": "block"});
        let current = PolicyVersions::from([("clipboard-rule".into(), 2)]);
        let previous = PolicyVersions::from([("clipboard-rule".into(), 1)]);
        assert_eq!(clipboard_status(&rule, &common_versions([])), None);
        assert_eq!(clipboard_status(&rule, &common_versions([Some(current.clone()), None])), None);
        assert_eq!(clipboard_status(&rule, &common_versions([Some(current.clone()), Some(previous)])), None);
        assert_eq!(clipboard_status(&rule, &common_versions([Some(current.clone()), Some(current)])), Some("clipboard"));
        assert_eq!(clipboard_status(&rule, &CopyState::Failed), Some("failed"));
    }

    #[test]
    fn the_watch_is_on_unless_the_installation_switched_it_off() {
        std::env::remove_var(SWITCH);
        assert_eq!(enabled(), cfg!(windows));
        for off in ["off", " OFF ", "false", "0"] {
            std::env::set_var(SWITCH, off);
            assert!(!enabled());
        }
        std::env::set_var(SWITCH, "on");
        assert_eq!(enabled(), cfg!(windows));
        std::env::remove_var(SWITCH);
    }

    #[cfg(windows)]
    #[test]
    fn the_helper_takes_the_rules_the_agent_keeps_on_disk_whenever_they_are_written_anew() {
        let root = std::env::temp_dir().join(format!("dlp-agent-clipboard-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let policies = Policies::new();
        let mut kept = Kept::new(&root);
        // No rules were ever kept.
        kept.refresh(&policies);
        assert!(!policies.observes("web"));
        // The agent received rules and wrote them.
        let agent = Policies::new();
        agent.set(vec![json!({"id": "w", "version": 1, "channel": "web", "mode": "block"})]);
        agent.save(&root.join("policy.bin")).unwrap();
        kept.refresh(&policies);
        assert!(policies.observes("web"));
        // An altered file is refused and the rules read before stay in force; it is read again later.
        let saved = std::fs::read(root.join("policy.bin")).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(root.join("policy.bin"), b"not ours").unwrap();
        kept.refresh(&policies);
        assert!(policies.observes("web"));
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(root.join("policy.bin"), &saved).unwrap();
        // The rules were withdrawn.
        agent.set(Vec::new());
        std::thread::sleep(Duration::from_millis(20));
        agent.save(&root.join("policy.bin")).unwrap();
        kept.refresh(&policies);
        assert!(!policies.observes("web"));
        std::fs::remove_file(root.join("policy.bin")).unwrap();
        policies.set(vec![json!({"id": "w", "channel": "web"})]);
        kept.refresh(&policies);
        assert!(!policies.observes("web"), "rules stayed in force after the agent dropped its cache");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
