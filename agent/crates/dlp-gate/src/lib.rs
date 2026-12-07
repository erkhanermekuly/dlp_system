//! The gate of the University DLP agent for the browser extension (ТЗ 2.1, WB-02 … WB-05, MS-01, EM-04).
//!
//! The gate is for files a browser is about to send to a site (web messengers, web mail, cloud storage, AI
//! chats). The browser extension of University DLP holds every file a page receives from a file dialog, a drop
//! or a paste, and asks this gate first: the file comes here over the loopback address, is inspected like a file
//! written to a removable medium, and the policies of the channel «web» decide. A policy in the mode Block
//! refuses the file; the extension then never hands it to the page.
//!
//! A letter sent from web mail comes here too, before it leaves the browser: its subject and text, and the text
//! of a letter it forwards (its pictures and attachments come as files). The same policies decide it by its
//! content.
//!
//! Only the extension is answered: the request must carry the Origin of a browser extension, which a web page
//! cannot forge; an installation that names the extension of the university (`DLP_EXTENSION_IDS`) answers it
//! alone. Nothing is kept: the bytes live in a temporary file for the time of the inspection, a letter only in
//! memory, and what an agent ended in the middle of an inspection left behind is removed when the gate opens.
//!
//! * [`rules`] — whether a file or a letter matches a policy of the channel «web», decided as the server decides;
//! * [`Decider::decide_file`], [`Decider::decide_letter`] — the inspection, the event, the answer; the watch over
//!   the clipboard (`dlp-clip`) asks the same decider about what is about to be pasted into the desktop
//!   application of an AI service, so one rule for «chatgpt.com» covers the site and the application;
//! * [`BrowserGate::run`] — the exchange with the extension;
//! * [`text`] — bounding and cleaning what a browser sends.
//!
//! The exchange is written over the sockets of the standard library, not over an HTTP library: a request is
//! refused by its head alone and its body is never read, never buffered and never waited for, so nothing a page
//! or a program of this computer sends can make the agent allocate or wait beyond the bounds named here.

mod decide;
pub mod rules;
mod server;
pub mod text;

use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dlp_core::approvals::Approvals;
use dlp_core::content::ContentAnalysis;
use dlp_core::policy::Policies;
use dlp_core::Emit;

pub use decide::{new_reference, Answer, ClipboardDecision, Desktop, Held, Letter, Screenshot, Upload, CLIPBOARD_MECHANISM, SCREEN_MECHANISM};

/// The port the extension asks on the loopback address.
pub const DEFAULT_PORT: u16 = 47600;
/// Another port is chosen at installation with this variable (the extension must then ask it too).
pub const PORT_SWITCH: &str = "DLP_BROWSER_PORT";
/// The identifiers of the extensions the gate answers, split by commas («extension.json» of the packed extension
/// names it). Not set: every extension of the browser is answered, as an unpacked pilot copy needs.
pub const EXTENSIONS_SWITCH: &str = "DLP_EXTENSION_IDS";
/// The largest body of a file that is taken; the extension is told to send a megabyte less.
pub const MAX_BODY: u64 = 26 * 1024 * 1024;
/// The longest text of a letter that is read, in characters as the browser counts them; a longer one is read by
/// its beginning. Bounded so the detectors answer at once whatever is written.
pub const MAX_LETTER_TEXT: usize = 100_000;
/// The largest body of a letter.
const MAX_LETTER_BODY: u64 = 12 * 1024 * 1024;
/// The largest body of a page visit.
const MAX_VISIT_BODY: u64 = 16 * 1024;
/// How long after its last request the extension counts as present.
const PRESENCE: Duration = Duration::from_secs(5 * 60);
/// How many files and letters are inspected at the same moment.
const INSPECTIONS: usize = 3;
/// The largest body of a request for approval: the number of the refusal and a few words of the person.
const MAX_APPROVAL_BODY: u64 = 8 * 1024;
/// How long what a rule held can be asked for from the window that told of it, and how many such are remembered.
const HELD_FOR: Duration = Duration::from_secs(15 * 60);
const HELD_MOST: usize = 100;

type Shadow = Box<dyn Fn(&Path, &str, &str, bool) + Send + Sync>;
type Visit = Box<dyn Fn(&str, &str) + Send + Sync>;

/// The port of the gate on this computer: `DLP_BROWSER_PORT`, otherwise 47600.
pub fn configured_port() -> u16 {
    std::env::var(PORT_SWITCH).ok().and_then(|port| port.trim().parse().ok()).unwrap_or(DEFAULT_PORT)
}

/// The extensions the gate answers, by identifier in lower case: what `DLP_EXTENSION_IDS` names; empty: all.
pub fn parse_extensions(setting: &str) -> Vec<String> {
    let mut named: Vec<String> = Vec::new();
    for id in setting.split([',', ';', ' ', '\n']).map(|id| id.trim().to_ascii_lowercase()) {
        let plain = (1..=64).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if plain && !named.contains(&id) {
            named.push(id);
        }
    }
    named
}

/// Removes what an agent ended in the middle of an inspection left in a folder of files being inspected.
fn tidy(folder: &Path) {
    let Ok(entries) = std::fs::read_dir(folder) else { return };
    for entry in entries.flatten() {
        if let Err(error) = dlp_core::fsx::remove(&entry.path()) {
            log::warn!("A file a browser sent before the agent was ended was not removed ({})", error.kind());
        }
    }
}

/// What decides a file or a text by the policies of the channel «web»: the policies, the analysis of content and
/// the way an event is reported. The gate asks it for the browser extension, the watch over the clipboard for the
/// desktop applications of AI services.
#[derive(Clone)]
pub struct Decider {
    pub(crate) policies: Policies,
    pub(crate) emit: Emit,
    pub(crate) content: Arc<dyn ContentAnalysis>,
    /// PL-04: what the security officer approved although a rule holds it.
    pub(crate) approvals: Approvals,
    /// Mass export: a counting of its own (the tests); `None` counts with the one of the agent (`dlp_core::bulk`).
    pub(crate) counting: Option<Arc<Mutex<dlp_core::bulk::Counting>>>,
}

impl Decider {
    pub fn new(policies: Policies, emit: Emit, content: Arc<dyn ContentAnalysis>) -> Decider {
        Decider { policies, emit, content, approvals: Approvals::default(), counting: None }
    }

    /// Decides with these approvals of the officer; without them nothing a rule holds passes.
    pub fn with_approvals(mut self, approvals: Approvals) -> Decider {
        self.approvals = approvals;
        self
    }

    /// Counts mass export with a counting of its own instead of the one of the agent.
    pub fn with_counting(mut self, counting: Arc<Mutex<dlp_core::bulk::Counting>>) -> Decider {
        self.counting = Some(counting);
        self
    }

    /// The rule of mass export in force.
    pub(crate) fn bulk_limit(&self) -> dlp_core::bulk::Limit {
        match &self.counting {
            Some(counting) => counting.lock().unwrap_or_else(|e| e.into_inner()).limit().clone(),
            None => dlp_core::bulk::current(),
        }
    }

    /// Counts a file sent from the browser by the person at the computer.
    pub(crate) fn bulk_count(&self, sent: dlp_core::bulk::Sent) -> dlp_core::bulk::Verdict {
        let user = dlp_core::session::interactive_user();
        match &self.counting {
            Some(counting) => counting.lock().unwrap_or_else(|e| e.into_inner()).count("web", &user, sent, Instant::now()),
            None => dlp_core::bulk::count("web", &user, sent),
        }
    }

    /// Whether any policy of the channel «web» is in force, or mass export counts the files sent from the browser:
    /// without either nothing is read and nothing is decided.
    pub fn watching(&self) -> bool {
        self.policies.observes("web") || self.bulk_limit().watches("web")
    }

    /// The policies as of now: the same set while nothing changed, so a caller can tell whether an answer it
    /// keeps was given under the rules in force.
    pub fn rules(&self) -> Arc<Vec<serde_json::Value>> {
        self.policies.get()
    }
}

pub struct BrowserGate {
    listener: TcpListener,
    port: u16,
    root: PathBuf,
    decider: Decider,
    slots: server::Slots,
    last_seen: Mutex<Option<Instant>>,
    /// PL-04: what rules held a moment ago, by the number of the refusal the person was shown: the request the person
    /// makes from that window names the number, and nothing but what the gate itself held can be asked for.
    held: Mutex<Vec<(String, Instant, Held)>>,
    /// The extensions answered, by identifier; empty: every extension.
    extensions: Vec<String>,
    shadow: Option<Shadow>,
    visit: Option<Visit>,
    active: Option<Visit>,
}

impl BrowserGate {
    /// Opens the gate on the loopback address. `port` 0 takes any free port (tests); `data_root` is where the
    /// agent keeps its data — files being inspected live in its folder «browser». An error means the port is
    /// taken: files sent through browsers are then not inspected, and the caller reports it
    /// («agent.capability_error», channel «web», reason «browser_gate_port_busy»).
    pub fn bind(port: u16, data_root: &Path, policies: Policies, emit: Emit, content: Arc<dyn ContentAnalysis>) -> io::Result<BrowserGate> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        let port = listener.local_addr()?.port();
        // An agent ended in the middle of an inspection (killed, the power gone) never removed the file it kept:
        // nothing a browser sent may stay on the disk. The port is this gate's now, so no other gate reads there.
        tidy(&data_root.join("browser"));
        Ok(BrowserGate {
            listener,
            port,
            root: data_root.to_path_buf(),
            // The approvals an earlier exchange with the server kept are in force at once, before the first answer.
            decider: Decider::new(policies, emit, content).with_approvals(Approvals::load(data_root)),
            slots: server::Slots::new(INSPECTIONS),
            last_seen: Mutex::new(None),
            held: Mutex::new(Vec::new()),
            extensions: parse_extensions(&std::env::var(EXTENSIONS_SWITCH).unwrap_or_default()),
            shadow: None,
            visit: None,
            active: None,
        })
    }

    /// The port the gate listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Answers only the extensions named here (see [`parse_extensions`]); an empty list answers every extension.
    pub fn answer_only(&mut self, extensions: Vec<String>) {
        self.extensions = extensions;
    }

    /// Special control (WT-04): called with a copy of every file on its way to a site — the kept file, its name,
    /// the site, and whether only the beginning of the file came. The file is removed when the call returns.
    pub fn on_shadow(&mut self, shadow: impl Fn(&Path, &str, &str, bool) + Send + Sync + 'static) {
        self.shadow = Some(Box::new(shadow));
    }

    /// Special control (WT-04): called with a page the person opened — its address without the query, its title.
    pub fn on_visit(&mut self, visit: impl Fn(&str, &str) + Send + Sync + 'static) {
        self.visit = Some(Box::new(visit));
    }

    /// Special control (WT-06): called with the page that came to the front of a browser — a tab or a window was
    /// switched to.
    pub fn on_active(&mut self, active: impl Fn(&str, &str) + Send + Sync + 'static) {
        self.active = Some(Box::new(active));
    }

    /// PL-04: puts the approvals of an answer of the server about the policies in force and keeps them for a start
    /// without the server.
    pub fn approve(&self, answer: &serde_json::Value) -> io::Result<()> {
        self.decider.approvals.replace(answer, &self.root)
    }

    /// Remembers what an answer held, so that the person can ask for it by the number of the refusal.
    pub(crate) fn remember(&self, answer: &Answer) {
        let Some(held) = &answer.held else { return };
        let mut kept = self.held.lock().unwrap_or_else(|e| e.into_inner());
        kept.retain(|(_, since, _)| since.elapsed() < HELD_FOR);
        if kept.len() >= HELD_MOST {
            kept.remove(0);
        }
        kept.push((answer.reference.clone(), Instant::now(), held.clone()));
    }

    /// The request of the person for what was held under a number: reported as the event «web.approval_requested»,
    /// which names the content by its hash, where it was going, the rules that hold it and the words of the person.
    /// False: nothing is held under that number (never held here, asked for already, too long ago).
    pub fn request_approval(&self, reference: &str, justification: &str) -> bool {
        let held = {
            let mut kept = self.held.lock().unwrap_or_else(|e| e.into_inner());
            kept.retain(|(_, since, _)| since.elapsed() < HELD_FOR);
            let Some(at) = kept.iter().position(|(number, _, _)| number == reference) else { return false };
            kept.remove(at).2
        };
        (self.decider.emit)(
            "web.approval_requested",
            serde_json::json!({
                "kind": held.kind, "name": held.name, "domain": held.site, "how": held.how, "sha256": held.sha256, "size": held.size,
                "reference": reference, "justification": text::clean(justification, 1000),
                "inspection_status": "inspected", "classifications": held.classifications, "local_rule_matches": held.local,
                "enforcement_status": "approval_pending", "enforcement_mechanism": "browser.extension", "blocked_by": held.held_by,
            }),
            Some(2),
        );
        true
    }

    /// The extension of a browser on this computer talked to the gate within the last minutes.
    pub fn extension_present(&self) -> bool {
        self.last_seen.lock().unwrap_or_else(|e| e.into_inner()).is_some_and(|seen| seen.elapsed() < PRESENCE)
    }
}

#[cfg(test)]
mod tests;
