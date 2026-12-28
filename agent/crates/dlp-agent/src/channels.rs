//! The channels «files» and «removable media»: what the policies ask for, carried out through the interception
//! interface (AR-03). Nothing here knows how a medium is ejected or a file is taken away; it decides what is
//! refused and reports what really happened (US-01 … US-05, FL-01, FL-02, PL-04).
//!
//! The decisions are those of the worker of the C# agent (`agent-windows/Program.cs`): a volume that is not allowed
//! on this computer is taken away and the person may ask the officer for access; a file written to an allowed
//! volume is reported, copied for an order of special control, taken into quarantine when a rule forbids it —
//! at once when the rule needs no content, after the content was read otherwise.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use dlp_core::bulk::{self, Destination, Sent, Verdict};
use dlp_core::content::{ContentAnalysis, Counts, Inspection};
use dlp_core::intercept::{FileChange, Interception, Returned, VolumeWatch};
use dlp_core::policy::{self, Policies};
use dlp_core::session::Who;
use dlp_core::stop::StopToken;
use dlp_core::{clock, json, notice, texts, Emit};
use dlp_media::cloud::{self, CloudFolder};
use dlp_media::debounce::ChangeDebouncer;
use dlp_media::{block, media_lock, rules, scanner};
use serde_json::{json, Map, Value};
use time::OffsetDateTime;

use crate::{downloads, fileetw, ransomware};
use crate::files::{self, FileEvent};
use crate::volumes::Volumes;

const NOTICE_TITLE: &str = "University DLP";

/// How many changes of one volume are acted upon in one look. The rest waits, first in line at the next look: a burst
/// on one medium holds up neither the others nor itself for long, and nothing found is left out.
const CHANGES_PER_LOOK: usize = 500;
/// A volume with more changes than this waiting is told once, until they are all acted upon: what was written last
/// is acted upon only after a while.
const BACKLOG_TOLD: usize = 5_000;
/// How many files the queue of the content check holds.
const INSPECTION_QUEUE: usize = 200;
/// How many files of removable media may wait for room in that queue. A file beyond that would be read too late to
/// keep it off the medium: it is decided at once as content not inspected (CI-09).
const WAITING_LIMIT: usize = 1_000;
/// Why a file of a medium that was decided without being read was not inspected: a reason the rules on «content not
/// inspected» can name (`server/internal/core/rules.go`, UnreadReasons).
const UNREAD_IN_TIME: &str = "time_limit";
/// Files that found the queue of the content check full are told once the burst is over, and every five minutes
/// while it lasts.
const OVERFLOW_TOLD_EVERY: Duration = Duration::from_secs(300);
/// How long a folder of the installation that is not there, or whose watch failed, is waited for before it is
/// looked for again.
const FOLDER_RETRY: Duration = Duration::from_secs(30);

/// How the server met the last exchange, for what the person is told about a request to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Server {
    Answers,
    /// No answer: what is queued goes out once it is back.
    Silent,
    /// The registration was revoked or the agent switched off in the console: no request is taken from this computer.
    Refuses,
}

/// How a medium was taken away, for what the person is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Taken {
    Ejected,
    /// Not ejected (it failed), or never installed by Windows (the device installation restrictions).
    NotEjected,
}

/// How often the device installation restrictions are brought in line with the rules and the media Windows knows.
#[cfg(windows)]
const INSTALL_POLICY_EVERY: Duration = Duration::from_secs(5);

#[cfg(windows)]
pub(crate) fn apply_install_policy(plan: &dlp_media::install_policy::Plan, root: &Path, emit: &Emit) -> &'static str {
    use dlp_media::install_policy as install;
    // The watch of the restrictions and the removal of the agent may both be at it: one after the other.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let (state, reason) = match install::apply(plan, root) {
        Ok(state) => (state, state.to_string()),
        Err(error) => ("failed", error.kind().to_string()),
    };
    if matches!(state, "failed" | "conflict" | "restore_required") {
        let operation = if plan.deny { "apply" } else { "rollback" };
        log::warn!("Device installation policy {operation}: {state} ({reason})");
        emit(
            "agent.enforcement_failed",
            json!({"channel": "usb", "mechanism": install::MECHANISM, "state": state, "reason": reason, "operation": operation}),
            None,
        );
    }
    state
}

/// How the mechanism that takes a file out of a folder of cloud storage is named in events (`CloudMechanism` on the
/// server): the quarantine of the agent, as on a removable medium.
const CLOUD_MECHANISM: &str = "agent.cloud.quarantine";
/// How long a file the agent put back at the officer's decision is known as such to the watches.
const GIVEN_BACK_FOR: Duration = Duration::from_secs(60);
/// How often the folders of cloud storage of the person at the computer are looked for.
const CLOUD_LOOK: Duration = Duration::from_secs(30);

/// How long a reported file operation waits for the event of the kernel that names its process (FL-02): they come in
/// batches, about a second apart when the computer is idle.
const ATTRIBUTION_WAIT: Duration = Duration::from_millis(1500);

/// Takes a copy of a file that leaves by a controlled channel: path, channel, name, destination, whether it was cut.
pub type Shadow = dyn Fn(&Path, &str, &str, &str, bool) + Send + Sync;

/// What the channels tell the recording of special control (7.18): a moment worth an extra frame, a file that
/// leaves by a controlled channel. Without an order in force both do nothing.
#[derive(Clone)]
pub struct Hooks {
    /// «policy»: a rule matched; «media»: a medium was connected or taken away; «print»: a document was printed.
    pub frame: Arc<dyn Fn(&str) + Send + Sync>,
    /// A copy of a file: its path, the channel («usb», «web»), its name, where it goes, whether it was cut.
    pub shadow: Arc<Shadow>,
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

fn volume_key(volume: &str) -> String {
    format!("{}\\", volume.trim_end_matches('\\'))
}

/// «E:\» → «E:»: how a volume is named in the events about volumes.
fn volume_name(key: &str) -> &str {
    key.trim_end_matches('\\')
}

/// A folder as paths are compared with it: in lower case, without the separator at its end.
fn folder_key(folder: &Path) -> String {
    folder.to_string_lossy().trim_end_matches(['\\', '/']).to_lowercase()
}

/// Whether a path (in lower case) is the folder itself or lies inside it.
fn inside(path: &str, folder: &str) -> bool {
    path == folder || (path.starts_with(folder) && path[folder.len()..].starts_with(['\\', '/']))
}

fn content_rule(policy: &Value) -> bool {
    json::text(policy, "channel") == "file" && json::flag(policy, "inspect_content")
}

/// Files that found the queue of the content check full: those of media that wait for room in it, and the burst not
/// told yet.
#[derive(Default)]
struct Overflow {
    /// Files of removable media waiting for room in the queue, in the order they came.
    waiting: VecDeque<(String, PathBuf)>,
    /// When the burst not told yet began.
    since: Option<Instant>,
    /// Files of media that waited for their turn.
    delayed: usize,
    /// Files that were not read: of the folders, or of media beyond the limit of those that may wait.
    uninspected: usize,
    /// A few of their paths, for the officer.
    paths: Vec<String>,
}

impl Overflow {
    fn count(&mut self, path: &str, delayed: bool) {
        self.since.get_or_insert_with(Instant::now);
        if delayed {
            self.delayed += 1;
        } else {
            self.uninspected += 1;
        }
        if self.paths.len() < 5 {
            self.paths.push(path.to_string());
        }
    }

    /// The burst as the event tells it, a new one begun; `None` when nothing found the queue full.
    fn take(&mut self) -> Option<Value> {
        self.since.take()?;
        let (delayed, uninspected) = (std::mem::take(&mut self.delayed), std::mem::take(&mut self.uninspected));
        Some(json!({"reason": "inspection_queue_full", "files": delayed + uninspected, "delayed": delayed, "uninspected": uninspected, "paths": std::mem::take(&mut self.paths)}))
    }

    /// The burst when it has lasted long enough to be told before its end.
    fn due(&mut self) -> Option<Value> {
        if self.since.is_some_and(|since| since.elapsed() >= OVERFLOW_TOLD_EVERY) {
            self.take()
        } else {
            None
        }
    }
}

pub struct Channels {
    root: PathBuf,
    policies: Policies,
    emit: Emit,
    analysis: Arc<dyn ContentAnalysis>,
    interception: Interception,
    /// The person at the computer when a file is taken off a medium.
    who: Who,
    hooks: Hooks,
    debouncer: ChangeDebouncer,
    approved_roots: Vec<PathBuf>,
    /// What is known of each attached removable volume, by its root («E:\»).
    devices: RwLock<BTreeMap<String, Map<String, Value>>>,
    /// The watch of each volume: files written since the last look.
    watches: Mutex<BTreeMap<String, Box<dyn VolumeWatch>>>,
    /// The changes of each volume found and not acted upon yet, in the order they were found.
    backlog: Mutex<BTreeMap<String, VecDeque<FileChange>>>,
    /// Volumes whose long backlog was told.
    backlog_reported: Mutex<BTreeSet<String>>,
    /// [`CHANGES_PER_LOOK`] and [`BACKLOG_TOLD`]; smaller in the tests.
    changes_per_look: usize,
    backlog_told: usize,
    inspections: SyncSender<(String, PathBuf)>,
    overflow: Mutex<Overflow>,
    /// [`WAITING_LIMIT`]; smaller in the tests.
    waiting_limit: usize,
    /// When the person was last asked about a medium, by its serial number.
    asked: Mutex<HashMap<String, OffsetDateTime>>,
    /// Media a request for access was sent for.
    requested: Mutex<BTreeSet<String>>,
    /// Volumes being taken away right now.
    busy: Mutex<BTreeSet<String>>,
    /// A laboratory folder cannot be ejected: taken away, it is simply not watched until it is allowed again.
    taken_lab: Mutex<BTreeMap<String, Map<String, Value>>>,
    /// How the server met the last exchange.
    server: Mutex<Server>,
    /// Tests: ask for access without a dialog.
    ask_nobody: bool,
    /// The watches of folders of the installation running now.
    folders_watched: AtomicUsize,
    download_folders_watched: AtomicUsize,
    limit_reported: Mutex<BTreeSet<String>>,
    /// Files the agent itself put back on a medium at the officer's decision, by path in lower case, with the hash of
    /// what was put there and when: the watch of the volume must not take them for written by the person.
    given_back: Mutex<HashMap<String, (String, Instant)>>,
    /// The folders the clients of cloud storage synchronise, as found for the person at the computer now; empty
    /// while no rule about cloud folders is in force.
    cloud: RwLock<Vec<CloudFolder>>,
    /// The cloud folders that got a watch of their own (in lower case): they lie in no folder chosen at installation
    /// and are watched for the rules on cloud folders only.
    cloud_watches: RwLock<Vec<String>>,
    /// FL-02: the processes behind file operations, from the events of the kernel; unset without them.
    attribution: OnceLock<Arc<fileetw::Attribution>>,
    ransomware: OnceLock<SyncSender<ransomware::Observation>>,
    ransomware_folders_watched: AtomicUsize,
    /// Mass export: a counting of its own (the tests); `None` counts with the one of the agent (`dlp_core::bulk`).
    counting: Option<Mutex<bulk::Counting>>,
}

impl Channels {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        root: &Path,
        policies: Policies,
        emit: Emit,
        analysis: Arc<dyn ContentAnalysis>,
        interception: Interception,
        who: Who,
        hooks: Hooks,
        approved_roots: Vec<PathBuf>,
    ) -> (Arc<Channels>, Receiver<(String, PathBuf)>) {
        let (inspections, queue) = std::sync::mpsc::sync_channel(INSPECTION_QUEUE);
        let channels = Channels {
            root: root.to_path_buf(),
            policies,
            emit,
            analysis,
            interception,
            who,
            hooks,
            debouncer: ChangeDebouncer::default(),
            approved_roots,
            devices: RwLock::new(BTreeMap::new()),
            watches: Mutex::new(BTreeMap::new()),
            backlog: Mutex::new(BTreeMap::new()),
            backlog_reported: Mutex::new(BTreeSet::new()),
            changes_per_look: CHANGES_PER_LOOK,
            backlog_told: BACKLOG_TOLD,
            inspections,
            overflow: Mutex::new(Overflow::default()),
            waiting_limit: WAITING_LIMIT,
            asked: Mutex::new(HashMap::new()),
            requested: Mutex::new(BTreeSet::new()),
            busy: Mutex::new(BTreeSet::new()),
            taken_lab: Mutex::new(BTreeMap::new()),
            server: Mutex::new(Server::Answers),
            ask_nobody: std::env::var("DLP_MEDIA_REQUEST").is_ok_and(|value| value == "auto"),
            folders_watched: AtomicUsize::new(0),
            download_folders_watched: AtomicUsize::new(0),
            limit_reported: Mutex::new(BTreeSet::new()),
            given_back: Mutex::new(HashMap::new()),
            cloud: RwLock::new(Vec::new()),
            cloud_watches: RwLock::new(Vec::new()),
            attribution: OnceLock::new(),
            ransomware: OnceLock::new(),
            ransomware_folders_watched: AtomicUsize::new(0),
            counting: None,
        };
        (Arc::new(channels), queue)
    }

    fn session_user(&self) -> String {
        (self.who)()
    }

    /// The rule of mass export in force.
    fn bulk_limit(&self) -> bulk::Limit {
        match &self.counting {
            Some(counting) => counting.lock().unwrap_or_else(|e| e.into_inner()).limit().clone(),
            None => bulk::current(),
        }
    }

    /// Counts a file the person at the computer sends by a channel.
    fn bulk_count(&self, channel: &str, sent: Sent) -> Verdict {
        let user = self.session_user();
        match &self.counting {
            Some(counting) => counting.lock().unwrap_or_else(|e| e.into_inner()).count(channel, &user, sent, Instant::now()),
            None => bulk::count(channel, &user, sent),
        }
    }

    /// Housekeeping of every exchange: bursts of changes older than a minute are forgotten.
    pub fn tidy(&self) {
        self.debouncer.forget(60_000, clock::ticks());
    }

    // ---- what the agent tells the server it can do ----

    /// FL-02: file operations name their process from here on.
    pub fn attribute_with(&self, attribution: Arc<fileetw::Attribution>) {
        let _ = self.attribution.set(attribution);
    }

    /// Whether file operations name their process (the events of the kernel arrive).
    pub fn names_processes(&self) -> bool {
        self.attribution.get().is_some_and(|attribution| attribution.active())
    }

    pub fn observe_ransomware_with(&self, sender: SyncSender<ransomware::Observation>) {
        let _ = self.ransomware.set(sender);
    }

    pub fn ransomware_ready(&self) -> bool {
        self.ransomware.get().is_some() && self.ransomware_folders_watched.load(Ordering::SeqCst) > 0 && self.names_processes()
    }

    /// The process behind a change of a file, written into the details of its event.
    fn add_process(&self, details: &mut Value, path: &Path, change: fileetw::Change) {
        let Some(attribution) = self.attribution.get() else { return };
        if !attribution.active() {
            return;
        }
        if let (Some((actor, basis)), Some(fields)) = (attribution.wait_for(path, change, ATTRIBUTION_WAIT), details.as_object_mut()) {
            fileetw::describe(fields, &actor, basis);
        }
    }

    /// Whether a folder of the installation is watched now: not while every one of them is missing or lost.
    pub fn watches_folders(&self) -> bool {
        self.folders_watched.load(Ordering::SeqCst) > 0
    }

    pub fn watches_downloads(&self) -> bool {
        self.download_folders_watched.load(Ordering::SeqCst) > 0
    }

    #[cfg(test)]
    fn has_volumes(&self) -> bool {
        !self.devices.read().unwrap_or_else(|e| e.into_inner()).is_empty()
    }

    #[cfg(test)]
    fn has_taken_lab(&self) -> bool {
        !self.taken_lab.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
    }

    /// Tells how the server met the last exchange.
    pub fn server_is(&self, server: Server) {
        *self.server.lock().unwrap_or_else(|e| e.into_inner()) = server;
    }

    /// While a person waits for the officer's answer about a medium, the server is asked more often.
    pub fn waits_for_access(&self) -> bool {
        !self.requested.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
    }

    // ---- removable volumes ----

    /// Starts to follow a volume and remembers what is known of its medium.
    pub fn track_volume(&self, volume: &str, device: Map<String, Value>) {
        let key = volume_key(volume);
        let mut watch = self.interception.writes.watch(&key);
        // What is on the medium now was there before: only what is written from here on is reported.
        let _ = watch.changes();
        self.watches.lock().unwrap_or_else(|e| e.into_inner()).insert(key.clone(), watch);
        self.devices.write().unwrap_or_else(|e| e.into_inner()).insert(key, device);
    }

    fn untrack_volume(&self, key: &str) -> bool {
        self.watches.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
        let device = self.devices.write().unwrap_or_else(|e| e.into_inner()).remove(key);
        let left = self.backlog.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
        self.backlog_reported.lock().unwrap_or_else(|e| e.into_inner()).remove(&key.to_lowercase());
        if let (Some(device), Some(left)) = (&device, left) {
            self.report_left_behind(left, device);
        }
        device.is_some()
    }

    /// The medium a file lies on, when it lies on a followed volume.
    fn volume_of(&self, path: &str) -> Option<Map<String, Value>> {
        let lowered = path.to_lowercase();
        let devices = self.devices.read().unwrap_or_else(|e| e.into_inner());
        devices.iter().find(|(root, _)| lowered.starts_with(&root.to_lowercase())).map(|(_, device)| device.clone())
    }

    fn removable_roots(&self) -> Vec<PathBuf> {
        self.devices.read().unwrap_or_else(|e| e.into_inner()).keys().map(PathBuf::from).collect()
    }

    /// Laboratory only: listed folders stand in for removable volumes so the pipeline can be exercised without
    /// hardware («C:\lab\stick=SERIAL;C:\lab\unknown»). Never used by the installed service; every event from
    /// such a folder carries `lab_volume: true`.
    pub fn track_lab_volumes(&self, setting: &str) {
        for entry in setting.split(';').filter(|entry| !entry.trim().is_empty()) {
            let (folder, serial) = entry.split_once('=').unwrap_or((entry, ""));
            let Ok(folder) = std::path::absolute(folder.trim()) else { continue };
            if !folder.is_dir() {
                continue;
            }
            let mut device = object(json!({"path": folder.to_string_lossy(), "device_type": "removable_storage", "transport": "lab", "lab_volume": true}));
            if !serial.is_empty() {
                device.insert("serial".into(), serial.into());
            }
            self.track_volume(&folder.to_string_lossy(), device);
        }
    }

    /// The volumes attached when the agent starts are followed without a word; later arrivals are reported.
    pub fn track_attached(&self) -> Volumes {
        let present: BTreeSet<String> = dlp_media::volumes::removable().into_iter().collect();
        for volume in &present {
            self.track_volume(volume, self.interception.storage.describe(volume));
        }
        Volumes::starting_with(present)
    }

    /// Looks at the drives of the system every second: a medium that came is described, followed and reported; a
    /// medium that is not allowed here is taken away at once.
    pub fn run_volume_watch(self: &Arc<Self>, mut volumes: Volumes, stop: &StopToken) {
        while !stop.wait(Duration::from_secs(1)) {
            let change = volumes.look(dlp_media::volumes::removable().into_iter().collect());
            for volume in change.removed {
                if self.untrack_volume(&volume_key(&volume)) && self.policies.observes("usb") {
                    (self.emit)("usb.volume_removed", json!({"path": volume_name(&volume), "enforcement_status": "audit", "transport": "unknown"}), None);
                }
            }
            for volume in change.arrived {
                let device = self.interception.storage.describe(&volume);
                // Files written to the volume are watched whether or not a USB rule is assigned; a file rule decides.
                self.track_volume(&volume, device.clone());
                // Under special control the connection is a moment to record even when no USB rule reports it.
                (self.hooks.frame)("media");
                // A removable volume is an observation; transport, serial and trust are not inferred.
                if self.policies.observes("usb") {
                    (self.emit)("usb.volume_connected", Value::Object(device), None);
                }
                self.enforce_media();
            }
        }
    }

    // ---- media closed by default ----

    fn take_away(&self, volume: &str, device: &Map<String, Value>) {
        let lab = device.get("transport").and_then(Value::as_str) == Some("lab");
        let failure = if lab { String::new() } else { self.interception.storage.eject(device).err().unwrap_or_default() };
        let mut details = object(json!({
            "path": volume,
            "device_type": "removable_storage",
            "enforcement_status": if failure.is_empty() { "ejected" } else { "failed" },
            "enforcement_mechanism": media_lock::MECHANISM,
        }));
        dlp_media::add_medium(&mut details, device);
        if failure.is_empty() {
            self.untrack_volume(volume);
            if lab {
                self.taken_lab.lock().unwrap_or_else(|e| e.into_inner()).insert(volume.to_string(), device.clone());
            }
        } else {
            details.insert("enforcement_reason".into(), failure.clone().into());
        }
        (self.emit)("usb.media_blocked", Value::Object(details), Some(2));
        (self.hooks.frame)("media");
        self.offer_access(volume, device, if failure.is_empty() { Taken::Ejected } else { Taken::NotEjected });
    }

    /// Asks the person whether to request access to a medium that was taken away (at most every five minutes for one
    /// medium) and sends the request.
    fn offer_access(&self, volume: &str, device: &Map<String, Value>, taken: Taken) {
        let serial = dlp_media::serial(device).to_string();
        let model = device.get("model").and_then(Value::as_str).unwrap_or("").to_string();
        let now = clock::now();
        {
            let mut asked = self.asked.lock().unwrap_or_else(|e| e.into_inner());
            if asked.get(&serial).is_some_and(|last| now - *last < time::Duration::minutes(5)) {
                return;
            }
            asked.insert(serial.clone(), now);
        }
        let what = if model.is_empty() { String::new() } else { format!("«{model}»") };
        if serial.is_empty() {
            if !self.ask_nobody {
                notice::tell(
                    NOTICE_TITLE,
                    &texts::say(
                        "Съёмный носитель {0} заблокирован политикой защиты данных. У носителя нет серийного номера, поэтому доступ к нему открыть нельзя. Обратитесь в службу информационной безопасности.",
                        &[&what],
                    ),
                    60,
                );
            }
            return;
        }
        let server = *self.server.lock().unwrap_or_else(|e| e.into_inner());
        if server == Server::Refuses {
            // A request would reach nobody: no answer is promised.
            if !self.ask_nobody {
                notice::tell(
                    NOTICE_TITLE,
                    &texts::say(
                        "Съёмный носитель {0} заблокирован политикой защиты данных. Запросить доступ отсюда нельзя: сервер DLP больше не принимает этот компьютер. Обратитесь в службу информационной безопасности.",
                        &[&what],
                    ),
                    60,
                );
            }
            return;
        }
        let wants = if self.ask_nobody {
            Some(true)
        } else {
            let question = texts::say("Съёмный носитель {0} заблокирован политикой защиты данных", &[&what])
                + &(if taken == Taken::Ejected { texts::say(" и извлечён.", &[]) } else { ".".to_string() })
                + &texts::say("\n\nЗапросить у службы информационной безопасности доступ к этому носителю на этом компьютере?", &[]);
            notice::ask(&texts::say("University DLP: носитель заблокирован", &[]), &question, 120)
        };
        if wants != Some(true) {
            return;
        }
        let mut request = object(json!({"path": volume, "device_type": "removable_storage", "enforcement_status": "audit"}));
        dlp_media::add_medium(&mut request, device);
        (self.emit)("usb.access_requested", Value::Object(request), Some(2));
        self.requested.lock().unwrap_or_else(|e| e.into_inner()).insert(serial);
        if !self.ask_nobody {
            let sent = if server == Server::Silent {
                "Запрос сохранён: сейчас нет связи с сервером DLP, он уйдёт в службу информационной безопасности, когда связь появится. Когда доступ откроют, придёт сообщение — тогда вставьте носитель заново."
            } else {
                "Запрос отправлен в службу информационной безопасности. Когда доступ откроют, придёт сообщение — тогда вставьте носитель заново."
            };
            notice::tell(NOTICE_TITLE, &texts::say(sent, &[]), 60);
        }
    }

    /// US-02: keeps the device installation restrictions of Windows in line with the rules and the USB storage
    /// devices Windows knows (only with the switch chosen at installation). A medium Windows does not install has no
    /// volume to eject: it is told here and the person may request access. The installation of a medium that is not
    /// allowed and not attached is forgotten, so that Windows asks the restrictions when it is plugged in again.
    #[cfg(windows)]
    pub fn run_install_policy(self: &Arc<Self>, stop: &StopToken) {
        use dlp_media::install_policy as install;
        let mut last: Option<install::Plan> = None;
        let mut state = "";
        let mut forgotten: BTreeSet<String> = BTreeSet::new();
        let mut told: HashMap<String, OffsetDateTime> = HashMap::new();
        loop {
            let Some(policies) = self.policies.snapshot() else {
                // A missing or unreadable cache is not authorization to remove an existing restriction.
                if stop.wait(INSTALL_POLICY_EVERY) {
                    return;
                }
                continue;
            };
            let instances = install::instances();
            let plan = install::plan(&policies, &instances, clock::now());
            if last.as_ref() != Some(&plan) {
                let before = last.as_ref().map(|plan| plan.allow.clone()).unwrap_or_default();
                state = apply_install_policy(&plan, &self.root, &self.emit);
                // A medium allowed while it is plugged in is installed now, without being plugged in again.
                if state == "configured_pending_test" && instances.iter().any(|instance| instance.present && plan.allow.contains(&instance.id) && !before.contains(&instance.id)) {
                    install::rescan();
                }
                last = Some(plan.clone());
            }
            if plan.deny && state == "configured_pending_test" {
                let now = clock::now();
                for instance in instances.iter().filter(|instance| !plan.allow.contains(&instance.id)) {
                    if !instance.present {
                        if forgotten.insert(instance.id.clone()) {
                            install::remove_device(&instance.id);
                        }
                        continue;
                    }
                    // A medium Windows installed before has a volume and is ejected by the watch of the volumes.
                    if self.has_volume_of(&instance.id) || told.get(&instance.id).is_some_and(|at| now - *at < time::Duration::minutes(5)) {
                        continue;
                    }
                    told.insert(instance.id.clone(), now);
                    forgotten.remove(&instance.id);
                    let device = object(json!({
                        "device_type": "removable_storage", "transport": "usb", "serial": install::serial_of(&instance.id),
                        "model": install::model_of(&instance.id), "pnp_device_id": instance.id,
                    }));
                    let mut details = object(json!({"path": "", "device_type": "removable_storage", "enforcement_status": "blocked", "enforcement_mechanism": install::MECHANISM}));
                    dlp_media::add_medium(&mut details, &device);
                    (self.emit)("usb.media_blocked", Value::Object(details), Some(2));
                    (self.hooks.frame)("media");
                    self.offer_access("", &device, Taken::NotEjected);
                }
            }
            if stop.wait(INSTALL_POLICY_EVERY) {
                return;
            }
        }
    }

    /// Whether a followed volume lies on the device of this instance identifier.
    #[cfg(windows)]
    fn has_volume_of(&self, instance: &str) -> bool {
        self.devices
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|device| device.get("pnp_device_id").and_then(Value::as_str).is_some_and(|id| id.eq_ignore_ascii_case(instance)))
    }

    /// Brings the attached media in line with the rules: called when a medium comes, when the policies change and
    /// every few seconds (access is given for minutes; the moment it runs out is watched here).
    pub fn enforce_media(self: &Arc<Self>) {
        let now = clock::now();
        let policies = self.policies.get();
        // A laboratory folder that is allowed again (or no rule closes media any more) is watched again.
        let allowed_again: Vec<(String, Map<String, Value>)> = {
            let mut taken = self.taken_lab.lock().unwrap_or_else(|e| e.into_inner());
            let back: Vec<String> =
                taken.iter().filter(|(volume, device)| !media_lock::refused(&policies, dlp_media::serial(device), volume, now)).map(|(volume, _)| volume.clone()).collect();
            back.into_iter().filter_map(|volume| taken.remove(&volume).map(|device| (volume, device))).collect()
        };
        for (volume, device) in allowed_again {
            self.track_volume(&volume, device);
        }
        // Access was opened for a medium the person asked about: tell them, with the time it stays open.
        let waiting: Vec<String> = self.requested.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect();
        for serial in waiting {
            let Some(until) = policies.iter().filter(|policy| media_lock::denies(policy)).find_map(|policy| media_lock::allowed_until(policy, &serial, now)) else {
                continue;
            };
            if !self.requested.lock().unwrap_or_else(|e| e.into_inner()).remove(&serial) {
                continue;
            }
            self.asked.lock().unwrap_or_else(|e| e.into_inner()).remove(&serial);
            if !self.ask_nobody {
                notice::tell(
                    NOTICE_TITLE,
                    &texts::say(
                        "Доступ к съёмному носителю открыт до {0}. Вставьте носитель заново. Файлы, которые на него записывают, по-прежнему проверяются.",
                        &[&local_day_and_minute(until)],
                    ),
                    60,
                );
            }
        }
        let attached: Vec<(String, Map<String, Value>)> =
            self.devices.read().unwrap_or_else(|e| e.into_inner()).iter().map(|(volume, device)| (volume.clone(), device.clone())).collect();
        for (volume, device) in attached {
            if !media_lock::refused(&policies, dlp_media::serial(&device), &volume, now) {
                continue;
            }
            if !self.busy.lock().unwrap_or_else(|e| e.into_inner()).insert(volume.clone()) {
                continue;
            }
            // Taking a medium away may wait for the person's answer: it never holds up the others.
            let channels = self.clone();
            std::thread::spawn(move || {
                channels.take_away(&volume, &device);
                channels.busy.lock().unwrap_or_else(|e| e.into_inner()).remove(&volume);
            });
        }
    }

    pub fn run_media_clock(self: &Arc<Self>, stop: &StopToken) {
        while !stop.wait(Duration::from_secs(5)) {
            self.enforce_media();
        }
    }

    // ---- files a rule does not allow on a medium ----

    /// Takes a file off the medium, or out of a folder of cloud storage; the event says what really happened to it
    /// («quarantined», or «failed» with the reason).
    fn block(&self, details: &mut Map<String, Value>, path: &Path, matched: &[Value]) {
        let names: Vec<&str> = matched.iter().map(|policy| json::text(policy, "name")).collect();
        if self.take_off(details, path, &names, Value::Array(matched.iter().map(policy::reference).collect())) {
            // The person is told at once where the file went (shown only where notices were switched on).
            let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
            let told = if details.get("cloud_sync").and_then(Value::as_bool) == Some(true) {
                "Файл «{0}» убран из папки облачного диска по политике «{1}» и сохранён в карантине на этом компьютере. Обратитесь в службу информационной безопасности."
            } else {
                "Файл «{0}» убран со съёмного носителя по политике «{1}» и сохранён в карантине на этом компьютере. Обратитесь в службу информационной безопасности."
            };
            notice::show(NOTICE_TITLE, &texts::say(told, &[&name, names.first().copied().unwrap_or("")]), 30);
            (self.hooks.frame)("policy");
        }
    }

    /// Moves a file into quarantine for the rules named; the details say what really happened. True when it is there.
    fn take_off(&self, details: &mut Map<String, Value>, path: &Path, names: &[&str], blocked_by: Value) -> bool {
        let in_cloud = details.get("cloud_sync").and_then(Value::as_bool) == Some(true);
        let mut about = json!({"policies": names, "user": self.session_user(), "serial": details.get("serial").cloned().unwrap_or(Value::Null)});
        if let Some(provider) = details.get("cloud_provider").filter(|_| in_cloud) {
            about["cloud_provider"] = provider.clone();
        }
        let taken = self.interception.writes.take(path, &self.root, &about);
        details.insert("enforcement_status".into(), taken.status.clone().into());
        details.insert("enforcement_mechanism".into(), if in_cloud { CLOUD_MECHANISM } else { dlp_media::quarantine::MECHANISM }.into());
        details.insert("blocked_by".into(), blocked_by);
        if taken.status == "quarantined" {
            details.insert("quarantine_id".into(), taken.id.into());
            details.insert("sha256".into(), taken.sha256.into());
            return true;
        }
        details.insert("enforcement_reason".into(), taken.reason.into());
        if !taken.id.is_empty() {
            // The copy was kept although the original could not be removed: the officer finds it by these.
            details.insert("quarantine_id".into(), taken.id.into());
            details.insert("sha256".into(), taken.sha256.into());
        }
        false
    }

    // ---- mass export: many files within a short time ----

    /// A file the counting of mass export does not let stay where it was written: taken into quarantine under the
    /// name of that rule. The person is told once, about the whole export (see [`Channels::mass_export`]).
    fn take_for_bulk(&self, details: &mut Map<String, Value>, path: &Path) -> bool {
        details.insert("bulk_export".into(), true.into());
        self.take_off(details, path, &[bulk::NAME], json!([{"name": bulk::NAME}]))
    }

    fn medium_identity(device: &Map<String, Value>) -> &str {
        device.get("pnp_device_id").and_then(Value::as_str).filter(|id| !id.is_empty()).unwrap_or_else(|| dlp_media::serial(device))
    }

    fn bulk_destination(&self, sent: &Sent) -> Option<Map<String, Value>> {
        let mut details = Map::new();
        match sent.destination.as_ref()? {
            Destination::Usb { identity } => {
                let device = self.volume_of(&sent.path)?;
                if identity.is_empty() || !Self::medium_identity(&device).eq_ignore_ascii_case(identity) {
                    return None;
                }
                dlp_media::add_medium(&mut details, &device);
            }
            Destination::Cloud { root, provider } => {
                let folder = self.cloud_of(&sent.path)?;
                if folder.path != *root || folder.provider != *provider {
                    return None;
                }
                Self::add_cloud(&mut details, &folder);
            }
        }
        Some(details)
    }

    /// A mass export was found with the file at `current` (`current_taken`: that file is in quarantine already). When it
    /// is stopped, the files of the burst still where they were written are taken back too, each told as
    /// «file.bulk_taken»; the export is told as «bulk.export» with `place` (the medium, the client of cloud storage) and
    /// the fields of `base` (the destination that triggered the threshold). Each recorded quarantine operation uses
    /// the original destination of that file. The notice tells how many files actually entered quarantine.
    fn mass_export(&self, burst: bulk::Burst, current: &Path, current_taken: bool, place: &str, base: &Map<String, Value>) {
        let mut taken = usize::from(current_taken);
        if burst.blocks() {
            for sent in &burst.sent {
                let path = Path::new(&sent.path);
                if path == current || !path.is_file() {
                    continue;
                }
                let Some(mut details) = self.bulk_destination(sent) else { continue };
                details.insert("path".into(), sent.path.clone().into());
                details.insert("size".into(), sent.size.into());
                if self.take_for_bulk(&mut details, path) {
                    taken += 1;
                }
                (self.emit)(bulk::TAKEN_EVENT, Value::Object(details), Some(2));
            }
        }
        let mut details = object(burst.details(place, taken));
        for (key, value) in base {
            details.entry(key.clone()).or_insert_with(|| value.clone());
        }
        (self.emit)(bulk::EVENT, Value::Object(details), Some(dlp_core::queue::URGENT));
        (self.hooks.frame)("policy");
        if burst.blocks() {
            notice::show(NOTICE_TITLE, &burst.told(taken), 30);
        }
    }

    // ---- a file the officer gives back ----

    /// Gives a quarantined file back to the medium it was taken from: the security officer looked at what the rule
    /// took and decided it may be there (`request` names that decision on the server). The event says what really
    /// happened — «restored», or «failed» with the reason: the medium is not in, another one stands in its place, a
    /// file of that name is there already. A file that is not given back stays in quarantine.
    pub fn release(&self, request: &str, id: &str) {
        let mut details = object(json!({"request_id": request, "quarantine_id": id, "enforcement_mechanism": dlp_media::quarantine::MECHANISM}));
        let failed = |reason: &str| Returned { status: "failed".into(), reason: reason.into() };
        let returned = match self.interception.writes.kept(id, &self.root) {
            None => failed("gone"),
            Some(kept) => {
                let path = kept.path.to_string_lossy().into_owned();
                details.insert("path".into(), path.clone().into());
                details.insert("size".into(), kept.size.into());
                details.insert("sha256".into(), kept.sha256.clone().into());
                // Where the file goes back to: its medium, when that very medium is in; or the folder of cloud storage
                // it was taken out of.
                let place = match (self.volume_of(&path), self.cloud_of(&path)) {
                    // Another medium stands at the letter of the one the file was taken from.
                    (Some(device), _) if !kept.serial.is_empty() && dlp_media::serial(&device) != kept.serial => Err("other_medium"),
                    (Some(device), _) => {
                        dlp_media::add_medium(&mut details, &device);
                        Ok(())
                    }
                    (None, Some(folder)) => {
                        Self::add_cloud(&mut details, &folder);
                        details.insert("enforcement_mechanism".into(), CLOUD_MECHANISM.into());
                        Ok(())
                    }
                    // Taken out of a folder of cloud storage that is not watched now — the rule about such folders was
                    // withdrawn since: the file goes back to where it stood all the same (if that folder is still there).
                    (None, None) if !kept.cloud_provider.is_empty() => {
                        Self::add_cloud(&mut details, &CloudFolder { path: kept.path.clone(), provider: kept.cloud_provider.clone() });
                        details.insert("enforcement_mechanism".into(), CLOUD_MECHANISM.into());
                        Ok(())
                    }
                    (None, None) => Err("medium_absent"),
                };
                match place {
                    Err(reason) => failed(reason),
                    Ok(()) => {
                        let key = path.to_lowercase();
                        // Before the file is there: the look at the volume, or the watch of the folder, may come at any moment.
                        self.given_back.lock().unwrap_or_else(|e| e.into_inner()).insert(key.clone(), (kept.sha256.clone(), Instant::now()));
                        let returned = self.interception.writes.give_back(id, &self.root);
                        if returned.status != "restored" {
                            self.given_back.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
                        }
                        returned
                    }
                }
            }
        };
        details.insert("enforcement_status".into(), returned.status.clone().into());
        if returned.status == "restored" {
            let name = details.get("path").and_then(Value::as_str).and_then(|path| Path::new(path).file_name()).map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
            let told = if details.contains_key("cloud_sync") {
                "Файл «{0}» возвращён в папку облачного диска по решению службы информационной безопасности."
            } else {
                "Файл «{0}» возвращён на съёмный носитель по решению службы информационной безопасности."
            };
            notice::show(NOTICE_TITLE, &texts::say(told, &[&name]), 30);
        } else {
            details.insert("enforcement_reason".into(), returned.reason.into());
        }
        (self.emit)("file.quarantine_released", Value::Object(details), Some(2));
    }

    /// Whether the agent put a file back at this path within the last minute, whatever stands there now.
    fn given_back_lately(&self, path: &Path) -> bool {
        let mut given = self.given_back.lock().unwrap_or_else(|e| e.into_inner());
        given.retain(|_, (_, since)| since.elapsed() < GIVEN_BACK_FOR);
        given.contains_key(&path.to_string_lossy().to_lowercase())
    }

    /// Whether a file the look at a volume or the watch of a folder found is one the agent itself has just put back
    /// there ([`Channels::release`]): the same path with the same content. It holds for a minute — the watch tells of
    /// one write several times — and what the person writes there afterwards, or instead, is theirs. To be asked once
    /// the write has settled: a file still being written does not have its content yet.
    fn was_given_back(&self, path: &Path) -> bool {
        let key = path.to_string_lossy().to_lowercase();
        let expected = {
            let mut given = self.given_back.lock().unwrap_or_else(|e| e.into_inner());
            given.retain(|_, (_, since)| since.elapsed() < GIVEN_BACK_FOR);
            match given.get(&key) {
                Some((expected, _)) => expected.clone(),
                None => return false,
            }
        };
        dlp_core::fsx::sha256_hex(path).is_some_and(|hash| hash == expected)
    }

    // ---- folders of cloud storage ----

    /// The folders the clients of cloud storage keep in step with the cloud, as found for the person at the computer
    /// now. True when the list changed.
    pub fn set_cloud_folders(&self, folders: Vec<CloudFolder>) -> bool {
        let mut current = self.cloud.write().unwrap_or_else(|e| e.into_inner());
        if *current == folders {
            return false;
        }
        *current = folders;
        true
    }

    /// The folder of cloud storage a file lies in.
    fn cloud_of(&self, path: &str) -> Option<CloudFolder> {
        cloud::folder_of(&self.cloud.read().unwrap_or_else(|e| e.into_inner()), path).cloned()
    }

    /// Whether a path lies in a cloud folder that has a watch of its own and in no folder chosen at installation.
    fn only_cloud_watched(&self, path: &str) -> bool {
        let path = path.to_lowercase();
        self.cloud_watches.read().unwrap_or_else(|e| e.into_inner()).iter().any(|root| inside(&path, root)) && !self.approved_roots.iter().any(|root| inside(&path, &folder_key(root)))
    }

    /// Marks the details of an event as being about a file in a folder of cloud storage and names the client: the
    /// server decides by these fields which rules on cloud folders apply.
    fn add_cloud(details: &mut Map<String, Value>, folder: &CloudFolder) {
        details.insert("cloud_sync".into(), true.into());
        details.insert("cloud_provider".into(), folder.provider.clone().into());
    }

    /// Keeps the folders of cloud storage watched until the agent stops. They are looked for at the start and every
    /// half a minute after — a person signs in, a client is installed, a folder is moved — and a folder that lies in
    /// none of the folders watched already (`watched`: those chosen at installation) gets a watch of its own. A change
    /// of the list is told to the server, so the officer sees which folders are covered.
    pub fn run_cloud_watch(self: &Arc<Self>, watched: &[PathBuf], stop: &StopToken) {
        let covered: Vec<String> = watched.iter().map(|folder| folder_key(folder)).collect();
        let mut followed: Vec<String> = Vec::new();
        let mut watches = Vec::new();
        loop {
            // The folders are looked for, and watched, only while the officer has a rule about them in force: an agent
            // never widens what it watches by itself. Without such a rule the list is empty and nothing of these
            // folders is reported.
            let found = if self.policies.get().iter().any(cloud::rule) || self.bulk_limit().watches("cloud") { cloud::found() } else { Vec::new() };
            if self.set_cloud_folders(found.clone()) {
                let listed: Vec<Value> = found.iter().map(|folder| json!({"path": folder.path.to_string_lossy(), "provider": folder.provider})).collect();
                (self.emit)("agent.cloud_folders", json!({"folders": listed, "count": found.len()}), None);
            }
            for folder in &found {
                let key = folder_key(&folder.path);
                if followed.contains(&key) || covered.iter().any(|root| inside(&key, root)) {
                    continue;
                }
                followed.push(key.clone());
                self.cloud_watches.write().unwrap_or_else(|e| e.into_inner()).push(key);
                let (channels, stop, path) = (self.clone(), stop.clone(), folder.path.clone());
                match std::thread::Builder::new().name("cloud-folder".into()).spawn(move || channels.run_folder_watch(&path, &stop)) {
                    Ok(watch) => watches.push(watch),
                    Err(error) => log::warn!("A folder of cloud storage is not watched: its thread did not start ({})", error.kind()),
                }
            }
            if stop.wait(CLOUD_LOOK) {
                break;
            }
        }
        for watch in watches {
            let _ = watch.join();
        }
    }

    /// A file settled in a folder of cloud storage: reported as written there («file.cloud_write») and, when a rule
    /// that needs no content forbids it there, taken into quarantine at once. True when it was taken: nothing is left
    /// to inspect.
    fn written_to_cloud(&self, path: &Path, name: &str, folder: &CloudFolder, policies: &[Value]) -> bool {
        let size = std::fs::metadata(path).map(|metadata| metadata.len()).unwrap_or(0);
        // Mass export counts the files put into the folders of cloud storage when the officer chose that channel; where
        // only it watches these folders, only what it acts on is reported.
        let verdict = self.bulk_count("cloud", Sent::new(name, size).at_destination(Destination::Cloud { root: folder.path.clone(), provider: folder.provider.clone() }));
        if !policies.iter().any(cloud::rule) && matches!(verdict, Verdict::Pass) {
            return false;
        }
        let mut details = object(json!({"path": name, "size": size, "inspection_status": "not_inspected", "enforcement_status": "audit"}));
        Self::add_cloud(&mut details, folder);
        let blocking: Vec<Value> =
            policies.iter().filter(|policy| !block::needs_content(policy) && block::matches_in_cloud(policy, name, &folder.provider, None, None, None)).cloned().collect();
        if !blocking.is_empty() {
            self.block(&mut details, path, &blocking);
        } else if matches!(&verdict, Verdict::Refused(_)) || matches!(&verdict, Verdict::Burst(burst) if burst.blocks()) {
            self.take_for_bulk(&mut details, path);
        }
        let quarantined = details.get("enforcement_status").and_then(Value::as_str) == Some("quarantined");
        (self.emit)("file.cloud_write", Value::Object(details), Some(2));
        if let Verdict::Burst(burst) = verdict {
            let mut base = Map::new();
            Self::add_cloud(&mut base, folder);
            self.mass_export(burst, path, quarantined, &folder.provider, &base);
        }
        quarantined
    }

    /// Queues a file for the content check. When the queue is full a file of a removable medium waits for room in
    /// it — it must not stay on the medium unread because others came first — and beyond the limit of those that may
    /// wait it is decided at once as content not inspected; a file of a folder is not read. The burst is told once.
    fn queue_inspection(&self, event_type: &str, path: &Path) {
        let name = path.to_string_lossy().into_owned();
        let download = event_type == downloads::EVENT;
        let key = if download { format!("{}\0{name}", downloads::EVENT) } else { name.clone() };
        if !self.debouncer.try_begin_inspection(&key) {
            return;
        }
        let removable = self.volume_of(&name).is_some();
        let mut overflow = self.overflow.lock().unwrap_or_else(|e| e.into_inner());
        // While files of media wait, a new one of a medium takes its place behind them.
        if !removable || overflow.waiting.is_empty() {
            match self.inspections.try_send((event_type.to_string(), path.to_path_buf())) {
                Ok(()) => return,
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {}
            }
        }
        let waits = removable && overflow.waiting.len() < self.waiting_limit;
        if waits {
            overflow.waiting.push_back((event_type.to_string(), path.to_path_buf()));
        }
        overflow.count(&name, waits);
        let told = overflow.due();
        drop(overflow);
        if let Some(details) = told {
            (self.emit)("agent.inspection_overflow", details, None);
        }
        if waits {
            return;
        }
        self.debouncer.end_inspection(&key);
        if download {
            self.download_failed(path, UNREAD_IN_TIME);
        } else if removable {
            self.judge_unread(path, UNREAD_IN_TIME);
        }
    }

    /// The next file to read, waiting at most `wait` for one; `None` when none came. A place freed in the queue goes
    /// first to the file of a medium that waited longest for one. Once nothing is left to read, a burst of files that
    /// found the queue full is over and told. `Err` when the queue is closed.
    fn next_inspection(&self, queue: &Receiver<(String, PathBuf)>, wait: Duration) -> Result<Option<(String, PathBuf)>, RecvTimeoutError> {
        {
            let mut overflow = self.overflow.lock().unwrap_or_else(|e| e.into_inner());
            while let Some(waiting) = overflow.waiting.pop_front() {
                if let Err(TrySendError::Full(waiting) | TrySendError::Disconnected(waiting)) = self.inspections.try_send(waiting) {
                    overflow.waiting.push_front(waiting);
                    break;
                }
            }
        }
        match queue.try_recv() {
            Ok(job) => return Ok(Some(job)),
            Err(TryRecvError::Disconnected) => return Err(RecvTimeoutError::Disconnected),
            Err(TryRecvError::Empty) => {}
        }
        let told = {
            let mut overflow = self.overflow.lock().unwrap_or_else(|e| e.into_inner());
            if overflow.waiting.is_empty() {
                overflow.take()
            } else {
                None
            }
        };
        if let Some(details) = told {
            (self.emit)("agent.inspection_overflow", details, None);
        }
        match queue.recv_timeout(wait) {
            Ok(job) => Ok(Some(job)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(RecvTimeoutError::Disconnected),
        }
    }

    /// A file of a medium the content check cannot reach in time: decided without reading it, as content not
    /// inspected (CI-09). The rules on content not inspected and those on its name apply; the others need the content.
    fn judge_unread(&self, path: &Path, reason: &str) {
        let name = path.to_string_lossy().into_owned();
        let Some(device) = self.volume_of(&name) else { return };
        let policies = self.policies.get();
        let mut details = object(json!({
            "path": name, "inspection_status": "not_inspected", "reason": reason, "classifications": [], "local_rule_matches": [], "rule_errors": [],
            "enforcement_status": "audit",
        }));
        dlp_media::add_medium(&mut details, &device);
        let serial = dlp_media::serial(&device).to_string();
        let blocking: Vec<Value> = policies.iter().filter(|policy| block::matches(policy, &name, &serial, None, None, Some(reason))).cloned().collect();
        if !blocking.is_empty() {
            self.block(&mut details, path, &blocking);
        }
        (self.emit)("file.inspected", Value::Object(details), Some(if blocking.is_empty() { 1 } else { 2 }));
    }

    /// The changes of a volume to act upon in this look: those left from the last look first, then those found now,
    /// at most [`CHANGES_PER_LOOK`]; the rest waits for the next look. A backlog longer than [`BACKLOG_TOLD`] is told
    /// once, until it is gone.
    fn take_changes(&self, root: &str, found: Vec<FileChange>) -> Vec<FileChange> {
        let (batch, left) = {
            let mut backlog = self.backlog.lock().unwrap_or_else(|e| e.into_inner());
            let waiting = backlog.entry(root.to_string()).or_default();
            waiting.extend(found);
            let batch: Vec<FileChange> = waiting.drain(..waiting.len().min(self.changes_per_look)).collect();
            let left = waiting.len();
            if left == 0 {
                backlog.remove(root);
            }
            (batch, left)
        };
        let tell = {
            let mut reported = self.backlog_reported.lock().unwrap_or_else(|e| e.into_inner());
            if left == 0 {
                reported.remove(&root.to_lowercase());
            }
            left > self.backlog_told && reported.insert(root.to_lowercase())
        };
        if tell {
            (self.emit)("agent.capability_error", json!({"channel": "file", "reason": "removable_backlog", "path": root, "waiting": left}), None);
        }
        batch
    }

    /// What was found written on a medium, as «file.removable_write».
    fn written(change: &FileChange, device: &Map<String, Value>) -> Map<String, Value> {
        let mut written = object(json!({
            "path": change.path.to_string_lossy(), "operation": change.operation, "size": change.size, "inspection_status": "not_inspected", "enforcement_status": "audit",
        }));
        dlp_media::add_medium(&mut written, device);
        written
    }

    /// The rules that take a file off a medium without its content (any file, an extension).
    fn blocking_by_name(policies: &[Value], path: &str, serial: &str) -> Vec<Value> {
        policies.iter().filter(|policy| !block::needs_content(policy) && block::matches(policy, path, serial, None, None, None)).cloned().collect()
    }

    /// The medium went before every change found on it was acted upon (a burst, then unplugged at once): what was
    /// written is reported all the same, with the rules that could no longer act on it.
    fn report_left_behind(&self, left: impl IntoIterator<Item = FileChange>, device: &Map<String, Value>) {
        if !self.policies.observes("file") {
            return;
        }
        let policies = self.policies.get();
        let serial = dlp_media::serial(device).to_string();
        for change in left {
            let mut written = Self::written(&change, device);
            let blocking = Self::blocking_by_name(&policies, &change.path.to_string_lossy(), &serial);
            if !blocking.is_empty() {
                written.insert("enforcement_status".into(), "failed".into());
                written.insert("enforcement_reason".into(), "medium_removed".into());
                written.insert("blocked_by".into(), Value::Array(blocking.iter().map(policy::reference).collect()));
            }
            (self.emit)("file.removable_write", Value::Object(written), Some(2));
        }
    }

    /// One look at every followed volume: files written since the last look are reported, copied for an order of
    /// special control, taken away when a rule that needs no content forbids them, and queued for the content check.
    fn scan_volumes(&self) {
        let policies = self.policies.get();
        // The volumes are looked at whether or not a rule watches files: a rule published later must not take what
        // was written before it for newly written.
        let observing = self.policies.observes("file");
        // Mass export counts the files written to media also where no rule watches files; then only what it acts on
        // is reported.
        let counting = self.bulk_limit().watches("usb");
        let inspect = policies.iter().any(content_rule);
        let roots: Vec<String> = self.watches.lock().unwrap_or_else(|e| e.into_inner()).keys().cloned().collect();
        for root in roots {
            // The watch is taken out for the look, so that a slow medium does not hold up the others.
            let Some(mut watch) = self.watches.lock().unwrap_or_else(|e| e.into_inner()).remove(&root) else { continue };
            let Some(device) = self.devices.read().unwrap_or_else(|e| e.into_inner()).get(&root).cloned() else { continue };
            let changes = watch.changes();
            let truncated = watch.truncated();
            if !self.devices.read().unwrap_or_else(|e| e.into_inner()).contains_key(&root) {
                // The medium went while it was looked at: what the look found is reported, nothing more is done.
                self.report_left_behind(changes, &device);
                continue;
            }
            // A watch begun meanwhile for a medium put in again is the one that stays.
            self.watches.lock().unwrap_or_else(|e| e.into_inner()).entry(root.clone()).or_insert(watch);
            if !observing && !counting {
                // Without a rule on files nothing is reported, and what waited is not reported later either.
                self.backlog.lock().unwrap_or_else(|e| e.into_inner()).remove(&root);
                continue;
            }
            let serial = dlp_media::serial(&device).to_string();
            let model = device.get("model").and_then(Value::as_str).unwrap_or("").to_string();
            let place = format!("{serial} {model}").trim().to_string();
            for change in self.take_changes(&root, changes) {
                // Put back by the agent at the officer's decision: not a write of the person, and not taken again.
                if change.operation != "deleted" && self.was_given_back(&change.path) {
                    continue;
                }
                let path = change.path.to_string_lossy().into_owned();
                // Mass export: every file written is counted; a burst, or a file written while the medium is closed
                // after one, does not stay on the medium.
                let verdict = if change.operation == "deleted" {
                    Verdict::Pass
                } else {
                    self.bulk_count("usb", Sent::new(&path, change.size).at_destination(Destination::Usb { identity: Self::medium_identity(&device).into() }))
                };
                if !observing && matches!(verdict, Verdict::Pass) {
                    continue;
                }
                let mut written = Self::written(&change, &device);
                // The copy for an order of special control is taken before a rule may move the file off the medium.
                if change.operation != "deleted" {
                    (self.hooks.shadow)(&change.path, "usb", &path, &place, false);
                }
                // A blocking rule that does not need the content (any file, an extension) is applied at once.
                let blocking = if observing { Self::blocking_by_name(&policies, &path, &serial) } else { Vec::new() };
                if !blocking.is_empty() {
                    self.block(&mut written, &change.path, &blocking);
                } else if matches!(&verdict, Verdict::Refused(_)) || matches!(&verdict, Verdict::Burst(burst) if burst.blocks()) {
                    self.take_for_bulk(&mut written, &change.path);
                }
                let quarantined = written.get("enforcement_status").and_then(Value::as_str) == Some("quarantined");
                (self.emit)("file.removable_write", Value::Object(written), Some(2));
                if let Verdict::Burst(burst) = verdict {
                    let mut medium = Map::new();
                    dlp_media::add_medium(&mut medium, &device);
                    self.mass_export(burst, &change.path, quarantined, &place, &medium);
                }
                // A file that is no longer on the medium has nothing left to inspect.
                if !quarantined && inspect && change.operation != "deleted" {
                    self.queue_inspection("file.removable_write", &change.path);
                }
            }
            if truncated && self.limit_reported.lock().unwrap_or_else(|e| e.into_inner()).insert(root.to_lowercase()) {
                (self.emit)("agent.capability_error", json!({"channel": "file", "reason": "removable_scan_limit", "path": root}), None);
            }
        }
    }

    /// Compares the listings of the followed volumes: every second while a rule blocks files on media (a file is
    /// acted upon once it has stayed unchanged for one interval), otherwise at the interval of the installation.
    pub fn run_volume_scan(&self, stop: &StopToken) {
        loop {
            // A mass export that is stopped is looked for every second, as a file a rule forbids on media.
            let every = if self.bulk_limit().blocks("usb") { Duration::from_secs(1) } else { scanner::interval(&self.policies.get()) };
            if stop.wait(every) {
                return;
            }
            self.scan_volumes();
        }
    }

    // ---- folders chosen at installation ----

    // FL-03: a watched folder may be a network share («\\server\share» in DLP_WATCH_DIRECTORIES); its events say so.
    fn on_file_event(&self, event: FileEvent) {
        if let FileEvent::Overflow = event {
            (self.emit)("agent.watcher_error", json!({"reason": "filesystem_watcher_overflow"}), None);
            return;
        }
        if let FileEvent::Renamed { from, to } = &event {
            if downloads::completed(from, to)
                && !network_share(&to.to_string_lossy())
                && self.policies.get().iter().any(downloads::applies)
                && matches!(files::approved_path(to, &self.approved_roots), Ok(true))
            {
                self.queue_inspection(downloads::EVENT, to);
            }
        }
        // Without a rule on files only mass export may care, and only about the folders of cloud storage.
        let observing = self.policies.observes("file");
        if !observing && !self.bulk_limit().watches("cloud") {
            return;
        }
        let (event_type, path) = match &event {
            FileEvent::Created(path) => ("file.created", path),
            FileEvent::Modified(path) => ("file.modified", path),
            FileEvent::Deleted(path) => ("file.deleted", path),
            FileEvent::Renamed { .. } if !observing => return,
            FileEvent::Renamed { from, to } => {
                let network = network_share(&to.to_string_lossy());
                let mut details = json!({"path": to.to_string_lossy(), "old_path": from.to_string_lossy(), "enforcement_status": "audit", "network_share": network});
                self.add_process(&mut details, from, fileetw::Change::Renamed);
                (self.emit)("file.renamed", details, None);
                return;
            }
            FileEvent::Overflow => return,
        };
        // Writing a file also changes its folder; a folder is not a document to report or inspect.
        if event_type != "file.deleted" && path.is_dir() {
            return;
        }
        let name = path.to_string_lossy();
        let in_cloud = self.cloud_of(&name).is_some();
        if !observing && !in_cloud {
            return;
        }
        // A cloud folder that lies in no folder chosen at installation is watched for the rules on cloud folders only:
        // its files are reported as written to the cloud, never as operations in a watched folder — and not at all
        // once the rule that asked for the watch is withdrawn.
        let cloud_only = self.only_cloud_watched(&name);
        if cloud_only && !in_cloud {
            return;
        }
        // What a client of cloud storage keeps in its folder for itself is not a document.
        if in_cloud && cloud::client_file(path) {
            return;
        }
        // A file the agent is putting back at the officer's decision is not a write of the person. Whether it is that
        // very file is told by its content once the write has settled (see `inspect`): the watch tells of the write
        // while it still goes on.
        let own = event_type != "file.deleted" && self.given_back_lately(path);
        // A save raises several notifications: the burst is reported once and the file inspected once. The moment of
        // each one is kept also where nothing is reported — the inspection waits until the writer has gone quiet.
        let first = self.debouncer.should_report(event_type, &name, clock::ticks());
        if first && observing && !cloud_only && !own {
            let mut details = json!({"path": name, "inspection_status": "not_inspected", "enforcement_status": "audit", "network_share": network_share(&name)});
            let change = match event_type {
                "file.created" => fileetw::Change::Created,
                "file.deleted" => fileetw::Change::Deleted,
                _ => fileetw::Change::Modified,
            };
            self.add_process(&mut details, path, change);
            (self.emit)(event_type, details, None);
        }
        if event_type != "file.deleted" {
            self.queue_inspection(event_type, path);
        }
    }

    /// Follows one folder of the installation until the agent stops.
    pub fn run_folder_watch(&self, folder: &Path, stop: &StopToken) {
        self.follow_folder(folder, stop, FOLDER_RETRY);
    }

    /// A folder that is not there — a share before the network is up, a folder removed — is looked for again every
    /// `pause`, and a watch that failed is begun again once the folder is back: one failure must not end the watch
    /// until the agent restarts. A failure is told once each time the folder is lost, not at every try.
    fn follow_folder(&self, folder: &Path, stop: &StopToken, pause: Duration) {
        let (mut missing_told, mut failure_told) = (false, false);
        let key = folder_key(folder);
        let watches_downloads = !network_share(&key) && self.approved_roots.iter().any(|root| folder_key(root) == key);
        let watches_ransomware = watches_downloads && ransomware::local_root(folder);
        loop {
            let failed = if !folder.is_dir() {
                if !missing_told {
                    log::warn!("Configured directory does not exist: it is watched once it is there");
                    missing_told = true;
                }
                false
            } else {
                match files::open(folder) {
                    Ok(watch) => {
                        let began = Instant::now();
                        self.folders_watched.fetch_add(1, Ordering::SeqCst);
                        if watches_downloads {
                            self.download_folders_watched.fetch_add(1, Ordering::SeqCst);
                        }
                        if watches_ransomware {
                            self.ransomware_folders_watched.fetch_add(1, Ordering::SeqCst);
                        }
                        let followed = watch.follow(stop, &mut |event| {
                            if watches_ransomware && self.names_processes() {
                                if let (Some(sender), Some(observation)) = (self.ransomware.get(), ransomware::Observation::from_event(&event)) {
                                    let _ = sender.try_send(observation);
                                }
                            }
                            self.on_file_event(event);
                        });
                        self.folders_watched.fetch_sub(1, Ordering::SeqCst);
                        if watches_downloads {
                            self.download_folders_watched.fetch_sub(1, Ordering::SeqCst);
                        }
                        if watches_ransomware {
                            self.ransomware_folders_watched.fetch_sub(1, Ordering::SeqCst);
                        }
                        if stop.stopped() {
                            return;
                        }
                        if let Err(error) = followed {
                            log::warn!("The watch of a configured directory ended ({})", error.kind());
                        }
                        // Watched for a while, the folder is lost anew; a watch that fails at once every time is one loss.
                        if began.elapsed() >= pause {
                            (missing_told, failure_told) = (false, false);
                        }
                        true
                    }
                    Err(_) => true,
                }
            };
            if failed && !failure_told {
                (self.emit)("agent.watcher_error", json!({"reason": "filesystem_watcher_failed", "path": folder.to_string_lossy()}), None);
                failure_told = true;
            }
            if stop.wait(pause) {
                return;
            }
        }
    }

    // ---- the content of files ----

    fn inspection_failed(&self, path: &str, reason: &str) {
        (self.emit)("file.inspection_failed", json!({"path": path, "inspection_status": "not_inspected", "reason": reason}), None);
    }

    fn inspect(&self, path: &Path, stop: &StopToken) {
        let name = path.to_string_lossy().into_owned();
        let policies = self.policies.get();
        let in_cloud = self.cloud_of(&name);
        let content_rules = policies.iter().any(content_rule);
        // Without a rule that reads content only a file in a folder of cloud storage is looked at: it is reported as
        // written there, and a rule may forbid it there by its name alone.
        if !content_rules && in_cloud.is_none() {
            self.debouncer.end_inspection(&name);
            return;
        }
        // The settled content is inspected once: wait (bounded) until the writer has been quiet for a moment.
        for _ in 0..20 {
            if self.debouncer.quiet_for(&name, clock::ticks()) >= 700 || stop.wait(Duration::from_millis(250)) {
                break;
            }
        }
        self.debouncer.end_inspection(&name);
        // The write has settled: a file the agent itself put back at the officer's decision — the same path, the same
        // content — is not judged again.
        if self.was_given_back(path) {
            return;
        }
        // Content is read only inside the folders chosen at installation, on attached removable volumes and in the
        // folders of cloud storage.
        // In a folder of cloud storage a file that is in the cloud only is not on this computer — opening it would make
        // the client download it — and a file that is gone again (a temporary one of an editor, one a rule has just
        // taken) leaves nothing to report.
        if in_cloud.is_some() && (cloud::online_only(path) || !path.is_file()) {
            return;
        }
        let mut roots = self.approved_roots.clone();
        roots.extend(self.removable_roots());
        roots.extend(self.cloud.read().unwrap_or_else(|e| e.into_inner()).iter().map(|folder| folder.path.clone()));
        match files::approved_path(path, &roots) {
            Ok(true) => {}
            Ok(false) => return self.inspection_failed(&name, "outside_scope_or_reparse_point"),
            Err(error) => return self.inspection_failed(&name, failure_name(&error)),
        }
        if let Some(folder) = &in_cloud {
            if self.written_to_cloud(path, &name, folder, &policies) || !content_rules {
                return;
            }
        }
        let inspection = match self.analysis.inspect(path, false, stop) {
            Ok(inspection) => inspection,
            Err(error) => {
                log::warn!("The content module could not be run ({})", error.kind());
                return self.inspection_failed(&name, "parser_failed");
            }
        };
        if stop.stopped() {
            return;
        }
        let mut counts: Counts = inspection.counts.clone();
        // Reference documents and exports of exact data: the share found and the rows found.
        if inspection.inspected() {
            self.analysis.add_set_matches(&inspection.text, &mut counts);
        }
        let mut rule_matches = Vec::new();
        let mut rule_errors: Vec<&str> = Vec::new();
        if inspection.inspected() {
            let lowered = rules::lower(&inspection.text);
            for rule in policies.iter().filter(|policy| content_rule(policy)) {
                let value = json::text(rule, "value");
                let matched = match json::text(rule, "condition") {
                    "keyword" => rules::terms(value).any(|term| lowered.contains(&rules::lower(term))),
                    "regex" => match rules::expression(value) {
                        Ok(expression) => expression.is_match(&inspection.text),
                        Err(_) => {
                            rule_errors.push("invalid_regex");
                            false
                        }
                    },
                    _ => false,
                };
                if matched {
                    rule_matches.push(policy::reference(rule));
                }
            }
        }
        let found = !counts.is_empty();
        let mut details = object(json!({
            "path": name,
            "inspection_status": if rule_errors.is_empty() { inspection.status.as_str() } else { "not_inspected" },
            "classifications": Inspection::classifications(&counts),
            "key_containers": inspection.key_containers,
            "local_rule_matches": rule_matches,
            "rule_errors": rule_errors,
            "enforcement_status": "audit",
            "reason": inspection.reason,
        }));
        inspection.describe(&mut details);
        // FL-02, US-05: the file is named by its content too.
        if let Some(hash) = dlp_core::fsx::sha256_hex(path) {
            details.insert("sha256".into(), hash.into());
        }
        if let Some(device) = self.volume_of(&name) {
            dlp_media::add_medium(&mut details, &device);
            if rule_errors.is_empty() {
                // A file that could not be read (an encrypted archive) is decided by the rules on «content not
                // inspected»; the other rules need the content.
                let content = inspection.inspected().then_some(inspection.text.as_str());
                let unread = (!inspection.inspected()).then_some(inspection.reason.as_str());
                let serial = dlp_media::serial(&device).to_string();
                let blocking: Vec<Value> =
                    policies.iter().filter(|policy| block::matches(policy, &name, &serial, Some(&counts), content, unread)).cloned().collect();
                if !blocking.is_empty() {
                    self.block(&mut details, path, &blocking);
                }
            }
        } else if let Some(folder) = &in_cloud {
            Self::add_cloud(&mut details, folder);
            if rule_errors.is_empty() {
                let content = inspection.inspected().then_some(inspection.text.as_str());
                let unread = (!inspection.inspected()).then_some(inspection.reason.as_str());
                let blocking: Vec<Value> =
                    policies.iter().filter(|policy| block::matches_in_cloud(policy, &name, &folder.provider, Some(&counts), content, unread)).cloned().collect();
                if !blocking.is_empty() {
                    self.block(&mut details, path, &blocking);
                }
            }
        }
        let matched = details.get("local_rule_matches").and_then(Value::as_array).is_some_and(|matches| !matches.is_empty());
        (self.emit)("file.inspected", Value::Object(details), Some(if found || matched { 2 } else { 1 }));
        if matched {
            (self.hooks.frame)("policy");
        }
    }

    fn download_failed(&self, path: &Path, reason: &str) {
        (self.emit)(downloads::EVENT, json!({
            "path": path.to_string_lossy(), "filename": path.file_name().map(|name| name.to_string_lossy()),
            "inspection_status": "not_inspected", "enforcement_status": "failed", "reason": reason,
        }), None);
    }

    fn inspect_download(&self, path: &Path, stop: &StopToken) {
        use dlp_media::quarantine::DownloadFile;

        let name = path.to_string_lossy();
        let Some(filename) = path.file_name() else { return };
        let filename = filename.to_string_lossy();
        let policies = self.policies.get();
        let rules: Vec<_> = policies.iter().filter(|policy| downloads::applies(policy)).collect();
        if rules.is_empty() || stop.stopped() || !matches!(files::approved_path(path, &self.approved_roots), Ok(true)) {
            return;
        }
        let mut opened = DownloadFile::open(path);
        // Chromium can still be closing its file handle after the notification for the rename.
        for _ in 0..6 {
            if !opened.as_ref().is_err_and(|error| matches!(error.raw_os_error(), Some(32 | 33))) {
                break;
            }
            if stop.wait(Duration::from_millis(50)) {
                return;
            }
            opened = DownloadFile::open(path);
        }
        let source = match opened {
            Ok(source) => source,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => return self.download_failed(path, failure_name(&error)),
        };
        if !matches!(files::approved_path(path, &self.approved_roots), Ok(true)) {
            return;
        }
        let size = std::fs::metadata(path).map(|metadata| metadata.len()).unwrap_or_default();
        let inspection = if rules.iter().any(|policy| json::flag(policy, "inspect_content")) {
            self.analysis.inspect(path, false, stop).unwrap_or_else(|_| Inspection::unread("parser_failed"))
        } else {
            Inspection::unread("inspection_disabled")
        };
        if stop.stopped() {
            return;
        }
        let mut counts = inspection.counts.clone();
        if inspection.inspected() {
            self.analysis.add_set_matches(&inspection.text, &mut counts);
        }
        let content = inspection.inspected().then_some(inspection.text.as_str());
        let unread = (!inspection.inspected()).then_some(inspection.reason.as_str());
        let matching: Vec<_> = rules.into_iter().filter(|policy| {
            let content = content.filter(|_| json::flag(policy, "inspect_content"));
            downloads::matches(policy, &name, &filename, &counts, content, unread)
        }).collect();
        let local: Vec<_> = matching.iter().filter(|policy| {
            json::flag(policy, "inspect_content") && matches!(json::text(policy, "condition"), "keyword" | "regex")
        }).map(|policy| policy::reference(policy)).collect();
        let mut details = object(json!({
            "path": name, "filename": filename, "size": size, "inspection_status": inspection.status,
            "classifications": Inspection::classifications(&counts), "local_rule_matches": local,
            "enforcement_status": "audit", "reason": inspection.reason,
        }));
        inspection.describe(&mut details);
        let blocking: Vec<_> = matching.into_iter().filter(|policy| json::text(policy, "mode") == "block").collect();
        if let Some(first) = blocking.first() {
            let names: Vec<_> = blocking.iter().map(|policy| json::text(policy, "name")).collect();
            let reference = dlp_gate::new_reference();
            let taken = source.take(path, &self.root, &json!({"policies": names, "user": self.session_user(), "download": true}));
            details.insert("reference".into(), reference.clone().into());
            details.insert("enforcement_mechanism".into(), downloads::MECHANISM.into());
            details.insert("enforcement_status".into(), taken.status.clone().into());
            details.insert("blocked_by".into(), Value::Array(blocking.iter().map(|policy| policy::reference(policy)).collect()));
            if !taken.id.is_empty() {
                details.insert("quarantine_id".into(), taken.id.into());
                details.insert("sha256".into(), taken.sha256.into());
            }
            if taken.status == "quarantined" {
                downloads::tell(&filename, json::text(first, "name"), &reference);
            } else {
                details.insert("enforcement_reason".into(), taken.reason.into());
            }
        }
        (self.emit)(downloads::EVENT, Value::Object(details), Some(if counts.is_empty() { 1 } else { 2 }));
    }

    fn inspect_job(&self, event_type: &str, path: &Path, stop: &StopToken) {
        if event_type == downloads::EVENT {
            self.inspect_download(path, stop);
            self.debouncer.end_inspection(&format!("{}\0{}", downloads::EVENT, path.to_string_lossy()));
        } else {
            self.inspect(path, stop);
        }
    }

    /// Reads the content of queued files, one at a time.
    pub fn run_inspections(&self, queue: Receiver<(String, PathBuf)>, stop: &StopToken) {
        loop {
            match self.next_inspection(&queue, Duration::from_millis(500)) {
                Ok(Some((event_type, path))) => self.inspect_job(&event_type, &path, stop),
                Ok(None) => {}
                Err(_) => return,
            }
            if stop.stopped() {
                return;
            }
        }
    }
}

/// The kind of a failure of the file system as events name it: the names the C# agent reported, so the journal
/// of the console reads the same before and after the upgrade.
fn failure_name(error: &std::io::Error) -> &'static str {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => "UnauthorizedAccessException",
        std::io::ErrorKind::NotFound => "FileNotFoundException",
        _ => "IOException",
    }
}

/// «17.11 14:30» in the time of the computer: until when access to a medium stays open.
fn local_day_and_minute(moment: OffsetDateTime) -> String {
    let local = time::UtcOffset::current_local_offset().map_or(moment, |offset| moment.to_offset(offset));
    format!("{:02}.{:02} {:02}:{:02}", local.day(), u8::from(local.month()), local.hour(), local.minute())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use dlp_core::intercept::{NetworkWatch, ProgramControl, ProgramFinding, Timing};
    use dlp_core::policy::Policies;
    use std::io;
    use std::sync::Mutex as StdMutex;

    /// Finds an IIN where the text says «ИИН»; everything else is clean.
    struct Words;
    impl ContentAnalysis for Words {
        fn inspect(&self, file: &Path, _low_priority: bool, _stop: &StopToken) -> io::Result<Inspection> {
            let text = std::fs::read_to_string(file)?;
            let mut counts = Counts::new();
            if text.contains("ИИН") {
                counts.insert("kz_iin".into(), 1);
            }
            Ok(Inspection { status: "inspected".into(), format: "text".into(), text, counts, answer: json!({"format": "text"}), ..Inspection::default() })
        }
        fn counts(&self, _text: &str) -> Counts {
            Counts::new()
        }
        fn add_set_matches(&self, _text: &str, _counts: &mut Counts) {}
        fn set_finding(&self, _classification: &str) -> Option<String> {
            None
        }
    }

    struct NoPrograms;
    impl ProgramControl for NoPrograms {
        fn timing(&self) -> Timing {
            Timing::AfterOperation
        }
        fn sweep(&self, _policies: &[Value]) -> Vec<ProgramFinding> {
            Vec::new()
        }
    }
    struct OpenNetwork;
    impl NetworkWatch for OpenNetwork {
        fn agent_blocked(&self) -> bool {
            false
        }
    }

    struct Stand {
        channels: Arc<Channels>,
        queue: Option<Receiver<(String, PathBuf)>>,
        events: Arc<StdMutex<Vec<(String, Value)>>>,
        frames: Arc<StdMutex<Vec<String>>>,
        policies: Policies,
        root: PathBuf,
        stick: PathBuf,
    }

    impl Stand {
        fn new() -> Stand {
            let root = std::env::temp_dir().join(format!("dlp-agent-channels-{}", uuid::Uuid::new_v4()));
            let stick = root.join("stick");
            std::fs::create_dir_all(&stick).unwrap();
            let events = Arc::new(StdMutex::new(Vec::new()));
            let frames = Arc::new(StdMutex::new(Vec::new()));
            let policies = Policies::new();
            let emit: Emit = {
                let events = events.clone();
                Arc::new(move |kind: &str, details: Value, _| events.lock().unwrap().push((kind.to_string(), details)))
            };
            let hooks = Hooks {
                frame: {
                    let frames = frames.clone();
                    Arc::new(move |trigger: &str| frames.lock().unwrap().push(trigger.to_string()))
                },
                shadow: Arc::new(|_, _, _, _, _| {}),
            };
            let interception = Interception {
                storage: Arc::new(dlp_media::StandardStorage::new()),
                writes: Arc::new(dlp_media::StandardWrites),
                programs: Arc::new(NoPrograms),
                network: Arc::new(OpenNetwork),
            };
            std::env::set_var("DLP_MEDIA_REQUEST", "auto");
            let (channels, queue) = Channels::new(&root, policies.clone(), emit, Arc::new(Words), interception, Arc::new(|| "KAZTBU\\student".to_string()), hooks, vec![]);
            channels.track_lab_volumes(&format!("{}=LAB-1", stick.display()));
            Stand { channels, queue: Some(queue), events, frames, policies, root, stick }
        }

        fn of(&self, kind: &str) -> Vec<Value> {
            self.events.lock().unwrap().iter().filter(|(event, _)| event == kind).map(|(_, details)| details.clone()).collect()
        }

        /// Two looks at the volume (a file is acted upon once it stayed unchanged) and the queued content checks.
        fn settle(&mut self) {
            self.channels.scan_volumes();
            self.channels.scan_volumes();
            self.inspect_queued();
        }

        /// The content checks queued, as the thread of the inspections takes them.
        fn inspect_queued(&mut self) {
            let stop = StopToken::new();
            let queue = self.queue.take().unwrap();
            while let Ok(Some((event_type, path))) = self.channels.next_inspection(&queue, Duration::ZERO) {
                self.channels.inspect_job(&event_type, &path, &stop);
            }
            self.queue = Some(queue);
        }

        /// Mass export counted with a rule of the test, apart from the agent and from the other tests.
        fn count_bulk(&mut self, files: u32, action: &str) {
            let channels = Arc::get_mut(&mut self.channels).expect("the channels are not shared yet");
            let mut counting = bulk::Counting::default();
            counting.set(bulk::Limit { enabled: true, files, minutes: 10, action: action.into(), channels: vec!["usb".into()] });
            channels.counting = Some(Mutex::new(counting));
        }

        /// The bounds of the channels, smaller than those of the agent.
        fn bounded(&mut self, changes_per_look: usize, backlog_told: usize, waiting_limit: usize) {
            let channels = Arc::get_mut(&mut self.channels).expect("the channels are not shared yet");
            (channels.changes_per_look, channels.backlog_told, channels.waiting_limit) = (changes_per_look, backlog_told, waiting_limit);
        }
    }

    impl Drop for Stand {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[cfg(windows)]
    #[test]
    fn downloads_take_a_protected_file_only_when_the_download_policy_blocks() {
        let mut stand = Stand::new();
        let directory = stand.root.join("Downloads");
        std::fs::create_dir(&directory).unwrap();
        Arc::get_mut(&mut stand.channels).unwrap().approved_roots.push(directory.clone());
        let rule = |mode| json!({
            "id": "p1", "version": 3, "name": "ИИН в загрузках", "channel": "download", "mode": mode,
            "condition": "classifier", "value": "kz_iin", "minimum_matches": 1, "inspect_content": true,
        });
        stand.policies.set(vec![rule("block")]);

        let finish = |channels: &Channels, filename: &str, contents: &str, temporary: &str| {
            let from = directory.join(temporary);
            let to = directory.join(filename);
            std::fs::write(&from, contents).unwrap();
            std::fs::rename(&from, &to).unwrap();
            channels.on_file_event(FileEvent::Renamed { from, to: to.clone() });
            to
        };
        let clean = finish(&stand.channels, "clean.txt", "A public report", "clean.txt.crdownload");
        let protected = finish(&stand.channels, "protected.txt", "ИИН: synthetic fixture", "Unconfirmed 71.crdownload");
        let edited = finish(&stand.channels, "edited.txt", "ИИН: synthetic fixture", "saved-by-editor.tmp");
        stand.inspect_queued();

        assert!(clean.is_file());
        assert!(edited.is_file());
        assert!(!protected.exists());
        let events = stand.of(downloads::EVENT);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["enforcement_status"], "audit");
        assert_eq!(events[1]["enforcement_status"], "quarantined");
        assert_eq!(events[1]["size"], "ИИН: synthetic fixture".len());
        assert_eq!(events[1]["enforcement_mechanism"], downloads::MECHANISM);
        assert_eq!(events[1]["classifications"], json!([{"id": "kz_iin", "count": 1}]));
        assert!(events[1]["reference"].as_str().unwrap().starts_with("DLP-"));
        assert!(!events[1].to_string().contains("synthetic fixture"));
        assert!(dlp_media::quarantine::kept(&stand.root, events[1]["quarantine_id"].as_str().unwrap()).is_some());

        stand.policies.set(vec![rule("audit")]);
        let audited = finish(&stand.channels, "audit.txt", "ИИН: synthetic fixture", "audit.txt.crdownload");
        stand.inspect_queued();
        assert!(audited.is_file());
        assert_eq!(stand.of(downloads::EVENT)[2]["enforcement_status"], "audit");
    }

    #[test]
    fn a_file_with_personal_data_is_taken_off_the_medium_and_a_clean_one_stays() {
        let mut stand = Stand::new();
        stand.policies.set(vec![json!({"id": "p1", "version": 3, "name": "ИИН на носителях", "channel": "file", "mode": "block", "location": "removable",
            "condition": "classifier", "value": "kz_iin", "inspect_content": true, "minimum_matches": 1})]);
        stand.settle();
        std::fs::write(stand.stick.join("список.txt"), "Иванов, ИИН 900515300018").unwrap();
        std::fs::write(stand.stick.join("меню.txt"), "Меню столовой").unwrap();
        stand.settle();
        let written = stand.of("file.removable_write");
        assert_eq!(written.len(), 2);
        assert!(written.iter().all(|event| event["serial"] == "LAB-1" && event["lab_volume"] == true && event["enforcement_status"] == "audit"));
        let inspected = stand.of("file.inspected");
        let taken = inspected.iter().find(|event| event["path"].as_str().unwrap().ends_with("список.txt")).unwrap();
        assert_eq!(taken["enforcement_status"], "quarantined");
        assert_eq!(taken["enforcement_mechanism"], "agent.removable.quarantine");
        assert_eq!(taken["blocked_by"], json!([{"policy_id": "p1", "version": 3}]));
        assert_eq!(taken["classifications"], json!([{"id": "kz_iin", "count": 1}]));
        assert!(taken["quarantine_id"].as_str().is_some_and(|id| !id.is_empty()) && taken["sha256"].as_str().unwrap().len() == 64);
        assert!(taken.get("text").is_none());
        assert!(!stand.stick.join("список.txt").exists());
        let kept = inspected.iter().find(|event| event["path"].as_str().unwrap().ends_with("меню.txt")).unwrap();
        assert_eq!(kept["enforcement_status"], "audit");
        assert!(stand.stick.join("меню.txt").exists());
        assert_eq!(*stand.frames.lock().unwrap(), vec!["policy".to_string()]);
    }

    #[test]
    fn a_file_the_officer_gives_back_returns_to_the_medium_and_is_not_taken_again() {
        let mut stand = Stand::new();
        stand.policies.set(vec![json!({"id": "p1", "version": 1, "name": "ИИН на носителях", "channel": "file", "mode": "block", "location": "removable",
            "condition": "classifier", "value": "kz_iin", "inspect_content": true, "minimum_matches": 1})]);
        stand.settle();
        let file = stand.stick.join("список.txt");
        std::fs::write(&file, "Иванов, ИИН 900515300018").unwrap();
        stand.settle();
        let taken = stand.of("file.inspected").into_iter().find(|event| event["enforcement_status"] == "quarantined").unwrap();
        let id = taken["quarantine_id"].as_str().unwrap().to_string();
        assert!(!file.exists());

        stand.channels.release("request-1", &id);
        let released = stand.of("file.quarantine_released");
        assert_eq!(released.len(), 1);
        assert_eq!(released[0]["enforcement_status"], "restored");
        assert_eq!((released[0]["request_id"].as_str(), released[0]["quarantine_id"].as_str()), (Some("request-1"), Some(id.as_str())));
        assert_eq!((released[0]["serial"].as_str(), released[0]["sha256"].as_str()), (Some("LAB-1"), taken["sha256"].as_str()));
        assert!(released[0]["path"].as_str().unwrap().ends_with("список.txt") && released[0].get("enforcement_reason").is_none());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "Иванов, ИИН 900515300018");
        assert!(std::fs::read_dir(dlp_media::quarantine::folder(&stand.root)).unwrap().next().is_none());

        // The looks that follow do not take the file for written by the person: it stays, and nothing new is reported.
        let (written, inspected) = (stand.of("file.removable_write").len(), stand.of("file.inspected").len());
        stand.settle();
        stand.settle();
        assert!(file.exists());
        assert_eq!((stand.of("file.removable_write").len(), stand.of("file.inspected").len()), (written, inspected));

        // What the person writes there afterwards is judged as before.
        std::fs::write(stand.stick.join("ещё.txt"), "ИИН 900515300018").unwrap();
        stand.settle();
        assert!(!stand.stick.join("ещё.txt").exists() && file.exists());

        // Asked again, or about a file that is not kept: the event says it failed and why.
        stand.channels.release("request-2", &id);
        stand.channels.release("request-3", "not-an-identifier");
        let failures: Vec<(String, String)> = stand.of("file.quarantine_released")[1..]
            .iter()
            .map(|event| (event["enforcement_status"].as_str().unwrap().to_string(), event["enforcement_reason"].as_str().unwrap().to_string()))
            .collect();
        assert_eq!(failures, vec![("failed".to_string(), "gone".to_string()), ("failed".to_string(), "gone".to_string())]);
    }

    #[test]
    fn a_file_in_a_folder_of_cloud_storage_is_reported_taken_by_a_rule_for_such_folders_and_given_back() {
        let mut stand = Stand::new();
        let cloud = stand.root.join("OneDrive - KazUTB");
        std::fs::create_dir_all(&cloud).unwrap();
        let folders = vec![CloudFolder { path: cloud.clone(), provider: "onedrive".into() }];
        assert!(stand.channels.set_cloud_folders(folders.clone()));
        assert!(!stand.channels.set_cloud_folders(folders.clone()), "the same list is no change");
        // The folder lies in no folder chosen at installation: it has a watch of its own, for the rules on cloud folders.
        stand.channels.cloud_watches.write().unwrap().push(folder_key(&cloud));
        stand.policies.set(vec![
            json!({"id": "c1", "version": 2, "name": "ИИН в облаке", "channel": "file", "mode": "block", "location": "cloud",
                "condition": "classifier", "value": "kz_iin", "inspect_content": true, "minimum_matches": 1}),
            // A rule about removable media says nothing of a folder of cloud storage.
            json!({"id": "p2", "version": 1, "name": "Текст на носителях", "channel": "file", "mode": "block", "location": "removable", "condition": "extension", "value": "txt"}),
        ]);
        let (secret, clean, own) = (cloud.join("список.txt"), cloud.join("план.txt"), cloud.join("desktop.ini"));
        std::fs::write(&secret, "Иванов, ИИН 900515300018").unwrap();
        std::fs::write(&clean, "План работы кафедры").unwrap();
        std::fs::write(&own, "[.ShellClassInfo]").unwrap();
        for file in [&secret, &clean, &own] {
            stand.channels.on_file_event(FileEvent::Created(file.clone()));
        }
        // The watch tells of a write while it still goes on. The moment of the notification is kept also here, where
        // nothing is reported as an operation in a watched folder: the inspection waits until the writer is quiet and
        // reads the file whole.
        assert!(stand.channels.debouncer.quiet_for(&secret.to_string_lossy(), clock::ticks()) < 60_000);
        stand.inspect_queued();

        // Both documents are reported as written to a cloud folder; what the client keeps for itself is not.
        let written = stand.of("file.cloud_write");
        assert_eq!(written.len(), 2, "{written:?}");
        assert!(written.iter().all(|event| event["cloud_sync"] == true && event["cloud_provider"] == "onedrive" && event["enforcement_status"] == "audit" && event.get("removable").is_none()));
        let inspected = stand.of("file.inspected");
        let taken = inspected.iter().find(|event| event["path"].as_str().unwrap().ends_with("список.txt")).unwrap();
        assert_eq!((taken["enforcement_status"].as_str(), taken["enforcement_mechanism"].as_str()), (Some("quarantined"), Some("agent.cloud.quarantine")));
        assert_eq!((taken["blocked_by"].clone(), taken["cloud_sync"].clone(), taken["cloud_provider"].clone()), (json!([{"policy_id": "c1", "version": 2}]), json!(true), json!("onedrive")));
        let kept = inspected.iter().find(|event| event["path"].as_str().unwrap().ends_with("план.txt")).unwrap();
        assert_eq!((kept["enforcement_status"].as_str(), kept["cloud_sync"].as_bool()), (Some("audit"), Some(true)));
        assert!(!secret.exists() && clean.exists() && own.exists());

        // The officer gives the file back: it returns to the cloud folder, and the watch of the folder — which tells
        // of the write more than once — does not make the agent take it again.
        let id = taken["quarantine_id"].as_str().unwrap().to_string();
        stand.channels.release("request-1", &id);
        let released = stand.of("file.quarantine_released");
        assert_eq!((released[0]["enforcement_status"].as_str(), released[0]["cloud_sync"].as_bool(), released[0]["enforcement_mechanism"].as_str()), (Some("restored"), Some(true), Some("agent.cloud.quarantine")));
        let before = (stand.of("file.cloud_write").len(), stand.of("file.inspected").len());
        stand.channels.on_file_event(FileEvent::Created(secret.clone()));
        stand.channels.on_file_event(FileEvent::Modified(secret.clone()));
        stand.inspect_queued();
        assert!(secret.exists());
        assert_eq!((stand.of("file.cloud_write").len(), stand.of("file.inspected").len()), before);

        // A rule that needs no content acts on the name alone, and nothing is read.
        stand.policies.set(vec![json!({"id": "c2", "version": 1, "name": "Архивы в облаке", "channel": "file", "mode": "block", "location": "cloud", "condition": "extension", "value": "zip"})]);
        let archive = cloud.join("выгрузка.zip");
        std::fs::write(&archive, "synthetic archive").unwrap();
        stand.channels.on_file_event(FileEvent::Created(archive.clone()));
        stand.inspect_queued();
        let last = stand.of("file.cloud_write").pop().unwrap();
        assert_eq!((last["enforcement_status"].as_str(), last["blocked_by"].clone()), (Some("quarantined"), json!([{"policy_id": "c2", "version": 1}])));
        assert!(!archive.exists());
        assert_eq!(stand.of("file.inspected").len(), before.1, "a file taken by its name is not read");
        // The same file outside the cloud folders is none of these rules' business.
        let elsewhere = stand.root.join("выгрузка.zip");
        std::fs::write(&elsewhere, "synthetic archive").unwrap();
        stand.channels.on_file_event(FileEvent::Created(elsewhere.clone()));
        stand.inspect_queued();
        assert!(elsewhere.exists());
        // A cloud folder watched for these rules only is never reported as a watched folder of the installation…
        let ordinary: Vec<String> = stand.of("file.created").iter().map(|event| event["path"].as_str().unwrap().to_string()).collect();
        assert_eq!(ordinary, vec![elsewhere.to_string_lossy().into_owned()]);
        // …and once the rule about cloud folders is withdrawn (the list is empty again), nothing of it is reported at all.
        assert!(stand.channels.set_cloud_folders(Vec::new()));
        let before = stand.events.lock().unwrap().len();
        std::fs::write(&archive, "another archive, written after the rule was withdrawn").unwrap();
        stand.channels.on_file_event(FileEvent::Created(archive.clone()));
        stand.inspect_queued();
        assert!(archive.exists());
        assert_eq!(stand.events.lock().unwrap().len(), before);
        // What was taken while the rule was in force may still be given back after it: the file returns to the folder
        // it stood in — unless a file of that name stands there by now.
        let id = last["quarantine_id"].as_str().unwrap().to_string();
        stand.channels.release("request-2", &id);
        std::fs::remove_file(&archive).unwrap();
        stand.channels.release("request-3", &id);
        let released = stand.of("file.quarantine_released");
        assert_eq!((released[1]["enforcement_status"].as_str(), released[1]["enforcement_reason"].as_str()), (Some("failed"), Some("exists")));
        assert_eq!((released[2]["enforcement_status"].as_str(), released[2]["cloud_sync"].as_bool(), released[2]["cloud_provider"].as_str()), (Some("restored"), Some(true), Some("onedrive")));
        assert_eq!(std::fs::read_to_string(&archive).unwrap(), "synthetic archive");
    }

    #[test]
    fn a_file_is_not_given_back_to_another_medium_or_while_its_medium_is_away() {
        let mut stand = Stand::new();
        stand.policies.set(vec![json!({"id": "p2", "version": 1, "name": "Архивы на носителях", "channel": "file", "mode": "block", "location": "removable",
            "condition": "extension", "value": "zip"})]);
        stand.settle();
        let file = stand.stick.join("архив.zip");
        std::fs::write(&file, "synthetic archive").unwrap();
        stand.settle();
        let id = stand.of("file.removable_write")[0]["quarantine_id"].as_str().unwrap().to_string();

        // Another medium stands where the first one was.
        stand.channels.untrack_volume(&volume_key(&stand.stick.to_string_lossy()));
        stand.channels.track_lab_volumes(&format!("{}=LAB-2", stand.stick.display()));
        stand.channels.release("request-1", &id);
        // The medium is away.
        stand.channels.untrack_volume(&volume_key(&stand.stick.to_string_lossy()));
        stand.channels.release("request-2", &id);
        let reasons: Vec<String> = stand.of("file.quarantine_released").iter().map(|event| event["enforcement_reason"].as_str().unwrap().to_string()).collect();
        assert_eq!(reasons, vec!["other_medium".to_string(), "medium_absent".to_string()]);
        assert!(!file.exists());
        // The file stays kept: back when its own medium is in again.
        stand.channels.track_lab_volumes(&format!("{}=LAB-1", stand.stick.display()));
        stand.channels.release("request-3", &id);
        assert_eq!(stand.of("file.quarantine_released")[2]["enforcement_status"], "restored");
        assert!(file.exists());
    }

    #[test]
    fn what_was_on_the_medium_before_or_written_before_a_rule_is_not_taken_for_newly_written() {
        let mut stand = Stand::new();
        // Written while no rule watches files: the look still goes on, and the file becomes part of the picture.
        std::fs::write(stand.stick.join("давно.txt"), "ИИН 900515300018").unwrap();
        stand.settle();
        stand.policies.set(vec![json!({"id": "p1", "version": 1, "name": "ИИН на носителях", "channel": "file", "mode": "block", "location": "removable",
            "condition": "classifier", "value": "kz_iin", "inspect_content": true})]);
        // Written right after the rule arrived, before any look under it: reported and acted upon.
        std::fs::write(stand.stick.join("сейчас.txt"), "ИИН 900515300018").unwrap();
        stand.settle();
        let written: Vec<String> = stand.of("file.removable_write").iter().map(|event| event["path"].as_str().unwrap().to_string()).collect();
        assert_eq!(written.len(), 1, "{written:?}");
        assert!(written[0].ends_with("сейчас.txt"));
        assert!(stand.stick.join("давно.txt").exists() && !stand.stick.join("сейчас.txt").exists());
    }

    #[test]
    fn a_rule_that_needs_no_content_acts_at_once_and_nothing_is_inspected_afterwards() {
        let mut stand = Stand::new();
        stand.policies.set(vec![json!({"id": "p2", "version": 1, "name": "Архивы на носителях", "channel": "file", "mode": "block", "location": "removable",
            "condition": "extension", "value": "zip", "inspect_content": false})]);
        stand.settle();
        std::fs::write(stand.stick.join("архив.zip"), b"PK\x03\x04").unwrap();
        stand.settle();
        let written = stand.of("file.removable_write");
        assert_eq!(written.len(), 1);
        assert_eq!(written[0]["enforcement_status"], "quarantined");
        assert!(stand.of("file.inspected").is_empty());
        assert!(!stand.stick.join("архив.zip").exists());
    }

    fn files_on(folder: &Path) -> usize {
        std::fs::read_dir(folder).unwrap().count()
    }

    /// Mass export (owner, 30.11.2026): as many files as set within the minutes on a medium are taken back off it —
    /// those written before the last one too — the export is told with the medium, and the medium stays closed for the
    /// person: what is written next is taken as well. No rule on files is needed for it.
    #[test]
    fn many_files_written_to_a_medium_within_minutes_are_a_mass_export_that_takes_them_all_back() {
        let mut stand = Stand::new();
        stand.count_bulk(5, "block");
        stand.settle();
        for n in 0..4 {
            std::fs::write(stand.stick.join(format!("ведомость-{n}.txt")), "x").unwrap();
        }
        stand.settle();
        // Below the limit nothing is reported (no rule watches files) and the files stay.
        assert!(stand.of("file.removable_write").is_empty() && stand.of("bulk.export").is_empty());
        assert_eq!(files_on(&stand.stick), 4);
        std::fs::write(stand.stick.join("ведомость-4.txt"), "x").unwrap();
        stand.settle();
        let export = stand.of("bulk.export");
        assert_eq!(export.len(), 1);
        let export = &export[0];
        assert_eq!((export["channel"].as_str(), export["files"].as_u64(), export["taken_back"].as_u64()), (Some("usb"), Some(5), Some(5)));
        assert_eq!((export["enforcement_status"].as_str(), export["serial"].as_str(), export["place"].as_str()), (Some("blocked"), Some("LAB-1"), Some("LAB-1")));
        assert_eq!(export["names"].as_array().unwrap().len(), 5);
        let taken = stand.of("file.bulk_taken");
        assert_eq!(taken.len(), 4);
        assert!(taken.iter().all(|event| event["enforcement_status"] == "quarantined" && event["bulk_export"] == true && event["serial"] == "LAB-1"));
        let written = stand.of("file.removable_write");
        assert_eq!(written.len(), 1);
        assert_eq!(written[0]["enforcement_status"], "quarantined");
        assert_eq!(written[0]["blocked_by"], json!([{"name": "Массовая выгрузка"}]));
        assert_eq!(files_on(&stand.stick), 0);
        // Closed: the next file does not stay either, and it is no new export.
        std::fs::write(stand.stick.join("ещё.txt"), "x").unwrap();
        stand.settle();
        let written = stand.of("file.removable_write");
        assert_eq!(written.len(), 2);
        assert_eq!(written[1]["enforcement_status"], "quarantined");
        assert_eq!(files_on(&stand.stick), 0);
        assert_eq!(stand.of("bulk.export").len(), 1);
        assert!(stand.frames.lock().unwrap().contains(&"policy".to_string()));
    }

    #[test]
    fn mass_export_keeps_each_medium_and_reports_incomplete_quarantine() {
        let mut stand = Stand::new();
        stand.count_bulk(3, "block");
        let second = stand.root.join("second-stick");
        std::fs::create_dir(&second).unwrap();
        stand.channels.track_lab_volumes(&format!("{}=LAB-2", second.display()));
        let first_file = stand.stick.join("first.txt");
        let gone = stand.stick.join("gone.txt");
        let current = second.join("current.txt");
        std::fs::write(&first_file, "first").unwrap();
        std::fs::write(&gone, "gone").unwrap();
        stand.settle();
        std::fs::remove_file(&gone).unwrap();
        std::fs::write(&current, "current").unwrap();
        stand.settle();

        let export = stand.of("bulk.export");
        assert_eq!(export.len(), 1);
        assert_eq!(export[0]["files"], 3);
        assert_eq!(export[0]["taken_back"], 2);
        assert_eq!(export[0]["enforcement_status"], "failed");
        let taken = stand.of("file.bulk_taken");
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0]["serial"], "LAB-1");
        assert_eq!(stand.of("file.removable_write")[0]["serial"], "LAB-2");
        assert!(!first_file.exists() && !current.exists());
    }

    #[test]
    fn a_mass_export_in_the_mode_alert_is_only_told_and_the_files_stay() {
        let mut stand = Stand::new();
        stand.count_bulk(3, "alert");
        stand.settle();
        for n in 0..3 {
            std::fs::write(stand.stick.join(format!("{n}.txt")), "x").unwrap();
        }
        stand.settle();
        let export = stand.of("bulk.export");
        assert_eq!(export.len(), 1);
        assert_eq!((export[0]["enforcement_status"].as_str(), export[0]["taken_back"].as_u64()), (Some("audit"), Some(0)));
        assert!(stand.of("file.bulk_taken").is_empty());
        assert!(stand.of("file.removable_write").iter().all(|event| event["enforcement_status"] == "audit"));
        assert_eq!(files_on(&stand.stick), 3);
    }

    /// More files settle at once than are acted upon in one look — an archive unpacked onto the stick, five hundred
    /// decoys put first: none is left out, what did not fit is acted upon first at the next look.
    #[test]
    fn every_file_of_a_burst_is_acted_upon_however_many_settle_at_once() {
        let mut stand = Stand::new();
        stand.policies.set(vec![json!({"id": "p2", "version": 1, "name": "Тексты на носителях", "channel": "file", "mode": "block", "location": "removable",
            "condition": "extension", "value": "txt", "inspect_content": false})]);
        stand.settle();
        for n in 0..600 {
            std::fs::write(stand.stick.join(format!("{n:03}.txt")), "x").unwrap();
        }
        stand.settle();
        assert_eq!(stand.of("file.removable_write").len(), CHANGES_PER_LOOK);
        stand.channels.scan_volumes();
        let written = stand.of("file.removable_write");
        assert_eq!(written.len(), 600);
        assert!(written.iter().all(|event| event["enforcement_status"] == "quarantined"));
        assert_eq!(files_on(&stand.stick), 0);
        assert!(stand.of("agent.capability_error").is_empty());
    }

    /// A backlog longer than the bound is told once; a medium unplugged before its backlog was acted upon leaves
    /// nothing untold: what was written on it is reported with the rules that could no longer act.
    #[test]
    fn a_long_backlog_is_told_once_and_what_a_medium_takes_away_is_still_reported() {
        let mut stand = Stand::new();
        stand.bounded(10, 20, WAITING_LIMIT);
        stand.policies.set(vec![json!({"id": "p2", "version": 1, "name": "Тексты на носителях", "channel": "file", "mode": "block", "location": "removable",
            "condition": "extension", "value": "txt", "inspect_content": false})]);
        stand.settle();
        for n in 0..50 {
            std::fs::write(stand.stick.join(format!("{n:02}.txt")), "x").unwrap();
        }
        stand.settle();
        stand.channels.scan_volumes();
        assert_eq!(stand.of("file.removable_write").len(), 20);
        let told = stand.of("agent.capability_error");
        assert_eq!(told.len(), 1, "{told:?}");
        assert_eq!((told[0]["reason"].as_str(), told[0]["waiting"].as_u64()), (Some("removable_backlog"), Some(40)));
        // Unplugged now: the thirty files still waiting left with the medium.
        assert!(stand.channels.untrack_volume(&volume_key(&stand.stick.to_string_lossy())));
        let written = stand.of("file.removable_write");
        assert_eq!(written.len(), 50);
        let left: Vec<&Value> = written.iter().filter(|event| event["enforcement_status"] == "failed").collect();
        assert_eq!(left.len(), 30);
        assert!(left.iter().all(|event| event["enforcement_reason"] == "medium_removed" && event["serial"] == "LAB-1" && event["blocked_by"] == json!([{"policy_id": "p2", "version": 1}])));
        assert_eq!(stand.of("agent.capability_error").len(), 1);
    }

    /// More files to read than the queue of the content check holds: the files of a medium wait for their turn
    /// instead of staying unread and on the medium, and one event tells how many had to wait.
    #[test]
    fn files_of_a_medium_that_find_the_content_check_busy_wait_for_their_turn() {
        let mut stand = Stand::new();
        stand.policies.set(vec![json!({"id": "p1", "version": 3, "name": "ИИН на носителях", "channel": "file", "mode": "block", "location": "removable",
            "condition": "classifier", "value": "kz_iin", "inspect_content": true, "minimum_matches": 1})]);
        stand.settle();
        for n in 0..300 {
            std::fs::write(stand.stick.join(format!("список-{n:03}.txt")), "Иванов, ИИН 900515300018").unwrap();
        }
        stand.settle();
        let inspected = stand.of("file.inspected");
        assert_eq!(inspected.len(), 300);
        assert!(inspected.iter().all(|event| event["enforcement_status"] == "quarantined" && event["inspection_status"] == "inspected"));
        assert_eq!(files_on(&stand.stick), 0);
        let overflow = stand.of("agent.inspection_overflow");
        assert_eq!(overflow.len(), 1, "{overflow:?}");
        assert_eq!((overflow[0]["reason"].as_str(), overflow[0]["files"].as_u64()), (Some("inspection_queue_full"), Some(100)));
        assert_eq!((overflow[0]["delayed"].as_u64(), overflow[0]["uninspected"].as_u64()), (Some(100), Some(0)));
        assert_eq!(overflow[0]["paths"].as_array().map(Vec::len), Some(5));
    }

    /// Beyond the files that may wait, a file of a medium would be read too late to keep it off the medium: it is
    /// decided at once as content not inspected, and a rule on that takes it away.
    #[test]
    fn a_file_of_a_medium_beyond_those_that_may_wait_is_decided_as_content_not_inspected() {
        let mut stand = Stand::new();
        stand.bounded(CHANGES_PER_LOOK, BACKLOG_TOLD, 20);
        stand.policies.set(vec![
            json!({"id": "p1", "version": 3, "name": "ИИН на носителях", "channel": "file", "mode": "block", "location": "removable",
                "condition": "classifier", "value": "kz_iin", "inspect_content": true, "minimum_matches": 1}),
            json!({"id": "p6", "version": 1, "name": "Не проверено вовремя", "channel": "file", "mode": "block", "location": "removable",
                "condition": "uninspected", "value": "time_limit", "inspect_content": true}),
        ]);
        stand.settle();
        for n in 0..300 {
            std::fs::write(stand.stick.join(format!("список-{n:03}.txt")), "Иванов, ИИН 900515300018").unwrap();
        }
        stand.settle();
        let inspected = stand.of("file.inspected");
        assert_eq!(inspected.len(), 300);
        let (read, unread): (Vec<&Value>, Vec<&Value>) = inspected.iter().partition(|event| event["inspection_status"] == "inspected");
        assert_eq!((read.len(), unread.len()), (220, 80));
        assert!(read.iter().all(|event| event["blocked_by"] == json!([{"policy_id": "p1", "version": 3}])));
        assert!(unread.iter().all(|event| event["reason"] == UNREAD_IN_TIME && event["serial"] == "LAB-1" && event["enforcement_status"] == "quarantined"
            && event["blocked_by"] == json!([{"policy_id": "p6", "version": 1}])));
        assert_eq!(files_on(&stand.stick), 0);
        let overflow = stand.of("agent.inspection_overflow");
        assert_eq!(overflow.len(), 1, "{overflow:?}");
        assert_eq!((overflow[0]["files"].as_u64(), overflow[0]["delayed"].as_u64(), overflow[0]["uninspected"].as_u64()), (Some(100), Some(20), Some(80)));
    }

    fn soon(what: impl Fn() -> bool) -> bool {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !what() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        what()
    }

    /// A watched folder that is not there at the start (a share before the network is up) is watched once it is
    /// there; removed and made again, it is watched again. The capability is told only while a watch runs.
    #[test]
    fn a_watched_folder_that_comes_late_or_comes_back_is_watched_again() {
        let stand = Stand::new();
        stand.policies.set(vec![json!({"id": "p5", "version": 1, "name": "Документы", "channel": "file", "mode": "audit", "location": "any", "condition": "any"})]);
        let folder = stand.root.join("share");
        let stop = StopToken::new();
        let watcher = {
            let (channels, folder, stop) = (stand.channels.clone(), folder.clone(), stop.clone());
            std::thread::spawn(move || channels.follow_folder(&folder, &stop, Duration::from_millis(100)))
        };
        let created = |name: &str| stand.of("file.created").iter().any(|event| event["path"].as_str().is_some_and(|path| path.ends_with(name)));
        std::thread::sleep(Duration::from_millis(300));
        assert!(!stand.channels.watches_folders());
        std::fs::create_dir_all(&folder).unwrap();
        assert!(soon(|| stand.channels.watches_folders()), "the folder that came is not watched");
        std::thread::sleep(Duration::from_millis(300));
        std::fs::write(folder.join("приказ.docx"), "x").unwrap();
        assert!(soon(|| created("приказ.docx")));
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(soon(|| !stand.channels.watches_folders()), "a folder that is gone is told as watched");
        std::fs::create_dir_all(&folder).unwrap();
        assert!(soon(|| stand.channels.watches_folders()), "the folder made again is not watched");
        std::thread::sleep(Duration::from_millis(300));
        std::fs::write(folder.join("ведомость.xlsx"), "y").unwrap();
        assert!(soon(|| created("ведомость.xlsx")));
        assert_eq!(stand.of("agent.watcher_error").len(), 1, "{:?}", stand.of("agent.watcher_error"));
        stop.stop();
        watcher.join().unwrap();
        assert!(!stand.channels.watches_folders());
    }

    #[test]
    fn a_medium_that_is_not_allowed_is_taken_away_and_access_is_asked_for_once() {
        let stand = Stand::new();
        let key = volume_key(&stand.stick.to_string_lossy());
        stand.policies.set(vec![json!({"id": "p3", "version": 1, "name": "Носители закрыты", "channel": "usb", "mode": "block", "condition": "untrusted",
            "usb_action": "observe", "media_default": "deny", "trusted_media": []})]);
        assert!(media_lock::refused(&stand.policies.get(), "LAB-1", &key, clock::now()));
        stand.channels.enforce_media();
        for _ in 0..50 {
            if !stand.of("usb.access_requested").is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let blocked = stand.of("usb.media_blocked");
        assert_eq!(blocked.len(), 1);
        assert_eq!(blocked[0]["enforcement_status"], "ejected");
        assert_eq!(blocked[0]["enforcement_mechanism"], "agent.removable.eject");
        assert_eq!(stand.of("usb.access_requested").len(), 1);
        assert!(stand.channels.waits_for_access() && stand.channels.has_taken_lab() && !stand.channels.has_volumes());
    }

    /// Revoked or switched off in the console, the computer keeps its last rules, and a request for access would reach
    /// nobody: the medium is taken away as before, and none is sent.
    #[test]
    fn access_is_not_asked_for_on_a_computer_the_server_no_longer_takes() {
        let stand = Stand::new();
        stand.channels.server_is(Server::Refuses);
        stand.policies.set(vec![json!({"id": "p3", "version": 1, "name": "Носители закрыты", "channel": "usb", "mode": "block", "condition": "untrusted",
            "usb_action": "observe", "media_default": "deny", "trusted_media": []})]);
        stand.channels.enforce_media();
        assert!(soon(|| stand.of("usb.media_blocked").len() == 1));
        std::thread::sleep(Duration::from_millis(200));
        assert!(stand.of("usb.access_requested").is_empty() && !stand.channels.waits_for_access());
    }
}

/// A path of a network share: «\\server\share\…» or «\\?\UNC\server\share\…» (FL-03).
pub(crate) fn network_share(path: &str) -> bool {
    let path = path.replace('/', "\\");
    (path.starts_with(r"\\") && !path.starts_with(r"\\?\") && !path.starts_with(r"\\.\")) || path.to_ascii_uppercase().starts_with(r"\\?\UNC\")
}

#[cfg(test)]
mod network_tests {
    #[test]
    fn network_shares_are_told_from_local_folders() {
        assert!(super::network_share(r"\\nas\data\отчёт.xlsx"));
        assert!(super::network_share(r"\\?\UNC\nas\data\a.txt"));
        assert!(super::network_share("//nas/data/a.txt"));
        assert!(!super::network_share(r"C:\Docs\a.txt"));
        assert!(!super::network_share(r"\\?\C:\Docs\a.txt"));
        assert!(!super::network_share(r"\\.\PhysicalDrive0"));
    }
}
