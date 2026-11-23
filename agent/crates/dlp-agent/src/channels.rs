//! The channels «files» and «removable media»: what the policies ask for, carried out through the interception
//! interface (AR-03). Nothing here knows how a medium is ejected or a file is taken away; it decides what is
//! refused and reports what really happened (US-01 … US-05, FL-01, FL-02, PL-04).
//!
//! The decisions are those of the worker of the C# agent (`agent-windows/Program.cs`): a volume that is not allowed
//! on this computer is taken away and the person may ask the officer for access; a file written to an allowed
//! volume is reported, copied for an order of special control, taken into quarantine when a rule forbids it —
//! at once when the rule needs no content, after the content was read otherwise.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use dlp_core::content::{ContentAnalysis, Counts, Inspection};
use dlp_core::intercept::{Interception, VolumeWatch};
use dlp_core::policy::{self, Policies};
use dlp_core::session::Who;
use dlp_core::stop::StopToken;
use dlp_core::{clock, json, notice, texts, Emit};
use dlp_media::debounce::ChangeDebouncer;
use dlp_media::{block, media_lock, rules, scanner};
use serde_json::{json, Map, Value};
use time::OffsetDateTime;

use crate::files::{self, FileEvent};
use crate::volumes::Volumes;

const NOTICE_TITLE: &str = "University DLP";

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

fn content_rule(policy: &Value) -> bool {
    json::text(policy, "channel") == "file" && json::flag(policy, "inspect_content")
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
    inspections: SyncSender<(String, PathBuf)>,
    /// When the person was last asked about a medium, by its serial number.
    asked: Mutex<HashMap<String, OffsetDateTime>>,
    /// Media a request for access was sent for.
    requested: Mutex<BTreeSet<String>>,
    /// Volumes being taken away right now.
    busy: Mutex<BTreeSet<String>>,
    /// A laboratory folder cannot be ejected: taken away, it is simply not watched until it is allowed again.
    taken_lab: Mutex<BTreeMap<String, Map<String, Value>>>,
    /// Tests: ask for access without a dialog.
    ask_nobody: bool,
    folders_watched: AtomicBool,
    limit_reported: Mutex<BTreeSet<String>>,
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
        let (inspections, queue) = std::sync::mpsc::sync_channel(200);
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
            inspections,
            asked: Mutex::new(HashMap::new()),
            requested: Mutex::new(BTreeSet::new()),
            busy: Mutex::new(BTreeSet::new()),
            taken_lab: Mutex::new(BTreeMap::new()),
            ask_nobody: std::env::var("DLP_MEDIA_REQUEST").is_ok_and(|value| value == "auto"),
            folders_watched: AtomicBool::new(false),
            limit_reported: Mutex::new(BTreeSet::new()),
        };
        (Arc::new(channels), queue)
    }

    fn session_user(&self) -> String {
        (self.who)()
    }

    /// Housekeeping of every exchange: bursts of changes older than a minute are forgotten.
    pub fn tidy(&self) {
        self.debouncer.forget(60_000, clock::ticks());
    }

    // ---- what the agent tells the server it can do ----

    pub fn watches_folders(&self) -> bool {
        self.folders_watched.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    fn has_volumes(&self) -> bool {
        !self.devices.read().unwrap_or_else(|e| e.into_inner()).is_empty()
    }

    #[cfg(test)]
    fn has_taken_lab(&self) -> bool {
        !self.taken_lab.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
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
        self.devices.write().unwrap_or_else(|e| e.into_inner()).remove(key).is_some()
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
        let serial = dlp_media::serial(device).to_string();
        let model = device.get("model").and_then(Value::as_str).unwrap_or("").to_string();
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
        let wants = if self.ask_nobody {
            Some(true)
        } else {
            let question = texts::say("Съёмный носитель {0} заблокирован политикой защиты данных", &[&what])
                + &(if failure.is_empty() { texts::say(" и извлечён.", &[]) } else { ".".to_string() })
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
            notice::tell(
                NOTICE_TITLE,
                &texts::say(
                    "Запрос отправлен в службу информационной безопасности. Когда доступ откроют, придёт сообщение — тогда вставьте носитель заново.",
                    &[],
                ),
                60,
            );
        }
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

    /// Takes a file off the medium; the event says what really happened to it («quarantined», or «failed» with
    /// the reason).
    fn block(&self, details: &mut Map<String, Value>, path: &Path, matched: &[Value]) {
        let names: Vec<&str> = matched.iter().map(|policy| json::text(policy, "name")).collect();
        let about = json!({"policies": names, "user": self.session_user(), "serial": details.get("serial").cloned().unwrap_or(Value::Null)});
        let taken = self.interception.writes.take(path, &self.root, &about);
        details.insert("enforcement_status".into(), taken.status.clone().into());
        details.insert("enforcement_mechanism".into(), dlp_media::quarantine::MECHANISM.into());
        details.insert("blocked_by".into(), Value::Array(matched.iter().map(policy::reference).collect()));
        if taken.status == "quarantined" {
            details.insert("quarantine_id".into(), taken.id.into());
            details.insert("sha256".into(), taken.sha256.into());
            // The person is told at once where the file went (shown only where notices were switched on).
            let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
            notice::show(
                NOTICE_TITLE,
                &texts::say(
                    "Файл «{0}» убран со съёмного носителя по политике «{1}» и сохранён в карантине на этом компьютере. Обратитесь в службу информационной безопасности.",
                    &[&name, names.first().copied().unwrap_or("")],
                ),
                30,
            );
            (self.hooks.frame)("policy");
        } else {
            details.insert("enforcement_reason".into(), taken.reason.into());
            if !taken.id.is_empty() {
                // The copy was kept although the original could not be removed: the officer finds it by these.
                details.insert("quarantine_id".into(), taken.id.into());
                details.insert("sha256".into(), taken.sha256.into());
            }
        }
    }

    fn queue_inspection(&self, event_type: &str, path: &Path) {
        let name = path.to_string_lossy();
        if !self.debouncer.try_begin_inspection(&name) {
            return;
        }
        match self.inspections.try_send((event_type.to_string(), path.to_path_buf())) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.debouncer.end_inspection(&name);
                (self.emit)("agent.inspection_overflow", json!({"inspection_status": "not_inspected", "reason": "inspection_queue_full"}), None);
            }
        }
    }

    /// One look at every followed volume: files written since the last look are reported, copied for an order of
    /// special control, taken away when a rule that needs no content forbids them, and queued for the content check.
    fn scan_volumes(&self) {
        let policies = self.policies.get();
        // The volumes are looked at whether or not a rule watches files: a rule published later must not take what
        // was written before it for newly written.
        let observing = self.policies.observes("file");
        let inspect = policies.iter().any(content_rule);
        let roots: Vec<String> = self.watches.lock().unwrap_or_else(|e| e.into_inner()).keys().cloned().collect();
        for root in roots {
            // The watch is taken out for the look, so that a slow medium does not hold up the others.
            let Some(mut watch) = self.watches.lock().unwrap_or_else(|e| e.into_inner()).remove(&root) else { continue };
            let changes = watch.changes();
            let truncated = watch.truncated();
            let still_attached = self.devices.read().unwrap_or_else(|e| e.into_inner()).get(&root).cloned();
            let Some(device) = still_attached else { continue };
            self.watches.lock().unwrap_or_else(|e| e.into_inner()).insert(root.clone(), watch);
            if !observing {
                continue;
            }
            let serial = dlp_media::serial(&device).to_string();
            for change in changes.into_iter().take(500) {
                let path = change.path.to_string_lossy().into_owned();
                let mut written = object(json!({
                    "path": path, "operation": change.operation, "size": change.size, "inspection_status": "not_inspected", "enforcement_status": "audit",
                }));
                dlp_media::add_medium(&mut written, &device);
                // The copy for an order of special control is taken before a rule may move the file off the medium.
                if change.operation != "deleted" {
                    let model = device.get("model").and_then(Value::as_str).unwrap_or("");
                    (self.hooks.shadow)(&change.path, "usb", &path, format!("{serial} {model}").trim(), false);
                }
                // A blocking rule that does not need the content (any file, an extension) is applied at once.
                let blocking: Vec<Value> =
                    policies.iter().filter(|policy| !block::needs_content(policy) && block::matches(policy, &path, &serial, None, None, None)).cloned().collect();
                if !blocking.is_empty() {
                    self.block(&mut written, &change.path, &blocking);
                }
                let quarantined = written.get("enforcement_status").and_then(Value::as_str) == Some("quarantined");
                (self.emit)("file.removable_write", Value::Object(written), Some(2));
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
            if stop.wait(scanner::interval(&self.policies.get())) {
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
        if !self.policies.observes("file") {
            return;
        }
        let (event_type, path) = match &event {
            FileEvent::Created(path) => ("file.created", path),
            FileEvent::Modified(path) => ("file.modified", path),
            FileEvent::Deleted(path) => ("file.deleted", path),
            FileEvent::Renamed { from, to } => {
                let network = network_share(&to.to_string_lossy());
                (self.emit)("file.renamed", json!({"path": to.to_string_lossy(), "old_path": from.to_string_lossy(), "enforcement_status": "audit", "network_share": network}), None);
                return;
            }
            FileEvent::Overflow => return,
        };
        // Writing a file also changes its folder; a folder is not a document to report or inspect.
        if event_type != "file.deleted" && path.is_dir() {
            return;
        }
        let name = path.to_string_lossy();
        // A save raises several notifications: the burst is reported once and the file inspected once.
        if self.debouncer.should_report(event_type, &name, clock::ticks()) {
            (self.emit)(event_type, json!({"path": name, "inspection_status": "not_inspected", "enforcement_status": "audit", "network_share": network_share(&name)}), None);
        }
        if event_type != "file.deleted" {
            self.queue_inspection(event_type, path);
        }
    }

    /// Follows one folder of the installation until the agent stops.
    pub fn run_folder_watch(&self, folder: &Path, stop: &StopToken) {
        if !folder.is_dir() {
            log::warn!("Configured directory does not exist");
            return;
        }
        self.folders_watched.store(true, Ordering::SeqCst);
        if files::watch(folder, stop, &mut |event| self.on_file_event(event)).is_err() {
            (self.emit)("agent.watcher_error", json!({"reason": "filesystem_watcher_failed"}), None);
        }
    }

    // ---- the content of files ----

    fn inspection_failed(&self, path: &str, reason: &str) {
        (self.emit)("file.inspection_failed", json!({"path": path, "inspection_status": "not_inspected", "reason": reason}), None);
    }

    fn inspect(&self, path: &Path, stop: &StopToken) {
        let name = path.to_string_lossy().into_owned();
        let policies = self.policies.get();
        if !policies.iter().any(content_rule) {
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
        // Content is read only inside the folders chosen at installation and on attached removable volumes.
        let mut roots = self.approved_roots.clone();
        roots.extend(self.removable_roots());
        match files::approved_path(path, &roots) {
            Ok(true) => {}
            Ok(false) => return self.inspection_failed(&name, "outside_scope_or_reparse_point"),
            Err(error) => return self.inspection_failed(&name, failure_name(&error)),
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
        }
        let matched = details.get("local_rule_matches").and_then(Value::as_array).is_some_and(|matches| !matches.is_empty());
        (self.emit)("file.inspected", Value::Object(details), Some(if found || matched { 2 } else { 1 }));
        if matched {
            (self.hooks.frame)("policy");
        }
    }

    /// Reads the content of queued files, one at a time.
    pub fn run_inspections(&self, queue: Receiver<(String, PathBuf)>, stop: &StopToken) {
        loop {
            match queue.recv_timeout(Duration::from_millis(500)) {
                Ok((_, path)) => self.inspect(&path, stop),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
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
            let stop = StopToken::new();
            self.channels.scan_volumes();
            self.channels.scan_volumes();
            let queue = self.queue.take().unwrap();
            while let Ok((_, path)) = queue.try_recv() {
                self.channels.inspect(&path, &stop);
            }
            self.queue = Some(queue);
        }
    }

    impl Drop for Stand {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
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
