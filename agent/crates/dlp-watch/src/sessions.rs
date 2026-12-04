//! Recording of administrators' logon sessions on a protected server (ТЗ 2.1, 7.17): the settings the server
//! sends in «sessions» of the policy reply, the sessions the agent is recording — each with an identifier that is
//! kept across restarts — and the reports that tell the server of a logon before any frame of it is delivered.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};

use dlp_core::http::Client;
use dlp_core::session::account_name;
use dlp_core::stop::StopToken;
use dlp_core::{clock, dpapi, fsx, json as fields, logging};

use crate::orders::{indicator, interval, read_shared, WatchExclusions};
use crate::spool::{RecordingRef, RecordingUnit, WatchSpool};
use crate::stamp;

/// The settings for recording logon sessions on this server. There are none (`None` wherever they are kept) when
/// the computer is not a protected server, recording is off or the computer cannot record. The scope decides who
/// is recorded; the rest is the same as for an order of special control.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPolicy {
    pub scope: String,
    #[serde(default)]
    pub accounts: Vec<String>,
    pub interval_seconds: i32,
    pub show_indicator: bool,
    #[serde(default)]
    pub exclusions: WatchExclusions,
}

impl SessionPolicy {
    /// Every logon is recorded.
    pub const ALL: &'static str = "all";
    /// The logons of the listed accounts are recorded.
    pub const PRIVILEGED: &'static str = "privileged";
    const DEFAULT_INTERVAL_SECONDS: i32 = 5;

    /// Whether a logon of this account is recorded. A session nobody is logged on to matches nothing.
    pub fn in_scope(&self, username: &str) -> bool {
        let user = account_name(username);
        !user.is_empty() && (self.scope == Self::ALL || self.accounts.contains(&user))
    }

    /// Reads «sessions» of a policy reply. Anything the agent cannot act on safely is no policy.
    pub fn parse(sessions: &Value) -> Option<SessionPolicy> {
        if !sessions.is_object() {
            return None;
        }
        let scope = fields::text(sessions, "scope");
        if scope != Self::ALL && scope != Self::PRIVILEGED {
            return None;
        }
        // «privileged» with no accounts records nobody; read as «all» it would record everybody, which is not
        // what was asked.
        let mut accounts: Vec<String> = Vec::new();
        if scope == Self::PRIVILEGED {
            for account in fields::strings(sessions, "accounts").into_iter().map(account_name) {
                if !account.is_empty() && !accounts.contains(&account) {
                    accounts.push(account);
                }
            }
        }
        Some(SessionPolicy {
            scope: scope.to_string(),
            accounts,
            interval_seconds: interval(sessions, 2, 300, Self::DEFAULT_INTERVAL_SECONDS),
            show_indicator: indicator(sessions),
            exclusions: WatchExclusions::read(sessions.get("exclusions")),
        })
    }
}

/// A logon session as the agent sees it on the computer, before it decides whether to record it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogonSession {
    /// The number Terminal Services give the session.
    pub wts: u32,
    /// The moment of the logon as a FILETIME; 0 when unknown.
    pub logon_ticks: i64,
    pub active: bool,
    /// «DOMAIN\user», the form the register of sessions shows.
    pub username: String,
    /// «console» or «rdp».
    pub protocol: String,
    pub client_address: String,
    pub client_name: String,
}

impl LogonSession {
    /// The same across restarts of the agent for one logon, different for a new logon that reuses the number.
    pub fn key(&self) -> String {
        session_key(self.wts, self.logon_ticks)
    }
}

fn session_key(wts: u32, logon_ticks: i64) -> String {
    format!("{wts}:{logon_ticks}")
}

/// One line of `POST api/v1/agents/sessions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SessionReport {
    pub id: String,
    pub username: String,
    pub protocol: String,
    pub client_address: String,
    pub client_name: String,
    pub started_at: String,
    pub ended_at: String,
    pub end_reason: String,
}

/// What the agent keeps about one logon session.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Stored {
    key: String,
    id: String,
    wts: u32,
    logon_ticks: i64,
    username: String,
    protocol: String,
    client_address: String,
    client_name: String,
    started_at: String,
    open: bool,
    ended_at: String,
    end_reason: String,
    /// The server has acknowledged the logon: frames of the session may be delivered.
    confirmed: bool,
    end_reported: bool,
    #[serde(with = "stamp::optional")]
    last_report: Option<OffsetDateTime>,
}

impl Stored {
    fn close(&mut self, now: OffsetDateTime, reason: &str) {
        self.open = false;
        self.ended_at = clock::iso(now);
        self.end_reason = reason.to_string();
        self.end_reported = false;
    }
}

/// `sessions.bin` as it lies on disk.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Snapshot {
    policy: Option<SessionPolicy>,
    sessions: Vec<Stored>,
    rejected_ids: BTreeMap<String, String>,
    rejected_keys: BTreeMap<String, String>,
}

const FILE_NAME: &str = "sessions.bin";

/// A session the server refused is left alone this long, even if the same logon is still there.
const REJECTION_PAUSE: Duration = Duration::minutes(10);

fn load(root: &Path) -> Option<Snapshot> {
    let kept = read_shared(&root.join(FILE_NAME)).ok()??;
    serde_json::from_slice(&dpapi::unprotect(&kept).ok()?).ok()
}

fn recent(noted: &BTreeMap<String, String>, now: OffsetDateTime) -> HashMap<String, OffsetDateTime> {
    noted.iter().filter_map(|(name, when)| Some((name.clone(), stamp::parse(when)?))).filter(|(_, when)| now - *when < REJECTION_PAUSE).collect()
}

fn written(noted: &HashMap<String, OffsetDateTime>) -> BTreeMap<String, String> {
    noted.iter().map(|(name, when)| (name.clone(), clock::iso(*when))).collect()
}

#[derive(Default)]
struct Tracked {
    policy: Option<SessionPolicy>,
    sessions: Vec<Stored>,
    rejected_ids: HashMap<String, OffsetDateTime>,
    rejected_keys: HashMap<String, OffsetDateTime>,
    saved: Option<String>,
}

impl Tracked {
    fn reject(&mut self, session_id: &str, now: OffsetDateTime) {
        self.rejected_ids.insert(session_id.to_string(), now);
        if let Some(index) = self.sessions.iter().position(|stored| stored.id == session_id) {
            let stored = self.sessions.remove(index);
            self.rejected_keys.insert(stored.key, now);
        }
    }
}

/// The record of the agent of the logon sessions it is recording: the identifier of each (kept across restarts),
/// whether the server has acknowledged the logon, and the reports still to deliver. Protected by the computer in
/// `sessions.bin`, which the capture helper reads to learn its session identifier and settings. The agent writes;
/// the helper only reads, like `watch.bin` for orders.
pub struct SessionState {
    path: PathBuf,
    tracked: Mutex<Tracked>,
}

impl SessionState {
    pub fn new(root: &Path, now: OffsetDateTime) -> SessionState {
        let tracked = load(root).map_or_else(Tracked::default, |snapshot| Tracked {
            policy: snapshot.policy,
            rejected_ids: recent(&snapshot.rejected_ids, now),
            rejected_keys: recent(&snapshot.rejected_keys, now),
            sessions: snapshot.sessions,
            saved: None,
        });
        SessionState { path: root.join(FILE_NAME), tracked: Mutex::new(tracked) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Tracked> {
        self.tracked.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn policy(&self) -> Option<SessionPolicy> {
        self.lock().policy.clone()
    }

    /// What the capture helper of one session records, if anything: the session identifier and the settings,
    /// when a matching open session is in force and not refused. Read-only; it never writes `sessions.bin`.
    pub fn for_helper(root: &Path, wts: u32, logon_ticks: i64, now: OffsetDateTime) -> Option<RecordingUnit> {
        let snapshot = load(root)?;
        let policy = snapshot.policy?;
        let key = session_key(wts, logon_ticks);
        let stored = snapshot.sessions.iter().find(|stored| stored.open && stored.key == key)?;
        if recent(&snapshot.rejected_ids, now).contains_key(&stored.id) {
            return None;
        }
        Some(RecordingUnit {
            unit: RecordingRef::of_session(&stored.id),
            interval_seconds: policy.interval_seconds,
            starts_at: None,
            expires_at: None,
            hourly_snapshots: false,
            show_indicator: policy.show_indicator,
            exclusions: policy.exclusions,
        })
    }

    /// Takes over the settings of a policy reply.
    pub fn set_policy(&self, next: Option<SessionPolicy>, now: OffsetDateTime) -> io::Result<()> {
        let mut tracked = self.lock();
        // When recording is switched off every open session is closed with «policy_off».
        if next.is_none() && tracked.policy.is_some() {
            for stored in tracked.sessions.iter_mut().filter(|stored| stored.open) {
                stored.close(now, "policy_off");
            }
        }
        tracked.policy = next;
        self.save(&mut tracked)
    }

    /// Brings the record in line with the logon sessions present now (those in the scope of the policy). A new
    /// session its person works in gets an identifier; one gone or disconnected is closed; one reconnected
    /// before its end was told to the server is opened again under its old identifier.
    pub fn observe(&self, in_scope: &[LogonSession], now: OffsetDateTime) -> io::Result<()> {
        let mut tracked = self.lock();
        if tracked.policy.is_none() {
            return Ok(());
        }
        tracked.rejected_ids.retain(|_, since| now - *since < REJECTION_PAUSE);
        tracked.rejected_keys.retain(|_, since| now - *since < REJECTION_PAUSE);
        let present: HashSet<String> = in_scope.iter().map(LogonSession::key).collect();
        for session in in_scope {
            let key = session.key();
            if tracked.rejected_keys.contains_key(&key) {
                continue;
            }
            let index = match tracked.sessions.iter().position(|stored| stored.key == key) {
                Some(index) => index,
                // A logon is followed from the moment its person works in it. One that is disconnected and not
                // in the record (first seen that way, or closed, reported and forgotten since) has nothing to
                // record: entered here it would be reported as a session of its own each time it was forgotten.
                None if !session.active => continue,
                None => {
                    let started = if session.logon_ticks > 0 { stamp::from_filetime(session.logon_ticks) } else { None };
                    tracked.sessions.push(Stored {
                        key,
                        id: uuid::Uuid::new_v4().to_string(),
                        wts: session.wts,
                        logon_ticks: session.logon_ticks,
                        username: session.username.clone(),
                        started_at: clock::iso(started.unwrap_or(now)),
                        ..Stored::default()
                    });
                    tracked.sessions.len() - 1
                }
            };
            let stored = &mut tracked.sessions[index];
            // The address and the name are learned on connection; the latest values that are not empty are kept.
            if !session.client_address.is_empty() {
                stored.client_address = session.client_address.clone();
            }
            if !session.client_name.is_empty() {
                stored.client_name = session.client_name.clone();
            }
            stored.protocol = session.protocol.clone();
            if session.active && !stored.open {
                // A new or reconnected session: it is recorded, and the logon is reported before the first
                // frame is delivered. Once the server has been told the end of a session it keeps the session
                // closed and, ten minutes later, refuses its frames: what follows is recorded as a new session.
                if stored.end_reported {
                    stored.id = uuid::Uuid::new_v4().to_string();
                    stored.end_reported = false;
                }
                stored.open = true;
                stored.ended_at.clear();
                stored.end_reason.clear();
                stored.confirmed = false;
                stored.last_report = None;
            } else if !session.active && stored.open {
                stored.close(now, "disconnect");
            }
        }
        for stored in tracked.sessions.iter_mut().filter(|stored| stored.open && !present.contains(&stored.key)) {
            stored.close(now, "logoff");
        }
        self.save(&mut tracked)
    }

    /// On a graceful stop every open session is closed; the reporter then sends its end if it still can.
    pub fn close_all(&self, now: OffsetDateTime, reason: &str) -> io::Result<()> {
        let mut tracked = self.lock();
        for stored in tracked.sessions.iter_mut().filter(|stored| stored.open) {
            stored.close(now, reason);
        }
        self.save(&mut tracked)
    }

    /// The reports still to deliver: open sessions not yet acknowledged or due for a sign of life, and ends not
    /// yet sent.
    pub fn pending_reports(&self, now: OffsetDateTime, heartbeat: std::time::Duration, limit: usize) -> Vec<SessionReport> {
        let tracked = self.lock();
        let due = |stored: &&Stored| match stored.open {
            true => !stored.confirmed || stored.last_report.is_none_or(|last| now - last >= heartbeat),
            false => !stored.end_reported,
        };
        tracked
            .sessions
            .iter()
            .filter(due)
            .take(limit)
            .map(|stored| SessionReport {
                id: stored.id.clone(),
                username: stored.username.clone(),
                protocol: stored.protocol.clone(),
                client_address: stored.client_address.clone(),
                client_name: stored.client_name.clone(),
                started_at: stored.started_at.clone(),
                ended_at: if stored.open { String::new() } else { stored.ended_at.clone() },
                end_reason: if stored.open { String::new() } else { stored.end_reason.clone() },
            })
            .collect()
    }

    /// Takes in the answer to a batch of reports. Returns the sessions the server refused: what was recorded
    /// for them is to be deleted.
    pub fn reported(&self, sent: &[SessionReport], refused: &HashSet<String>, now: OffsetDateTime) -> io::Result<Vec<RecordingRef>> {
        let mut tracked = self.lock();
        let mut over = Vec::new();
        for report in sent {
            if !tracked.sessions.iter().any(|stored| stored.id == report.id) {
                continue;
            }
            if refused.contains(&report.id) {
                over.push(RecordingRef::of_session(&report.id));
                tracked.reject(&report.id, now);
                continue;
            }
            for stored in tracked.sessions.iter_mut().filter(|stored| stored.id == report.id) {
                stored.confirmed = true;
                stored.last_report = Some(now);
                // The report said of the end what is known now. A session that ended while a report of it as
                // open was on the way has not had its end reported yet.
                if !stored.open && report.ended_at == stored.ended_at {
                    stored.end_reported = true;
                }
            }
        }
        self.save(&mut tracked)?;
        Ok(over)
    }

    /// The server answered 409 for a frame of this session, or refused it: recording of it stops at once.
    pub fn reject(&self, session_id: &str, now: OffsetDateTime) -> io::Result<()> {
        let mut tracked = self.lock();
        tracked.reject(session_id, now);
        self.save(&mut tracked)
    }

    /// Whether a frame of a session may be sent now: not refused, and the logon has been acknowledged.
    pub fn deliverable(&self, session_id: &str) -> bool {
        let tracked = self.lock();
        !tracked.rejected_ids.contains_key(session_id) && tracked.sessions.iter().find(|stored| stored.id == session_id).is_none_or(|stored| stored.confirmed)
    }

    /// The folders of sessions still being recorded; everything else in the spool may be tidied once drained.
    pub fn open_folders(&self) -> Vec<String> {
        self.lock().sessions.iter().filter(|stored| stored.open).map(|stored| RecordingRef::of_session(&stored.id).folder()).collect()
    }

    /// Drops a closed session whose end has been reported and whose spool is empty.
    pub fn forget(&self, session_id: &str) -> io::Result<()> {
        let mut tracked = self.lock();
        let Some(index) = tracked.sessions.iter().position(|stored| stored.id == session_id && !stored.open && stored.end_reported) else { return Ok(()) };
        tracked.sessions.remove(index);
        self.save(&mut tracked)
    }

    /// The closed sessions whose end is reported; the reporter forgets them once their spool has drained.
    pub fn drainable(&self) -> Vec<String> {
        self.lock().sessions.iter().filter(|stored| !stored.open && stored.end_reported).map(|stored| stored.id.clone()).collect()
    }

    fn save(&self, tracked: &mut Tracked) -> io::Result<()> {
        let snapshot = Snapshot {
            policy: tracked.policy.clone(),
            sessions: tracked.sessions.clone(),
            rejected_ids: written(&tracked.rejected_ids),
            rejected_keys: written(&tracked.rejected_keys),
        };
        let json = serde_json::to_string(&snapshot).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if tracked.saved.as_deref() == Some(json.as_str()) {
            return Ok(());
        }
        fsx::write_protected(&self.path, json.as_bytes())?;
        tracked.saved = Some(json);
        Ok(())
    }
}

/// Delivers the reports of sessions (`POST api/v1/agents/sessions`) with a retry of its own, so the logon of an
/// administrator reaches the information security officer even while frames cannot be uploaded. Runs beside the
/// uploader of frames; a refused session is stopped and what was recorded for it is deleted.
pub struct SessionReporter {
    client: Arc<Client>,
    state: Arc<SessionState>,
    spool: Arc<WatchSpool>,
}

impl SessionReporter {
    const CYCLE: std::time::Duration = std::time::Duration::from_secs(2);
    const BATCH: usize = 50;

    pub fn new(client: Arc<Client>, state: Arc<SessionState>, spool: Arc<WatchSpool>) -> SessionReporter {
        SessionReporter { client, state, spool }
    }

    /// Runs until the agent stops. `heartbeat`: how often an open session gives a sign of life (the poll period).
    pub fn run(&self, heartbeat: std::time::Duration, stop: &StopToken) {
        let mut backoff = 5u64;
        let mut retry_at = 0u64;
        // The first look comes after the first look of the supervisor (a second after the agent starts). A
        // session that was open when the agent stopped and is still there is by then open again under its
        // identifier, and its «agent_stop» is never told; told first, the server would close a session that
        // goes on and, ten minutes later, refuse its frames.
        while !stop.wait(Self::CYCLE) {
            match self.cycle(heartbeat, retry_at, stop) {
                Ok(true) => backoff = 5,
                Ok(false) => {}
                Err(error) => {
                    log::warn!("Session report failed ({}); retry in {backoff}s", logging::describe(&error));
                    retry_at = clock::ticks() + backoff * 1000;
                    backoff = (backoff * 2).min(300);
                }
            }
        }
    }

    /// One look; true when the server was spoken to.
    fn cycle(&self, heartbeat: std::time::Duration, retry_at: u64, stop: &StopToken) -> io::Result<bool> {
        // A closed session whose end is acknowledged and whose frames have drained is dropped from the record.
        for id in self.state.drainable() {
            if !self.spool.has_pending(&RecordingRef::of_session(&id)) {
                self.state.forget(&id)?;
            }
        }
        if clock::ticks() < retry_at || !self.client.has_token() {
            return Ok(false);
        }
        while self.send_once(heartbeat, clock::now())? && !stop.stopped() {}
        Ok(true)
    }

    /// Sends one batch of reports; true when more are waiting than one batch holds.
    pub fn send_once(&self, heartbeat: std::time::Duration, now: OffsetDateTime) -> io::Result<bool> {
        let reports = self.state.pending_reports(now, heartbeat, Self::BATCH);
        if reports.is_empty() {
            return Ok(false);
        }
        let reply = self.client.post_json("api/v1/agents/sessions", &json!({ "sessions": reports }))?;
        if !reply.ok() {
            return Err(io::Error::other(format!("Session report answered {}", reply.status)));
        }
        let answer = reply.json()?;
        let refused: HashSet<String> = fields::strings(&answer, "refused").into_iter().map(str::to_string).collect();
        for unit in self.state.reported(&reports, &refused, clock::now())? {
            log::info!("Server session recording is not allowed; its unsent entries are deleted");
            self.spool.purge(&unit)?;
        }
        Ok(reports.len() >= Self::BATCH)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::testing::{contains, logon, scratch, Stub, TOKEN};

    fn all_scope() -> SessionPolicy {
        SessionPolicy { scope: SessionPolicy::ALL.into(), accounts: Vec::new(), interval_seconds: 5, show_indicator: true, exclusions: WatchExclusions::default() }
    }

    fn id_of(root: &Path, wts: u32, logon_ticks: i64, now: OffsetDateTime) -> Option<String> {
        SessionState::for_helper(root, wts, logon_ticks, now).map(|unit| unit.unit.id)
    }

    const MINUTE: std::time::Duration = std::time::Duration::from_secs(60);

    #[test]
    fn a_malformed_session_policy_is_no_policy() {
        assert_eq!(SessionPolicy::parse(&Value::Null), None);
        assert_eq!(SessionPolicy::parse(&json!("off")), None);
        assert_eq!(SessionPolicy::parse(&json!({"scope": "everyone"})), None);
    }

    #[test]
    fn the_session_policy_is_read_with_its_defaults_and_bounds() {
        let all = SessionPolicy::parse(&json!({"scope": "all", "interval_seconds": 3, "show_indicator": false, "exclusions": {"processes": ["keepass.exe"]}})).unwrap();
        assert_eq!((all.scope.as_str(), all.interval_seconds, all.show_indicator), ("all", 3, false));
        assert!(all.accounts.is_empty());
        assert_eq!(all.exclusions.processes, ["keepass.exe"]);
        let privileged = SessionPolicy::parse(&json!({"scope": "privileged", "accounts": ["KAZUTB\\A.Ivanov", "root@srv", "administrator", "Root"]})).unwrap();
        assert_eq!((privileged.scope.as_str(), privileged.interval_seconds, privileged.show_indicator), ("privileged", 5, true));
        assert_eq!(privileged.accounts, ["a.ivanov", "root", "administrator"]);
        assert_eq!(SessionPolicy::parse(&json!({"scope": "all", "interval_seconds": 1})).unwrap().interval_seconds, 2);
        assert_eq!(SessionPolicy::parse(&json!({"scope": "all", "interval_seconds": 999})).unwrap().interval_seconds, 300);
        // Accounts listed for «all» are not a restriction.
        assert!(SessionPolicy::parse(&json!({"scope": "all", "accounts": ["root"]})).unwrap().accounts.is_empty());
    }

    #[test]
    fn the_scope_decides_whose_logon_is_recorded() {
        let all = all_scope();
        let privileged = SessionPolicy::parse(&json!({"scope": "privileged", "accounts": ["KAZUTB\\A.Ivanov", "administrator"]})).unwrap();
        assert!(all.in_scope("WIN\\someone") && !all.in_scope(""));
        assert!(privileged.in_scope("KAZUTB\\a.ivanov") && privileged.in_scope("ADMINISTRATOR@win") && !privileged.in_scope("WIN\\guest"));
        // «privileged» without accounts records nobody.
        let nobody = SessionPolicy::parse(&json!({"scope": "privileged"})).unwrap();
        assert!(nobody.accounts.is_empty() && !nobody.in_scope("anyone"));
    }

    #[test]
    fn a_session_keeps_its_identifier_across_a_restart_and_a_new_logon_gets_its_own() {
        let root = scratch("sessions-ids");
        let now = clock::now();
        let state = SessionState::new(&root, now);
        state.set_policy(Some(all_scope()), now).unwrap();
        assert_eq!(id_of(&root, 11, 100, now), None, "a session was recorded before it was seen");
        state.observe(&[logon(11, 100, "WIN\\admin", true), logon(12, 200, "WIN\\admin", true)], now).unwrap();
        let unit = SessionState::for_helper(&root, 11, 100, now).unwrap();
        assert!(unit.unit.is_session());
        assert_eq!((unit.interval_seconds, unit.show_indicator), (5, true));
        let id = unit.unit.id;
        let cache = std::fs::read(root.join("sessions.bin")).unwrap();
        assert!(!contains(&cache, b"admin"), "the record of sessions is kept in clear");
        // After a restart the same logon keeps its identifier; seeing it again does not make a new one.
        let restarted = SessionState::new(&root, now);
        restarted.observe(&[logon(11, 100, "WIN\\admin", true)], now).unwrap();
        assert_eq!(id_of(&root, 11, 100, now).as_deref(), Some(id.as_str()));
        // A new logon that reuses the number of the session (another logon time) is another session.
        restarted.observe(&[logon(11, 100, "WIN\\admin", true), logon(11, 777, "WIN\\admin", true)], now).unwrap();
        let other = id_of(&root, 11, 777, now);
        assert!(other.is_some() && other.as_deref() != Some(id.as_str()));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_refused_session_stops_at_once_and_is_not_made_anew_before_the_pause_is_over() {
        let root = scratch("sessions-refused");
        let now = clock::now();
        let state = SessionState::new(&root, now);
        state.set_policy(Some(all_scope()), now).unwrap();
        state.observe(&[logon(11, 100, "WIN\\admin", true)], now).unwrap();
        let id = id_of(&root, 11, 100, now).unwrap();
        state.reject(&id, now).unwrap();
        assert_eq!(id_of(&root, 11, 100, now), None);
        assert!(!state.deliverable(&id));
        state.observe(&[logon(11, 100, "WIN\\admin", true)], now).unwrap();
        assert_eq!(id_of(&root, 11, 100, now), None, "a refused session was made anew before the pause was over");
        // The pause is kept across a restart too.
        let restarted = SessionState::new(&root, now + Duration::minutes(1));
        restarted.observe(&[logon(11, 100, "WIN\\admin", true)], now + Duration::minutes(1)).unwrap();
        assert_eq!(id_of(&root, 11, 100, now + Duration::minutes(1)), None);
        restarted.observe(&[logon(11, 100, "WIN\\admin", true)], now + Duration::minutes(11)).unwrap();
        let reborn = id_of(&root, 11, 100, now + Duration::minutes(11));
        assert!(reborn.is_some() && reborn != Some(id), "a session could not be recorded again after the pause");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn switching_recording_off_closes_every_open_session() {
        let root = scratch("sessions-off");
        let now = clock::now();
        let state = SessionState::new(&root, now);
        state.set_policy(Some(all_scope()), now).unwrap();
        state.observe(&[logon(30, 1, "WIN\\admin", true)], now).unwrap();
        let sent = state.pending_reports(now, MINUTE, 50);
        assert_eq!(sent.len(), 1);
        assert!(state.reported(&sent, &HashSet::new(), now).unwrap().is_empty());
        assert!(state.pending_reports(now, MINUTE, 50).is_empty(), "an acknowledged logon was reported again before its sign of life was due");
        assert_eq!(state.pending_reports(now + Duration::seconds(61), MINUTE, 50).len(), 1);
        state.set_policy(None, now + Duration::seconds(1)).unwrap();
        let ends = state.pending_reports(now + Duration::seconds(1), MINUTE, 50);
        assert_eq!(ends.len(), 1);
        assert_eq!(ends[0].end_reason, "policy_off");
        assert!(!ends[0].ended_at.is_empty());
        assert_eq!(id_of(&root, 30, 1, now), None, "a session went on being recorded with recording switched off");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_session_is_closed_on_disconnect_or_logoff_and_goes_on_without_a_gap_when_its_person_comes_back() {
        let root = scratch("sessions-ends");
        let now = clock::now();
        let state = SessionState::new(&root, now);
        state.set_policy(Some(all_scope()), now).unwrap();
        let mut session = logon(40, 5, "WIN\\admin", true);
        session.client_address = "10.0.0.9".into();
        state.observe(std::slice::from_ref(&session), now).unwrap();
        let id = id_of(&root, 40, 5, now).unwrap();
        let sent = state.pending_reports(now, MINUTE, 50);
        // The report that says «open» is on its way while the administrator disconnects.
        session.active = false;
        session.client_address.clear();
        state.observe(std::slice::from_ref(&session), now + Duration::seconds(3)).unwrap();
        assert_eq!(id_of(&root, 40, 5, now), None);
        state.reported(&sent, &HashSet::new(), now + Duration::seconds(4)).unwrap();
        let ends = state.pending_reports(now + Duration::seconds(5), MINUTE, 50);
        assert_eq!(ends.len(), 1, "the end of a session that closed while its report was on the way was never reported");
        assert_eq!((ends[0].end_reason.as_str(), ends[0].client_address.as_str()), ("disconnect", "10.0.0.9"));
        // The line came back before the end was told: the same session goes on, and its end is never told.
        session.active = true;
        state.observe(std::slice::from_ref(&session), now + Duration::seconds(5)).unwrap();
        assert_eq!(id_of(&root, 40, 5, now).as_deref(), Some(id.as_str()));
        let again = state.pending_reports(now + Duration::seconds(6), MINUTE, 50);
        assert_eq!(again.iter().map(|report| (report.id.as_str(), report.ended_at.as_str())).collect::<Vec<_>>(), [(id.as_str(), "")]);
        state.reported(&again, &HashSet::new(), now + Duration::seconds(6)).unwrap();
        assert!(state.deliverable(&id));
        // The administrator disconnects, and this time the server is told.
        session.active = false;
        state.observe(std::slice::from_ref(&session), now + Duration::seconds(7)).unwrap();
        let ends = state.pending_reports(now + Duration::seconds(8), MINUTE, 50);
        state.reported(&ends, &HashSet::new(), now + Duration::seconds(8)).unwrap();
        assert_eq!(state.drainable(), std::slice::from_ref(&id));
        // The administrator comes back. The server keeps a session whose end it was told closed, so what
        // follows is a session of its own: reported anew before any frame of it, recorded at once.
        session.active = true;
        state.observe(std::slice::from_ref(&session), now + Duration::seconds(9)).unwrap();
        let next = id_of(&root, 40, 5, now).unwrap();
        assert_ne!(next, id);
        assert!(!state.deliverable(&next));
        assert!(state.deliverable(&id), "what the closed session left in the spool no longer goes out");
        assert!(state.drainable().is_empty());
        assert_eq!(state.open_folders(), [format!("session-{next}")]);
        let started = state.pending_reports(now + Duration::seconds(10), MINUTE, 50);
        assert_eq!(started.iter().map(|report| (report.id.as_str(), report.ended_at.as_str())).collect::<Vec<_>>(), [(next.as_str(), "")]);
        // The session is gone from the computer: logoff.
        state.observe(&[], now + Duration::seconds(20)).unwrap();
        let ends = state.pending_reports(now + Duration::seconds(21), MINUTE, 50);
        assert_eq!((ends[0].id.as_str(), ends[0].end_reason.as_str()), (next.as_str(), "logoff"));
        state.reported(&ends, &HashSet::new(), now + Duration::seconds(22)).unwrap();
        state.forget(&next).unwrap();
        assert!(state.drainable().is_empty() && state.pending_reports(now + Duration::hours(1), MINUTE, 50).is_empty());
        // A logon that is disconnected and not in the record (the administrator left the session open days ago)
        // is no session to record or to report, however often it is seen.
        for seconds in 23..26 {
            state.observe(&[logon(42, 7, "WIN\\admin", false)], now + Duration::seconds(seconds)).unwrap();
            assert_eq!(id_of(&root, 42, 7, now), None);
            assert!(state.pending_reports(now + Duration::hours(1), MINUTE, 50).is_empty(), "a session nobody works in was reported");
        }
        // A graceful stop closes what is open.
        state.observe(&[logon(41, 6, "WIN\\admin", true), logon(42, 7, "WIN\\admin", false)], now + Duration::seconds(26)).unwrap();
        state.close_all(now + Duration::seconds(30), "agent_stop").unwrap();
        let ends = state.pending_reports(now + Duration::seconds(31), MINUTE, 50);
        assert_eq!(ends.iter().map(|report| report.end_reason.as_str()).collect::<Vec<_>>(), ["agent_stop"]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_record_of_sessions_the_csharp_agent_wrote_is_read() {
        let root = scratch("sessions-legacy");
        // What SessionState of the C# agent kept in sessions.bin (taken from its own code): an acknowledged
        // logon, a session closed and not reported yet (its logon never reported carries the first moment of
        // the calendar), a refused one. Texts have their «+» escaped; moments have not.
        let written = concat!(
            r#"{"policy":{"scope":"privileged","accounts":["a.ivanov","root"],"interval_seconds":5,"show_indicator":true,"#,
            r#""exclusions":{"processes":["keepass.exe"],"titles":["банк"]}},"#,
            r#""sessions":[{"key":"3:134073252000000000","id":"3e1fdc28-b78b-42be-8844-24ac220f6f4d","wts":3,"logon_ticks":134073252000000000,"#,
            r#""username":"SRV\\a.ivanov","protocol":"rdp","client_address":"10.10.4.27","client_name":"IT-PC-07","#,
            r#""started_at":"2025-11-11T09:00:00.0000000+00:00","open":true,"ended_at":"","end_reason":"","confirmed":true,"end_reported":false,"#,
            r#""last_report":"2026-11-11T09:00:00+00:00"},"#,
            r#"{"key":"4:134073252600000000","id":"eadf2e05-14a5-400a-975c-f6ceaa450d3e","wts":4,"logon_ticks":134073252600000000,"#,
            r#""username":"SRV\\root","protocol":"console","client_address":"","client_name":"","started_at":"2025-11-11T09:01:00.0000000+00:00","#,
            r#""open":false,"ended_at":"2026-11-11T09:00:30.0000000+00:00","end_reason":"logoff","confirmed":false,"end_reported":false,"#,
            r#""last_report":"0001-01-01T00:00:00+00:00"}],"#,
            r#""rejected_ids":{"06b62c37-057c-4264-9ad5-f363664e106e":"2026-11-11T09:00:00+00:00"},"rejected_keys":{"5:0":"2026-11-11T09:00:00+00:00"}}"#
        );
        fsx::write_protected(&root.join("sessions.bin"), written.as_bytes()).unwrap();
        let now = stamp::parse("2026-11-11T09:01:00Z").unwrap();
        let (kept, closed, refused) = ("3e1fdc28-b78b-42be-8844-24ac220f6f4d", "eadf2e05-14a5-400a-975c-f6ceaa450d3e", "06b62c37-057c-4264-9ad5-f363664e106e");
        // The helper of the open session finds its identifier and settings; a closed or refused one finds none.
        let unit = SessionState::for_helper(&root, 3, 134_073_252_000_000_000, now).unwrap();
        assert_eq!((unit.unit.id.as_str(), unit.interval_seconds, unit.show_indicator), (kept, 5, true));
        assert_eq!(unit.exclusions, WatchExclusions { processes: vec!["keepass.exe".into()], titles: vec!["банк".into()], sites: Vec::new() });
        assert_eq!(id_of(&root, 4, 134_073_252_600_000_000, now), None);
        assert_eq!(id_of(&root, 5, 0, now), None);
        let state = SessionState::new(&root, now);
        let policy = state.policy().unwrap();
        assert_eq!((policy.scope.as_str(), policy.accounts.as_slice()), ("privileged", &["a.ivanov".to_string(), "root".to_string()][..]));
        assert!(state.deliverable(kept) && !state.deliverable(closed) && !state.deliverable(refused));
        // The sign of life of the open session is due a minute after the last; the end of the other was never told.
        let reports = state.pending_reports(now, MINUTE, 50);
        assert_eq!(reports.len(), 2);
        assert_eq!((reports[0].id.as_str(), reports[0].username.as_str(), reports[0].started_at.as_str(), reports[0].ended_at.as_str()), (kept, "SRV\\a.ivanov", "2025-11-11T09:00:00.0000000+00:00", ""));
        assert_eq!((reports[1].id.as_str(), reports[1].protocol.as_str(), reports[1].ended_at.as_str(), reports[1].end_reason.as_str()), (closed, "console", "2026-11-11T09:00:30.0000000+00:00", "logoff"));
        assert_eq!(state.pending_reports(now - Duration::seconds(30), MINUTE, 50).len(), 1);
        // The refused logon stays refused for the rest of its ten minutes, and is taken up again after them.
        state.observe(&[logon(5, 0, "SRV\\root", true)], now).unwrap();
        assert_eq!(id_of(&root, 5, 0, now), None);
        state.observe(&[logon(5, 0, "SRV\\root", true)], now + Duration::minutes(10)).unwrap();
        assert!(id_of(&root, 5, 0, now + Duration::minutes(10)).is_some());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_report_names_the_session_as_the_protocol_asks_and_a_refused_session_is_stopped() {
        let root = scratch("sessions-report");
        let now = clock::now();
        let spool = Arc::new(WatchSpool::new(&root).unwrap());
        let state = Arc::new(SessionState::new(&root, now));
        state.set_policy(Some(all_scope()), now).unwrap();
        let mut kept = logon(201, 1, "KAZUTB\\a.ivanov", true);
        (kept.client_address, kept.client_name) = ("10.10.4.27".into(), "IT-PC-07".into());
        state.observe(&[kept, logon(202, 2, "WIN\\gone", true)], now).unwrap();
        let id_keep = id_of(&root, 201, 1, now).unwrap();
        let id_drop = id_of(&root, 202, 2, now).unwrap();
        let frame = crate::spool::FrameInfo { frame_id: uuid::Uuid::new_v4().to_string(), captured_at: clock::iso(now), ..Default::default() };
        spool.add_frame(&RecordingRef::of_session(&id_drop), &frame, &[0xFF, 0xD8, 0xFF]).unwrap();

        let refused = id_drop.clone();
        let stub = Stub::new(move |_| (200, format!("{{\"accepted\":1,\"refused\":[\"{refused}\"]}}")));
        let reporter = SessionReporter::new(stub.client(), state.clone(), spool.clone());
        assert!(!reporter.send_once(MINUTE, now).unwrap());

        let received = stub.received();
        assert_eq!(received.len(), 1);
        let request = &received[0];
        assert_eq!(request.line, "POST /api/v1/agents/sessions HTTP/1.1");
        assert_eq!(request.header("authorization"), format!("Bearer {TOKEN}"));
        assert!(request.header("content-type").starts_with("application/json"));
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let items = body["sessions"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        let keep = items.iter().find(|item| item["id"] == json!(id_keep)).unwrap();
        assert_eq!(
            keep.as_object().unwrap().keys().map(String::as_str).collect::<Vec<_>>(),
            ["id", "username", "protocol", "client_address", "client_name", "started_at", "ended_at", "end_reason"]
        );
        assert_eq!(keep["username"], json!("KAZUTB\\a.ivanov"));
        assert_eq!((&keep["protocol"], &keep["client_address"], &keep["client_name"]), (&json!("rdp"), &json!("10.10.4.27"), &json!("IT-PC-07")));
        assert_eq!((&keep["ended_at"], &keep["end_reason"]), (&json!(""), &json!("")));
        assert!(stamp::parse(keep["started_at"].as_str().unwrap()).is_some());
        // One logon is acknowledged, the other refused: it stops, and what was recorded for it is deleted.
        assert!(state.deliverable(&id_keep) && !state.deliverable(&id_drop));
        assert_eq!(id_of(&root, 202, 2, now), None);
        assert_eq!(id_of(&root, 201, 1, now), Some(id_keep));
        assert!(!spool.has_pending(&RecordingRef::of_session(&id_drop)));
        // Nothing is due: nothing is sent.
        assert!(!reporter.send_once(MINUTE, now).unwrap());
        assert_eq!(stub.received().len(), 1);
        drop(stub);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn after_a_restart_of_the_agent_a_session_that_goes_on_is_not_told_as_ended() {
        let root = scratch("sessions-restart");
        let now = clock::now();
        let spool = Arc::new(WatchSpool::new(&root).unwrap());
        {
            // The agent records two administrators and is stopped: both sessions are closed in the record.
            let before = SessionState::new(&root, now);
            before.set_policy(Some(all_scope()), now).unwrap();
            before.observe(&[logon(3, 30, "SRV\\stays", true), logon(4, 40, "SRV\\leaves", true)], now).unwrap();
            let sent = before.pending_reports(now, MINUTE, 50);
            before.reported(&sent, &HashSet::new(), now).unwrap();
            before.close_all(now + Duration::seconds(5), "agent_stop").unwrap();
        }
        let state = Arc::new(SessionState::new(&root, now + Duration::seconds(8)));
        let stub = Stub::new(|_| (200, "{\"accepted\":2,\"refused\":[]}".to_string()));
        let reporter = SessionReporter::new(stub.client(), state.clone(), spool);
        let stop = StopToken::new();
        let signal = stop.clone();
        let running = std::thread::spawn(move || reporter.run(MINUTE, &signal));
        // The supervisor looks first: one administrator is still at work, the other logged off meanwhile.
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(stub.received().is_empty(), "the reporter spoke before the sessions of the computer were looked at");
        state.observe(&[logon(3, 30, "SRV\\stays", true)], clock::now()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while stub.received().is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        stop.stop();
        running.join().unwrap();
        let received = stub.received();
        drop(stub);
        assert_eq!(received.len(), 1);
        let body: Value = serde_json::from_slice(&received[0].body).unwrap();
        let told: Vec<(&str, &str)> = body["sessions"].as_array().unwrap().iter().map(|item| (item["username"].as_str().unwrap(), item["end_reason"].as_str().unwrap())).collect();
        assert_eq!(told, [("SRV\\stays", ""), ("SRV\\leaves", "agent_stop")]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_server_error_leaves_the_reports_for_the_next_attempt() {
        let root = scratch("sessions-error");
        let now = clock::now();
        let spool = Arc::new(WatchSpool::new(&root).unwrap());
        let state = Arc::new(SessionState::new(&root, now));
        state.set_policy(Some(all_scope()), now).unwrap();
        state.observe(&[logon(7, 1, "WIN\\admin", true)], now).unwrap();
        let stub = Stub::new(|_| (500, "{\"detail\":\"down\"}".to_string()));
        let reporter = SessionReporter::new(stub.client(), state.clone(), spool);
        assert!(reporter.send_once(MINUTE, now).is_err());
        assert_eq!(state.pending_reports(now, MINUTE, 50).len(), 1);
        drop(stub);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
