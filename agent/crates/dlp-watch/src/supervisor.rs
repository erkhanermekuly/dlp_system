//! WT-07 / PV-01: keeps one capture helper running in every session that must be recorded — a person under an
//! order of special control, an administrator of a protected server, the session the officer watches live —
//! and none anywhere else. The helper decides by itself when to end; the supervisor starts it, notices when it
//! is gone, ends one that does not react, and keeps the record of the open server sessions current.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use time::OffsetDateTime;

use dlp_core::stop::StopToken;
use dlp_core::{clock, logging, session, Emit};

use crate::live::SessionSource;
use crate::orders::{matching, WatchState};
use crate::sessions::{LogonSession, SessionState};
use crate::spool::WatchSpool;
use crate::wts;

const PERIOD: Duration = Duration::from_millis(1000);
/// A helper that fails at start is not started again sooner than this; one that is no longer wanted and does not
/// end by itself is ended after it.
const RELAUNCH_MILLISECONDS: u64 = 15_000;
const STOP: Duration = Duration::from_millis(5000);
/// The server hears that recording is wanted but does not run at most this often.
const REPORT_MILLISECONDS: u64 = 600_000;

/// Whether this agent can record screens: a service can place a helper into the session of a person only as the
/// system; an agent started by a person records its own session.
pub fn available() -> bool {
    !wts::every_session() || session::is_system()
}

/// A process of this program in a logon session: a capture helper the supervisor keeps, a probe of the idle time.
pub(crate) trait Helper: Send {
    /// The code the helper ended with; `None` while it runs.
    fn exit_code(&mut self) -> Option<i32>;
    /// Waits for the helper to end; true when it has.
    fn wait(&mut self, time: Duration) -> bool;
    fn kill(&mut self);
}

/// How a capture helper gets into a logon session.
trait Launcher: Send {
    fn start(&self, session: u32, data_root: &Path) -> io::Result<Box<dyn Helper>>;
}

#[cfg(windows)]
impl Helper for crate::process::Process {
    fn exit_code(&mut self) -> Option<i32> {
        crate::process::Process::exit_code(self)
    }

    fn wait(&mut self, time: Duration) -> bool {
        crate::process::Process::wait(self, time)
    }

    fn kill(&mut self) {
        crate::process::Process::kill(self);
    }
}

/// Starts this same program with `--capture-session` inside the session.
struct OwnProgram;

impl Launcher for OwnProgram {
    #[cfg(windows)]
    fn start(&self, session: u32, data_root: &Path) -> io::Result<Box<dyn Helper>> {
        Ok(Box::new(crate::process::start_helper(session, data_root)?))
    }

    #[cfg(not(windows))]
    fn start(&self, _session: u32, _data_root: &Path) -> io::Result<Box<dyn Helper>> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "screens are recorded on Windows only"))
    }
}

/// The session the officer watches live right now, if any.
type LiveSession = Arc<dyn Fn() -> Option<u32> + Send + Sync>;

struct Kept {
    helper: Box<dyn Helper>,
    /// Since when (tick counter) the session no longer needs its helper.
    unwanted_since: Option<u64>,
}

pub struct WatchSupervisor {
    root: PathBuf,
    orders: Arc<WatchState>,
    sessions: Arc<SessionState>,
    spool: Arc<WatchSpool>,
    emit: Emit,
    live_session: Option<LiveSession>,
    launcher: Box<dyn Launcher>,
    visible: SessionSource,
    helpers: BTreeMap<u32, Kept>,
    launched: HashMap<u32, u64>,
    reported_at: Option<u64>,
}

impl WatchSupervisor {
    /// `live`: the channel of live control, when the agent runs one: the session the officer watches gets a
    /// helper for the time of the viewing.
    pub fn new(data_root: &Path, orders: Arc<WatchState>, sessions: Arc<SessionState>, spool: Arc<WatchSpool>, emit: Emit, live: Option<LiveSession>) -> WatchSupervisor {
        WatchSupervisor {
            root: data_root.to_path_buf(),
            orders,
            sessions,
            spool,
            emit,
            live_session: live,
            launcher: Box::new(OwnProgram),
            visible: Arc::new(wts::visible),
            helpers: BTreeMap::new(),
            launched: HashMap::new(),
            reported_at: None,
        }
    }

    /// Runs until the agent stops; then closes the open server sessions and ends the helpers.
    pub fn run(mut self, stop: &StopToken) {
        // The first look comes after a pause: the helpers of a previous process of the agent end within a second
        // of its exit and remove their own markers.
        while !stop.wait(PERIOD) {
            // One failed look (a session that just closed, the spool busy) must not end supervision.
            if let Err(error) = self.reconcile(clock::now(), clock::ticks()) {
                log::warn!("Screen recording supervision failed ({})", logging::describe(&error));
            }
        }
        // Closing the open server sessions here means their end is reported after a restart even if this run
        // cannot send it; a session still open after the restart is simply opened again under the same identifier.
        if let Err(error) = self.sessions.close_all(clock::now(), "agent_stop") {
            log::warn!("Server sessions were not closed ({})", error.kind());
        }
        self.stop_helpers();
    }

    fn reconcile(&mut self, now: OffsetDateTime, ticks: u64) -> io::Result<()> {
        if let Err(error) = self.spool.prepare() {
            self.report("recording_spool_unavailable", error.raw_os_error().unwrap_or(0), ticks);
            return Ok(());
        }
        self.orders.drop_expired(now)?;
        let in_force = self.orders.orders();
        let present = (self.visible)();
        // Server sessions: the record is told of every logon in scope, the disconnected ones too: that is how
        // it closes a session with «disconnect» and opens it again under its identifier on a reconnect.
        let in_scope: Vec<LogonSession> = match self.sessions.policy() {
            Some(policy) => present.iter().filter(|logon| policy.in_scope(&logon.username)).cloned().collect(),
            None => Vec::new(),
        };
        self.sessions.observe(&in_scope, now)?;
        let active_in_scope: HashSet<u32> = in_scope.iter().filter(|logon| logon.active).map(|logon| logon.wts).collect();
        // A session needs a helper when an order covers its person, it is a session of an administrator of a
        // protected server, or it is the session the officer watches live (one session: the one at the console,
        // or the first active one).
        let watched = self.live_session.as_ref().and_then(|live| live());
        let wanted: BTreeSet<u32> = present
            .iter()
            .filter(|logon| logon.active && (Some(logon.wts) == watched || !matching(&in_force, &logon.username, now).is_empty() || active_in_scope.contains(&logon.wts)))
            .map(|logon| logon.wts)
            .collect();
        let mut ended = Vec::new();
        for (session, kept) in &mut self.helpers {
            if let Some(code) = kept.helper.exit_code() {
                // Code 0: its units are over or its session is no longer active. Anything else while the session
                // is still to be recorded (a crash, the process ended by hand) is reported to the server.
                ended.push((*session, (code != 0 && wanted.contains(session)).then_some(code)));
            } else if wanted.contains(session) {
                kept.unwanted_since = None;
            } else {
                match kept.unwanted_since {
                    None => kept.unwanted_since = Some(ticks),
                    // A helper that does not notice it is no longer wanted is not left recording.
                    Some(since) if ticks.saturating_sub(since) > RELAUNCH_MILLISECONDS => kept.helper.kill(),
                    Some(_) => {}
                }
            }
        }
        for (session, failure) in ended {
            self.helpers.remove(&session);
            if let Some(code) = failure {
                self.report("capture_helper_exit", code, ticks);
            }
        }
        self.spool.close_abandoned(|session| self.helpers.contains_key(&session))?;
        for session in wanted {
            // The pause keeps a helper that fails at start from being started in a tight loop.
            if self.helpers.contains_key(&session) || self.launched.get(&session).is_some_and(|at| ticks.saturating_sub(*at) < RELAUNCH_MILLISECONDS) {
                continue;
            }
            self.launched.insert(session, ticks);
            match self.launcher.start(session, &self.root) {
                Ok(helper) => {
                    self.helpers.insert(session, Kept { helper, unwanted_since: None });
                    log::info!("Screen recording helper started in session {session}");
                }
                Err(error) => self.report("capture_helper_start", error.raw_os_error().unwrap_or(0), ticks),
            }
        }
        Ok(())
    }

    /// The server learns that recording is wanted but does not run; at most one report in ten minutes.
    fn report(&mut self, reason: &str, code: i32, ticks: u64) {
        if self.reported_at.is_some_and(|at| ticks.saturating_sub(at) < REPORT_MILLISECONDS) {
            return;
        }
        self.reported_at = Some(ticks);
        log::warn!("Screen recording is not running: {reason} ({code})");
        (self.emit)("agent.capability_error", json!({"channel": "watch", "reason": reason, "code": code}), None);
    }

    /// On shutdown the helpers are asked to end and given a moment to write their last journal entries. They
    /// run from the program of the agent itself, so none may outlive the agent: an update or a removal replaces
    /// that file.
    fn stop_helpers(&mut self) {
        if self.helpers.is_empty() {
            return;
        }
        self.spool.signal("stop");
        let deadline = Instant::now() + STOP;
        for (_, mut kept) in std::mem::take(&mut self.helpers) {
            if !kept.helper.wait(deadline.saturating_duration_since(Instant::now())) {
                kept.helper.kill();
            }
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::orders::parse_orders;
    use crate::sessions::SessionPolicy;
    use crate::spool::RecordingRef;
    use crate::testing::{logon, scratch, FIRST, SECOND};
    use serde_json::Value;
    use std::sync::Mutex;

    /// A helper as the check sees it.
    #[derive(Default)]
    struct Staged {
        exit: Option<i32>,
        killed: bool,
        asked_to_end: bool,
    }

    struct Fake(Arc<Mutex<Staged>>);

    impl Helper for Fake {
        fn exit_code(&mut self) -> Option<i32> {
            self.0.lock().unwrap().exit
        }
        fn wait(&mut self, _time: Duration) -> bool {
            let mut staged = self.0.lock().unwrap();
            staged.asked_to_end = true;
            staged.exit.is_some()
        }
        fn kill(&mut self) {
            let mut staged = self.0.lock().unwrap();
            staged.killed = true;
            staged.exit.get_or_insert(-1);
        }
    }

    /// The helpers started so far, each with the session it was started in.
    type Started = Vec<(u32, Arc<Mutex<Staged>>)>;

    /// Starts fakes and remembers them by session; fails with the error of the system the check names.
    #[derive(Clone, Default)]
    struct Stage {
        started: Arc<Mutex<Started>>,
        refuse: Arc<Mutex<Option<i32>>>,
    }

    impl Stage {
        fn sessions(&self) -> Vec<u32> {
            self.started.lock().unwrap().iter().map(|(session, _)| *session).collect()
        }

        fn helper(&self, session: u32) -> Arc<Mutex<Staged>> {
            self.started.lock().unwrap().iter().rev().find(|(of, _)| *of == session).map(|(_, staged)| staged.clone()).unwrap()
        }
    }

    impl Launcher for Stage {
        fn start(&self, session: u32, _data_root: &Path) -> io::Result<Box<dyn Helper>> {
            if let Some(code) = *self.refuse.lock().unwrap() {
                return Err(io::Error::from_raw_os_error(code));
            }
            let staged = Arc::new(Mutex::new(Staged::default()));
            self.started.lock().unwrap().push((session, staged.clone()));
            Ok(Box::new(Fake(staged)))
        }
    }

    struct Bench {
        root: PathBuf,
        orders: Arc<WatchState>,
        sessions: Arc<SessionState>,
        spool: Arc<WatchSpool>,
        stage: Stage,
        present: Arc<Mutex<Vec<LogonSession>>>,
        watched: Arc<Mutex<Option<u32>>>,
        events: Arc<Mutex<Vec<(String, Value)>>>,
        supervisor: WatchSupervisor,
    }

    impl Bench {
        fn new(name: &str) -> Bench {
            let root = scratch(name);
            let now = clock::now();
            let orders = Arc::new(WatchState::new(&root, now));
            let sessions = Arc::new(SessionState::new(&root, now));
            let spool = Arc::new(WatchSpool::new(&root).unwrap());
            let stage = Stage::default();
            let present: Arc<Mutex<Vec<LogonSession>>> = Arc::default();
            let watched: Arc<Mutex<Option<u32>>> = Arc::default();
            let events: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
            let (seen, shown, logged) = (present.clone(), watched.clone(), events.clone());
            let emit: Emit = Arc::new(move |event_type: &str, details: Value, _: Option<i32>| logged.lock().unwrap().push((event_type.to_string(), details)));
            // The helpers, the sessions of the computer and the session the officer watches are those the check stages.
            let mut supervisor = WatchSupervisor::new(&root, orders.clone(), sessions.clone(), spool.clone(), emit, None);
            supervisor.launcher = Box::new(stage.clone());
            supervisor.visible = Arc::new(move || seen.lock().unwrap().clone());
            supervisor.live_session = Some(Arc::new(move || *shown.lock().unwrap()));
            Bench { root, orders, sessions, spool, stage, present, watched, events, supervisor }
        }

        fn order_for(&self, order_id: &str, username: &str) {
            let mut orders = self.orders.orders();
            orders.extend(parse_orders(&json!([{"order_id": order_id, "username": username, "expires_at": clock::iso(clock::now() + time::Duration::hours(1))}])));
            self.orders.replace(orders, clock::now()).unwrap();
        }

        fn look(&mut self, ticks: u64) {
            self.supervisor.reconcile(clock::now(), ticks).unwrap();
        }

        fn events(&self) -> Vec<(String, Value)> {
            self.events.lock().unwrap().clone()
        }
    }

    #[test]
    fn an_agent_started_by_a_person_records_its_own_session() {
        // A check runs in the session of a person, not as a service: recording is available there.
        assert!(available());
    }

    #[test]
    fn a_spool_failure_is_reported_and_recording_resumes_when_storage_recovers() {
        let mut bench = Bench::new("supervisor-spool-recovery");
        *bench.present.lock().unwrap() = vec![logon(1, 10, "ivanov", true)];
        bench.order_for(FIRST, "ivanov");

        let folder = bench.root.join("watch").join("spool");
        std::fs::remove_dir(&folder).unwrap();
        std::fs::write(&folder, b"unavailable").unwrap();
        bench.look(1_000);
        assert_eq!(bench.events()[0].1["reason"], "recording_spool_unavailable");
        assert!(bench.stage.sessions().is_empty());

        std::fs::remove_file(&folder).unwrap();
        bench.look(2_000);
        assert!(folder.is_dir());
        assert_eq!(bench.stage.sessions(), [1]);
        std::fs::remove_dir_all(&bench.root).unwrap();
    }

    #[test]
    fn a_helper_runs_in_every_session_that_must_be_recorded_and_nowhere_else() {
        let mut bench = Bench::new("supervisor-wanted");
        *bench.present.lock().unwrap() = vec![logon(1, 10, "KAZTBU\\Ivanov", true), logon(2, 20, "KAZTBU\\petrov", true), logon(3, 30, "SRV\\admin", false), logon(4, 40, "SRV\\root", true)];
        bench.order_for(FIRST, "ivanov");
        let policy = SessionPolicy::parse(&json!({"scope": "privileged", "accounts": ["admin", "root"]}));
        bench.sessions.set_policy(policy, clock::now()).unwrap();
        bench.look(1000);
        // The person under the order and the administrator who is at work; not the bystander, not the
        // disconnected administrator.
        assert_eq!(bench.stage.sessions(), [1, 4]);
        // The session of the administrator at work is in the record: its helper finds its unit there, and the
        // server is told of that one logon only.
        assert!(SessionState::for_helper(&bench.root, 4, 40, clock::now()).is_some());
        assert_eq!(SessionState::for_helper(&bench.root, 3, 30, clock::now()), None);
        assert_eq!(SessionState::for_helper(&bench.root, 2, 20, clock::now()), None);
        assert_eq!(bench.sessions.pending_reports(clock::now(), Duration::from_secs(60), 50).len(), 1);
        // Nothing is started twice.
        bench.look(2000);
        bench.look(40_000);
        assert_eq!(bench.stage.sessions(), [1, 4]);
        // The officer starts watching the bystander: a helper for the time of the viewing.
        *bench.watched.lock().unwrap() = Some(2);
        bench.look(41_000);
        assert_eq!(bench.stage.sessions(), [1, 4, 2]);
        // The disconnected administrator comes back: from now on that session is recorded too.
        bench.present.lock().unwrap()[2].active = true;
        bench.look(42_000);
        assert_eq!(bench.stage.sessions(), [1, 4, 2, 3]);
        assert!(SessionState::for_helper(&bench.root, 3, 30, clock::now()).is_some());
        assert!(bench.events().is_empty());
        std::fs::remove_dir_all(&bench.root).unwrap();
    }

    #[test]
    fn a_helper_that_is_no_longer_wanted_and_does_not_end_by_itself_is_ended() {
        let mut bench = Bench::new("supervisor-unwanted");
        *bench.present.lock().unwrap() = vec![logon(1, 10, "ivanov", true)];
        bench.order_for(FIRST, "");
        bench.look(1000);
        let helper = bench.stage.helper(1);
        // The order is withdrawn; the helper gets its time to notice.
        bench.orders.replace(Vec::new(), clock::now()).unwrap();
        bench.look(2000);
        bench.look(17_000);
        assert!(!helper.lock().unwrap().killed);
        bench.look(17_001);
        assert!(helper.lock().unwrap().killed);
        // It is gone; ended by the agent itself, that is no failure to report, and nothing is started in its place.
        bench.look(18_000);
        bench.look(60_000);
        assert_eq!(bench.stage.sessions(), [1]);
        assert!(bench.events().is_empty());
        // Wanted again within the time it was given: the helper stays.
        bench.order_for(SECOND, "");
        bench.look(61_000);
        let second = bench.stage.helper(1);
        bench.orders.replace(Vec::new(), clock::now()).unwrap();
        bench.look(62_000);
        bench.order_for(SECOND, "");
        bench.look(70_000);
        bench.orders.replace(Vec::new(), clock::now()).unwrap();
        bench.look(80_000);
        bench.look(90_000);
        assert!(!second.lock().unwrap().killed, "the time to notice did not start anew");
        std::fs::remove_dir_all(&bench.root).unwrap();
    }

    #[test]
    fn a_helper_that_fails_is_reported_at_most_once_in_ten_minutes_and_started_again_after_a_pause() {
        let mut bench = Bench::new("supervisor-failed");
        *bench.present.lock().unwrap() = vec![logon(1, 10, "ivanov", true)];
        bench.order_for(FIRST, "");
        bench.look(1000);
        bench.stage.helper(1).lock().unwrap().exit = Some(3);
        bench.look(2000);
        assert_eq!(bench.events(), [("agent.capability_error".to_string(), json!({"channel": "watch", "reason": "capture_helper_exit", "code": 3}))]);
        // Not in a tight loop: the next start waits fifteen seconds from the last one.
        bench.look(15_000);
        assert_eq!(bench.stage.sessions(), [1]);
        bench.look(16_000);
        assert_eq!(bench.stage.sessions(), [1, 1]);
        // It fails again, and then cannot be started at all: the server has heard of it already.
        bench.stage.helper(1).lock().unwrap().exit = Some(3);
        *bench.stage.refuse.lock().unwrap() = Some(5);
        bench.look(17_000);
        bench.look(40_000);
        assert_eq!(bench.events().len(), 1);
        // Ten minutes after the first report the server hears how it stands now: the helper cannot be started,
        // and the system says why.
        bench.look(602_000);
        assert_eq!(bench.events().len(), 2);
        assert_eq!(bench.events()[1], ("agent.capability_error".to_string(), json!({"channel": "watch", "reason": "capture_helper_start", "code": 5})));
        // A helper that ends with code 0 has nothing more to record: no report.
        *bench.stage.refuse.lock().unwrap() = None;
        bench.look(1_300_000);
        bench.stage.helper(1).lock().unwrap().exit = Some(0);
        bench.look(1_301_000);
        assert_eq!(bench.events().len(), 2);
        std::fs::remove_dir_all(&bench.root).unwrap();
    }

    #[test]
    fn a_recording_whose_helper_vanished_is_closed_in_the_journal() {
        let mut bench = Bench::new("supervisor-abandoned");
        let unit = RecordingRef::of_order(FIRST);
        // Left by a helper of the agent before a power cut.
        bench.spool.mark_active(&unit, 6, clock::now() - time::Duration::minutes(3)).unwrap();
        bench.look(1000);
        let waiting = bench.spool.pending().unwrap();
        assert_eq!(waiting.len(), 1);
        assert_eq!(bench.spool.read_activity(&waiting[0].path).unwrap()[0].kind, "stopped");
        // The marker of a helper that runs is left alone.
        *bench.present.lock().unwrap() = vec![logon(1, 10, "ivanov", true)];
        bench.order_for(SECOND, "");
        bench.look(2000);
        bench.spool.mark_active(&RecordingRef::of_order(SECOND), 1, clock::now()).unwrap();
        bench.look(3000);
        assert_eq!(bench.spool.pending().unwrap().len(), 1);
        std::fs::remove_dir_all(&bench.root).unwrap();
    }

    #[test]
    fn an_order_that_ran_out_stops_being_recorded_without_the_server() {
        let mut bench = Bench::new("supervisor-expired");
        *bench.present.lock().unwrap() = vec![logon(1, 10, "ivanov", true)];
        let soon = clock::now() + time::Duration::milliseconds(300);
        bench.orders.replace(parse_orders(&json!([{"order_id": FIRST, "username": "ivanov", "expires_at": clock::iso(soon)}])), clock::now()).unwrap();
        bench.look(1000);
        assert_eq!(bench.stage.sessions(), [1]);
        std::thread::sleep(Duration::from_millis(350));
        bench.look(2000);
        assert!(bench.orders.orders().is_empty(), "an order past its term stayed in force");
        assert!(!bench.stage.helper(1).lock().unwrap().killed);
        bench.look(18_000);
        assert!(bench.stage.helper(1).lock().unwrap().killed);
        std::fs::remove_dir_all(&bench.root).unwrap();
    }

    #[test]
    fn when_the_agent_stops_the_helpers_are_asked_to_end_and_the_open_sessions_are_closed() {
        let mut bench = Bench::new("supervisor-stop");
        *bench.present.lock().unwrap() = vec![logon(1, 10, "ivanov", true), logon(2, 20, "SRV\\admin", true)];
        bench.order_for(FIRST, "ivanov");
        bench.sessions.set_policy(SessionPolicy::parse(&json!({"scope": "privileged", "accounts": ["admin"]})), clock::now()).unwrap();
        bench.look(1000);
        let (first, second) = (bench.stage.helper(1), bench.stage.helper(2));
        // One helper ends when asked; the other does not react.
        first.lock().unwrap().exit = Some(0);
        let before = bench.spool.signal_time("stop");
        let stop = StopToken::new();
        stop.stop();
        let Bench { root, sessions, spool, supervisor, .. } = bench;
        supervisor.run(&stop);
        assert!(spool.signal_time("stop") != before, "the helpers were not asked to end");
        assert!(first.lock().unwrap().asked_to_end && !first.lock().unwrap().killed);
        assert!(second.lock().unwrap().asked_to_end && second.lock().unwrap().killed, "a helper outlived the agent");
        let ends = sessions.pending_reports(clock::now(), Duration::from_secs(60), 50);
        assert_eq!(ends.len(), 1);
        assert_eq!(ends[0].end_reason, "agent_stop");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The one start of a real process: this very program of checks with the argument of the helper, in the
    /// session of the person who runs them. The harness of the checks does not know the argument and ends at
    /// once with an error — which is all that is asked of it here.
    #[test]
    fn a_helper_is_started_in_the_session_of_this_process_and_its_end_is_seen_with_its_code() {
        let root = scratch("supervisor-start");
        let mut helper = OwnProgram.start(wts::current(), &root).unwrap();
        assert!(helper.wait(Duration::from_secs(60)), "the helper did not end");
        assert!(helper.exit_code().is_some_and(|code| code != 0));
        helper.kill();
        std::fs::remove_dir_all(&root).unwrap();
    }
}
