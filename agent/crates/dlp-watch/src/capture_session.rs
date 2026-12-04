//! The capture helper: «dlp-agent.exe --capture-session {process id of the agent}». The agent starts one inside
//! each interactive session it must record (see [`crate::supervisor`]): a person under an order of special
//! control, an administrator of a protected server, the session the officer watches live. It is an ordinary
//! process that Task Manager shows. It reads its recording units from `watch.bin` (orders) and `sessions.bin`
//! (server sessions), takes the frames, keeps the journal of programs and windows and puts both into the spool
//! (see [`crate::spool`]); it never talks to the server. It ends by itself when no unit covers its session any
//! more, when the session is no longer the active one, when the agent asks it to stop and when the process of
//! the agent is gone.
//!
//! What the helper decides is written against two small interfaces — the desktop it looks at and the sign it
//! shows — so the decisions are checked without a screen; [`crate::screen`] and [`crate::indicator`] stand
//! behind them in the real helper.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use ring::digest;
use time::OffsetDateTime;

use dlp_core::{clock, texts};

use crate::live::{self, LiveFrameInfo, LiveRequest};
use crate::orders::{self, WatchOrder, WatchState};
use crate::picture::CapturedFrame;
use crate::sessions::SessionState;
use crate::spool::{clip, ActivityItem, CaptureHealth, FrameInfo, RecordingRef, RecordingUnit, WatchSpool};

/// The pause between two looks at the session…
const TICK: Duration = Duration::from_millis(500);
/// …and while the officer watches: a picture is due every half second or so.
const LIVE_TICK: Duration = Duration::from_millis(100);
const RELOAD_MILLISECONDS: u64 = 2000;
/// A file of settings that cannot be read for this long (the agent is replacing it) is taken to hold nothing.
const SETTINGS_GRACE_MILLISECONDS: u64 = 30_000;
const TITLE_SETTLE_MILLISECONDS: u64 = 1500;
const JOURNAL_FLUSH_MILLISECONDS: u64 = 15_000;
const MARKER_MILLISECONDS: u64 = 10_000;
const MEASURE_MILLISECONDS: u64 = 20_000;
const FRAME_SIGNALS: [&str; 3] = ["policy", "media", "print"];

const RECORDING_CAPTION: &str = "Ведётся запись экрана (особый контроль)";
const LIVE_CAPTION: &str = "Экран просматривается службой ИБ (контроль)";

/// The window the person is working in: its handle (0 when there is none), the name of the program in lower
/// case and the title.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActiveWindow {
    pub handle: isize,
    pub process: String,
    pub title: String,
    /// The site of the page the window shows (WT-06), empty for any other window.
    pub site: String,
}

/// The window with the site of the page it shows, when it shows the page the browser extension reported (WT-06).
fn with_site(mut window: ActiveWindow, spool: &WatchSpool) -> ActiveWindow {
    if !window.title.is_empty() {
        window.site = orders::page_site(&window.title, spool.active_page().as_ref());
    }
    window
}

/// What the helper sees of the session it runs in. Read by polling; nothing is hooked or injected, and nothing
/// reads the keyboard, the microphone or the camera.
pub trait Desktop {
    /// Whether the session is the one its person works in right now.
    fn session_active(&mut self) -> bool;
    /// The window in front.
    fn probe(&mut self) -> ActiveWindow;
    /// False while another desktop has the input: the lock screen, a UAC prompt, a screen saver. The work of
    /// the person is not on screen then, so no picture is taken.
    fn user_desktop_shown(&mut self) -> bool;
    /// A picture of every monitor.
    fn capture_all(&mut self) -> io::Result<Vec<CapturedFrame>>;
    /// A picture of the monitor that holds the window (the primary one when there is none).
    fn capture_live(&mut self, window: isize) -> io::Result<CapturedFrame>;
    /// The processor time this process has used so far.
    fn processor_time(&mut self) -> Duration;
}

/// The sign that tells the person the screen is being recorded or watched (WT-12).
pub trait Sign {
    fn set(&mut self, show: bool, text: &str) -> io::Result<()>;
}

/// What the helper remembers about one recording unit while it records it.
struct Recorder {
    unit: RecordingUnit,
    /// The interval in use: the ordered one, or longer while the processor is spared (WT-13).
    interval: i32,
    /// WT-14: the fingerprint of the last picture of each monitor; a picture taken by the pace that shows the
    /// same is not kept again.
    last_picture: HashMap<i32, [u8; 32]>,
    next_frame: u64,
    last_hourly_slot: Option<i64>,
    next_hourly_attempt: u64,
    last_window_frame: u64,
    window_frame_pending: bool,
    paused: bool,
    window: isize,
    program: String,
    title: String,
    unsettled_title: Option<String>,
    unsettled_since: u64,
    journal: Vec<ActivityItem>,
    journal_since: u64,
    marked_at: u64,
    health: CaptureHealth,
    marked_health: Option<CaptureHealth>,
}

impl Recorder {
    fn new(unit: RecordingUnit, last_hourly_slot: Option<i64>, now: u64) -> Recorder {
        Recorder {
            interval: unit.interval_seconds,
            unit,
            last_picture: HashMap::new(),
            next_frame: now,
            last_hourly_slot,
            next_hourly_attempt: now,
            last_window_frame: now,
            window_frame_pending: false,
            paused: false,
            window: 0,
            program: String::new(),
            title: String::new(),
            unsettled_title: None,
            unsettled_since: 0,
            journal: Vec::new(),
            journal_since: 0,
            marked_at: now,
            health: CaptureHealth::Failed,
            marked_health: None,
        }
    }

    fn note(&mut self, kind: &str, process: &str, title: &str, now: u64) {
        self.note_at(kind, process, title, now, clock::now());
    }

    fn note_at(&mut self, kind: &str, process: &str, title: &str, now: u64, moment: OffsetDateTime) {
        if self.journal.is_empty() {
            self.journal_since = now;
        }
        let moment = self.unit.expires_at.map_or(moment, |end| moment.min(end));
        self.journal.push(ActivityItem::at(moment, kind, process, &clip(title)));
    }

    fn seen(&mut self, window: &ActiveWindow) {
        self.window = window.handle;
        self.program.clone_from(&window.process);
        self.title.clone_from(&window.title);
        self.unsettled_title = None;
    }

    /// WT-04, WT-06: the journal of the unit and its pause while a window that must not be recorded is in front.
    fn observe(&mut self, window: &ActiveWindow, now: u64) {
        // No window in front: the person is between two windows or the desktop is locked. Nothing new is known.
        if window.handle == 0 {
            return;
        }
        let excluded = orders::excluded(&self.unit.exclusions, &window.process, &window.title, &window.site);
        if excluded != self.paused {
            self.paused = excluded;
            self.window_frame_pending = !excluded;
            // The entry names the program but never the title of a window that must not be recorded.
            self.note(if excluded { "paused" } else { "resumed" }, &window.process, if excluded { "" } else { &window.title }, now);
            if !excluded {
                self.seen(window);
            }
            return;
        }
        if self.paused {
            return;
        }
        let switched = window.handle != self.window;
        if window.process != self.program {
            self.note("app", &window.process, &window.title, now);
            self.seen(window);
        } else if window.title != self.title {
            // Another window is journaled at once. A title that keeps changing inside one window (a counter,
            // a figure of progress) is journaled when it has stood still for a moment.
            if self.unsettled_title.as_deref() != Some(window.title.as_str()) {
                self.unsettled_title = Some(window.title.clone());
                self.unsettled_since = now;
            }
            if switched || now.saturating_sub(self.unsettled_since) >= TITLE_SETTLE_MILLISECONDS {
                self.note("window", &window.process, &window.title, now);
                self.seen(window);
            }
        } else {
            self.unsettled_title = None;
        }
        if switched {
            // The window found when recording starts is not a change; the first frame is taken anyway.
            self.window_frame_pending |= self.window != 0;
            self.window = window.handle;
        }
    }
}

/// The ceiling of the processor share: administrators may lower it on weak computers (`DLP_WATCH_CPU_PERCENT`);
/// it cannot be raised above the limit of WT-13.
pub fn cpu_limit(named: Option<&str>) -> f64 {
    named.and_then(|percent| percent.trim().parse::<f64>().ok()).filter(|percent| percent.is_finite()).map_or(orders::CPU_LIMIT_PERCENT, |percent| percent.clamp(0.1, orders::CPU_LIMIT_PERCENT))
}

/// The session the helper runs in, as it found it when it started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperSession {
    /// The number Terminal Services give the session.
    pub session: u32,
    /// The service process that launched this helper.
    pub agent_pid: u32,
    /// The account logged on, without its domain.
    pub user: String,
    /// The moment of the logon as a FILETIME: with the number it names the logon in `sessions.bin`.
    pub logon_ticks: i64,
}

pub struct CaptureSession<D: Desktop, S: Sign> {
    root: PathBuf,
    spool: WatchSpool,
    here: HelperSession,
    cpu_limit: f64,
    processors: f64,
    desktop: D,
    sign: S,
    recorders: Vec<Recorder>,
    signals: [Option<SystemTime>; FRAME_SIGNALS.len()],
    stop_signal: Option<SystemTime>,
    last_orders: Vec<WatchOrder>,
    /// Live control: the request of the agent while the officer watches, and when the next picture is due.
    live: Option<LiveRequest>,
    session_active: bool,
    live_next_at: u64,
    live_written: bool,
    measured_cpu: Duration,
    measured_at: u64,
    measure_at: u64,
    settings_read_at: u64,
    reload_at: u64,
}

impl<D: Desktop, S: Sign> CaptureSession<D, S> {
    /// `now`: the tick counter of the process ([`clock::ticks`]) at this moment; every later call takes it too.
    pub fn new(root: &Path, here: HelperSession, cpu_limit: f64, processors: usize, mut desktop: D, sign: S, now: u64) -> io::Result<Self> {
        let spool = WatchSpool::new(root)?;
        Ok(CaptureSession {
            root: root.to_path_buf(),
            here,
            cpu_limit,
            processors: processors.max(1) as f64,
            recorders: Vec::new(),
            // Only a signal given after this moment is a request to this helper.
            signals: FRAME_SIGNALS.map(|kind| spool.signal_time(kind)),
            stop_signal: spool.signal_time("stop"),
            spool,
            last_orders: Vec::new(),
            live: None,
            session_active: true,
            live_next_at: 0,
            live_written: false,
            measured_cpu: desktop.processor_time(),
            measured_at: now,
            measure_at: now + MEASURE_MILLISECONDS,
            settings_read_at: now,
            reload_at: 0,
            desktop,
            sign,
        })
    }

    /// Whether the agent has asked every helper to end since this one started.
    pub fn stop_asked(&self) -> bool {
        self.spool.signal_time("stop") != self.stop_signal
    }

    /// Records until nothing covers the session any more, the agent asks to stop or `agent_alive` says the
    /// agent is gone; then takes the sign down and closes the journals.
    pub fn run(&mut self, agent_alive: impl Fn() -> bool) -> io::Result<()> {
        let mut recorded = Ok(());
        while agent_alive() && !self.stop_asked() {
            match self.turn(clock::ticks()) {
                Ok(Some(pause)) => std::thread::sleep(pause),
                Ok(None) => break,
                Err(error) => {
                    recorded = Err(error);
                    break;
                }
            }
        }
        let finished = self.finish(clock::ticks());
        recorded.and(finished)
    }

    /// One look at the session. `Ok(None)`: no unit covers the session and nobody watches it — the helper ends.
    /// Otherwise the pause before the next look.
    pub fn turn(&mut self, now: u64) -> io::Result<Option<Duration>> {
        self.turn_at(now, clock::now())
    }

    fn turn_at(&mut self, now: u64, moment: OffsetDateTime) -> io::Result<Option<Duration>> {
        let begun = Instant::now();
        if now >= self.reload_at || self.recorders.iter().any(|recorder| !recorder.unit.in_effect(moment)) {
            self.reload(now, moment)?;
            self.reload_at = now + RELOAD_MILLISECONDS;
        }
        // A request that cannot be read this very moment (the agent is renewing it) keeps the one known until
        // its own term; a missing request means the viewing is over.
        self.live = if self.session_active { live::read_request(&self.root, moment, self.live.as_ref()) } else { None };
        // On a computer with several sessions only the session the officer watches shows its screen.
        if self.live.as_ref().is_some_and(|request| request.session.is_some_and(|shown| shown != self.here.session)) {
            self.live = None;
        }
        if self.recorders.is_empty() && self.live.is_none() {
            return Ok(None);
        }
        let window = self.look();
        let desktop_shown = self.desktop.user_desktop_shown();
        for recorder in &mut self.recorders {
            recorder.observe(&window, now);
            if !desktop_shown {
                recorder.health = CaptureHealth::Locked;
            } else if recorder.paused {
                recorder.health = CaptureHealth::Paused;
            } else if matches!(recorder.health, CaptureHealth::Locked | CaptureHealth::Paused) {
                recorder.next_frame = now;
            }
        }
        // Put the notice up before taking the first frame. An indicator failure stops the helper.
        let recording = desktop_shown && self.recorders.iter().any(|recorder| recorder.unit.show_indicator && !recorder.paused);
        let watched = self.live.as_ref().is_some_and(|request| request.show_indicator);
        self.sign.set(recording || watched, &texts::say(if recording { RECORDING_CAPTION } else { LIVE_CAPTION }, &[]))?;
        self.take_frames(&window, now, moment, desktop_shown, begun)?;
        self.take_live(&window, now, begun);
        if now >= self.measure_at && !self.recorders.is_empty() {
            self.throttle(now);
            // A period must hold several captures, or the measured share swings with their number.
            let longest = self.recorders.iter().map(|recorder| recorder.interval).max().unwrap_or(0);
            self.measure_at = now + MEASURE_MILLISECONDS.max(4000 * u64::try_from(longest).unwrap_or(0));
        }
        for recorder in &mut self.recorders {
            Self::keep(&self.spool, &self.here, recorder, now, moment)?;
        }
        Ok(Some(if self.live.is_some() { LIVE_TICK } else { TICK }))
    }

    /// The window in front, with the site of the page it shows (WT-06).
    fn look(&mut self) -> ActiveWindow {
        with_site(self.desktop.probe(), &self.spool)
    }

    /// The end of the helper: the sign goes, the live pictures of this session go, every journal gets its «stopped».
    pub fn finish(&mut self, now: u64) -> io::Result<()> {
        let hidden = self.sign.set(false, "");
        live::delete_frames(&self.root, self.here.session);
        let mut closed = Ok(());
        let moment = clock::now();
        for recorder in std::mem::take(&mut self.recorders) {
            closed = closed.and(Self::end(&self.spool, self.here.session, recorder, now, moment));
        }
        hidden.and(closed)
    }

    /// Brings the recorders in line with the units that cover this session right now (orders and server sessions).
    fn reload(&mut self, now: u64, moment: OffsetDateTime) -> io::Result<()> {
        let mut units: Vec<RecordingUnit> = Vec::new();
        // A session its person switched away from or disconnected shows nothing; the agent starts a new helper
        // when it is active again.
        self.session_active = self.desktop.session_active();
        if self.session_active {
            let cached = WatchState::try_load(&self.root, moment);
            if let Some(read) = &cached {
                self.settings_read_at = now;
                self.last_orders.clone_from(read);
            }
            // A momentary failure to read watch.bin (the agent is replacing it) keeps the known orders for a while.
            let known = cached.unwrap_or_else(|| if now.saturating_sub(self.settings_read_at) < SETTINGS_GRACE_MILLISECONDS { self.last_orders.clone() } else { Vec::new() });
            for order in orders::matching(&known, &self.here.user, moment) {
                let unit = RecordingRef::of_order(&order.order_id);
                if units.iter().all(|listed| listed.unit != unit) {
                    units.push(RecordingUnit {
                        unit,
                        interval_seconds: order.interval_seconds,
                        starts_at: order.starts_at,
                        expires_at: Some(order.expires_at),
                        hourly_snapshots: order.hourly_snapshots,
                        show_indicator: order.show_indicator,
                        exclusions: order.exclusions.clone(),
                    });
                }
            }
            units.extend(SessionState::for_helper(&self.root, self.here.session, self.here.logon_ticks, moment));
        }
        let (kept, ended): (Vec<Recorder>, Vec<Recorder>) = std::mem::take(&mut self.recorders).into_iter().partition(|recorder| units.iter().any(|unit| unit.unit == recorder.unit.unit));
        self.recorders = kept;
        for recorder in ended {
            Self::end(&self.spool, self.here.session, recorder, now, moment)?;
        }
        for unit in units {
            if let Some(recorder) = self.recorders.iter_mut().find(|recorder| recorder.unit.unit == unit.unit) {
                // The settings of a running unit can change: the exclusions, the indicator, the interval.
                if recorder.unit.interval_seconds != unit.interval_seconds {
                    recorder.interval = unit.interval_seconds;
                }
                recorder.unit = unit;
                continue;
            }
            let last_hourly_slot = if unit.hourly_snapshots {
                self.spool.last_hourly_slot(&unit.unit, self.here.session, self.here.logon_ticks)
            } else {
                None
            };
            let mut recorder = Recorder::new(unit, last_hourly_slot, now);
            recorder.note("started", "", "", now);
            self.recorders.push(recorder);
        }
        Ok(())
    }

    /// WT-03: one capture of all monitors serves every unit that is due at this moment.
    fn take_frames(&mut self, window: &ActiveWindow, now: u64, moment: OffsetDateTime, desktop_shown: bool, begun: Instant) -> io::Result<()> {
        let mut signal = None;
        for (seen, kind) in self.signals.iter_mut().zip(FRAME_SIGNALS) {
            let given = self.spool.signal_time(kind);
            if given != *seen {
                *seen = given;
                signal = signal.or(Some(kind));
            }
        }
        if !desktop_shown {
            return Ok(());
        }
        let mut due = Vec::new();
        for (index, recorder) in self.recorders.iter().enumerate().filter(|(_, recorder)| !recorder.paused) {
            let gap = orders::window_frame_gap(recorder.unit.interval_seconds, recorder.interval);
            let window_changed = recorder.window_frame_pending && i64::try_from(now.saturating_sub(recorder.last_window_frame)).unwrap_or(i64::MAX) >= gap;
            let hourly = recorder
                .unit
                .starts_at
                .filter(|start| recorder.unit.hourly_snapshots && moment >= *start && now >= recorder.next_hourly_attempt)
                .map(|start| (moment - start).whole_hours())
                .filter(|slot| recorder.last_hourly_slot.is_none_or(|last| *slot > last));
            let trigger = signal.or(window_changed.then_some("window")).or((hourly.is_none() && now >= recorder.next_frame).then_some("interval"));
            if trigger.is_some() || hourly.is_some() {
                due.push((index, trigger, hourly));
            }
        }
        if due.is_empty() {
            return Ok(());
        }
        let frames = match self.desktop.capture_all() {
            Ok(frames) if frames.first().is_some_and(|frame| frame.monitors as usize == frames.len()) => frames,
            _ => {
                // The desktop may have gone away during capture. Retry a due hourly checkpoint
                // promptly even if the normal recording interval has grown.
                for (index, _, _) in due {
                    let recorder = &mut self.recorders[index];
                    recorder.health = CaptureHealth::Failed;
                    recorder.next_frame = now + step(recorder.interval);
                    recorder.next_hourly_attempt = recorder.next_frame.min(now + 5000);
                }
                return Ok(());
            }
        };
        if !self.desktop.user_desktop_shown() {
            for (index, _, _) in due {
                self.recorders[index].health = CaptureHealth::Locked;
            }
            return Ok(());
        }
        // WT-06: a window that must not be recorded may have come to the front while the picture was taken.
        let after = self.look();
        let done = moment + time::Duration::try_from(begun.elapsed()).unwrap_or(time::Duration::ZERO);
        let captured_at = clock::iso(moment);
        for (index, trigger, hourly) in due {
            let recorder = &mut self.recorders[index];
            if !recorder.unit.in_effect(done) {
                continue;
            }
            if after.handle != 0 && orders::excluded(&recorder.unit.exclusions, &after.process, &after.title, &after.site) {
                recorder.health = CaptureHealth::Paused;
                continue;
            }
            let hourly = hourly
                .map(|slot| self.spool.reserve_hourly_slot(&recorder.unit.unit, self.here.session, self.here.logon_ticks, slot).map(|seed| (slot, seed)))
                .transpose()?;
            for frame in &frames {
                // A screen that did not change since the last picture is not kept again (continuous recording at
                // a picture a second would otherwise fill the spool with copies); the player shows the previous one.
                let mut picture = [0u8; 32];
                picture.copy_from_slice(digest::digest(&digest::SHA256, &frame.jpeg).as_ref());
                let same = recorder.last_picture.get(&frame.monitor) == Some(&picture);
                for trigger in trigger.into_iter().chain(hourly.map(|_| "hourly")) {
                    if same && trigger == "interval" {
                        continue;
                    }
                    let info = FrameInfo {
                        frame_id: if let Some((_, seed)) = hourly.filter(|_| trigger == "hourly") {
                            let mut bytes = seed.into_bytes();
                            // The seed is unique per device, order, logon and hour.
                            bytes[15] = frame.monitor as u8;
                            uuid::Uuid::from_bytes(bytes).to_string()
                        } else {
                            uuid::Uuid::new_v4().to_string()
                        },
                        captured_at: captured_at.clone(),
                        trigger: trigger.to_string(),
                        monitor: frame.monitor,
                        monitors: frame.monitors,
                        username: self.here.user.clone(),
                        process: window.process.clone(),
                        window_title: clip(&window.title),
                        width: frame.width,
                        height: frame.height,
                    };
                    self.spool.add_frame(&recorder.unit.unit, &info, &frame.jpeg)?;
                }
                recorder.last_picture.insert(frame.monitor, picture);
            }
            if let Some((slot, seed)) = hourly {
                self.spool.complete_hourly_slot(&recorder.unit.unit, self.here.session, self.here.logon_ticks, slot, seed)?;
                recorder.last_hourly_slot = Some(slot);
            }
            recorder.health = CaptureHealth::Recording;
            if recorder.window_frame_pending {
                recorder.window_frame_pending = false;
                recorder.last_window_frame = now;
            }
            if now >= recorder.next_frame {
                // The ordered pace counts from the moment the frame was due, not from the look that took it;
                // after a pause the count starts anew.
                let step = step(recorder.interval);
                recorder.next_frame = if recorder.next_frame + step > now { recorder.next_frame + step } else { now + step };
            }
        }
        Ok(())
    }

    /// Live control: the newest picture of the desktop for the officer who watches now. Nothing is shown while
    /// another desktop has the input (the lock screen, UAC) or a window that must not be recorded is in front;
    /// the title of such a window is not passed on either. The pause between pictures grows with the time a
    /// capture takes, so a slow computer is not loaded with more than about a fifth of one processor core.
    fn take_live(&mut self, window: &ActiveWindow, now: u64, begun: Instant) {
        let Some(request) = &self.live else {
            if self.live_written {
                live::delete_frames(&self.root, self.here.session);
                self.live_written = false;
            }
            return;
        };
        if now < self.live_next_at {
            return;
        }
        let moment = clock::now_iso();
        let mut shot = None;
        let state = if !self.desktop.user_desktop_shown() {
            "locked"
        } else if window.handle != 0 && orders::excluded(&request.exclusions, &window.process, &window.title, &window.site) {
            "paused"
        } else {
            match self.desktop.capture_live(window.handle) {
                Ok(taken) => {
                    let after = with_site(self.desktop.probe(), &self.spool);
                    if after.handle != 0 && orders::excluded(&request.exclusions, &after.process, &after.title, &after.site) {
                        "paused"
                    } else {
                        shot = Some(taken);
                        "streaming"
                    }
                }
                // The desktop went away between the check and the capture (a lock, a change of the display), or
                // the capture itself failed on a desktop that is shown.
                Err(_) if self.desktop.user_desktop_shown() => "failed",
                Err(_) => "locked",
            }
        };
        let took = u64::try_from(begun.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.live_next_at = now + u64::try_from(request.interval_ms).unwrap_or(0).max(took.saturating_mul(3));
        let shown = state == "streaming";
        let info = LiveFrameInfo {
            state: state.to_string(),
            captured_at: moment,
            process: if shown || state == "paused" { window.process.clone() } else { String::new() },
            window_title: if shown { clip(&window.title) } else { String::new() },
            width: shot.as_ref().map_or(0, |taken| taken.width),
            height: shot.as_ref().map_or(0, |taken| taken.height),
            monitor: shot.as_ref().map_or(0, |taken| taken.monitor),
            monitors: shot.as_ref().map_or(0, |taken| taken.monitors),
        };
        // A picture that could not be written is just one picture fewer; the next one follows in half a second.
        live::write_frame(&self.root, self.here.session, &info, shot.as_ref().map(|taken| taken.jpeg.as_slice()));
        self.live_written = true;
    }

    /// WT-13: measures the share of the processor this process took since the last call and adjusts the intervals.
    fn throttle(&mut self, now: u64) {
        let used = self.desktop.processor_time();
        let elapsed = now.saturating_sub(self.measured_at).max(1) as f64 / 1000.0;
        // The share of the whole computer, the figure Task Manager shows for a process.
        let percent = 100.0 * used.saturating_sub(self.measured_cpu).as_secs_f64() / (elapsed * self.processors);
        self.measured_cpu = used;
        self.measured_at = now;
        for recorder in &mut self.recorders {
            let next = orders::next_interval(recorder.unit.interval_seconds, recorder.interval, percent, self.cpu_limit);
            // The journal entry has no field of its own for the figures; they go into the title.
            if next > recorder.interval {
                recorder.note("throttled", "", &format!("interval {next} s, cpu {percent:.2}%"), now);
            }
            recorder.interval = next;
        }
    }

    /// Hands the collected journal entries to the spool in batches and refreshes the «recording» marker.
    fn keep(spool: &WatchSpool, here: &HelperSession, recorder: &mut Recorder, now: u64, moment: OffsetDateTime) -> io::Result<()> {
        let waited = now.saturating_sub(recorder.journal_since) >= JOURNAL_FLUSH_MILLISECONDS;
        if recorder.journal.len() >= WatchSpool::ACTIVITY_BATCH || (!recorder.journal.is_empty() && waited) {
            spool.add_activity(&recorder.unit.unit, &recorder.journal)?;
            recorder.journal.clear();
        }
        if recorder.marked_health != Some(recorder.health) || now.saturating_sub(recorder.marked_at) >= MARKER_MILLISECONDS {
            spool.mark_recording(&recorder.unit.unit, here.session, here.agent_pid, moment, &here.user, recorder.health)?;
            recorder.marked_at = now;
            recorder.marked_health = Some(recorder.health);
        }
        Ok(())
    }

    fn end(spool: &WatchSpool, session: u32, mut recorder: Recorder, now: u64, moment: OffsetDateTime) -> io::Result<()> {
        recorder.note_at("stopped", "", "", now, moment);
        spool.add_activity(&recorder.unit.unit, &recorder.journal)?;
        spool.unmark(&recorder.unit.unit, session)
    }
}

/// The interval in the unit of the tick counter.
fn step(interval_seconds: i32) -> u64 {
    u64::try_from(interval_seconds).unwrap_or(0) * 1000
}

/// The whole of the `--capture-session` mode of the program: records the session this process runs in until
/// the agent (`agent_process`, its process id) no longer needs it. The exit code: 0 — nothing covers the session
/// any more; 2 — started without the data folder; 3 — recording failed (the agent reports it to the server and
/// decides whether to start the helper again).
#[cfg(windows)]
pub fn run(agent_process: u32) -> i32 {
    let Some(root) = std::env::var_os("DLP_AGENT_DATA").filter(|root| !root.is_empty()).map(PathBuf::from) else { return 2 };
    // The boundary of the process: whatever went wrong (no access to the spool, a failure of the display), the
    // helper ends with a code, never with a dialog on the desktop of the person.
    match std::panic::catch_unwind(|| record(&root, agent_process)) {
        Ok(Ok(())) => 0,
        _ => 3,
    }
}

/// Records the session of this process for the agent with that process id, with the data folder `root`.
#[cfg(windows)]
fn record(root: &Path, agent_process: u32) -> io::Result<()> {
    let agent = crate::process::Process::open(agent_process)?;
    crate::screen::use_physical_pixels();
    let session = crate::wts::current();
    let here = HelperSession { session, agent_pid: agent_process, user: crate::wts::user(session), logon_ticks: crate::wts::logon_ticks(session) };
    let limit = cpu_limit(std::env::var("DLP_WATCH_CPU_PERCENT").ok().as_deref());
    let processors = std::thread::available_parallelism().map_or(1, |count| count.get());
    let desktop = crate::screen::SystemDesktop::new(session);
    let mut helper = CaptureSession::new(root, here, limit, processors, desktop, crate::indicator::RecordingIndicator::new(), clock::ticks())?;
    helper.run(|| !agent.exited())
}

/// Screens are recorded on Windows only; elsewhere the mode ends at once.
#[cfg(not(windows))]
pub fn run(_agent_process: u32) -> i32 {
    3
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::spool::{Entry, EntryKind};
    use crate::testing::{scratch, FIRST, SECOND};
    use dlp_core::fsx;
    use serde_json::json;

    /// A desktop the check arranges: which window is in front, what the monitors show, what goes wrong.
    struct Staged {
        active: bool,
        window: ActiveWindow,
        /// The window that comes to the front while a picture is being taken.
        intruder: Option<ActiveWindow>,
        shown: bool,
        monitors: Vec<Vec<u8>>,
        failing: bool,
        captures: usize,
        cpu: Duration,
    }

    impl Staged {
        fn new() -> Staged {
            Staged { active: true, window: window(100, "winword.exe", "Отчёт.docx - Word"), intruder: None, shown: true, monitors: vec![vec![0xFF, 0xD8, 0xFF, 1]], failing: false, captures: 0, cpu: Duration::ZERO }
        }

        fn frame(&self, monitor: usize) -> CapturedFrame {
            CapturedFrame { monitor: monitor as i32, monitors: self.monitors.len() as i32, width: 1920, height: 1080, jpeg: self.monitors[monitor].clone() }
        }

        fn captured(&mut self) -> io::Result<()> {
            self.captures += 1;
            if let Some(intruder) = self.intruder.take() {
                self.window = intruder;
            }
            if self.failing {
                Err(io::Error::other("the desktop went away"))
            } else {
                Ok(())
            }
        }
    }

    impl Desktop for Staged {
        fn session_active(&mut self) -> bool {
            self.active
        }
        fn probe(&mut self) -> ActiveWindow {
            self.window.clone()
        }
        fn user_desktop_shown(&mut self) -> bool {
            self.shown
        }
        fn capture_all(&mut self) -> io::Result<Vec<CapturedFrame>> {
            self.captured()?;
            Ok((0..self.monitors.len()).map(|monitor| self.frame(monitor)).collect())
        }
        fn capture_live(&mut self, _window: isize) -> io::Result<CapturedFrame> {
            self.captured()?;
            Ok(self.frame(0))
        }
        fn processor_time(&mut self) -> Duration {
            self.cpu
        }
    }

    /// The sign as the check sees it: every change of what the person is told.
    #[derive(Default)]
    struct Told {
        shown: Option<String>,
        changes: Vec<Option<String>>,
        broken: bool,
    }

    impl Sign for Told {
        fn set(&mut self, show: bool, text: &str) -> io::Result<()> {
            if self.broken {
                return Err(io::Error::other("indicator_unavailable"));
            }
            let next = show.then(|| text.to_string());
            if next != self.shown {
                self.shown.clone_from(&next);
                self.changes.push(next);
            }
            Ok(())
        }
    }

    fn window(handle: isize, process: &str, title: &str) -> ActiveWindow {
        ActiveWindow { handle, process: process.into(), title: title.into(), site: String::new() }
    }

    type Helper = CaptureSession<Staged, Told>;

    const SESSION: u32 = 4;

    fn helper(root: &Path) -> Helper {
        // The sign speaks the language of the person at the computer; the checks read it in Russian.
        texts::force(Some("ru"));
        let here = HelperSession { session: SESSION, agent_pid: std::process::id(), user: "ivanov".into(), logon_ticks: 77 };
        CaptureSession::new(root, here, orders::CPU_LIMIT_PERCENT, 4, Staged::new(), Told::default(), 0).unwrap()
    }

    /// Puts orders into `watch.bin` the way the agent does.
    fn order(root: &Path, orders: serde_json::Value) {
        let state = WatchState::new(root, clock::now());
        state.replace(orders::parse_orders(&orders), clock::now()).unwrap();
    }

    fn one_order(interval_seconds: i32) -> serde_json::Value {
        json!([{"order_id": FIRST, "username": "KAZTBU\\Ivanov", "interval_seconds": interval_seconds, "expires_at": clock::iso(clock::now() + time::Duration::hours(1)),
            "show_indicator": true, "exclusions": {"processes": ["keepass.exe"], "titles": ["интернет-банк"]}}])
    }

    fn waiting(spool: &WatchSpool, kind: EntryKind) -> Vec<Entry> {
        spool.pending().unwrap().into_iter().filter(|entry| entry.kind == kind).collect()
    }

    fn frames(root: &Path) -> Vec<FrameInfo> {
        let spool = WatchSpool::new(root).unwrap();
        waiting(&spool, EntryKind::Frame).iter().map(|entry| spool.read_frame(&entry.path).unwrap().0).collect()
    }

    /// The journal in the spool, as «kind process title».
    fn journal(root: &Path) -> Vec<String> {
        let spool = WatchSpool::new(root).unwrap();
        let mut entries: Vec<ActivityItem> = waiting(&spool, EntryKind::Activity).iter().flat_map(|entry| spool.read_activity(&entry.path).unwrap()).collect();
        entries.sort_by(|a, b| a.at.cmp(&b.at));
        entries.iter().map(|entry| format!("{} {} {}", entry.kind, entry.process, entry.title).trim().to_string()).collect()
    }

    fn marker(root: &Path, folder: &str) -> PathBuf {
        root.join("watch").join("active").join(format!("{folder}.{SESSION}"))
    }

    #[test]
    fn a_session_under_an_order_is_recorded_at_its_pace_and_closed_when_the_order_ends() {
        let root = scratch("helper-order");
        order(&root, one_order(15));
        let mut helper = helper(&root);
        assert_eq!(helper.turn(0).unwrap(), Some(TICK));
        // The first look takes the first frame of every monitor and puts up the sign and the marker.
        let first = frames(&root);
        assert_eq!(first.len(), 1);
        assert_eq!((first[0].trigger.as_str(), first[0].username.as_str(), first[0].process.as_str(), first[0].window_title.as_str()), ("interval", "ivanov", "winword.exe", "Отчёт.docx - Word"));
        assert_eq!((first[0].monitor, first[0].monitors, first[0].width, first[0].height), (0, 1, 1920, 1080));
        assert_eq!(helper.sign.shown.as_deref(), Some(RECORDING_CAPTION));
        assert!(marker(&root, &format!("order-{FIRST}")).exists());
        // Nothing is due before the interval has passed; then the screen has changed and is kept.
        for now in [500, 5000, 14_500] {
            helper.turn(now).unwrap();
        }
        assert_eq!(helper.desktop.captures, 1);
        helper.desktop.monitors[0] = vec![0xFF, 0xD8, 0xFF, 2];
        helper.turn(15_000).unwrap();
        assert_eq!(frames(&root).len(), 2);
        // The order is withdrawn: the helper closes the journal, takes the marker and the sign away and ends.
        order(&root, json!([]));
        assert_eq!(helper.turn(17_000).unwrap(), None);
        helper.finish(17_000).unwrap();
        assert_eq!(journal(&root), ["started", "app winword.exe Отчёт.docx - Word", "stopped"]);
        assert!(!marker(&root, &format!("order-{FIRST}")).exists());
        assert_eq!(helper.sign.changes, [Some(RECORDING_CAPTION.to_string()), None]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_screen_that_did_not_change_is_not_kept_again_by_the_pace_but_a_signal_or_a_new_window_keeps_it() {
        let root = scratch("helper-same");
        order(&root, one_order(1));
        let mut helper = helper(&root);
        helper.desktop.monitors.push(vec![0xFF, 0xD8, 0xFF, 9]);
        helper.turn(0).unwrap();
        assert_eq!(frames(&root).len(), 2, "every monitor is kept");
        // Three seconds of the same screen: pictures are taken and none is kept.
        for now in [1000, 2000, 3000] {
            helper.turn(now).unwrap();
        }
        assert_eq!(helper.desktop.captures, 4);
        assert_eq!(frames(&root).len(), 2);
        // One monitor changes: that one is kept.
        helper.desktop.monitors[1] = vec![0xFF, 0xD8, 0xFF, 10];
        helper.turn(4000).unwrap();
        let kept = frames(&root);
        assert_eq!(kept.len(), 3);
        assert_eq!(kept.iter().filter(|frame| frame.monitor == 1).count(), 2);
        // The agent saw a policy match: the frame of that moment is kept though the screen is the same.
        WatchSpool::new(&root).unwrap().signal("policy");
        helper.turn(4500).unwrap();
        let kept = frames(&root);
        assert_eq!(kept.iter().filter(|frame| frame.trigger == "policy").count(), 2);
        // A document was printed (WT-03): the frame of that moment too.
        WatchSpool::new(&root).unwrap().signal("print");
        helper.turn(4550).unwrap();
        let kept = frames(&root);
        assert_eq!(kept.iter().filter(|frame| frame.trigger == "print").count(), 2);
        // Another window comes to the front: a frame of it, at once, though the pace is not due.
        helper.desktop.window = window(200, "excel.exe", "Ведомость.xlsx - Excel");
        helper.turn(4600).unwrap();
        let kept = frames(&root);
        assert_eq!(kept.iter().filter(|frame| frame.trigger == "window" && frame.process == "excel.exe").count(), 2);
        assert_eq!(kept.len(), 9);
        // A window that changes again within the gap waits for it.
        helper.desktop.window = window(300, "notepad.exe", "Заметки");
        helper.turn(4700).unwrap();
        assert_eq!(frames(&root).iter().filter(|frame| frame.trigger == "window").count(), 2);
        helper.turn(6700).unwrap();
        assert_eq!(frames(&root).iter().filter(|frame| frame.trigger == "window" && frame.process == "notepad.exe").count(), 2);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_hourly_order_keeps_every_monitor_in_all_24_slots_and_survives_a_helper_restart() {
        let root = scratch("helper-hourly-day");
        let start = OffsetDateTime::from_unix_timestamp(clock::now().unix_timestamp()).unwrap();
        let end = start + time::Duration::days(1);
        let mut enabled = one_order(1);
        enabled[0]["starts_at"] = json!(clock::iso(start));
        enabled[0]["expires_at"] = json!(clock::iso(end));
        enabled[0]["hourly_snapshots"] = json!(true);
        order(&root, enabled);

        // A helper could have reserved a slot and exited before all monitor files were written.
        let spool = WatchSpool::new(&root).unwrap();
        let first_seed = spool.reserve_hourly_slot(&RecordingRef::of_order(FIRST), SESSION, 77, 0).unwrap();
        let mut first = helper(&root);
        first.desktop.monitors.push(vec![0xFF, 0xD8, 0xFF, 9]);
        first.turn_at(0, start).unwrap();
        let first_frames = frames(&root);
        assert_eq!(first_frames.iter().filter(|frame| frame.trigger == "hourly").count(), 2);
        for frame in first_frames {
            let frame_id = uuid::Uuid::parse_str(&frame.frame_id).unwrap();
            assert_eq!(frame_id.as_bytes()[..15], first_seed.as_bytes()[..15]);
            assert_eq!(frame_id.as_bytes()[15], frame.monitor as u8);
        }
        first.finish(500).unwrap();

        let mut restarted = helper(&root);
        restarted.desktop.monitors.push(vec![0xFF, 0xD8, 0xFF, 9]);
        restarted.turn_at(0, start + time::Duration::minutes(30)).unwrap();
        assert_eq!(frames(&root).iter().filter(|frame| frame.trigger == "hourly").count(), 2, "a restart duplicated the first slot");
        for hour in 1..24 {
            restarted.turn_at(hour * 3_600_000, start + time::Duration::hours(hour as i64)).unwrap();
        }
        restarted.turn_at(86_399_000, end - time::Duration::seconds(1)).unwrap();
        assert_eq!(restarted.turn_at(86_400_000, end).unwrap(), None);
        let activity: Vec<_> = waiting(&spool, EntryKind::Activity).iter().flat_map(|entry| spool.read_activity(&entry.path).unwrap()).collect();
        assert!(activity.iter().any(|item| item.kind == "stopped" && item.at == clock::iso(end)));
        let snapshots: Vec<_> = frames(&root).into_iter().filter(|frame| frame.trigger == "hourly").collect();
        assert_eq!(snapshots.len(), 48);
        for hour in 0..24 {
            let captured_at = clock::iso(start + time::Duration::hours(hour));
            let mut monitors: Vec<_> = snapshots.iter().filter(|frame| frame.captured_at == captured_at).map(|frame| frame.monitor).collect();
            monitors.sort_unstable();
            assert_eq!(monitors, [0, 1], "wrong monitors for hour {hour}");
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_checkpoint_waits_for_an_available_desktop_and_health_tracks_the_actual_capture() {
        let root = scratch("helper-recording-health");
        let start = OffsetDateTime::from_unix_timestamp(clock::now().unix_timestamp()).unwrap();
        let mut enabled = one_order(1);
        enabled[0]["starts_at"] = json!(clock::iso(start));
        enabled[0]["hourly_snapshots"] = json!(true);
        order(&root, enabled);

        let mut helper = helper(&root);
        let status = |elapsed_ms| {
            let now = start + time::Duration::milliseconds(elapsed_ms);
            helper_status(&root, now)
        };
        helper.desktop.shown = false;
        helper.turn_at(0, start).unwrap();
        assert_eq!(status(0), [CaptureHealth::Locked]);
        assert!(frames(&root).is_empty());

        helper.desktop.shown = true;
        helper.desktop.window = window(10, "keepass.exe", "Excluded app");
        helper.turn_at(500, start + time::Duration::milliseconds(500)).unwrap();
        assert_eq!(status(500), [CaptureHealth::Paused]);
        assert!(frames(&root).is_empty());

        helper.desktop.window = ActiveWindow::default();
        helper.desktop.failing = true;
        helper.turn_at(1000, start + time::Duration::seconds(1)).unwrap();
        // A foreground window must be present to clear the exclusion.
        helper.desktop.window = window(100, "notepad.exe", "");
        helper.turn_at(1500, start + time::Duration::milliseconds(1500)).unwrap();
        assert_eq!(status(1500), [CaptureHealth::Failed]);
        assert!(frames(&root).is_empty());

        helper.desktop.failing = false;
        helper.turn_at(2500, start + time::Duration::milliseconds(2500)).unwrap();
        assert_eq!(status(2500), [CaptureHealth::Recording]);
        assert_eq!(frames(&root).iter().filter(|frame| frame.trigger == "hourly").count(), 1);
        assert!(status(28_000).is_empty(), "a stopped helper marker stayed fresh");
        helper.finish(2500).unwrap();
        assert!(status(2500).is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }

    fn helper_status(root: &Path, now: OffsetDateTime) -> Vec<CaptureHealth> {
        WatchSpool::new(root).unwrap().recording_status(now).unwrap().into_iter().map(|report| report.status).collect()
    }

    #[test]
    fn a_window_that_must_not_be_recorded_pauses_the_recording_and_its_title_stays_out_of_the_journal() {
        let root = scratch("helper-excluded");
        order(&root, one_order(1));
        let mut helper = helper(&root);
        helper.turn(0).unwrap();
        helper.desktop.window = window(200, "keepass.exe", "Пароли.kdbx - KeePass");
        helper.desktop.monitors[0] = vec![0xFF, 0xD8, 0xFF, 2];
        for now in [1000, 2000, 3000] {
            helper.turn(now).unwrap();
        }
        assert_eq!(frames(&root).len(), 1, "an excluded window was recorded");
        assert_eq!(helper.desktop.captures, 1);
        assert_eq!(helper.sign.shown, None, "the sign stayed up while nothing was being recorded");
        // The person goes back to the document: recording resumes with a frame of that window.
        helper.desktop.window = window(100, "winword.exe", "Отчёт.docx - Word");
        helper.turn(4000).unwrap();
        let kept = frames(&root);
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[1].trigger, "window");
        assert_eq!(helper.sign.shown.as_deref(), Some(RECORDING_CAPTION));
        // A page of the bank comes to the front while the picture is being taken: the picture is dropped.
        helper.desktop.monitors[0] = vec![0xFF, 0xD8, 0xFF, 3];
        helper.desktop.intruder = Some(window(300, "chrome.exe", "Вход — Интернет-Банк — Google Chrome"));
        helper.turn(5000).unwrap();
        assert_eq!(helper.desktop.captures, 3);
        assert_eq!(frames(&root).len(), 2, "a picture taken while an excluded window came to the front was kept");
        helper.turn(5500).unwrap();
        helper.finish(6000).unwrap();
        let journal = journal(&root);
        assert_eq!(journal, ["started", "app winword.exe Отчёт.docx - Word", "paused keepass.exe", "resumed winword.exe Отчёт.docx - Word", "paused chrome.exe", "stopped"]);
        assert!(journal.iter().all(|entry| !entry.contains("KeePass") && !entry.contains("Банк")));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_excluded_site_in_front_of_a_browser_pauses_the_recording_and_another_page_resumes_it() {
        let root = scratch("helper-site");
        let mut placed = one_order(1);
        placed[0]["exclusions"]["sites"] = json!(["homebank.kz"]);
        order(&root, placed);
        let mut helper = helper(&root);
        helper.turn(0).unwrap();
        // The extension told the agent that a page of the bank came to the front of the browser.
        let spool = WatchSpool::new(&root).unwrap();
        spool.set_active_page(Some(&orders::ActivePage { host: "online.homebank.kz".into(), title: "Homebank: вход".into() }));
        helper.desktop.window = window(400, "chrome.exe", "Homebank: вход - Google Chrome");
        helper.desktop.monitors[0] = vec![0xFF, 0xD8, 0xFF, 4];
        for now in [1000, 2000, 3000] {
            helper.turn(now).unwrap();
        }
        assert_eq!(frames(&root).len(), 1, "a page of an excluded site was recorded");
        // Another tab comes to the front: its page is not excluded, recording resumes.
        spool.set_active_page(Some(&orders::ActivePage { host: "mail.kaztbu.edu.kz".into(), title: "Входящие".into() }));
        helper.desktop.window = window(400, "chrome.exe", "Входящие - Google Chrome");
        helper.turn(4000).unwrap();
        assert_eq!(frames(&root).len(), 2);
        helper.finish(5000).unwrap();
        let journal = journal(&root);
        assert_eq!(journal, ["started", "app winword.exe Отчёт.docx - Word", "paused chrome.exe", "resumed chrome.exe Входящие - Google Chrome", "stopped"]);
        // Without an order the agent keeps no page in front.
        spool.set_active_page(None);
        assert_eq!(spool.active_page(), None);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_title_that_keeps_changing_is_journaled_once_it_stands_still() {
        let root = scratch("helper-titles");
        order(&root, one_order(3600));
        let mut helper = helper(&root);
        helper.turn(0).unwrap();
        // A counter in the title of one window: no entry while it runs.
        for (now, percent) in [(500, 10), (1000, 20), (1500, 30), (2000, 40)] {
            helper.desktop.window = window(100, "winword.exe", &format!("Сохранение {percent}% - Word"));
            helper.turn(now).unwrap();
        }
        helper.turn(3000).unwrap();
        helper.turn(3600).unwrap();
        // Another window of the same program is journaled at once.
        helper.desktop.window = window(101, "winword.exe", "Письмо.docx - Word");
        helper.turn(3700).unwrap();
        // No window in front (between two windows): nothing new is known.
        helper.desktop.window = ActiveWindow::default();
        helper.turn(3800).unwrap();
        // A very long title is cut to what the server keeps, never in the middle of a character.
        helper.desktop.window = window(102, "notepad.exe", &format!("{}😀 конец", "я".repeat(299)));
        helper.turn(3900).unwrap();
        helper.finish(4000).unwrap();
        assert_eq!(
            journal(&root),
            [
                "started".to_string(),
                "app winword.exe Отчёт.docx - Word".into(),
                "window winword.exe Сохранение 40% - Word".into(),
                "window winword.exe Письмо.docx - Word".into(),
                format!("app notepad.exe {}", "я".repeat(299)),
                "stopped".into()
            ]
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn no_picture_is_taken_of_the_lock_screen_and_a_capture_that_fails_waits_one_interval() {
        let root = scratch("helper-locked");
        order(&root, one_order(2));
        let mut helper = helper(&root);
        helper.turn(0).unwrap();
        helper.desktop.monitors[0] = vec![0xFF, 0xD8, 0xFF, 2];
        helper.desktop.shown = false;
        for now in [2000, 2500] {
            assert!(helper.turn(now).unwrap().is_some());
        }
        assert_eq!(helper.desktop.captures, 1, "a picture of the lock screen was taken");
        // The desktop is back but goes away while the picture is being taken.
        helper.desktop.shown = true;
        helper.desktop.failing = true;
        for now in [3000, 3500, 4500] {
            helper.turn(now).unwrap();
        }
        assert_eq!(helper.desktop.captures, 2, "a failed capture was tried again before an interval had passed");
        helper.desktop.failing = false;
        helper.turn(5000).unwrap();
        assert_eq!((helper.desktop.captures, frames(&root).len()), (3, 2));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn orders_of_another_person_or_of_a_session_that_is_not_active_start_nothing() {
        let root = scratch("helper-nobody");
        order(&root, json!([{"order_id": FIRST, "username": "petrov", "expires_at": clock::iso(clock::now() + time::Duration::hours(1))}]));
        let mut helper = helper(&root);
        assert_eq!(helper.turn(0).unwrap(), None);
        // An order for anybody at this computer covers the session — while it is the active one.
        order(&root, json!([{"order_id": SECOND, "username": "", "expires_at": clock::iso(clock::now() + time::Duration::hours(1))}]));
        assert!(helper.turn(2000).unwrap().is_some());
        helper.desktop.active = false;
        assert_eq!(helper.turn(4000).unwrap(), None);
        helper.finish(4000).unwrap();
        assert_eq!(journal(&root), ["started", "app winword.exe Отчёт.docx - Word", "stopped"]);
        assert_eq!(helper.sign.shown, None);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn orders_that_cannot_be_read_for_a_moment_stay_in_force_and_an_altered_file_ends_the_recording() {
        let root = scratch("helper-settings");
        order(&root, one_order(15));
        let mut helper = helper(&root);
        helper.turn(0).unwrap();
        {
            // The agent is replacing watch.bin at this very moment.
            use std::os::windows::fs::OpenOptionsExt;
            let _held = std::fs::OpenOptions::new().read(true).write(true).share_mode(0).open(root.join("watch.bin")).unwrap();
            assert!(helper.turn(2000).unwrap().is_some());
            assert!(helper.turn(20_000).unwrap().is_some());
            // Half a minute of it is no longer a moment: no recording without an order that can be read.
            assert_eq!(helper.turn(33_000).unwrap(), None);
        }
        assert!(helper.turn(35_000).unwrap().is_some(), "an order that can be read again was not taken up");
        fsx::write_protected(&root.join("watch.bin"), b"not orders").unwrap();
        assert_eq!(helper.turn(37_000).unwrap(), None);
        helper.finish(37_000).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_session_of_a_protected_server_is_recorded_under_its_identifier_beside_an_order() {
        let root = scratch("helper-server");
        let now = clock::now();
        let sessions = SessionState::new(&root, now);
        let policy = crate::sessions::SessionPolicy::parse(&json!({"scope": "all", "interval_seconds": 2, "show_indicator": false})).unwrap();
        sessions.set_policy(Some(policy), now).unwrap();
        sessions.observe(&[crate::testing::logon(SESSION, 77, "SRV\\ivanov", true)], now).unwrap();
        let id = SessionState::for_helper(&root, SESSION, 77, now).unwrap().unit.id;
        let mut helper = helper(&root);
        helper.turn(0).unwrap();
        // The policy of the server asks for no sign.
        assert_eq!(helper.sign.shown, None);
        let spool = WatchSpool::new(&root).unwrap();
        assert!(spool.has_pending(&RecordingRef::of_session(&id)));
        assert!(marker(&root, &format!("session-{id}")).exists());
        // An order for the same person: one capture serves both units, each gets its frame; the sign goes up.
        order(&root, one_order(2));
        helper.desktop.monitors[0] = vec![0xFF, 0xD8, 0xFF, 2];
        helper.turn(2000).unwrap();
        assert_eq!(helper.desktop.captures, 2);
        let kept = spool.pending().unwrap();
        assert_eq!(kept.iter().filter(|entry| entry.kind == EntryKind::Frame && entry.unit == RecordingRef::of_session(&id)).count(), 2);
        assert_eq!(kept.iter().filter(|entry| entry.kind == EntryKind::Frame && entry.unit == RecordingRef::of_order(FIRST)).count(), 1);
        assert_eq!(helper.sign.shown.as_deref(), Some(RECORDING_CAPTION));
        // The server refuses the session: its recorder ends, the order goes on.
        sessions.reject(&id, clock::now()).unwrap();
        assert!(helper.turn(4000).unwrap().is_some());
        assert!(!marker(&root, &format!("session-{id}")).exists());
        assert!(marker(&root, &format!("order-{FIRST}")).exists());
        helper.finish(5000).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_journal_reaches_the_spool_in_time_and_the_marker_is_kept_fresh() {
        let root = scratch("helper-journal");
        order(&root, one_order(3600));
        let mut helper = helper(&root);
        helper.turn(0).unwrap();
        assert!(journal(&root).is_empty(), "entries wait a moment for more of them");
        let noted = std::fs::read(marker(&root, &format!("order-{FIRST}"))).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        helper.turn(9000).unwrap();
        assert_eq!(std::fs::read(marker(&root, &format!("order-{FIRST}"))).unwrap(), noted);
        helper.turn(10_000).unwrap();
        assert_ne!(std::fs::read(marker(&root, &format!("order-{FIRST}"))).unwrap(), noted, "the marker was not refreshed");
        helper.turn(15_000).unwrap();
        assert_eq!(journal(&root), ["started", "app winword.exe Отчёт.docx - Word"]);
        helper.finish(16_000).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_interval_stretches_while_the_helper_takes_too_much_of_the_processor_and_the_journal_says_so() {
        let root = scratch("helper-throttle");
        order(&root, one_order(1));
        let mut helper = helper(&root);
        helper.turn(0).unwrap();
        // Twenty seconds in which the helper used 16 % of the four processors: twice the limit.
        helper.desktop.cpu = Duration::from_millis(12_800);
        helper.turn(20_000).unwrap();
        assert_eq!(helper.recorders[0].interval, 3);
        // The next measuring period holds several captures at the new pace; the load is gone by then.
        helper.turn(31_000).unwrap();
        assert_eq!(helper.recorders[0].interval, 3);
        helper.turn(40_000).unwrap();
        assert_eq!(helper.recorders[0].interval, 2);
        helper.finish(41_000).unwrap();
        assert!(journal(&root).contains(&"throttled  interval 3 s, cpu 16.00%".to_string()), "{:?}", journal(&root));
        assert_eq!(cpu_limit(None), 8.0);
        assert_eq!(cpu_limit(Some("2.5")), 2.5);
        assert_eq!(cpu_limit(Some("50")), 8.0);
        assert_eq!(cpu_limit(Some("0")), 0.1);
        assert_eq!(cpu_limit(Some("много")), 8.0);
        std::fs::remove_dir_all(&root).unwrap();
    }

    fn watch(root: &Path, session: Option<u32>, exclusions: &[&str]) {
        let request = LiveRequest {
            until: clock::now() + time::Duration::seconds(15),
            interval_ms: 500,
            show_indicator: true,
            exclusions: crate::orders::WatchExclusions { processes: exclusions.iter().map(|name| name.to_string()).collect(), ..Default::default() },
            session,
        };
        assert!(live::write_request(root, &request));
    }

    fn live_picture(root: &Path) -> Option<(LiveFrameInfo, Vec<u8>)> {
        live::newest(root, Some(SESSION)).map(|(info, jpeg, _)| (info, jpeg))
    }

    #[test]
    fn the_officer_who_watches_gets_the_newest_picture_and_nothing_stays_when_the_viewing_ends() {
        let root = scratch("helper-live");
        let mut helper = helper(&root);
        // Nobody watches and no order covers the session: nothing to do.
        assert_eq!(helper.turn(0).unwrap(), None);
        watch(&root, Some(SESSION), &["keepass.exe"]);
        assert_eq!(helper.turn(100).unwrap(), Some(LIVE_TICK));
        let (info, jpeg) = live_picture(&root).unwrap();
        assert_eq!((info.state.as_str(), info.process.as_str(), info.window_title.as_str()), ("streaming", "winword.exe", "Отчёт.docx - Word"));
        assert_eq!((info.width, info.height, info.monitor, info.monitors), (1920, 1080, 0, 1));
        assert_eq!(jpeg, [0xFF, 0xD8, 0xFF, 1]);
        assert_eq!(helper.sign.shown.as_deref(), Some(LIVE_CAPTION));
        // The next picture is due after the interval asked for, not at every look.
        helper.turn(200).unwrap();
        helper.turn(500).unwrap();
        assert_eq!(helper.desktop.captures, 1);
        // A window that must not be shown: the officer learns the program, not the title, and gets no picture.
        helper.desktop.window = window(200, "keepass.exe", "Пароли.kdbx - KeePass");
        helper.turn(700).unwrap();
        let (info, jpeg) = live_picture(&root).unwrap();
        assert_eq!((info.state.as_str(), info.process.as_str(), info.window_title.as_str(), jpeg.len()), ("paused", "keepass.exe", "", 0));
        assert_eq!(helper.desktop.captures, 1);
        // The lock screen: nothing of the session is told.
        helper.desktop.shown = false;
        helper.turn(1300).unwrap();
        let (info, jpeg) = live_picture(&root).unwrap();
        assert_eq!((info.state.as_str(), info.process.as_str(), jpeg.len()), ("locked", "", 0));
        // The desktop is shown but cannot be read.
        helper.desktop.shown = true;
        helper.desktop.window = window(100, "winword.exe", "Отчёт.docx - Word");
        helper.desktop.failing = true;
        helper.turn(1900).unwrap();
        assert_eq!(live_picture(&root).unwrap().0.state, "failed");
        // The officer closes the page: the request is gone, the helper ends and leaves no picture.
        live::clear(&root);
        assert!(live::write_frame(&root, SESSION, &LiveFrameInfo::default(), None));
        assert_eq!(helper.turn(2500).unwrap(), None);
        helper.finish(2500).unwrap();
        assert_eq!(live_picture(&root), None);
        assert_eq!(helper.sign.changes, [Some(LIVE_CAPTION.to_string()), None]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn only_the_session_the_officer_watches_shows_its_screen_and_a_recording_goes_on_beside_the_viewing() {
        let root = scratch("helper-live-other");
        order(&root, one_order(3600));
        let mut helper = helper(&root);
        watch(&root, Some(SESSION + 1), &[]);
        assert_eq!(helper.turn(0).unwrap(), Some(TICK));
        assert_eq!(live_picture(&root), None);
        assert_eq!(helper.sign.shown.as_deref(), Some(RECORDING_CAPTION));
        // Any session may answer a request that names none; the sign still speaks of the recording.
        watch(&root, None, &[]);
        assert_eq!(helper.turn(500).unwrap(), Some(LIVE_TICK));
        assert_eq!(live_picture(&root).map(|(info, _)| info.state), Some("streaming".to_string()));
        assert_eq!(helper.sign.shown.as_deref(), Some(RECORDING_CAPTION));
        // The viewing ends: its pictures go, the recording goes on.
        live::clear(&root);
        assert!(live::write_frame(&root, SESSION, &LiveFrameInfo::default(), None));
        assert_eq!(helper.turn(1000).unwrap(), Some(TICK));
        assert_eq!(live_picture(&root), None);
        helper.finish(1500).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn recording_does_not_go_on_without_its_sign() {
        let root = scratch("helper-sign");
        order(&root, one_order(15));
        let mut helper = helper(&root);
        helper.sign.broken = true;
        assert!(helper.turn(0).is_err());
        // The helper ends with an error (the agent reports it); the journal is closed all the same.
        assert!(helper.run(|| true).is_err());
        assert!(journal(&root).contains(&"stopped".to_string()));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The real helper, with the real desktop and sign behind it, where there is nothing to record: it looks
    /// once, takes no picture, shows nothing and ends.
    #[test]
    fn the_real_helper_ends_at_once_where_nothing_covers_its_session() {
        let root = scratch("helper-real");
        record(&root, std::process::id()).unwrap();
        let spool = WatchSpool::new(&root).unwrap();
        assert!(spool.pending().unwrap().is_empty());
        assert!(std::fs::read_dir(root.join("watch").join("active")).unwrap().next().is_none());
        assert!(live::latest(&root, None).is_none());
        // An agent that is not there (it ended before its helper looked) is a failure the caller turns into a code.
        assert!(record(&root, u32::MAX - 3).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_helper_ends_when_the_agent_asks_or_is_gone() {
        let root = scratch("helper-stop");
        order(&root, one_order(3600));
        let spool = WatchSpool::new(&root).unwrap();
        // A stop asked of the helpers of a previous agent is not a request to this one.
        spool.signal("stop");
        let mut helper = helper(&root);
        assert!(!helper.stop_asked());
        // The agent is gone: the helper does not even look.
        helper.run(|| false).unwrap();
        assert_eq!(helper.desktop.captures, 0);
        std::thread::sleep(Duration::from_millis(20));
        spool.signal("stop");
        assert!(helper.stop_asked());
        helper.run(|| true).unwrap();
        assert_eq!(helper.desktop.captures, 0);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
