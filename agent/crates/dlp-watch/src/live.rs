//! Live control (the «Контроль» page of the console): the officer watches the screen of this computer now.
//!
//! The agent and the capture helper exchange the live view through files inside the protected «watch» folder
//! (see [`crate::spool`]):
//!
//! ```text
//! watch\live.bin                      the request: watch until this moment, how often, the indicator, the
//!                                     exclusions; written by the agent every few seconds while somebody watches
//! watch\live\{session}.{ticks}.frame  a picture of one logon session, protected; written by the helper
//! ```
//!
//! A picture is never written over in place: the helper writes each one under a new name and then removes its
//! older ones, so the agent reading a picture never makes the helper fail, and the reverse. Only the newest
//! picture or two exist at any time, and everything is deleted when the viewing ends. Nothing is kept or sent
//! while nobody watches.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use dlp_core::http::{Client, HttpError, Reply};
use dlp_core::stop::StopToken;
use dlp_core::{clock, dpapi, fsx, json, logging};

use crate::multipart::Form;
use crate::orders::{read_shared, WatchExclusions};
use crate::sessions::LogonSession;
use crate::spool::{pack, unpack};
use crate::{stamp, wts};

/// What the agent asks of the capture helpers while the officer watches this computer. `session`: the logon
/// session to show (the one at the console, or the first active one); `None` lets any helper answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveRequest {
    #[serde(with = "stamp::text")]
    pub until: OffsetDateTime,
    pub interval_ms: i32,
    pub show_indicator: bool,
    #[serde(default)]
    pub exclusions: WatchExclusions,
    #[serde(default)]
    pub session: Option<u32>,
}

/// The fields of a live picture: the state («streaming» with a picture; «locked», «paused»… without one) and
/// what was in front.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LiveFrameInfo {
    pub state: String,
    pub captured_at: String,
    pub process: String,
    pub window_title: String,
    pub width: i32,
    pub height: i32,
    pub monitor: i32,
    pub monitors: i32,
}

fn request_path(data_root: &Path) -> PathBuf {
    data_root.join("watch").join("live.bin")
}

fn folder(data_root: &Path) -> PathBuf {
    data_root.join("watch").join("live")
}

/// Replaces the request. A helper reading it at this very moment can make the replacement fail; the request in
/// place then stays in force (it lasts several times longer than the pause between two writes).
pub fn write_request(data_root: &Path, request: &LiveRequest) -> bool {
    serde_json::to_vec(request).is_ok_and(|clear| fsx::write_protected(&request_path(data_root), &clear).is_ok())
}

/// The request in force; `None` when there is none or it has run out. When it is there but cannot be read at
/// this moment (it is being replaced), the request known before is kept while its own term lasts.
pub fn read_request(data_root: &Path, now: OffsetDateTime, known: Option<&LiveRequest>) -> Option<LiveRequest> {
    let read = match read_shared(&request_path(data_root)) {
        Ok(None) => return None,
        Ok(Some(kept)) => dpapi::unprotect(&kept).ok().and_then(|clear| serde_json::from_slice::<LiveRequest>(&clear).ok()),
        Err(_) => None,
    };
    match read {
        Some(request) => (request.until > now).then_some(request),
        None => known.filter(|request| request.until > now).cloned(),
    }
}

/// The pictures on disk: the file, its session and the moment it was written, told by the names alone.
fn frames(data_root: &Path) -> io::Result<Vec<(PathBuf, u32, i64)>> {
    let mut found = Vec::new();
    let listing = match fs::read_dir(folder(data_root)) {
        Ok(listing) => listing,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(found),
        Err(error) => return Err(error),
    };
    for file in listing {
        let path = file?.path();
        let name = path.file_name().and_then(|name| name.to_str()).unwrap_or("");
        let mut pieces = name.split('.');
        if let (Some(session), Some(ticks), Some("frame"), None) = (pieces.next(), pieces.next(), pieces.next(), pieces.next()) {
            if let (Ok(session), Ok(ticks)) = (session.parse::<u32>(), ticks.parse::<i64>()) {
                found.push((path, session, ticks));
            }
        }
    }
    Ok(found)
}

/// Writes a picture of a session (or its state alone) and removes the older ones of that session. False when it
/// could not be written.
pub fn write_frame(data_root: &Path, session: u32, info: &LiveFrameInfo, jpeg: Option<&[u8]>) -> bool {
    let written = || -> io::Result<()> {
        let folder = folder(data_root);
        fs::create_dir_all(&folder)?;
        let ticks = stamp::ticks(clock::now());
        fsx::write_protected(&folder.join(format!("{session}.{ticks:019}.frame")), &pack(info, jpeg.unwrap_or(&[]))?)?;
        for (older, _, _) in frames(data_root)?.into_iter().filter(|(_, of, at)| *of == session && *at < ticks) {
            // Being read by the agent right now: it goes with the next picture.
            let _ = fs::remove_file(older);
        }
        Ok(())
    };
    written().is_ok()
}

pub fn delete_frames(data_root: &Path, session: u32) {
    for (frame, _, _) in frames(data_root).unwrap_or_default().into_iter().filter(|(_, of, _)| *of == session) {
        let _ = fs::remove_file(frame);
    }
}

/// Where the newest picture of a session is and when it was written (in ticks of .NET), told by the names of
/// the files alone: nothing is read or decrypted. Any session when `session` is `None`.
pub fn latest(data_root: &Path, session: Option<u32>) -> Option<(PathBuf, i64)> {
    let newest = frames(data_root).ok()?.into_iter().filter(|(_, of, _)| session.is_none_or(|wanted| wanted == *of)).max_by_key(|(_, _, ticks)| *ticks)?;
    Some((newest.0, newest.2))
}

/// The fields and the picture of one file; `None` when it is gone (replaced by the helper) or damaged.
pub fn read(path: &Path) -> Option<(LiveFrameInfo, Vec<u8>)> {
    let kept = read_shared(path).ok()??;
    unpack(&dpapi::unprotect(&kept).ok()?).ok()
}

/// The newest picture of a session with the moment it was written; `None` when there is none.
pub fn newest(data_root: &Path, session: Option<u32>) -> Option<(LiveFrameInfo, Vec<u8>, OffsetDateTime)> {
    for _ in 0..3 {
        let (path, ticks) = latest(data_root, session)?;
        // Removed by the helper in between: the next look finds the one that replaced it.
        if let Some((info, jpeg)) = read(&path) {
            return Some((info, jpeg, stamp::from_ticks(ticks)?));
        }
    }
    None
}

/// The viewing is over: no request, no picture left on the disk.
pub fn clear(data_root: &Path) {
    let _ = fs::remove_file(request_path(data_root));
    if let Ok(listing) = fs::read_dir(folder(data_root)) {
        for file in listing.flatten() {
            let _ = fs::remove_file(file.path());
        }
    }
}

/// What the server says about the viewing: whether somebody watches, how often a picture is wanted, and the
/// settings in force.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Offer {
    watching: bool,
    interval_ms: i32,
    show_indicator: bool,
    exclusions: WatchExclusions,
}

impl Offer {
    /// The answer to the long poll (`GET api/v1/agents/live`).
    fn read(body: &Value) -> Offer {
        let interval_ms = json::number(body, "interval_ms").and_then(|given| i32::try_from(given).ok()).map_or(500, |given| given.clamp(200, 5000));
        Offer {
            watching: json::flag(body, "watching"),
            interval_ms,
            // The indicator is hidden only on an explicit «false», as for special control.
            show_indicator: body.get("show_indicator") != Some(&Value::Bool(false)),
            exclusions: WatchExclusions::read(body.get("exclusions")),
        }
    }

    /// The settings of an answer to a picture, or the ones known when the answer has none.
    fn with_settings(&self, body: &Value) -> Offer {
        Offer {
            show_indicator: body.get("show_indicator").map_or(self.show_indicator, |shown| shown != &Value::Bool(false)),
            exclusions: body.get("exclusions").map_or_else(|| self.exclusions.clone(), |given| WatchExclusions::read(Some(given))),
            ..self.clone()
        }
    }
}

fn frame_form(info: &LiveFrameInfo, jpeg: &[u8]) -> (String, Vec<u8>) {
    let mut form = Form::new("live");
    form.field("state", &info.state);
    form.field("captured_at", &info.captured_at);
    form.field("process", &info.process);
    form.field("window_title", &info.window_title);
    form.field("width", &info.width.to_string());
    form.field("height", &info.height.to_string());
    form.field("monitor", &info.monitor.to_string());
    form.field("monitors", &info.monitors.to_string());
    if !jpeg.is_empty() {
        form.file("frame", "frame.jpg", "image/jpeg", jpeg);
    }
    form.finish()
}

/// The logon sessions the agent may see, asked anew at every look.
pub(crate) type SessionSource = Arc<dyn Fn() -> Vec<LogonSession> + Send + Sync>;

enum Asked {
    Offer(Offer),
    /// A server without live control.
    Unsupported,
    Stopped,
}

/// The side of the agent of live control. It keeps one request to the server open (`GET api/v1/agents/live`):
/// the server answers it at once when the officer starts watching this computer. While somebody watches, the
/// agent asks the capture helper for pictures (`live.bin`) and sends the newest one about twice a second; the
/// answer to every picture says whether anybody still watches. When nobody does, the request and the pictures
/// are deleted and the helper stops taking them.
pub struct LiveChannel {
    client: Arc<Client>,
    root: PathBuf,
    watching: AtomicBool,
    shown: Mutex<Option<u32>>,
    sessions: SessionSource,
}

impl LiveChannel {
    /// A picture older than this is not the screen as it is now.
    const STALE_MILLISECONDS: i64 = 5000;
    const STATE_EVERY_MILLISECONDS: u64 = 2000;
    const NO_SESSION_MILLISECONDS: u64 = 20_000;
    const REQUEST_SECONDS: i64 = 15;

    /// `client`: a connection of its own whose timeout is longer than the server holds the request open (the
    /// server holds it for up to 50 seconds).
    pub fn new(client: Arc<Client>, data_root: &Path) -> LiveChannel {
        Self::with_sessions(client, data_root, Arc::new(wts::visible))
    }

    pub(crate) fn with_sessions(client: Arc<Client>, data_root: &Path, sessions: SessionSource) -> LiveChannel {
        LiveChannel { client, root: data_root.to_path_buf(), watching: AtomicBool::new(false), shown: Mutex::new(None), sessions }
    }

    /// True while the officer watches: the supervisor keeps a capture helper in the session shown.
    pub fn watching(&self) -> bool {
        self.watching.load(Ordering::SeqCst)
    }

    /// The logon session shown while the officer watches. On a computer with several sessions (remote desktop,
    /// fast user switching) one is shown: the one at the console, or the first active one.
    pub fn watched_session(&self) -> Option<u32> {
        if self.watching() {
            *self.shown.lock().unwrap_or_else(|e| e.into_inner())
        } else {
            None
        }
    }

    /// The session to show now: the active session at the console, else the first active one.
    fn choose_session(&self) -> Option<u32> {
        let active: Vec<u32> = (self.sessions)().into_iter().filter(|session| session.active).map(|session| session.wts).collect();
        let chosen = wts::console().filter(|console| active.contains(console)).or_else(|| active.first().copied());
        *self.shown.lock().unwrap_or_else(|e| e.into_inner()) = chosen;
        chosen
    }

    /// Runs until the agent stops.
    pub fn run(&self, stop: &StopToken) {
        let mut backoff = 5u64;
        clear(&self.root);
        while !stop.stopped() {
            if !self.client.has_token() {
                if stop.wait(Duration::from_secs(5)) {
                    break;
                }
                continue;
            }
            let turn = self.ask(stop).and_then(|asked| match asked {
                Asked::Offer(offer) if offer.watching => {
                    log::info!("Live view started");
                    let streamed = self.stream(offer, stop);
                    log::info!("Live view ended");
                    streamed.map(|()| None)
                }
                Asked::Offer(_) => Ok(None),
                // A server without live control: look again in a minute, it may be updated meanwhile.
                Asked::Unsupported => Ok(Some(Duration::from_secs(60))),
                Asked::Stopped => Ok(Some(Duration::ZERO)),
            });
            match turn {
                Ok(None) => backoff = 5,
                Ok(Some(pause)) => {
                    if stop.wait(pause) {
                        break;
                    }
                }
                Err(error) => {
                    // The network, an error of the server, the disk: the channel is opened again after a pause
                    // and never ends the agent.
                    log::warn!("Live control channel failed ({}); retry in {backoff}s", logging::describe(&error));
                    if stop.wait(Duration::from_secs(backoff)) {
                        break;
                    }
                    // One light request: after a restart of the server the channel is back within half a minute.
                    backoff = (backoff * 2).min(30);
                }
            }
        }
        self.watching.store(false, Ordering::SeqCst);
        clear(&self.root);
    }

    /// Holds the request to the server open. The server keeps it for most of a minute, and a request on its way
    /// cannot be called back: it waits on a thread of its own, which this loop leaves behind when the agent
    /// stops, so stopping never waits for the server.
    fn ask(&self, stop: &StopToken) -> io::Result<Asked> {
        let (answered, answer) = mpsc::channel::<Result<Reply, HttpError>>();
        let client = self.client.clone();
        std::thread::Builder::new().name("dlp-live-poll".into()).spawn(move || {
            let _ = answered.send(client.get("api/v1/agents/live"));
        })?;
        let reply = loop {
            match answer.recv_timeout(Duration::from_millis(200)) {
                Ok(reply) => break reply?,
                Err(mpsc::RecvTimeoutError::Timeout) if stop.stopped() => return Ok(Asked::Stopped),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(io::Error::other("the request to the server was lost")),
            }
        };
        if reply.status == 404 {
            return Ok(Asked::Unsupported);
        }
        Ok(Asked::Offer(Offer::read(&reply.success()?.json()?)))
    }

    fn stream(&self, offer: Offer, stop: &StopToken) -> io::Result<()> {
        self.choose_session();
        self.watching.store(true, Ordering::SeqCst);
        let streamed = self.send_pictures(offer, stop);
        self.watching.store(false, Ordering::SeqCst);
        clear(&self.root);
        streamed
    }

    fn send_pictures(&self, mut offer: Offer, stop: &StopToken) -> io::Result<()> {
        let started = clock::ticks();
        let mut sent = 0i64;
        let mut posted: Option<u64> = None;
        let mut requested: Option<u64> = None;
        while !stop.stopped() {
            let now = clock::ticks();
            // The request lasts 15 s and is renewed every 2 s (and at once when the settings change); a renewal
            // that fails is simply tried again. The session shown is chosen anew with it.
            if requested.is_none_or(|at| now - at >= Self::STATE_EVERY_MILLISECONDS) {
                let wanted = LiveRequest {
                    until: clock::now() + time::Duration::seconds(Self::REQUEST_SECONDS),
                    interval_ms: offer.interval_ms,
                    show_indicator: offer.show_indicator,
                    exclusions: offer.exclusions.clone(),
                    session: self.choose_session(),
                };
                if write_request(&self.root, &wanted) {
                    requested = Some(now);
                }
            }
            // Only the names of the pictures are looked at here; one is read when it is newer than the last sent.
            let latest = self.watched_session().and_then(|session| latest(&self.root, Some(session)));
            let fresh = latest.as_ref().is_some_and(|(_, ticks)| stamp::ticks(clock::now()) - ticks < Self::STALE_MILLISECONDS * 10_000);
            let picture = latest.filter(|(_, ticks)| fresh && *ticks > sent).and_then(|(path, ticks)| Some((read(&path)?, ticks)));
            let form = if let Some(((info, jpeg), ticks)) = picture {
                sent = ticks;
                Some(frame_form(&info, &jpeg))
            } else if !fresh && posted.is_none_or(|at| now - at >= Self::STATE_EVERY_MILLISECONDS) {
                // No picture yet: the helper is starting. Still none after a while: nobody is logged on, or the
                // helper cannot take pictures in the session that is (the supervisor reports why as an event).
                let state = if now - started < Self::NO_SESSION_MILLISECONDS {
                    "starting"
                } else if (self.sessions)().iter().any(|session| session.active) {
                    "failed"
                } else {
                    "no_session"
                };
                Some(frame_form(&LiveFrameInfo { state: state.into(), captured_at: clock::now_iso(), ..LiveFrameInfo::default() }, &[]))
            } else {
                None
            };
            if let Some((content_type, body)) = form {
                let reply = self.client.post_bytes("api/v1/agents/live-frame", &content_type, &body, &[])?;
                if matches!(reply.status, 400 | 413 | 422) {
                    log::warn!("Server refused a live picture ({})", reply.status);
                } else {
                    let answer = reply.success()?.json()?;
                    if !json::flag(&answer, "watching") {
                        return Ok(());
                    }
                    // The indicator or the exclusions changed meanwhile: the helper hears it with the next
                    // request, now.
                    let current = offer.with_settings(&answer);
                    if current != offer {
                        offer = current;
                        requested = None;
                    }
                }
                posted = Some(clock::ticks());
            }
            if stop.wait(Duration::from_millis(100)) {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::spool::WatchSpool;
    use crate::testing::{contains, logon, parts, scratch, Received, Stub, TOKEN};
    use std::os::windows::fs::OpenOptionsExt;
    use std::sync::atomic::AtomicUsize;

    fn pictures(root: &Path) -> Vec<PathBuf> {
        fs::read_dir(root.join("watch").join("live")).map(|listing| listing.flatten().map(|file| file.path()).collect()).unwrap_or_default()
    }

    fn info(now: OffsetDateTime) -> LiveFrameInfo {
        LiveFrameInfo { state: "streaming".into(), captured_at: clock::iso(now), process: "excel.exe".into(), window_title: "Ведомость".into(), width: 4, height: 3, monitor: 0, monitors: 1 }
    }

    #[test]
    fn the_request_is_protected_runs_out_and_survives_being_replaced() {
        let root = scratch("live-request");
        WatchSpool::new(&root).unwrap();
        let file = root.join("watch").join("live.bin");
        let now = clock::now();
        assert_eq!(read_request(&root, now, None), None);
        let wanted = LiveRequest {
            until: now + time::Duration::seconds(15),
            interval_ms: 500,
            show_indicator: true,
            exclusions: WatchExclusions { processes: vec!["keepass.exe".into()], ..Default::default() },
            session: Some(3),
        };
        assert!(write_request(&root, &wanted));
        let known = read_request(&root, now, None).unwrap();
        assert_eq!((known.interval_ms, known.show_indicator, known.session), (500, true, Some(3)));
        assert_eq!(known.exclusions.processes, ["keepass.exe"]);
        assert!(!contains(&fs::read(&file).unwrap(), b"keepass"), "the live request is kept in clear");
        assert_eq!(read_request(&root, now + time::Duration::seconds(16), None), None, "a request stayed in force after its term");
        {
            // The agent is replacing the request at this very moment: the one known before stays in force.
            let _held = fs::OpenOptions::new().read(true).write(true).share_mode(0).open(&file).unwrap();
            assert_eq!(read_request(&root, now, Some(&known)), Some(known.clone()));
            assert_eq!(read_request(&root, now + time::Duration::seconds(16), Some(&known)), None);
            assert_eq!(read_request(&root, now, None), None);
        }
        clear(&root);
        assert_eq!(read_request(&root, now, Some(&known)), None, "a deleted request kept the viewing going");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn only_the_newest_picture_is_kept_and_a_file_in_use_on_one_side_never_stops_the_other() {
        let root = scratch("live-pictures");
        WatchSpool::new(&root).unwrap();
        let now = clock::now();
        let (first, second) = ([0xFF, 0xD8, 0xFF, 1], [0xFF, 0xD8, 0xFF, 2]);
        assert_eq!(newest(&root, None), None);
        assert!(write_frame(&root, 3, &info(now), Some(&first)));
        std::thread::sleep(Duration::from_millis(20));
        assert!(write_frame(&root, 3, &info(now), Some(&second)));
        let (shown, jpeg, written) = newest(&root, None).unwrap();
        assert_eq!((jpeg.as_slice(), shown.window_title.as_str()), (&second[..], "Ведомость"));
        assert!(clock::now() - written < time::Duration::seconds(5));
        assert_eq!(pictures(&root).len(), 1, "an older picture was left on disk");
        assert!(!contains(&fs::read(&pictures(&root)[0]).unwrap(), b"excel"), "a live picture is kept in clear");
        {
            // The agent reading a picture must not stop the helper from writing the next one.
            let _reading = fs::File::open(&pictures(&root)[0]).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            assert!(write_frame(&root, 3, &info(now), Some(&first)));
        }
        assert_eq!(newest(&root, Some(3)).map(|(_, jpeg, _)| jpeg), Some(first.to_vec()));
        // Another session has its own pictures; a state without a picture is written the same way.
        assert!(write_frame(&root, 5, &LiveFrameInfo { state: "locked".into(), ..info(now) }, None));
        assert_eq!(newest(&root, Some(5)).map(|(shown, jpeg, _)| (shown.state, jpeg)), Some(("locked".to_string(), Vec::new())));
        assert_eq!(newest(&root, Some(3)).map(|(_, jpeg, _)| jpeg), Some(first.to_vec()));
        assert_eq!(newest(&root, Some(4)), None);
        delete_frames(&root, 5);
        assert_eq!(newest(&root, Some(5)), None);
        assert!(newest(&root, Some(3)).is_some());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn nothing_is_left_on_the_disk_when_the_viewing_ends() {
        let root = scratch("live-clear");
        WatchSpool::new(&root).unwrap();
        let now = clock::now();
        let wanted = LiveRequest { until: now + time::Duration::seconds(15), interval_ms: 500, show_indicator: true, exclusions: WatchExclusions::default(), session: None };
        assert!(write_request(&root, &wanted));
        assert!(write_frame(&root, 3, &info(now), Some(&[0xFF, 0xD8, 0xFF])));
        assert!(write_frame(&root, 4, &info(now), Some(&[0xFF, 0xD8, 0xFF])));
        fs::write(root.join("watch").join("live").join("4.0000000000000000001.frame.tmp"), b"half").unwrap();
        clear(&root);
        assert!(!root.join("watch").join("live.bin").exists());
        assert!(pictures(&root).is_empty(), "live control left files behind");
        // Clearing what is not there is no failure.
        clear(&root);
        clear(&scratch_free());
        fs::remove_dir_all(&root).unwrap();
    }

    fn scratch_free() -> PathBuf {
        std::env::temp_dir().join(format!("dlp-watch-absent-{}", uuid::Uuid::new_v4()))
    }

    fn nobody() -> Vec<LogonSession> {
        Vec::new()
    }

    #[test]
    fn the_answer_of_the_server_is_read_with_its_defaults() {
        let offer = Offer::read(&serde_json::json!({"watching": true, "interval_ms": 50, "show_indicator": false, "exclusions": {"titles": ["банк"]}}));
        assert_eq!((offer.watching, offer.interval_ms, offer.show_indicator), (true, 200, false));
        assert_eq!(offer.exclusions.titles, ["банк"]);
        let bare = Offer::read(&serde_json::json!({}));
        assert_eq!((bare.watching, bare.interval_ms, bare.show_indicator), (false, 500, true));
        assert_eq!(Offer::read(&serde_json::json!({"interval_ms": 60000})).interval_ms, 5000);
        // An answer to a picture changes the settings it names and keeps the others.
        assert_eq!(offer.with_settings(&serde_json::json!({"watching": true})), offer);
        let changed = offer.with_settings(&serde_json::json!({"show_indicator": true, "exclusions": {"processes": ["keepass.exe"]}}));
        assert!(changed.show_indicator && changed.exclusions.titles.is_empty());
        assert_eq!(changed.exclusions.processes, ["keepass.exe"]);
    }

    fn state_of(request: &Received) -> String {
        let boundary = request.header("content-type").strip_prefix("multipart/form-data; boundary=").unwrap().to_string();
        let fields = parts(&request.body, &boundary);
        fields.iter().find(|(headers, _)| headers["content-disposition"].ends_with("name=\"state\"")).map(|(_, value)| String::from_utf8_lossy(value).into_owned()).unwrap_or_default()
    }

    fn wait_for(what: &str, condition: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !condition() {
            assert!(std::time::Instant::now() < deadline, "waited in vain for {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_viewing_asks_the_helper_for_pictures_sends_the_newest_and_leaves_nothing_behind() {
        let root = scratch("live-channel");
        WatchSpool::new(&root).unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let polls = asked.clone();
        let stub = Stub::new(move |request: &Received| {
            if request.line.starts_with("GET /api/v1/agents/live ") {
                // The officer starts watching at the first request; later requests are held, as the server holds them.
                if polls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return (200, "{\"watching\":true,\"interval_ms\":500,\"show_indicator\":true,\"exclusions\":{\"processes\":[\"keepass.exe\"],\"titles\":[]}}".to_string());
                }
                std::thread::sleep(Duration::from_millis(300));
                return (200, "{\"watching\":false,\"interval_ms\":500}".to_string());
            }
            // The officer closes the page once the screen has been shown.
            let watching = state_of(request) != "streaming";
            (200, format!("{{\"watching\":{watching},\"recording\":false,\"show_indicator\":true,\"exclusions\":{{\"processes\":[\"keepass.exe\"],\"titles\":[]}}}}"))
        });
        let sessions: SessionSource = Arc::new(|| vec![logon(7, 1, "WIN\\student", true)]);
        let channel = Arc::new(LiveChannel::with_sessions(stub.client(), &root, sessions));
        assert_eq!(channel.watched_session(), None);
        let stop = StopToken::new();
        let (running, signal) = (channel.clone(), stop.clone());
        let thread = std::thread::spawn(move || running.run(&signal));

        // The helper learns from the request whom to show and how.
        wait_for("the request to the helper", || read_request(&root, clock::now(), None).is_some());
        let request = read_request(&root, clock::now(), None).unwrap();
        assert_eq!((request.session, request.interval_ms, request.show_indicator), (Some(7), 500, true));
        assert_eq!(request.exclusions.processes, ["keepass.exe"]);
        assert!(channel.watching());
        assert_eq!(channel.watched_session(), Some(7));
        // A picture of another session is not the one the officer watches.
        let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3, 0xFF, 0xD9];
        assert!(write_frame(&root, 8, &info(clock::now()), Some(&[0xFF, 0xD8, 0xFF, 9])));
        assert!(write_frame(&root, 7, &info(clock::now()), Some(&jpeg)));
        wait_for("the screen to be shown", || stub.received().iter().any(|request| request.line.starts_with("POST") && state_of(request) == "streaming"));
        // The officer closed the page: the request and every picture go, those of the other session too.
        wait_for("the viewing to leave nothing behind", || !channel.watching() && !root.join("watch").join("live.bin").exists() && pictures(&root).is_empty());
        assert_eq!(channel.watched_session(), None);
        stop.stop();
        thread.join().unwrap();

        let received = stub.received();
        drop(stub);
        let posts: Vec<&Received> = received.iter().filter(|request| request.line.starts_with("POST")).collect();
        assert!(posts.iter().all(|request| request.line == "POST /api/v1/agents/live-frame HTTP/1.1" && request.header("authorization") == format!("Bearer {TOKEN}")));
        // Until the helper gave a picture the server heard that it was starting; then came the one picture.
        let states: Vec<String> = posts.iter().map(|request| state_of(request)).collect();
        assert_eq!(states.last().map(String::as_str), Some("streaming"));
        assert!(states[..states.len() - 1].iter().all(|state| state == "starting"));
        let shown = posts.last().unwrap();
        let boundary = shown.header("content-type").strip_prefix("multipart/form-data; boundary=").unwrap().to_string();
        let fields = parts(&shown.body, &boundary);
        let names: Vec<&str> = fields.iter().map(|(headers, _)| headers["content-disposition"].as_str()).collect();
        assert_eq!(
            names,
            ["state", "captured_at", "process", "window_title", "width", "height", "monitor", "monitors"]
                .iter()
                .map(|name| format!("form-data; name=\"{name}\""))
                .chain(["form-data; name=\"frame\"; filename=\"frame.jpg\"".to_string()])
                .collect::<Vec<_>>()
        );
        assert_eq!(String::from_utf8_lossy(&fields[3].1), "Ведомость");
        assert_eq!(fields.last().unwrap().1, jpeg);
        assert_eq!(fields.last().unwrap().0["content-type"], "image/jpeg");
        // A state without a picture carries no file.
        if let Some(starting) = posts.iter().find(|request| state_of(request) == "starting") {
            assert!(!contains(&starting.body, b"filename="));
        }
        assert!(!root.join("watch").join("live.bin").exists() && pictures(&root).is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_server_without_live_control_is_asked_again_later_and_stopping_does_not_wait_for_it() {
        let root = scratch("live-absent");
        WatchSpool::new(&root).unwrap();
        // A leftover of a viewing the agent did not end (a power cut) goes when the channel starts.
        assert!(write_frame(&root, 3, &info(clock::now()), Some(&[0xFF, 0xD8, 0xFF])));
        let stub = Stub::new(|_| (404, "{\"detail\":\"Not Found\"}".to_string()));
        let channel = Arc::new(LiveChannel::with_sessions(stub.client(), &root, Arc::new(nobody)));
        let stop = StopToken::new();
        let (running, signal) = (channel.clone(), stop.clone());
        let thread = std::thread::spawn(move || running.run(&signal));
        wait_for("the first request", || !stub.received().is_empty());
        assert!(pictures(&root).is_empty());
        let asked = std::time::Instant::now();
        stop.stop();
        thread.join().unwrap();
        assert!(asked.elapsed() < Duration::from_secs(5));
        assert_eq!(stub.received().len(), 1, "a server without live control was asked again at once");
        assert!(!channel.watching());
        drop(stub);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn stopping_the_agent_does_not_wait_for_a_request_the_server_holds_open() {
        let root = scratch("live-held");
        WatchSpool::new(&root).unwrap();
        let stub = Stub::new(|_| {
            std::thread::sleep(Duration::from_secs(3));
            (200, "{\"watching\":false}".to_string())
        });
        let channel = Arc::new(LiveChannel::with_sessions(stub.client(), &root, Arc::new(nobody)));
        let stop = StopToken::new();
        let (running, signal) = (channel.clone(), stop.clone());
        let thread = std::thread::spawn(move || running.run(&signal));
        wait_for("the held request", || !stub.received().is_empty());
        let asked = std::time::Instant::now();
        stop.stop();
        thread.join().unwrap();
        assert!(asked.elapsed() < Duration::from_secs(2), "stopping waited for the server");
        drop(stub);
        fs::remove_dir_all(&root).unwrap();
    }
}
