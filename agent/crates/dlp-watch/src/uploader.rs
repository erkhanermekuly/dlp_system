//! Sends what the capture helpers put into the spool, oldest first, each unit to the place its kind names. It
//! runs beside the delivery of events with a connection and a retry pause of its own, so a slow or failing
//! upload never holds events back.

use std::collections::HashSet;
use std::io;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use time::OffsetDateTime;

use dlp_core::http::{Client, Reply};
use dlp_core::stop::StopToken;
use dlp_core::{clock, fsx, logging, Emit};

use crate::multipart::Form;
use crate::orders::WatchState;
use crate::sessions::SessionState;
use crate::spool::{ActivityItem, Entry, EntryKind, FrameInfo, RecordingRef, ShadowInfo, WatchSpool};

/// Routes a unit of the spool to the right place: orders of special control go to `…/recordings` and
/// `…/watch-activity`, logon sessions of a server to `…/session-frames` and `…/session-activity`. It also decides
/// whether the entries of a unit may be sent yet (the logon of a session must be acknowledged first) and what to
/// do when the server says a unit is over.
#[derive(Clone)]
pub struct SpoolRouter {
    orders: Arc<WatchState>,
    sessions: Arc<SessionState>,
}

impl SpoolRouter {
    pub fn new(orders: Arc<WatchState>, sessions: Arc<SessionState>) -> SpoolRouter {
        SpoolRouter { orders, sessions }
    }

    pub fn deliverable(&self, unit: &RecordingRef) -> bool {
        !unit.is_session() || self.sessions.deliverable(&unit.id)
    }

    /// The server said the unit is over for this computer or user: it stops being recorded.
    pub fn over(&self, unit: &RecordingRef, now: OffsetDateTime) -> io::Result<()> {
        if unit.is_session() {
            self.sessions.reject(&unit.id, now)
        } else {
            self.orders.reject(&unit.id, now)
        }
    }

    /// The folders of the units still being recorded: they stay even when empty.
    pub fn folders_in_force(&self) -> HashSet<String> {
        self.orders.orders().iter().map(|order| RecordingRef::of_order(&order.order_id).folder()).chain(self.sessions.open_folders()).collect()
    }

    pub fn frame_path(unit: &RecordingRef) -> &'static str {
        if unit.is_session() {
            "api/v1/agents/session-frames"
        } else {
            "api/v1/agents/recordings"
        }
    }

    pub fn activity_path(unit: &RecordingRef) -> &'static str {
        if unit.is_session() {
            "api/v1/agents/session-activity"
        } else {
            "api/v1/agents/watch-activity"
        }
    }

    pub fn id_field(unit: &RecordingRef) -> &'static str {
        if unit.is_session() {
            "session_id"
        } else {
            "order_id"
        }
    }
}

/// A frame as the server takes it: the fields, then the picture as the file «frame».
fn frame_form(unit: &RecordingRef, info: &FrameInfo, jpeg: &[u8]) -> (String, Vec<u8>) {
    let mut form = Form::new("frame");
    form.field(SpoolRouter::id_field(unit), &unit.id);
    form.field("frame_id", &info.frame_id);
    form.field("captured_at", &info.captured_at);
    form.field("trigger", &info.trigger);
    form.field("monitor", &info.monitor.to_string());
    form.field("monitors", &info.monitors.to_string());
    form.field("username", &info.username);
    form.field("process", &info.process);
    form.field("window_title", &info.window_title);
    form.field("width", &info.width.to_string());
    form.field("height", &info.height.to_string());
    form.file("frame", "frame.jpg", "image/jpeg", jpeg);
    form.finish()
}

/// A copy of a file that left while its person was under special control (WT-04).
fn shadow_form(unit: &RecordingRef, info: &ShadowInfo, content: &[u8]) -> (String, Vec<u8>) {
    let mut form = Form::new("shadow");
    form.field("order_id", &unit.id);
    form.field("id", &info.id);
    form.field("at", &info.at);
    form.field("channel", &info.channel);
    form.field("filename", &info.filename);
    form.field("destination", &info.destination);
    form.field("username", &info.username);
    form.field("sha256", &info.sha256);
    form.field("size", &info.size.to_string());
    form.field("truncated", if info.truncated { "1" } else { "0" });
    form.file("file", "copy.bin", "application/octet-stream", content);
    form.finish()
}

fn activity_body(unit: &RecordingRef, items: &[ActivityItem]) -> Value {
    let mut body = Map::new();
    body.insert(SpoolRouter::id_field(unit).to_string(), Value::String(unit.id.clone()));
    body.insert("items".to_string(), json!(items));
    Value::Object(body)
}

pub struct WatchUploader {
    client: Arc<OnceLock<Arc<Client>>>,
    spool: Arc<WatchSpool>,
    router: SpoolRouter,
    emit: Emit,
}

impl WatchUploader {
    /// How many entries one pass sends before it lets the loop breathe.
    const PASS_LIMIT: usize = 1_000;
    const PASS_TIME: Duration = Duration::from_secs(15);
    const IDLE: Duration = Duration::from_millis(3000);
    const BUSY: Duration = Duration::from_millis(100);
    const MAINTENANCE_MILLISECONDS: u64 = 30_000;
    /// The server hears of entries dropped unsent at most this often.
    const REPORT_MILLISECONDS: u64 = 600_000;

    pub fn new(client: Arc<OnceLock<Arc<Client>>>, spool: Arc<WatchSpool>, router: SpoolRouter, emit: Emit) -> WatchUploader {
        WatchUploader { client, spool, router, emit }
    }

    /// Runs until the agent stops.
    pub fn run(&self, stop: &StopToken) {
        let mut backoff = 5u64;
        let mut dropped = 0usize;
        let (mut retry_at, mut report_at, mut maintain_at) = (0u64, 0u64, 0u64);
        while !stop.stopped() {
            let mut more = false;
            match self.pass(&mut dropped, &mut report_at, &mut maintain_at, retry_at, stop) {
                Ok(Some(waiting)) => {
                    more = waiting;
                    backoff = 5;
                }
                Ok(None) => {}
                Err(error) => {
                    // Like the exchange of the agent itself: a failed pass (the network, an error of the server,
                    // the disk) is tried again after a growing pause and never ends the loop. Nothing that could
                    // hold content is logged.
                    log::warn!("Recording upload failed ({}); retry in {backoff}s", logging::describe(&error));
                    retry_at = clock::ticks() + backoff * 1000;
                    backoff = (backoff * 2).min(300);
                }
            }
            if stop.wait(if more { Self::BUSY } else { Self::IDLE }) {
                break;
            }
        }
    }

    /// One look at the spool. `Ok(None)`: nothing was sent (a retry pause, no token yet).
    fn pass(&self, dropped: &mut usize, report_at: &mut u64, maintain_at: &mut u64, retry_at: u64, stop: &StopToken) -> io::Result<Option<bool>> {
        // The limits hold whether or not the server can be reached.
        if clock::ticks() >= *maintain_at {
            *maintain_at = clock::ticks() + Self::MAINTENANCE_MILLISECONDS;
            let now = clock::now();
            self.spool.prepare()?;
            *dropped += self.spool.enforce(now, WatchSpool::MAX_BYTES, WatchSpool::MAX_AGE)?;
            self.spool.tidy(&self.router.folders_in_force(), now)?;
        }
        if *dropped > 0 && clock::ticks() >= *report_at {
            log::warn!("Recording spool limit: {dropped} unsent entries dropped");
            (self.emit)("agent.capability_error", json!({"channel": "watch", "reason": "spool_limit", "dropped": *dropped}), None);
            *dropped = 0;
            *report_at = clock::ticks() + Self::REPORT_MILLISECONDS;
        }
        if clock::ticks() < retry_at || !self.client.get().is_some_and(|client| client.has_token()) {
            return Ok(None);
        }
        self.send_pending(stop).map(Some)
    }

    fn send(&self, client: &Client, entry: &Entry) -> io::Result<Reply> {
        let reply = match entry.kind {
            EntryKind::Shadow => {
                let (info, content) = self.spool.read_shadow(&entry.path)?;
                let (content_type, body) = shadow_form(&entry.unit, &info, &content);
                client.post_bytes("api/v1/agents/shadow-copies", &content_type, &body, &[])
            }
            EntryKind::Frame => {
                let (info, jpeg) = self.spool.read_frame(&entry.path)?;
                let (content_type, body) = frame_form(&entry.unit, &info, &jpeg);
                client.post_bytes(SpoolRouter::frame_path(&entry.unit), &content_type, &body, &[])
            }
            EntryKind::Activity => {
                let items = self.spool.read_activity(&entry.path)?;
                client.post_json(SpoolRouter::activity_path(&entry.unit), &activity_body(&entry.unit, &items))
            }
        };
        Ok(reply?)
    }

    /// One pass over the spool. True when more is waiting than one pass takes. An error when the server cannot
    /// be reached or answers with an error that may pass; the entry then stays for the next attempt. A pass ends
    /// between two entries when the agent stops.
    pub fn send_pending(&self, stop: &StopToken) -> io::Result<bool> {
        let Some(client) = self.client.get() else { return Ok(false) };
        let entries = self.spool.pending()?;
        let started = Instant::now();
        let mut over: HashSet<String> = HashSet::new();
        let mut considered = 0;
        for entry in &entries {
            if stop.stopped() {
                break;
            }
            if over.contains(&entry.unit.folder()) {
                continue;
            }
            // The frames of a session wait in the spool until the server has acknowledged its logon.
            if !self.router.deliverable(&entry.unit) {
                continue;
            }
            if considered == Self::PASS_LIMIT || (considered > 0 && started.elapsed() >= Self::PASS_TIME) {
                return Ok(true);
            }
            considered += 1;
            let reply = match self.send(client, entry) {
                Ok(reply) => reply,
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    // Damaged or written on another computer: it can never be sent.
                    log::warn!("Unreadable recording entry dropped");
                    fsx::remove(&entry.path)?;
                    continue;
                }
                Err(error) => return Err(error),
            };
            match reply.status {
                _ if reply.ok() => fsx::remove(&entry.path)?,
                409 => {
                    // The unit is over for this computer or user: recording stops and what was collected is deleted.
                    log::info!("Screen recording unit is over; its unsent entries are deleted");
                    over.insert(entry.unit.folder());
                    self.router.over(&entry.unit, clock::now())?;
                    self.spool.purge(&entry.unit)?;
                }
                400 | 413 | 422 => {
                    // The server will never take this entry as it is; kept, it would block everything behind it.
                    log::warn!("Server refused a recording entry ({}); dropped", reply.status);
                    fsx::remove(&entry.path)?;
                }
                status => return Err(io::Error::other(format!("Recording upload answered {status}"))),
            }
        }
        Ok(false)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::orders::WatchExclusions;
    use crate::sessions::SessionPolicy;
    use crate::testing::{logon, parts, scratch, Received, Stub, FIRST, SECOND, TOKEN};
    use std::path::Path;
    use std::sync::Mutex;

    const FORM: &str = "multipart/form-data; boundary=";

    fn all_scope() -> SessionPolicy {
        SessionPolicy { scope: SessionPolicy::ALL.into(), accounts: Vec::new(), interval_seconds: 5, show_indicator: true, exclusions: WatchExclusions::default() }
    }

    fn silent() -> Emit {
        Arc::new(|_: &str, _: Value, _: Option<i32>| {})
    }

    fn frame(now: OffsetDateTime, seconds_ago: i64, width: i32, height: i32) -> FrameInfo {
        FrameInfo {
            frame_id: uuid::Uuid::new_v4().to_string(),
            captured_at: clock::iso(now - time::Duration::seconds(seconds_ago)),
            trigger: "window".into(),
            monitor: 0,
            monitors: 1,
            username: "a.ivanov".into(),
            process: "winword.exe".into(),
            window_title: "Отчёт \"Q3\".docx - Word".into(),
            width,
            height,
        }
    }

    fn entry(now: OffsetDateTime, seconds_ago: i64, kind: &str, process: &str, title: &str) -> ActivityItem {
        ActivityItem {
            id: uuid::Uuid::new_v4().to_string(),
            at: clock::iso(now - time::Duration::seconds(seconds_ago)),
            kind: kind.into(),
            process: process.into(),
            title: title.into(),
        }
    }

    /// The text fields of a form, by name.
    fn form_fields(request: &Received) -> Vec<(String, String)> {
        let boundary = request.header("content-type").strip_prefix(FORM).unwrap().to_string();
        parts(&request.body, &boundary)
            .into_iter()
            .filter(|(headers, _)| !headers["content-disposition"].contains("filename="))
            .map(|(headers, content)| {
                let name = headers["content-disposition"].split("name=\"").nth(1).unwrap().trim_end_matches('"').to_string();
                (name, String::from_utf8(content).unwrap())
            })
            .collect()
    }

    fn field(request: &Received, name: &str) -> String {
        form_fields(request).into_iter().find(|(known, _)| known == name).map(|(_, value)| value).unwrap_or_default()
    }

    fn assert_frame(request: &Received, endpoint: &str, id_field: &str, id: &str, info: &FrameInfo, jpeg: &[u8]) {
        assert_eq!(request.line, format!("POST /api/v1/agents/{endpoint} HTTP/1.1"));
        assert_eq!(request.header("authorization"), format!("Bearer {TOKEN}"));
        assert_eq!(request.header("content-length"), request.body.len().to_string());
        let content_type = request.header("content-type");
        assert!(content_type.starts_with(FORM) && !content_type.contains('"'), "the boundary is not plain: {content_type}");
        let expected = [
            (id_field, id.to_string()),
            ("frame_id", info.frame_id.clone()),
            ("captured_at", info.captured_at.clone()),
            ("trigger", "window".into()),
            ("monitor", "0".into()),
            ("monitors", "1".into()),
            ("username", "a.ivanov".into()),
            ("process", "winword.exe".into()),
            ("window_title", "Отчёт \"Q3\".docx - Word".into()),
            ("width", info.width.to_string()),
            ("height", info.height.to_string()),
        ];
        let sent = form_fields(request);
        assert_eq!(sent.iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>(), expected, "{endpoint}");
        let all = parts(&request.body, content_type.strip_prefix(FORM).unwrap());
        let (headers, image) = all.last().unwrap();
        assert_eq!(headers["content-disposition"], "form-data; name=\"frame\"; filename=\"frame.jpg\"");
        assert_eq!(headers["content-type"], "image/jpeg");
        assert_eq!(image, jpeg);
        // A text field carries its name and nothing else; the file its name and its type.
        assert!(all.iter().all(|(headers, _)| headers.len() == if headers["content-disposition"].contains("filename=") { 2 } else { 1 }));
    }

    fn assert_activity(request: &Received, endpoint: &str, id_field: &str, id: &str, item: &ActivityItem) {
        assert_eq!(request.line, format!("POST /api/v1/agents/{endpoint} HTTP/1.1"));
        assert_eq!(request.header("authorization"), format!("Bearer {TOKEN}"));
        assert!(request.header("content-type").starts_with("application/json"));
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(body.as_object().unwrap().keys().map(String::as_str).collect::<Vec<_>>(), [id_field, "items"]);
        assert_eq!(body[id_field], json!(id));
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].as_object().unwrap().keys().map(String::as_str).collect::<Vec<_>>(), ["id", "at", "kind", "process", "title"]);
        assert_eq!(serde_json::from_value::<ActivityItem>(items[0].clone()).unwrap(), *item);
    }

    struct Bench {
        root: std::path::PathBuf,
        spool: Arc<WatchSpool>,
        orders: Arc<WatchState>,
        sessions: Arc<SessionState>,
    }

    impl Bench {
        fn new(name: &str, now: OffsetDateTime) -> Bench {
            let root = scratch(name);
            let spool = Arc::new(WatchSpool::new(&root).unwrap());
            let orders = Arc::new(WatchState::new(&root, now));
            let sessions = Arc::new(SessionState::new(&root, now));
            Bench { root, spool, orders, sessions }
        }

        fn uploader(&self, stub: &Stub, emit: Emit) -> WatchUploader {
            WatchUploader::new(Arc::new(OnceLock::from(stub.client())), self.spool.clone(), SpoolRouter::new(self.orders.clone(), self.sessions.clone()), emit)
        }

        fn session_id(&self, wts: u32, logon_ticks: i64, now: OffsetDateTime) -> String {
            SessionState::for_helper(&self.root, wts, logon_ticks, now).unwrap().unit.id
        }

        fn remove(self) {
            std::fs::remove_dir_all(Path::new(&self.root)).unwrap();
        }
    }

    /// Answers like the server: 409 for the session named, «stored» for a frame, «accepted» for a journal.
    fn server(refused_session: String) -> impl Fn(&Received) -> (u16, String) + Send + Sync + 'static {
        move |request| {
            let session = request.line.contains("session-frames") || request.line.contains("session-activity");
            if session && !refused_session.is_empty() && String::from_utf8_lossy(&request.body).contains(&refused_session) {
                return (409, "{\"detail\":\"over\"}".into());
            }
            let frame = request.line.contains("session-frames") || request.line.contains("recordings");
            (200, if frame { "{\"stored\":true}" } else { "{\"accepted\":1}" }.into())
        }
    }

    #[test]
    fn every_entry_goes_to_the_place_of_its_kind_and_a_session_waits_for_its_logon_to_be_acknowledged() {
        let now = clock::now();
        let bench = Bench::new("upload-shapes", now);
        bench.sessions.set_policy(Some(all_scope()), now).unwrap();
        bench.sessions.observe(&[logon(201, 1, "WIN\\a", true), logon(202, 2, "WIN\\b", true), logon(203, 3, "WIN\\r", true)], now).unwrap();
        let (id_a, id_b, id_r) = (bench.session_id(201, 1, now), bench.session_id(202, 2, now), bench.session_id(203, 3, now));
        // The logons of A and R have been acknowledged; the logon of B has not, so its frame must wait.
        let reports = bench.sessions.pending_reports(now, Duration::from_secs(60), 50);
        let acknowledged: Vec<_> = reports.into_iter().filter(|report| report.id != id_b).collect();
        bench.sessions.reported(&acknowledged, &HashSet::new(), now).unwrap();
        assert!(bench.sessions.deliverable(&id_a) && !bench.sessions.deliverable(&id_b) && bench.sessions.deliverable(&id_r));

        let picture: Vec<u8> = [0xFF, 0xD8, 0xFF, 0xE0].into_iter().chain((0..40_000u32).map(|n| (n * 7 + 3) as u8)).chain([0xFF, 0xD9]).collect();
        let small = [0xFF, 0xD8, 0xFF, 0xE0, 0, 0, 0xFF, 0xD9];
        let order_frame = frame(now, 60, 1920, 1080);
        let order_entry = entry(now, 55, "app", "winword.exe", "Отчёт.docx - Word");
        let session_frame = frame(now, 50, 1920, 1080);
        let session_entry = entry(now, 45, "window", "mstsc.exe", "srv-db1 - Remote Desktop");
        let (order, a, b, r) = (RecordingRef::of_order(FIRST), RecordingRef::of_session(&id_a), RecordingRef::of_session(&id_b), RecordingRef::of_session(&id_r));
        bench.spool.add_frame(&order, &order_frame, &picture).unwrap(); // → recordings, 200
        bench.spool.add_activity(&order, std::slice::from_ref(&order_entry)).unwrap(); // → watch-activity, 200
        bench.spool.add_frame(&a, &session_frame, &picture).unwrap(); // → session-frames, 200
        bench.spool.add_activity(&a, std::slice::from_ref(&session_entry)).unwrap(); // → session-activity, 200
        bench.spool.add_frame(&r, &frame(now, 40, 8, 8), &small).unwrap(); // → session-frames, 409: purged
        bench.spool.add_frame(&r, &frame(now, 39, 8, 8), &small).unwrap(); // of a unit that is over: not sent at all
        bench.spool.add_frame(&b, &frame(now, 35, 8, 8), &small).unwrap(); // not deliverable yet: stays

        let stub = Stub::new(server(id_r.clone()));
        assert!(!bench.uploader(&stub, silent()).send_pending(&StopToken::new()).unwrap());
        let sent = stub.received();
        assert_eq!(sent.len(), 5, "exactly the five deliverable entries go out in one pass");
        assert_frame(&sent[0], "recordings", "order_id", FIRST, &order_frame, &picture);
        assert_activity(&sent[1], "watch-activity", "order_id", FIRST, &order_entry);
        assert_frame(&sent[2], "session-frames", "session_id", &id_a, &session_frame, &picture);
        assert_activity(&sent[3], "session-activity", "session_id", &id_a, &session_entry);
        assert_eq!(sent[4].line, "POST /api/v1/agents/session-frames HTTP/1.1");
        assert_eq!(field(&sent[4], "session_id"), id_r);
        drop(stub);
        let left = bench.spool.pending().unwrap();
        assert_eq!(left.len(), 1, "only the held frame of B stays; what was recorded for R is deleted");
        assert_eq!(left[0].unit, b);
        assert!(!bench.spool.has_pending(&r));
        assert!(!bench.sessions.deliverable(&id_r) && !bench.sessions.deliverable(&id_b));
        assert_eq!(SessionState::for_helper(&bench.root, 203, 3, now), None, "a session the server called over goes on being recorded");

        // Once the logon of B is acknowledged its held frame goes to the place of sessions.
        let reports = bench.sessions.pending_reports(now, Duration::from_secs(60), 50);
        bench.sessions.reported(&reports, &HashSet::new(), now).unwrap();
        let stub = Stub::new(server(String::new()));
        assert!(!bench.uploader(&stub, silent()).send_pending(&StopToken::new()).unwrap());
        let sent = stub.received();
        assert_eq!(sent.len(), 1);
        assert_eq!(field(&sent[0], "session_id"), id_b);
        drop(stub);
        assert!(bench.spool.pending().unwrap().is_empty(), "the spool did not drain");
        bench.remove();
    }

    #[test]
    fn a_409_ends_the_order_and_deletes_what_was_collected_for_it() {
        let now = clock::now();
        let bench = Bench::new("upload-409", now);
        let orders = crate::orders::parse_orders(&json!([
            {"order_id": FIRST, "username": "", "expires_at": clock::iso(now + time::Duration::days(1))},
            {"order_id": SECOND, "username": "", "expires_at": clock::iso(now + time::Duration::days(1))},
        ]));
        bench.orders.replace(orders.clone(), now).unwrap();
        let (first, second) = (RecordingRef::of_order(FIRST), RecordingRef::of_order(SECOND));
        for seconds_ago in [30, 20, 10] {
            bench.spool.add_frame(&first, &frame(now, seconds_ago, 8, 8), &[0xFF, 0xD8, 0xFF]).unwrap();
        }
        bench.spool.add_frame(&second, &frame(now, 25, 8, 8), &[0xFF, 0xD8, 0xFF]).unwrap();
        let stub = Stub::new(|request: &Received| if String::from_utf8_lossy(&request.body).contains(FIRST) { (409, "{\"detail\":\"over\"}".to_string()) } else { (200, "{\"stored\":true}".to_string()) });
        assert!(!bench.uploader(&stub, silent()).send_pending(&StopToken::new()).unwrap());
        // One refusal is enough: the other frames of the order are not offered, the other order is served.
        assert_eq!(stub.received().len(), 2);
        drop(stub);
        assert!(bench.spool.pending().unwrap().is_empty());
        assert_eq!(bench.orders.orders().iter().map(|order| order.order_id.as_str()).collect::<Vec<_>>(), [SECOND]);
        // The server still lists the order: it rests for ten minutes all the same.
        bench.orders.replace(orders, now + time::Duration::minutes(1)).unwrap();
        assert_eq!(bench.orders.orders().len(), 1);
        bench.remove();
    }

    #[test]
    fn an_entry_the_server_will_never_take_is_dropped_and_an_error_that_may_pass_keeps_it() {
        let now = clock::now();
        let bench = Bench::new("upload-422-500", now);
        let order = RecordingRef::of_order(FIRST);
        bench.spool.add_frame(&order, &frame(now, 30, 8, 8), &[0xFF, 0xD8, 0xFF]).unwrap();
        bench.spool.add_activity(&order, &[entry(now, 20, "app", "winword.exe", "")]).unwrap();
        let shadow = ShadowInfo { id: uuid::Uuid::new_v4().to_string(), at: clock::iso(now), channel: "web".into(), filename: "a.txt".into(), size: 1, ..Default::default() };
        bench.spool.add_shadow(&order, &shadow, b"x").unwrap();
        // 422 for the frame, 500 for the journal: the frame goes, the journal and all behind it stay.
        let stub = Stub::new(|request: &Received| if request.line.contains("recordings") { (422, "{\"detail\":\"frame\"}".to_string()) } else { (500, "{\"detail\":\"down\"}".to_string()) });
        let failure = bench.uploader(&stub, silent()).send_pending(&StopToken::new()).unwrap_err();
        assert!(failure.to_string().contains("500"));
        assert_eq!(stub.received().len(), 2);
        drop(stub);
        let left = bench.spool.pending().unwrap();
        assert_eq!(left.iter().map(|entry| entry.kind).collect::<Vec<_>>(), [EntryKind::Activity, EntryKind::Shadow]);
        // A server that is not there at all: the same, nothing is lost.
        let gone = Stub::new(|_| (200, String::new()));
        let client = gone.client();
        drop(gone);
        let uploader = WatchUploader::new(Arc::new(OnceLock::from(client)), bench.spool.clone(), SpoolRouter::new(bench.orders.clone(), bench.sessions.clone()), silent());
        assert!(uploader.send_pending(&StopToken::new()).is_err());
        assert_eq!(bench.spool.pending().unwrap().len(), 2);
        // An agent that is stopping sends nothing more and loses nothing.
        let stopping = StopToken::new();
        stopping.stop();
        assert!(!uploader.send_pending(&stopping).unwrap());
        assert_eq!(bench.spool.pending().unwrap().len(), 2);
        bench.remove();
    }

    #[test]
    fn a_copy_of_a_file_is_sent_with_its_fields_to_the_place_of_copies() {
        let now = clock::now();
        let bench = Bench::new("upload-shadow", now);
        let order = RecordingRef::of_order(FIRST);
        let info = ShadowInfo {
            id: uuid::Uuid::new_v4().to_string(),
            at: clock::iso(now),
            channel: "usb".into(),
            filename: "Ведомость.xlsx".into(),
            destination: "E:\\".into(),
            username: "KAZTBU\\ivanov".into(),
            sha256: "ab".repeat(32),
            size: 30_000_000,
            truncated: true,
        };
        bench.spool.add_shadow(&order, &info, b"PK\x03\x04 the first bytes").unwrap();
        let stub = Stub::new(|_| (200, "{\"stored\":true}".to_string()));
        assert!(!bench.uploader(&stub, silent()).send_pending(&StopToken::new()).unwrap());
        let sent = stub.received();
        drop(stub);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].line, "POST /api/v1/agents/shadow-copies HTTP/1.1");
        assert_eq!(sent[0].header("authorization"), format!("Bearer {TOKEN}"));
        let expected = [
            ("order_id", FIRST.to_string()),
            ("id", info.id.clone()),
            ("at", info.at.clone()),
            ("channel", "usb".into()),
            ("filename", "Ведомость.xlsx".into()),
            ("destination", "E:\\".into()),
            ("username", "KAZTBU\\ivanov".into()),
            ("sha256", info.sha256.clone()),
            ("size", "30000000".into()),
            ("truncated", "1".into()),
        ];
        assert_eq!(form_fields(&sent[0]).iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>(), expected);
        let all = parts(&sent[0].body, sent[0].header("content-type").strip_prefix(FORM).unwrap());
        let (headers, content) = all.last().unwrap();
        assert_eq!(headers["content-disposition"], "form-data; name=\"file\"; filename=\"copy.bin\"");
        assert_eq!(headers["content-type"], "application/octet-stream");
        assert_eq!(content, b"PK\x03\x04 the first bytes");
        assert!(bench.spool.pending().unwrap().is_empty());
        bench.remove();
    }

    #[test]
    fn an_unreadable_entry_is_dropped_and_does_not_hold_the_others_back() {
        let now = clock::now();
        let bench = Bench::new("upload-damaged", now);
        let order = RecordingRef::of_order(FIRST);
        bench.spool.add_frame(&order, &frame(now, 30, 8, 8), &[0xFF, 0xD8, 0xFF]).unwrap();
        bench.spool.add_frame(&order, &frame(now, 20, 8, 8), &[0xFF, 0xD8, 0xFF]).unwrap();
        std::fs::write(&bench.spool.pending().unwrap()[0].path, b"brought from another computer").unwrap();
        let stub = Stub::new(|_| (200, "{\"stored\":true}".to_string()));
        assert!(!bench.uploader(&stub, silent()).send_pending(&StopToken::new()).unwrap());
        assert_eq!(stub.received().len(), 1);
        drop(stub);
        assert!(bench.spool.pending().unwrap().is_empty());
        bench.remove();
    }

    #[test]
    fn the_loop_sends_what_waits_reports_what_the_limits_dropped_and_ends_when_the_agent_stops() {
        let now = clock::now();
        let bench = Bench::new("upload-loop", now);
        let order = RecordingRef::of_order(FIRST);
        // Eight days old: over the age limit, dropped unsent and reported.
        bench.spool.add_frame(&order, &frame(now, 8 * 86_400, 8, 8), &[0xFF, 0xD8, 0xFF]).unwrap();
        bench.spool.add_frame(&order, &frame(now, 10, 8, 8), &[0xFF, 0xD8, 0xFF]).unwrap();
        let events: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
        let seen = events.clone();
        let emit: Emit = Arc::new(move |event_type: &str, details: Value, _: Option<i32>| seen.lock().unwrap().push((event_type.to_string(), details)));
        let stub = Stub::new(|_| (200, "{\"stored\":true}".to_string()));
        let connection = Arc::new(OnceLock::new());
        let router = SpoolRouter::new(bench.orders.clone(), bench.sessions.clone());
        let uploader = WatchUploader::new(connection.clone(), bench.spool.clone(), router, emit);
        let stop = StopToken::new();
        let signal = stop.clone();
        let running = std::thread::spawn(move || uploader.run(&signal));
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while events.lock().unwrap().is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let maintained_offline = !events.lock().unwrap().is_empty();
        assert!(connection.set(stub.client()).is_ok());
        while stub.received().is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        stop.stop();
        running.join().unwrap();
        assert!(maintained_offline, "the spool was checked before the server connection existed");
        assert_eq!(stub.received().len(), 1);
        drop(stub);
        assert!(bench.spool.pending().unwrap().is_empty());
        assert_eq!(*events.lock().unwrap(), [("agent.capability_error".to_string(), json!({"channel": "watch", "reason": "spool_limit", "dropped": 1}))]);
        bench.remove();
    }
}
