//! The folder through which the capture helper in a user session and the agent exchange everything (the «watch»
//! folder in the data folder of the agent). Nothing else connects the two processes.
//!
//! ```text
//! spool\{kind}-{id}\{ticks}-{frame}.frame     one frame: its fields and the JPEG; written by the helper
//! spool\{kind}-{id}\{ticks}-{uuid}.activity   up to 200 journal entries; written by the helper
//! spool\{kind}-{id}\{ticks}-{uuid}.shadow     a copy of a file that left (WT-04); written by the agent
//! active\{kind}-{id}.{session}                «this session is recording this unit», refreshed by the helper
//! signal-{kind}                               touched by the agent: take a frame now (policy, media) or stop
//! ```
//!
//! Every entry is protected by the computer (DPAPI). In the spool the helper only adds entries and the agent
//! only sends and removes them, so neither waits for the other; the one entry the agent adds itself is the
//! «stopped» of a recording whose helper vanished. Settings travel the other way in `watch.bin` and
//! `sessions.bin`. The folder is created readable by the system, the administrators and the account the agent
//! runs under, whatever its parent allows. Names and layouts are those of the C# agent: what it left unsent on
//! an upgraded computer is sent.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use dlp_core::{clock, dpapi, fsx};

use crate::orders::{is_uuid, ActivePage, WatchExclusions};
use crate::stamp;

/// What a folder of the spool records for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecordingKind {
    /// An order of special control (7.18).
    Order,
    /// A logon session on a protected server (7.17).
    Session,
}

impl RecordingKind {
    fn name(self) -> &'static str {
        match self {
            RecordingKind::Order => "order",
            RecordingKind::Session => "session",
        }
    }
}

/// A recording: its kind and the identifier of the order or of the session, a UUID either way. The kind is part
/// of the folder name, so after a restart a leftover is still sent to the right place.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecordingRef {
    pub kind: RecordingKind,
    pub id: String,
}

impl RecordingRef {
    pub fn of_order(id: &str) -> RecordingRef {
        RecordingRef { kind: RecordingKind::Order, id: id.to_string() }
    }

    pub fn of_session(id: &str) -> RecordingRef {
        RecordingRef { kind: RecordingKind::Session, id: id.to_string() }
    }

    pub fn folder(&self) -> String {
        format!("{}-{}", self.kind.name(), self.id)
    }

    pub fn is_session(&self) -> bool {
        self.kind == RecordingKind::Session
    }

    /// Reads a folder name back; `None` for a name no helper of this agent wrote.
    pub fn try_parse(folder: &str) -> Option<RecordingRef> {
        [RecordingKind::Order, RecordingKind::Session].into_iter().find_map(|kind| {
            let id = folder.strip_prefix(kind.name())?.strip_prefix('-')?;
            is_uuid(id).then(|| RecordingRef { kind, id: id.to_string() })
        })
    }
}

/// One thing to record now: its reference and the settings that decide how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordingUnit {
    pub unit: RecordingRef,
    pub interval_seconds: i32,
    pub starts_at: Option<OffsetDateTime>,
    pub expires_at: Option<OffsetDateTime>,
    pub hourly_snapshots: bool,
    pub show_indicator: bool,
    pub exclusions: WatchExclusions,
}

impl RecordingUnit {
    pub(crate) fn in_effect(&self, now: OffsetDateTime) -> bool {
        self.starts_at.is_none_or(|start| now >= start) && self.expires_at.is_none_or(|end| now < end)
    }
}

/// What the capture helper last observed. The order also ranks simultaneous sessions for the same order.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CaptureHealth {
    Recording,
    Failed,
    Paused,
    Locked,
}

/// Capture state for one order on the endpoint, sent with the heartbeat.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct RecordingStatus {
    pub order_id: String,
    pub username: String,
    pub(crate) status: CaptureHealth,
}

#[derive(Deserialize, Serialize)]
struct RecordingMarker {
    agent_pid: u32,
    #[serde(with = "stamp::text")]
    at: OffsetDateTime,
    username: String,
    status: CaptureHealth,
}

#[derive(Deserialize, Serialize)]
struct HourlyCheckpoint {
    slot: i64,
    seed: String,
    complete: bool,
}

/// The fields of a frame that travel with it: the same for an order and for a session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FrameInfo {
    pub frame_id: String,
    pub captured_at: String,
    pub trigger: String,
    pub monitor: i32,
    pub monitors: i32,
    pub username: String,
    pub process: String,
    pub window_title: String,
    pub width: i32,
    pub height: i32,
}

/// One entry of the journal of windows and programs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActivityItem {
    pub id: String,
    pub at: String,
    pub kind: String,
    pub process: String,
    pub title: String,
}

impl ActivityItem {
    /// An entry made now.
    pub fn now(kind: &str, process: &str, title: &str) -> ActivityItem {
        Self::at(clock::now(), kind, process, title)
    }

    pub(crate) fn at(moment: OffsetDateTime, kind: &str, process: &str, title: &str) -> ActivityItem {
        ActivityItem { id: uuid::Uuid::new_v4().to_string(), at: clock::iso(moment), kind: kind.to_string(), process: process.to_string(), title: title.to_string() }
    }
}

/// A copy of a file that left by a controlled channel while its person was under special control (WT-04):
/// written to a removable medium (channel «usb») or sent to a site (channel «web»). `destination`: the medium
/// or the site.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShadowInfo {
    pub id: String,
    pub at: String,
    pub channel: String,
    pub filename: String,
    pub destination: String,
    pub username: String,
    pub sha256: String,
    pub size: i64,
    pub truncated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Frame,
    Activity,
    Shadow,
}

impl EntryKind {
    fn of(extension: Option<&str>) -> Option<EntryKind> {
        match extension {
            Some("frame") => Some(EntryKind::Frame),
            Some("activity") => Some(EntryKind::Activity),
            Some("shadow") => Some(EntryKind::Shadow),
            _ => None,
        }
    }
}

/// Something waiting in the spool to be sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub path: PathBuf,
    pub unit: RecordingRef,
    pub kind: EntryKind,
    /// The moment of the entry in ticks of .NET, read from its name.
    pub ticks: i64,
    pub length: u64,
}

/// The longest title of a window or of a page the server keeps, in the units of text Windows counts in.
const TITLE_LENGTH: usize = 300;

/// At most 300 units of a title, never half a character.
pub(crate) fn clip(title: &str) -> String {
    let units: Vec<u16> = title.encode_utf16().collect();
    if units.len() <= TITLE_LENGTH {
        return title.to_string();
    }
    let split_pair = (0xD800..0xDC00).contains(&units[TITLE_LENGTH - 1]);
    String::from_utf16_lossy(&units[..if split_pair { TITLE_LENGTH - 1 } else { TITLE_LENGTH }])
}

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// Fields and a payload in one protected file: the length of the fields (four bytes, little-endian), the fields
/// as JSON, the payload.
pub(crate) fn pack<T: Serialize>(fields: &T, payload: &[u8]) -> io::Result<Vec<u8>> {
    let fields = serde_json::to_vec(fields).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let mut clear = Vec::with_capacity(4 + fields.len() + payload.len());
    clear.extend_from_slice(&(fields.len() as i32).to_le_bytes());
    clear.extend_from_slice(&fields);
    clear.extend_from_slice(payload);
    Ok(clear)
}

pub(crate) fn unpack<T: for<'de> Deserialize<'de>>(clear: &[u8]) -> io::Result<(T, Vec<u8>)> {
    let length = clear.get(..4).map_or(-1, |head| i32::from_le_bytes([head[0], head[1], head[2], head[3]]));
    if length <= 0 || length as usize > clear.len() - 4 {
        return Err(invalid("layout"));
    }
    let end = 4 + length as usize;
    let fields = serde_json::from_slice(&clear[4..end]).map_err(|_| invalid("fields"))?;
    Ok((fields, clear[end..].to_vec()))
}

fn ticks_of(moment: &str) -> io::Result<i64> {
    stamp::parse(moment).map(stamp::ticks).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "an entry without its moment"))
}

fn entry_files(directory: &Path) -> io::Result<Vec<(PathBuf, EntryKind, u64)>> {
    let mut files = Vec::new();
    for file in fs::read_dir(directory)? {
        let file = file?;
        let path = file.path();
        if let Some(kind) = EntryKind::of(path.extension().and_then(|extension| extension.to_str())) {
            // An entry sent and removed since the listing began is no longer waiting.
            if let Ok(metadata) = file.metadata() {
                files.push((path, kind, metadata.len()));
            }
        }
    }
    Ok(files)
}

pub struct WatchSpool {
    root: PathBuf,
    spool: PathBuf,
    active: PathBuf,
}

impl WatchSpool {
    /// Space for roughly a day at one frame per second on three 480p monitors, at 25 KiB per frame.
    pub const MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024;
    #[cfg(windows)]
    const DISK_RESERVE: u64 = 2 * 1024 * 1024 * 1024;
    /// …and nothing older than this.
    pub const MAX_AGE: Duration = Duration::days(7);
    /// The largest batch of journal entries the server takes.
    pub const ACTIVITY_BATCH: usize = 200;
    /// The largest copy of a file kept (WT-04): what is larger is copied up to this size and marked cut.
    pub const MAX_SHADOW_BYTES: usize = 25 * 1024 * 1024;

    /// The agent can retry preparing this location without restarting its other channels.
    pub fn at(data_root: &Path) -> WatchSpool {
        let root = data_root.join("watch");
        let spool = root.join("spool");
        let active = root.join("active");
        WatchSpool { root, spool, active }
    }

    pub fn new(data_root: &Path) -> io::Result<WatchSpool> {
        let spool = Self::at(data_root);
        spool.prepare()?;
        Ok(spool)
    }

    pub(crate) fn prepare(&self) -> io::Result<()> {
        if !self.root.is_dir() {
            if let Some(parent) = self.root.parent() {
                fs::create_dir_all(parent)?;
            }
            crate::acl::create_closed(&self.root)?;
        }
        fs::create_dir_all(&self.spool)?;
        fs::create_dir_all(&self.active)
    }

    #[cfg(windows)]
    fn disk_budget(&self, occupied: u64, limit: u64) -> u64 {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

        let path: Vec<u16> = self.spool.as_os_str().encode_wide().chain([0]).collect();
        let mut free = 0;
        // The path is null-terminated and the output lives until the call returns.
        if unsafe { GetDiskFreeSpaceExW(PCWSTR(path.as_ptr()), Some(&mut free), None, None) }.is_ok() {
            occupied.saturating_add(free).saturating_sub(Self::DISK_RESERVE).min(limit)
        } else {
            limit
        }
    }

    #[cfg(not(windows))]
    fn disk_budget(&self, _occupied: u64, limit: u64) -> u64 {
        limit
    }

    fn write(&self, unit: &RecordingRef, name: &str, clear: &[u8]) -> io::Result<()> {
        // The agent removes the folder of a unit that is over; a helper that is still finishing makes it anew.
        if !self.spool.is_dir() {
            self.prepare()?;
        }
        let directory = self.spool.join(unit.folder());
        fs::create_dir_all(&directory)?;
        fsx::write_protected(&directory.join(name), clear)
    }

    fn open(path: &Path) -> io::Result<Vec<u8>> {
        dpapi::unprotect(&fs::read(path)?).map_err(|_| invalid("protection"))
    }

    pub fn add_frame(&self, unit: &RecordingRef, info: &FrameInfo, jpeg: &[u8]) -> io::Result<()> {
        let ticks = ticks_of(&info.captured_at)?;
        self.write(unit, &format!("{ticks:019}-{}.frame", info.frame_id), &pack(info, jpeg)?)
    }

    /// The fields and the picture of a frame. An error of the kind `InvalidData` means the entry is damaged or
    /// was written on another computer and can never be sent; any other error may pass.
    pub fn read_frame(&self, path: &Path) -> io::Result<(FrameInfo, Vec<u8>)> {
        unpack(&Self::open(path)?)
    }

    /// Keeps journal entries, in batches the server takes.
    pub fn add_activity(&self, unit: &RecordingRef, items: &[ActivityItem]) -> io::Result<()> {
        for batch in items.chunks(Self::ACTIVITY_BATCH) {
            let ticks = ticks_of(&batch[0].at)?;
            let clear = serde_json::to_vec(batch).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            self.write(unit, &format!("{ticks:019}-{}.activity", uuid::Uuid::new_v4()), &clear)?;
        }
        Ok(())
    }

    pub fn read_activity(&self, path: &Path) -> io::Result<Vec<ActivityItem>> {
        serde_json::from_slice(&Self::open(path)?).map_err(|_| invalid("entries"))
    }

    pub fn add_shadow(&self, unit: &RecordingRef, info: &ShadowInfo, content: &[u8]) -> io::Result<()> {
        let ticks = ticks_of(&info.at)?;
        self.write(unit, &format!("{ticks:019}-{}.shadow", info.id), &pack(info, content)?)
    }

    pub fn read_shadow(&self, path: &Path) -> io::Result<(ShadowInfo, Vec<u8>)> {
        unpack(&Self::open(path)?)
    }

    /// Everything waiting to be sent, oldest first across all units.
    pub fn pending(&self) -> io::Result<Vec<Entry>> {
        let mut entries = Vec::new();
        for directory in fs::read_dir(&self.spool)? {
            let directory = directory?;
            let Some(unit) = directory.file_name().to_str().and_then(RecordingRef::try_parse) else { continue };
            let files = match entry_files(&directory.path()) {
                Ok(files) => files,
                // The folder of a unit that is over was removed since the listing began.
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            for (path, kind, length) in files {
                let name = path.file_name().and_then(|name| name.to_str()).unwrap_or("");
                let moment = name.get(..19).filter(|digits| name.len() > 19 && digits.bytes().all(|byte| byte.is_ascii_digit()));
                if let Some(ticks) = moment.and_then(|digits| digits.parse::<i64>().ok()) {
                    entries.push(Entry { path, unit: unit.clone(), kind, ticks, length });
                }
            }
        }
        entries.sort_by(|a, b| a.ticks.cmp(&b.ticks).then_with(|| a.path.cmp(&b.path)));
        Ok(entries)
    }

    /// True while anything of this unit is still waiting to be sent.
    pub fn has_pending(&self, unit: &RecordingRef) -> bool {
        entry_files(&self.spool.join(unit.folder())).is_ok_and(|files| !files.is_empty())
    }

    /// Keeps the spool within its limits: entries older than the age limit go, then the oldest ones until the
    /// rest fits into the size limit. Returns how many entries were dropped unsent.
    pub fn enforce(&self, now: OffsetDateTime, max_bytes: u64, max_age: Duration) -> io::Result<usize> {
        let entries = self.pending()?;
        let oldest = stamp::ticks(now - max_age);
        let mut total: u64 = entries.iter().map(|entry| entry.length).sum();
        let max_bytes = self.disk_budget(total, max_bytes);
        let mut dropped = 0;
        for entry in &entries {
            if entry.ticks >= oldest && total <= max_bytes {
                break;
            }
            fsx::remove(&entry.path)?;
            total -= entry.length;
            dropped += 1;
        }
        Ok(dropped)
    }

    /// Removes what an interrupted helper left behind and the empty folders of units that are over.
    pub fn tidy(&self, folders_in_force: &HashSet<String>, now: OffsetDateTime) -> io::Result<()> {
        let stale = SystemTime::from(now - Duration::hours(1));
        for directory in fs::read_dir(&self.spool)? {
            let directory = directory?;
            if !directory.file_type()?.is_dir() {
                continue;
            }
            let mut empty = true;
            for file in fs::read_dir(directory.path())? {
                let file = file?;
                let unfinished = file.path().extension().is_some_and(|extension| extension == "tmp");
                if unfinished && file.metadata().and_then(|metadata| metadata.modified()).is_ok_and(|written| written < stale) {
                    fsx::remove(&file.path())?;
                } else {
                    empty = false;
                }
            }
            if empty && !directory.file_name().to_str().is_some_and(|name| folders_in_force.contains(name)) {
                // A helper that is still finishing may add an entry in between: the folder then goes on a later pass.
                let _ = fs::remove_dir(directory.path());
            }
        }
        // A disconnected user can return to the same logon within an hour. Retain the last
        // checkpoint for longer than that, including across a service restart.
        match fs::read_dir(self.root.join("hourly")) {
            Ok(checkpoints) => {
                let oldest = SystemTime::from(now - Duration::days(7));
                for file in checkpoints {
                    let file = file?;
                    if file.metadata().and_then(|metadata| metadata.modified()).is_ok_and(|written| written < oldest) {
                        fsx::remove(&file.path())?;
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }

    /// Deletes everything recorded for a unit (the server answered 409 or refused it).
    pub fn purge(&self, unit: &RecordingRef) -> io::Result<()> {
        match fs::remove_dir_all(self.spool.join(unit.folder())) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    fn signal_path(&self, kind: &str) -> PathBuf {
        self.root.join(format!("signal-{kind}"))
    }

    fn page_path(&self) -> PathBuf {
        self.root.join("active-page")
    }

    /// WT-06: the page in front of a browser while an order is in force (written by the service from what the
    /// extension tells it); None forgets it. Kept protected, like everything of the recording.
    pub fn set_active_page(&self, page: Option<&ActivePage>) {
        match page {
            Some(page) => {
                let _ = fsx::write_protected(&self.page_path(), serde_json::json!({"host": page.host, "title": page.title}).to_string().as_bytes());
            }
            None => {
                let _ = fs::remove_file(self.page_path());
            }
        }
    }

    /// The page in front of a browser, read by the capture helpers.
    pub fn active_page(&self) -> Option<ActivePage> {
        let clear = fsx::read_protected(&self.page_path()).ok()??;
        let value: serde_json::Value = serde_json::from_slice(&clear).ok()?;
        Some(ActivePage { host: dlp_core::json::text(&value, "host").to_string(), title: dlp_core::json::text(&value, "title").to_string() })
    }

    /// Asks every capture helper for a frame now («policy», «media», «print») or to end («stop»).
    pub fn signal(&self, kind: &str) {
        // Two events at the same instant: the signal of the other writer is the same request.
        let _ = fs::write(self.signal_path(kind), clock::now_iso());
    }

    /// When the signal was last given; the helper compares this with what it saw on its previous look.
    pub fn signal_time(&self, kind: &str) -> Option<SystemTime> {
        fs::metadata(self.signal_path(kind)).and_then(|metadata| metadata.modified()).ok()
    }

    fn marker(&self, unit: &RecordingRef, session: u32) -> PathBuf {
        self.active.join(format!("{}.{session}", unit.folder()))
    }

    fn read_marker(path: &Path) -> Option<RecordingMarker> {
        let clear = fsx::read_protected(path).ok()??;
        serde_json::from_slice(&clear).ok()
    }

    fn parse_marker(path: &Path) -> Option<(RecordingRef, u32)> {
        let (folder, session) = path.file_name()?.to_str()?.rsplit_once('.')?;
        Some((RecordingRef::try_parse(folder)?, session.parse().ok()?))
    }

    /// Records the actual state seen by a capture helper for this session.
    pub(crate) fn mark_recording(
        &self,
        unit: &RecordingRef,
        session: u32,
        agent_pid: u32,
        now: OffsetDateTime,
        username: &str,
        status: CaptureHealth,
    ) -> io::Result<()> {
        let marker = RecordingMarker { agent_pid, at: now, username: username[..username.floor_char_boundary(200)].to_owned(), status };
        let clear = serde_json::to_vec(&marker).map_err(io::Error::other)?;
        fsx::write_protected(&self.marker(unit, session), &clear)
    }

    /// Fresh special-control observations from helpers of this agent process. When multiple
    /// sessions are in scope, an order is recording as soon as one of its helpers confirms it.
    pub fn recording_status(&self, now: OffsetDateTime) -> io::Result<Vec<RecordingStatus>> {
        let mut orders: BTreeMap<String, RecordingStatus> = BTreeMap::new();
        for marker in fs::read_dir(&self.active)? {
            let path = marker?.path();
            let Some((unit, _)) = Self::parse_marker(&path) else { continue };
            if unit.is_session() {
                continue;
            }
            let Some(marker) = Self::read_marker(&path) else { continue };
            if marker.agent_pid != std::process::id() || marker.at > now || now - marker.at >= Duration::seconds(25) {
                continue;
            }
            if orders.get(&unit.id).is_none_or(|existing| (marker.status, &marker.username) < (existing.status, &existing.username)) {
                orders.insert(unit.id.clone(), RecordingStatus { order_id: unit.id, username: marker.username, status: marker.status });
            }
        }
        let mut status: Vec<_> = orders.into_values().collect();
        status.sort_by_key(|item| item.status);
        status.truncate(64);
        Ok(status)
    }

    #[cfg(test)]
    pub(crate) fn mark_active(&self, unit: &RecordingRef, session: u32, now: OffsetDateTime) -> io::Result<()> {
        fs::write(self.marker(unit, session), clock::iso(now))
    }

    fn hourly_path(&self, unit: &RecordingRef, session: u32, logon_ticks: i64) -> PathBuf {
        self.root.join("hourly").join(format!("{}.{session}.{logon_ticks}", unit.folder()))
    }

    fn read_checkpoint(path: &Path) -> Option<HourlyCheckpoint> {
        serde_json::from_slice(&fs::read(path).ok()?).ok()
    }

    fn write_checkpoint(path: &Path, slot: i64, seed: uuid::Uuid, complete: bool) -> io::Result<()> {
        let checkpoint = HourlyCheckpoint { slot, seed: seed.to_string(), complete };
        let bytes = serde_json::to_vec(&checkpoint).map_err(io::Error::other)?;
        fsx::atomic_write(path, &bytes)
    }

    pub(crate) fn last_hourly_slot(&self, unit: &RecordingRef, session: u32, logon_ticks: i64) -> Option<i64> {
        let checkpoint = Self::read_checkpoint(&self.hourly_path(unit, session, logon_ticks))?;
        checkpoint.complete.then_some(checkpoint.slot)
    }

    /// Keep the frame IDs stable if a helper gets interrupted partway through writing the monitors.
    pub(crate) fn reserve_hourly_slot(&self, unit: &RecordingRef, session: u32, logon_ticks: i64, slot: i64) -> io::Result<uuid::Uuid> {
        let path = self.hourly_path(unit, session, logon_ticks);
        if let Some(seed) = Self::read_checkpoint(&path)
            .filter(|checkpoint| checkpoint.slot == slot)
            .and_then(|checkpoint| uuid::Uuid::parse_str(&checkpoint.seed).ok())
        {
            return Ok(seed);
        }
        let seed = uuid::Uuid::new_v4();
        fs::create_dir_all(self.root.join("hourly"))?;
        Self::write_checkpoint(&path, slot, seed, false)?;
        Ok(seed)
    }

    pub(crate) fn complete_hourly_slot(&self, unit: &RecordingRef, session: u32, logon_ticks: i64, slot: i64, seed: uuid::Uuid) -> io::Result<()> {
        Self::write_checkpoint(&self.hourly_path(unit, session, logon_ticks), slot, seed, true)
    }

    pub fn unmark(&self, unit: &RecordingRef, session: u32) -> io::Result<()> {
        fsx::remove(&self.marker(unit, session))
    }

    /// A marker without a live helper means the capture process went away without saying so: the person logged
    /// off, the computer lost power, an administrator ended the process. The journal then gets the «stopped»
    /// entry the helper could not write, dated by the last refresh of the marker.
    pub fn close_abandoned(&self, session_has_helper: impl Fn(u32) -> bool) -> io::Result<()> {
        for marker in fs::read_dir(&self.active)? {
            let marker = marker?.path();
            if marker.extension().is_some_and(|ext| ext == "tmp") {
                // An atomic marker write may be in progress.
                if fs::metadata(&marker).and_then(|meta| meta.modified()).ok().and_then(|time| time.elapsed().ok()).is_some_and(|age| age.as_secs() > 30) {
                    fsx::remove(&marker)?;
                }
                continue;
            }
            let Some((unit, session)) = Self::parse_marker(&marker) else {
                fsx::remove(&marker)?;
                continue;
            };
            if session_has_helper(session) {
                continue;
            }
            let noted = Self::read_marker(&marker).map(|note| note.at).or_else(|| fs::read_to_string(&marker).ok().and_then(|text| stamp::parse(&text)));
            let last = match noted {
                Some(last) => last,
                None => match fs::metadata(&marker).and_then(|metadata| metadata.modified()) {
                    Ok(modified) => OffsetDateTime::from(modified),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error),
                },
            };
            let stopped = ActivityItem { id: uuid::Uuid::new_v4().to_string(), at: clock::iso(last), kind: "stopped".into(), process: String::new(), title: String::new() };
            self.add_activity(&unit, &[stopped])?;
            fsx::remove(&marker)?;
        }
        Ok(())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::testing::{contains, scratch, FIRST, SECOND, THIRD};

    fn picture() -> Vec<u8> {
        (0..6000usize).map(|n| (n * 31 + 7) as u8).collect()
    }

    fn frame(now: OffsetDateTime, age: Duration) -> FrameInfo {
        FrameInfo {
            frame_id: uuid::Uuid::new_v4().to_string(),
            captured_at: clock::iso(now - age),
            trigger: "interval".into(),
            monitor: 0,
            monitors: 1,
            username: "ivanov".into(),
            process: "winword.exe".into(),
            window_title: "Отчёт.docx - Word".into(),
            width: 1920,
            height: 1080,
        }
    }

    fn frame_ids(spool: &WatchSpool) -> Vec<String> {
        let waiting = spool.pending().unwrap();
        waiting.iter().filter(|entry| entry.kind == EntryKind::Frame).map(|entry| spool.read_frame(&entry.path).unwrap().0.frame_id).collect()
    }

    #[test]
    fn the_spool_folder_is_closed_to_other_accounts() {
        let root = scratch("spool-acl");
        WatchSpool::new(&root).unwrap();
        let (protected, trustees) = crate::acl::access(&root.join("watch"));
        let own = crate::acl::own_sid().unwrap();
        assert!(protected, "the folder inherits the access of its parent");
        assert!(!trustees.is_empty());
        for trustee in trustees {
            assert!(trustee == "SY" || trustee == "BA" || trustee == own, "the spool folder is open to {trustee}");
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_folder_name_reads_back_into_its_kind() {
        assert_eq!(RecordingRef::try_parse(&format!("order-{FIRST}")), Some(RecordingRef::of_order(FIRST)));
        assert!(RecordingRef::try_parse(&format!("session-{SECOND}")).is_some_and(|unit| unit.is_session()));
        assert_eq!(RecordingRef::of_session(SECOND).folder(), format!("session-{SECOND}"));
        for name in ["..", "order-nope", "order", &format!("other-{FIRST}"), &format!("order-{FIRST}x")] {
            assert_eq!(RecordingRef::try_parse(name), None, "{name}");
        }
    }

    #[test]
    fn frames_are_kept_protected_read_oldest_first_and_dropped_by_age_then_size() {
        let root = scratch("spool-limits");
        let spool = WatchSpool::new(&root).unwrap();
        let order = RecordingRef::of_order(FIRST);
        let now = clock::now();
        let picture = picture();
        let frames = [frame(now, Duration::hours(2)), frame(now, Duration::days(8)), frame(now, Duration::hours(1)), frame(now, Duration::hours(3))];
        for info in &frames {
            spool.add_frame(&order, info, &picture).unwrap();
        }
        let waiting = spool.pending().unwrap();
        assert_eq!(frame_ids(&spool), [&frames[1], &frames[3], &frames[0], &frames[2]].map(|info| info.frame_id.clone()));
        let stored = fs::read(&waiting[0].path).unwrap();
        assert!(!contains(&stored, &picture[..64]) && !contains(&stored, b"ivanov") && !contains(&stored, "Отчёт".as_bytes()), "a spooled frame is readable on disk");
        let (info, jpeg) = spool.read_frame(&waiting[2].path).unwrap();
        assert_eq!((info, jpeg), (frames[0].clone(), picture.clone()));
        // Older than seven days: dropped unsent.
        assert_eq!(spool.enforce(now, WatchSpool::MAX_BYTES, WatchSpool::MAX_AGE).unwrap(), 1);
        assert_eq!(frame_ids(&spool).len(), 3);
        assert!(!frame_ids(&spool).contains(&frames[1].frame_id));
        // Room for two: the oldest goes first.
        let room_for_two = waiting[0].length * 5 / 2;
        assert_eq!(spool.enforce(now, room_for_two, WatchSpool::MAX_AGE).unwrap(), 1);
        assert_eq!(frame_ids(&spool), [frames[0].frame_id.clone(), frames[2].frame_id.clone()]);
        assert_eq!(spool.enforce(now, room_for_two, WatchSpool::MAX_AGE).unwrap(), 0);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_leftover_keeps_its_kind_across_a_restart_and_a_purge_takes_one_unit_only() {
        let root = scratch("spool-kinds");
        let spool = WatchSpool::new(&root).unwrap();
        let (order, session) = (RecordingRef::of_order(FIRST), RecordingRef::of_session(THIRD));
        let now = clock::now();
        spool.add_frame(&order, &frame(now, Duration::hours(2)), &picture()).unwrap();
        spool.add_frame(&order, &frame(now, Duration::hours(1)), &picture()).unwrap();
        spool.add_frame(&session, &frame(now, Duration::minutes(5)), &picture()).unwrap();
        // Something a helper of this agent never wrote is left alone and never sent.
        fs::create_dir_all(root.join("watch").join("spool").join("stranger")).unwrap();
        fs::write(root.join("watch").join("spool").join(order.folder()).join("note.frame"), b"x").unwrap();
        let reopened = WatchSpool::new(&root).unwrap();
        let waiting = reopened.pending().unwrap();
        assert_eq!(waiting.iter().filter(|entry| entry.unit.kind == RecordingKind::Order).count(), 2);
        assert_eq!(waiting.iter().filter(|entry| entry.unit.is_session()).count(), 1);
        assert!(reopened.has_pending(&session) && reopened.has_pending(&order));
        reopened.purge(&session).unwrap();
        reopened.purge(&session).unwrap();
        assert!(!reopened.has_pending(&session));
        assert!(reopened.pending().unwrap().iter().all(|entry| entry.unit == order));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn journal_entries_are_kept_in_batches_of_at_most_two_hundred() {
        let root = scratch("spool-journal");
        let spool = WatchSpool::new(&root).unwrap();
        let order = RecordingRef::of_order(FIRST);
        let now = clock::now();
        let entries: Vec<ActivityItem> = (0..250)
            .map(|n| ActivityItem {
                id: uuid::Uuid::new_v4().to_string(),
                at: clock::iso(now + Duration::seconds(n)),
                kind: "window".into(),
                process: "winword.exe".into(),
                title: format!("Отчёт {n}"),
            })
            .collect();
        spool.add_activity(&order, &entries).unwrap();
        let waiting = spool.pending().unwrap();
        let journal: Vec<Vec<ActivityItem>> = waiting.iter().filter(|entry| entry.kind == EntryKind::Activity).map(|entry| spool.read_activity(&entry.path).unwrap()).collect();
        assert_eq!(journal.len(), 2);
        assert_eq!(journal[0], entries[..200]);
        assert_eq!(journal[1], entries[200..]);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_abandoned_recording_is_closed_in_the_journal_exactly_once() {
        let root = scratch("spool-abandoned");
        let spool = WatchSpool::new(&root).unwrap();
        let last_seen = clock::now() - Duration::minutes(5);
        let marked = RecordingRef::of_session(SECOND);
        spool.mark_active(&marked, 7, last_seen).unwrap();
        fs::write(root.join("watch").join("active").join("not a marker"), b"").unwrap();
        // Its helper runs: nothing is closed.
        spool.close_abandoned(|session| session == 7).unwrap();
        assert!(spool.pending().unwrap().iter().all(|entry| entry.unit != marked), "a running recording was journaled as stopped");
        assert!(!root.join("watch").join("active").join("not a marker").exists());
        spool.close_abandoned(|_| false).unwrap();
        spool.close_abandoned(|_| false).unwrap();
        let waiting = spool.pending().unwrap();
        let closing: Vec<Vec<ActivityItem>> = waiting.iter().filter(|entry| entry.unit == marked).map(|entry| spool.read_activity(&entry.path).unwrap()).collect();
        assert_eq!(closing.len(), 1);
        assert_eq!(closing[0].len(), 1);
        assert_eq!(closing[0][0].kind, "stopped");
        assert_eq!(stamp::parse(&closing[0][0].at), Some(last_seen));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_signal_reaches_the_helpers_and_a_marker_comes_and_goes() {
        let root = scratch("spool-signal");
        let spool = WatchSpool::new(&root).unwrap();
        assert_eq!(spool.signal_time("policy"), None);
        spool.signal("policy");
        let first = spool.signal_time("policy");
        assert!(first.is_some());
        std::thread::sleep(std::time::Duration::from_millis(20));
        spool.signal("policy");
        assert!(spool.signal_time("policy") > first, "a second signal was not seen");
        assert_eq!(spool.signal_time("media"), None);
        let unit = RecordingRef::of_order(FIRST);
        spool.mark_active(&unit, 3, clock::now()).unwrap();
        assert!(root.join("watch").join("active").join(format!("order-{FIRST}.3")).exists());
        spool.unmark(&unit, 3).unwrap();
        spool.unmark(&unit, 3).unwrap();
        assert!(!root.join("watch").join("active").join(format!("order-{FIRST}.3")).exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn leftovers_of_an_interrupted_helper_and_empty_folders_of_ended_units_are_tidied() {
        let root = scratch("spool-tidy");
        let spool = WatchSpool::new(&root).unwrap();
        let (ended, running, waiting) = (RecordingRef::of_order(FIRST), RecordingRef::of_order(SECOND), RecordingRef::of_session(THIRD));
        let now = clock::now();
        let folder = |unit: &RecordingRef| root.join("watch").join("spool").join(unit.folder());
        for unit in [&ended, &running] {
            fs::create_dir_all(folder(unit)).unwrap();
        }
        spool.add_frame(&waiting, &frame(now, Duration::minutes(1)), &picture()).unwrap();
        fs::write(folder(&ended).join("half.frame.tmp"), b"half").unwrap();
        let in_force: HashSet<String> = [running.folder()].into();
        // A fresh leftover may still be a file being written: it stays, and so does its folder.
        spool.tidy(&in_force, now).unwrap();
        assert!(folder(&ended).join("half.frame.tmp").exists());
        // Two hours later it is a leftover; the folder of the ended unit goes with it.
        spool.tidy(&in_force, now + Duration::hours(2)).unwrap();
        assert!(!folder(&ended).exists(), "the empty folder of an ended unit stayed");
        assert!(folder(&running).exists(), "the folder of a unit in force was removed");
        assert!(spool.has_pending(&waiting), "an unsent entry was tidied away");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_damaged_entry_is_told_apart_from_one_that_cannot_be_read_now() {
        let root = scratch("spool-damaged");
        let spool = WatchSpool::new(&root).unwrap();
        let order = RecordingRef::of_order(FIRST);
        spool.add_frame(&order, &frame(clock::now(), Duration::minutes(1)), &picture()).unwrap();
        let path = spool.pending().unwrap()[0].path.clone();
        fs::write(&path, b"written on another computer").unwrap();
        assert_eq!(spool.read_frame(&path).unwrap_err().kind(), io::ErrorKind::InvalidData);
        // Protected by this computer, but not a frame.
        fsx::write_protected(&path, &[9, 0, 0, 0, 1]).unwrap();
        assert_eq!(spool.read_frame(&path).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(spool.read_activity(&path).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(spool.read_frame(&path.with_extension("gone")).unwrap_err().kind(), io::ErrorKind::NotFound);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn what_the_csharp_agent_left_unsent_is_read_and_its_abandoned_recording_is_closed() {
        let root = scratch("spool-legacy");
        let spool = WatchSpool::new(&root).unwrap();
        let folder = root.join("watch").join("spool").join(format!("order-{FIRST}"));
        fs::create_dir_all(&folder).unwrap();
        // The entries as WatchSpool of the C# agent wrote them (names and fields taken from its own code): the
        // length of the fields, the fields as .NET writes JSON — Cyrillic, quotes and «+» escaped —, the payload.
        let sealed = |name: &str, fields: &str, payload: &[u8]| {
            let mut clear = (fields.len() as i32).to_le_bytes().to_vec();
            clear.extend_from_slice(fields.as_bytes());
            clear.extend_from_slice(payload);
            fsx::write_protected(&folder.join(name), &clear).unwrap();
        };
        let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3, 0xFF, 0xD9];
        sealed(
            "0639299843100000000-11111111-2222-4333-8444-555555555555.frame",
            concat!(
                r#"{"frame_id":"11111111-2222-4333-8444-555555555555","captured_at":"2026-11-11T08:58:30.0000000\u002B00:00","trigger":"window","monitor":1,"monitors":2,"#,
                r#""username":"ivanov","process":"winword.exe","window_title":"\u041E\u0442\u0447\u0451\u0442 \u0022Q3\u0022.docx - Word","width":1920,"height":1080}"#
            ),
            &jpeg,
        );
        let journal = concat!(
            r#"[{"id":"31111111-2222-4333-8444-555555555555","at":"2026-11-11T08:58:50.0000000\u002B00:00","kind":"started","process":"","title":""},"#,
            r#"{"id":"41111111-2222-4333-8444-555555555555","at":"2026-11-11T08:58:51.0000000\u002B00:00","kind":"app","process":"winword.exe","title":"\u041E\u0442\u0447\u0451\u0442.docx - Word"}]"#
        );
        fsx::write_protected(&folder.join("0639299843300000000-33847a51-e00d-407d-9ba2-8e886008ce38.activity"), journal.as_bytes()).unwrap();
        sealed(
            "0639299843400000000-51111111-2222-4333-8444-555555555555.shadow",
            concat!(
                r#"{"id":"51111111-2222-4333-8444-555555555555","at":"2026-11-11T08:59:00.0000000\u002B00:00","channel":"usb","#,
                r#""filename":"\u0412\u0435\u0434\u043E\u043C\u043E\u0441\u0442\u044C.xlsx","destination":"E:\\","username":"UNIVERSITY\\Ivanov","#,
                r#""sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":30000000,"truncated":true}"#
            ),
            b"copy",
        );
        // Its helper was recording in session 3 when the computer was switched off.
        fs::write(root.join("watch").join("active").join(format!("order-{FIRST}.3")), "2026-11-11T08:59:50.0000000+00:00").unwrap();

        let waiting = spool.pending().unwrap();
        assert_eq!(waiting.iter().map(|entry| entry.kind).collect::<Vec<_>>(), [EntryKind::Frame, EntryKind::Activity, EntryKind::Shadow]);
        assert_eq!((waiting[0].ticks, &waiting[0].unit), (639_299_843_100_000_000, &RecordingRef::of_order(FIRST)));
        let (frame, picture) = spool.read_frame(&waiting[0].path).unwrap();
        assert_eq!((frame.frame_id.as_str(), frame.captured_at.as_str(), frame.trigger.as_str()), ("11111111-2222-4333-8444-555555555555", "2026-11-11T08:58:30.0000000+00:00", "window"));
        assert_eq!((frame.monitor, frame.monitors, frame.width, frame.height), (1, 2, 1920, 1080));
        assert_eq!((frame.username.as_str(), frame.process.as_str(), frame.window_title.as_str()), ("ivanov", "winword.exe", "Отчёт \"Q3\".docx - Word"));
        assert_eq!(picture, jpeg);
        let entries = spool.read_activity(&waiting[1].path).unwrap();
        assert_eq!(entries.iter().map(|entry| (entry.kind.as_str(), entry.title.as_str())).collect::<Vec<_>>(), [("started", ""), ("app", "Отчёт.docx - Word")]);
        let (copy, content) = spool.read_shadow(&waiting[2].path).unwrap();
        assert_eq!((copy.channel.as_str(), copy.filename.as_str(), copy.destination.as_str(), copy.username.as_str()), ("usb", "Ведомость.xlsx", "E:\\", "UNIVERSITY\\Ivanov"));
        assert_eq!((copy.size, copy.truncated, content.as_slice()), (30_000_000, true, &b"copy"[..]));
        // No helper of the old agent is left: the journal gets its «stopped», dated by the marker.
        spool.close_abandoned(|_| false).unwrap();
        let waiting = spool.pending().unwrap();
        assert_eq!(waiting.len(), 4);
        let closing = spool.read_activity(&waiting[3].path).unwrap();
        assert_eq!((closing[0].kind.as_str(), closing[0].at.as_str()), ("stopped", "2026-11-11T08:59:50.0000000+00:00"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_copy_of_a_file_travels_with_its_fields() {
        let root = scratch("spool-shadow");
        let spool = WatchSpool::new(&root).unwrap();
        let order = RecordingRef::of_order(FIRST);
        let info = ShadowInfo {
            id: uuid::Uuid::new_v4().to_string(),
            at: clock::now_iso(),
            channel: "usb".into(),
            filename: "Ведомость.xlsx".into(),
            destination: "E:\\".into(),
            username: "KAZTBU\\ivanov".into(),
            sha256: "ab".repeat(32),
            size: 5,
            truncated: false,
        };
        spool.add_shadow(&order, &info, b"12345").unwrap();
        let waiting = spool.pending().unwrap();
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].kind, EntryKind::Shadow);
        assert!(waiting[0].path.to_string_lossy().ends_with(&format!("-{}.shadow", info.id)));
        assert_eq!(spool.read_shadow(&waiting[0].path).unwrap(), (info, b"12345".to_vec()));
        fs::remove_dir_all(&root).unwrap();
    }
}
