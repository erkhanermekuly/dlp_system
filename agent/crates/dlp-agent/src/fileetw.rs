//! FL-02: which program created, changed, renamed or removed a file in the folders chosen at installation. The
//! notifications of Windows about a folder do not name the program, so the service reads the events of the kernel
//! provider Microsoft-Windows-Kernel-File through ETW (no driver): every opening of a file names its process. A
//! notification about a file is matched with the latest opening of that file that could have made the change (created
//! it, replaced its content, deleted it, renamed it); the agent's own reading and the scanners of antivirus software
//! do not count.
//!
//! MS-02 in part: a desktop messenger that opens a file in those folders (to send it) is registered as
//! «app.file_transfer» with the name and the digest of the file. Opening is not proof of sending — a received file is
//! opened too — and the event says so.
//!
//! An ETW session needs the rights of an administrator: the service has them. An agent started by a person without
//! them reports file operations as before, without the process, and does not claim the capability «file.process».

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// What a process did to a file, as the kernel tells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Opened an existing file (to read it, or to write into it).
    Opened,
    /// Made a new file.
    Created,
    /// Opened a file to replace its content, or to make it when it is not there.
    Written,
    Deleted,
    Renamed,
}

/// What a notification of the folder says happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Created,
    Modified,
    Deleted,
    Renamed,
}

/// A process: its identifier and the full path of its program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Actor {
    pub pid: u32,
    pub image: String,
}

impl Actor {
    /// The file name of the program in lower case: «winword.exe».
    pub fn name(&self) -> String {
        self.image.rsplit(['\\', '/']).next().unwrap_or("").to_lowercase()
    }
}

/// Programs that open every new or changed file to read it: they never are the author of a change.
const READERS: &[&str] = &["msmpeng.exe", "mssense.exe", "searchprotocolhost.exe", "searchindexer.exe", "searchfilterhost.exe", "dlp-inspect.exe", "tesseract.exe"];

/// How long what a process did is remembered, and how many doings of one file.
const KEEP: Duration = Duration::from_secs(60);
const PER_PATH: usize = 8;
const MAX_PATHS: usize = 20_000;

struct Seen {
    at: Instant,
    actor: Actor,
    op: Op,
}

/// The doings of processes on the files of the watched folders, by path.
pub struct Attribution {
    seen: Mutex<HashMap<String, VecDeque<Seen>>>,
    own: u32,
    active: AtomicBool,
    /// Files a process opened, for the registration of messengers (MS-02); the receiver decides what a messenger is.
    opened: Option<SyncSender<(Actor, String)>>,
}

/// The form a path is matched in: lower case, back slashes, no separator at the end.
pub fn key(path: &str) -> String {
    path.replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

impl Attribution {
    pub fn new(opened: Option<SyncSender<(Actor, String)>>) -> Attribution {
        Attribution { seen: Mutex::new(HashMap::new()), own: std::process::id(), active: AtomicBool::new(false), opened }
    }

    /// Whether the events of the kernel arrive (the session runs).
    pub fn active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    pub fn set_active(&self, active: bool) {
        self.active.store(active, Ordering::SeqCst);
    }

    fn reader(&self, actor: &Actor) -> bool {
        actor.pid == self.own || actor.pid == 4 || READERS.contains(&actor.name().as_str())
    }

    /// Remembers what a process did to a file (a path in the form of Windows, «C:\…»).
    pub fn record(&self, path: &str, actor: Actor, op: Op, at: Instant) {
        if op == Op::Opened && !self.reader(&actor) {
            if let Some(opened) = &self.opened {
                let _ = opened.try_send((actor.clone(), path.to_string()));
            }
        }
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen.len() >= MAX_PATHS {
            seen.retain(|_, doings| doings.back().is_some_and(|last| at.saturating_duration_since(last.at) < KEEP));
            if seen.len() >= MAX_PATHS {
                seen.clear();
            }
        }
        let doings = seen.entry(key(path)).or_default();
        doings.push_back(Seen { at, actor, op });
        while doings.len() > PER_PATH {
            doings.pop_front();
        }
    }

    /// The process that made a change of a file: the latest doing that could have made it, by a process that is not a
    /// mere reader. The second value says how sure the match is: «write» — the process created, replaced, deleted or
    /// renamed the file; «open» — it only had the file open when the change came.
    pub fn actor_of(&self, path: &Path, change: Change, now: Instant) -> Option<(Actor, &'static str)> {
        let seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let doings = seen.get(&key(&path.to_string_lossy()))?;
        let recent = || doings.iter().rev().filter(|seen| now.saturating_duration_since(seen.at) < KEEP && !self.reader(&seen.actor));
        let strong: &[Op] = match change {
            Change::Created => &[Op::Created, Op::Written],
            Change::Modified => &[Op::Written, Op::Created],
            Change::Deleted => &[Op::Deleted],
            Change::Renamed => &[Op::Renamed],
        };
        if let Some(seen) = recent().find(|seen| strong.contains(&seen.op)) {
            return Some((seen.actor.clone(), "write"));
        }
        if change == Change::Modified {
            return recent().find(|seen| seen.op == Op::Opened).map(|seen| (seen.actor.clone(), "open"));
        }
        None
    }

    /// A strongly matching kernel operation close to the corresponding folder notification.
    pub(crate) fn actor_near(&self, path: &Path, operation: Op, observed: Instant, tolerance: Duration) -> Option<Actor> {
        let seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.get(&key(&path.to_string_lossy()))?.iter().filter(|entry| entry.op == operation && !self.reader(&entry.actor))
            .min_by_key(|entry| observed.saturating_duration_since(entry.at).max(entry.at.saturating_duration_since(observed)))
            .filter(|entry| observed.saturating_duration_since(entry.at).max(entry.at.saturating_duration_since(observed)) <= tolerance)
            .map(|entry| entry.actor.clone())
    }

    /// As [`actor_of`](Self::actor_of), waiting up to `budget` for the events of the kernel, which come in batches
    /// (about a second when the computer is idle).
    pub fn wait_for(&self, path: &Path, change: Change, budget: Duration) -> Option<(Actor, &'static str)> {
        let began = Instant::now();
        loop {
            if let Some(found) = self.actor_of(path, change, Instant::now()) {
                return Some(found);
            }
            if !self.active() || began.elapsed() >= budget {
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The fields of an event about a file that name the process.
pub fn describe(details: &mut serde_json::Map<String, serde_json::Value>, actor: &Actor, basis: &str) {
    details.insert("process".into(), actor.name().into());
    details.insert("process_path".into(), actor.image.clone().into());
    details.insert("process_id".into(), actor.pid.into());
    details.insert("process_basis".into(), basis.into());
}

/// How often one file opened by one application is registered.
const TRANSFER_TOLD_EVERY: Duration = Duration::from_secs(600);

/// MS-02 in part: a file of the watched folders opened by a desktop messenger or by the application of an AI service
/// is registered as «app.file_transfer» — the application, the file, its size and its digest. An opening is not proof of
/// sending (a received file is opened too): the event says what was seen («basis»: «opened»). One file of one
/// application is registered once in ten minutes: a messenger opens a file it shows again and again.
pub fn run_openings(openings: std::sync::mpsc::Receiver<(Actor, String)>, emit: dlp_core::Emit, stop: &dlp_core::stop::StopToken) {
    use std::sync::mpsc::RecvTimeoutError;
    let mut told: HashMap<(&'static str, String), Instant> = HashMap::new();
    let mut known: HashMap<u32, (Option<&'static dlp_protect::programs::Application>, Instant)> = HashMap::new();
    while !stop.stopped() {
        let (actor, path) = match openings.recv_timeout(Duration::from_secs(1)) {
            Ok(opening) => opening,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        if known.len() > 1024 {
            known.clear();
        }
        let application = match known.get(&actor.pid) {
            Some((application, at)) if at.elapsed() < Duration::from_secs(60) => *application,
            _ => {
                let application = dlp_protect::programs::describe(actor.pid).and_then(|process| dlp_protect::programs::recognise(&process));
                known.insert(actor.pid, (application, Instant::now()));
                application
            }
        };
        let Some(application) = application else { continue };
        let Ok(metadata) = std::fs::metadata(&path) else { continue };
        if !metadata.is_file() {
            continue;
        }
        let now = Instant::now();
        told.retain(|_, at| now.saturating_duration_since(*at) < TRANSFER_TOLD_EVERY);
        let seen = (application.id, key(&path));
        if told.contains_key(&seen) {
            continue;
        }
        told.insert(seen, now);
        let filename = Path::new(&path).file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        let mut details = serde_json::Map::new();
        details.insert("application".into(), application.id.into());
        details.insert("application_name".into(), application.name.into());
        details.insert("program".into(), actor.name().into());
        details.insert("path".into(), path.clone().into());
        details.insert("filename".into(), filename.into());
        details.insert("size".into(), metadata.len().into());
        if let Some(digest) = dlp_core::fsx::sha256_hex(Path::new(&path)) {
            details.insert("sha256".into(), digest.into());
        }
        details.insert("basis".into(), "opened".into());
        details.insert("enforcement_status".into(), "audit".into());
        describe(&mut details, &actor, "open");
        emit("app.file_transfer", serde_json::Value::Object(details), None);
    }
}

#[cfg(windows)]
pub use etw::start;

#[cfg(not(windows))]
pub fn start(_roots: &[std::path::PathBuf], _attribution: std::sync::Arc<Attribution>, _stop: dlp_core::stop::StopToken) -> std::io::Result<()> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "ETW is Windows only"))
}

#[cfg(windows)]
mod etw {
    use super::*;
    use std::collections::HashMap;
    use std::io;
    use std::path::PathBuf;
    use std::sync::Arc;

    use dlp_core::stop::StopToken;
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
    use windows::Win32::System::Diagnostics::Etw::{
        CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW, TdhGetEventInformation, CONTROLTRACE_HANDLE,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_PROPERTY_INFO, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
        EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
        PropertyParamCount, PropertyParamLength, PropertyStruct, TRACE_EVENT_INFO, WNODE_FLAG_TRACED_GUID,
    };
    use windows::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};

    /// Microsoft-Windows-Kernel-File.
    pub(super) const KERNEL_FILE: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
    /// Its keywords: openings (CREATE), new files (CREATE_NEW_FILE), deletions (DELETE_PATH), renamings (RENAME_SETLINK_PATH).
    const KEYWORDS: u64 = 0x80 | 0x400 | 0x800 | 0x1000;
    const SESSION: &str = "UniversityDlp-FileOperations";
    /// The events read: Create, DeletePath, RenamePath, CreateNewFile.
    pub(super) const EVENTS: [u16; 4] = [12, 26, 27, 30];

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    /// Where the fields of one kind of event are: the offset of the path of the file and of the options of a creation.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct Layout {
        pub name: usize,
        pub options: Option<usize>,
    }

    /// Reads the layout of an event from its description in the manifest of the provider (TDH): the offsets of the
    /// fields of fixed size before the path. None when a field of unknown size stands before it.
    pub(super) fn layout_of(record: &EVENT_RECORD) -> Option<Layout> {
        let mut size = 0u32;
        // SAFETY: a query of the size; the record is a valid one.
        let status = unsafe { TdhGetEventInformation(record, None, None, &mut size) };
        if status != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 {
            return None;
        }
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let info = buffer.as_mut_ptr() as *mut TRACE_EVENT_INFO;
        // SAFETY: the buffer is as large as asked and aligned for the structure.
        if unsafe { TdhGetEventInformation(record, None, Some(info), &mut size) } != ERROR_SUCCESS.0 {
            return None;
        }
        let base = buffer.as_ptr() as *const u8;
        let pointer = if u32::from(record.EventHeader.Flags) & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 { 4 } else { 8 };
        // SAFETY: TDH filled the structure; the array of properties follows it within the buffer.
        let (count, properties) = unsafe { ((*info).TopLevelPropertyCount as usize, (*info).EventPropertyInfoArray.as_ptr()) };
        let mut offset = 0usize;
        let mut options = None;
        for index in 0..count {
            // SAFETY: index < TopLevelPropertyCount, within the array TDH wrote.
            let property: &EVENT_PROPERTY_INFO = unsafe { &*properties.add(index) };
            let name = unsafe { text_at(base, property.NameOffset as usize, size as usize) };
            if property.Flags.0 & (PropertyStruct.0 | PropertyParamLength.0 | PropertyParamCount.0) != 0 {
                return None;
            }
            // SAFETY: not a structure: the union holds the type.
            let in_type = unsafe { property.Anonymous1.nonStructType.InType };
            if name == "FileName" || name == "FilePath" {
                return (in_type == 1).then_some(Layout { name: offset, options });
            }
            if name == "CreateOptions" {
                options = Some(offset);
            }
            let count = usize::from(unsafe { property.Anonymous2.count }.max(1));
            let length = usize::from(unsafe { property.Anonymous3.length });
            let width = match in_type {
                3 | 4 => 1,
                5 | 6 => 2,
                7 | 8 | 13 | 20 => 4,
                9 | 10 | 17 | 21 => 8,
                15 => 16,
                16 | 308 => pointer,
                14 if length > 0 => length,
                _ => return None,
            };
            offset += width * count;
        }
        None
    }

    /// A zero-ended UTF-16 text at an offset of a buffer of `size` bytes.
    unsafe fn text_at(base: *const u8, at: usize, size: usize) -> String {
        if at == 0 || at >= size {
            return String::new();
        }
        let mut units = Vec::new();
        let mut position = at;
        while position + 1 < size {
            // SAFETY: within the buffer.
            let unit = unsafe { u16::from_le_bytes([*base.add(position), *base.add(position + 1)]) };
            if unit == 0 {
                break;
            }
            units.push(unit);
            position += 2;
        }
        String::from_utf16_lossy(&units)
    }

    /// A UTF-16 path in the data of an event, up to its zero or the end of the data.
    fn path_at(data: &[u8], at: usize) -> Option<Vec<u16>> {
        let rest = data.get(at..)?;
        let units: Vec<u16> = rest.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair)).take_while(|unit| *unit != 0).collect();
        (!units.is_empty()).then_some(units)
    }

    /// A character of a path in the case it is matched in: Latin and Cyrillic letters lowered.
    fn fold(unit: u16) -> u16 {
        match unit {
            0x41..=0x5a => unit + 0x20,
            0x410..=0x42f => unit + 0x20,
            0x401 => 0x451,
            0x2f => 0x5c,
            _ => unit,
        }
    }

    /// The watched folders in the form the kernel names files («\Device\HarddiskVolume3\Users\…\») and in the form of
    /// Windows («C:\Users\…\»).
    pub(super) struct Prefixes(Vec<(Vec<u16>, String)>);

    impl Prefixes {
        pub(super) fn of(roots: &[PathBuf], device_of: impl Fn(&str) -> Option<String>) -> Prefixes {
            let mut out = Vec::new();
            for root in roots {
                let dos = root.to_string_lossy().replace('/', "\\");
                let dos = dos.trim_end_matches('\\').to_string() + "\\";
                let device = if let Some(share) = dos.strip_prefix("\\\\") {
                    Some(format!("\\Device\\Mup\\{share}"))
                } else if dos.len() >= 3 && dos.as_bytes()[1] == b':' {
                    device_of(&dos[..2]).map(|volume| format!("{}{}", volume.trim_end_matches('\\'), &dos[2..]))
                } else {
                    None
                };
                if let Some(device) = device {
                    out.push((device.encode_utf16().map(fold).collect(), dos));
                }
            }
            Prefixes(out)
        }

        /// The path of Windows of a path of the kernel inside a watched folder.
        pub(super) fn dos(&self, path: &[u16]) -> Option<String> {
            for (device, dos) in &self.0 {
                if path.len() > device.len() && path.iter().zip(device).all(|(unit, wanted)| fold(*unit) == *wanted) {
                    return Some(format!("{dos}{}", String::from_utf16_lossy(&path[device.len()..])));
                }
            }
            None
        }
    }

    /// The device a drive letter stands for: «C:» → «\Device\HarddiskVolume3».
    fn dos_device(drive: &str) -> Option<String> {
        let mut buffer = vec![0u16; 1024];
        // SAFETY: a zero-ended name and a buffer of the given size.
        let written = unsafe { QueryDosDeviceW(PCWSTR(wide(drive).as_ptr()), Some(&mut buffer)) };
        (written > 0).then(|| String::from_utf16_lossy(&buffer[..buffer.iter().position(|unit| *unit == 0).unwrap_or(0)]))
    }

    /// What one event says: the path in the form of Windows and the doing. None for a file outside the folders.
    pub(super) fn decode(record: &EVENT_RECORD, layout: &Layout, prefixes: &Prefixes) -> Option<(String, Op)> {
        if record.UserData.is_null() || record.UserDataLength == 0 {
            return None;
        }
        // SAFETY: ETW hands the data of the event with its length.
        let data = unsafe { std::slice::from_raw_parts(record.UserData as *const u8, usize::from(record.UserDataLength)) };
        let path = prefixes.dos(&path_at(data, layout.name)?)?;
        let op = match record.EventHeader.EventDescriptor.Id {
            26 => Op::Deleted,
            27 => Op::Renamed,
            id => {
                let options = layout.options.and_then(|at| data.get(at..at + 4)).map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])).unwrap_or(0);
                // FILE_DELETE_ON_CLOSE; then the disposition of the creation, in the high byte.
                if options & 0x1000 != 0 {
                    Op::Deleted
                } else if id == 30 {
                    Op::Created
                } else {
                    match options >> 24 {
                        2 => Op::Created,
                        0 | 3 | 4 | 5 => Op::Written,
                        _ => Op::Opened,
                    }
                }
            }
        };
        Some((path, op))
    }

    /// The program of a process, by its identifier.
    fn image_of(pid: u32) -> Option<String> {
        // SAFETY: the handle is closed below; the buffer is as long as said.
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let mut buffer = vec![0u16; 1024];
            let mut length = buffer.len() as u32;
            let named = QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, PWSTR(buffer.as_mut_ptr()), &mut length);
            let _ = CloseHandle(process);
            named.ok()?;
            Some(String::from_utf16_lossy(&buffer[..length as usize]))
        }
    }

    /// What the callback of ETW works with.
    struct Context {
        attribution: Arc<Attribution>,
        prefixes: Prefixes,
        layouts: Mutex<HashMap<(u16, u8), Option<Layout>>>,
        processes: Mutex<HashMap<u32, (Actor, Instant)>>,
    }

    impl Context {
        fn actor(&self, pid: u32) -> Actor {
            let mut processes = self.processes.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((actor, at)) = processes.get(&pid) {
                if at.elapsed() < Duration::from_secs(30) {
                    return actor.clone();
                }
            }
            if processes.len() > 4096 {
                processes.clear();
            }
            let actor = Actor { pid, image: image_of(pid).unwrap_or_default() };
            processes.insert(pid, (actor.clone(), Instant::now()));
            actor
        }
    }

    unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
        // SAFETY: ETW passes a valid record; its context is the Context of the session, alive while the trace runs.
        let (record, context) = unsafe { (&*record, &*((*record).UserContext as *const Context)) };
        if record.EventHeader.ProviderId != KERNEL_FILE || !EVENTS.contains(&record.EventHeader.EventDescriptor.Id) {
            return;
        }
        let descriptor = (record.EventHeader.EventDescriptor.Id, record.EventHeader.EventDescriptor.Version);
        let layout = {
            let mut layouts = context.layouts.lock().unwrap_or_else(|e| e.into_inner());
            *layouts.entry(descriptor).or_insert_with(|| layout_of(record))
        };
        let Some(layout) = layout else { return };
        if let Some((path, op)) = decode(record, &layout, &context.prefixes) {
            let actor = context.actor(record.EventHeader.ProcessId);
            context.attribution.record(&path, actor, op, Instant::now());
        }
    }

    fn properties() -> Vec<u64> {
        let name = wide(SESSION);
        let size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + name.len() * 2 + 2048;
        let mut buffer = vec![0u64; size.div_ceil(8)];
        let properties = buffer.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        // SAFETY: the buffer holds the structure and the name after it.
        unsafe {
            (*properties).Wnode.BufferSize = size as u32;
            (*properties).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*properties).Wnode.ClientContext = 1; // timestamps of the performance counter
            (*properties).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            (*properties).FlushTimer = 1;
            (*properties).BufferSize = 64;
            (*properties).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        }
        buffer
    }

    fn stop_session() {
        let mut buffer = properties();
        // SAFETY: the buffer is a valid EVENT_TRACE_PROPERTIES with room for the name.
        unsafe {
            let _ = ControlTraceW(CONTROLTRACE_HANDLE::default(), PCWSTR(wide(SESSION).as_ptr()), buffer.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES, EVENT_TRACE_CONTROL_STOP);
        }
    }

    /// Starts the session and the thread that reads it; the session ends with `stop`. An error when the session cannot
    /// be made (no rights of an administrator).
    pub fn start(roots: &[PathBuf], attribution: Arc<Attribution>, stop: StopToken) -> io::Result<()> {
        let prefixes = Prefixes::of(roots, dos_device);
        if prefixes.0.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "no watched folder can be named in the form of the kernel"));
        }
        let mut handle = CONTROLTRACE_HANDLE::default();
        let mut buffer = properties();
        let name = wide(SESSION);
        // SAFETY: valid buffers; a session left by an agent that ended without stopping it is stopped first.
        let mut status = unsafe { StartTraceW(&mut handle, PCWSTR(name.as_ptr()), buffer.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
        if status == ERROR_ALREADY_EXISTS {
            stop_session();
            buffer = properties();
            status = unsafe { StartTraceW(&mut handle, PCWSTR(name.as_ptr()), buffer.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
        }
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status.0 as i32));
        }
        // SAFETY: the session was just made.
        let enabled = unsafe { EnableTraceEx2(handle, &KERNEL_FILE, EVENT_CONTROL_CODE_ENABLE_PROVIDER.0, 4, KEYWORDS, 0, 0, None) };
        if enabled != ERROR_SUCCESS {
            stop_session();
            return Err(io::Error::from_raw_os_error(enabled.0 as i32));
        }
        let context = Box::into_raw(Box::new(Context {
            attribution: attribution.clone(),
            prefixes,
            layouts: Mutex::new(HashMap::new()),
            processes: Mutex::new(HashMap::new()),
        }));
        let mut logfile = EVENT_TRACE_LOGFILEW::default();
        let mut logger = name.clone();
        logfile.LoggerName = PWSTR(logger.as_mut_ptr());
        logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(on_event);
        logfile.Context = context as *mut _;
        // SAFETY: the log file structure and the name live until OpenTraceW returns.
        let trace = unsafe { OpenTraceW(&mut logfile) };
        if trace.Value == u64::MAX {
            stop_session();
            // SAFETY: never handed to a trace.
            drop(unsafe { Box::from_raw(context) });
            return Err(io::Error::last_os_error());
        }
        attribution.set_active(true);
        let context_address = context as usize;
        std::thread::Builder::new().name("file-etw".into()).spawn(move || {
            // Blocks until the session is stopped.
            // SAFETY: the trace handle is valid until CloseTrace.
            let _ = unsafe { ProcessTrace(&[trace], None, None) };
            unsafe {
                let _ = CloseTrace(trace);
            }
        })?;
        std::thread::Builder::new().name("file-etw-stop".into()).spawn(move || {
            while !stop.wait(Duration::from_secs(3600)) {}
            attribution.set_active(false);
            stop_session();
            // The context stays alive: the reading thread may still be delivering its last events. It is one small
            // structure, freed by the end of the process.
            let _ = context_address;
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn actor(pid: u32, name: &str) -> Actor {
        Actor { pid, image: format!(r"C:\Program Files\{name}") }
    }

    #[test]
    fn a_change_is_given_to_the_process_that_could_have_made_it_and_never_to_a_reader() {
        let attribution = Attribution::new(None);
        let now = Instant::now();
        let file = r"C:\Users\Aigerim\Documents\Отчёт.docx";
        attribution.record(file, actor(100, "winword.exe"), Op::Written, now);
        attribution.record(file, actor(200, "MsMpEng.exe"), Op::Opened, now);
        attribution.record(&file.to_uppercase(), actor(std::process::id(), "dlp-agent.exe"), Op::Opened, now);
        let (who, basis) = attribution.actor_of(&PathBuf::from(file), Change::Modified, now).unwrap();
        assert_eq!((who.pid, who.name().as_str(), basis), (100, "winword.exe", "write"));
        assert_eq!(attribution.actor_of(&PathBuf::from(file), Change::Created, now).unwrap().0.pid, 100);
        // Nobody deleted it; an opening is not a deletion.
        assert!(attribution.actor_of(&PathBuf::from(file), Change::Deleted, now).is_none());
        attribution.record(file, actor(300, "explorer.exe"), Op::Deleted, now);
        assert_eq!(attribution.actor_of(&PathBuf::from(file), Change::Deleted, now).unwrap().0.pid, 300);
        // Only an opening was seen: the change is given to the opener, and the match says so.
        let other = r"C:\Users\Aigerim\Documents\план.txt";
        attribution.record(other, actor(400, "notepad.exe"), Op::Opened, now);
        assert_eq!(attribution.actor_of(&PathBuf::from(other), Change::Modified, now).map(|(a, b)| (a.pid, b)), Some((400, "open")));
        // What was done long ago does not count.
        assert!(attribution.actor_of(&PathBuf::from(other), Change::Modified, now + KEEP + Duration::from_secs(1)).is_none());
    }

    #[test]
    fn files_a_process_opens_are_handed_on_for_the_messengers_but_not_those_of_readers() {
        let (sender, receiver) = std::sync::mpsc::sync_channel(8);
        let attribution = Attribution::new(Some(sender));
        let now = Instant::now();
        attribution.record(r"C:\Docs\a.pdf", actor(10, "Telegram.exe"), Op::Opened, now);
        attribution.record(r"C:\Docs\a.pdf", actor(11, "MsMpEng.exe"), Op::Opened, now);
        attribution.record(r"C:\Docs\b.pdf", actor(12, "Telegram.exe"), Op::Written, now);
        let got: Vec<(u32, String)> = receiver.try_iter().map(|(actor, path)| (actor.pid, path)).collect();
        assert_eq!(got, vec![(10, r"C:\Docs\a.pdf".to_string())]);
    }

    #[test]
    fn the_fields_name_the_process() {
        let mut details = serde_json::Map::new();
        describe(&mut details, &actor(42, "EXCEL.EXE"), "write");
        assert_eq!(serde_json::Value::Object(details), serde_json::json!({"process": "excel.exe", "process_path": r"C:\Program Files\EXCEL.EXE", "process_id": 42, "process_basis": "write"}));
    }

    #[cfg(windows)]
    mod kernel {
        use super::super::etw::{decode, layout_of, Prefixes, EVENTS, KERNEL_FILE};
        use super::super::Op;
        use std::path::PathBuf;
        use windows::Win32::System::Diagnostics::Etw::{EVENT_HEADER_FLAG_64_BIT_HEADER, EVENT_RECORD};

        fn record(id: u16, version: u8, data: &mut [u8]) -> EVENT_RECORD {
            let mut record = EVENT_RECORD::default();
            record.EventHeader.ProviderId = KERNEL_FILE;
            record.EventHeader.EventDescriptor.Id = id;
            record.EventHeader.EventDescriptor.Version = version;
            record.EventHeader.Flags = EVENT_HEADER_FLAG_64_BIT_HEADER as u16;
            record.UserData = data.as_mut_ptr() as *mut _;
            record.UserDataLength = data.len() as u16;
            record
        }

        fn layouts(id: u16) -> Vec<(u8, super::super::etw::Layout)> {
            let mut data = [0u8; 8];
            (0..=4u8).filter_map(|version| layout_of(&record(id, version, &mut data)).map(|layout| (version, layout))).collect()
        }

        /// The manifest of the provider on this computer is read without any session (no rights needed): the layout
        /// the agent works out from it is the one Windows writes.
        #[test]
        fn the_layout_of_the_events_of_the_kernel_is_read_from_the_manifest_of_the_provider() {
            for id in EVENTS {
                let found = layouts(id);
                assert!(!found.is_empty(), "event {id}: no version of it is described on this computer");
                for (version, layout) in found {
                    let expected = match (id, version) {
                        // Version 0: Irp, ThreadId, FileObject (pointers), CreateOptions, CreateAttributes, ShareAccess, FileName.
                        (12 | 30, 0) => (36, Some(24)),
                        // Version 1: Irp, FileObject (pointers), IssuingThreadId, CreateOptions, CreateAttributes, ShareAccess, FileName.
                        (12 | 30, _) => (32, Some(20)),
                        // Version 0: Irp, ThreadId, FileObject, FileKey, ExtraInformation (pointers), InfoClass, FilePath.
                        (_, 0) => (44, None),
                        // Version 1: Irp, FileObject, FileKey, ExtraInformation (pointers), IssuingThreadId, InfoClass, FilePath.
                        _ => (40, None),
                    };
                    assert_eq!((layout.name, layout.options), expected, "event {id} version {version}");
                }
            }
        }

        #[test]
        fn an_event_of_the_kernel_becomes_a_path_of_windows_and_a_doing() {
            let prefixes = Prefixes::of(&[PathBuf::from(r"C:\Users\Aigerim\Документы")], |drive| (drive == "C:").then(|| r"\Device\HarddiskVolume3".to_string()));
            // The version Windows 10 and 11 write.
            let (version, layout) = *layouts(12).iter().find(|(version, _)| *version == 1).expect("version 1 of the event Create");
            let mut data = vec![0u8; 32];
            data[20..24].copy_from_slice(&(2u32 << 24).to_le_bytes()); // FILE_CREATE
            for unit in r"\Device\HarddiskVolume3\Users\aigerim\ДОКУМЕНТЫ\Ведомость.xlsx".encode_utf16().chain(Some(0)) {
                data.extend_from_slice(&unit.to_le_bytes());
            }
            let event = record(12, version, &mut data);
            assert_eq!(decode(&event, &layout, &prefixes), Some((r"C:\Users\Aigerim\Документы\Ведомость.xlsx".to_string(), Op::Created)));
            // Opened only (FILE_OPEN), opened to be deleted on close (FILE_DELETE_ON_CLOSE), outside the folders.
            data[20..24].copy_from_slice(&(1u32 << 24).to_le_bytes());
            assert_eq!(decode(&record(12, version, &mut data), &layout, &prefixes).map(|(_, op)| op), Some(Op::Opened));
            data[20..24].copy_from_slice(&((1u32 << 24) | 0x1000).to_le_bytes());
            assert_eq!(decode(&record(12, version, &mut data), &layout, &prefixes).map(|(_, op)| op), Some(Op::Deleted));
            let mut outside = vec![0u8; 32];
            for unit in r"\Device\HarddiskVolume3\Windows\Temp\x.tmp".encode_utf16().chain(Some(0)) {
                outside.extend_from_slice(&unit.to_le_bytes());
            }
            assert_eq!(decode(&record(12, version, &mut outside), &layout, &prefixes), None);
            // A network share of the folders (FL-03) is named by the kernel under \Device\Mup.
            let shares = Prefixes::of(&[PathBuf::from(r"\\fs01\Общая")], |_| None);
            assert_eq!(shares.dos(&r"\Device\Mup\FS01\общая\план.docx".encode_utf16().collect::<Vec<_>>()), Some(r"\\fs01\Общая\план.docx".to_string()));
        }
    }
}
