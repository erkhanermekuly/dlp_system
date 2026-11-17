//! A scan of the places of a task: every file worth reading is handed to the analysis of content, what was
//! found is reported with the owner and the readers of the file — never its content.

use std::collections::HashSet;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use dlp_core::clock;
use dlp_core::content::{ContentAnalysis, Counts, KEY_CLASSIFIER};
use dlp_core::stop::StopToken;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::access::access;
use crate::idle::user_idle;
use crate::index::{fold, Index};
use crate::task::TaskInfo;
use crate::walk::Walk;

/// A classifier found in a file and how many times.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Classification {
    pub id: String,
    pub count: i64,
}

/// A file in which something was found, as the server takes it (`…/findings`) and as the index of files
/// already read keeps it. The fields and their order are those of the C# agent.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Finding {
    pub path: String,
    pub size: u64,
    /// The time of the last write, UTC: «2026-11-17T09:30:00.1234567Z».
    pub modified_at: String,
    pub owner: String,
    pub readers: Vec<String>,
    pub open_to_all: bool,
    /// The kind of the file told by its bytes: «docx», «zip», «picture»…
    pub format: String,
    /// The detectors and reference sets found, without the classifier of key containers.
    pub classifications: Vec<Classification>,
    /// The kinds of private-key containers the file is or holds: «pkcs12», «jks»…
    pub key_containers: Vec<String>,
}

/// How a scan ended, as the server names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Every place was walked to its end.
    Done,
    /// The task was withdrawn or the agent stops.
    Stopped,
    /// The scan could not go on.
    Failed,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Done => "done",
            State::Stopped => "stopped",
            State::Failed => "failed",
        }
    }
}

/// What a scan did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Progress {
    /// Files looked at: read now, or known from an earlier scan.
    pub scanned: u64,
    /// Bytes of the files read now.
    pub bytes: u64,
    /// How long the scan waited for the person at the computer.
    pub paused_seconds: u64,
    pub state: State,
    /// Why the scan failed; empty otherwise.
    pub note: String,
}

/// Why a scan could not go on. Names the kind of the failure only: nothing of a file and no path (AG-11).
#[derive(Debug)]
pub enum ScanError {
    /// The index of files already read could not be opened, read or written.
    Index(rusqlite::Error),
    /// The content module could not be run.
    Content(io::Error),
    /// The thread of the scan could not be started or ended abnormally.
    Thread,
}

impl ScanError {
    /// The note of a failed run for the server.
    pub fn note(&self) -> String {
        match self {
            ScanError::Index(rusqlite::Error::SqliteFailure(failure, _)) => format!("index: {:?}", failure.code),
            ScanError::Index(_) => "index".to_string(),
            ScanError::Content(error) => format!("content_module: {:?}", error.kind()),
            ScanError::Thread => "scan_thread".to_string(),
        }
    }
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the search for data at rest could not go on ({})", self.note())
    }
}

impl std::error::Error for ScanError {}

/// The time of the last write of a file as the C# agent wrote it for the server («2026-11-17T09:30:00.1234567Z»),
/// from its count of 100 nanoseconds since the year 1.
fn utc_stamp(ticks: i64) -> String {
    /// From the year 1 to the year 1970, in 100 nanoseconds.
    const TO_1970: i64 = 621_355_968_000_000_000;
    let moment = OffsetDateTime::from_unix_timestamp_nanos(i128::from(ticks - TO_1970) * 100).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:07}Z",
        moment.year(),
        u8::from(moment.month()),
        moment.day(),
        moment.hour(),
        moment.minute(),
        moment.second(),
        moment.nanosecond() / 100
    )
}

/// The background mode of Windows for the thread of a scan: the lowest processor, disk and memory priority, so
/// the person working at the computer does not feel it (DS-03). Ends with the scan.
struct Background;

impl Background {
    #[cfg(windows)]
    fn begin() -> Background {
        use windows::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN, THREAD_PRIORITY_LOWEST};
        // SAFETY: the pseudo-handle of the current thread is always valid. A refusal leaves the thread as it was:
        // the scan still rests between files.
        unsafe {
            let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST);
            let _ = SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
        }
        Background
    }

    #[cfg(not(windows))]
    fn begin() -> Background {
        // Stage 2 (Linux, macOS) lowers the priority of the thread here; the rest between files applies everywhere.
        Background
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            use windows::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_END};
            // SAFETY: as in `begin`.
            unsafe {
                let _ = SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
            }
        }
    }
}

/// Low priority: a short rest after each file read keeps the processor and the disk free for the person.
const REST: Duration = Duration::from_millis(20);

type UserIdle = Box<dyn Fn() -> Option<Duration> + Send + Sync>;

/// Search for protected data at rest (ТЗ 2.1, DS-01 … DS-03). The server names the places (all local disks,
/// folders, network shares) and when to look; the agent walks them at low priority, pauses while the person
/// works at the computer, has each document, archive, picture and key file inspected the way a file written to
/// a removable medium is, and reports where something was found, who owns the file and who may read it — never
/// its content.
///
/// A file not changed since the last scan is not read again: its result is kept in a small index on this
/// computer. Cloud placeholders (OneDrive files not on the disk), links and system folders are left out.
pub struct DiscoveryScanner {
    root: PathBuf,
    analysis: Arc<dyn ContentAnalysis>,
    user_idle: UserIdle,
    pause_step: Duration,
    index_path: PathBuf,
}

impl DiscoveryScanner {
    /// `root`: the data folder of the agent, where the index is kept and which is never scanned. `analysis`:
    /// reads the files, in the separate process of the content module.
    pub fn new(root: impl Into<PathBuf>, analysis: Arc<dyn ContentAnalysis>) -> DiscoveryScanner {
        let root = root.into();
        DiscoveryScanner {
            index_path: root.join("discovery-index.db"),
            root,
            analysis,
            user_idle: Box::new(user_idle),
            pause_step: Duration::from_secs(30),
        }
    }

    /// Another way to tell how long the person has not touched the computer than asking Windows.
    pub fn with_user_idle(mut self, user_idle: impl Fn() -> Option<Duration> + Send + Sync + 'static) -> DiscoveryScanner {
        self.user_idle = Box::new(user_idle);
        self
    }

    /// How long the scan waits before it looks again whether the person still works.
    pub fn with_pause_step(mut self, step: Duration) -> DiscoveryScanner {
        self.pause_step = step;
        self
    }

    fn index(&self) -> Result<Index, ScanError> {
        Index::open(&self.index_path).map_err(ScanError::Index)
    }

    /// When the task last started on this computer.
    pub fn last_start(&self, task_id: &str) -> Result<Option<OffsetDateTime>, ScanError> {
        self.index()?.last_start(task_id).map_err(ScanError::Index)
    }

    /// Remembers that the task started: its next run waits for its next slot.
    pub fn started(&self, task_id: &str, when: OffsetDateTime) -> Result<(), ScanError> {
        self.index()?.started(task_id, when).map_err(ScanError::Index)
    }

    /// DS-03: a person at the computer comes first. When it cannot be told whether somebody works, the scan goes on.
    fn person_works(&self, task: &TaskInfo) -> bool {
        task.idle_minutes > 0 && (self.user_idle)().is_some_and(|idle| idle < Duration::from_secs(u64::from(task.idle_minutes.unsigned_abs()) * 60))
    }

    /// Runs a scan on a thread of its own in the background mode of Windows and waits for it.
    pub fn scan_in_background(&self, task: &TaskInfo, report: &(dyn Fn(Finding) + Sync), stop: &StopToken) -> Result<Progress, ScanError> {
        thread::scope(|scope| {
            let scan = thread::Builder::new().name("DLP discovery".into()).spawn_scoped(scope, || {
                let _background = Background::begin();
                self.scan(task, report, stop)
            });
            match scan {
                Ok(scan) => scan.join().unwrap_or(Err(ScanError::Thread)),
                Err(_) => Err(ScanError::Thread),
            }
        })
    }

    /// Scans the places of a task, handing each finding to `report` as it is found. Stops when the signal is
    /// raised («stopped»); pauses while the person works when the task asks for it.
    pub fn scan(&self, task: &TaskInfo, report: &(dyn Fn(Finding) + Sync), stop: &StopToken) -> Result<Progress, ScanError> {
        self.started(&task.id, clock::now())?;
        let mut progress = Progress { scanned: 0, bytes: 0, paused_seconds: 0, state: State::Done, note: String::new() };
        let mut seen = HashSet::new();
        let index = self.index()?;
        for file in Walk::new(&self.root, task) {
            if stop.stopped() {
                return Ok(Progress { state: State::Stopped, ..progress });
            }
            while self.person_works(task) {
                if stop.wait(self.pause_step) {
                    return Ok(Progress { state: State::Stopped, ..progress });
                }
                progress.paused_seconds += self.pause_step.as_secs();
            }
            seen.insert(fold(&file.name));
            match index.kept(&task.id, &file.name, file.size, file.modified).map_err(ScanError::Index)? {
                // Read before and nothing found.
                Some(kept) if kept.is_empty() => {
                    progress.scanned += 1;
                    continue;
                }
                // A finding that cannot be read back is not trusted: the file is read again.
                Some(kept) => {
                    if let Ok(mut finding) = serde_json::from_str::<Finding>(&kept) {
                        // Who may read the file can change without the file changing.
                        let access = access(&file.path);
                        finding.owner = access.owner;
                        finding.readers = access.readers;
                        finding.open_to_all = access.open_to_all;
                        report(finding);
                        progress.scanned += 1;
                        continue;
                    }
                }
                None => {}
            }
            let inspection = match self.analysis.inspect(&file.path, true, stop) {
                // The answer of a reading that was cut short is not kept.
                _ if stop.stopped() => return Ok(Progress { state: State::Stopped, ..progress }),
                Ok(inspection) => inspection,
                Err(error) => return Err(ScanError::Content(error)),
            };
            progress.scanned += 1;
            progress.bytes += file.size;
            let mut counts = Counts::new();
            let mut key_containers = Vec::new();
            if inspection.inspected() {
                counts.extend(inspection.counts.iter().filter(|(_, count)| **count > 0).map(|(id, count)| (id.clone(), *count)));
                self.analysis.add_set_matches(&inspection.text, &mut counts);
                key_containers.clone_from(&inspection.key_containers);
            }
            let finding = (!counts.is_empty()).then(|| {
                let access = access(&file.path);
                Finding {
                    path: file.name.clone(),
                    size: file.size,
                    modified_at: utc_stamp(file.modified),
                    owner: access.owner,
                    readers: access.readers,
                    open_to_all: access.open_to_all,
                    format: inspection.format.clone(),
                    classifications: counts
                        .iter()
                        .filter(|(id, _)| id.as_str() != KEY_CLASSIFIER)
                        .map(|(id, count)| Classification { id: id.clone(), count: *count })
                        .collect(),
                    key_containers,
                }
            });
            let kept = finding.as_ref().and_then(|finding| serde_json::to_string(finding).ok()).unwrap_or_default();
            if let Some(finding) = finding {
                report(finding);
            }
            index.keep(&task.id, &file.name, file.size, file.modified, &kept).map_err(ScanError::Index)?;
            if stop.wait(REST) {
                return Ok(Progress { state: State::Stopped, ..progress });
            }
        }
        // Files that are gone are forgotten.
        index.forget_gone(&task.id, &seen).map_err(ScanError::Index)?;
        Ok(progress)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{FakeAnalysis, Found, Scratch, IIN};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    fn task(id: &str, place: &std::path::Path) -> TaskInfo {
        TaskInfo { id: id.into(), name: "Проверка".into(), paths: vec![place.to_string_lossy().into_owned()], schedule: "once".into(), ..TaskInfo::default() }
    }

    /// The folder of the self-test of the C# agent: a Word file and a ZIP with an IIN, a text without one, a
    /// program and a package of node_modules with one.
    fn documents(scratch: &Scratch) -> PathBuf {
        scratch.write("discovery/Документы/заявление.docx", &format!("Заявление. ИИН {IIN}."));
        scratch.write("discovery/Документы/readme.txt", "Расписание занятий на весенний семестр.");
        scratch.write("discovery/Документы/Архив/старое.zip", &format!("Иванов, ИИН {IIN}"));
        scratch.write("discovery/Документы/программа.exe", &format!("ИИН {IIN}"));
        scratch.write("discovery/node_modules/пакет.txt", &format!("ИИН {IIN}"));
        scratch.path("discovery")
    }

    fn scanner(scratch: &Scratch, analysis: &Arc<FakeAnalysis>) -> DiscoveryScanner {
        DiscoveryScanner::new(scratch.folder("discovery-agent"), analysis.clone()).with_user_idle(|| None)
    }

    #[test]
    fn a_word_file_and_a_zip_with_an_iin_are_found_with_owner_and_readers_and_programs_and_node_modules_are_left_out() {
        let scratch = Scratch::new("found");
        let place = documents(&scratch);
        let analysis = Arc::new(FakeAnalysis::default());
        let scanner = scanner(&scratch, &analysis);
        let found = Found::default();
        let first = scanner.scan_in_background(&task("t1", &place), &found.report(), &StopToken::new()).unwrap();
        assert_eq!(first, Progress { scanned: 3, bytes: first.bytes, paused_seconds: 0, state: State::Done, note: String::new() });
        assert_eq!(found.names(), ["заявление.docx", "старое.zip"]);
        assert_eq!(analysis.read(), 3);
        // The search reads at low priority, on a thread of its own.
        assert!(analysis.always_low_priority());
        assert_eq!(analysis.threads(), ["DLP discovery"]);

        let docx = found.named("заявление.docx");
        assert_eq!(docx.path, place.join("Документы").join("заявление.docx").to_string_lossy());
        assert_eq!(docx.size, std::fs::metadata(&docx.path).unwrap().len());
        assert_eq!(docx.format, "docx");
        assert_eq!(docx.classifications, [Classification { id: "kz_iin".into(), count: 1 }]);
        assert!(docx.key_containers.is_empty());
        assert_eq!(first.bytes, ["заявление.docx", "readme.txt", "Архив/старое.zip"].iter().map(|name| scratch.size(&format!("discovery/Документы/{name}"))).sum::<u64>());
        // The time of the last write as the C# agent wrote it: seven digits of a second, UTC.
        assert_eq!(docx.modified_at.len(), 28, "{}", docx.modified_at);
        let written = clock::parse(&docx.modified_at).expect("a moment the server reads");
        let on_disk = OffsetDateTime::from(std::fs::metadata(&docx.path).unwrap().modified().unwrap());
        assert!((written - on_disk).abs() < time::Duration::microseconds(1), "{written} {on_disk}");
        #[cfg(windows)]
        assert!(!docx.owner.is_empty() && !docx.readers.is_empty(), "{docx:?}");
    }

    #[test]
    fn an_unchanged_file_is_not_read_twice_and_a_changed_one_is_read_again() {
        let scratch = Scratch::new("index");
        let place = documents(&scratch);
        let analysis = Arc::new(FakeAnalysis::default());
        let scanner = scanner(&scratch, &analysis);
        let task = task("t1", &place);
        let found = Found::default();
        scanner.scan(&task, &found.report(), &StopToken::new()).unwrap();
        let first = found.take();
        assert_eq!((first.len(), analysis.read()), (2, 3));

        // The second scan reads nothing again but reports the same findings.
        let second = scanner.scan(&task, &found.report(), &StopToken::new()).unwrap();
        assert_eq!(second, Progress { scanned: 3, bytes: 0, paused_seconds: 0, state: State::Done, note: String::new() });
        assert_eq!(analysis.read(), 3);
        assert_eq!(found.take(), first);

        // A changed file is read again.
        scratch.write("discovery/Документы/readme.txt", &format!("Теперь здесь ИИН {IIN}."));
        let third = scanner.scan(&task, &found.report(), &StopToken::new()).unwrap();
        assert_eq!(found.names(), ["readme.txt", "заявление.docx", "старое.zip"]);
        assert_eq!(analysis.read(), 4);
        assert_eq!((third.scanned, third.bytes), (3, scratch.size("discovery/Документы/readme.txt")));

        // Another task keeps its own memory: the same files are read for it.
        scanner.scan(&TaskInfo { id: "t2".into(), ..task.clone() }, &found.report(), &StopToken::new()).unwrap();
        assert_eq!(analysis.read(), 7);
    }

    #[test]
    fn a_file_that_is_gone_is_forgotten_by_a_complete_scan_only() {
        let scratch = Scratch::new("gone");
        let place = documents(&scratch);
        let analysis = Arc::new(FakeAnalysis::default());
        let scanner = scanner(&scratch, &analysis);
        let task = task("t1", &place);
        let found = Found::default();
        scanner.scan(&task, &found.report(), &StopToken::new()).unwrap();
        assert_eq!(scratch.index_paths("discovery-agent", "t1").len(), 3);

        std::fs::remove_file(place.join("Документы").join("заявление.docx")).unwrap();
        // A scan that was stopped has not seen every file: it forgets nothing.
        let stopped = StopToken::new();
        stopped.stop();
        assert_eq!(scanner.scan(&task, &found.report(), &stopped).unwrap().state, State::Stopped);
        assert_eq!(scratch.index_paths("discovery-agent", "t1").len(), 3);

        found.take();
        scanner.scan(&task, &found.report(), &StopToken::new()).unwrap();
        assert_eq!(found.names(), ["старое.zip"]);
        let kept = scratch.index_paths("discovery-agent", "t1");
        assert_eq!(kept.len(), 2);
        assert!(kept.iter().all(|path| !path.ends_with("заявление.docx")), "{kept:?}");
    }

    #[test]
    fn the_scan_waits_while_the_person_works() {
        let scratch = Scratch::new("polite");
        let place = documents(&scratch);
        let analysis = Arc::new(FakeAnalysis::default());
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = asked.clone();
        // The person touches the computer for the first three questions, then leaves for an hour.
        let polite = DiscoveryScanner::new(scratch.folder("discovery-agent"), analysis.clone())
            .with_user_idle(move || Some(if counter.fetch_add(1, Ordering::SeqCst) < 3 { Duration::ZERO } else { Duration::from_secs(3600) }))
            .with_pause_step(Duration::from_millis(30));
        let found = Found::default();
        let started = Instant::now();
        let waited = polite.scan(&TaskInfo { idle_minutes: 5, ..task("t2", &place) }, &found.report(), &StopToken::new()).unwrap();
        assert!(started.elapsed() >= Duration::from_millis(90));
        // Three waits before the first file, then one question for each of the three files.
        assert_eq!(asked.load(Ordering::SeqCst), 6);
        assert_eq!((waited.state, waited.scanned, found.take().len()), (State::Done, 3, 2));

        // The time waited is told to the server in seconds.
        let once = Arc::new(AtomicUsize::new(0));
        let counter = once.clone();
        let slow = DiscoveryScanner::new(scratch.folder("discovery-agent"), analysis.clone())
            .with_user_idle(move || Some(if counter.fetch_add(1, Ordering::SeqCst) < 1 { Duration::from_secs(299) } else { Duration::from_secs(300) }))
            .with_pause_step(Duration::from_secs(1));
        assert_eq!(slow.scan(&TaskInfo { idle_minutes: 5, ..task("t2", &place) }, &found.report(), &StopToken::new()).unwrap().paused_seconds, 1);
    }

    #[test]
    fn a_task_that_does_not_ask_to_wait_and_a_computer_that_cannot_tell_do_not_wait() {
        let scratch = Scratch::new("impolite");
        let place = documents(&scratch);
        let analysis = Arc::new(FakeAnalysis::default());
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = asked.clone();
        let busy = DiscoveryScanner::new(scratch.folder("discovery-agent"), analysis.clone())
            .with_user_idle(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                Some(Duration::ZERO)
            })
            .with_pause_step(Duration::from_secs(600));
        let found = Found::default();
        assert_eq!(busy.scan(&task("t1", &place), &found.report(), &StopToken::new()).unwrap().state, State::Done);
        assert_eq!(asked.load(Ordering::SeqCst), 0);

        let unknown = scanner(&scratch, &analysis).with_pause_step(Duration::from_secs(600));
        let progress = unknown.scan(&TaskInfo { idle_minutes: 120, ..task("t3", &place) }, &found.report(), &StopToken::new()).unwrap();
        assert_eq!((progress.state, progress.paused_seconds), (State::Done, 0));
    }

    #[test]
    fn a_withdrawn_task_stops_the_scan_at_once_even_while_it_waits_for_the_person() {
        let scratch = Scratch::new("withdrawn");
        let place = documents(&scratch);
        let analysis = Arc::new(FakeAnalysis::default());
        let found = Found::default();
        let stop = StopToken::new();
        stop.stop();
        let progress = scanner(&scratch, &analysis).scan(&task("t3", &place), &found.report(), &stop).unwrap();
        assert_eq!(progress, Progress { scanned: 0, bytes: 0, paused_seconds: 0, state: State::Stopped, note: String::new() });
        assert_eq!(analysis.read(), 0);

        // The person works and the scan would wait ten minutes before it looks again.
        let waiting = DiscoveryScanner::new(scratch.folder("discovery-agent"), analysis.clone())
            .with_user_idle(|| Some(Duration::ZERO))
            .with_pause_step(Duration::from_secs(600));
        let stop = StopToken::new();
        let withdraw = stop.clone();
        let started = Instant::now();
        let progress = thread::scope(|scope| {
            scope.spawn(move || {
                thread::sleep(Duration::from_millis(100));
                withdraw.stop();
            });
            waiting.scan_in_background(&TaskInfo { idle_minutes: 5, ..task("t4", &place) }, &found.report(), &stop).unwrap()
        });
        assert_eq!((progress.state, progress.scanned), (State::Stopped, 0));
        assert!(started.elapsed() < Duration::from_secs(60));
        assert_eq!(analysis.read(), 0);
    }

    #[test]
    fn a_reading_cut_short_by_the_stop_is_not_kept() {
        let scratch = Scratch::new("cut-short");
        let place = documents(&scratch);
        let stop = StopToken::new();
        // The content module is stopped in the middle of the first file.
        let analysis = Arc::new(FakeAnalysis { stops: Some(stop.clone()), ..FakeAnalysis::default() });
        let found = Found::default();
        let progress = scanner(&scratch, &analysis).scan(&task("t1", &place), &found.report(), &stop).unwrap();
        assert_eq!((progress.state, progress.scanned, analysis.read()), (State::Stopped, 0, 1));
        assert!(found.take().is_empty());
        assert!(scratch.index_paths("discovery-agent", "t1").is_empty());
    }

    #[test]
    fn a_key_container_is_reported_by_its_kind_and_a_reference_document_by_its_set() {
        let scratch = Scratch::new("kinds");
        scratch.write("место/ключ.p12", "закрытый ключ");
        scratch.write("место/положение.docx", "Положение о персональных данных, редакция 3");
        scratch.write("место/зашифрован.pdf", &format!("ИИН {IIN}"));
        scratch.write("место/выписка.txt", "В выписке ни одной карты.");
        let analysis = Arc::new(FakeAnalysis::default());
        let scanner = scanner(&scratch, &analysis);
        let found = Found::default();
        let task = task("t1", &scratch.path("место"));
        let progress = scanner.scan(&task, &found.report(), &StopToken::new()).unwrap();
        assert_eq!((progress.state, progress.scanned), (State::Done, 4));
        // A detector that found nothing (a count of zero) makes no finding.
        assert_eq!(found.names(), ["ключ.p12", "положение.docx"]);
        // The key is told by the kind of its container; its classifier is added by the server.
        let key = found.named("ключ.p12");
        assert!(key.classifications.is_empty());
        assert_eq!(key.key_containers, ["pkcs12"]);
        assert_eq!(found.named("положение.docx").classifications, [Classification { id: "fingerprint:set-1".into(), count: 40 }]);
        // A file that could not be read (encrypted) is no finding, and is not tried again until it changes.
        found.take();
        scanner.scan(&task, &found.report(), &StopToken::new()).unwrap();
        assert_eq!(analysis.read(), 4);
        assert_eq!(found.names(), ["ключ.p12", "положение.docx"]);
    }

    #[test]
    fn empty_and_oversized_files_are_not_read_but_a_large_archive_is() {
        let scratch = Scratch::new("sizes");
        scratch.write("место/пустой.txt", "");
        scratch.write("место/ОТЧЁТ.DOCX", &format!("ИИН {IIN}"));
        scratch.write("место/.pem", &format!("ИИН {IIN}"));
        scratch.write("место/заметки.bak", &format!("ИИН {IIN}"));
        // One byte over the limit of a document; an archive of the same size is within the limit of archives.
        scratch.sized("место/выгрузка.csv", dlp_core::content::MAX_DOCUMENT_BYTES + 1);
        scratch.sized("место/выгрузка.zip", dlp_core::content::MAX_DOCUMENT_BYTES + 1);
        scratch.sized("место/ровно.csv", dlp_core::content::MAX_DOCUMENT_BYTES);
        let analysis = Arc::new(FakeAnalysis { reads_names_only: true, ..FakeAnalysis::default() });
        let found = Found::default();
        let progress = scanner(&scratch, &analysis).scan(&task("t1", &scratch.path("место")), &found.report(), &StopToken::new()).unwrap();
        assert_eq!(analysis.names(), [".pem", "ОТЧЁТ.DOCX", "выгрузка.zip", "ровно.csv"]);
        assert_eq!((progress.state, progress.scanned), (State::Done, 4));
    }

    #[cfg(windows)]
    #[test]
    fn links_and_files_kept_in_the_cloud_are_left_out() {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{SetFileAttributesW, FILE_ATTRIBUTE_OFFLINE};

        let scratch = Scratch::new("links");
        scratch.write("место/Документы/список.txt", &format!("ИИН {IIN}"));
        scratch.write("в стороне/чужое.txt", &format!("ИИН {IIN}"));
        let cloud = scratch.write("место/Документы/в облаке.docx", &format!("ИИН {IIN}"));
        let wide: Vec<u16> = cloud.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        // SAFETY: the path is a string that ends with zero and lives through the call.
        unsafe { SetFileAttributesW(PCWSTR(wide.as_ptr()), FILE_ATTRIBUTE_OFFLINE) }.unwrap();
        // A junction needs no privilege, unlike a symbolic link.
        let link = scratch.path("место/ссылка");
        let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(scratch.path("в стороне")).output().unwrap();
        assert!(made.status.success() && link.join("чужое.txt").exists(), "{}", String::from_utf8_lossy(&made.stderr));

        let analysis = Arc::new(FakeAnalysis::default());
        let found = Found::default();
        let progress = scanner(&scratch, &analysis).scan(&task("t1", &scratch.path("место")), &found.report(), &StopToken::new()).unwrap();
        assert_eq!(found.names(), ["список.txt"]);
        assert_eq!((progress.scanned, analysis.read()), (1, 1));
        std::fs::remove_dir(&link).unwrap();
    }

    #[test]
    fn the_data_folder_of_the_agent_is_never_scanned_and_a_place_that_is_not_there_is_passed_by() {
        let scratch = Scratch::new("own");
        scratch.write("место/список.txt", &format!("ИИН {IIN}"));
        scratch.write("место/агент/quarantine/изъято.txt", &format!("ИИН {IIN}"));
        scratch.write("ещё/второй.txt", &format!("ИИН {IIN}"));
        let analysis = Arc::new(FakeAnalysis::default());
        let scanner = DiscoveryScanner::new(scratch.path("место/агент"), analysis.clone()).with_user_idle(|| None);
        let found = Found::default();
        let places = vec![
            scratch.path("нет такой папки").to_string_lossy().into_owned(),
            scratch.path("место").to_string_lossy().replace('\\', "/"),
            scratch.path("ещё").to_string_lossy().into_owned() + "\\",
        ];
        let progress = scanner.scan(&TaskInfo { paths: places, ..task("t1", &scratch.path("место")) }, &found.report(), &StopToken::new()).unwrap();
        assert_eq!((progress.state, progress.scanned), (State::Done, 2));
        // A place written with other slashes names its files the way Windows does.
        assert_eq!(found.paths(), [scratch.path("ещё/второй.txt").to_string_lossy().into_owned(), scratch.path("место/список.txt").to_string_lossy().into_owned()]);
    }

    #[test]
    fn a_content_module_that_cannot_be_run_fails_the_scan_and_keeps_nothing() {
        let scratch = Scratch::new("broken");
        let place = documents(&scratch);
        let analysis = Arc::new(FakeAnalysis { broken: true, ..FakeAnalysis::default() });
        let found = Found::default();
        let failed = scanner(&scratch, &analysis).scan_in_background(&task("t1", &place), &found.report(), &StopToken::new()).unwrap_err();
        assert!(matches!(failed, ScanError::Content(_)));
        assert_eq!(failed.note(), "content_module: NotFound");
        assert!(scratch.index_paths("discovery-agent", "t1").is_empty());
        // The index that cannot be opened is told by its kind as well.
        let nowhere = DiscoveryScanner::new(scratch.path("нет такой папки"), analysis.clone());
        let failed = nowhere.scan(&task("t1", &place), &found.report(), &StopToken::new()).unwrap_err();
        assert_eq!(failed.note(), "index: CannotOpen");
        assert!(nowhere.last_start("t1").is_err());
    }

    #[test]
    fn the_index_of_the_c_sharp_agent_is_read_and_written_in_its_form() {
        let scratch = Scratch::new("upgrade");
        let place = documents(&scratch);
        let data = scratch.folder("discovery-agent");
        let docx = place.join("Документы").join("заявление.docx");
        let docx_name = docx.to_string_lossy().into_owned();
        // What the C# agent left: its tables, the start of a run, and a file read with a finding — the time of
        // the last write counted in 100 nanoseconds since the year 1, the finding as System.Text.Json wrote it.
        let since_1970 = std::fs::metadata(&docx).unwrap().modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap();
        let ticks = 621_355_968_000_000_000i64 + (since_1970.as_nanos() / 100) as i64;
        let finding = serde_json::json!({
            "path": docx_name, "size": scratch.size("discovery/Документы/заявление.docx"), "modified_at": "2026-11-01T10:00:00.0000000Z",
            "owner": "KAZTBU\\old-owner", "readers": ["KAZTBU\\old-reader"], "open_to_all": true, "format": "docx",
            "classifications": [{"id": "kz_iin", "count": 40}], "key_containers": []
        });
        let escaped: String = finding.to_string().chars().map(|c| if c.is_ascii() { c.to_string() } else { format!("\\u{:04X}", c as u32) }).collect();
        let old = rusqlite::Connection::open(data.join("discovery-index.db")).unwrap();
        old.execute_batch(
            "CREATE TABLE IF NOT EXISTS files (task TEXT NOT NULL, path TEXT NOT NULL, size INTEGER NOT NULL, modified INTEGER NOT NULL, finding TEXT NOT NULL, PRIMARY KEY (task, path));
             CREATE TABLE IF NOT EXISTS runs (task TEXT NOT NULL PRIMARY KEY, started TEXT NOT NULL);
             INSERT INTO runs (task, started) VALUES ('t1', '2026-11-16T04:30:00.1234567+00:00');",
        )
        .unwrap();
        old.execute(
            "INSERT INTO files (task, path, size, modified, finding) VALUES ('t1', ?1, ?2, ?3, ?4)",
            rusqlite::params![docx_name, scratch.size("discovery/Документы/заявление.docx") as i64, ticks, escaped],
        )
        .unwrap();
        drop(old);

        let analysis = Arc::new(FakeAnalysis::default());
        let scanner = scanner(&scratch, &analysis);
        assert_eq!(scanner.last_start("t1").unwrap().map(clock::iso).as_deref(), Some("2026-11-16T04:30:00.1234567+00:00"));
        assert_eq!(scanner.last_start("unknown").unwrap(), None);

        let found = Found::default();
        scanner.scan(&task("t1", &place), &found.report(), &StopToken::new()).unwrap();
        // The Word file was not read again: what the C# agent found in it is reported, with who may read it now.
        assert_eq!(analysis.names(), ["readme.txt", "старое.zip"]);
        let kept = found.named("заявление.docx");
        assert_eq!(kept.classifications, [Classification { id: "kz_iin".into(), count: 40 }]);
        assert_eq!(kept.modified_at, "2026-11-01T10:00:00.0000000Z");
        #[cfg(windows)]
        assert!(kept.owner != "KAZTBU\\old-owner" && !kept.readers.contains(&"KAZTBU\\old-reader".to_string()), "{kept:?}");

        // What this agent writes is what the C# agent wrote: the start of a run and a finding with its fields in order.
        let index = rusqlite::Connection::open(data.join("discovery-index.db")).unwrap();
        let started: String = index.query_row("SELECT started FROM runs WHERE task='t1'", [], |row| row.get(0)).unwrap();
        assert!(started.len() == 33 && started.ends_with("+00:00") && started.as_str() > "2026-11-16T04:30:00.1234567+00:00", "{started}");
        let (size, modified, written): (i64, i64, String) = index
            .query_row("SELECT size, modified, finding FROM files WHERE task='t1' AND path LIKE '%.zip'", [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap();
        let zip = place.join("Документы").join("Архив").join("старое.zip");
        let zip_since_1970 = std::fs::metadata(&zip).unwrap().modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap();
        assert_eq!((size as u64, modified), (scratch.size("discovery/Документы/Архив/старое.zip"), 621_355_968_000_000_000i64 + (zip_since_1970.as_nanos() / 100) as i64));
        let fields: Vec<String> = serde_json::from_str::<serde_json::Value>(&written).unwrap().as_object().unwrap().keys().cloned().collect();
        assert_eq!(fields, ["path", "size", "modified_at", "owner", "readers", "open_to_all", "format", "classifications", "key_containers"]);
        let nothing: String = index.query_row("SELECT finding FROM files WHERE task='t1' AND path LIKE '%readme.txt'", [], |row| row.get(0)).unwrap();
        assert_eq!(nothing, "");
    }

    #[cfg(windows)]
    #[test]
    fn a_file_is_remembered_under_the_path_the_size_and_the_time_dotnet_gave_the_c_sharp_agent() {
        let scratch = Scratch::new("dotnet");
        let place = documents(&scratch);
        let analysis = Arc::new(FakeAnalysis::default());
        let found = Found::default();
        // The place is written with other slashes: the C# agent remembered files by their full names all the same.
        let task = TaskInfo { paths: vec![place.to_string_lossy().replace('\\', "/")], ..task("t1", &place) };
        scanner(&scratch, &analysis).scan(&task, &found.report(), &StopToken::new()).unwrap();

        // What .NET says of the file (through the PowerShell of Windows): the key of the index of the C# agent
        // and the time it sent to the server.
        const QUESTION: &str = "[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false; $file = New-Object IO.FileInfo $env:DLP_DISCOVERY_TEST_FILE; \
                                ($file.FullName, $file.Length, $file.LastWriteTimeUtc.Ticks, $file.LastWriteTimeUtc.ToString('O')) -join \"`t\"";
        let answered = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", QUESTION])
            .env("DLP_DISCOVERY_TEST_FILE", place.join("Документы").join("заявление.docx"))
            .output()
            .expect("the PowerShell of Windows runs");
        assert!(answered.status.success(), "{}", String::from_utf8_lossy(&answered.stderr));
        let answer = String::from_utf8(answered.stdout).expect("UTF-8");
        let dotnet: Vec<&str> = answer.trim().trim_start_matches('\u{feff}').split('\t').collect();

        let index = rusqlite::Connection::open(scratch.folder("discovery-agent").join("discovery-index.db")).unwrap();
        let (path, size, modified): (String, i64, i64) = index
            .query_row("SELECT path, size, modified FROM files WHERE task='t1' AND path LIKE '%.docx'", [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap();
        assert_eq!([path.as_str(), &size.to_string(), &modified.to_string()], dotnet[..3]);
        let finding = found.named("заявление.docx");
        assert_eq!([finding.path.as_str(), finding.modified_at.as_str()], [dotnet[0], dotnet[3]]);
    }

    #[test]
    fn a_kept_finding_that_cannot_be_read_back_is_read_again_from_the_file() {
        let scratch = Scratch::new("damaged");
        let place = documents(&scratch);
        let analysis = Arc::new(FakeAnalysis::default());
        let scanner = scanner(&scratch, &analysis);
        let found = Found::default();
        scanner.scan(&task("t1", &place), &found.report(), &StopToken::new()).unwrap();
        let index = rusqlite::Connection::open(scratch.folder("discovery-agent").join("discovery-index.db")).unwrap();
        assert_eq!(index.execute("UPDATE files SET finding='{\"path\": 7' WHERE path LIKE '%.docx'", []).unwrap(), 1);
        drop(index);
        found.take();
        scanner.scan(&task("t1", &place), &found.report(), &StopToken::new()).unwrap();
        assert_eq!(analysis.read(), 4);
        assert_eq!(found.names(), ["заявление.docx", "старое.zip"]);
    }

    #[test]
    fn the_time_of_the_last_write_is_written_as_the_c_sharp_agent_wrote_it() {
        // 2026-11-17T09:30:00.1234567Z in the count of .NET.
        assert_eq!(utc_stamp(639_305_046_001_234_567), "2026-11-17T09:30:00.1234567Z");
        assert_eq!(utc_stamp(621_355_968_000_000_000), "1970-01-01T00:00:00.0000000Z");
    }

    #[cfg(windows)]
    #[test]
    fn the_thread_of_a_scan_works_in_the_background_mode_of_windows() {
        use std::sync::Mutex;
        use windows::Win32::System::Threading::{
            GetCurrentThread, GetThreadInformation, GetThreadPriority, ThreadMemoryPriority, MEMORY_PRIORITY_INFORMATION, MEMORY_PRIORITY_NORMAL,
        };

        fn priorities() -> (i32, u32) {
            let mut memory = MEMORY_PRIORITY_INFORMATION::default();
            // SAFETY: the pseudo-handle of the current thread is always valid; the structure is of the size passed.
            unsafe {
                GetThreadInformation(GetCurrentThread(), ThreadMemoryPriority, std::ptr::addr_of_mut!(memory).cast(), size_of::<MEMORY_PRIORITY_INFORMATION>() as u32)
                    .unwrap();
                (GetThreadPriority(GetCurrentThread()), memory.MemoryPriority.0)
            }
        }

        let scratch = Scratch::new("background");
        let place = documents(&scratch);
        let analysis = Arc::new(FakeAnalysis::default());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = seen.clone();
        // The question about the person is asked on the thread of the scan.
        let scanner = DiscoveryScanner::new(scratch.folder("discovery-agent"), analysis.clone()).with_user_idle(move || {
            record.lock().unwrap().push(priorities());
            None
        });
        let found = Found::default();
        let before = priorities();
        scanner.scan_in_background(&TaskInfo { idle_minutes: 5, ..task("t1", &place) }, &found.report(), &StopToken::new()).unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        for (processor, memory) in seen.iter() {
            assert!(*processor < 0 && *processor <= before.0, "processor priority {processor}");
            assert!(*memory < MEMORY_PRIORITY_NORMAL.0, "memory priority {memory}");
        }
        // The thread that asked for the scan keeps its own priority.
        assert_eq!(priorities(), before);
    }
}
