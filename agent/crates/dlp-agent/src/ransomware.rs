//! Destructive changes to watched documents attributed to a process by Windows ETW.
//! An episode is a suspicion. The detector does not modify files or stop processes.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use dlp_core::queue::URGENT;
use dlp_core::stop::StopToken;
use dlp_core::Emit;
use serde_json::json;

use crate::fileetw::{self, Actor, Attribution, Op};
use crate::files::{self, FileEvent};

pub const QUEUE_CAPACITY: usize = 1024;
const WATCH_WINDOW: Duration = Duration::from_secs(20);
const QUIET: Duration = Duration::from_millis(1600);
const VERIFY_AFTER: Duration = Duration::from_millis(350);
const CORRELATION: Duration = Duration::from_secs(2);
const COOLDOWN: Duration = Duration::from_secs(300);
const MAX_PROCESSES: usize = 256;
const MAX_FILES_PER_PROCESS: usize = 64;
const MAX_HEADERS: usize = 4096;
const BASELINE_ENTRIES: usize = 8192;
const BASELINE_DIRECTORIES: usize = 256;
const BASELINE_FILES: usize = 2048;
const MIN_FILES: usize = 8;
const MIN_FILES_IN_ONE_FOLDER: usize = 16;

const DOCUMENTS: &[&str] = &[
    "csv", "doc", "docm", "docx", "odg", "odp", "ods", "odt", "pdf", "ppt", "pptm", "pptx", "rtf", "txt", "xls", "xlsb", "xlsm", "xlsx",
];

fn extension(path: &Path) -> Option<String> {
    path.extension()?.to_str().map(str::to_ascii_lowercase)
}

#[cfg(windows)]
pub fn local_root(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDriveTypeW;

    let Some(Component::Prefix(prefix)) = path.components().next() else { return false };
    let (Prefix::Disk(drive) | Prefix::VerbatimDisk(drive)) = prefix.kind() else { return false };
    let root = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0];
    const DRIVE_FIXED: u32 = 3;
    // SAFETY: this is a NUL-terminated drive root.
    path.is_absolute() && unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) == DRIVE_FIXED }
}

#[cfg(not(windows))]
pub fn local_root(_path: &Path) -> bool {
    false
}

fn unexplained_rename(from: &Path, to: &Path) -> bool {
    let (Some(old), Some(new)) = (extension(from), extension(to)) else { return false };
    const ORDINARY_TARGETS: &[&str] = &[
        "7z", "bak", "backup", "bmp", "csv", "gif", "gz", "html", "jpeg", "jpg", "json", "old", "orig", "part", "png", "rar", "svg", "swp", "tar",
        "tiff", "tmp", "webp", "xml", "zip",
    ];
    if !DOCUMENTS.contains(&old.as_str()) || DOCUMENTS.contains(&new.as_str()) || ORDINARY_TARGETS.contains(&new.as_str()) || old == new {
        return false;
    }
    let Some(stem) = to.file_stem().and_then(|stem| stem.to_str()) else { return false };
    [from.file_stem(), from.file_name()].into_iter().flatten().any(|name| name.to_str().is_some_and(|name| name.eq_ignore_ascii_case(stem)))
}

fn signature(path: &Path) -> Option<&'static [u8]> {
    match extension(path)?.as_str() {
        "pdf" => Some(b"%PDF-"),
        "docx" | "docm" | "xlsx" | "xlsm" | "pptx" | "pptm" | "odt" | "ods" | "odp" => Some(b"PK\x03\x04"),
        "doc" | "xls" | "ppt" => Some(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),
        _ => None,
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Sample {
    recognized: bool,
    length: u64,
    modified: SystemTime,
}

fn sample(path: &Path, roots: &[PathBuf]) -> Option<Sample> {
    let expected = signature(path)?;
    if !matches!(files::approved_path(path, roots), Ok(true)) || dlp_media::cloud::online_only(path) {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let before = file.metadata().ok()?;
    if !before.is_file() {
        return None;
    }
    let mut header = [0; 8];
    let amount = usize::try_from(before.len().min(expected.len() as u64)).ok()?;
    file.read_exact(&mut header[..amount]).ok()?;
    let after = file.metadata().ok()?;
    let modified = before.modified().ok()?;
    if modified != after.modified().ok()? || before.len() != after.len() {
        return None;
    }
    let recognized = amount == expected.len() && &header[..amount] == expected;
    Some(Sample { recognized, length: after.len(), modified })
}

enum Change {
    Rename { to: PathBuf },
    Snapshot,
    Changed,
    Deleted,
    Verify { first: Sample, actor: Actor },
}

pub struct Observation {
    path: PathBuf,
    change: Change,
    observed: Instant,
    ready_at: Instant,
}

impl Observation {
    pub fn from_event(event: &FileEvent) -> Option<Self> {
        let (path, change) = match event {
            FileEvent::Renamed { from, to } if unexplained_rename(from, to) => (from, Change::Rename { to: to.clone() }),
            FileEvent::Renamed { from, .. } if signature(from).is_some() => (from, Change::Deleted),
            FileEvent::Created(path) if signature(path).is_some() => (path, Change::Snapshot),
            FileEvent::Modified(path) if signature(path).is_some() => (path, Change::Changed),
            FileEvent::Deleted(path) if signature(path).is_some() => (path, Change::Deleted),
            _ => return None,
        };
        let observed = Instant::now();
        Some(Self { path: path.clone(), change, observed, ready_at: observed + QUIET })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Evidence {
    Renamed,
    Rewritten,
}

struct Finding {
    folder: String,
    observed: Instant,
    evidence: Evidence,
}

struct Episode {
    files: HashMap<String, Finding>,
    last_seen: Instant,
    last_alert: Option<Instant>,
}

#[derive(Debug, PartialEq, Eq)]
struct Burst {
    process: String,
    renamed: usize,
    rewritten: usize,
    folders: usize,
    elapsed: Duration,
}

#[derive(Default)]
struct Counting {
    processes: HashMap<(u32, String), Episode>,
}

impl Counting {
    fn observe(&mut self, actor: &Actor, path: &Path, evidence: Evidence, observed: Instant) -> Option<Burst> {
        let process = actor.name();
        if actor.pid == 0 || process.is_empty() {
            return None;
        }
        let folder = fileetw::key(&path.parent()?.to_string_lossy());
        let key = (actor.pid, fileetw::key(&actor.image));
        if self.processes.len() == MAX_PROCESSES && !self.processes.contains_key(&key) {
            self.processes.retain(|_, item| observed.saturating_duration_since(item.last_seen) < COOLDOWN);
            if self.processes.len() == MAX_PROCESSES {
                let oldest = self.processes.iter().min_by_key(|(_, item)| item.last_seen).map(|(key, _)| key.clone())?;
                self.processes.remove(&oldest);
            }
        }
        let episode = self.processes.entry(key).or_insert_with(|| Episode { files: HashMap::new(), last_seen: observed, last_alert: None });
        episode.last_seen = episode.last_seen.max(observed);
        let now = episode.last_seen;
        if now.saturating_duration_since(observed) >= WATCH_WINDOW || episode.last_alert.is_some_and(|at| now.saturating_duration_since(at) < COOLDOWN) {
            return None;
        }
        episode.files.retain(|_, item| now.saturating_duration_since(item.observed) < WATCH_WINDOW);
        let path = fileetw::key(&path.to_string_lossy());
        if episode.files.len() == MAX_FILES_PER_PROCESS && !episode.files.contains_key(&path) {
            let oldest = episode.files.iter().min_by_key(|(_, item)| item.observed).map(|(key, _)| key.clone())?;
            episode.files.remove(&oldest);
        }
        let item = episode.files.entry(path).or_insert(Finding { folder, observed, evidence });
        if evidence == Evidence::Renamed {
            item.evidence = evidence;
        }
        if episode.files.len() < MIN_FILES {
            return None;
        }
        let folders = episode.files.values().map(|found| &found.folder).collect::<HashSet<_>>().len();
        if folders == 1 && episode.files.len() < MIN_FILES_IN_ONE_FOLDER {
            return None;
        }
        let renamed = episode.files.values().filter(|found| found.evidence == Evidence::Renamed).count();
        let elapsed = now.saturating_duration_since(episode.files.values().map(|item| item.observed).min()?);
        let alert = Burst { process, renamed, rewritten: episode.files.len() - renamed, folders, elapsed };
        episode.last_alert = Some(now);
        episode.files.clear();
        Some(alert)
    }
}

#[derive(Default)]
struct Detector {
    /// Latest sampled or invalidated format markers from this run, ordered at the point of observation.
    headers: HashMap<String, Header>,
    counting: Counting,
}

struct Header {
    observed: Instant,
    recognized: bool,
}

impl Detector {
    fn remember(&mut self, key: String, observed: Instant, recognized: bool) {
        if self.headers.get(&key).is_some_and(|current| current.observed > observed) {
            return;
        }
        if self.headers.len() == MAX_HEADERS && !self.headers.contains_key(&key) {
            if let Some(old) = self.headers.iter().min_by_key(|(_, header)| header.observed).map(|(path, _)| path.clone()) {
                self.headers.remove(&old);
            }
        }
        self.headers.insert(key, Header { observed, recognized });
    }

    fn had_header(&self, path: &str, before: Instant) -> bool {
        self.headers.get(path).is_some_and(|header| header.recognized && header.observed < before)
    }

    fn inspect(&mut self, observation: Observation, attribution: &Attribution, roots: &[PathBuf], emit: &Emit) -> Option<Observation> {
        let Observation { path, change, observed, .. } = observation;
        let key = fileetw::key(&path.to_string_lossy());
        let (actor, evidence) = match change {
            Change::Rename { to } => {
                self.remember(key, observed, false);
                if to.is_dir() {
                    return None;
                }
                let first = attribution.actor_near(&path, Op::Renamed, observed, CORRELATION);
                let second = attribution.actor_near(&to, Op::Renamed, observed, CORRELATION);
                if first.as_ref().zip(second.as_ref()).is_some_and(|(a, b)| a != b) {
                    return None;
                }
                (first.or(second)?, Evidence::Renamed)
            }
            Change::Deleted => {
                self.remember(key, observed, false);
                return None;
            }
            Change::Snapshot | Change::Changed => {
                let snapshot = matches!(change, Change::Snapshot);
                if snapshot {
                    self.remember(key.clone(), observed, false);
                }
                let first = sample(&path, roots)?;
                if first.recognized {
                    self.remember(key, observed, true);
                    return None;
                }
                if !self.had_header(&key, observed) {
                    return None;
                }
                let actor = attribution.actor_near(&path, Op::Written, observed, CORRELATION)?;
                return Some(Observation { path, change: Change::Verify { first, actor }, observed, ready_at: Instant::now() + VERIFY_AFTER });
            }
            Change::Verify { first, actor } => {
                if !self.had_header(&key, observed) || sample(&path, roots).as_ref() != Some(&first) {
                    return None;
                }
                self.remember(key, observed, false);
                (actor, Evidence::Rewritten)
            }
        };
        if let Some(burst) = self.counting.observe(&actor, &path, evidence, observed) {
            emit("ransomware.suspected", json!({
                "episode_id": uuid::Uuid::new_v4().to_string(), "process": burst.process,
                "affected_files": burst.renamed + burst.rewritten, "affected_folders": burst.folders,
                "renamed_files": burst.renamed, "rewritten_files": burst.rewritten, "observation_seconds": burst.elapsed.as_secs().max(1),
            }), Some(URGENT));
        }
        None
    }
}

type BaselineHeader = (String, Instant);

fn seed_local_headers(roots: &[PathBuf], seed: SyncSender<BaselineHeader>, stop: &StopToken) {
    let mut directories: VecDeque<_> = roots.iter().filter(|path| local_root(path)).take(BASELINE_DIRECTORIES).cloned().collect();
    let mut visited = HashSet::new();
    let (mut entries, mut files) = (0, 0);
    while let Some(path) = directories.pop_front() {
        if stop.stopped() || visited.len() == BASELINE_DIRECTORIES {
            break;
        }
        if !visited.insert(fileetw::key(&path.to_string_lossy())) || !files::ordinary_directory(&path) {
            continue;
        }
        let Ok(contents) = std::fs::read_dir(&path) else { continue };
        for entry in contents {
            if entries == BASELINE_ENTRIES || files == BASELINE_FILES || stop.stopped() {
                return;
            }
            entries += 1;
            if entries % 64 == 0 && stop.wait(Duration::from_millis(15)) {
                return;
            }
            let Ok(entry) = entry else { continue };
            let Ok(kind) = entry.file_type() else { continue };
            let path = entry.path();
            if kind.is_dir() && directories.len() + visited.len() < BASELINE_DIRECTORIES {
                directories.push_back(path);
            } else if kind.is_file() && signature(&path).is_some() {
                files += 1;
                let observed = Instant::now();
                if sample(&path, roots).is_some_and(|header| header.recognized) && seed.send((fileetw::key(&path.to_string_lossy()), observed)).is_err() {
                    return;
                }
            }
        }
    }
}

pub fn run(observations: Receiver<Observation>, attribution: Arc<Attribution>, roots: Vec<PathBuf>, emit: Emit, stop: &StopToken) {
    std::thread::scope(|scope| {
        let (send, baseline) = std::sync::mpsc::sync_channel(128);
        let watched = &roots;
        let _ = std::thread::Builder::new().name("ransomware-baseline".into()).spawn_scoped(scope, move || seed_local_headers(watched, send, stop));
        inspect_observations(observations, baseline, &attribution, &roots, &emit, stop);
    });
}

fn inspect_observations(observations: Receiver<Observation>, baseline: Receiver<BaselineHeader>, attribution: &Attribution, roots: &[PathBuf], emit: &Emit, stop: &StopToken) {
    let mut detector = Detector::default();
    let mut pending: VecDeque<Observation> = VecDeque::new();
    while !stop.stopped() {
        if pending.len() < QUEUE_CAPACITY {
            match observations.recv_timeout(Duration::from_millis(100)) {
                Ok(observation) => {
                    pending.push_back(observation);
                    pending.extend(observations.try_iter().take((QUEUE_CAPACITY - pending.len()).min(63)));
                }
                Err(RecvTimeoutError::Disconnected) => return,
                Err(RecvTimeoutError::Timeout) => {}
            }
        } else if stop.wait(Duration::from_millis(100)) {
            break;
        }
        for (path, observed) in baseline.try_iter().take(128) {
            detector.remember(path, observed, true);
        }
        let now = Instant::now();
        for _ in 0..pending.len() {
            let Some(observation) = pending.pop_front() else { break };
            if observation.ready_at > now {
                pending.push_back(observation);
            } else if attribution.active() {
                if let Some(recheck) = detector.inspect(observation, attribution, roots, emit) {
                    pending.push_back(recheck);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(pid: u32) -> Actor {
        Actor { pid, image: r"C:\Programs\fixture.exe".into() }
    }

    #[test]
    fn ordinary_moves_and_conversions_do_not_count_as_suspicious_renames() {
        let proposed = |from, to| unexplained_rename(Path::new(from), Path::new(to));
        assert!(!proposed("a/plan.docx", "b/plan.docx"));
        assert!(!proposed("a/plan.docx", "a/plan.pdf"));
        assert!(!proposed("a/plan.docx", "a/plan.docx.bak"));
        assert!(!proposed("a/plan.docx", "a/unrelated.special"));
        assert!(proposed("a/plan.docx", "a/plan.docx.special"));
        assert!(proposed("a/plan.docx", "a/plan.special"));
    }

    #[test]
    fn requires_distinct_documents_across_folders_from_the_same_process_and_reports_once() {
        let mut detector = Counting::default();
        let started = Instant::now();
        let one = actor(222);
        for n in 0..7 {
            let path = format!("first/{n}.docx");
            assert!(detector.observe(&one, Path::new(&path), Evidence::Renamed, started).is_none());
            assert!(detector.observe(&one, Path::new(&path.to_uppercase()), Evidence::Rewritten, started).is_none());
        }
        assert!(detector.observe(&actor(333), Path::new("second/unrelated.pdf"), Evidence::Rewritten, started).is_none());
        let found = detector.observe(&one, Path::new("second/report.pdf"), Evidence::Rewritten, started + Duration::from_secs(2)).unwrap();
        assert_eq!(found, Burst { process: "fixture.exe".into(), renamed: 7, rewritten: 1, folders: 2, elapsed: Duration::from_secs(2) });
        for n in 0..10 {
            let path = format!("{}/{n}.docx", n % 2);
            assert!(detector.observe(&one, Path::new(&path), Evidence::Renamed, started + Duration::from_secs(4)).is_none());
        }
    }

    #[test]
    fn widely_spaced_changes_do_not_accumulate_into_an_episode() {
        let mut detector = Counting::default();
        let started = Instant::now();
        for n in 0..20 {
            let path = format!("{}/{n}.docx", n % 2);
            assert!(detector.observe(&actor(222), Path::new(&path), Evidence::Renamed, started + WATCH_WINDOW * n).is_none());
        }
    }

    #[test]
    fn one_folder_needs_more_distinct_documents() {
        let mut detector = Counting::default();
        let at = Instant::now();
        for n in 0..MIN_FILES_IN_ONE_FOLDER - 1 {
            let path = format!("one/{n}.docx");
            assert!(detector.observe(&actor(222), Path::new(&path), Evidence::Renamed, at).is_none());
        }
        let alert = detector.observe(&actor(222), Path::new("one/last.docx"), Evidence::Renamed, at).unwrap();
        assert_eq!(alert.folders, 1);
        assert_eq!(alert.renamed, MIN_FILES_IN_ONE_FOLDER);
    }

    #[test]
    fn an_old_baseline_read_never_reinstates_a_deleted_header() {
        let mut detector = Detector::default();
        let at = Instant::now();
        let deleted = at + Duration::from_secs(1);
        detector.remember("document.pdf".into(), deleted, false);
        detector.remember("document.pdf".into(), at, true);
        assert!(!detector.had_header("document.pdf", deleted + Duration::from_secs(1)));
    }

    #[test]
    fn only_a_stable_invalid_header_after_an_attributed_write_reuses_prior_magic() {
        let folder = std::env::temp_dir().join(format!("dlp-ransomware-header-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&folder).unwrap();
        let path = folder.join("fixture.pdf");
        std::fs::write(&path, b"%PDF-synthetic header fixture").unwrap();
        let mut detector = Detector::default();
        let attribution = Attribution::new(None);
        let roots = [folder.clone()];
        let emit: Emit = Arc::new(|_, _, _| unreachable!("a single file cannot produce an episode"));
        let snapshot = Observation::from_event(&FileEvent::Created(path.clone())).unwrap();
        assert!(detector.inspect(snapshot, &attribution, &roots, &emit).is_none());

        // Synthetic invalid-format fixture, containing no executable or encrypted data.
        std::fs::write(&path, b"ordinary text with the wrong format").unwrap();
        let no_actor = Observation::from_event(&FileEvent::Modified(path.clone())).unwrap();
        assert!(detector.inspect(no_actor, &attribution, &roots, &emit).is_none());
        let write = Observation::from_event(&FileEvent::Modified(path.clone())).unwrap();
        attribution.record(&path.to_string_lossy(), actor(222), Op::Written, write.observed);
        let recheck = detector.inspect(write, &attribution, &roots, &emit).unwrap();
        assert!(detector.inspect(recheck, &attribution, &roots, &emit).is_none());
        assert_eq!(detector.counting.processes.values().next().unwrap().files.len(), 1);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&folder).unwrap();
    }
}
