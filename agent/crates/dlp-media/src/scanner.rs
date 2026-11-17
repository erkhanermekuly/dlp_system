//! Files written to a removable volume («запись на съёмный носитель», US-05) are found by comparing short
//! listings of its folders taken a few seconds apart. Nothing stays open between two listings, so «Безопасное
//! извлечение» keeps working — a change notification held on the volume would keep it busy.
//!
//! A file is reported once its size and time of writing have stayed the same for one whole interval, which turns
//! a long copy into a single observation. The first listing is only a baseline: files that were already on the
//! medium when it was connected are not «written now».
//!
//! Limits (entries, depth) bound the work on very large media; [`VolumeScanner::truncated`] tells the caller
//! that part of the volume was not looked at.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use dlp_core::intercept::{FileChange, VolumeWatch};
use serde_json::Value;

use crate::rules;

/// How many files of one volume are followed.
pub const MAX_ENTRIES: usize = 20_000;
/// How deep below the root of the volume folders are listed.
pub const MAX_DEPTH: usize = 8;

/// The pause between two listings is chosen at installation, in seconds.
pub const INTERVAL_SWITCH: &str = "DLP_REMOVABLE_SCAN_SECONDS";

/// How long to wait between two listings of the removable volumes: a second while a rule blocks files on
/// removable media — a file is acted upon once it has stayed unchanged for one interval — otherwise
/// `DLP_REMOVABLE_SCAN_SECONDS` (2 … 60), 5 when nothing was chosen.
pub fn interval(policies: &[Value]) -> Duration {
    if policies.iter().any(crate::block::blocks) {
        return Duration::from_secs(1);
    }
    let chosen = std::env::var(INTERVAL_SWITCH).ok().and_then(|seconds| seconds.trim().parse::<i64>().ok());
    Duration::from_secs(chosen.map_or(5, |seconds| seconds.clamp(2, 60) as u64))
}

/// What tells one state of a file from the next: its size and the time it was written.
type Signature = (u64, Option<SystemTime>);

#[cfg(windows)]
fn skipped(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    // Links lead off the volume; the folders of the system («System Volume Information») are not the person's.
    metadata.file_attributes() & (FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn skipped(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

pub struct VolumeScanner {
    root: String,
    max_entries: usize,
    max_depth: usize,
    truncated: bool,
    /// The last listing, by the path without regard to case; `None` until the baseline is taken.
    snapshot: Option<HashMap<String, Signature>>,
    /// Files seen changing, with the state they were last seen in and what happened to them first.
    unsettled: HashMap<String, (Signature, &'static str)>,
}

impl VolumeScanner {
    pub fn new(root: &str) -> VolumeScanner {
        VolumeScanner::bounded(root, MAX_ENTRIES, MAX_DEPTH)
    }

    pub fn bounded(root: &str, max_entries: usize, max_depth: usize) -> VolumeScanner {
        VolumeScanner { root: root.to_string(), max_entries, max_depth, truncated: false, snapshot: None, unsettled: HashMap::new() }
    }

    pub fn root(&self) -> &str {
        &self.root
    }

    /// True when the last listing did not reach every file of the volume.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// The files of the volume now, in the order they were met, and whether the limits cut the listing short.
    /// `None` when the root itself cannot be listed.
    fn listing(&self) -> Option<(Vec<(PathBuf, Signature)>, bool)> {
        let mut current = Vec::new();
        let mut truncated = false;
        let mut pending = VecDeque::from([(PathBuf::from(&self.root), 0usize)]);
        while current.len() < self.max_entries {
            let Some((directory, depth)) = pending.pop_front() else { break };
            let entries = match fs::read_dir(&directory) {
                Ok(entries) => entries,
                Err(_) if depth == 0 => return None,
                // A folder removed meanwhile or closed to the agent: the rest of the volume is still looked at.
                Err(_) => continue,
            };
            for entry in entries {
                // An entry that cannot be read ends the listing of its folder, not of the volume.
                let Ok(entry) = entry else { break };
                let Ok(metadata) = entry.metadata() else { continue };
                if skipped(&metadata) {
                    continue;
                }
                if current.len() >= self.max_entries {
                    truncated = true;
                    break;
                }
                if metadata.is_dir() {
                    if depth < self.max_depth {
                        pending.push_back((entry.path(), depth + 1));
                    } else {
                        truncated = true;
                    }
                } else {
                    current.push((entry.path(), (metadata.len(), metadata.modified().ok())));
                }
            }
        }
        Some((current, truncated || !pending.is_empty()))
    }

    /// Compares the volume with the last listing and returns the files whose writing has ended since.
    pub fn scan(&mut self) -> Vec<FileChange> {
        let mut changes = Vec::new();
        // An unplugged or unreadable volume must not look like «everything was deleted and created again»: the
        // previous picture is kept.
        if !Path::new(&self.root).is_dir() {
            return changes;
        }
        let Some((current, truncated)) = self.listing() else { return changes };
        let partial = truncated || self.truncated;
        self.truncated = truncated;
        let keyed: Vec<(String, PathBuf, Signature)> =
            current.into_iter().map(|(path, signature)| (rules::lower(&path.to_string_lossy()), path, signature)).collect();
        if let Some(snapshot) = &self.snapshot {
            for (key, path, signature) in &keyed {
                let before = snapshot.get(key);
                // With a partial listing a file can simply have moved into view; only changes of known files count.
                if before.is_none() && partial {
                    continue;
                }
                if before != Some(signature) {
                    // Still being written: remember it and wait for the content to settle.
                    let operation = match self.unsettled.get(key) {
                        Some((_, earlier)) => earlier,
                        None if before.is_some() => "modified",
                        None => "created",
                    };
                    self.unsettled.insert(key.clone(), (*signature, operation));
                } else if self.unsettled.get(key).is_some_and(|(settled, _)| settled == signature) {
                    if let Some((_, operation)) = self.unsettled.remove(key) {
                        changes.push(FileChange { path: path.clone(), operation: operation.to_string(), size: signature.0 });
                    }
                }
            }
        }
        let snapshot: HashMap<String, Signature> = keyed.into_iter().map(|(key, _, signature)| (key, signature)).collect();
        // A file that was removed before its writing ended is not a file written to the medium.
        self.unsettled.retain(|key, _| snapshot.contains_key(key));
        self.snapshot = Some(snapshot);
        changes
    }
}

impl VolumeWatch for VolumeScanner {
    fn root(&self) -> &str {
        VolumeScanner::root(self)
    }

    fn changes(&mut self) -> Vec<FileChange> {
        self.scan()
    }

    fn truncated(&self) -> bool {
        VolumeScanner::truncated(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder that stands in for a removable volume; removed when the test ends.
    struct Stick(PathBuf);

    impl Stick {
        fn new() -> Stick {
            let folder = std::env::temp_dir().join(format!("dlp-media-stick-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(folder.join("docs")).unwrap();
            Stick(folder)
        }

        fn root(&self) -> String {
            format!("{}{}", self.0.display(), std::path::MAIN_SEPARATOR)
        }

        fn write(&self, name: &str, content: &str) -> PathBuf {
            let file = self.0.join(name);
            fs::write(&file, content).unwrap();
            file
        }
    }

    impl Drop for Stick {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_baseline_is_silent_and_a_copy_is_reported_once_after_it_settles() {
        let stick = Stick::new();
        stick.write("already-there.txt", "old");
        let mut scanner = VolumeScanner::new(&stick.root());
        assert!(scanner.scan().is_empty(), "the baseline reported files that were already there");
        let copied = stick.write("docs/copied.txt", "part");
        assert!(scanner.scan().is_empty(), "a file that has just appeared was reported");
        stick.write("docs/copied.txt", "part and the rest");
        assert!(scanner.scan().is_empty(), "a file still being written was reported");
        let settled = scanner.scan();
        assert_eq!(settled, vec![FileChange { path: copied, operation: "created".into(), size: 17 }]);
        assert!(scanner.scan().is_empty(), "an unchanged file was reported again");
        assert!(!scanner.truncated());
    }

    #[test]
    fn a_change_of_a_file_that_was_there_is_a_modification() {
        let stick = Stick::new();
        let old = stick.write("already-there.txt", "old");
        let mut scanner = VolumeScanner::new(&stick.root());
        scanner.scan();
        fs::write(&old, "old plus").unwrap();
        assert!(scanner.scan().is_empty());
        let edited = scanner.scan();
        assert_eq!(edited, vec![FileChange { path: old, operation: "modified".into(), size: 8 }]);
    }

    #[test]
    fn a_file_removed_before_it_settled_is_never_reported() {
        let stick = Stick::new();
        let mut scanner = VolumeScanner::new(&stick.root());
        scanner.scan();
        let brief = stick.write("brief.tmp", "x");
        scanner.scan();
        fs::remove_file(&brief).unwrap();
        assert!(scanner.scan().is_empty());
        // The same name written again later is a new file, reported once it settles.
        stick.write("brief.tmp", "again");
        assert!(scanner.scan().is_empty());
        assert_eq!(scanner.scan().len(), 1);
    }

    #[test]
    fn a_listing_cut_short_says_so_and_never_invents_a_created_file() {
        let stick = Stick::new();
        stick.write("already-there.txt", "old");
        stick.write("docs/second.txt", "old too");
        let mut limited = VolumeScanner::bounded(&stick.root(), 1, MAX_DEPTH);
        limited.scan();
        assert!(limited.truncated());
        stick.write("beyond-limit.txt", "x");
        limited.scan();
        assert!(limited.truncated());
        assert!(limited.scan().iter().all(|change| change.operation != "created"));

        // Folders deeper than the limit are not followed, and that too is told.
        fs::create_dir_all(stick.0.join("a/b")).unwrap();
        stick.write("a/b/deep.txt", "x");
        let mut shallow = VolumeScanner::bounded(&stick.root(), MAX_ENTRIES, 1);
        shallow.scan();
        assert!(shallow.truncated());
    }

    #[test]
    fn an_unplugged_volume_produces_no_events_and_keeps_the_previous_picture() {
        let stick = Stick::new();
        let kept = stick.write("kept.txt", "old");
        let mut scanner = VolumeScanner::new(&stick.root());
        scanner.scan();
        let elsewhere = stick.0.with_extension("unplugged");
        fs::rename(&stick.0, &elsewhere).unwrap();
        assert!(scanner.scan().is_empty());
        fs::rename(&elsewhere, &stick.0).unwrap();
        // Plugged in again: what was there before is not «created», what changed meanwhile is «modified».
        fs::write(&kept, "changed while away").unwrap();
        assert!(scanner.scan().is_empty());
        let after = scanner.scan();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].operation, "modified");
    }

    #[test]
    fn the_scanner_is_a_watch_of_the_interception_interface() {
        let stick = Stick::new();
        let mut watch: Box<dyn VolumeWatch> = Box::new(VolumeScanner::new(&stick.root()));
        assert_eq!(watch.root(), stick.root());
        assert!(watch.changes().is_empty());
        stick.write("new.txt", "written");
        assert!(watch.changes().is_empty());
        let written = watch.changes();
        assert_eq!(written.len(), 1);
        assert_eq!((written[0].operation.as_str(), written[0].size), ("created", 7));
        assert!(!watch.truncated());
    }
}
