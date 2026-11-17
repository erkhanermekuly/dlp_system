//! Collapses bursts of file notifications. One save raises several «modified» notifications; the agent reports
//! the burst once and inspects the settled content once. Times are milliseconds that only grow
//! (`dlp_core::clock::ticks`), supplied by the caller, which keeps the decisions testable.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use crate::rules;

/// The time within which notifications about one file are one burst.
pub const WINDOW_MILLISECONDS: u64 = 2000;

#[derive(Default)]
struct State {
    /// When each path was last heard of.
    last: HashMap<String, u64>,
    /// Paths whose inspection is queued or running.
    pending: HashSet<String>,
}

pub struct ChangeDebouncer {
    state: Mutex<State>,
    window: u64,
}

impl Default for ChangeDebouncer {
    fn default() -> Self {
        ChangeDebouncer::new(WINDOW_MILLISECONDS)
    }
}

/// Paths of Windows name one file whatever the case of their letters.
fn key(path: &str) -> String {
    rules::lower(path)
}

impl ChangeDebouncer {
    pub fn new(window_milliseconds: u64) -> ChangeDebouncer {
        ChangeDebouncer { state: Mutex::new(State::default()), window: window_milliseconds }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// False for a «file.modified» notification that continues a burst on the same path.
    pub fn should_report(&self, event_type: &str, path: &str, now: u64) -> bool {
        let previous = self.state().last.insert(key(path), now);
        event_type != "file.modified" || previous.is_none_or(|previous| now.saturating_sub(previous) >= self.window)
    }

    /// True when no inspection of this path is queued yet.
    pub fn try_begin_inspection(&self, path: &str) -> bool {
        self.state().pending.insert(key(path))
    }

    pub fn end_inspection(&self, path: &str) {
        self.state().pending.remove(&key(path));
    }

    /// Milliseconds since the last notification for the path; `u64::MAX` when the path is unknown, so «quiet for
    /// less than…» is never true of a file nobody reported.
    pub fn quiet_for(&self, path: &str, now: u64) -> u64 {
        self.state().last.get(&key(path)).map_or(u64::MAX, |seen| now.saturating_sub(*seen))
    }

    /// Drops what is remembered of paths that have been quiet for longer than the given age, except those whose
    /// inspection is still waiting.
    pub fn forget(&self, older_than_milliseconds: u64, now: u64) {
        let mut state = self.state();
        let State { last, pending } = &mut *state;
        last.retain(|path, seen| now.saturating_sub(*seen) <= older_than_milliseconds || pending.contains(path));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_burst_of_changes_is_reported_once() {
        let debounce = ChangeDebouncer::new(2000);
        assert!(debounce.should_report("file.created", "f", 1000));
        assert!(!debounce.should_report("file.modified", "f", 1100));
        // Each notification of the burst moves its end: 1800 ms after the last one is still the same burst.
        assert!(!debounce.should_report("file.modified", "f", 2900));
        assert!(debounce.should_report("file.modified", "f", 5000));
        // What is not a modification is always reported, and a file never heard of is not in a burst.
        assert!(debounce.should_report("file.deleted", "f", 5001));
        assert!(debounce.should_report("file.modified", "other", 5002));
    }

    #[test]
    fn one_inspection_is_queued_per_file_whatever_the_case_of_its_path() {
        let debounce = ChangeDebouncer::default();
        debounce.should_report("file.created", "f", 5000);
        assert!(debounce.try_begin_inspection("f"));
        assert!(!debounce.try_begin_inspection("F"));
        assert_eq!(debounce.quiet_for("f", 5400), 400);
        assert_eq!(debounce.quiet_for("F", 5400), 400);
        debounce.end_inspection("f");
        assert!(debounce.try_begin_inspection("f"));
    }

    #[test]
    fn quiet_files_are_forgotten_but_not_while_their_inspection_waits() {
        let debounce = ChangeDebouncer::default();
        debounce.should_report("file.created", "quiet", 5000);
        debounce.should_report("file.created", "waiting", 5000);
        debounce.should_report("file.created", "recent", 90_000);
        assert!(debounce.try_begin_inspection("waiting"));
        debounce.forget(60_000, 100_000);
        assert_eq!(debounce.quiet_for("quiet", 100_000), u64::MAX);
        assert_eq!(debounce.quiet_for("waiting", 100_000), 95_000);
        assert_eq!(debounce.quiet_for("recent", 100_000), 10_000);
        debounce.end_inspection("waiting");
        debounce.forget(60_000, 100_000);
        assert_eq!(debounce.quiet_for("waiting", 100_000), u64::MAX);
    }
}
