//! WB-01: compare the processes Windows is running with the extension greetings the gate received.
//! Each browser family has its own grace period and its own missing/restored transition.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use dlp_core::clock;
use dlp_gate::ExtensionContact;
use dlp_protect::programs::Process;
use serde_json::{json, Value};

pub const BROWSERS: &[&str] = &["chrome.exe", "msedge.exe", "brave.exe", "opera.exe", "vivaldi.exe", "browser.exe"];
const GRACE: Duration = Duration::from_secs(4 * 60);

#[derive(Debug, PartialEq)]
pub enum Change {
    Missing(Value),
    Back(Value),
}

#[derive(Default)]
struct State {
    since: Option<Instant>,
    reported: bool,
}

#[derive(Default)]
pub struct ExtensionWatch {
    states: BTreeMap<&'static str, State>,
}

#[derive(Default, Debug)]
pub struct Snapshot {
    pub browsers: Vec<Value>,
    pub changes: Vec<Change>,
}

impl Snapshot {
    pub fn all_active(&self) -> bool {
        !self.browsers.is_empty() && self.browsers.iter().all(|row| row["status"] == "active")
    }
}

// A PID can be reused. A hello from before this instance's Windows FILETIME cannot cover it.
fn matches(process: &Process, contact: &ExtensionContact) -> bool {
    const UNIX_EPOCH_TICKS: i128 = 116_444_736_000_000_000;
    contact.pid == Some(process.pid)
        && process.started != 0
        && i128::from(process.started) <= UNIX_EPOCH_TICKS + contact.at.unix_timestamp_nanos() / 100
}

impl ExtensionWatch {
    pub fn look(&mut self, now: Instant, programs: &[Process], contacts: &[ExtensionContact], expected: bool) -> Snapshot {
        let mut result = Snapshot::default();
        let unassigned = contacts.iter().any(|contact| contact.pid.is_none() && contact.active(now));
        for &browser in BROWSERS {
            let state = self.states.entry(browser).or_default();
            let running = programs.iter().filter(|process| process.program.eq_ignore_ascii_case(browser));
            if !expected {
                *state = State::default();
            }
            if running.clone().next().is_none() {
                // Closing the browser restarts the grace, but is not evidence of a recovery.
                state.since = None;
                continue;
            }
            let latest = contacts.iter().filter(|contact| running.clone().any(|process| matches(process, contact))).max_by_key(|contact| contact.seen);
            let mut report = json!({"browser": browser});
            if let Some(last) = latest {
                report["last_seen_at"] = json!(clock::iso(last.at));
                if let Some(version) = &last.version {
                    report["version"] = json!(version);
                }
            }
            let status = if let Some(fresh) = latest.filter(|hello| hello.active(now)) {
                state.since = Some(fresh.seen);
                if state.reported {
                    result.changes.push(Change::Back(report.clone()));
                    state.reported = false;
                }
                "active"
            } else if !expected || unassigned || contacts.iter().any(|hello| {
                hello.active(now) && running.clone().any(|process| hello.pid == Some(process.pid) && process.started == 0)
            }) {
                // An unidentifiable hello must not confirm a browser or trigger a false tamper alarm.
                state.since = None;
                "unknown"
            } else {
                let silence = now.saturating_duration_since(*state.since.get_or_insert(now));
                if silence < GRACE {
                    "waiting"
                } else {
                    if !state.reported {
                        let mut details = report.clone();
                        details["silent_seconds"] = json!(silence.as_secs());
                        details["reason"] = json!("browser_without_extension");
                        result.changes.push(Change::Missing(details));
                        state.reported = true;
                    }
                    "missing"
                }
            };
            report["status"] = json!(status);
            result.browsers.push(report);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: u32, name: &str) -> Process {
        Process { pid, program: name.to_string(), started: 1, ..Default::default() }
    }

    fn hello(pid: u32, seen: Instant) -> ExtensionContact {
        ExtensionContact { pid: Some(pid), seen, at: clock::now(), version: Some("0.5.8".to_string()) }
    }

    #[test]
    fn each_supported_browser_needs_its_own_live_process_after_a_restart() {
        let mut watch = ExtensionWatch::default();
        let now = Instant::now();
        let mut programs: Vec<_> = BROWSERS.iter().enumerate().map(|(i, name)| process(10 + i as u32, name)).collect();
        let mut contacts: Vec<_> = programs.iter().map(|p| hello(p.pid, now)).collect();
        let initial = watch.look(now, &programs, &contacts, true);
        assert_eq!(initial.browsers.len(), 6);
        assert!(initial.all_active());
        for (index, &browser) in BROWSERS.iter().enumerate() {
            // A new instance under another profile does not inherit the previous process's hello.
            programs[index].pid += 100;
            let restarted = watch.look(now, &programs, &contacts, true);
            assert_eq!(restarted.browsers[index], json!({"browser": browser, "status": "waiting"}));
            assert_eq!(restarted.browsers.iter().filter(|row| row["status"] == "active").count(), 5);
            contacts.push(hello(programs[index].pid, now));
            assert!(watch.look(now, &programs, &contacts, true).all_active());
        }
    }

    #[test]
    fn a_second_browser_cannot_hide_a_missing_extension_or_restore_it() {
        let now = Instant::now();
        let mut watch = ExtensionWatch::default();
        let programs = [process(1, "MSEDGE.EXE"), process(4, "chrome.exe"), process(3, "msedge.exe"), process(7, "notepad.exe")];
        let chrome = hello(4, now);
        let first = watch.look(now, &programs, std::slice::from_ref(&chrome), true);
        assert_eq!(first.browsers.len(), 2);
        assert_eq!(first.browsers[0], json!({"browser":"chrome.exe","status":"active","version":"0.5.8","last_seen_at":clock::iso(chrome.at)}));
        assert_eq!(first.browsers[1], json!({"browser":"msedge.exe","status":"waiting"}));
        assert!(!first.all_active());
        assert!(first.changes.is_empty());
        let second = watch.look(now + GRACE, &programs, &[chrome], true);
        assert_eq!(second.browsers[1]["status"], "missing");
        assert_eq!(second.changes, vec![Change::Missing(json!({"browser":"msedge.exe","silent_seconds":240,"reason":"browser_without_extension"}))]);
        let later = now + GRACE * 2;
        assert!(watch.look(later, &programs, &[hello(4, later)], true).changes.is_empty());
        let mut legacy = hello(3, later);
        legacy.version = None;
        let contacts = [hello(4, later), legacy];
        let restored = watch.look(later, &programs, &contacts, true);
        assert!(restored.all_active());
        assert_eq!(restored.changes, vec![Change::Back(json!({"browser":"msedge.exe","last_seen_at":clock::iso(contacts[1].at)}))]);
        assert!(watch.look(later, &programs, &contacts, true).changes.is_empty());
    }

    #[test]
    fn each_browsers_clock_starts_when_it_runs_and_an_expired_hello_stops_counting() {
        let now = Instant::now();
        let mut watch = ExtensionWatch::default();
        let programs = [process(1, "opera.exe"), process(2, "brave.exe")];
        let contacts = [hello(1, now)];
        assert!(watch.look(now, &programs[..1], &contacts, true).all_active());
        let later = now + Duration::from_secs(301);
        let expired = watch.look(later, &programs, &contacts, true);
        assert_eq!(expired.browsers[0]["status"], "waiting");
        assert_eq!(expired.browsers[1]["status"], "missing");
        assert_eq!(expired.changes.len(), 1);
        let both = watch.look(later + GRACE, &programs, &[], true);
        assert!(both.browsers.iter().all(|row| row["status"] == "missing"));
        assert_eq!(both.changes.len(), 1);
        assert!(watch.look(later + GRACE, &[], &[], true).browsers.is_empty());
        let restarted = watch.look(later + GRACE * 2, &programs, &[], true);
        assert!(restarted.browsers.iter().all(|row| row["status"] == "waiting"));
        assert!(restarted.changes.is_empty());
    }

    #[test]
    fn no_policy_or_missing_pid_is_not_a_tamper_alarm_and_recycled_pid_is_not_coverage() {
        let now = Instant::now();
        let mut watch = ExtensionWatch::default();
        let mut programs = [process(1, "vivaldi.exe"), process(2, "browser.exe")];
        assert!(watch.look(now, &programs, &[], false).changes.is_empty());
        let mut contact = hello(1, now);
        programs[0].started = u64::MAX;
        assert_eq!(watch.look(now, &programs, &[contact.clone()], true).browsers[0]["status"], "waiting");
        contact.pid = None;
        let unknown = watch.look(now + GRACE, &programs, &[contact], true);
        assert!(unknown.changes.is_empty());
        assert!(unknown.browsers.iter().all(|row| row["status"] == "unknown"));
        assert!(watch.look(now + GRACE * 2, &programs, &[], false).changes.is_empty());
        let empty = watch.look(now + GRACE * 3, &[], &[], true);
        assert!(!empty.all_active());
        assert!(empty.changes.is_empty());
    }
}
