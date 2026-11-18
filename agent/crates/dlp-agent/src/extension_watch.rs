//! The browser extension is part of the protection (ТЗ 2.1, WB-01): it checks what a person sends to sites. While a
//! browser runs on this computer and the policies watch the browser, its extension greets the agent every minute.
//! A browser that runs for minutes without it means the extension was switched off, removed or never put in: that is
//! told to the server as an attempt to get round the protection — «agent.tamper.browser_extension», of high
//! severity, sent before other events, opening an incident. When the extension greets the agent again, that is told
//! too. Chromium browsers only: they are the ones the extension is made for.

use std::time::{Duration, Instant};

use serde_json::{json, Value};

/// The programs of the browsers the extension is made for (Chromium).
pub const BROWSERS: &[&str] = &["chrome.exe", "msedge.exe", "brave.exe", "opera.exe", "vivaldi.exe", "browser.exe"];

/// How long a browser may run without its extension: the extension greets the agent every minute.
pub const GRACE: Duration = Duration::from_secs(4 * 60);

/// What happened to the extension between two looks.
#[derive(Debug, PartialEq)]
pub enum Change {
    Missing(Value),
    Back(Value),
}

/// The watch over the extension, looked at with every heartbeat.
#[derive(Default)]
pub struct ExtensionWatch {
    browser_since: Option<Instant>,
    reported: bool,
}

impl ExtensionWatch {
    /// `browser`: the program of a running browser, if any; `present`: the extension greeted the agent lately;
    /// `expected`: a published policy watches the browser on this computer.
    pub fn look(&mut self, now: Instant, browser: Option<&str>, present: bool, expected: bool) -> Option<Change> {
        if present {
            self.browser_since = None;
            if self.reported {
                self.reported = false;
                return Some(Change::Back(json!({"browser": browser.unwrap_or("")})));
            }
            return None;
        }
        let (Some(browser), true) = (browser, expected) else {
            self.browser_since = None;
            return None;
        };
        let since = *self.browser_since.get_or_insert(now);
        if !self.reported && now.duration_since(since) >= GRACE {
            self.reported = true;
            return Some(Change::Missing(json!({
                "browser": browser,
                "silent_seconds": now.duration_since(since).as_secs(),
                "reason": "browser_without_extension",
            })));
        }
        None
    }
}

/// The browser among the running programs, if one runs.
pub fn running_browser(programs: &[String]) -> Option<String> {
    programs.iter().find(|program| BROWSERS.iter().any(|browser| program.eq_ignore_ascii_case(browser))).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_browser_without_its_extension_is_told_once_and_its_return_too() {
        let start = Instant::now();
        let mut watch = ExtensionWatch::default();
        assert_eq!(watch.look(start, Some("chrome.exe"), false, true), None);
        assert_eq!(watch.look(start + Duration::from_secs(200), Some("chrome.exe"), false, true), None, "within the grace");
        let Some(Change::Missing(details)) = watch.look(start + GRACE, Some("chrome.exe"), false, true) else { panic!("not told") };
        assert_eq!(details["browser"], json!("chrome.exe"));
        assert_eq!(watch.look(start + GRACE * 3, Some("chrome.exe"), false, true), None, "told once");
        assert!(matches!(watch.look(start + GRACE * 4, Some("chrome.exe"), true, true), Some(Change::Back(_))));
        assert_eq!(watch.look(start + GRACE * 5, Some("chrome.exe"), true, true), None);
    }

    #[test]
    fn nothing_is_told_without_a_browser_or_without_a_policy_for_it() {
        let start = Instant::now();
        let mut watch = ExtensionWatch::default();
        assert_eq!(watch.look(start + GRACE * 2, None, false, true), None);
        assert_eq!(watch.look(start, Some("msedge.exe"), false, false), None);
        assert_eq!(watch.look(start + GRACE * 2, Some("msedge.exe"), false, false), None);
        // The browser was closed in between: the time starts again.
        assert_eq!(watch.look(start, Some("msedge.exe"), false, true), None);
        assert_eq!(watch.look(start + Duration::from_secs(60), None, false, true), None);
        assert_eq!(watch.look(start + GRACE, Some("msedge.exe"), false, true), None);
    }

    #[test]
    fn the_browsers_are_known_by_their_programs() {
        let programs = vec!["explorer.exe".to_string(), "MSEDGE.EXE".to_string()];
        assert_eq!(running_browser(&programs).as_deref(), Some("MSEDGE.EXE"));
        assert_eq!(running_browser(&["notepad.exe".to_string()]), None);
    }
}
