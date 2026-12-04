//! Mass export (owner, 30.11.2026: «ещё должна быть массовая выгрузка. И кто сделал его. Данные не должны уйти»; of
//! the kinds of it the owner chose «много файлов за короткое время»). The agent counts the files the person at the
//! computer sends by one channel — written to a removable medium («usb»), put into a folder of cloud storage
//! («cloud»), sent to a site from the browser («web») — and as many of them as the officer set within the minutes set
//! are a mass export. In the mode «block» the channel is closed for the person from then on, for as long again as the
//! minutes set after the last try: the channels take what was written back into quarantine and the browser refuses.
//! In the mode «alert» the export is only told. Either way the event «bulk.export» names the channel, the files and
//! where they went, and the server opens an incident of the person.
//!
//! The rule travels with the policies («bulk_export») and is kept under the protection of the computer (`bulk.bin`), so
//! a computer away from the server counts as well. One file is counted once however often it is written within the
//! minutes: saving a document again is not a new file.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{clock, fsx, texts};

/// The file that keeps the rule beside the policies.
pub const FILE: &str = "bulk.bin";
/// The name of the rule in events, in the quarantine and in what the person is told.
pub const NAME: &str = "Массовая выгрузка";
/// The event about one mass export.
pub const EVENT: &str = "bulk.export";
/// The event about a file of the burst taken back after it had been written.
pub const TAKEN_EVENT: &str = "file.bulk_taken";
/// What stopped the export, as the events name it.
pub const MECHANISM: &str = "agent.bulk";
/// How many names of files the event of an export carries.
const NAMES_TOLD: usize = 100;

/// The rule as the officer set it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Limit {
    pub enabled: bool,
    /// As many files as this within `minutes` are a mass export.
    pub files: u32,
    pub minutes: u32,
    /// «block» or «alert».
    pub action: String,
    /// «usb», «cloud», «web».
    pub channels: Vec<String>,
}

impl Default for Limit {
    /// Off until a server names the rule: an agent of a server that knows nothing of it counts nothing.
    fn default() -> Limit {
        Limit { enabled: false, files: 20, minutes: 10, action: "block".into(), channels: Vec::new() }
    }
}

impl Limit {
    /// The rule out of the answer of the server about the policies; off when the answer names none.
    pub fn from_answer(answer: &Value) -> Limit {
        answer.get("bulk_export").and_then(|value| serde_json::from_value(value.clone()).ok()).unwrap_or_default()
    }

    /// Whether files of a channel are counted.
    pub fn watches(&self, channel: &str) -> bool {
        self.enabled && self.files >= 2 && self.minutes >= 1 && self.channels.iter().any(|watched| watched == channel)
    }

    /// Whether an export on a channel is stopped.
    pub fn blocks(&self, channel: &str) -> bool {
        self.watches(channel) && self.action == "block"
    }

    fn span(&self) -> Duration {
        Duration::from_secs(u64::from(self.minutes) * 60)
    }
}

/// A file sent by a channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    /// Where it is: the path on the medium or in the cloud folder; for the browser its name and the site.
    pub path: String,
    pub name: String,
    pub size: u64,
    /// When, as events tell moments.
    pub at: String,
    /// The original destination of a local write, kept with the file if the burst spans several destinations.
    pub destination: Option<Destination>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    Usb { identity: String },
    Cloud { root: PathBuf, provider: String },
}

impl Sent {
    pub fn new(path: &str, size: u64) -> Sent {
        let name = Path::new(path).file_name().map_or_else(|| path.to_string(), |name| name.to_string_lossy().into_owned());
        Sent { path: path.to_string(), name, size, at: clock::now_iso(), destination: None }
    }

    pub fn at_destination(mut self, destination: Destination) -> Self {
        self.destination = Some(destination);
        self
    }
}

/// A mass export found: the files of the burst, the last one included.
#[derive(Clone, Debug)]
pub struct Burst {
    pub channel: String,
    pub limit: Limit,
    pub sent: Vec<Sent>,
}

impl Burst {
    pub fn blocks(&self) -> bool {
        self.limit.action == "block"
    }

    /// The details of the event «bulk.export»: the channel, the files, where they went (`place`: a medium, a client of
    /// cloud storage, a site), how many of them were taken back (`taken`), and whether the export was stopped.
    pub fn details(&self, place: &str, taken: usize) -> Value {
        let size: u64 = self.sent.iter().map(|sent| sent.size).sum();
        let names: Vec<&str> = self.sent.iter().take(NAMES_TOLD).map(|sent| sent.name.as_str()).collect();
        // A browser can refuse the current file only. Its own web.upload event describes that refusal.
        let status = if !self.blocks() || self.channel == "web" { "audit" } else if taken == self.sent.len() { "blocked" } else { "failed" };
        json!({
            "channel": self.channel,
            "files": self.sent.len(),
            "limit": self.limit.files,
            "minutes": self.limit.minutes,
            "action": self.limit.action,
            "names": names,
            "size": size,
            "place": place,
            "first_at": self.sent.first().map(|sent| sent.at.as_str()).unwrap_or_default(),
            "last_at": self.sent.last().map(|sent| sent.at.as_str()).unwrap_or_default(),
            "taken_back": taken,
            "enforcement_status": status,
            "enforcement_mechanism": MECHANISM,
        })
    }

    /// What the person is told when the export was stopped.
    pub fn told(&self, taken: usize) -> String {
        let (files, minutes) = (self.sent.len().to_string(), self.limit.minutes.to_string());
        if self.channel == "web" {
            texts::say(
                "Массовая выгрузка через браузер: {0} файлов за {1} мин. Отправка текущего файла отклонена. Обратитесь в службу информационной безопасности.",
                &[&files, &minutes],
            )
        } else {
            texts::say(
                "Массовая выгрузка {2}: {0} файлов за {1} мин. В карантин на этом компьютере помещено файлов: {3}. Обратитесь в службу информационной безопасности.",
                &[&files, &minutes, &where_to(&self.channel), &taken.to_string()],
            )
        }
    }
}

/// Where a channel sends files, in the words of the person.
pub fn where_to(channel: &str) -> String {
    match channel {
        "usb" => texts::say("на съёмный носитель", &[]),
        "cloud" => texts::say("в облачное хранилище", &[]),
        _ => texts::say("через браузер", &[]),
    }
}

/// What the counting says of a file.
#[derive(Debug)]
pub enum Verdict {
    /// Nothing to do.
    Pass,
    /// This file made the burst a mass export.
    Burst(Burst),
    /// The channel is closed after a mass export: the file must not leave.
    Refused(Limit),
}

#[derive(Default)]
struct Window {
    sent: VecDeque<(Instant, Sent)>,
    closed_until: Option<Instant>,
}

/// The rule in force and the files counted, by channel and person.
#[derive(Default)]
pub struct Counting {
    limit: Limit,
    windows: HashMap<String, Window>,
}

impl Counting {
    /// The rule in force.
    pub fn limit(&self) -> &Limit {
        &self.limit
    }

    /// Puts a rule in force; what was counted under another rule is forgotten.
    pub fn set(&mut self, limit: Limit) {
        if self.limit != limit {
            self.windows.clear();
        }
        self.limit = limit;
    }

    /// Counts a file sent by a channel at a moment.
    pub fn count(&mut self, channel: &str, user: &str, sent: Sent, now: Instant) -> Verdict {
        let limit = self.limit.clone();
        if !limit.watches(channel) {
            return Verdict::Pass;
        }
        let span = limit.span();
        let window = self.windows.entry(format!("{channel}|{}", user.to_lowercase())).or_default();
        if let Some(until) = window.closed_until {
            if now < until {
                // Every new try keeps the channel closed for as long again.
                window.closed_until = Some(now + span);
                return Verdict::Refused(limit);
            }
            window.closed_until = None;
        }
        while window.sent.front().is_some_and(|(at, _)| now.duration_since(*at) > span) {
            window.sent.pop_front();
        }
        // A file written again within the minutes is not a new file.
        let key = sent.path.to_lowercase();
        if window.sent.iter().any(|(_, earlier)| earlier.path.to_lowercase() == key && earlier.destination == sent.destination) {
            return Verdict::Pass;
        }
        window.sent.push_back((now, sent));
        if window.sent.len() < limit.files as usize {
            return Verdict::Pass;
        }
        let sent: Vec<Sent> = window.sent.drain(..).map(|(_, sent)| sent).collect();
        if limit.action == "block" {
            window.closed_until = Some(now + span);
        }
        Verdict::Burst(Burst { channel: channel.to_string(), limit, sent })
    }
}

static COUNTING: Mutex<Option<Counting>> = Mutex::new(None);

fn with<R>(work: impl FnOnce(&mut Counting) -> R) -> R {
    let mut guard = COUNTING.lock().unwrap_or_else(|e| e.into_inner());
    work(guard.get_or_insert_with(Counting::default))
}

/// The rule in force in this process.
pub fn current() -> Limit {
    with(|counting| counting.limit.clone())
}

/// Puts a rule in force in this process.
pub fn set(limit: Limit) {
    with(|counting| counting.set(limit));
}

/// Counts a file a person sends by a channel now.
pub fn count(channel: &str, user: &str, sent: Sent) -> Verdict {
    with(|counting| counting.count(channel, user, sent, Instant::now()))
}

/// Puts the rule of the answer of the server in force and keeps it. An answer of a server that knows nothing of mass
/// export leaves the rule as it was.
pub fn apply(answer: &Value, root: &Path) -> io::Result<Limit> {
    if answer.get("bulk_export").is_none() {
        return Ok(current());
    }
    let limit = Limit::from_answer(answer);
    set(limit.clone());
    let bytes = serde_json::to_vec(&limit).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    fsx::write_protected(&root.join(FILE), &bytes)?;
    Ok(limit)
}

/// The rule kept by the agent, put in force: off when none was kept.
pub fn load(root: &Path) -> Limit {
    let limit: Limit = fsx::read_protected(&root.join(FILE)).ok().flatten().and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default();
    set(limit.clone());
    limit
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limit(action: &str, channels: &[&str]) -> Limit {
        Limit { enabled: true, files: 3, minutes: 10, action: action.into(), channels: channels.iter().map(|channel| channel.to_string()).collect() }
    }

    fn file(n: usize) -> Sent {
        Sent::new(&format!("E:\\отчёт-{n}.docx"), 1000)
    }

    #[test]
    fn as_many_files_as_set_within_the_minutes_are_a_mass_export_and_close_the_channel() {
        let mut counting = Counting::default();
        counting.set(limit("block", &["usb", "web"]));
        let start = Instant::now();
        assert!(matches!(counting.count("usb", "KAZTBU\\aigerim", file(1), start), Verdict::Pass));
        assert!(matches!(counting.count("usb", "KAZTBU\\aigerim", file(2), start + Duration::from_secs(60)), Verdict::Pass));
        let Verdict::Burst(burst) = counting.count("usb", "KAZTBU\\aigerim", file(3), start + Duration::from_secs(120)) else { panic!("no burst") };
        assert_eq!(burst.sent.len(), 3);
        assert!(burst.blocks());
        let details = burst.details("SN123 Kingston", 2);
        assert_eq!((details["files"].as_u64(), details["taken_back"].as_u64()), (Some(3), Some(2)));
        assert_eq!(details["enforcement_status"], "failed");
        assert_eq!(burst.details("SN123 Kingston", 3)["enforcement_status"], "blocked");
        assert_eq!(details["names"][0], "отчёт-1.docx");
        // Closed: every further try is refused and keeps it closed.
        assert!(matches!(counting.count("usb", "KAZTBU\\aigerim", file(4), start + Duration::from_secs(300)), Verdict::Refused(_)));
        assert!(matches!(counting.count("usb", "kaztbu\\AIGERIM", file(5), start + Duration::from_secs(300 + 590)), Verdict::Refused(_)));
        // Open again once the minutes passed without a try; counting begins anew.
        assert!(matches!(counting.count("usb", "KAZTBU\\aigerim", file(6), start + Duration::from_secs(300 + 590 + 601)), Verdict::Pass));
        // Another channel and another person are counted apart.
        assert!(matches!(counting.count("web", "KAZTBU\\aigerim", file(7), start + Duration::from_secs(400)), Verdict::Pass));
        assert!(matches!(counting.count("usb", "KAZTBU\\daniyar", file(8), start + Duration::from_secs(400)), Verdict::Pass));
    }

    #[test]
    fn files_further_apart_than_the_minutes_and_a_file_saved_again_are_not_a_burst() {
        let mut counting = Counting::default();
        counting.set(limit("block", &["usb"]));
        let start = Instant::now();
        for n in 0..10u64 {
            let verdict = counting.count("usb", "u", file(n as usize), start + Duration::from_secs(n * 400));
            assert!(matches!(verdict, Verdict::Pass), "file {n}");
        }
        // The same file written five times within a minute is one file.
        for n in 0..5u64 {
            assert!(matches!(counting.count("usb", "u", file(99), start + Duration::from_secs(5000 + n)), Verdict::Pass));
        }
    }

    #[test]
    fn an_alert_only_tells_and_a_channel_not_chosen_or_a_rule_switched_off_counts_nothing() {
        let mut counting = Counting::default();
        counting.set(limit("alert", &["usb"]));
        let now = Instant::now();
        counting.count("usb", "u", file(1), now);
        counting.count("usb", "u", file(2), now);
        let Verdict::Burst(burst) = counting.count("usb", "u", file(3), now) else { panic!("no burst") };
        assert!(!burst.blocks());
        assert_eq!(burst.details("", 0)["enforcement_status"], "audit");
        // Not closed: the next files are counted again.
        assert!(matches!(counting.count("usb", "u", file(4), now), Verdict::Pass));
        for n in 0..5 {
            assert!(matches!(counting.count("cloud", "u", file(n), now), Verdict::Pass));
        }
        let mut off = limit("block", &["usb"]);
        off.enabled = false;
        counting.set(off);
        for n in 0..5 {
            assert!(matches!(counting.count("usb", "u", file(n + 10), now), Verdict::Pass));
        }
    }

    #[test]
    fn the_rule_comes_with_the_policies_and_an_answer_without_it_changes_nothing() {
        let answer = json!({"bulk_export": {"enabled": true, "files": 25, "minutes": 5, "action": "block", "channels": ["usb", "web"]}});
        let limit = Limit::from_answer(&answer);
        assert!(limit.blocks("usb") && limit.blocks("web") && !limit.watches("cloud"));
        assert_eq!((limit.files, limit.minutes), (25, 5));
        assert!(!Limit::from_answer(&json!({})).watches("usb"));
        let folder = std::env::temp_dir().join(format!("dlp-bulk-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        let _ = apply(&answer, &folder).unwrap();
        assert_eq!(apply(&json!({"policies": []}), &folder).unwrap(), limit);
        assert_eq!(load(&folder), limit);
        set(Limit::default());
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
