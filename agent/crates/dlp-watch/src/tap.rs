//! What the channels of the agent hand to special control (WT-03, WT-04): an extra frame at the moment the agent
//! itself sees a policy match or a removable medium, a copy of every file that leaves by a controlled channel
//! while the person of the session is under an order, and the address of every page that person opens.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::{Arc, Mutex};

use ring::digest;
use serde_json::json;

use dlp_core::{clock, Emit};

use crate::orders::{matching, ActivePage, WatchState};
use crate::sessions::SessionState;
use crate::spool::{clip, ActivityItem, RecordingRef, ShadowInfo, WatchSpool};

/// The same page opened again within this time is one visit.
const SAME_VISIT_MILLISECONDS: u64 = 10_000;

pub struct WatchTap {
    orders: Arc<WatchState>,
    sessions: Arc<SessionState>,
    spool: Arc<WatchSpool>,
    emit: Emit,
    last_visit: Mutex<(String, u64)>,
}

/// The host of an address («https://Portal.kaztbu.edu.kz:8443/a?b» → «portal.kaztbu.edu.kz»); empty when the
/// address has none.
fn host(url: &str) -> String {
    let Some((_, rest)) = url.split_once("://") else { return String::new() };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let server = authority.rsplit('@').next().unwrap_or(authority);
    let name = match server.strip_prefix('[') {
        Some(bracketed) => return bracketed.split(']').next().map(|address| format!("[{}]", address.to_lowercase())).unwrap_or_default(),
        None => server.rsplit_once(':').map_or(server, |(name, port)| if port.bytes().all(|byte| byte.is_ascii_digit()) { name } else { server }),
    };
    name.to_lowercase()
}

impl WatchTap {
    pub fn new(orders: Arc<WatchState>, sessions: Arc<SessionState>, spool: Arc<WatchSpool>, emit: Emit) -> WatchTap {
        WatchTap { orders, sessions, spool, emit, last_visit: Mutex::new((String::new(), 0)) }
    }

    /// Asks the capture helpers for a frame now («policy»: the agent saw a policy match; «media»: a removable
    /// medium), for whichever recording is in force: an order of special control or a server session.
    pub fn frame(&self, trigger: &str) {
        if self.orders.any() || self.sessions.policy().is_some() {
            self.spool.signal(trigger);
        }
    }

    /// The orders the person of the session is under right now.
    fn watching(&self, session_user: &str) -> Vec<String> {
        matching(&self.orders.orders(), session_user, clock::now()).into_iter().map(|order| order.order_id.clone()).collect()
    }

    /// WT-04: keeps a copy of a file that left by a controlled channel («usb»: written to a removable medium;
    /// «web»: sent to a site) for every order the person of the session is under. A file larger than the copy
    /// kept is copied up to that size and marked cut. `truncated`: the channel itself saw only a part of the file.
    pub fn shadow_copy(&self, session_user: &str, path: &Path, channel: &str, filename: &str, destination: &str, truncated: bool) {
        let orders = self.watching(session_user);
        if orders.is_empty() {
            return;
        }
        let copied = || -> io::Result<()> {
            let file = File::open(path)?;
            let size = file.metadata()?.len();
            let mut content = Vec::new();
            file.take(WatchSpool::MAX_SHADOW_BYTES as u64).read_to_end(&mut content)?;
            let sha256: String = digest::digest(&digest::SHA256, &content).as_ref().iter().map(|byte| format!("{byte:02x}")).collect();
            let name = filename.rsplit(['\\', '/']).next().unwrap_or(filename);
            for order in &orders {
                let info = ShadowInfo {
                    id: uuid::Uuid::new_v4().to_string(),
                    at: clock::now_iso(),
                    channel: channel.to_string(),
                    filename: name.to_string(),
                    destination: destination.to_string(),
                    username: session_user.to_string(),
                    sha256: sha256.clone(),
                    size: i64::try_from(size).unwrap_or(i64::MAX),
                    truncated: truncated || size > content.len() as u64,
                };
                self.spool.add_shadow(&RecordingRef::of_order(order), &info, &content)?;
            }
            Ok(())
        };
        if let Err(error) = copied() {
            // The kind of the failure, as the C# agent named it; never the path or the content.
            let reason = match error.kind() {
                io::ErrorKind::NotFound => "FileNotFoundException",
                io::ErrorKind::PermissionDenied => "UnauthorizedAccessException",
                _ => "IOException",
            };
            (self.emit)("watch.shadow_failed", json!({"channel": channel, "reason": reason}), None);
        }
    }

    /// WT-06: the page now in front of a browser, told by the extension when a tab or a window comes to the front.
    /// The capture helpers pause the recording while it is on an excluded site. Kept only while an order is in force.
    pub fn active_page(&self, url: &str, title: &str) {
        if self.orders.any() {
            self.spool.set_active_page(Some(&ActivePage { host: host(url), title: title.to_string() }));
        } else {
            self.spool.set_active_page(None);
        }
    }

    /// WT-04: journals a page the person under special control opened in a browser: its host, and its address
    /// with its title.
    pub fn visit(&self, session_user: &str, url: &str, title: &str) {
        let orders = self.watching(session_user);
        if orders.is_empty() {
            return;
        }
        {
            let mut last = self.last_visit.lock().unwrap_or_else(|e| e.into_inner());
            let now = clock::ticks();
            if last.0 == url && now.saturating_sub(last.1) < SAME_VISIT_MILLISECONDS {
                return;
            }
            *last = (url.to_string(), now);
        }
        let shown = if title.is_empty() { url.to_string() } else { format!("{url} — {title}") };
        let entry = ActivityItem::now("url", &host(url), &clip(&shown));
        for order in &orders {
            // The journal of pages is an addition to the recording: a disk that is full must not stop the browser gate.
            let _ = self.spool.add_activity(&RecordingRef::of_order(order), std::slice::from_ref(&entry));
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::orders::parse_orders;
    use crate::sessions::SessionPolicy;
    use crate::spool::EntryKind;
    use crate::testing::{scratch, FIRST, SECOND};
    use serde_json::Value;

    struct Bench {
        root: std::path::PathBuf,
        orders: Arc<WatchState>,
        sessions: Arc<SessionState>,
        spool: Arc<WatchSpool>,
        events: Arc<Mutex<Vec<(String, Value)>>>,
        tap: WatchTap,
    }

    fn bench(name: &str) -> Bench {
        let root = scratch(name);
        let now = clock::now();
        let orders = Arc::new(WatchState::new(&root, now));
        let sessions = Arc::new(SessionState::new(&root, now));
        let spool = Arc::new(WatchSpool::new(&root).unwrap());
        let events: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
        let seen = events.clone();
        let emit: Emit = Arc::new(move |event_type: &str, details: Value, _: Option<i32>| seen.lock().unwrap().push((event_type.to_string(), details)));
        let tap = WatchTap::new(orders.clone(), sessions.clone(), spool.clone(), emit);
        Bench { root, orders, sessions, spool, events, tap }
    }

    fn order_ivanov(bench: &Bench) {
        let orders = parse_orders(&json!([
            {"order_id": FIRST, "username": "ivanov", "expires_at": clock::iso(clock::now() + time::Duration::hours(1))},
            {"order_id": SECOND, "username": "", "expires_at": clock::iso(clock::now() + time::Duration::hours(1))},
        ]));
        bench.orders.replace(orders, clock::now()).unwrap();
    }

    #[test]
    fn an_extra_frame_is_asked_for_only_while_something_is_being_recorded() {
        let bench = bench("tap-frame");
        bench.tap.frame("policy");
        assert_eq!(bench.spool.signal_time("policy"), None);
        order_ivanov(&bench);
        bench.tap.frame("policy");
        assert!(bench.spool.signal_time("policy").is_some());
        // A protected server records sessions without any order.
        bench.orders.replace(Vec::new(), clock::now()).unwrap();
        bench.tap.frame("media");
        assert_eq!(bench.spool.signal_time("media"), None);
        bench.sessions.set_policy(SessionPolicy::parse(&json!({"scope": "all"})), clock::now()).unwrap();
        bench.tap.frame("media");
        assert!(bench.spool.signal_time("media").is_some());
        std::fs::remove_dir_all(&bench.root).unwrap();
    }

    #[test]
    fn a_file_that_leaves_is_copied_for_every_order_its_person_is_under() {
        let bench = bench("tap-shadow");
        let file = bench.root.join("Ведомость.xlsx");
        std::fs::write(&file, b"PK\x03\x04 grades").unwrap();
        // Nobody is under an order: nothing is copied.
        bench.tap.shadow_copy("KAZTBU\\ivanov", &file, "usb", "E:\\docs\\Ведомость.xlsx", "E:\\", false);
        assert!(bench.spool.pending().unwrap().is_empty());
        order_ivanov(&bench);
        bench.tap.shadow_copy("KAZTBU\\Ivanov", &file, "usb", "E:\\docs\\Ведомость.xlsx", "E:\\", false);
        let waiting = bench.spool.pending().unwrap();
        assert_eq!(waiting.len(), 2);
        assert!(waiting.iter().all(|entry| entry.kind == EntryKind::Shadow));
        let mut units: Vec<&str> = waiting.iter().map(|entry| entry.unit.id.as_str()).collect();
        units.sort_unstable();
        assert_eq!(units, [SECOND, FIRST]);
        let (info, content) = bench.spool.read_shadow(&waiting[0].path).unwrap();
        assert_eq!(content, b"PK\x03\x04 grades");
        assert_eq!((info.channel.as_str(), info.filename.as_str(), info.destination.as_str(), info.username.as_str()), ("usb", "Ведомость.xlsx", "E:\\", "KAZTBU\\Ivanov"));
        assert_eq!((info.size, info.truncated), (11, false));
        // sha256 of the bytes kept, in lower case.
        assert_eq!(info.sha256, digest::digest(&digest::SHA256, b"PK\x03\x04 grades").as_ref().iter().map(|byte| format!("{byte:02x}")).collect::<String>());
        assert!(crate::stamp::parse(&info.at).is_some());
        // Another person at this computer is under the order for anybody only.
        bench.tap.shadow_copy("petrov", &file, "web", "Ведомость.xlsx", "mail.example.org", true);
        let waiting = bench.spool.pending().unwrap();
        assert_eq!(waiting.len(), 3);
        let (info, _) = bench.spool.read_shadow(&waiting[2].path).unwrap();
        assert_eq!((waiting[2].unit.id.as_str(), info.channel.as_str(), info.truncated), (SECOND, "web", true));
        assert!(bench.events.lock().unwrap().is_empty());
        // A file that is gone by the time it is copied: the server learns the kind of the failure, nothing else.
        bench.tap.shadow_copy("ivanov", &bench.root.join("gone.docx"), "usb", "gone.docx", "E:\\", false);
        assert_eq!(*bench.events.lock().unwrap(), [("watch.shadow_failed".to_string(), json!({"channel": "usb", "reason": "FileNotFoundException"}))]);
        std::fs::remove_dir_all(&bench.root).unwrap();
    }

    #[test]
    fn a_page_opened_under_special_control_is_journaled_once_with_its_host() {
        let bench = bench("tap-visit");
        bench.tap.visit("ivanov", "https://mail.example.org/inbox", "Входящие");
        assert!(bench.spool.pending().unwrap().is_empty());
        order_ivanov(&bench);
        bench.tap.visit("ivanov", "https://Mail.Example.org:8443/inbox?folder=1", "Входящие");
        // The page reloads: the same visit.
        bench.tap.visit("ivanov", "https://Mail.Example.org:8443/inbox?folder=1", "Входящие");
        bench.tap.visit("ivanov", "about:blank", "");
        let waiting = bench.spool.pending().unwrap();
        let entries: Vec<ActivityItem> = waiting.iter().filter(|entry| entry.unit.id == FIRST).flat_map(|entry| bench.spool.read_activity(&entry.path).unwrap()).collect();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|entry| entry.kind == "url"));
        assert!(entries.iter().any(|entry| entry.process == "mail.example.org" && entry.title == "https://Mail.Example.org:8443/inbox?folder=1 — Входящие"));
        assert!(entries.iter().any(|entry| entry.process.is_empty() && entry.title == "about:blank"));
        assert_eq!(waiting.iter().filter(|entry| entry.unit.id == SECOND).count(), 2);
        // A very long address is cut to what the server keeps.
        bench.tap.visit("ivanov", &format!("https://example.org/{}", "a".repeat(400)), "T");
        let waiting = bench.spool.pending().unwrap();
        let longest = waiting.iter().flat_map(|entry| bench.spool.read_activity(&entry.path).unwrap()).map(|entry| entry.title.encode_utf16().count()).max();
        assert_eq!(longest, Some(300));
        std::fs::remove_dir_all(&bench.root).unwrap();
    }

    #[test]
    fn the_host_of_an_address_is_read_without_its_port_or_its_user() {
        assert_eq!(host("https://Portal.kaztbu.edu.kz:8443/a?b"), "portal.kaztbu.edu.kz");
        assert_eq!(host("http://user:secret@example.org/path@x"), "example.org");
        assert_eq!(host("https://[::1]:8443/"), "[::1]");
        assert_eq!(host("https://example.org"), "example.org");
        assert_eq!(host("about:blank"), "");
        assert_eq!(host("not an address"), "");
        assert_eq!(clip(&format!("{}😀", "я".repeat(299))), "я".repeat(299));
        assert_eq!(clip("короткий"), "короткий");
    }
}
