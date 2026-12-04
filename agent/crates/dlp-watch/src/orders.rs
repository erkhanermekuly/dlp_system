//! Orders of special control (ТЗ 2.1, 7.18) as the server sends them in «watch» of `GET api/v1/agents/policy`,
//! the decisions about them that depend on nothing but their arguments, and the last list received, kept on
//! disk so that an order survives a restart and ends on time without the server (WT-08).

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::{Duration, OffsetDateTime};

use dlp_core::session::account_name;
use dlp_core::{dpapi, fsx, json};

use crate::stamp;

/// The largest share of the processor the capture helper may take, in percent of the whole computer (WT-13).
pub const CPU_LIMIT_PERCENT: f64 = 8.0;
/// The shortest time between two frames taken because the active window changed, at the ordered pace.
pub const WINDOW_FRAME_GAP_MILLISECONDS: i64 = 2000;
const DEFAULT_INTERVAL_SECONDS: i32 = 15;
const LONGEST_INTERVAL_SECONDS: i32 = 3600;

/// What must not be recorded: names of programs, words in window titles and sites (WT-06).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchExclusions {
    #[serde(default)]
    pub processes: Vec<String>,
    #[serde(default)]
    pub titles: Vec<String>,
    /// Domains: the site and its subdomains.
    #[serde(default)]
    pub sites: Vec<String>,
}

/// The page in front of a browser, as its extension told the agent last (WT-06): the host and the title.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActivePage {
    pub host: String,
    pub title: String,
}

impl WatchExclusions {
    /// The «processes» and «titles» of an «exclusions» object; an absent or malformed object yields empty lists.
    pub fn read(exclusions: Option<&Value>) -> WatchExclusions {
        let strings = |name: &str| -> Vec<String> {
            exclusions
                .map(|object| json::strings(object, name))
                .unwrap_or_default()
                .into_iter()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .collect()
        };
        let sites = strings("sites").into_iter().map(|site| site.to_lowercase()).collect();
        WatchExclusions { processes: strings("processes"), titles: strings("titles"), sites }
    }
}

/// One order. The user name is kept the way it is compared: without domain, in lower case; an empty name means
/// any user of the computer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchOrder {
    pub order_id: String,
    #[serde(default)]
    pub username: String,
    pub interval_seconds: i32,
    #[serde(default, with = "stamp::optional")]
    pub starts_at: Option<OffsetDateTime>,
    #[serde(with = "stamp::text")]
    pub expires_at: OffsetDateTime,
    #[serde(default)]
    pub hourly_snapshots: bool,
    pub show_indicator: bool,
    #[serde(default)]
    pub exclusions: WatchExclusions,
}

/// Whether a text is an identifier in the one form the agent accepts («5b0c7a1e-2f4d-4c8b-9a6e-3d1f0b2c4e5a»).
/// The identifier names a folder of the spool, so nothing else may pass.
pub(crate) fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// The interval of a reply: a whole number within the bounds, the default when absent or not a whole number.
pub(crate) fn interval(item: &Value, least: i32, most: i32, default: i32) -> i32 {
    json::number(item, "interval_seconds").and_then(|seconds| i32::try_from(seconds).ok()).map_or(default, |seconds| seconds.clamp(least, most))
}

/// The indicator is hidden only on an explicit «false»: a reply without the field must not make recording covert.
pub(crate) fn indicator(item: &Value) -> bool {
    item.get("show_indicator") != Some(&Value::Bool(false))
}

/// Reads the «watch» list of a policy reply. An order without a usable identifier or term is ignored: without
/// a term the order could not end offline.
pub fn parse_orders(list: &Value) -> Vec<WatchOrder> {
    let Some(items) = list.as_array() else { return Vec::new() };
    items
        .iter()
        .filter(|item| item.is_object())
        .filter_map(|item| {
            let order_id = json::text(item, "order_id").to_lowercase();
            let expires_at = stamp::parse(json::text(item, "expires_at"))?;
            is_uuid(&order_id).then(|| WatchOrder {
                order_id,
                username: account_name(json::text(item, "username")),
                interval_seconds: interval(item, 1, LONGEST_INTERVAL_SECONDS, DEFAULT_INTERVAL_SECONDS),
                starts_at: stamp::parse(json::text(item, "starts_at")),
                expires_at,
                hourly_snapshots: item.get("hourly_snapshots") == Some(&Value::Bool(true)),
                show_indicator: indicator(item),
                exclusions: WatchExclusions::read(item.get("exclusions")),
            })
        })
        .collect()
}

/// WT-07, WT-08: the orders that may record in the session of this user at this moment. A session nobody is
/// logged on to matches nothing. The term is checked against the clock of the computer, so an order ends on time
/// without any contact with the server.
pub fn matching<'a>(orders: &'a [WatchOrder], session_user: &str, now: OffsetDateTime) -> Vec<&'a WatchOrder> {
    let user = account_name(session_user);
    if user.is_empty() {
        return Vec::new();
    }
    orders
        .iter()
        .filter(|order| order.starts_at.is_none_or(|start| start <= now) && order.expires_at > now && (order.username.is_empty() || order.username == user))
        .collect()
}

/// The name of a program as exclusions compare it: «KeePass.exe», «keepass» and a full path name the same program.
fn program(name: &str) -> String {
    let name = name.trim();
    let file = name.rsplit(['\\', '/', ':']).next().unwrap_or(name).to_lowercase();
    file.strip_suffix(".exe").map(str::to_string).unwrap_or(file)
}

/// The site of the window in front: the host of the page the extension reported, when this window shows it —
/// a browser names its window after the title of the page in front («Вход — Google Chrome»), and a page without a
/// title after its address. Empty for any other window.
pub fn page_site(window_title: &str, page: Option<&ActivePage>) -> String {
    let Some(page) = page else { return String::new() };
    let window = window_title.to_lowercase();
    let page_title = page.title.trim().to_lowercase();
    let shown = (!page_title.is_empty() && window.starts_with(&page_title)) || (!page.host.is_empty() && window.contains(&page.host));
    if shown {
        page.host.clone()
    } else {
        String::new()
    }
}

/// WT-06: true while the active window must not be recorded. Programs are compared by file name, titles by a
/// part of them, sites by domain with their subdomains; case is ignored. `site` is the site of the window
/// (`page_site`), empty when it shows none.
pub fn excluded(exclusions: &WatchExclusions, process: &str, title: &str, site: &str) -> bool {
    let active = program(process);
    if !active.is_empty() && exclusions.processes.iter().any(|listed| program(listed) == active) {
        return true;
    }
    let site = site.trim_end_matches('.').to_lowercase();
    if !site.is_empty() && exclusions.sites.iter().any(|listed| site == *listed || site.ends_with(&format!(".{listed}"))) {
        return true;
    }
    let title = title.to_lowercase();
    exclusions.titles.iter().map(|word| word.trim().to_lowercase()).any(|word| !word.is_empty() && title.contains(&word))
}

/// WT-13: the next capture interval from the ordered one, the one in use and the average share of the processor
/// the capture process took over the last measuring period. Above the limit the interval grows in proportion to
/// the excess; well below it the interval returns towards the ordered one, never under it. The aim is three
/// quarters of the limit, so that the average settles under the limit instead of swinging around it.
pub fn next_interval(ordered: i32, current: i32, cpu_percent: f64, limit_percent: f64) -> i32 {
    let target = limit_percent * 0.75;
    if cpu_percent > limit_percent {
        let grown = (f64::from(current) * cpu_percent / target).ceil() as i32;
        return ordered.max(LONGEST_INTERVAL_SECONDS).min((current + 1).max(grown));
    }
    if cpu_percent < limit_percent / 2.0 && current > ordered {
        let eased = (f64::from(current) * (cpu_percent / target).max(0.5)).ceil() as i32;
        return ordered.max((current - 1).min(eased));
    }
    current
}

/// The shortest time between two frames taken because the active window changed; stretched with the interval.
pub fn window_frame_gap(ordered: i32, current: i32) -> i64 {
    WINDOW_FRAME_GAP_MILLISECONDS * i64::from(current) / i64::from(ordered.max(1))
}

/// Reads a file another process of the agent may be replacing at this very moment. `Ok(None)`: no such file.
pub(crate) fn read_shared(path: &Path) -> io::Result<Option<Vec<u8>>> {
    // The standard library opens with sharing for read, write and delete: a reader never keeps the writer from
    // renaming the new file over this one.
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

const FILE_NAME: &str = "watch.bin";

/// After a 409 the order is left alone for a while even if the server still lists it: without the pause a
/// disagreement about the order (a clock of the computer that is behind, for one) would repeat with every poll.
const REJECTION_PAUSE: Duration = Duration::minutes(10);

struct Kept {
    orders: Vec<WatchOrder>,
    rejected: HashMap<String, OffsetDateTime>,
    saved: Option<String>,
}

/// The last list of orders received from the server, protected by the computer next to the cached policies
/// (`watch.bin`). The agent writes it; the capture helper in a user session only reads it, which is how it learns
/// its settings and that an order has ended.
pub struct WatchState {
    path: PathBuf,
    kept: Mutex<Kept>,
}

impl WatchState {
    pub fn new(root: &Path, now: OffsetDateTime) -> WatchState {
        let orders = Self::try_load(root, now).unwrap_or_default();
        WatchState { path: root.join(FILE_NAME), kept: Mutex::new(Kept { orders, rejected: HashMap::new(), saved: None }) }
    }

    /// The orders in force as the agent knows them.
    pub fn orders(&self) -> Vec<WatchOrder> {
        self.kept.lock().unwrap_or_else(|e| e.into_inner()).orders.clone()
    }

    /// Whether any order is in force (the channels ask before they signal an extra frame).
    pub fn any(&self) -> bool {
        !self.kept.lock().unwrap_or_else(|e| e.into_inner()).orders.is_empty()
    }

    /// The orders of the cache that are still in force. A missing or altered cache yields none: no recording
    /// without a valid order. `None`: the file is there but could not be read at this moment.
    pub fn try_load(root: &Path, now: OffsetDateTime) -> Option<Vec<WatchOrder>> {
        let kept = match read_shared(&root.join(FILE_NAME)) {
            Ok(Some(kept)) => kept,
            Ok(None) => return Some(Vec::new()),
            Err(_) => return None,
        };
        let cached = dpapi::unprotect(&kept).ok().and_then(|clear| serde_json::from_slice::<Vec<WatchOrder>>(&clear).ok()).unwrap_or_default();
        Some(cached.into_iter().filter(|order| order.expires_at > now).collect())
    }

    /// Takes over the list of a policy reply; an order absent from it stops being recorded.
    pub fn replace(&self, received: Vec<WatchOrder>, now: OffsetDateTime) -> io::Result<()> {
        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        kept.rejected.retain(|_, since| now - *since < REJECTION_PAUSE);
        let orders = received.into_iter().filter(|order| order.expires_at > now && !kept.rejected.contains_key(&order.order_id)).collect();
        kept.orders = orders;
        self.save(&mut kept)
    }

    /// WT-08: removes the orders whose term has passed; works without the server.
    pub fn drop_expired(&self, now: OffsetDateTime) -> io::Result<()> {
        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        if kept.orders.iter().all(|order| order.expires_at > now) {
            return Ok(());
        }
        kept.orders.retain(|order| order.expires_at > now);
        self.save(&mut kept)
    }

    /// The server answered 409 for this order: it is over for this computer or user.
    pub fn reject(&self, order_id: &str, now: OffsetDateTime) -> io::Result<()> {
        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        kept.rejected.insert(order_id.to_string(), now);
        kept.orders.retain(|order| order.order_id != order_id);
        self.save(&mut kept)
    }

    fn save(&self, kept: &mut Kept) -> io::Result<()> {
        let json = serde_json::to_string(&kept.orders).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if kept.saved.as_deref() == Some(json.as_str()) {
            return Ok(());
        }
        fsx::write_protected(&self.path, json.as_bytes())?;
        kept.saved = Some(json);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    use crate::testing::{FIRST, SECOND, THIRD};

    fn now() -> OffsetDateTime {
        stamp::parse("2026-11-11T09:00:00Z").unwrap()
    }

    fn reply() -> Value {
        json!([
            {
                "order_id": FIRST.to_uppercase(),
                "username": "UNIVERSITY\\Ivanov",
                "interval_seconds": 15,
                "expires_at": "2026-12-01T09:00:00.000000+00:00",
                "show_indicator": true,
                "exclusions": {"processes": ["KeePass.exe", " "], "titles": ["интернет-банк", ""]},
            },
            {"order_id": SECOND, "username": "", "interval_seconds": 0, "expires_at": "2026-11-11T09:00:05+00:00", "show_indicator": false},
            {"order_id": "..\\..\\outside", "username": "ivanov", "expires_at": "2026-12-01T09:00:00+00:00"},
            {"order_id": THIRD, "username": "ivanov", "expires_at": "next month"},
            "not an order",
        ])
    }

    fn ids(orders: &[&WatchOrder]) -> Vec<String> {
        orders.iter().map(|order| order.order_id.clone()).collect()
    }

    #[test]
    fn an_order_without_a_usable_identifier_or_term_is_ignored() {
        let orders = parse_orders(&reply());
        assert_eq!(orders.iter().map(|order| order.order_id.as_str()).collect::<Vec<_>>(), [FIRST, SECOND]);
        assert_eq!(orders[0].username, "ivanov");
        assert_eq!(orders[0].interval_seconds, 15);
        assert!(orders[0].show_indicator);
        assert_eq!(orders[0].exclusions, WatchExclusions { processes: vec!["KeePass.exe".into()], titles: vec!["интернет-банк".into()], sites: Vec::new() });
        assert_eq!((orders[1].username.as_str(), orders[1].interval_seconds, orders[1].show_indicator), ("", 1, false));
        assert!(parse_orders(&Value::Null).is_empty());
        assert!(parse_orders(&json!({"order_id": FIRST})).is_empty());
        assert_eq!(parse_orders(&json!([{"order_id": THIRD, "expires_at": "2026-12-01T09:00:00+00:00", "interval_seconds": 99999}]))[0].interval_seconds, 3600);
        assert_eq!(parse_orders(&json!([{"order_id": THIRD, "expires_at": "2026-12-01T09:00:00+00:00", "interval_seconds": 2.5}]))[0].interval_seconds, 15);
    }

    #[test]
    fn a_reply_without_the_indicator_field_does_not_make_recording_covert() {
        let bare = parse_orders(&json!([{"order_id": THIRD, "expires_at": "2026-12-01T09:00:00+00:00"}]));
        assert_eq!(bare.len(), 1);
        assert!(bare[0].show_indicator);
        assert_eq!((bare[0].interval_seconds, bare[0].username.as_str()), (15, ""));
        assert!(parse_orders(&json!([{"order_id": THIRD, "expires_at": "2026-12-01T09:00:00+00:00", "show_indicator": "no"}]))[0].show_indicator);
    }

    #[test]
    fn orders_are_matched_to_the_user_of_the_session_until_their_term() {
        let orders = parse_orders(&reply());
        let of = |user: &str, at: OffsetDateTime| ids(&matching(&orders, user, at));
        assert_eq!(of("university\\IVANOV", now()), [FIRST, SECOND]);
        assert_eq!(of("Ivanov@university.example", now()), [FIRST, SECOND]);
        assert_eq!(of("petrov", now()), [SECOND]);
        assert!(of("", now()).is_empty());
        // The second order ends five seconds later, with or without the server.
        assert!(of("petrov", now() + Duration::seconds(5)).is_empty());
    }

    #[test]
    fn excluded_programs_and_titles_are_recognised_whatever_their_case_or_path() {
        let order = &parse_orders(&reply())[0];
        assert!(excluded(&order.exclusions, "keepass.exe", "Database.kdbx - KeePass", ""));
        assert!(excluded(&order.exclusions, "chrome.exe", "Вход — ИНТЕРНЕТ-БАНК — Google Chrome", ""));
        let by_path = WatchExclusions { processes: vec!["C:\\Program Files\\KeePass\\keepass".into()], ..WatchExclusions::default() };
        assert!(excluded(&by_path, "KEEPASS.EXE", "", ""));
        assert!(!excluded(&order.exclusions, "winword.exe", "Отчёт.docx - Word", ""));
        assert!(!excluded(&order.exclusions, "keepassxc.exe", "", ""));
        assert!(!excluded(&order.exclusions, "", "", ""));
    }

    #[test]
    fn a_site_is_excluded_with_its_subdomains_while_its_page_is_in_front() {
        let exclusions = WatchExclusions::read(Some(&serde_json::json!({"sites": ["HomeBank.kz", " "]})));
        assert_eq!(exclusions.sites, ["homebank.kz"]);
        let page = ActivePage { host: "online.homebank.kz".into(), title: "Вход в Homebank".into() };
        // The browser window shows the page the extension reported last.
        let site = page_site("Вход в Homebank - Google Chrome", Some(&page));
        assert_eq!(site, "online.homebank.kz");
        assert!(excluded(&exclusions, "chrome.exe", "Вход в Homebank - Google Chrome", &site));
        // Another window, or another page in front: not this site.
        assert_eq!(page_site("Отчёт.docx - Word", Some(&page)), "");
        assert_eq!(page_site("Почта — Google Chrome", Some(&page)), "");
        assert_eq!(page_site("Почта — Google Chrome", None), "");
        // A page without a title is named by its address.
        let bare = ActivePage { host: "homebank.kz".into(), title: String::new() };
        assert_eq!(page_site("homebank.kz/login - Google Chrome", Some(&bare)), "homebank.kz");
        assert!(!excluded(&exclusions, "chrome.exe", "Почта", "nothomebank.kz"));
        assert!(!excluded(&exclusions, "chrome.exe", "Почта", ""));
    }

    #[test]
    fn the_interval_grows_with_the_load_above_the_limit_and_returns_when_it_falls() {
        let limit = CPU_LIMIT_PERCENT;
        assert_eq!(next_interval(15, 15, 3.0, limit), 15);
        assert_eq!(next_interval(15, 15, 7.9, limit), 15);
        assert_eq!(next_interval(15, 15, 8.1, limit), 21);
        assert_eq!(next_interval(15, 15, 16.0, limit), 40);
        assert_eq!(next_interval(1, 1, 99.0, limit), 17);
        assert_eq!(next_interval(15, 3000, 50.0, limit), 3600);
        assert_eq!(next_interval(15, 15, 5.0, 4.0), 25);
        assert_eq!(next_interval(15, 40, 6.0, limit), 40);
        assert_eq!(next_interval(15, 40, 3.0, limit), 20);
        assert_eq!(next_interval(15, 20, 1.0, limit), 15);
        assert_eq!(next_interval(15, 16, 3.9, limit), 15);
    }

    #[test]
    fn the_throttle_settles_under_the_limit_and_releases_when_the_load_falls() {
        let mut interval = 1;
        for _ in 0..20 {
            interval = next_interval(1, interval, 40.0 / f64::from(interval), CPU_LIMIT_PERCENT);
        }
        assert!(interval > 1 && 40.0 / f64::from(interval) <= CPU_LIMIT_PERCENT);
        for _ in 0..20 {
            interval = next_interval(1, interval, 4.0 / f64::from(interval), CPU_LIMIT_PERCENT);
        }
        assert_eq!(interval, 1);
        // Frames taken on a change of the window are stretched with the interval.
        assert_eq!(window_frame_gap(15, 15), 2000);
        assert_eq!(window_frame_gap(15, 45), 6000);
    }

    #[cfg(windows)]
    #[test]
    fn orders_survive_a_restart_end_offline_and_pause_after_a_409() {
        let root = crate::testing::scratch("orders");
        let orders = parse_orders(&reply());
        let state = WatchState::new(&root, now());
        assert!(!state.any());
        state.replace(orders.clone(), now()).unwrap();
        assert!(state.any());
        let cache = std::fs::read(root.join("watch.bin")).unwrap();
        assert!(!crate::testing::contains(&cache, b"ivanov"), "the cache of orders is kept in clear");
        assert_eq!(WatchState::new(&root, now()).orders(), orders);
        // Ten seconds later the second order has run out: it is not loaded, with no word from the server.
        assert_eq!(WatchState::new(&root, now() + Duration::seconds(10)).orders().iter().map(|o| o.order_id.as_str()).collect::<Vec<_>>(), [FIRST]);
        state.drop_expired(now() + Duration::seconds(10)).unwrap();
        assert_eq!(state.orders().len(), 1);
        assert_eq!(WatchState::try_load(&root, now()).map(|kept| kept.len()), Some(1));
        // The server answered 409: the order rests for ten minutes even though the server still lists it.
        state.reject(FIRST, now()).unwrap();
        state.replace(orders.clone(), now() + Duration::minutes(1)).unwrap();
        assert!(state.orders().is_empty());
        assert_eq!(WatchState::try_load(&root, now()).map(|kept| kept.len()), Some(0));
        state.replace(orders, now() + Duration::minutes(11)).unwrap();
        assert_eq!(state.orders().iter().map(|o| o.order_id.as_str()).collect::<Vec<_>>(), [FIRST]);
        // An altered or missing cache yields no order.
        std::fs::write(root.join("watch.bin"), [1, 2, 3, 4]).unwrap();
        assert_eq!(WatchState::try_load(&root, now()), Some(Vec::new()));
        assert_eq!(WatchState::try_load(&root.join("absent"), now()), Some(Vec::new()));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn the_cache_of_orders_the_csharp_agent_wrote_is_read() {
        let root = crate::testing::scratch("orders-legacy");
        // What WatchState of the C# agent kept in watch.bin (taken from its own code): the term as .NET writes a
        // moment — without fractions it does not need, with the zone it came with —, Cyrillic escaped.
        let written = concat!(
            r#"[{"order_id":"5b0c7a1e-2f4d-4c8b-9a6e-3d1f0b2c4e5a","username":"ivanov","interval_seconds":15,"expires_at":"2026-12-01T09:00:00+00:00","show_indicator":true,"#,
            r#""exclusions":{"processes":["KeePass.exe"],"titles":["интернет-банк"]}},"#,
            r#"{"order_id":"0d9e8f7a-6b5c-4d3e-8f2a-1b0c9d8e7f6a","username":"","interval_seconds":5,"expires_at":"2026-12-24T18:30:00.5+06:00","show_indicator":false,"#,
            r#""exclusions":{"processes":[],"titles":[]}}]"#
        );
        fsx::write_protected(&root.join("watch.bin"), written.as_bytes()).unwrap();
        let orders = WatchState::new(&root, now()).orders();
        assert_eq!(orders.len(), 2);
        assert_eq!(orders[0], parse_orders(&reply())[0]);
        assert_eq!((orders[1].order_id.as_str(), orders[1].username.as_str(), orders[1].interval_seconds, orders[1].show_indicator), (SECOND, "", 5, false));
        assert_eq!(Some(orders[1].expires_at), stamp::parse("2026-12-24T12:30:00.5Z"));
        assert_eq!(orders[1].exclusions, WatchExclusions::default());
        // The term ends the order as it did under the old agent.
        assert_eq!(WatchState::new(&root, stamp::parse("2026-12-10T00:00:00Z").unwrap()).orders().len(), 1);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
