//! The local queue of events (ТЗ 2.1, AG-04, AG-05, SP-04).
//!
//! Durable (SQLite, `queue.db`), bounded, every event encrypted with the key of the computer. When it is full the
//! oldest event of the lowest priority goes first and the loss is counted, so events of high importance survive.
//! Events of self-protection (priority 3) are read before all others and wake the sender at once: they are sent
//! out of turn. The file is the one of the C# agent: an upgraded computer sends what the old agent had queued.

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, ErrorCode, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{clock, dpapi, fsx, Emit};

/// Priority of events that must not wait: attempts to stop, change, cut off or remove the agent.
pub const URGENT: i32 = 3;

/// An event as it is sent to the server (`POST /api/v1/agents/events:batch`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Telemetry {
    pub event_id: String,
    pub event_type: String,
    pub occurred_at: String,
    pub username: String,
    pub details: Value,
}

/// 3: self-protection; 2: errors of the agent, removable media, programs; 1: results of content inspection;
/// 0: routine file notifications.
pub fn default_priority(event_type: &str) -> i32 {
    if event_type.starts_with("agent.tamper.") {
        URGENT
    } else if event_type.starts_with("agent.") || event_type.starts_with("usb.") || event_type.starts_with("app.") {
        2
    } else if event_type.starts_with("file.inspect") {
        1
    } else {
        0
    }
}

type UserProvider = Box<dyn Fn() -> String + Send + Sync>;

pub struct DurableQueue {
    connection: Mutex<Connection>,
    limit: i64,
    dropped: AtomicI64,
    urgent: AtomicBool,
    user: Mutex<Option<UserProvider>>,
}

fn sql(error: rusqlite::Error) -> io::Error {
    io::Error::other(format!("queue: {error}"))
}

/// A change of the queue. The service, its clipboard helper, the watchdog and «--stop» write to the same file from
/// their own processes: the lock for writing is taken at the start, while SQLite still waits for a writer of another
/// process to finish (`busy_timeout`). A transaction that read first and asks for that lock later is refused at
/// once when another process holds it or has written since, and its event would be lost.
fn writing(connection: &mut Connection) -> io::Result<Transaction<'_>> {
    connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql)
}

/// A queue file that could not be used and was replaced by a new one (see [`DurableQueue::open_or_replace`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replaced {
    /// «not_a_database» or «damaged».
    pub reason: &'static str,
    /// The name the file has now, in the same folder.
    pub kept_as: String,
}

/// Why a queue file did not open: damaged, or something a new file would not cure (no access, a full disk).
enum Unopened {
    Damaged(&'static str),
    Failed(io::Error),
}

impl From<rusqlite::Error> for Unopened {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(ErrorCode::NotADatabase) => Unopened::Damaged("not_a_database"),
            Some(ErrorCode::DatabaseCorrupt) => Unopened::Damaged("damaged"),
            _ => Unopened::Failed(sql(error)),
        }
    }
}

impl DurableQueue {
    pub const DEFAULT_LIMIT: i64 = 10_000;

    pub fn open(path: &Path) -> io::Result<DurableQueue> {
        Self::open_bounded(path, Self::DEFAULT_LIMIT)
    }

    /// As [`Self::open`], for the service, which owns the queue. A file that is no database or is damaged (a power
    /// cut, a bad sector) would keep the agent from starting at all, at every start: it is moved aside together with
    /// its journal — kept, not deleted — and a new queue is made. What was queued in it is lost; the caller tells the
    /// server so. A failure a new file would not cure (no access, a full disk) is returned.
    pub fn open_or_replace(path: &Path) -> io::Result<(DurableQueue, Option<Replaced>)> {
        let reason = match Self::open_checked(path) {
            Ok(queue) => return Ok((queue, None)),
            Err(Unopened::Failed(error)) => return Err(error),
            Err(Unopened::Damaged(reason)) => reason,
        };
        let suffix = format!("damaged-{}", clock::file_stamp(clock::now()));
        let kept = fsx::set_aside(path, &suffix)?;
        // The journal of the old file must not be applied to the new one.
        for journal in ["-wal", "-shm"] {
            let mut name = path.as_os_str().to_owned();
            name.push(journal);
            fsx::set_aside(Path::new(&name), &suffix)?;
        }
        let kept_as = kept.as_deref().and_then(Path::file_name).map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        Ok((Self::open(path)?, Some(Replaced { reason, kept_as })))
    }

    /// Opens the queue and has SQLite look at every page of it: a file whose first pages are whole can be damaged
    /// further on, and would fail only when its events are read.
    fn open_checked(path: &Path) -> Result<DurableQueue, Unopened> {
        let queue = Self::connect(path, Self::DEFAULT_LIMIT)?;
        let verdict: String = queue.connection.lock().unwrap_or_else(|e| e.into_inner()).query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if verdict != "ok" {
            return Err(Unopened::Damaged("damaged"));
        }
        Ok(queue)
    }

    pub fn open_bounded(path: &Path, limit: i64) -> io::Result<DurableQueue> {
        Self::connect(path, limit).map_err(sql)
    }

    fn connect(path: &Path, limit: i64) -> rusqlite::Result<DurableQueue> {
        let connection = Connection::open(path)?;
        connection.busy_timeout(std::time::Duration::from_secs(10))?;
        connection
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,payload BLOB NOT NULL,priority INTEGER NOT NULL DEFAULT 0);
                 CREATE TABLE IF NOT EXISTS counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL);
                 INSERT OR IGNORE INTO counters VALUES('dropped',0);",
            )?;
        // Queue files created by agent 0.2.1 have no priority column.
        let has_priority: i64 = connection.query_row("SELECT COUNT(*) FROM pragma_table_info('events') WHERE name='priority'", [], |row| row.get(0))?;
        if has_priority == 0 {
            connection.execute("ALTER TABLE events ADD COLUMN priority INTEGER NOT NULL DEFAULT 0", [])?;
        }
        let dropped: i64 = connection.query_row("SELECT value FROM counters WHERE name='dropped'", [], |row| row.get(0))?;
        let urgent: i64 = connection.query_row("SELECT COUNT(*) FROM events WHERE priority >= ?1", [URGENT], |row| row.get(0))?;
        Ok(DurableQueue {
            connection: Mutex::new(connection),
            limit,
            dropped: AtomicI64::new(dropped),
            urgent: AtomicBool::new(urgent > 0),
            user: Mutex::new(None),
        })
    }

    /// The user of the interactive session at the time of the event. The mechanisms of stage 1 do not name the
    /// process behind an operation, so this is the person logged on, never the service account.
    pub fn set_user_provider(&self, provider: impl Fn() -> String + Send + Sync + 'static) {
        *self.user.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(provider));
    }

    /// Events lost to overflow since the queue file was made.
    pub fn dropped(&self) -> i64 {
        self.dropped.load(Ordering::SeqCst)
    }

    /// True once after an urgent event was queued: the sender cuts its sleep short (SP-04).
    pub fn take_urgent(&self) -> bool {
        self.urgent.swap(false, Ordering::SeqCst)
    }

    /// The newest queued event of self-protection, as a number that only grows (0 when there is none). The
    /// watchdog and the command line queue such events from their own processes: the sender compares this number
    /// with the one it saw at its last exchange and cuts its sleep short when it grew (SP-04).
    pub fn latest_urgent(&self) -> io::Result<i64> {
        let connection = self.connection.lock().unwrap_or_else(|e| e.into_inner());
        connection.query_row("SELECT COALESCE(MAX(seq), 0) FROM events WHERE priority >= ?1", [URGENT], |row| row.get(0)).map_err(sql)
    }

    /// Queues an event. Failures of the disk are returned; callers that cannot do anything about them use [`Self::add`].
    pub fn try_add(&self, event_type: &str, details: Value, priority: Option<i32>) -> io::Result<()> {
        let username = self.user.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|provider| provider()).unwrap_or_default();
        let event = Telemetry {
            event_id: uuid::Uuid::new_v4().to_string(),
            event_type: event_type.to_string(),
            occurred_at: clock::now_iso(),
            username,
            details,
        };
        self.enqueue(event, priority, false)
    }

    /// Queues an observation identified and dated by its source. Replaying it cannot displace another queued event.
    pub fn try_add_observed(&self, id: uuid::Uuid, observed: time::OffsetDateTime, event_type: &str, details: Value, priority: i32) -> io::Result<()> {
        let event = Telemetry {
            event_id: id.to_string(),
            event_type: event_type.to_string(),
            occurred_at: clock::iso(observed),
            username: String::new(),
            details,
        };
        self.enqueue(event, Some(priority), true)
    }

    fn enqueue(&self, event: Telemetry, priority: Option<i32>, replayable: bool) -> io::Result<()> {
        let rank = priority.unwrap_or_else(|| default_priority(&event.event_type));
        let payload = dpapi::protect(&serde_json::to_vec(&event).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?)?;
        let mut connection = self.connection.lock().unwrap_or_else(|e| e.into_inner());
        let transaction = writing(&mut connection)?;
        if replayable && transaction.query_row("SELECT EXISTS (SELECT 1 FROM events WHERE id=?1)", [&event.event_id], |row| row.get(0)).map_err(sql)? {
            return Ok(());
        }
        let count: i64 = transaction.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0)).map_err(sql)?;
        if count >= self.limit {
            // The oldest event of the lowest priority goes first. A new event that ranks below everything already
            // queued is the one that is dropped. Every loss is counted.
            let lowest: i64 = transaction.query_row("SELECT MIN(priority) FROM events", [], |row| row.get(0)).map_err(sql)?;
            let drop_incoming = lowest > rank as i64;
            if !drop_incoming {
                transaction
                    .execute("DELETE FROM events WHERE seq=(SELECT seq FROM events ORDER BY priority ASC, seq ASC LIMIT 1)", [])
                    .map_err(sql)?;
            }
            transaction.execute("UPDATE counters SET value=value+1 WHERE name='dropped'", []).map_err(sql)?;
            self.dropped.fetch_add(1, Ordering::SeqCst);
            if drop_incoming {
                return transaction.commit().map_err(sql);
            }
        }
        transaction
            .execute("INSERT INTO events(id,payload,priority) VALUES(?1,?2,?3)", params![event.event_id, payload, rank])
            .map_err(sql)?;
        transaction.commit().map_err(sql)?;
        if rank >= URGENT {
            self.urgent.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    /// Queues an event; a failure of the disk is logged (never the details: AG-11).
    pub fn add(&self, event_type: &str, details: Value, priority: Option<i32>) {
        if let Err(error) = self.try_add(event_type, details, priority) {
            log::warn!("Event {event_type} was not queued ({})", error.kind());
        }
    }

    /// The next events to send: those of self-protection first, then in the order they happened.
    pub fn read(&self, count: usize) -> io::Result<Vec<Telemetry>> {
        let connection = self.connection.lock().unwrap_or_else(|e| e.into_inner());
        let mut statement =
            connection.prepare("SELECT seq, payload FROM events ORDER BY (priority >= ?1) DESC, seq LIMIT ?2").map_err(sql)?;
        let rows = statement
            .query_map(params![URGENT, count as i64], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)))
            .map_err(sql)?;
        let mut events = Vec::new();
        let mut unreadable = Vec::new();
        for row in rows {
            let (seq, payload) = row.map_err(sql)?;
            match dpapi::unprotect(&payload).ok().and_then(|bytes| serde_json::from_slice::<Telemetry>(&bytes).ok()) {
                Some(event) => events.push(event),
                None => unreadable.push(seq),
            }
        }
        drop(statement);
        // A row that cannot be decrypted (a queue file brought from another computer) would block the queue for ever.
        for seq in unreadable {
            connection.execute("DELETE FROM events WHERE seq=?1", [seq]).map_err(sql)?;
            log::warn!("An unreadable event was removed from the queue");
        }
        Ok(events)
    }

    /// Removes events the server has taken.
    pub fn ack<'a>(&self, ids: impl IntoIterator<Item = &'a str>) -> io::Result<()> {
        let mut connection = self.connection.lock().unwrap_or_else(|e| e.into_inner());
        let transaction = writing(&mut connection)?;
        for id in ids {
            transaction.execute("DELETE FROM events WHERE id=?1", [id]).map_err(sql)?;
        }
        transaction.commit().map_err(sql)
    }

    pub fn len(&self) -> io::Result<i64> {
        let connection = self.connection.lock().unwrap_or_else(|e| e.into_inner());
        connection.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0)).map_err(sql)
    }

    pub fn is_empty(&self) -> io::Result<bool> {
        Ok(self.len()? == 0)
    }
}

/// The way the other crates report events: a closure over the queue.
pub fn emitter(queue: &Arc<DurableQueue>) -> Emit {
    let queue = queue.clone();
    Arc::new(move |event_type: &str, details: Value, priority: Option<i32>| queue.add(event_type, details, priority))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use serde_json::json;

    fn scratch(name: &str) -> std::path::PathBuf {
        let folder = std::env::temp_dir().join(format!("dlp-core-queue-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn events_survive_a_restart_and_leave_when_acknowledged() {
        let folder = scratch("durable");
        let path = folder.join("queue.db");
        {
            let queue = DurableQueue::open(&path).unwrap();
            queue.set_user_provider(|| r"KAZTBU\student".to_string());
            queue.add("file.created", json!({"path": "a.txt"}), None);
            queue.add("usb.volume_connected", json!({"serial": "S1"}), None);
        }
        let queue = DurableQueue::open(&path).unwrap();
        let batch = queue.read(100).unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].event_type, "file.created");
        assert_eq!(batch[0].username, r"KAZTBU\student");
        assert_eq!(batch[0].details, json!({"path": "a.txt"}));
        assert!(clock::parse(&batch[0].occurred_at).is_some());
        queue.ack(batch.iter().map(|event| event.event_id.as_str())).unwrap();
        assert!(queue.is_empty().unwrap());
        drop(queue);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn replaying_a_source_observation_keeps_its_time_and_does_not_evict_an_event() {
        let folder = scratch("observation");
        let path = folder.join("queue.db");
        let id = uuid::Uuid::new_v4();
        let time = clock::parse("2026-12-07T08:04:00Z").unwrap();
        let queue = DurableQueue::open_bounded(&path, 2).unwrap();
        queue.add("file.created", json!({}), None);
        queue.try_add_observed(id, time, "defender.threat", json!({"defender_state": "detected"}), URGENT).unwrap();
        drop(queue);

        let queue = DurableQueue::open_bounded(&path, 2).unwrap();
        queue.try_add_observed(id, time, "defender.threat", json!({"defender_state": "detected"}), URGENT).unwrap();
        let batch = queue.read(2).unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].event_id, id.to_string());
        assert_eq!(batch[0].occurred_at, clock::iso(time));
        assert_eq!(batch[1].event_type, "file.created");
        assert_eq!(queue.dropped(), 0);
        drop(queue);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_full_queue_drops_the_least_important_and_counts_it() {
        let folder = scratch("overflow");
        let queue = DurableQueue::open_bounded(&folder.join("queue.db"), 3).unwrap();
        for n in 0..5 {
            queue.add("file.created", json!({"n": n}), None);
        }
        assert_eq!(queue.len().unwrap(), 3);
        assert_eq!(queue.dropped(), 2);
        assert_eq!(queue.read(10).unwrap()[0].details, json!({"n": 2}));
        // An important event pushes a routine one out; a routine one cannot push important ones out.
        for _ in 0..3 {
            queue.add("usb.media_blocked", json!({}), None);
        }
        assert!(queue.read(10).unwrap().iter().all(|event| event.event_type == "usb.media_blocked"));
        queue.add("file.created", json!({"late": true}), None);
        assert!(queue.read(10).unwrap().iter().all(|event| event.event_type == "usb.media_blocked"));
        assert_eq!(queue.dropped(), 6);
        drop(queue);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn self_protection_goes_out_of_turn() {
        let folder = scratch("urgent");
        let queue = DurableQueue::open(&folder.join("queue.db")).unwrap();
        queue.add("file.created", json!({}), None);
        queue.add("usb.volume_connected", json!({}), None);
        assert!(!queue.take_urgent());
        queue.add("agent.tamper.integrity", json!({"files": ["dlp-agent.exe (изменён)"]}), None);
        assert!(queue.take_urgent());
        assert!(!queue.take_urgent());
        let batch = queue.read(2).unwrap();
        assert_eq!(batch[0].event_type, "agent.tamper.integrity");
        assert_eq!(batch[1].event_type, "file.created");
        // Another process of the agent (the watchdog, «--stop») queues into the same file: the sender sees that too.
        let seen = queue.latest_urgent().unwrap();
        assert!(seen > 0);
        let other = DurableQueue::open(&folder.join("queue.db")).unwrap();
        other.add("agent.tamper.killed", json!({"exit_code": 1}), None);
        assert!(queue.latest_urgent().unwrap() > seen);
        assert!(!queue.take_urgent());
        drop(other);
        assert_eq!(default_priority("agent.tamper.stopped"), URGENT);
        assert_eq!(default_priority("agent.policy_error"), 2);
        assert_eq!(default_priority("app.launch_blocked"), 2);
        assert_eq!(default_priority("file.inspected"), 1);
        assert_eq!(default_priority("file.modified"), 0);
        drop(queue);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// The service, its clipboard helper, the watchdog and «--stop» write to the same file from their own processes:
    /// one writing while another does may wait for its turn, never lose its event.
    #[test]
    fn two_writers_of_one_queue_file_both_keep_every_event() {
        let folder = scratch("writers");
        let path = folder.join("queue.db");
        DurableQueue::open(&path).unwrap();
        let writers: Vec<_> = (0..2)
            .map(|writer| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let queue = DurableQueue::open(&path).unwrap();
                    let mut failures = Vec::new();
                    for n in 0..2000 {
                        if let Err(error) = queue.try_add("file.created", json!({"writer": writer, "n": n}), None) {
                            failures.push(error.to_string());
                        }
                        if n % 400 == 0 {
                            // A delivery takes what the server accepted away meanwhile; nothing is taken here.
                            queue.ack(["none"]).unwrap();
                        }
                    }
                    failures
                })
            })
            .collect();
        let failures: Vec<String> = writers.into_iter().flat_map(|writer| writer.join().unwrap()).collect();
        assert!(failures.is_empty(), "{} events lost, the first: {}", failures.len(), failures[0]);
        let queue = DurableQueue::open(&path).unwrap();
        assert_eq!(queue.len().unwrap(), 4000);
        assert_eq!(queue.dropped(), 0);
        drop(queue);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_queue_file_that_is_no_database_or_is_damaged_is_kept_aside_and_replaced() {
        let folder = scratch("damaged");
        let path = folder.join("queue.db");
        // A whole queue is kept as it is.
        {
            let queue = DurableQueue::open(&path).unwrap();
            for n in 0..300 {
                queue.add("file.created", json!({"path": format!(r"C:\Документы\{n}.txt"), "filler": "x".repeat(200)}), None);
            }
        }
        let (queue, replaced) = DurableQueue::open_or_replace(&path).unwrap();
        assert_eq!((replaced, queue.len().unwrap()), (None, 300));
        drop(queue);

        // A page in the middle of the file overwritten (a bad sector): found by the check of every page.
        let mut bytes = std::fs::read(&path).unwrap();
        assert!(bytes.len() > 8 * 4096, "{} bytes", bytes.len());
        bytes[4 * 4096..5 * 4096].fill(0xA5);
        std::fs::write(&path, &bytes).unwrap();
        let (queue, replaced) = DurableQueue::open_or_replace(&path).unwrap();
        let replaced = replaced.expect("the damaged file is replaced");
        assert_eq!(replaced.reason, "damaged");
        assert!(replaced.kept_as.starts_with("queue.db.damaged-"), "{}", replaced.kept_as);
        assert_eq!(std::fs::read(folder.join(&replaced.kept_as)).unwrap(), bytes, "the damaged file is kept as it was");
        assert!(queue.is_empty().unwrap());
        queue.add("agent.queue_reset", json!({"reason": replaced.reason}), None);
        assert_eq!(queue.read(10).unwrap()[0].event_type, "agent.queue_reset");
        drop(queue);

        // Not a database at all.
        std::fs::remove_file(&path).unwrap();
        for journal in ["queue.db-wal", "queue.db-shm"] {
            let _ = std::fs::remove_file(folder.join(journal));
        }
        std::fs::write(&path, b"not a database, written over by something else. ".repeat(200)).unwrap();
        assert!(DurableQueue::open(&path).is_err(), "the queue as it was opened before");
        let (queue, replaced) = DurableQueue::open_or_replace(&path).unwrap();
        assert_eq!(replaced.as_ref().map(|replaced| replaced.reason), Some("not_a_database"));
        queue.add("file.created", json!({}), None);
        assert_eq!(queue.len().unwrap(), 1);
        drop(queue);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_queue_of_the_first_agents_gets_its_priority_column() {
        let folder = scratch("legacy");
        let path = folder.join("queue.db");
        {
            let old = Connection::open(&path).unwrap();
            old.execute_batch(
                "CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,payload BLOB NOT NULL);
                 CREATE TABLE counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL); INSERT INTO counters VALUES('dropped',4);",
            )
            .unwrap();
        }
        let queue = DurableQueue::open(&path).unwrap();
        assert_eq!(queue.dropped(), 4);
        queue.add("file.created", json!({}), None);
        assert_eq!(queue.read(10).unwrap().len(), 1);
        drop(queue);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
