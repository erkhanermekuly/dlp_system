//! The memory of the search on this computer (`discovery-index.db`): which files were read at which size and
//! time and what was found in them, and when each task last started. A file not changed since it was read is not
//! read again. The file is the one of the C# agent: an upgraded computer does not read its disks anew.

use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use dlp_core::clock;
use rusqlite::{params, Connection, OptionalExtension};
use time::OffsetDateTime;

pub(crate) struct Index {
    connection: Connection,
}

/// How file names are compared: without regard to case, as Windows does.
pub(crate) fn fold(path: &str) -> String {
    path.to_uppercase()
}

impl Index {
    pub fn open(path: &Path) -> rusqlite::Result<Index> {
        let connection = Connection::open(path)?;
        // The loop that looks for due tasks and a scan may meet at the file.
        connection.busy_timeout(Duration::from_secs(30))?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS files (task TEXT NOT NULL, path TEXT NOT NULL, size INTEGER NOT NULL, modified INTEGER NOT NULL, finding TEXT NOT NULL, PRIMARY KEY (task, path));
             CREATE TABLE IF NOT EXISTS runs (task TEXT NOT NULL PRIMARY KEY, started TEXT NOT NULL);",
        )?;
        Ok(Index { connection })
    }

    /// When the task last started on this computer.
    pub fn last_start(&self, task: &str) -> rusqlite::Result<Option<OffsetDateTime>> {
        let started: Option<String> = self.connection.query_row("SELECT started FROM runs WHERE task=?1", [task], |row| row.get(0)).optional()?;
        Ok(started.and_then(|text| clock::parse(&text)))
    }

    pub fn started(&self, task: &str, when: OffsetDateTime) -> rusqlite::Result<()> {
        self.connection
            .execute("INSERT INTO runs (task, started) VALUES (?1, ?2) ON CONFLICT(task) DO UPDATE SET started=?2", params![task, clock::iso(when)])
            .map(|_| ())
    }

    /// What was found in a file when it was read at this size and time of writing: `Some("")` when nothing was,
    /// `None` when the file was not read or has changed since.
    pub fn kept(&self, task: &str, path: &str, size: u64, modified: i64) -> rusqlite::Result<Option<String>> {
        self.connection
            .prepare_cached("SELECT finding FROM files WHERE task=?1 AND path=?2 AND size=?3 AND modified=?4")?
            .query_row(params![task, path, size as i64, modified], |row| row.get(0))
            .optional()
    }

    pub fn keep(&self, task: &str, path: &str, size: u64, modified: i64, finding: &str) -> rusqlite::Result<()> {
        self.connection
            .prepare_cached(
                "INSERT INTO files (task, path, size, modified, finding) VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(task, path) DO UPDATE SET size=?3, modified=?4, finding=?5",
            )?
            .execute(params![task, path, size as i64, modified, finding])
            .map(|_| ())
    }

    /// Forgets the files of a task that a complete scan did not meet: they are gone. `seen`: the paths met, folded.
    pub fn forget_gone(&self, task: &str, seen: &HashSet<String>) -> rusqlite::Result<()> {
        let gone: Vec<String> = {
            let mut known = self.connection.prepare("SELECT path FROM files WHERE task=?1")?;
            let paths = known.query_map([task], |row| row.get::<_, String>(0))?;
            let mut gone = Vec::new();
            for path in paths {
                let path = path?;
                if !seen.contains(&fold(&path)) {
                    gone.push(path);
                }
            }
            gone
        };
        for path in gone {
            self.connection.execute("DELETE FROM files WHERE task=?1 AND path=?2", params![task, path])?;
        }
        Ok(())
    }
}
