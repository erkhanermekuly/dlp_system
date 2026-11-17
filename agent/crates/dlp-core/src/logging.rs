//! The journal of the agent: what it did and what went wrong, for the administrator of the computer. Never
//! secrets and never the content of documents (AG-11): callers log kinds of errors and counts, not values.
//!
//! Lines go to the console when there is one and to `agent.log` in the data folder (one previous file is kept
//! when it grows past 5 MiB).

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use log::{Level, LevelFilter, Log, Metadata, Record};

use crate::clock;

const MAX_BYTES: u64 = 5 << 20;

struct Journal {
    file: Mutex<Option<(File, PathBuf, u64)>>,
    console: bool,
}

impl Journal {
    fn write(&self, line: &str) {
        let mut guard = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let Some((file, path, size)) = guard.as_mut() else { return };
        if *size > MAX_BYTES {
            let previous = path.with_extension("log.1");
            let _ = fs::remove_file(&previous);
            let _ = fs::rename(&*path, &previous);
            match OpenOptions::new().create(true).append(true).open(&*path) {
                Ok(fresh) => {
                    *file = fresh;
                    *size = 0;
                }
                Err(_) => return,
            }
        }
        if file.write_all(line.as_bytes()).is_ok() {
            *size += line.len() as u64;
        }
    }
}

impl Log for Journal {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= Level::Info
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = format!("{} {:<5} {}\r\n", clock::now_iso(), record.level(), record.args());
        if self.console {
            eprint!("{line}");
        }
        self.write(&line);
    }

    fn flush(&self) {
        if let Some((file, _, _)) = self.file.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            let _ = file.flush();
        }
    }
}

/// Starts the journal. `folder`: where `agent.log` is kept (`None`: console only). Safe to call once per process;
/// a second call is ignored.
pub fn start(folder: Option<&Path>, name: &str, console: bool) {
    let file = folder.and_then(|folder| {
        let path = folder.join(name);
        let file = OpenOptions::new().create(true).append(true).open(&path).ok()?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Some((file, path, size))
    });
    let journal = Journal { file: Mutex::new(file), console };
    if log::set_boxed_logger(Box::new(journal)).is_ok() {
        log::set_max_level(LevelFilter::Info);
    }
}

/// What a failed exchange with the server is logged as: enough to tell a refused connection, a TLS problem or an
/// HTTP status apart, without anything that could hold a secret.
pub fn describe(error: &(dyn std::error::Error + 'static)) -> String {
    let text = error.to_string();
    let mut short: String = text.chars().take(300).collect();
    if let Some(cause) = error.source() {
        let cause: String = cause.to_string().chars().take(200).collect();
        if !short.contains(&cause) {
            short.push_str(&format!(" ({cause})"));
        }
    }
    short
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_is_described_with_its_cause_and_without_end() {
        let inner = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "connection refused");
        let outer = std::io::Error::other(inner);
        assert!(describe(&outer).contains("connection refused"));
        let long = std::io::Error::other("x".repeat(5000));
        assert!(describe(&long).len() <= 300);
    }
}
