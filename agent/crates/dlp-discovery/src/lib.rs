//! Search for protected data at rest (ТЗ 2.1, DS-01 … DS-03).
//!
//! The server names the places — all local disks, folders, network shares — and when to look; the tasks arrive
//! with the policies ([`parse_tasks`]). A [`DiscoveryRunner`] runs each task when it is due ([`due`]): it opens a
//! run on the server, has a [`DiscoveryScanner`] walk the places in the background at the lowest priority,
//! sends what was found in batches and closes the run. The scan waits while the person works at the computer
//! ([`user_idle`]) and stops when the server withdraws the task.
//!
//! The scanner does not read documents: each file worth reading is handed to the analysis of content
//! (`dlp_core::content::ContentAnalysis`), the way a file written to a removable medium is. What leaves the
//! computer is where something was found, what kind of data, who owns the file and who may read it
//! ([`access()`]) — never its content.
//!
//! The index of files already read (`discovery-index.db`) is the one of the C# agent this crate replaces: an
//! upgraded computer does not read its disks anew.
//!
//! In the main program:
//!
//! ```text
//! let scanner = DiscoveryScanner::new(&data_root, analysis);
//! let runner = Arc::new(DiscoveryRunner::new(scanner, client, emit));
//! thread::spawn({ let runner = runner.clone(); let stop = stop.clone(); move || runner.run(&stop) });
//! // after every answer of the server with the policies:
//! runner.update(parse_tasks(&answer));
//! ```

mod access;
mod idle;
mod index;
// The rules of Windows files; read where there are such files, and checked everywhere.
#[cfg(any(windows, test))]
mod rules;
mod runner;
mod scanner;
mod task;
#[cfg(test)]
mod testing;
mod walk;

pub use access::{access, Access, MAX_READERS};
pub use idle::user_idle;
pub use runner::DiscoveryRunner;
pub use scanner::{Classification, DiscoveryScanner, Finding, Progress, ScanError, State};
pub use task::{due, last_slot, local, parse_tasks, TaskInfo, ALL_FIXED_DRIVES};

/// What the agent tells the server it can do, among its capabilities.
pub const CAPABILITY: &str = "discovery.scan";
