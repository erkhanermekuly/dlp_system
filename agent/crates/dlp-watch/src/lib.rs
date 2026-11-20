//! Screen recording of the University DLP agent (ТЗ 2.1, 7.17, 7.18).
//!
//! * [`orders`] — orders of special control: who is recorded, until when, what must not be recorded;
//! * [`sessions`] — recording of administrators' logon sessions on a protected server and the reports of them;
//! * [`spool`] — the protected folder between the capture helper in a user session and the agent;
//! * [`uploader`] — delivery of frames, journals and copies of files to the server;
//! * [`live`] — live view of the screen for the officer who watches now (the «Контроль» page);
//! * [`supervisor`] — one capture helper in every session that must be recorded, started from the service;
//! * [`capture_session`] — the helper itself: the `--capture-session` mode of the program, inside a user session;
//! * [`picture`], [`screen`], [`indicator`] — the picture of the screen and the sign shown to the person;
//! * [`tap`] — what the channels of the agent hand to special control: extra frames, copies of files, pages;
//! * [`idle`] — how long the person of a session has not touched keyboard or mouse, asked of a probe started
//!   in that session the way the capture helper is (DS-03);
//! * [`wts`] — the logon sessions of the computer.
//!
//! The agent runs four loops of this crate, each on a thread of its own with a connection of its own:
//! [`WatchUploader::run`], [`WatchSupervisor::run`], [`LiveChannel::run`], [`SessionReporter::run`]. Nothing here
//! talks to the person or to the server from the helper: the helper and the agent meet in the `watch` folder only.
//!
//! The files are those of the C# agent this crate replaces (`agent-windows`): `watch.bin`, `sessions.bin` and
//! the `watch` folder with its spool, so an upgraded computer keeps its orders, its session identifiers and
//! what it had not sent yet.

mod acl;
pub mod capture_session;
pub mod idle;
pub mod live;
mod multipart;
pub mod orders;
pub mod picture;
pub mod sessions;
pub mod spool;
pub mod stamp;
pub mod supervisor;
pub mod tap;
pub mod uploader;
pub mod wts;

#[cfg(windows)]
pub mod indicator;
#[cfg(windows)]
mod process;
#[cfg(windows)]
pub mod screen;
#[cfg(windows)]
mod win;

#[cfg(test)]
mod testing;

pub use idle::{idle_probe, user_idle};
/// This program started in another of its modes inside a logon session, and a process watched for its end: the
/// watch over the clipboard (`dlp-clip`) is kept in the session of the person the same way the capture helper was.
#[cfg(windows)]
pub use process::{start_in_session, Process};
pub use live::LiveChannel;
pub use orders::{excluded, matching, next_interval, parse_orders, window_frame_gap, WatchExclusions, WatchOrder, WatchState};
pub use sessions::{LogonSession, SessionPolicy, SessionReporter, SessionState};
pub use spool::{ActivityItem, FrameInfo, RecordingRef, RecordingUnit, ShadowInfo, WatchSpool};
pub use supervisor::WatchSupervisor;
pub use tap::WatchTap;
pub use uploader::{SpoolRouter, WatchUploader};
