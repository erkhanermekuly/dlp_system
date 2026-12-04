//! The watch of the University DLP agent over copied text and the clipboard of desktop applications of AI services
//! (ТЗ 2.1, WB-05: personal data, accounts and confidential documents must not reach an AI chat).
//!
//! In a browser the extension of University DLP checks what is pasted and sent to an AI service. The desktop
//! applications of the same services — ChatGPT, Codex, Claude, Copilot, Perplexity, DeepSeek, and whatever an
//! installation names — are no pages: the extension does not see them. What reaches them comes, almost always,
//! over the clipboard: a text copied from a document, a file copied in Explorer, a screenshot. So the agent
//! watches the clipboard while such an application is in front of the person:
//!
//! * the text, the files and the picture on the clipboard are judged by the rules of the channel «web» for the
//!   site of the service (`chatgpt.com` for ChatGPT): one rule covers the site and the application;
//! * content a rule refuses is taken off the clipboard before it can be pasted, the person is told why, and the
//!   event names the application, what was found and the rule — never the content;
//! * in any other program the content is on the clipboard again: only the AI application never saw it.
//!
//! What this does not see, and what the documentation says so about: text typed by hand into the application,
//! and files handed to it by its own file dialog or dragged into its window. Where that matters, the application
//! itself is forbidden by a rule of the channel «app» (it is in the catalogue of programs) and the service is used
//! in the browser, where the extension checks typed text and files as well.
//!
//! * [`apps`] — which program is in front: an AI application, a passing window of Windows, something else;
//! * [`clip`] — the content of the clipboard that is judged;
//! * [`guard`] — the decisions, apart from Windows;
//! * [`judge`] — the rules, asked through the decider of the browser gate;
//! * [`run`] — the watch itself, in the session of the person.
//!
//! The clipboard belongs to the session of the person. An agent started by a person watches it itself; the
//! service (session 0) keeps this program running in the session of the console with `--clipboard-guard`.

pub mod apps;
pub mod clip;
pub mod guard;
pub mod judge;
pub mod saved;
#[cfg(any(windows, test))]
mod html;

#[cfg(windows)]
mod desk;
#[cfg(windows)]
mod updates;

use std::path::Path;
use std::time::{Duration, Instant};

use dlp_core::stop::StopToken;
use dlp_gate::Decider;

pub use apps::{Application, Extras, Front};
pub use clip::Clip;
pub use guard::{Desk, Guard, Judge, Put};
pub use judge::ContentJudge;
pub use saved::SavedShots;

/// What the agent tells the server it can do: the clipboard is watched for the desktop applications of AI services.
pub const CAPABILITY: &str = "clipboard.ai";
/// The agent can inspect new copied text and clear a copy refused by the clipboard policy.
pub const COPY_CAPABILITY: &str = "clipboard.copy";
/// And screenshots are judged by the rules of the channel «screen»: on the clipboard and in the screenshot folders.
pub const SCREEN_CAPABILITY: &str = "screen.capture";
/// How often the screenshot folders are looked at.
const SAVED_LOOK: Duration = Duration::from_secs(2);
/// The argument of the program that makes it the watch inside the session of a person; the number of the agent
/// process follows it.
pub const HELPER_ARGUMENT: &str = "--clipboard-guard";
/// `keep`: the history of the clipboard (Win+V) is left alone when a content is refused.
pub const HISTORY_SWITCH: &str = "DLP_CLIPBOARD_HISTORY";

/// How often the desktop is looked at while a rule concerns the clipboard, and while none does.
const LOOK: Duration = Duration::from_millis(40);
#[cfg(windows)]
const COPY_LOOK: Duration = Duration::from_millis(10);
const IDLE: Duration = Duration::from_millis(1000);

/// Whether the clipboard can be watched on this system.
pub fn available() -> bool {
    cfg!(windows)
}

/// Whether what was refused is also taken out of the history of the clipboard.
pub fn clears_history() -> bool {
    !std::env::var(HISTORY_SWITCH).is_ok_and(|value| value.trim().eq_ignore_ascii_case("keep"))
}

/// The program in front of the person right now, as the watch sees it (a check for the installer).
#[cfg(windows)]
pub fn front_now() -> Front {
    desk::WindowsDesk::new(Extras::configured(), false).front()
}

/// Watches the clipboard of the session this thread runs in until the agent stops; what is kept off the
/// clipboard at that moment is given back.
///
/// `decider`: the rules, the content module, the way events are reported. `data_root`: the folder of the agent's
/// data, for a picture while it is read. `tell`: how the person is told that something was taken away.
#[cfg(windows)]
pub fn run(decider: Decider, data_root: &Path, tell: impl Fn(&str) + Send + Sync + 'static, stop: &StopToken) {
    run_with_ready(decider, data_root, tell, stop, || {});
}

/// Like `run`, with a signal from the thread that first checks copied text.
#[cfg(windows)]
pub fn run_with_ready(
    decider: Decider,
    data_root: &Path,
    tell: impl Fn(&str) + Send + Sync + 'static,
    stop: &StopToken,
    ready: impl Fn() + Send + Sync + 'static,
) {
    let desk = desk::WindowsDesk::new(Extras::configured(), clears_history());
    let judge = ContentJudge::in_session(decider, data_root, stop.clone(), dlp_core::session::current_session());
    let copied = guard::CopyUpdates::default();
    let tell = std::sync::Arc::new(tell);
    let copy_tell = tell.clone();
    let copy_stop = stop.clone();
    let copy_judge = judge.clone();
    let copy_updates = copied.clone();
    let ready = std::sync::Arc::new(ready);
    let copy_ready = ready.clone();
    // OCR and file inspection can wait on a separate process. Observe text updates independently while they run.
    let copy_worker = std::thread::Builder::new().name("clipboard-text".into()).spawn(move || {
        let desk = desk::WindowsDesk::new(Extras::default(), clears_history());
        let mut copies = Guard::new(desk, copy_judge, move |message| copy_tell(message)).with_updates(copy_updates);
        let listener = updates::Listener::new();
        if listener.is_none() {
            log::debug!("Clipboard change notifications are unavailable; checking its sequence on a timer");
        }
        copies.watch_copy();
        copy_ready();
        while !copy_stop.stopped() {
            let watching = copies.copies();
            let notified = match (watching, &listener) {
                (true, Some(listener)) => listener.wait(COPY_LOOK),
                _ => {
                    if copy_stop.wait(if watching { COPY_LOOK } else { IDLE }) {
                        break;
                    }
                    listener.as_ref().is_some_and(|listener| listener.wait(Duration::ZERO))
                }
            };
            if !copy_stop.stopped() {
                copies.watch_copy_notified(notified);
            }
        }
    });
    if let Err(error) = &copy_worker {
        log::warn!("The separate watch over copied text could not be started ({})", error.kind());
    }
    let mut guard = Guard::new(desk, judge, move |message| tell(message)).with_updates(copied);
    if copy_worker.is_err() {
        guard.watch_copy();
        ready();
    }
    let mut saved = SavedShots::new(dlp_core::session::screenshot_folders());
    log::info!("Screenshot folders watched: {}", saved.folders().len());
    let mut looked = Instant::now();
    loop {
        // Copied text is checked promptly even outside known desktop applications.
        let pause = if copy_worker.is_err() && guard.copies() { COPY_LOOK } else if guard.watching() { LOOK } else { IDLE };
        if stop.wait(pause) {
            break;
        }
        if guard.watching() {
            guard.step(Instant::now());
        }
        if guard.screens() && looked.elapsed() >= SAVED_LOOK {
            looked = Instant::now();
            saved.step(|path| guard.judge().judge_saved(path), |message| guard.say(message));
        }
    }
    guard.finish();
    if let Ok(worker) = copy_worker {
        let _ = worker.join();
    }
}

/// The clipboard is watched on Windows only (stage 1).
#[cfg(not(windows))]
pub fn run(_decider: Decider, _data_root: &Path, _tell: impl Fn(&str) + Send + 'static, stop: &StopToken) {
    while !stop.wait(Duration::from_secs(3600)) {}
    let _ = (LOOK, IDLE, SAVED_LOOK, Instant::now());
}
