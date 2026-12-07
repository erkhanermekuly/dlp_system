//! `dlp-agent.exe` — the agent of University DLP (ТЗ 2.1, 7.4).
//!
//! One program in several modes:
//!
//! * no arguments — the agent: the Windows service `UniversityDlpAgent`, or a plain process when started by hand;
//! * `--guard` — the watchdog service `UniversityDlpGuard` that restarts the agent when it ends abnormally (SP-02);
//! * `--authorize-uninstall` — Windows Installer's LocalSystem action for removal ordered from the console;
//!   older installed MSI packages use the `--stop` alias.
//! * `--capture-session <pid>` — the helper the agent starts of itself inside a user session to record the
//!   screen under an order of special control (7.18);
//! * `--clipboard-guard <pid>` — the helper the service keeps inside the session of the person: it watches the
//!   clipboard while the desktop application of an AI service is in front (see `dlp-clip`);
//! * `--ai-applications` — the applications of AI services the agent knows, those running now, what is in front;
//! * `--ocr-image` — reads the text of a picture given on the input with the OCR of Windows, for the content module;
//! * `--idle-probe` — started by the service inside the session of the person: tells, by its exit code, how long
//!   ago they last touched the keyboard or the mouse (the search for data at rest waits while they work);
//! * `--print-journal` — the last printed documents as the agent reads them from the journal of the print service;
//! * `--devices` — the phones, Bluetooth devices and disc drives present now (US-08);
//! * `--commands-journal` — the last commands the agent finds in the journals of PowerShell and of security (PV-07);
//! * `--self-test`, `--test-notice`, `--version` — checks an administrator runs on a workstation.

mod channels;
mod clipboard;
#[cfg(windows)]
mod defender;
#[cfg(windows)]
mod defender_status;
mod downloads;
mod exchange;
mod commands;
mod extension_watch;
mod fileetw;
mod files;
mod printing;
mod ransomware;
mod releases;
mod selftest;
mod service;
mod settings;
mod uninstall;
#[cfg(test)]
mod testing;
mod volumes;
mod watermark;
mod worker;

use std::path::Path;
use std::sync::Arc;

use dlp_core::queue::{self, DurableQueue};
use dlp_core::{fsx, logging, notice, texts, AGENT_VERSION, GUARD_SERVICE_NAME, SERVICE_NAME};
use serde_json::json;

/// A stop asked through the service control manager is obeyed for a removal ordered from the
/// console or a verified update. Otherwise the attempt is reported, out
/// of turn, and the service keeps working.
fn stop_decision(root: &Path, kind: &'static str) -> service::StopDecision {
    let root = root.to_path_buf();
    Arc::new(move || {
        if dlp_protect::authorize::granted(&root) {
            return true;
        }
        match DurableQueue::open(&root.join("queue.db")) {
            Ok(queue) => dlp_protect::tamper(&queue::emitter(&Arc::new(queue)), kind, json!({"reason": "stop_requested_without_authorisation"})),
            Err(error) => log::warn!("An attempt to stop the service was not recorded ({})", error.kind()),
        }
        log::warn!("A request to stop the service was refused: it was not authorised");
        false
    })
}

fn hosted(name: &'static str, journal: &str, kind: &'static str, body: service::Body) -> i32 {
    let root = fsx::data_root();
    if let Err(error) = std::fs::create_dir_all(&root) {
        eprintln!("The data folder cannot be made ({})", error.kind());
        return 1;
    }
    // The service keeps its data for the computer alone: a folder somebody made beforehand, or one in a place
    // where the users of the computer may read, is taken over before anything is written to it (AG-04).
    let taken = dlp_core::session::is_system().then(|| {
        // The folder the installer makes is closed as well when the data are kept elsewhere: nobody is to find it
        // open, or his own, the day the setting is taken back.
        let standard = fsx::standard_root();
        if standard != root && standard.is_dir() {
            let _ = dlp_protect::folder::take(&standard);
        }
        // The settings the installer wrote (the enrolment token among them, until the computer has registered).
        let _ = dlp_protect::folder::take_key(dlp_protect::folder::SETTINGS_KEY);
        dlp_protect::folder::take(&root)
    });
    logging::start(Some(&root), journal, true);
    log::info!("{name} {AGENT_VERSION} starts");
    match taken {
        None | Some(Ok(dlp_protect::folder::Taken::Nothing)) => {}
        Some(Ok(dlp_protect::folder::Taken::Over { owner, inside, links, failed })) => {
            if dlp_protect::folder::closed(&format!("O:{owner}D:P(A;;FA;;;SY)")) {
                log::info!("The data folder was closed to the users of the computer ({inside} entries inside, {failed} not reached)");
            } else {
                log::warn!(
                    "The data folder was owned by {owner}, not by the computer: it was taken over ({inside} entries inside, {links} links removed, {failed} not reached)"
                );
            }
        }
        Some(Err(error)) => log::error!("The data folder could not be closed to the users of the computer ({})", error.kind()),
    }
    if name == SERVICE_NAME && dlp_core::session::is_system() {
        dlp_protect::authorize::revoke_previous_removal(&root);
    }
    match service::host(name, body, stop_decision(&root, kind)) {
        Ok((_, code)) => code as i32,
        Err(error) => {
            log::error!("The service could not run: {error}");
            1
        }
    }
}

/// The watchdog (SP-02): it restarts the agent when it ends abnormally and reports that; and it stands by an
/// update on probation — when the new version never confirms itself and the script that installed it is gone
/// (the computer was restarted meanwhile), the watchdog starts the way back to the previous version (AG-07).
fn watchdog(stop: dlp_core::stop::StopToken) -> u32 {
    if !dlp_core::session::is_system() {
        log::warn!("The watchdog requires the LocalSystem service account");
        return 1;
    }
    let root = fsx::data_root();
    let probation = {
        let (root, stop) = (root.clone(), stop.clone());
        std::thread::spawn(move || {
            let settings = dlp_identity::update::Settings::from_env();
            let authorize = || dlp_protect::authorize::grant(&root, 20, dlp_protect::authorize::UPDATE, "watchdog");
            dlp_identity::update::watch_probation(&root, &settings, &stop, &authorize);
        })
    };
    dlp_protect::guard::run(&root, &stop);
    let _ = probation.join();
    0
}

fn test_notice() -> i32 {
    // An administrator's check on a workstation: one short notice in the session of the console.
    std::env::set_var("DLP_USER_NOTICES_ENABLED", "true");
    let shown = notice::show("University DLP", &texts::say("Проверка уведомлений агента. Это сообщение закроется автоматически.", &[]), 4);
    println!("{}", if shown { "PASS: notice sent to the active console session" } else { "FAIL: no active console session or the message API refused the request" });
    i32::from(!shown)
}

#[cfg(windows)]
fn print_journal() -> i32 {
    printing::show(&printing::WindowsJournal)
}

/// `dlp-agent --devices`: the devices of the watched classes present now (a check for the installer).
#[cfg(windows)]
fn devices() -> i32 {
    use dlp_media::devices::DeviceSource;
    match dlp_media::devices::WindowsDevices.present() {
        Ok(found) => {
            for device in found.into_iter().filter(dlp_media::devices::watched) {
                println!("{}	{}	{}", dlp_media::devices::kind(&device.class).unwrap_or("other"), device.name, device.id);
            }
            0
        }
        Err(error) => {
            eprintln!("dlp-agent: {error}");
            1
        }
    }
}

/// `dlp-agent --commands-journal`: the last commands in the journals, as the agent reads them (a check for the installer).
#[cfg(windows)]
fn commands_journal() -> i32 {
    use commands::Journals;
    let journals = commands::WindowsJournals;
    let mut code = 0;
    for (channel, query) in [(commands::POWERSHELL, "*[System[(EventID=4104)]]"), (commands::SECURITY, "*[System[(EventID=4688)]]")] {
        match journals.read(channel, query, true, 20) {
            Ok(events) => {
                let found: Vec<_> = events.iter().filter_map(|xml| commands::parse(xml)).take(5).collect();
                if found.is_empty() {
                    println!("{channel}: no commands");
                }
                for command in found {
                    let user = if command.user.starts_with("S-1-") { journals.account(&command.user).unwrap_or_else(|| command.user.clone()) } else { command.user.clone() };
                    println!("{}", commands::details(&command, &user));
                }
            }
            Err(error) => {
                eprintln!("{channel}: {error}");
                code = 1;
            }
        }
    }
    code
}

#[cfg(not(windows))]
fn devices() -> i32 {
    eprintln!("dlp-agent: devices are listed on Windows only");
    2
}

#[cfg(not(windows))]
fn commands_journal() -> i32 {
    eprintln!("dlp-agent: the journals of commands are read on Windows only");
    2
}

#[cfg(not(windows))]
fn print_journal() -> i32 {
    eprintln!("dlp-agent: the print journal is read on Windows only");
    2
}

fn main() {
    // The probe of the idle time answers by its exit code: it runs before anything that could end the process
    // with a code of its own.
    if std::env::args().nth(1).as_deref() == Some(dlp_watch::idle::PROBE_ARGUMENT) {
        std::process::exit(dlp_watch::idle_probe());
    }
    // The settings of the group policy and of the installer, before anything reads them.
    settings::load();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let second = arguments.get(1).map(String::as_str);
    let code = match arguments.first().map(String::as_str) {
        None => hosted(SERVICE_NAME, "agent.log", "stopped", Arc::new(worker::run)),
        Some("--guard") => hosted(GUARD_SERVICE_NAME, "guard.log", "guard_stopped", Arc::new(watchdog)),
        Some("--authorize-uninstall" | "--stop") => uninstall::authorize_installer(&fsx::data_root()),
        Some("--unlock") => dlp_protect::cli::deny(&fsx::data_root(), false, "console_only"),
        Some("--capture-session") => match second.and_then(|process| process.parse::<u32>().ok()) {
            Some(process) => dlp_watch::capture_session::run(process),
            None => 2,
        },
        Some(dlp_clip::HELPER_ARGUMENT) => match second.and_then(|process| process.parse::<u32>().ok()) {
            Some(agent) => clipboard::helper(agent, arguments.get(2).map(String::as_str)),
            None => 2,
        },
        #[cfg(windows)]
        Some(watermark::HELPER_ARGUMENT) => match second.and_then(|process| process.parse::<u32>().ok()) {
            Some(agent) => watermark::helper(agent),
            None => 2,
        },
        Some("--ai-applications") => clipboard::show(),
        Some("--ocr-image") => dlp_content::ocr::serve_stdin(),
        Some("--print-journal") => print_journal(),
        Some("--devices") => devices(),
        Some("--commands-journal") => commands_journal(),
        Some("--self-test") => selftest::run(),
        Some("--test-notice") => test_notice(),
        Some("--version") => {
            println!("dlp-agent {AGENT_VERSION}");
            0
        }
        Some(other) => {
            eprintln!("dlp-agent: unknown mode {other}");
            2
        }
    };
    std::process::exit(code);
}
