//! `dlp-agent.exe --stop [password]` and `--unlock [password]` (ТЗ 2.1, SP-01, AG-08): the way an installer or
//! an administrator passes the password gate. The main program only dispatches here and exits with the code.
//!
//! Both read the gate kept in the data folder, so they work without the server and whether or not the service
//! runs; what they report goes into the queue file the running service uses and is sent by it.
//!
//! Exit codes: 0 — authorised (`AUTHORIZED` on the standard output; for `--stop` both services are stopped);
//! 1 — refused (`DENIED: …` on the error output, and the attempt is reported); 2 — authorised, but it could not
//! be carried out (`FAILED: …` on the error output: the caller is not an administrator, or a service did not
//! stop).

use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use dlp_core::queue::{DurableQueue, URGENT};
use dlp_core::{clock, session, texts, GUARD_SERVICE_NAME, SERVICE_NAME};

use crate::authorize;
use crate::gate::Gate;
use crate::service::{self, RunState, ServiceManager, ACCESS_DENIED, DOES_NOT_EXIST};

/// How long a stop is authorised: enough for an installer to stop, replace or remove the agent.
const STOP_MINUTES: u32 = 10;
/// How long a maintenance is authorised.
const MAINTENANCE_MINUTES: u32 = 15;

const AUTHORISED: i32 = 0;
const DENIED: i32 = 1;
const FAILED: i32 = 2;

const DENIED_TEXT: &str = "Остановить или удалить агент можно только с паролем администратора DLP или по разрешению из консоли.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Command {
    Stop,
    Unlock,
}

/// How long the services are given to stop, and how often their state is asked.
struct Patience {
    wait: Duration,
    step: Duration,
}

/// `--stop [password]`: passes the gate, authorises the stop for ten minutes and stops the watchdog and the
/// agent. Returns the exit code of the process.
pub fn stop(root: &Path, password: Option<&str>) -> i32 {
    let patience = Patience { wait: Duration::from_secs(20), step: Duration::from_millis(250) };
    run(Command::Stop, root, password, service::system().as_ref(), &patience, &account(), &mut io::stdout(), &mut io::stderr())
}

/// `--unlock [password]`: passes the gate and authorises fifteen minutes of maintenance; nothing is stopped.
/// Returns the exit code of the process.
pub fn unlock(root: &Path, password: Option<&str>) -> i32 {
    let patience = Patience { wait: Duration::ZERO, step: Duration::ZERO };
    run(Command::Unlock, root, password, service::system().as_ref(), &patience, &account(), &mut io::stdout(), &mut io::stderr())
}

/// The account that runs the command, as the C# agent named it in the event.
fn account() -> String {
    std::env::var("USERNAME").unwrap_or_default()
}

/// Queues an event for the running service to send. A queue that cannot be written (the caller has no right to
/// the data folder) loses the event; the command itself does not fail for that.
fn report(root: &Path, event_type: &str, details: Value, priority: i32) {
    if let Ok(queue) = DurableQueue::open(&root.join("queue.db")) {
        queue.set_user_provider(session::interactive_user);
        let _ = queue.try_add(event_type, details, Some(priority));
    }
}

#[allow(clippy::too_many_arguments)]
fn run(
    command: Command,
    root: &Path,
    password: Option<&str>,
    services: &dyn ServiceManager,
    patience: &Patience,
    account: &str,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let (purpose, minutes, refusal) = match command {
        Command::Stop => ("stop", STOP_MINUTES, "agent.tamper.uninstall_denied"),
        Command::Unlock => ("maintenance", MAINTENANCE_MINUTES, "agent.tamper.unlock_denied"),
    };
    let by = match Gate::read(root).admit(password, clock::now()) {
        Ok(by) => by,
        Err(reason) => {
            // A wrong or missing password with no permission from the console: reported, out of turn, then refused.
            report(root, refusal, json!({"reason": reason, "by": account}), URGENT);
            let _ = writeln!(err, "DENIED: {}", texts::say(DENIED_TEXT, &[]));
            return DENIED;
        }
    };
    if let Err(error) = authorize::grant(root, minutes, purpose, by) {
        let _ = writeln!(err, "FAILED: the authorisation could not be recorded in the data folder of the agent ({})", error.kind());
        return FAILED;
    }
    report(root, "agent.stop_authorized", json!({"purpose": purpose, "by": by}), 2);
    if command == Command::Stop {
        if let Err(reason) = stop_services(services, patience) {
            let _ = writeln!(err, "FAILED: {reason}");
            return FAILED;
        }
    }
    // The services open their descriptors themselves when they see the authorisation or stop under it. When
    // neither runs, this caller may have the right to (an installer works as the system account) and needs them
    // open; an administrator at a prompt has not, and nothing is lost by trying.
    for name in [GUARD_SERVICE_NAME, SERVICE_NAME] {
        if services.descriptor(name).is_some_and(|descriptor| !service::same_access(&descriptor, service::RELEASED_SDDL)) {
            service::release(services, name);
        }
    }
    let _ = writeln!(out, "AUTHORIZED");
    AUTHORISED
}

/// Stops the watchdog first — it would start the agent again — and then the agent.
fn stop_services(services: &dyn ServiceManager, patience: &Patience) -> Result<(), String> {
    let deadline = Instant::now() + patience.wait;
    for name in [GUARD_SERVICE_NAME, SERVICE_NAME] {
        let mut asked = false;
        loop {
            match services.status(name).state {
                RunState::Stopped | RunState::Missing => break,
                RunState::Stopping => {}
                RunState::Running | RunState::Starting | RunState::Unknown if !asked => {
                    match services.stop(name) {
                        Ok(()) => asked = true,
                        Err(DOES_NOT_EXIST) => break,
                        Err(ACCESS_DENIED) => return Err(format!("stopping the service {name} needs the rights of an administrator")),
                        // A service that is still starting cannot take the control yet: asked again at the next step.
                        Err(_) => {}
                    }
                }
                RunState::Running | RunState::Starting | RunState::Unknown => {}
            }
            if Instant::now() >= deadline {
                return Err(format!("the service {name} did not stop in {} s", patience.wait.as_secs()));
            }
            std::thread::sleep(patience.step);
        }
    }
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::service::fake::{Service, Services};
    use crate::service::{HARDENED_SDDL, RELEASED_SDDL};
    use crate::testing::Scratch;
    use dlp_core::fsx;
    use dlp_core::queue::Telemetry;

    const BINARY: &str = r#""C:\Program Files\UniversityDlp\dlp-agent.exe""#;
    const PASSWORD: &str = "пароль-удаления-12";

    /// A data folder whose gate holds the password above (hashed as in the checks of the gate).
    fn locked(scratch: &Scratch, allowed_until: &str) {
        let kept = json!({
            "password": {"salt": "AAECAwQFBgcICQoLDA0ODw==", "iterations": 200000, "hash": "oafNCRvXT+Ly7jjRvt3Yq9XVFWRilJQOqk7m7FUSf78="},
            "uninstall_allowed_until": allowed_until,
        });
        fsx::write_protected(&scratch.path().join("protection.bin"), kept.to_string().as_bytes()).unwrap();
    }

    fn installed() -> Services {
        Services::with(&[(SERVICE_NAME, Service::running(BINARY)), (GUARD_SERVICE_NAME, Service::running(BINARY))])
    }

    struct Outcome {
        code: i32,
        out: String,
        err: String,
    }

    fn call(command: Command, scratch: &Scratch, password: Option<&str>, services: &Services) -> Outcome {
        let patience = Patience { wait: Duration::from_millis(200), step: Duration::from_millis(10) };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(command, scratch.path(), password, services, &patience, "student", &mut out, &mut err);
        Outcome { code, out: String::from_utf8(out).unwrap(), err: String::from_utf8(err).unwrap() }
    }

    /// The events in the queue of the data folder, each with the priority it was queued with.
    fn queued(scratch: &Scratch) -> Vec<(Telemetry, i32)> {
        let file = scratch.path().join("queue.db");
        let events = DurableQueue::open(&file).unwrap().read(100).unwrap();
        let rows = rusqlite::Connection::open(&file).unwrap();
        events
            .into_iter()
            .map(|event| {
                let priority = rows.query_row("SELECT priority FROM events WHERE id=?1", [&event.event_id], |row| row.get(0)).unwrap();
                (event, priority)
            })
            .collect()
    }

    #[test]
    fn a_stop_without_the_password_is_refused_and_reported_out_of_turn() {
        let scratch = Scratch::new("cli-denied");
        locked(&scratch, "");
        let services = installed();
        // The running service holds the queue file open, with a routine event waiting in it.
        let agents_queue = DurableQueue::open(&scratch.path().join("queue.db")).unwrap();
        agents_queue.add("file.created", json!({"path": "a.txt"}), None);
        assert!(!agents_queue.take_urgent());

        let refused = call(Command::Stop, &scratch, None, &services);
        assert_eq!(refused.code, 1);
        assert_eq!(refused.out, "");
        // The refusal is told in the language of the person; the text has its translations.
        assert_eq!(refused.err.trim_end(), format!("DENIED: {}", texts::say(DENIED_TEXT, &[])));
        assert!(texts::say_in("en", DENIED_TEXT, &[]).starts_with("The agent can be stopped or removed only with the password"));
        let wrong = call(Command::Stop, &scratch, Some("guess"), &services);
        assert_eq!(wrong.code, 1);
        let unlock = call(Command::Unlock, &scratch, Some("guess"), &services);
        assert_eq!(unlock.code, 1);
        assert!(unlock.err.starts_with("DENIED: "));

        // Nothing was stopped, nothing was authorised.
        assert!(services.take_calls().is_empty());
        assert!(!authorize::granted(scratch.path()));
        // The running service reads the attempts before its routine event: priority 3, sent out of turn.
        let waiting = agents_queue.read(10).unwrap();
        assert_eq!(waiting.iter().map(|event| event.event_type.as_str()).collect::<Vec<_>>(), [
            "agent.tamper.uninstall_denied",
            "agent.tamper.uninstall_denied",
            "agent.tamper.unlock_denied",
            "file.created",
        ]);
        assert_eq!(waiting[0].details, json!({"reason": "no_password", "by": "student"}));
        assert_eq!(waiting[1].details, json!({"reason": "wrong_password", "by": "student"}));
        assert_eq!(waiting[2].details, json!({"reason": "wrong_password", "by": "student"}));
        drop(agents_queue);
        assert_eq!(queued(&scratch).iter().map(|event| event.1).collect::<Vec<_>>(), [URGENT, URGENT, URGENT, 0]);
    }

    #[test]
    fn a_stop_with_the_password_is_authorised_and_stops_the_watchdog_and_then_the_agent() {
        let scratch = Scratch::new("cli-stop");
        locked(&scratch, "");
        let services = installed();
        let stopped = call(Command::Stop, &scratch, Some(PASSWORD), &services);
        assert_eq!((stopped.code, stopped.out.trim_end(), stopped.err.as_str()), (0, "AUTHORIZED", ""));
        let calls = services.take_calls();
        assert_eq!(calls[..2], ["stop UniversityDlpGuard", "stop UniversityDlpAgent"]);
        assert_eq!(services.status(SERVICE_NAME).state, RunState::Stopped);
        assert_eq!(services.status(GUARD_SERVICE_NAME).state, RunState::Stopped);

        let grant = authorize::current(scratch.path()).unwrap();
        assert_eq!((grant.purpose.as_str(), grant.by.as_str()), ("stop", "password"));
        assert!(grant.until <= clock::now() + time::Duration::minutes(10));

        let events = queued(&scratch);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0.event_type, "agent.stop_authorized");
        assert_eq!(events[0].0.details, json!({"purpose": "stop", "by": "password"}));
        assert_eq!(events[0].1, 2, "an authorised stop is not an attempt: it is not sent out of turn");
    }

    #[test]
    fn a_permission_from_the_console_or_the_absence_of_a_password_authorises_too() {
        let scratch = Scratch::new("cli-permission");
        locked(&scratch, &clock::iso(clock::now() + time::Duration::minutes(30)));
        let nothing = Services::default();
        // No service is installed (or none runs): there is nothing to stop, and the stop is still authorised.
        let permitted = call(Command::Stop, &scratch, None, &nothing);
        assert_eq!((permitted.code, permitted.out.trim_end()), (0, "AUTHORIZED"));
        assert_eq!(authorize::current(scratch.path()).unwrap().by, "console_permission");
        assert!(nothing.take_calls().is_empty());

        // No password was ever set: the ordinary right of an administrator decides, as with the C# agent.
        let scratch = Scratch::new("cli-open");
        let services = installed();
        let open = call(Command::Unlock, &scratch, None, &services);
        assert_eq!((open.code, open.out.trim_end()), (0, "AUTHORIZED"));
        let grant = authorize::current(scratch.path()).unwrap();
        assert_eq!((grant.purpose.as_str(), grant.by.as_str()), ("maintenance", "no_password_set"));
        assert!(grant.until > clock::now() + time::Duration::minutes(14));
        // Maintenance stops nothing; it opens the services for the administrator.
        assert!(services.take_calls().iter().all(|call| call.starts_with("set_descriptor ") && call.ends_with(" released")));
        assert_eq!(services.status(SERVICE_NAME).state, RunState::Running);
        assert_eq!(queued(&scratch)[0].0.details, json!({"purpose": "maintenance", "by": "no_password_set"}));
    }

    #[test]
    fn an_authorised_stop_that_cannot_be_carried_out_says_so() {
        // Not an administrator: the manager refuses the stop control.
        let scratch = Scratch::new("cli-rights");
        let services = installed();
        services.alter(GUARD_SERVICE_NAME, |service| service.stop = Err(ACCESS_DENIED));
        let refused = call(Command::Stop, &scratch, None, &services);
        assert_eq!((refused.code, refused.out.as_str()), (2, ""));
        assert!(refused.err.starts_with("FAILED: stopping the service UniversityDlpGuard needs the rights of an administrator"));

        // The service takes the control and keeps running (it reads another data folder and saw no authorisation).
        let services = installed();
        services.alter(SERVICE_NAME, |service| service.obeys_stop = false);
        let stuck = call(Command::Stop, &scratch, None, &services);
        assert_eq!(stuck.code, 2);
        assert!(stuck.err.starts_with("FAILED: the service UniversityDlpAgent did not stop"));
        // It was asked once, not at every step of the wait.
        assert_eq!(services.take_calls(), ["stop UniversityDlpGuard", "stop UniversityDlpAgent"]);

        // The data folder cannot be written: there is no authorisation to show the service.
        let nowhere = scratch.path().join("no such folder");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let patience = Patience { wait: Duration::ZERO, step: Duration::ZERO };
        let code = run(Command::Unlock, &nowhere, None, &installed(), &patience, "student", &mut out, &mut err);
        assert_eq!(code, 2);
        assert!(String::from_utf8(err).unwrap().starts_with("FAILED: the authorisation could not be recorded"));
        assert!(out.is_empty());
    }

    #[test]
    fn after_an_authorised_stop_the_descriptors_are_open_for_the_installer_when_the_caller_may_open_them() {
        let scratch = Scratch::new("cli-release");
        let services = installed();
        assert_eq!(call(Command::Stop, &scratch, None, &services).code, 0);
        assert_eq!(services.get(SERVICE_NAME).descriptor, RELEASED_SDDL);
        assert_eq!(services.get(GUARD_SERVICE_NAME).descriptor, RELEASED_SDDL);

        // An administrator may not rewrite a hardened descriptor: the stop is still authorised and done.
        let services = installed();
        services.alter(SERVICE_NAME, |service| service.change = Err(ACCESS_DENIED));
        assert_eq!(call(Command::Stop, &scratch, None, &services).code, 0);
        assert_eq!(services.get(SERVICE_NAME).descriptor, HARDENED_SDDL);
    }
}
