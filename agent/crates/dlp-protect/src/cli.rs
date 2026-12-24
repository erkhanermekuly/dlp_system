//! Service control for console-authorized removal. The Windows Installer
//! custom action claims the approval before it gets here.

use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use dlp_core::queue::{DurableQueue, URGENT};
use dlp_core::{session, texts, GUARD_SERVICE_NAME, SERVICE_NAME};

use crate::authorize;
use crate::service::{self, RunState, ServiceManager, ACCESS_DENIED, DOES_NOT_EXIST};

const DENIED_TEXT: &str = "Удаление агента запускает специалист ИБ из консоли DLP.";

fn report(root: &Path, event_type: &str, details: Value, priority: i32) {
    let file = root.join("queue.db");
    if file.is_file() {
        if let Ok(queue) = DurableQueue::open(&file) {
            queue.set_user_provider(session::interactive_user);
            let _ = queue.try_add(event_type, details, Some(priority));
        }
    }
}

pub fn deny(root: &Path, uninstall: bool, reason: &str) -> i32 {
    let event = if uninstall { "agent.tamper.uninstall_denied" } else { "agent.tamper.unlock_denied" };
    let account = session::interactive_user();
    report(root, event, json!({"reason": reason, "by": account}), URGENT);
    eprintln!("DENIED: {}", texts::say(DENIED_TEXT, &[]));
    1
}

pub fn stop_for_removal(root: &Path) -> i32 {
    if let Err(error) = authorize::grant(root, 5, authorize::REMOVE, "console_permission") {
        eprintln!("FAILED: the console approval could not be recorded ({})", error.kind());
        return 2;
    }
    report(root, "agent.stop_authorized", json!({"purpose": "uninstall", "by": "console_permission"}), 2);
    stop_approved(root)
}

/// Stops the services under an approval already in force; it is not made longer.
pub fn stop_approved(root: &Path) -> i32 {
    let services = service::system();
    if let Err(reason) = stop_services(services.as_ref(), Duration::from_secs(25), Duration::from_millis(250)) {
        authorize::revoke(root);
        // A failed removal must not leave the watchdog stopped.
        for name in [SERVICE_NAME, GUARD_SERVICE_NAME] {
            let _ = services.start(name);
        }
        eprintln!("FAILED: {reason}");
        return 2;
    }
    println!("AUTHORIZED");
    0
}

/// Stops the watchdog first and then the agent. Both keep their hardened permissions.
fn stop_services(services: &dyn ServiceManager, wait: Duration, step: Duration) -> Result<(), String> {
    let deadline = Instant::now() + wait;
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
                        Err(ACCESS_DENIED) => return Err(format!("the system could not stop service {name}: access denied")),
                        // A service that is still starting cannot take the control yet.
                        Err(_) => {}
                    }
                }
                RunState::Running | RunState::Starting | RunState::Unknown => {}
            }
            if Instant::now() >= deadline {
                return Err(format!("the service {name} did not stop in {} s", wait.as_secs()));
            }
            std::thread::sleep(step);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::fake::{Service, Services};
    use crate::service::HARDENED_SDDL;

    const BINARY: &str = r#""C:\Program Files\UniversityDlp\dlp-agent.exe""#;

    #[test]
    fn installer_stops_services_in_order_and_keeps_their_descriptors_closed() {
        let services = Services::with(&[(SERVICE_NAME, Service::running(BINARY)), (GUARD_SERVICE_NAME, Service::running(BINARY))]);
        stop_services(&services, Duration::from_millis(50), Duration::from_millis(1)).unwrap();
        assert_eq!(services.take_calls(), ["stop UniversityDlpGuard", "stop UniversityDlpAgent"]);
        assert_eq!(services.get(SERVICE_NAME).descriptor, HARDENED_SDDL);
        assert_eq!(services.get(GUARD_SERVICE_NAME).descriptor, HARDENED_SDDL);
    }
}
