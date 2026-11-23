//! Self-protection of the agent (ТЗ 2.1, 7.5: SP-01 … SP-04, AG-08) and control of programs (7.10: MS-03).
//!
//! The agent is kept from being stopped, changed or removed by an ordinary user of the computer; what an
//! administrator of the computer does to it is made visible and undone:
//!
//! * [`gate`] — stopping or removing the agent needs the password of the DLP administrator, checked on the
//!   computer against the hash the server sent with the policies, or a permission given for this one computer
//!   from the console (SP-01, AG-08);
//! * [`authorize`] — a stop that passed the gate is marked for some minutes; the service obeys a stop control
//!   only while the mark stands, and neither the watchdog nor the watch treats what happens then as an attack;
//! * [`cli`] — `dlp-agent.exe --stop` and `--unlock`, the way an installer or an administrator passes the gate;
//! * [`guard`] — the second service, the watchdog: it starts the agent again when its process ends without an
//!   authorised stop, and the agent does the same for the watchdog (SP-02);
//! * [`integrity`] — the program files and the configuration of both services against a baseline (SP-03);
//! * [`service`] — the service control manager behind a trait, and the security descriptor that keeps ordinary
//!   users, and the plain commands of an administrator, away from the services;
//! * [`firewall`] — a rule of Windows Firewall that cuts the agent off from its server (SP-04);
//! * [`folder`] — the data folder is taken over for the computer at every start of the service: a folder an
//!   ordinary user made beforehand stays neither his nor open (AG-04);
//! * [`watch`] — the periodic watch that ties these together and reports each finding once;
//! * [`programs`] — programs a policy forbids to run are closed, programs it watches are registered (MS-03).
//!
//! Every attempt is an event «agent.tamper.*»: the server gives it high severity and opens an incident, and the
//! queue sends it out of turn (SP-04).
//!
//! The limit of stage 1 is stated once, here: the agent does not fight the operating system. An administrator of
//! the computer who works as the system account, edits the registry or forges the files of the data folder can
//! silence the agent; kernel-level protection (SP-06) is stage 2. What stage 1 gives is that the ordinary ways —
//! stopping the service, ending the process, `sc config`, `sc delete`, replacing a file, a firewall rule — are
//! refused or undone, and reported.

pub mod authorize;
pub mod cli;
pub mod firewall;
pub mod folder;
pub mod gate;
pub mod guard;
pub mod integrity;
pub mod programs;
pub mod service;
pub mod watch;

use serde_json::Value;

use dlp_core::queue::URGENT;
use dlp_core::Emit;

pub use firewall::Firewall;
pub use programs::Programs;
pub use service::{harden_service, release_service, HARDENED_SDDL};
pub use watch::TamperWatch;

/// Reports an attempt on the agent: the event «agent.tamper.<kind>», out of turn (SP-04). The kinds the server
/// names are `stopped`, `killed`, `guard_stopped`, `integrity`, `service_config`, `firewall`, `uninstall_denied`
/// and `unlock_denied`; the agent also reports `browser_extension`, and for the journals it reads (commands, prints)
/// `journal_cleared` and `logging_disabled`, which the server takes as any other attempt.
pub fn tamper(emit: &Emit, kind: &str, details: Value) {
    emit(&format!("agent.tamper.{kind}"), details, Some(URGENT));
}

#[cfg(test)]
pub(crate) mod testing {
    //! What the checks of this crate share: a scratch data folder that is removed afterwards and an [`Emit`] that
    //! keeps what was reported.

    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use serde_json::Value;

    use dlp_core::Emit;

    pub struct Scratch(PathBuf);

    impl Scratch {
        pub fn new(name: &str) -> Scratch {
            let folder = std::env::temp_dir().join(format!("dlp-protect-{name}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&folder).unwrap();
            Scratch(folder)
        }

        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub type Reported = Arc<Mutex<Vec<(String, Value, Option<i32>)>>>;

    pub fn recorder() -> (Emit, Reported) {
        let reported: Reported = Arc::new(Mutex::new(Vec::new()));
        let sink = reported.clone();
        let emit: Emit = Arc::new(move |event_type: &str, details: Value, priority: Option<i32>| {
            sink.lock().unwrap().push((event_type.to_string(), details, priority));
        });
        (emit, reported)
    }

    /// The types of the events reported so far, in order.
    pub fn kinds(reported: &Reported) -> Vec<String> {
        reported.lock().unwrap().iter().map(|event| event.0.clone()).collect()
    }

    #[test]
    fn an_attempt_on_the_agent_is_reported_out_of_turn() {
        let (emit, reported) = recorder();
        super::tamper(&emit, "stopped", serde_json::json!({"control": "stop"}));
        let events = reported.lock().unwrap();
        assert_eq!(events[0].0, "agent.tamper.stopped");
        assert_eq!(events[0].2, Some(dlp_core::queue::URGENT));
    }
}
