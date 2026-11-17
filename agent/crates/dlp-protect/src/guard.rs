//! The watchdog (ТЗ 2.1, SP-02): a second service, `UniversityDlpGuard`, that starts the agent again when its
//! process ends without an authorised stop. The agent keeps the watchdog alive the same way, so ending one of
//! the two brings it back within seconds and is reported.
//!
//! What counts as an attempt is decided by how the service ended, not by the mere fact that it does not run:
//!
//! * a service whose process was ended, or that failed, has a failure code: that is «killed»;
//! * a service that has not run since the computer started is started and nothing is reported: the watchdog
//!   may simply be the first of the two to start;
//! * the agent refuses a stop without an authorisation and reports it itself, so an agent that stopped cleanly
//!   obeyed an authorised stop or the shutdown of the computer: it is started again once no authorisation is in
//!   force, and nothing is reported;
//! * the watchdog obeys any stop, so a watchdog that was seen running and then stopped cleanly, without an
//!   authorisation, was stopped by somebody: that is «guard_stopped»;
//! * while the computer shuts down the manager refuses to start services: nothing happened.

use std::path::Path;
use std::time::Duration;

use serde_json::{json, Value};

use dlp_core::queue::{DurableQueue, URGENT};
use dlp_core::stop::StopToken;
use dlp_core::{clock, session, GUARD_SERVICE_NAME, SERVICE_NAME};

use crate::authorize;
use crate::service::{self, RunState, ServiceManager, AUTO_START, NEVER_STARTED, SHUTDOWN_IN_PROGRESS};

/// How often the watchdog looks at the agent.
const PERIOD: Duration = Duration::from_secs(2);

/// A service that stays up this long has recovered; one that falls again sooner is the same incident.
const STABLE_MS: u64 = 60_000;

/// The pause before the next attempt to start a service that would not start, or fell again: 2 s, doubled each
/// time, at most a minute.
fn pause_ms(attempts: u32) -> u64 {
    (2_000u64 << attempts.saturating_sub(1).min(5)).min(60_000)
}

/// A finding of the watchdog: the kind of «agent.tamper.<kind>» and its details.
pub(crate) type Finding = (&'static str, Value);

/// The time a service is down, from the first look that found it stopped until it has stayed up again.
#[derive(Default)]
struct Outage {
    reported: bool,
    start_type_reported: bool,
    attempts: u32,
    next_attempt: u64,
    up_since: Option<u64>,
}

/// Keeps one service running. The watchdog holds one for the agent, the agent one for the watchdog.
pub(crate) struct Keeper {
    service: &'static str,
    kind: &'static str,
    /// The service obeys any stop (the watchdog), so a clean stop nobody authorised is an attempt.
    obeys_any_stop: bool,
    seen_installed: bool,
    seen_running: bool,
    /// The service was seen stopped while an authorisation was in force: its stop was authorised.
    excused: bool,
    missing_reported: bool,
    outage: Option<Outage>,
}

impl Keeper {
    /// The keeper of the agent, held by the watchdog.
    pub fn of_the_agent() -> Keeper {
        Keeper::new(SERVICE_NAME, "killed", false)
    }

    /// The keeper of the watchdog, held by the agent.
    pub fn of_the_watchdog() -> Keeper {
        Keeper::new(GUARD_SERVICE_NAME, "guard_stopped", true)
    }

    fn new(service: &'static str, kind: &'static str, obeys_any_stop: bool) -> Keeper {
        Keeper { service, kind, obeys_any_stop, seen_installed: false, seen_running: false, excused: false, missing_reported: false, outage: None }
    }

    /// One look at the service: starts it when it should run and does not, and tells what is to be reported.
    pub fn look(&mut self, now_ms: u64, services: &dyn ServiceManager, granted: bool) -> Vec<Finding> {
        let status = services.status(self.service);
        match status.state {
            RunState::Running | RunState::Starting => {
                self.seen_installed = true;
                self.seen_running = true;
                self.excused = false;
                self.missing_reported = false;
                if let Some(outage) = &mut self.outage {
                    let since = *outage.up_since.get_or_insert(now_ms);
                    if now_ms.saturating_sub(since) >= STABLE_MS {
                        self.outage = None;
                    }
                }
                Vec::new()
            }
            // On its way down, or the manager did not answer: the next look tells more.
            RunState::Stopping | RunState::Unknown => Vec::new(),
            RunState::Missing => {
                // A service that was there and is gone was deleted. One that never was is not installed yet.
                if self.seen_installed && !granted && !self.missing_reported {
                    self.missing_reported = true;
                    return vec![(self.kind, json!({"state": "missing"}))];
                }
                Vec::new()
            }
            RunState::Stopped => {
                self.seen_installed = true;
                self.stopped(now_ms, services, granted, status.exit_code)
            }
        }
    }

    fn stopped(&mut self, now_ms: u64, services: &dyn ServiceManager, granted: bool, exit_code: u32) -> Vec<Finding> {
        if granted {
            self.excused = true;
            self.outage = None;
            return Vec::new();
        }
        let outage = self.outage.get_or_insert_with(Outage::default);
        outage.up_since = None;
        if now_ms < outage.next_attempt {
            return Vec::new();
        }
        // A service that was disabled does not start; the start type goes back to automatic first.
        let start_type_restored = match services.config(self.service) {
            Some(config) if config.start_type != AUTO_START => Some(services.configure(self.service, Some(AUTO_START), None).is_ok()),
            _ => None,
        };
        let started = services.start(self.service);
        if started == Err(SHUTDOWN_IN_PROGRESS) {
            return Vec::new();
        }
        outage.attempts += 1;
        outage.next_attempt = now_ms + pause_ms(outage.attempts);
        if let Err(code) = started {
            if outage.attempts == 1 {
                log::warn!("The service {} does not run and could not be started (error {code}); trying again", self.service);
            }
        }

        let mut findings = Vec::new();
        if let Some(restored) = start_type_restored {
            if !outage.start_type_reported {
                outage.start_type_reported = true;
                findings.push(("service_config", json!({"service": self.service, "changed": ["start_type"], "restored": restored})));
            }
        }
        let failed = exit_code != 0 && exit_code != NEVER_STARTED;
        let stopped_by_somebody = self.obeys_any_stop && self.seen_running && !self.excused && exit_code == 0;
        if (failed || stopped_by_somebody) && !outage.reported {
            outage.reported = true;
            let mut details = json!({"exit_code": exit_code, "state": "stopped", "restarted": started.is_ok()});
            if let Err(code) = started {
                details["start_error"] = json!(code);
            }
            findings.push((self.kind, details));
        }
        findings
    }
}

/// Puts what the watchdog found into the queue of the agent. The watchdog is a process of its own: it opens the
/// queue file the agent uses when it has something to say and closes it again; what could not be written (the
/// file was busy) is kept and tried again.
struct Reporter<'a> {
    root: &'a Path,
    waiting: Vec<Finding>,
}

impl Reporter<'_> {
    /// No more than this is kept for a queue that cannot be opened; the oldest findings are the ones that matter.
    const MOST_WAITING: usize = 32;

    fn report(&mut self, findings: Vec<Finding>) {
        for finding in findings {
            if self.waiting.len() < Self::MOST_WAITING {
                self.waiting.push(finding);
            }
        }
        if self.waiting.is_empty() {
            return;
        }
        let queue = match DurableQueue::open(&self.root.join("queue.db")) {
            Ok(queue) => queue,
            Err(error) => {
                log::warn!("The queue of the agent could not be opened by the watchdog ({})", error.kind());
                return;
            }
        };
        queue.set_user_provider(session::interactive_user);
        self.waiting.retain(|(kind, details)| queue.try_add(&format!("agent.tamper.{kind}"), details.clone(), Some(URGENT)).is_err());
    }
}

/// The whole body of the watchdog service (`dlp-agent.exe --guard`): returns when `stop` is raised.
pub fn run(root: &Path, stop: &StopToken) {
    let services = service::system();
    watch(root, stop, services.as_ref(), PERIOD);
}

fn watch(root: &Path, stop: &StopToken, services: &dyn ServiceManager, period: Duration) {
    let mut keeper = Keeper::of_the_agent();
    let mut reporter = Reporter { root, waiting: Vec::new() };
    loop {
        let findings = keeper.look(clock::ticks(), services, authorize::granted(root));
        reporter.report(findings);
        if stop.wait(period) {
            break;
        }
    }
    // A stop a person authorised is the first step of a removal or of maintenance: the descriptors are opened so
    // that an installer can go on. The agent hardens them again once the authorisation has run out.
    if authorize::services_open(root) {
        for name in [SERVICE_NAME, GUARD_SERVICE_NAME] {
            service::release(services, name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::fake::{Service, Services};
    use crate::service::{Status, ACCESS_DENIED, HARDENED_SDDL, RELEASED_SDDL};

    const BINARY: &str = r#""C:\Program Files\UniversityDlp\dlp-agent.exe""#;
    /// What the manager reports for a service whose process was ended.
    const PROCESS_ABORTED: u32 = 1067;
    const DISABLED: u32 = 4;

    fn installed() -> Services {
        Services::with(&[(SERVICE_NAME, Service::running(BINARY)), (GUARD_SERVICE_NAME, Service::running(BINARY))])
    }

    fn end(services: &Services, name: &str, exit_code: u32) {
        services.alter(name, |service| service.status = Status { state: RunState::Stopped, exit_code });
    }

    fn kinds(findings: &[Finding]) -> Vec<&'static str> {
        findings.iter().map(|finding| finding.0).collect()
    }

    #[test]
    fn a_killed_agent_is_reported_and_started_again() {
        let services = installed();
        let mut keeper = Keeper::of_the_agent();
        assert!(keeper.look(0, &services, false).is_empty());
        assert!(services.take_calls().is_empty());

        end(&services, SERVICE_NAME, PROCESS_ABORTED);
        let findings = keeper.look(2_000, &services, false);
        assert_eq!(findings, vec![("killed", json!({"exit_code": 1067, "state": "stopped", "restarted": true}))]);
        assert_eq!(services.take_calls(), ["start UniversityDlpAgent"]);
        assert_eq!(services.status(SERVICE_NAME).state, RunState::Running);
        assert!(keeper.look(4_000, &services, false).is_empty());
        assert!(services.take_calls().is_empty());
    }

    #[test]
    fn an_authorised_stop_is_left_alone_and_the_agent_comes_back_when_the_authorisation_ends() {
        let services = installed();
        let mut keeper = Keeper::of_the_agent();
        keeper.look(0, &services, false);
        end(&services, SERVICE_NAME, 0);
        for moment in [2_000, 4_000, 600_000] {
            assert!(keeper.look(moment, &services, true).is_empty());
        }
        assert!(services.take_calls().is_empty());
        // The maintenance is over and the agent is still down: it is started, and nobody is accused.
        assert!(keeper.look(900_000, &services, false).is_empty());
        assert_eq!(services.take_calls(), ["start UniversityDlpAgent"]);
        // Even a failure code is no attempt while an authorisation is in force: nothing is done, nothing is said.
        end(&services, SERVICE_NAME, PROCESS_ABORTED);
        assert!(keeper.look(902_000, &services, true).is_empty());
        assert!(services.take_calls().is_empty());
    }

    #[test]
    fn a_disabled_start_type_is_put_back_before_the_agent_is_started() {
        let services = installed();
        let mut keeper = Keeper::of_the_agent();
        keeper.look(0, &services, false);
        services.alter(SERVICE_NAME, |service| service.config.start_type = DISABLED);
        end(&services, SERVICE_NAME, PROCESS_ABORTED);
        let findings = keeper.look(2_000, &services, false);
        assert_eq!(kinds(&findings), ["service_config", "killed"]);
        assert_eq!(findings[0].1, json!({"service": SERVICE_NAME, "changed": ["start_type"], "restored": true}));
        assert_eq!(services.take_calls(), ["configure UniversityDlpAgent start_type=Some(2) binary_path=None", "start UniversityDlpAgent"]);
        assert_eq!(services.get(SERVICE_NAME).config.start_type, AUTO_START);
    }

    #[test]
    fn an_agent_that_will_not_start_is_tried_with_a_growing_pause_and_reported_once() {
        let services = installed();
        let mut keeper = Keeper::of_the_agent();
        keeper.look(0, &services, false);
        services.alter(SERVICE_NAME, |service| service.start = Err(ACCESS_DENIED));
        end(&services, SERVICE_NAME, PROCESS_ABORTED);

        let mut reported = Vec::new();
        let mut attempts = Vec::new();
        for moment in (2_000..=200_000).step_by(2_000) {
            reported.extend(keeper.look(moment, &services, false));
            if !services.take_calls().is_empty() {
                attempts.push(moment / 1000);
            }
        }
        assert_eq!(reported, vec![("killed", json!({"exit_code": 1067, "state": "stopped", "restarted": false, "start_error": 5}))]);
        // 2 s, 4 s, 8 s, 16 s, 32 s, then every minute — not every two seconds.
        assert_eq!(attempts, [2, 4, 8, 16, 32, 64, 124, 184]);

        // It starts at last, falls again within the minute — the same incident — and then stays up: over.
        services.alter(SERVICE_NAME, |service| service.start = Ok(()));
        assert!(keeper.look(244_000, &services, false).is_empty());
        assert_eq!(services.status(SERVICE_NAME).state, RunState::Running);
        assert!(keeper.look(246_000, &services, false).is_empty());
        end(&services, SERVICE_NAME, PROCESS_ABORTED);
        assert!(keeper.look(248_000, &services, false).is_empty());
        assert!(keeper.look(304_000, &services, false).is_empty());
        assert_eq!(services.status(SERVICE_NAME).state, RunState::Running);
        assert!(keeper.look(306_000, &services, false).is_empty());
        assert!(keeper.look(366_000, &services, false).is_empty());
        // A new death after it had recovered is a new incident.
        end(&services, SERVICE_NAME, PROCESS_ABORTED);
        assert_eq!(kinds(&keeper.look(368_000, &services, false)), ["killed"]);
    }

    #[test]
    fn the_start_and_the_shutdown_of_the_computer_are_not_attempts() {
        // The watchdog starts first after a boot: the agent has not run yet.
        let services = installed();
        end(&services, SERVICE_NAME, NEVER_STARTED);
        let mut keeper = Keeper::of_the_agent();
        assert!(keeper.look(0, &services, false).is_empty());
        assert_eq!(services.take_calls(), ["start UniversityDlpAgent"]);

        // The computer shuts down: the agent stopped, and the manager starts nothing any more.
        end(&services, SERVICE_NAME, PROCESS_ABORTED);
        services.alter(SERVICE_NAME, |service| service.start = Err(SHUTDOWN_IN_PROGRESS));
        for moment in [2_000, 4_000, 6_000] {
            assert!(keeper.look(moment, &services, false).is_empty());
        }

        // A manager that does not answer, a service on its way down, a service that was never installed: no
        // conclusion, no call.
        services.take_calls();
        services.alter(SERVICE_NAME, |service| service.status.state = RunState::Stopping);
        assert!(keeper.look(8_000, &services, false).is_empty());
        services.alter(SERVICE_NAME, |service| service.status.state = RunState::Unknown);
        assert!(keeper.look(10_000, &services, false).is_empty());
        let nothing = Services::default();
        assert!(Keeper::of_the_agent().look(0, &nothing, false).is_empty());
        assert!(services.take_calls().is_empty() && nothing.take_calls().is_empty());
    }

    #[test]
    fn a_deleted_service_is_reported_once_unless_its_removal_was_authorised() {
        let services = installed();
        let mut keeper = Keeper::of_the_agent();
        keeper.look(0, &services, false);
        services.remove(SERVICE_NAME);
        assert_eq!(keeper.look(2_000, &services, false), vec![("killed", json!({"state": "missing"}))]);
        assert!(keeper.look(4_000, &services, false).is_empty());

        let services = installed();
        let mut keeper = Keeper::of_the_agent();
        keeper.look(0, &services, true);
        services.remove(SERVICE_NAME);
        assert!(keeper.look(2_000, &services, true).is_empty());
    }

    #[test]
    fn the_agent_brings_a_stopped_watchdog_back_and_reports_who_was_not_authorised() {
        // Stopped by somebody with `sc stop`: a clean stop the agent saw happen.
        let services = installed();
        let mut keeper = Keeper::of_the_watchdog();
        keeper.look(0, &services, false);
        end(&services, GUARD_SERVICE_NAME, 0);
        assert_eq!(keeper.look(30_000, &services, false), vec![("guard_stopped", json!({"exit_code": 0, "state": "stopped", "restarted": true}))]);
        assert_eq!(services.take_calls(), ["start UniversityDlpGuard"]);

        // Its process ended.
        let mut keeper = Keeper::of_the_watchdog();
        keeper.look(0, &services, false);
        end(&services, GUARD_SERVICE_NAME, PROCESS_ABORTED);
        assert_eq!(kinds(&keeper.look(30_000, &services, false)), ["guard_stopped"]);

        // Found stopped when the agent started: what happened before is not known; it is started, not reported.
        end(&services, GUARD_SERVICE_NAME, 0);
        services.take_calls();
        let mut keeper = Keeper::of_the_watchdog();
        assert!(keeper.look(0, &services, false).is_empty());
        assert_eq!(services.take_calls(), ["start UniversityDlpGuard"]);

        // Stopped during maintenance and still down when the maintenance ends: started, not reported.
        let mut keeper = Keeper::of_the_watchdog();
        keeper.look(0, &services, false);
        end(&services, GUARD_SERVICE_NAME, 0);
        assert!(keeper.look(30_000, &services, true).is_empty());
        assert!(services.take_calls().is_empty());
        assert!(keeper.look(960_000, &services, false).is_empty());
        assert_eq!(services.take_calls(), ["start UniversityDlpGuard"]);
    }

    #[cfg(windows)]
    #[test]
    fn the_watchdog_queues_what_it_found_beside_the_running_agent_and_opens_the_way_for_an_authorised_removal() {
        let scratch = crate::testing::Scratch::new("guard");
        let root = scratch.path();
        // The agent holds the queue file open while the watchdog writes to it.
        let agents_queue = DurableQueue::open(&root.join("queue.db")).unwrap();
        agents_queue.add("file.created", json!({"path": "a.txt"}), None);

        let services = installed();
        end(&services, SERVICE_NAME, PROCESS_ABORTED);
        let stop = StopToken::new();
        let stopper = stop.clone();
        let raise = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            stopper.stop();
        });
        watch(root, &stop, &services, Duration::from_millis(20));
        raise.join().unwrap();

        assert_eq!(services.status(SERVICE_NAME).state, RunState::Running);
        let queued = agents_queue.read(10).unwrap();
        assert_eq!(queued.len(), 2);
        assert_eq!(queued[0].event_type, "agent.tamper.killed");
        assert_eq!(queued[0].details, json!({"exit_code": 1067, "state": "stopped", "restarted": true}));
        // Stopped without an authorisation, the watchdog leaves the descriptors as they are.
        assert_eq!(services.get(SERVICE_NAME).descriptor, HARDENED_SDDL);

        // Nor when it is stopped for an update the agent authorised itself: the system account installs that.
        authorize::grant(root, 10, "update", "agent").unwrap();
        let stop = StopToken::new();
        stop.stop();
        watch(root, &stop, &services, Duration::from_millis(20));
        assert_eq!(services.get(SERVICE_NAME).descriptor, HARDENED_SDDL);

        // Stopped under the authorisation of a person, it opens them for the installer.
        authorize::grant(root, 10, "stop", "password").unwrap();
        watch(root, &stop, &services, Duration::from_millis(20));
        assert_eq!(services.get(SERVICE_NAME).descriptor, RELEASED_SDDL);
        assert_eq!(services.get(GUARD_SERVICE_NAME).descriptor, RELEASED_SDDL);
        assert_eq!(agents_queue.len().unwrap(), 2);
    }
}
