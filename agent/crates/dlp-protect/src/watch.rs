//! The periodic watch for interference with the agent (ТЗ 2.1, SP-02 … SP-04): changed program files, a changed
//! configuration or a loosened descriptor of one of the two services, a stopped watchdog, a firewall rule
//! against the agent. Each distinct finding is reported once, as «agent.tamper.*», until it is put right; what
//! the agent can put right itself — the start type, the binary path, the descriptor, the watchdog — it does,
//! when it runs as the system account.
//!
//! While an authorisation to stop is in force ([`crate::authorize`]) the agent is being worked on — by the
//! administrator of DLP, who passed the password gate, or by the agent's own verified update: the program files
//! and the service configuration that are left are taken for the new baseline instead of being reported. For a
//! person the descriptors of the services are opened as well, until the authorisation runs out.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde_json::json;

use dlp_core::stop::StopToken;
use dlp_core::{clock, Emit, GUARD_SERVICE_NAME, SERVICE_NAME};

use crate::firewall::Firewall;
use crate::guard::Keeper;
use crate::integrity::{self, Baseline, Fingerprinter, SERVICES};
use crate::service::{self, RunState, ServiceManager, HARDENED_SDDL};
use crate::{authorize, tamper};

/// How often everything is looked at.
const PERIOD_MS: u64 = 30_000;

/// How often the watch looks whether an authorisation was given or ran out: the administrator who has just
/// passed the gate should not wait half a minute for the descriptors to open.
const TICK: Duration = Duration::from_secs(2);

/// The name under which a baseline file somebody rewrote is reported among the changed files.
const BASELINE_FILE: &str = "integrity-baseline.json (изменён)";

type FirewallCheck = Box<dyn Fn() -> Option<String> + Send + Sync>;

struct State {
    baseline: Baseline,
    /// When the baseline file was last written by this watch, to notice another writer.
    baseline_stamp: Option<(u64, SystemTime)>,
    files: Fingerprinter,
    /// The findings already reported and not yet put right.
    reported: BTreeSet<String>,
    /// The services whose descriptor this watch has seen hardened: a different one is then a change.
    hardened: BTreeSet<&'static str>,
    watchdog: Keeper,
    /// An authorisation to stop is in force: changes are maintenance.
    authorised: bool,
    /// It was given by a person: the descriptors of the services are open for the administrators.
    open: bool,
    next_pass: u64,
}

pub struct TamperWatch {
    emit: Emit,
    install_dir: PathBuf,
    root: PathBuf,
    /// The process is the system account: only then can it harden and repair the services.
    system: bool,
    services: Arc<dyn ServiceManager>,
    firewall: FirewallCheck,
    /// The file name of the executable, as the firewall event names it.
    program: String,
    service_hardened: AtomicBool,
    state: Mutex<Option<State>>,
}

impl TamperWatch {
    /// `install_dir`: the folder of the program files; `root`: the data folder; `system`: whether the process
    /// runs as the system account (`dlp_core::session::is_system()`).
    pub fn new(emit: Emit, install_dir: &Path, root: &Path, system: bool) -> TamperWatch {
        let program = std::env::current_exe().unwrap_or_else(|_| install_dir.join("dlp-agent.exe"));
        let firewall = Firewall::new(&program);
        Self::with(emit, install_dir, root, system, service::system(), Box::new(move || firewall.blocking_rule()), &program)
    }

    fn with(
        emit: Emit,
        install_dir: &Path,
        root: &Path,
        system: bool,
        services: Arc<dyn ServiceManager>,
        firewall: FirewallCheck,
        program: &Path,
    ) -> TamperWatch {
        TamperWatch {
            emit,
            install_dir: install_dir.to_path_buf(),
            root: root.to_path_buf(),
            system,
            services,
            firewall,
            program: program.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default(),
            service_hardened: AtomicBool::new(false),
            state: Mutex::new(None),
        }
    }

    /// Whether the service of the agent carries the hardened descriptor, as of the last look: the capability
    /// «selfprotect.service» the agent names to the server.
    pub fn service_hardened(&self) -> bool {
        self.service_hardened.load(Ordering::SeqCst)
    }

    /// Whether the watchdog service is there and runs: the capability «selfprotect.guard».
    pub fn watchdog_running(&self) -> bool {
        matches!(self.services.status(GUARD_SERVICE_NAME).state, RunState::Running | RunState::Starting)
    }

    /// Watches until `stop` is raised: a first look at once, then every 30 seconds.
    pub fn run(&self, stop: &StopToken) {
        loop {
            self.look(clock::ticks());
            if stop.wait(TICK) {
                break;
            }
        }
        // The agent stops only for an authorised stop or with the computer. A stop a person authorised is the
        // first step of a removal or of maintenance: the administrator's installer must be able to go on.
        if self.system && authorize::services_open(&self.root) {
            self.release();
        }
    }

    fn release(&self) {
        for name in SERVICES {
            service::release(self.services.as_ref(), name);
        }
    }

    /// The program files and the service configuration as they are now.
    fn present(&self, files: &mut Fingerprinter, now_ms: u64) -> Baseline {
        Baseline { files: files.current(&self.install_dir, now_ms), services: integrity::service_prints(self.services.as_ref()) }
    }

    fn keep(&self, state: &mut State) {
        if let Err(error) = state.baseline.save(&self.root) {
            log::warn!("The integrity baseline was not kept ({})", error.kind());
        }
        state.baseline_stamp = integrity::stamp(&self.root);
    }

    /// The first look: the baseline kept from before the restart, or the present state when there is none.
    fn begin(&self, now_ms: u64) -> State {
        let mut state = State {
            baseline: Baseline::default(),
            baseline_stamp: integrity::stamp(&self.root),
            files: Fingerprinter::default(),
            reported: BTreeSet::new(),
            hardened: BTreeSet::new(),
            watchdog: Keeper::of_the_watchdog(),
            authorised: false,
            open: false,
            next_pass: 0,
        };
        match Baseline::load(&self.root) {
            Ok(Some(baseline)) => state.baseline = baseline,
            kept => {
                if kept.is_err() {
                    // A baseline that cannot be read was rewritten by somebody: said, and taken anew.
                    tamper(&self.emit, "integrity", json!({"files": [BASELINE_FILE]}));
                }
                state.baseline = self.present(&mut state.files, now_ms);
                self.keep(&mut state);
            }
        }
        state
    }

    /// One tick of the watch. Public to the crate for the checks, which give the time.
    pub(crate) fn look(&self, now_ms: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let state = guard.get_or_insert_with(|| self.begin(now_ms));

        let grant = authorize::current(&self.root);
        let authorised = grant.is_some();
        // A person passed the gate (not the agent's own update): the administrators get the services back.
        let open = grant.is_some_and(|grant| grant.opens_the_services());
        let turned = authorised != state.authorised || open != state.open;
        if authorised && !state.authorised {
            log::info!("An authorisation to stop is in force: changes of the agent are taken for maintenance");
        }
        if open && !state.open {
            state.hardened.clear();
            if self.system {
                self.release();
            }
        }
        if state.authorised && !authorised {
            // Whatever is left of the mark (it ran out) is removed; the descriptors are hardened again below.
            authorize::revoke(&self.root);
        }
        (state.authorised, state.open) = (authorised, open);
        if authorised {
            self.adopt(state, now_ms);
        }
        if turned || now_ms >= state.next_pass {
            state.next_pass = now_ms + PERIOD_MS;
            self.pass(state, now_ms);
        }
    }

    /// During maintenance: what the administrator left is the new baseline.
    fn adopt(&self, state: &mut State, now_ms: u64) {
        let present = self.present(&mut state.files, now_ms);
        if present != state.baseline {
            state.baseline = present;
            self.keep(state);
        }
        state.reported.retain(|finding| !finding.starts_with("integrity:") && !finding.starts_with("config:"));
    }

    fn pass(&self, state: &mut State, now_ms: u64) {
        self.check_baseline_file(state);
        if !state.authorised {
            self.check_files(state, now_ms);
            self.check_configuration(state);
        }
        self.check_descriptors(state);
        if self.system {
            for (kind, details) in state.watchdog.look(now_ms, self.services.as_ref(), state.authorised) {
                tamper(&self.emit, kind, details);
            }
        }
        self.check_firewall(state);
    }

    /// The baseline on the disk belongs to this watch. Written anew by the main program after a verified update
    /// ([`integrity::rebaseline`]) it is taken up; removed, it is written back; unreadable, it was tampered with.
    fn check_baseline_file(&self, state: &mut State) {
        let stamp = integrity::stamp(&self.root);
        if stamp == state.baseline_stamp {
            return;
        }
        match Baseline::load(&self.root) {
            Ok(Some(baseline)) => {
                state.baseline = baseline;
                state.baseline_stamp = stamp;
                state.reported.remove("baseline");
            }
            Ok(None) => {
                self.keep(state);
                state.reported.remove("baseline");
            }
            Err(_) => {
                if state.reported.insert("baseline".to_string()) {
                    tamper(&self.emit, "integrity", json!({"files": [BASELINE_FILE]}));
                }
                self.keep(state);
            }
        }
    }

    fn check_files(&self, state: &mut State, now_ms: u64) {
        let current = state.files.current(&self.install_dir, now_ms);
        let changes = integrity::changes(&state.baseline.files, &current);
        if changes.is_empty() {
            state.reported.retain(|finding| !finding.starts_with("integrity:"));
        } else if state.reported.insert(format!("integrity:{}", changes.join(","))) {
            tamper(&self.emit, "integrity", json!({"files": changes}));
        }
    }

    fn check_configuration(&self, state: &mut State) {
        let present = integrity::service_prints(self.services.as_ref());
        let mut learned = false;
        for (name, now) in &present {
            let Some(baseline) = state.baseline.services.get(name) else {
                // A service seen for the first time (the watchdog installed after the agent) joins the baseline.
                state.baseline.services.insert(name.clone(), now.clone());
                learned = true;
                continue;
            };
            let changed = integrity::service_changes(baseline, now);
            let prefix = format!("config:{name}:");
            if changed.is_empty() {
                state.reported.retain(|finding| !finding.starts_with(&prefix));
                continue;
            }
            // What runs and whether it starts by itself is put back; the account and the settings cannot be
            // (the agent keeps neither a password nor the settings), so they stay reported until maintenance.
            let start_type = changed.contains(&"start_type").then_some(baseline.start_type);
            let binary_path = changed.contains(&"binary_path").then_some(baseline.binary_path.as_str());
            let restored = self.system
                && (start_type.is_some() || binary_path.is_some())
                && self.services.configure(name, start_type, binary_path).is_ok();
            let finding = format!("{prefix}{}", changed.join(","));
            if state.reported.insert(finding.clone()) {
                tamper(&self.emit, "service_config", json!({"service": name, "changed": changed, "restored": restored}));
            }
            // Put right at once, it is over: the same change made again is a new attempt.
            let all_put_back = changed.iter().all(|field| matches!(*field, "start_type" | "binary_path"));
            if restored && all_put_back {
                state.reported.remove(&finding);
            }
        }
        if learned {
            self.keep(state);
        }
    }

    fn check_descriptors(&self, state: &mut State) {
        for name in SERVICES {
            let Some(descriptor) = self.services.descriptor(name) else { continue };
            let mut hardened = service::same_access(&descriptor, HARDENED_SDDL);
            if !hardened && !state.open {
                // A descriptor that was hardened and is not any more, or one that lets anybody stop the service,
                // was changed by somebody. One that was never hardened (a new installation, the end of a
                // maintenance) is hardened without a word.
                let changed_by_somebody = state.hardened.contains(name) || service::weakened(&descriptor);
                if changed_by_somebody && state.reported.insert(format!("descriptor:{name}")) {
                    tamper(&self.emit, "service_config", json!({"service": name, "changed": ["security_descriptor"]}));
                }
                hardened = self.system && service::harden(self.services.as_ref(), name);
                // Tried again at every pass; said in the journal once.
                if self.system && !hardened && state.reported.insert(format!("unhardened:{name}")) {
                    log::warn!("The security descriptor of the service {name} could not be hardened");
                }
            }
            if hardened {
                state.hardened.insert(name);
                state.reported.remove(&format!("descriptor:{name}"));
                state.reported.remove(&format!("unhardened:{name}"));
            }
            if name == SERVICE_NAME {
                self.service_hardened.store(hardened, Ordering::SeqCst);
            }
        }
    }

    fn check_firewall(&self, state: &mut State) {
        match (self.firewall)() {
            Some(rule) => {
                if state.reported.insert(format!("firewall:{rule}")) {
                    tamper(&self.emit, "firewall", json!({"program": self.program, "rule": rule}));
                }
            }
            None => state.reported.retain(|finding| !finding.starts_with("firewall:")),
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// The configuration of the services in the baseline the watch keeps.
    fn kept_services(root: &Path) -> BTreeMap<String, integrity::ServicePrint> {
        Baseline::load(root).unwrap().unwrap().services
    }

    use crate::service::fake::{Service, Services};
    use crate::service::{Status, AUTO_START, RELEASED_SDDL};
    use crate::testing::{kinds, recorder, Reported, Scratch};
    use dlp_core::queue::URGENT;
    use serde_json::Value;
    use std::fs;

    const BINARY: &str = r#""C:\Program Files\UniversityDlp\dlp-agent.exe""#;
    const DEFAULT: &str = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

    struct Bench {
        scratch: Scratch,
        services: Arc<Services>,
        firewall: Arc<Mutex<Option<String>>>,
        reported: Reported,
        watch: TamperWatch,
    }

    impl Bench {
        fn new(name: &str, system: bool) -> Bench {
            let services = Services::with(&[(SERVICE_NAME, Service::running(BINARY)), (GUARD_SERVICE_NAME, Service::running(BINARY))]);
            Bench::over(name, system, services)
        }

        fn over(name: &str, system: bool, services: Services) -> Bench {
            let scratch = Scratch::new(name);
            let program = scratch.path().join("program");
            fs::create_dir_all(&program).unwrap();
            fs::write(program.join("dlp-agent.exe"), "agent").unwrap();
            fs::write(program.join("dlp-inspect.exe"), "content module").unwrap();
            let services = Arc::new(services);
            let firewall = Arc::new(Mutex::new(None));
            let (emit, reported) = recorder();
            let watch = Self::watch(&scratch, system, &services, &firewall, emit);
            Bench { scratch, services, firewall, reported, watch }
        }

        fn watch(scratch: &Scratch, system: bool, services: &Arc<Services>, firewall: &Arc<Mutex<Option<String>>>, emit: Emit) -> TamperWatch {
            let rule = firewall.clone();
            let program = scratch.path().join("program");
            TamperWatch::with(
                emit,
                &program,
                &scratch.path().join("data"),
                system,
                services.clone(),
                Box::new(move || rule.lock().unwrap().clone()),
                &program.join("dlp-agent.exe"),
            )
        }

        /// The agent restarts: a new watch over the same folders and services.
        fn restart(&mut self) {
            let (emit, reported) = recorder();
            self.watch = Self::watch(&self.scratch, self.watch.system, &self.services, &self.firewall, emit);
            self.reported = reported;
        }

        fn root(&self) -> PathBuf {
            self.scratch.path().join("data")
        }

        fn program(&self, file: &str) -> PathBuf {
            self.scratch.path().join("program").join(file)
        }

        /// What was reported since the last call: the type and the details of each event.
        fn take(&self) -> Vec<(String, Value)> {
            let mut reported = self.reported.lock().unwrap();
            assert!(reported.iter().all(|event| event.2 == Some(URGENT)), "a finding was not sent out of turn");
            reported.drain(..).map(|event| (event.0, event.1)).collect()
        }
    }

    fn data_folder(bench: &Bench) {
        fs::create_dir_all(bench.root()).unwrap();
    }

    #[test]
    fn an_intact_agent_is_watched_in_silence_and_its_service_is_hardened_at_the_start() {
        let services = Services::with(&[(SERVICE_NAME, Service::running(BINARY)), (GUARD_SERVICE_NAME, Service::running(BINARY))]);
        // A new installation: the descriptors Windows gives.
        services.alter(SERVICE_NAME, |service| service.descriptor = DEFAULT.to_string());
        services.alter(GUARD_SERVICE_NAME, |service| service.descriptor = DEFAULT.to_string());
        let bench = Bench::over("intact", true, services);
        data_folder(&bench);
        assert!(!bench.watch.service_hardened());
        for moment in [0, 2_000, 30_000, 60_000, 600_000] {
            bench.watch.look(moment);
        }
        assert!(bench.take().is_empty());
        assert!(bench.watch.service_hardened());
        assert_eq!(bench.services.get(SERVICE_NAME).descriptor, HARDENED_SDDL);
        assert_eq!(bench.services.get(GUARD_SERVICE_NAME).descriptor, HARDENED_SDDL);
        // The baseline is kept: the two program files and the configuration of both services.
        let kept = Baseline::load(&bench.root()).unwrap().unwrap();
        assert_eq!(kept.files.keys().collect::<Vec<_>>(), ["dlp-agent.exe", "dlp-inspect.exe"]);
        assert_eq!(kept_services(&bench.root()).keys().collect::<Vec<_>>(), [SERVICE_NAME, GUARD_SERVICE_NAME]);
    }

    #[test]
    fn changed_files_are_reported_once_until_they_are_put_right_and_again_after_a_restart() {
        let mut bench = Bench::new("files", true);
        data_folder(&bench);
        bench.watch.look(0);
        fs::write(bench.program("dlp-agent.exe"), "another agent").unwrap();
        fs::write(bench.program("hook.dll"), "x").unwrap();
        // Between two passes nothing is looked at.
        bench.watch.look(10_000);
        assert!(bench.take().is_empty());
        bench.watch.look(30_000);
        assert_eq!(bench.take(), vec![("agent.tamper.integrity".to_string(), json!({"files": ["dlp-agent.exe (изменён)", "hook.dll (добавлен)"]}))]);
        bench.watch.look(60_000);
        bench.watch.look(90_000);
        assert!(bench.take().is_empty());
        // A further change is a further finding.
        fs::remove_file(bench.program("dlp-inspect.exe")).unwrap();
        bench.watch.look(120_000);
        assert_eq!(bench.take()[0].1["files"], json!(["dlp-agent.exe (изменён)", "dlp-inspect.exe (удалён)", "hook.dll (добавлен)"]));

        // What was changed while the agent did not run is seen when it starts: the baseline outlives the restart.
        bench.restart();
        bench.watch.look(0);
        assert_eq!(kinds(&bench.reported), ["agent.tamper.integrity"]);
        bench.take();

        // Put right: silence, and a new change is reported anew.
        fs::write(bench.program("dlp-agent.exe"), "agent").unwrap();
        fs::write(bench.program("dlp-inspect.exe"), "content module").unwrap();
        fs::remove_file(bench.program("hook.dll")).unwrap();
        bench.watch.look(300_000);
        assert!(bench.take().is_empty());
        fs::write(bench.program("hook.dll"), "x").unwrap();
        bench.watch.look(600_000);
        assert_eq!(bench.take()[0].1, json!({"files": ["hook.dll (добавлен)"]}));
    }

    #[test]
    fn an_update_the_agent_verified_becomes_the_baseline() {
        let bench = Bench::new("update", true);
        data_folder(&bench);
        bench.watch.look(0);
        fs::write(bench.program("dlp-agent.exe"), "agent 0.9.1").unwrap();
        // The main program put the update in place and says so. The service manager it asked knew no services of
        // the agent (as on a computer the agent is not installed on), so the configuration the watch learned is
        // learned again.
        integrity::rebaseline_with(&bench.scratch.path().join("program"), &bench.root(), &Services::with(&[])).unwrap();
        bench.watch.look(30_000);
        bench.watch.look(60_000);
        assert!(bench.take().is_empty());
        assert_eq!(kept_services(&bench.root()).len(), 2);

        // A baseline file somebody rewrote by hand is refused, reported and written back.
        fs::write(bench.root().join("integrity-baseline.json"), b"{}").unwrap();
        bench.watch.look(90_000);
        assert_eq!(bench.take(), vec![("agent.tamper.integrity".to_string(), json!({"files": ["integrity-baseline.json (изменён)"]}))]);
        assert!(Baseline::load(&bench.root()).unwrap().is_some());
        // A removed one is written back without a word; the files are still compared with what the watch knows.
        fs::remove_file(bench.root().join("integrity-baseline.json")).unwrap();
        fs::write(bench.program("dlp-agent.exe"), "not the agent").unwrap();
        bench.watch.look(120_000);
        assert_eq!(kinds(&bench.reported), ["agent.tamper.integrity"]);
        assert_eq!(bench.take()[0].1, json!({"files": ["dlp-agent.exe (изменён)"]}));
        assert!(Baseline::load(&bench.root()).unwrap().is_some());
    }

    #[test]
    fn a_changed_service_configuration_is_reported_and_what_can_be_is_put_back() {
        let bench = Bench::new("config", true);
        data_folder(&bench);
        bench.watch.look(0);
        bench.services.take_calls();
        bench.services.alter(SERVICE_NAME, |service| {
            service.config.start_type = 4;
            service.config.binary_path = r"C:\Temp\quiet.exe".to_string();
        });
        bench.watch.look(30_000);
        assert_eq!(
            bench.take(),
            vec![("agent.tamper.service_config".to_string(), json!({"service": SERVICE_NAME, "changed": ["binary_path", "start_type"], "restored": true}))]
        );
        let restored = bench.services.get(SERVICE_NAME).config;
        assert_eq!((restored.start_type, restored.binary_path.as_str()), (AUTO_START, BINARY));
        bench.watch.look(60_000);
        assert!(bench.take().is_empty());
        // Somebody who disables the service again and again is reported each time, not once.
        for moment in [90_000, 120_000] {
            bench.services.alter(SERVICE_NAME, |service| service.config.start_type = 4);
            bench.watch.look(moment);
            assert_eq!(bench.take()[0].1, json!({"service": SERVICE_NAME, "changed": ["start_type"], "restored": true}));
        }

        // The settings of the watchdog are changed: reported once, by name only, and not «restored».
        bench.services.alter(GUARD_SERVICE_NAME, |service| service.environment = vec!["DLP_SERVER_URL=https://elsewhere.example".to_string()]);
        bench.watch.look(150_000);
        bench.watch.look(180_000);
        let reported = bench.take();
        let expected = json!({"service": GUARD_SERVICE_NAME, "changed": ["environment"], "restored": false});
        assert_eq!(reported, vec![("agent.tamper.service_config".to_string(), expected)]);
        assert!(!reported[0].1.to_string().contains("elsewhere"));
    }

    #[test]
    fn a_process_that_is_not_the_system_reports_and_changes_nothing() {
        let bench = Bench::new("person", false);
        data_folder(&bench);
        bench.watch.look(0);
        bench.services.alter(SERVICE_NAME, |service| {
            service.config.start_type = 4;
            service.descriptor = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPWPDTLOCRRC;;;IU)".to_string();
        });
        bench.services.alter(GUARD_SERVICE_NAME, |service| {
            service.status = Status { state: RunState::Stopped, exit_code: 0 };
            service.config.start_type = 4;
        });
        bench.services.take_calls();
        bench.watch.look(30_000);
        bench.watch.look(60_000);
        assert!(bench.services.take_calls().is_empty());
        assert!(!bench.watch.watchdog_running());
        assert_eq!(bench.services.get(GUARD_SERVICE_NAME).config.start_type, 4);
        assert_eq!(
            bench.take(),
            vec![
                ("agent.tamper.service_config".to_string(), json!({"service": SERVICE_NAME, "changed": ["start_type"], "restored": false})),
                ("agent.tamper.service_config".to_string(), json!({"service": GUARD_SERVICE_NAME, "changed": ["start_type"], "restored": false})),
                ("agent.tamper.service_config".to_string(), json!({"service": SERVICE_NAME, "changed": ["security_descriptor"]})),
            ]
        );
        assert!(!bench.watch.service_hardened());
    }

    #[test]
    fn a_loosened_descriptor_is_reported_and_hardened_again() {
        let bench = Bench::new("descriptor", true);
        data_folder(&bench);
        bench.watch.look(0);
        assert!(bench.watch.service_hardened());
        // Anybody may stop the watchdog now; the administrators got the agent's configuration back.
        bench.services.alter(GUARD_SERVICE_NAME, |service| service.descriptor = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPWPDTLOCRRC;;;IU)".to_string());
        bench.services.alter(SERVICE_NAME, |service| service.descriptor = RELEASED_SDDL.to_string());
        bench.watch.look(30_000);
        assert_eq!(
            bench.take(),
            vec![
                ("agent.tamper.service_config".to_string(), json!({"service": SERVICE_NAME, "changed": ["security_descriptor"]})),
                ("agent.tamper.service_config".to_string(), json!({"service": GUARD_SERVICE_NAME, "changed": ["security_descriptor"]})),
            ]
        );
        assert_eq!(bench.services.get(SERVICE_NAME).descriptor, HARDENED_SDDL);
        assert_eq!(bench.services.get(GUARD_SERVICE_NAME).descriptor, HARDENED_SDDL);
        // Done again, it is said again.
        bench.services.alter(SERVICE_NAME, |service| service.descriptor = RELEASED_SDDL.to_string());
        bench.watch.look(60_000);
        assert_eq!(kinds(&bench.reported), ["agent.tamper.service_config"]);
    }

    #[test]
    fn a_stopped_watchdog_is_started_again_and_a_firewall_rule_is_reported_until_it_is_removed() {
        let bench = Bench::new("watchdog", true);
        data_folder(&bench);
        bench.watch.look(0);
        assert!(bench.watch.watchdog_running());
        bench.services.alter(GUARD_SERVICE_NAME, |service| service.status = Status { state: RunState::Stopped, exit_code: 0 });
        assert!(!bench.watch.watchdog_running());
        *bench.firewall.lock().unwrap() = Some("Тишина".to_string());
        bench.watch.look(30_000);
        assert_eq!(
            bench.take(),
            vec![
                ("agent.tamper.guard_stopped".to_string(), json!({"exit_code": 0, "state": "stopped", "restarted": true})),
                ("agent.tamper.firewall".to_string(), json!({"program": "dlp-agent.exe", "rule": "Тишина"})),
            ]
        );
        assert_eq!(bench.services.status(GUARD_SERVICE_NAME).state, RunState::Running);
        bench.watch.look(60_000);
        assert!(bench.take().is_empty());
        *bench.firewall.lock().unwrap() = None;
        bench.watch.look(90_000);
        *bench.firewall.lock().unwrap() = Some("Тишина".to_string());
        bench.watch.look(120_000);
        assert_eq!(kinds(&bench.reported), ["agent.tamper.firewall"]);
    }

    #[test]
    fn during_authorised_maintenance_changes_become_the_baseline_and_the_descriptors_open() {
        let bench = Bench::new("maintenance", true);
        data_folder(&bench);
        bench.watch.look(0);
        authorize::grant(&bench.root(), 15, "maintenance", "password").unwrap();
        // Two seconds later, not half a minute: the administrators can manage the services.
        bench.watch.look(2_000);
        assert_eq!(bench.services.get(SERVICE_NAME).descriptor, RELEASED_SDDL);
        assert_eq!(bench.services.get(GUARD_SERVICE_NAME).descriptor, RELEASED_SDDL);
        assert!(!bench.watch.service_hardened());

        // The administrator replaces a file, removes the enrolment token from the settings, stops the watchdog.
        fs::write(bench.program("dlp-agent.exe"), "agent 0.9.1").unwrap();
        bench.services.alter(SERVICE_NAME, |service| service.environment.clear());
        bench.services.alter(GUARD_SERVICE_NAME, |service| service.status = Status { state: RunState::Stopped, exit_code: 0 });
        bench.services.take_calls();
        for moment in [4_000, 6_000, 32_000] {
            bench.watch.look(moment);
        }
        assert!(bench.take().is_empty());
        assert!(bench.services.take_calls().is_empty());

        // The maintenance ends: the mark is gone, the descriptors are hardened, the watchdog runs, and what the
        // administrator left is what the agent now guards.
        authorize::revoke(&bench.root());
        bench.watch.look(34_000);
        assert!(bench.take().is_empty());
        assert_eq!(bench.services.get(SERVICE_NAME).descriptor, HARDENED_SDDL);
        assert_eq!(bench.services.status(GUARD_SERVICE_NAME).state, RunState::Running);
        assert!(bench.watch.service_hardened());
        fs::write(bench.program("dlp-agent.exe"), "agent").unwrap();
        bench.watch.look(64_000);
        assert_eq!(bench.take(), vec![("agent.tamper.integrity".to_string(), json!({"files": ["dlp-agent.exe (изменён)"]}))]);
    }

    #[test]
    fn an_update_the_agent_authorised_itself_changes_the_files_and_leaves_the_services_closed() {
        let mut bench = Bench::new("self-update", true);
        data_folder(&bench);
        bench.watch.look(0);
        // The agent verified an update and lets the script that installs it stop the services.
        authorize::grant(&bench.root(), 15, "update", "agent").unwrap();
        bench.watch.look(2_000);
        assert_eq!(bench.services.get(SERVICE_NAME).descriptor, HARDENED_SDDL);
        fs::write(bench.program("dlp-agent.exe"), "agent 0.9.1").unwrap();
        // The new version starts while the authorisation still stands, and takes its own files for the baseline.
        bench.restart();
        bench.watch.look(0);
        assert!(bench.take().is_empty());
        assert!(bench.watch.service_hardened());
        // Somebody uses the moment to open the service: that is still reported and undone.
        bench.services.alter(SERVICE_NAME, |service| service.descriptor = RELEASED_SDDL.to_string());
        bench.watch.look(30_000);
        assert_eq!(bench.take(), vec![("agent.tamper.service_config".to_string(), json!({"service": SERVICE_NAME, "changed": ["security_descriptor"]}))]);
        assert_eq!(bench.services.get(SERVICE_NAME).descriptor, HARDENED_SDDL);
        // The update is confirmed, the authorisation withdrawn: the files of the new version are what is guarded.
        authorize::revoke(&bench.root());
        bench.watch.look(32_000);
        bench.watch.look(62_000);
        assert!(bench.take().is_empty());
        assert_eq!(Baseline::load(&bench.root()).unwrap().unwrap().files, integrity::fingerprint(&bench.scratch.path().join("program")));
    }

    #[test]
    fn stopped_under_an_authorisation_the_watch_opens_the_descriptors_for_the_installer() {
        let mut bench = Bench::new("stopping", true);
        data_folder(&bench);
        let stop = StopToken::new();
        stop.stop();

        // The computer shuts down, or the service ends for another reason: the descriptors stay hardened.
        bench.watch.run(&stop);
        assert_eq!(bench.services.get(SERVICE_NAME).descriptor, HARDENED_SDDL);

        // `--stop` passed the gate a moment before the stop control came.
        authorize::grant(&bench.root(), 10, "stop", "password").unwrap();
        bench.restart();
        bench.watch.run(&stop);
        assert_eq!(bench.services.get(SERVICE_NAME).descriptor, RELEASED_SDDL);
        assert_eq!(bench.services.get(GUARD_SERVICE_NAME).descriptor, RELEASED_SDDL);
        assert!(bench.take().is_empty());
    }
}
