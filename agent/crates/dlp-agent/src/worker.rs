//! The agent at work: everything it does between its start and its stop (AG-01, AR-02).
//!
//! One loop talks to the server — enrolment, the certificate, updates, the policies, the heartbeat, the queued
//! events — and repeats a failed exchange with growing pauses; the last policies it received stay in force
//! without the server. Beside it run the channels, each on its own thread: folders and removable media, the
//! gate of the browser extension, the watch over the clipboard for the desktop applications of AI services, the
//! search for data at rest, the recording of special control, the control of programs, the watch over the agent
//! itself.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

use dlp_core::content::ContentAnalysis;
use dlp_core::http::Client;
use dlp_core::intercept::Interception;
use dlp_core::policy::Policies;
use dlp_core::queue::{self, DurableQueue};
use dlp_core::stop::StopToken;
use dlp_core::{clock, fsx, json, logging, notice, session, Emit};
use dlp_identity::{update, AgentCertificate};
use dlp_protect::TamperWatch;
use serde_json::{json, Map, Value};

use crate::channels::{Channels, Hooks};
use crate::exchange::{Exchange, ExchangeError};
use crate::settings;

/// The mechanisms of stage 1 behind the interception interface (AR-03): the standard mechanisms of Windows. A
/// kernel driver of stage 2 is put together here, and nowhere else.
pub fn standard_interception(install_dir: &Path) -> Interception {
    Interception {
        storage: Arc::new(dlp_media::StandardStorage::new()),
        writes: Arc::new(dlp_media::StandardWrites),
        programs: Arc::new(dlp_protect::Programs::new(install_dir)),
        network: Arc::new(dlp_protect::Firewall::new(&std::env::current_exe().unwrap_or_else(|_| install_dir.join("dlp-agent.exe")))),
    }
}

/// How a policy is carried out on this computer, said truthfully to the server (PL-08).
fn receipt(policy: &Value, storage_state: &str, extension_present: bool) -> String {
    if json::text(policy, "channel") == "app" {
        // The agent closes forbidden programs itself; a rule that only registers is confirmed as such.
        return if json::text(policy, "mode") == "block" { "program" } else { "audit" }.to_string();
    }
    dlp_media::feedback::status(policy, storage_state, extension_present)
}

fn spawn(name: &str, body: impl FnOnce() + Send + 'static) -> Option<JoinHandle<()>> {
    match std::thread::Builder::new().name(name.to_string()).spawn(body) {
        Ok(handle) => Some(handle),
        Err(error) => {
            log::error!("The part «{name}» of the agent could not be started ({})", error.kind());
            None
        }
    }
}

/// Waits for the address of the server: an installation by group policy may bring it after the service started.
fn server_address(stop: &StopToken) -> Option<String> {
    loop {
        if let Some(address) = std::env::var("DLP_SERVER_URL").ok().filter(|address| !address.trim().is_empty()) {
            match dlp_core::http::server_address(&address) {
                Ok(_) => return Some(address),
                Err(error) => log::error!("The address of the server is not acceptable: {error}"),
            }
        } else {
            log::error!("Set DLP_SERVER_URL: the agent does not know its server");
        }
        if stop.wait(Duration::from_secs(60)) {
            return None;
        }
        settings::load();
    }
}

struct Agent {
    root: PathBuf,
    install_dir: PathBuf,
    queue: Arc<DurableQueue>,
    emit: Emit,
    policies: Policies,
    client: Arc<Client>,
    exchange: Exchange,
    certificate: Arc<AgentCertificate>,
    channels: Arc<Channels>,
    interception: Interception,
    gate: Option<Arc<dlp_gate::BrowserGate>>,
    discovery: Arc<dlp_discovery::DiscoveryRunner>,
    watch_orders: Arc<dlp_watch::WatchState>,
    watch_sessions: Arc<dlp_watch::SessionState>,
    tamper: Arc<TamperWatch>,
    user: Arc<RwLock<String>>,
    /// PV-07: the privileged accounts whose commands are registered, as the server names them with the policies.
    command_accounts: crate::commands::Accounts,
    can_watch: bool,
    https: bool,
    last_purge: Option<time::OffsetDateTime>,
    /// WB-01: a browser running without its extension is told as an attempt to get round the protection.
    extension_watch: crate::extension_watch::ExtensionWatch,
    reported_drops: i64,
    update_settings: update::Settings,
}

impl Agent {
    /// One exchange with the server. An error ends it; the caller repeats it later.
    fn cycle(&mut self) -> Result<(), ExchangeError> {
        let user = session::interactive_user();
        *self.user.write().unwrap_or_else(|e| e.into_inner()) = user.clone();
        self.channels.tidy();

        if self.exchange.ensure_enrolled(&user)? {
            // The token did its work; it must not stay in the settings of the computer.
            settings::forget_enrollment_token();
            if let Err(error) = dlp_protect::integrity::rebaseline(&self.install_dir, &self.root) {
                log::warn!("The baseline of the service settings was not renewed ({})", error.kind());
            }
        }
        // AG-03: over HTTPS the agent proves itself with a certificate of its own, renewed before its end.
        if self.https {
            match self.certificate.ensure(&self.client, &self.root, &crate::exchange::hostname()) {
                Ok(true) => (self.emit)(
                    "agent.certificate_received",
                    json!({"key_storage": self.certificate.key_storage(), "expires_at": self.certificate.expires_at().map(clock::iso)}),
                    None,
                ),
                Ok(false) => {}
                Err(error) => (self.emit)("agent.certificate_failed", json!({"reason": error.reason()}), None),
            }
        }
        // AG-07: a signed update is staged and handed to its installer; the stop it needs is authorised here,
        // because the agent itself verified the package.
        match update::check(&self.client, &self.root, &self.update_settings) {
            Ok(Some(staged)) => {
                let root = self.root.clone();
                let authorize = move || dlp_protect::authorize::grant(&root, 20, "update", "agent");
                if let Err(error) = update::apply(&staged, &self.root, &self.update_settings, &authorize) {
                    (self.emit)("agent.update_failed", json!({"reason": error.reason()}), None);
                }
            }
            Ok(None) => {}
            Err(error) => (self.emit)("agent.update_failed", json!({"reason": error.reason()}), None),
        }

        let answer = self.exchange.policy()?;
        let policies: Vec<Value> = json::list(&answer, "policies").to_vec();
        self.policies.set(policies.clone());
        self.discovery.update(dlp_discovery::parse_tasks(&answer));

        // Reference documents and exports of exact data the policies name: fetched when their version changes.
        let sets_path = self.root.join("content-sets.bin");
        let sets_version = json::text(&answer, "content_sets");
        if sets_version.is_empty() {
            let _ = dlp_content::sets::clear(&sets_path);
        } else if sets_version != dlp_content::sets::version() {
            let fetched = self.client.get("api/v1/agents/content-sets").map_err(|error| error.to_string()).and_then(|reply| {
                if reply.ok() {
                    dlp_content::sets::replace(&reply.body, &sets_path).map_err(|error| error.kind().to_string())
                } else {
                    Err(format!("status {}", reply.status))
                }
            });
            if let Err(reason) = fetched {
                (self.emit)("agent.content_sets_failed", json!({"reason": reason}), None);
            }
        }

        let storage_state = self.interception.storage.apply(&policies, &self.root);
        if matches!(storage_state.as_str(), "failed" | "conflict" | "restore_required") {
            (self.emit)(
                "agent.enforcement_failed",
                json!({"mechanism": self.interception.storage.mechanism(), "state": storage_state, "reason": storage_state}),
                None,
            );
        }
        if let Err(error) = self.policies.save(&self.root.join("policy.bin")) {
            log::warn!("The policies were not cached ({})", error.kind());
        }
        // Access opened or run out, a rule published or withdrawn: the media connected now are looked at again.
        self.channels.enforce_media();
        // An order that is no longer in the answer stops being recorded; a server without special control sends none.
        let now = clock::now();
        let orders = answer.get("watch").map(dlp_watch::parse_orders).unwrap_or_default();
        if let Err(error) = self.watch_orders.replace(orders, now) {
            log::warn!("The orders of special control were not cached ({})", error.kind());
        }
        if let Err(error) = self.watch_sessions.set_policy(answer.get("sessions").and_then(dlp_watch::SessionPolicy::parse), now) {
            log::warn!("The policy of server sessions was not cached ({})", error.kind());
        }
        // PV-07: whose commands are registered (an empty list stops the reading of the journals).
        *self.command_accounts.write().unwrap_or_else(|e| e.into_inner()) = crate::commands::parse_accounts(&answer);
        // Self-protection: the hash of the uninstall password and the permission of the console, kept so that
        // «--stop» and «--unlock» can check them on the computer without the server (SP-01, AG-08).
        dlp_protect::gate::cache(answer.get("protection"), &self.root);

        let extension = self.gate.as_ref().is_some_and(|gate| gate.extension_present());
        if self.gate.is_some() {
            let watched = policies.iter().any(|policy| json::text(policy, "channel") == "web");
            let programs: Vec<String> = if watched { dlp_protect::programs::running().into_iter().map(|process| process.program).collect() } else { Vec::new() };
            let browser = crate::extension_watch::running_browser(&programs);
            match self.extension_watch.look(std::time::Instant::now(), browser.as_deref(), extension, watched) {
                Some(crate::extension_watch::Change::Missing(details)) => (self.emit)("agent.tamper.browser_extension", details, None),
                Some(crate::extension_watch::Change::Back(details)) => (self.emit)("web.extension_restored", details, None),
                None => {}
            }
        }
        let mut state = Map::new();
        for policy in &policies {
            state.insert(
                json::text(policy, "id").to_string(),
                json!({
                    "version": json::number_or(policy, "version", 0),
                    "status": receipt(policy, &storage_state, extension),
                    "note": "Configuration is not proof of a prevented operation",
                }),
            );
        }
        let capabilities = self.capabilities(extension);

        if self.last_purge.is_none_or(|last| now - last > time::Duration::hours(1)) {
            self.last_purge = Some(now);
            let keep_days = dlp_media::quarantine::keep_days();
            let purged = self.interception.writes.purge(&self.root, keep_days);
            if purged > 0 {
                (self.emit)("agent.quarantine_purged", json!({"files": purged, "retention_days": keep_days}), None);
            }
        }

        // PL-02: the groups of the person at the computer decide the rules limited to groups of the directory.
        let groups = if user.is_empty() { Vec::new() } else { session::interactive_groups() };
        self.exchange.heartbeat(&user, &groups, &Value::Object(state), &capabilities)?;
        // The new version has talked to its server: the update is confirmed and will not be rolled back.
        if let Ok(Some(version)) = update::confirm_update(&self.root) {
            log::info!("Update to {version} confirmed");
            // The stop that the update was allowed is no longer needed.
            dlp_protect::authorize::revoke(&self.root);
        }
        if let Err(error) = update::report_status(&self.client, &self.root) {
            log::warn!("The state of the update was not reported ({error})");
        }
        if self.queue.dropped() > self.reported_drops {
            log::warn!("Queue overflow: {} oldest events dropped", self.queue.dropped() - self.reported_drops);
            self.reported_drops = self.queue.dropped();
            (self.emit)("agent.queue_overflow", json!({"dropped_total": self.queue.dropped()}), None);
        }
        self.deliver()
    }

    /// Sends the queue; policies with «уведомлять пользователя» answer with a short notice, shown only where
    /// notices were switched on at installation.
    fn deliver(&self) -> Result<(), ExchangeError> {
        let delivery = self.exchange.deliver(&self.queue)?;
        for (title, text) in &delivery.notices {
            notice::show(title, text, 30);
        }
        Ok(())
    }

    fn capabilities(&self, extension: bool) -> Vec<String> {
        let mut capabilities: Vec<String> =
            vec![dlp_discovery::CAPABILITY.into(), "selfprotect".into(), "app.control".into(), format!("intercept.{}", self.interception.stage())];
        if self.tamper.service_hardened() {
            capabilities.push("selfprotect.service".into());
        }
        if self.tamper.watchdog_running() {
            capabilities.push("selfprotect.guard".into());
        }
        if self.certificate.key_storage() != "none" {
            capabilities.push(format!("mtls.{}", self.certificate.key_storage()));
        }
        capabilities.push("usb.audit".into());
        if self.channels.watches_folders() {
            capabilities.push("file.audit".into());
            capabilities.push("file.classification".into());
        }
        if dlp_media::storage_policy::enforcement_enabled() {
            capabilities.push("usb.policy".into());
        }
        if notice::enabled() {
            capabilities.push("user.notice".into());
        }
        capabilities.extend(["removable.write.audit".to_string(), "file.quarantine".to_string(), "media.eject".to_string()]);
        // US-08 and PV-07: phones, Bluetooth and disc drives; commands of privileged accounts.
        if cfg!(windows) {
            capabilities.extend(["device.audit".to_string(), "command.audit".to_string()]);
        }
        if extension {
            capabilities.push("web.upload".into());
        }
        // What is pasted into the desktop applications of AI services is judged by the rules for their sites.
        if crate::clipboard::enabled() {
            capabilities.push(dlp_clip::CAPABILITY.into());
        }
        if self.can_watch {
            capabilities.extend(["watch.screen".to_string(), "session.screen".to_string(), "live.screen".to_string()]);
        }
        capabilities
    }
}

/// Runs the agent until the stop is raised.
pub fn run(stop: StopToken) {
    let root = fsx::data_root();
    if let Err(error) = std::fs::create_dir_all(&root) {
        log::error!("The data folder cannot be made ({})", error.kind());
        return;
    }
    let install_dir = fsx::install_dir();
    let Some(server) = server_address(&stop) else { return };
    let service = session::is_system();

    let certificate = AgentCertificate::load(&root);
    let connect = |timeout: u64| Client::new(&server, Duration::from_secs(timeout), certificate.identity());
    let (client, watch_client, session_client, live_client) = match (connect(30), connect(30), connect(30), connect(80)) {
        // The token is set on the first pool (at start or after enrolment); the others share it: without it the
        // uploads of special control, the server sessions and live control would wait for ever.
        (Ok(a), Ok(b), Ok(c), Ok(d)) => {
            let a = Arc::new(a);
            let (b, c, d) = (Arc::new(b.sharing_token(&a)), Arc::new(c.sharing_token(&a)), Arc::new(d.sharing_token(&a)));
            (a, b, c, d)
        }
        (Err(error), ..) | (_, Err(error), ..) | (_, _, Err(error), _) | (_, _, _, Err(error)) => {
            log::error!("The connection to the server cannot be set up: {error}");
            return;
        }
    };
    let https = client.address().https;

    let queue = match DurableQueue::open(&root.join("queue.db")) {
        Ok(queue) => Arc::new(queue),
        Err(error) => {
            log::error!("The queue of events cannot be opened ({})", error.kind());
            return;
        }
    };
    let emit = queue::emitter(&queue);
    let user = Arc::new(RwLock::new(session::interactive_user()));
    {
        let user = user.clone();
        queue.set_user_provider(move || user.read().unwrap_or_else(|e| e.into_inner()).clone());
    }

    let policies = Policies::new();
    if policies.load(&root.join("policy.bin")).is_err() {
        log::error!("Policy integrity check failed; refusing altered policy cache");
        emit("agent.policy_error", json!({"reason": "cache_integrity"}), None);
    }
    // Reference documents and exports of exact data (hashes only), kept for a start without the server.
    let _ = dlp_content::sets::load(&root.join("content-sets.bin"));
    dlp_protect::gate::load(&root);
    let analysis: Arc<dyn ContentAnalysis> = Arc::new(dlp_content::Analyzer::new(&install_dir));
    let interception = standard_interception(&install_dir);

    // Special control (7.18) and server sessions (7.17): orders, session identifiers and the spool are kept on
    // disk, so recording goes on across a restart and without the server; an order past its term is dropped here.
    let now = clock::now();
    let watch_orders = Arc::new(dlp_watch::WatchState::new(&root, now));
    let watch_sessions = Arc::new(dlp_watch::SessionState::new(&root, now));
    let spool = match dlp_watch::WatchSpool::new(&root) {
        Ok(spool) => Arc::new(spool),
        Err(error) => {
            log::error!("The folder of recordings cannot be made ({})", error.kind());
            return;
        }
    };
    let can_watch = dlp_watch::supervisor::available();
    let tap = Arc::new(dlp_watch::WatchTap::new(watch_orders.clone(), watch_sessions.clone(), spool.clone(), emit.clone()));
    let hooks = Hooks {
        frame: {
            let tap = tap.clone();
            Arc::new(move |trigger: &str| tap.frame(trigger))
        },
        shadow: {
            let (tap, user) = (tap.clone(), user.clone());
            Arc::new(move |path: &Path, channel: &str, filename: &str, destination: &str, truncated: bool| {
                let who = user.read().unwrap_or_else(|e| e.into_inner()).clone();
                tap.shadow_copy(&who, path, channel, filename, destination, truncated)
            })
        },
    };

    let folders = settings::folders("DLP_WATCH_DIRECTORIES");
    let (channels, inspections) =
        Channels::new(&root, policies.clone(), emit.clone(), analysis.clone(), interception.clone(), user.clone(), hooks.clone(), folders.clone());
    let attached = channels.track_attached();
    if !service {
        channels.track_lab_volumes(&std::env::var("DLP_LAB_REMOVABLE_ROOTS").unwrap_or_default());
    }
    // The rules kept from the last exchange already apply, with or without the server.
    channels.enforce_media();

    let mut threads: Vec<JoinHandle<()>> = Vec::new();
    let mut start = |name: &str, body: Box<dyn FnOnce() + Send>| threads.extend(spawn(name, body));

    // Files a browser is about to send to a site: the extension asks this gate on the loopback address.
    let gate = match dlp_gate::BrowserGate::bind(dlp_gate::configured_port(), &root, policies.clone(), emit.clone(), analysis.clone()) {
        Ok(mut gate) => {
            let shadow = hooks.shadow.clone();
            gate.on_shadow(move |path: &Path, filename: &str, site: &str, truncated: bool| shadow(path, "web", filename, site, truncated));
            let in_front = tap.clone();
            gate.on_active(move |url: &str, title: &str| in_front.active_page(url, title));
            let (tap, user) = (tap.clone(), user.clone());
            gate.on_visit(move |url: &str, title: &str| {
                let who = user.read().unwrap_or_else(|e| e.into_inner()).clone();
                tap.visit(&who, url, title)
            });
            Some(Arc::new(gate))
        }
        Err(_) => {
            log::warn!("The port of the browser gate is taken; files sent through browsers are not inspected");
            emit("agent.capability_error", json!({"channel": "web", "reason": "browser_gate_port_busy"}), None);
            None
        }
    };
    if let Some(gate) = gate.clone() {
        let stop = stop.clone();
        start("gate", Box::new(move || gate.run(&stop)));
    }
    // The desktop applications of AI services are no pages of a browser: what is about to be pasted into them is
    // taken from the clipboard and judged by the same rules. The clipboard belongs to the session of the person:
    // the service keeps a helper there, an agent started by a person watches its own session.
    if crate::clipboard::enabled() {
        if service {
            #[cfg(windows)]
            {
                let (root, policies, stop) = (root.clone(), policies.clone(), stop.clone());
                start("clipboard", Box::new(move || crate::clipboard::supervise(root, policies, &stop)));
            }
        } else {
            let decider = dlp_gate::Decider::new(policies.clone(), emit.clone(), analysis.clone());
            let (root, stop) = (root.clone(), stop.clone());
            start("clipboard", Box::new(move || crate::clipboard::run_here(decider, &root, &stop)));
        }
    }

    {
        let (channels, stop) = (channels.clone(), stop.clone());
        start("inspections", Box::new(move || channels.run_inspections(inspections, &stop)));
    }
    for folder in folders {
        let (channels, stop) = (channels.clone(), stop.clone());
        start("folder", Box::new(move || channels.run_folder_watch(&folder, &stop)));
    }
    {
        let (channels, stop) = (channels.clone(), stop.clone());
        start("volumes", Box::new(move || channels.run_volume_watch(attached, &stop)));
    }
    {
        let (channels, stop) = (channels.clone(), stop.clone());
        start("media-clock", Box::new(move || channels.run_media_clock(&stop)));
    }
    {
        let (channels, stop) = (channels.clone(), stop.clone());
        start("volume-scan", Box::new(move || channels.run_volume_scan(&stop)));
    }
    // US-08: phones, Bluetooth and disc drives that come and go.
    #[cfg(windows)]
    {
        let (emit, stop) = (emit.clone(), stop.clone());
        start("devices", Box::new(move || dlp_media::devices::run(&dlp_media::devices::WindowsDevices, emit, &stop)));
    }
    // PV-07: commands of PowerShell and of the command line of privileged accounts.
    let command_accounts: crate::commands::Accounts = Arc::new(RwLock::new(Vec::new()));
    #[cfg(windows)]
    {
        let (root, accounts, emit, stop) = (root.clone(), command_accounts.clone(), emit.clone(), stop.clone());
        start("commands", Box::new(move || crate::commands::run(root, Arc::new(crate::commands::WindowsJournals), accounts, emit, &stop)));
    }
    // PR-01: printed documents, from the journal of the print service; under special control a print asks for a
    // frame (WT-03).
    #[cfg(windows)]
    {
        let (root, emit, frame, stop) = (root.clone(), emit.clone(), hooks.frame.clone(), stop.clone());
        start("print", Box::new(move || crate::printing::run(root, Arc::new(crate::printing::WindowsJournal), emit, frame, &stop)));
    }

    // The search for protected data at rest: tasks come with the policies, scans run in the background.
    let mut scanner = dlp_discovery::DiscoveryScanner::new(root.clone(), analysis.clone());
    if service {
        // The scan waits while the person works (DS-03). A service in session 0 cannot see their keyboard and
        // mouse: a probe inside their session tells how long ago they last touched them.
        scanner = scanner.with_user_idle(|| session::console_session().and_then(dlp_watch::user_idle));
    }
    let discovery = Arc::new(dlp_discovery::DiscoveryRunner::new(scanner, client.clone(), emit.clone()));
    {
        let (discovery, stop) = (discovery.clone(), stop.clone());
        start("discovery", Box::new(move || discovery.run(&stop)));
    }

    // Recording runs beside the delivery of events: uploads have their own connection, helpers their own watch.
    if can_watch {
        let live = Arc::new(dlp_watch::LiveChannel::new(live_client, &root));
        let uploader =
            dlp_watch::WatchUploader::new(watch_client, spool.clone(), dlp_watch::SpoolRouter::new(watch_orders.clone(), watch_sessions.clone()), emit.clone());
        let supervisor = dlp_watch::WatchSupervisor::new(&root, watch_orders.clone(), watch_sessions.clone(), spool.clone(), emit.clone(), Some(live.clone()));
        let reporter = dlp_watch::SessionReporter::new(session_client, watch_sessions.clone(), spool.clone());
        let poll = Duration::from_secs(settings::number("DLP_POLL_SECONDS", 5, 300, 60) as u64);
        let stops = [stop.clone(), stop.clone(), stop.clone(), stop.clone()];
        let [first, second, third, fourth] = stops;
        start("watch-upload", Box::new(move || uploader.run(&first)));
        start("watch-supervisor", Box::new(move || supervisor.run(&second)));
        start("live", Box::new(move || live.run(&third)));
        // The login of an administrator reaches the server on its own connection, before any frame of that session.
        start("sessions", Box::new(move || reporter.run(poll, &fourth)));
    }

    // Programs a policy forbids are closed, those it watches are registered (MS-03).
    {
        let (programs, policies, emit, stop) = (interception.programs.clone(), policies.clone(), emit.clone(), stop.clone());
        start(
            "programs",
            Box::new(move || {
                while !stop.wait(Duration::from_millis(1500)) {
                    for finding in programs.sweep(&policies.get()) {
                        let closed = finding.event_type == "app.launch_blocked";
                        emit(&finding.event_type, finding.details, None);
                        match finding.notice {
                            // A person whose program was closed is always told why.
                            Some((title, text)) if closed => notice::tell(&title, &text, 60),
                            Some((title, text)) => {
                                notice::show(&title, &text, 30);
                            }
                            None => {}
                        }
                    }
                }
            }),
        );
    }

    // The watch over the agent itself: its files, its services, its network access (SP-01 … SP-04).
    let tamper = Arc::new(TamperWatch::new(emit.clone(), &install_dir, &root, service));
    {
        let (tamper, stop) = (tamper.clone(), stop.clone());
        start("self-protection", Box::new(move || tamper.run(&stop)));
    }

    let mut agent = Agent {
        exchange: Exchange::new(client.clone(), &root),
        root,
        install_dir,
        queue: queue.clone(),
        emit: emit.clone(),
        policies,
        client,
        certificate,
        channels,
        interception,
        gate,
        discovery,
        watch_orders,
        watch_sessions,
        tamper,
        user,
        command_accounts,
        can_watch,
        https,
        last_purge: None,
        extension_watch: Default::default(),
        reported_drops: queue.dropped(),
        update_settings: update::Settings::from_env(),
    };

    let poll = settings::number("DLP_POLL_SECONDS", 5, 300, 60) as u64;
    let mut backoff = 5u64;
    let mut urgent_seen = 0i64;
    while !stop.stopped() {
        let pause = match agent.cycle() {
            Ok(()) => {
                backoff = 5;
                log::info!("Heartbeat and queue sync successful");
                // While a person waits for the officer's answer about a medium, the server is asked more often.
                if agent.channels.waits_for_access() {
                    poll.min(5)
                } else {
                    poll
                }
            }
            Err(error) => {
                // A failed cycle (network, malformed answer, local storage, missing token) is repeated with growing
                // pauses; the agent never ends because of one bad answer. Nothing that could hold a secret is logged.
                log::warn!("Server sync failed ({}); retry in {backoff}s", logging::describe(&error));
                let pause = backoff;
                backoff = (backoff * 2).min(300);
                pause
            }
        };
        // SP-04: an event of self-protection does not wait for the next exchange — whichever process queued it.
        let wake = std::time::Instant::now() + Duration::from_secs(pause);
        while std::time::Instant::now() < wake {
            if stop.wait(Duration::from_millis(500)) {
                break;
            }
            let latest = queue.latest_urgent().unwrap_or(urgent_seen);
            if queue.take_urgent() || latest > urgent_seen {
                urgent_seen = latest;
                if agent.exchange.identity().is_some() {
                    if let Err(error) = agent.deliver() {
                        log::warn!("An urgent event was not delivered at once ({})", logging::describe(&error));
                    }
                }
            }
        }
    }

    // The stop was authorised or the computer goes down: what is queued (the record of the stop itself) is sent
    // while the connection is still there, and the threads end.
    if agent.exchange.identity().is_some() {
        let _ = agent.deliver();
    }
    for thread in threads {
        let _ = thread.join();
    }
}
