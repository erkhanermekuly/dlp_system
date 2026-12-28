//! The agent at work: everything it does between its start and its stop (AG-01, AR-02).
//!
//! One loop talks to the server — enrolment, the certificate, updates, the policies, the heartbeat, the queued
//! events — and repeats a failed exchange with growing pauses; the last policies it received stay in force
//! without the server. Beside it run the channels, each on its own thread: folders and removable media, the
//! gate of the browser extension, the watch over the clipboard for the desktop applications of AI services, the
//! search for data at rest, the recording of special control, the control of programs, the watch over the agent
//! itself. The channels start before the server is reached — its address or the file of its certificate authority
//! may come later, with a group policy — and never wait for it.

use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use dlp_core::content::ContentAnalysis;
use dlp_core::http::Client;
use dlp_core::intercept::{Interception, RemovableStorage};
use dlp_core::policy::Policies;
use dlp_core::queue::{self, DurableQueue};
use dlp_core::session::Who;
use dlp_core::stop::StopToken;
use dlp_core::{clock, fsx, json, logging, notice, session, texts, Emit};
use dlp_identity::{update, AgentCertificate};
use dlp_media::quarantine::{self, StorageStatus};
use dlp_protect::TamperWatch;
use serde_json::{json, Map, Value};

use crate::channels::{Channels, Hooks, Server};
use crate::exchange::{Exchange, ExchangeError, Reports};
use crate::settings;

/// The codes the service ends with when it cannot do its work at all (see `service::Body`); the watchdog starts it
/// again and reports the end with the code.
const EXIT_DATA_FOLDER: u32 = 1;
const EXIT_QUEUE: u32 = 2;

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
/// The «reason» of the event «agent.enforcement_failed»: the kind of error the mechanism names, or the state itself
/// when the restriction is not in force for another cause (a conflict with a group policy, values left to restore).
fn enforcement_reason(storage: &dyn RemovableStorage, state: &str) -> String {
    storage.last_failure().unwrap_or(state).to_string()
}

fn apply_storage_policy(storage: &dyn RemovableStorage, policies: &[Value], root: &Path, emit: &Emit) -> String {
    let state = storage.apply(policies, root);
    if matches!(state.as_str(), "failed" | "conflict" | "restore_required") {
        let operation = if dlp_media::storage_policy::enforcement_enabled() { "apply" } else { "rollback" };
        let reason = enforcement_reason(storage, &state);
        log::warn!("Removable-storage policy {operation}: {state} ({reason})");
        emit(
            "agent.enforcement_failed",
            json!({"channel": "usb", "mechanism": storage.mechanism(), "state": state, "reason": reason, "operation": operation}),
            None,
        );
    }
    state
}

/// The agent goes at the order of the officer: what it set in the policy of Windows for removable media goes first, or
/// flash drives would stay closed on a computer that is no longer protected. No rule is in force from here on; should
/// the removal be called off or fail, the next answer of the server puts the rules and the restrictions back.
fn lift_restrictions(policies: &Policies, storage: &dyn RemovableStorage, root: &Path, emit: &Emit) {
    policies.set(Vec::new());
    apply_storage_policy(storage, &[], root, emit);
    #[cfg(windows)]
    crate::channels::apply_install_policy(&dlp_media::install_policy::Plan::default(), root, emit);
}

/// A moment as the person at this computer reads it: «27.11.2026, 15:58».
fn local_moment(moment: time::OffsetDateTime) -> String {
    let local = moment.to_offset(time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC));
    format!("{:02}.{:02}.{}, {:02}:{:02}", local.day(), u8::from(local.month()), local.year(), local.hour(), local.minute())
}

fn receipt(policy: &Value, storage_state: &str, extension_present: bool, downloads_watched: bool) -> Option<String> {
    if json::text(policy, "channel") == "app" {
        // The agent closes forbidden programs itself; a rule that only registers is confirmed as such.
        return Some(if json::text(policy, "mode") == "block" { "program" } else { "audit" }.to_string());
    }
    if json::text(policy, "channel") == "clipboard" {
        return crate::clipboard::copy_receipt(policy).map(str::to_owned);
    }
    if json::text(policy, "channel") == "screen" {
        // The watch over the clipboard takes refused screenshots away; switched off, it cannot.
        return Some(match (json::text(policy, "mode"), crate::clipboard::enabled()) {
            ("block", true) => "screen",
            ("block" | "approval", false) => "unsupported",
            _ => "audit",
        }
        .to_string());
    }
    if json::text(policy, "channel") == "download" {
        return Some(match (downloads_watched, json::text(policy, "mode")) {
            (true, "block") => "download",
            (true, "audit" | "alert") => "audit",
            _ => "unsupported",
        }.to_string());
    }
    Some(dlp_media::feedback::status(policy, storage_state, extension_present))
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

/// Every event the service queues names the person at the computer at the moment it is queued: a name remembered
/// at the last exchange with the server would, right after a logon, be the previous person's.
fn name_events(queue: &DurableQueue, who: &Who) {
    let who = who.clone();
    queue.set_user_provider(move || who());
}

/// The queue of events, its events named by `who`. A damaged file would keep the agent from starting at every
/// start: it is set aside and replaced (`DurableQueue::open_or_replace`), and the server is told. `None` when no
/// queue can be had at all.
fn open_queue(root: &Path, who: &Who) -> Option<Arc<DurableQueue>> {
    let (queue, replaced) = match DurableQueue::open_or_replace(&root.join("queue.db")) {
        Ok(opened) => opened,
        Err(error) => {
            log::error!("The queue of events cannot be opened ({})", error.kind());
            return None;
        }
    };
    name_events(&queue, who);
    if let Some(replaced) = replaced {
        log::error!("The queue of events was damaged ({}): it was kept as {} and a new one was made; what it held is lost", replaced.reason, replaced.kept_as);
        queue.add("agent.queue_reset", json!({"reason": replaced.reason, "kept_as": replaced.kept_as}), None);
    }
    Some(Arc::new(queue))
}

/// The pools of connections to the server, one for each part of the agent that talks to it.
struct Connections {
    client: Arc<Client>,
    watch: Arc<Client>,
    sessions: Arc<Client>,
    live: Arc<Client>,
}

fn connections(certificate: &Arc<AgentCertificate>) -> Result<Connections, String> {
    let server = std::env::var("DLP_SERVER_URL")
        .ok()
        .filter(|address| !address.trim().is_empty())
        .ok_or_else(|| "Set DLP_SERVER_URL: the agent does not know its server".to_string())?;
    let connect = |timeout: u64| Client::new(&server, Duration::from_secs(timeout), certificate.identity());
    let failed = |error: dlp_core::http::HttpError| format!("The connection to the server cannot be set up: {error}");
    let client = Arc::new(connect(30).map_err(failed)?);
    // The token is set on the first pool (at start or after enrolment); the others share it: without it the uploads
    // of special control, the server sessions and live control would wait for ever.
    let shared = |timeout: u64| connect(timeout).map(|pool| Arc::new(pool.sharing_token(&client))).map_err(failed);
    Ok(Connections { watch: shared(30)?, sessions: shared(30)?, live: shared(80)?, client })
}

/// Waits for a way to the server: an installation by group policy may bring its address, or the file of its
/// certificate authority, after the service started. `None` when the agent stops first.
fn connect(stop: &StopToken, certificate: &Arc<AgentCertificate>) -> Option<Connections> {
    loop {
        match connections(certificate) {
            Ok(connections) => return Some(connections),
            Err(problem) => log::error!("{problem}"),
        }
        if stop.wait(Duration::from_secs(60)) {
            return None;
        }
        settings::load();
    }
}

/// What follows the heartbeat in a cycle. The queue is delivered also when the server refused the heartbeat — a
/// group too many for it, a fault of its own must not hold the events back — and that refusal stays the result of
/// the cycle. Without any answer from the server nothing more is tried.
fn deliver_after(heartbeat: Result<(), ExchangeError>, deliver: impl FnOnce() -> Result<(), ExchangeError>) -> Result<(), ExchangeError> {
    if matches!(heartbeat, Err(ExchangeError::Unreachable(_))) {
        return heartbeat;
    }
    let delivered = deliver();
    if let (Err(_), Err(error)) = (&heartbeat, &delivered) {
        log::warn!("The events were not delivered either ({})", logging::describe(error));
    }
    heartbeat.and(delivered)
}

/// The new version has talked to its server: the update on probation is confirmed and will not be taken back; its
/// version is returned. The program files it put in place are the agent from now on, so they become the baseline
/// its integrity is compared with (`renew_baseline`). The watch takes them up by itself only while it sees the stop
/// the update was allowed: an agent older than 0.9.16 left that mark where this one does not look, and a computer
/// restarted in the middle of an update comes back after the mark ran out — the agent then reported its own update
/// as changed files at every start. The stop that the update was allowed is no longer needed.
fn settle_update(root: &Path, renew_baseline: impl FnOnce() -> std::io::Result<()>) -> Option<String> {
    let version = update::confirm_update(root).ok().flatten()?;
    log::info!("Update to {version} confirmed");
    if let Err(error) = renew_baseline() {
        log::warn!("The integrity baseline was not renewed after the update ({})", error.kind());
    }
    dlp_protect::authorize::revoke(root);
    Some(version)
}

/// The server does not know the registration of this computer: revoked in the console, or never issued by this
/// server. With an enrolment token configured on the computer the registration and its certificate are put aside —
/// kept under another name, not deleted — and the next exchange registers the computer anew; true then. Without a
/// token they are kept (an administrator may still bring the registration back) and the journal says so once.
fn registration_lost(exchange: &mut Exchange, certificate: &AgentCertificate, root: &Path, client: &Client, token_configured: bool, told: &mut bool) -> bool {
    if !token_configured {
        if !std::mem::replace(told, true) {
            log::error!(
                "The server does not know the registration of this computer (revoked, or never issued): it is kept; a new enrollment token (DLP_ENROLLMENT_TOKEN) registers the computer again"
            );
        }
        return false;
    }
    let suffix = format!("unknown-{}", clock::file_stamp(clock::now()));
    if let Err(error) = exchange.set_aside(&suffix) {
        log::error!("The registration the server does not know could not be put aside ({})", error.kind());
        return false;
    }
    if let Err(error) = certificate.set_aside(root, &suffix, client) {
        log::warn!("The certificate of the registration the server does not know was not put aside ({})", error.kind());
    }
    log::warn!("The server does not know the registration of this computer: it was put aside (*.{suffix}); the computer registers again with the enrollment token configured here");
    true
}

fn sample_quarantine_storage(root: &Path, previous: &mut Option<Instant>, now: Instant) -> Option<StorageStatus> {
    if previous.is_some_and(|previous| now.duration_since(previous) < Duration::from_secs(60)) {
        return None;
    }
    *previous = Some(now);
    quarantine::storage_status(root)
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
    watch_spool: Arc<dlp_watch::WatchSpool>,
    tamper: Arc<TamperWatch>,
    who: Who,
    /// PV-07: the privileged accounts whose commands are registered, as the server names them with the policies.
    command_accounts: crate::commands::Accounts,
    #[cfg(windows)]
    defender_events_live: Arc<AtomicBool>,
    #[cfg(windows)]
    defender_protection: Arc<AtomicU8>,
    can_watch: bool,
    https: bool,
    last_purge: Option<time::OffsetDateTime>,
    last_quarantine_sample: Option<Instant>,
    /// The decisions of the officer to give files back from quarantine that were carried out.
    releases: crate::releases::Releases,
    /// PL-04: the decisions of the officer on requests for approval the person was told about.
    told_decisions: crate::releases::Releases,
    /// WB-01: a browser running without its extension is told as an attempt to get round the protection.
    extension_watch: crate::extension_watch::ExtensionWatch,
    reported_drops: i64,
    update_settings: update::Settings,
    uninstaller: crate::uninstall::Uninstaller,
    /// The server does not know this registration and no token was there: said once in the journal.
    unknown_told: bool,
}

impl Agent {
    /// One exchange with the server. An error ends it; the caller repeats it later.
    fn cycle(&mut self) -> Result<(), ExchangeError> {
        let user = (self.who)();
        self.channels.tidy();

        if self.exchange.ensure_enrolled(&user, settings::enrollment_token)? {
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
                // A certificate that is due is asked for at every exchange: the same refusal is told once.
                Err(error) => {
                    if error.worth_telling(&self.root) {
                        log::warn!("The agent has no new certificate: {error}");
                        (self.emit)("agent.certificate_failed", json!({"reason": error.reason()}), None);
                    }
                }
            }
        }
        let answer = self.exchange.policy()?;
        // AG-03: the server names the certificate it pins for this agent. One it no longer pins (reset in the
        // console, or the answer to a renewal was lost on the way) is forgotten, and a new one is asked for.
        if self.https {
            if let Some(pinned) = answer.get("certificate_sha256").and_then(Value::as_str) {
                if !self.certificate.agrees_with(pinned) {
                    log::warn!("The server pins another certificate for this agent than the one it holds: a new one is asked for");
                    self.certificate.forget(&self.client);
                }
            }
        }
        let pending = answer.get("protection").and_then(|part| part.get("remove_pending")).and_then(Value::as_bool) == Some(true);
        let identity = self.exchange.identity().expect("the agent enrolled before fetching policy");
        let removal_target = dlp_protect::authorize::RemovalTarget {
            server: self.client.address().base.clone(),
            ca_file: std::env::var("DLP_SERVER_CA_FILE").ok(),
            endpoint_id: identity.endpoint_id.clone(),
        };
        let lift = || lift_restrictions(&self.policies, self.interception.storage.as_ref(), &self.root, &self.emit);
        if self.uninstaller.apply(pending, &self.root, &removal_target, lift) {
            // Wait for the installer before starting an update or holding any
            // more files open. The normal service stop still drains the queue.
            return Ok(());
        }

        // AG-07: signed updates are authorised after the agent verifies the package.
        match update::check(&self.client, &self.root, &self.update_settings) {
            Ok(Some(staged)) => {
                let root = self.root.clone();
                let authorize = move || dlp_protect::authorize::grant(&root, 20, dlp_protect::authorize::UPDATE, "agent");
                if let Err(error) = update::apply(&staged, &self.root, &self.update_settings, &authorize) {
                    (self.emit)("agent.update_failed", json!({"reason": error.reason(), "version": staged.version}), None);
                }
            }
            Ok(None) => {}
            Err(error) => self.update_failed(&error),
        }
        let policies: Vec<Value> = json::list(&answer, "policies").to_vec();
        self.policies.set(policies.clone());
        self.discovery.update(dlp_discovery::parse_tasks(&answer));

        // Reference documents and exports of exact data the policies name: fetched when their version changes. They
        // may take longer to come than a request may: they come over the connections for transfers.
        let sets_path = self.root.join("content-sets.bin");
        let sets_version = json::text(&answer, "content_sets");
        if sets_version.is_empty() {
            let _ = dlp_content::sets::clear(&sets_path);
        } else if sets_version != dlp_content::sets::version() {
            let fetched = self.client.fetch("api/v1/agents/content-sets").map_err(|error| error.to_string()).and_then(|reply| {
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

        let storage_state = apply_storage_policy(self.interception.storage.as_ref(), &policies, &self.root, &self.emit);
        if let Err(error) = self.policies.save(&self.root.join("policy.bin")) {
            log::warn!("The policies were not cached ({})", error.kind());
        }
        // The window about a refusal and the watermark, as the console sets them.
        if let Err(error) = dlp_core::look::apply(&answer, &self.root) {
            log::warn!("The settings of the notices and the watermark were not kept ({})", error.kind());
        }
        // Mass export: how many files within how many minutes, on which channels, and whether it is stopped.
        if let Err(error) = dlp_core::bulk::apply(&answer, &self.root) {
            log::warn!("The rule of mass export was not kept ({})", error.kind());
        }
        // Access opened or run out, a rule published or withdrawn: the media connected now are looked at again.
        self.channels.enforce_media();
        // PL-04: what the officer approved although a rule holds it in the browser, and the decisions the person who
        // asked has not heard of yet.
        if let Some(gate) = &self.gate {
            if let Err(error) = gate.approve(&answer) {
                log::warn!("The approvals of the officer were not kept ({})", error.kind());
            }
        }
        for decision in dlp_core::approvals::decisions(&answer) {
            if self.told_decisions.begin(&decision.id) {
                let text = if decision.status == "approved" {
                    let until = clock::parse(&decision.valid_until).map(local_moment).unwrap_or_default();
                    texts::say("Отправка «{0}» на {1} разрешена службой информационной безопасности до {2}. Повторите отправку.", &[&decision.name, &decision.site, &until])
                } else {
                    texts::say("В отправке «{0}» на {1} служба информационной безопасности отказала: {2}", &[&decision.name, &decision.site, &decision.comment])
                };
                notice::show(&texts::say("University DLP: решение по запросу", &[]), &text, 30);
            }
        }
        // Files the officer decided to give back from quarantine: each decision once, its outcome is an event.
        for (request, file) in crate::releases::parse(&answer) {
            if self.releases.begin(&request) {
                self.channels.release(&request, &file);
            }
        }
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

        let browsers = self.gate.as_ref().and_then(|gate| {
            let programs = dlp_protect::programs::running_named(crate::extension_watch::BROWSERS)?;
            let watched = self.policies.observes("web") || dlp_core::bulk::current().watches("web");
            let mut sample = self.extension_watch.look(Instant::now(), &programs, &gate.extension_contacts(), watched);
            for change in sample.changes.drain(..) {
                match change {
                    crate::extension_watch::Change::Missing(details) => (self.emit)("agent.tamper.browser_extension", details, None),
                    crate::extension_watch::Change::Back(details) => (self.emit)("web.extension_restored", details, None),
                }
            }
            Some(sample)
        });
        let covered = browsers.as_ref().is_some_and(|sample| sample.all_active());
        let mut state = Map::new();
        for policy in &policies {
            let Some(status) = receipt(policy, &storage_state, covered, self.channels.watches_downloads()) else { continue };
            state.insert(
                json::text(policy, "id").to_string(),
                json!({
                    "version": json::number_or(policy, "version", 0),
                    "status": status,
                    "note": "Configuration is not proof of a prevented operation",
                }),
            );
        }
        let mut capabilities = self.capabilities(self.gate.as_ref().is_some_and(|gate| gate.extension_present()));
        if self.uninstaller.available(&removal_target) {
            capabilities.push(crate::uninstall::CAPABILITY.into());
        }

        if self.last_purge.is_none_or(|last| now - last > time::Duration::hours(1)) {
            self.last_purge = Some(now);
            let keep_days = dlp_media::quarantine::keep_days();
            let purged = self.interception.writes.purge(&self.root, keep_days);
            if purged > 0 {
                (self.emit)("agent.quarantine_purged", json!({"files": purged, "retention_days": keep_days}), None);
            }
        }

        // PL-02: the groups of the person at the computer decide the rules limited to groups of the directory. The
        // heartbeat comes before the events: those rules judge the events by the groups it tells.
        let groups = if user.is_empty() { Vec::new() } else { session::interactive_groups() };
        let recordings = self.can_watch.then(|| self.watch_spool.recording_status(clock::now()).unwrap_or_default());
        let quarantine_storage = sample_quarantine_storage(&self.root, &mut self.last_quarantine_sample, Instant::now());
        let reports = Reports {
            recordings: recordings.as_deref(),
            quarantine_storage,
            browser_extensions: browsers.as_ref().map(|sample| sample.browsers.as_slice()),
        };
        let heartbeat = self.exchange.heartbeat(&user, &groups, &state, &capabilities, reports).map(drop);
        if heartbeat.is_ok() {
            settle_update(&self.root, || dlp_protect::integrity::rebaseline(&self.install_dir, &self.root));
            if let Err(error) = update::report_status(&self.client, &self.root) {
                log::warn!("The state of the update was not reported ({error})");
            }
        }
        if self.queue.dropped() > self.reported_drops {
            log::warn!("Queue overflow: {} oldest events dropped", self.queue.dropped() - self.reported_drops);
            self.reported_drops = self.queue.dropped();
            (self.emit)("agent.queue_overflow", json!({"dropped_total": self.queue.dropped()}), None);
        }
        deliver_after(heartbeat, || self.deliver())
    }

    /// A failure of the update: told to the server when an offer failed, once per version and reason; no answer of
    /// the server, or a refusal of the question, is no news for it.
    fn update_failed(&self, error: &update::UpdateError) {
        if !error.worth_telling(&self.root) {
            return;
        }
        log::warn!("The update offered was not taken: {error}");
        let mut details = json!({"reason": error.reason()});
        if let Some(version) = error.offered() {
            details["version"] = json!(version);
        }
        (self.emit)("agent.update_failed", details, None);
    }

    /// What a refusal of the server asks of the agent besides waiting: a new certificate, or a new registration.
    fn react(&mut self, error: &ExchangeError) {
        match error {
            ExchangeError::Certificate(_) if self.https && self.certificate.fingerprint().is_some() => {
                log::warn!("The server refuses the certificate of the agent: a new one is asked for");
                self.certificate.forget(&self.client);
            }
            ExchangeError::Unknown(_) => {
                let configured = settings::enrollment_token().is_some();
                registration_lost(&mut self.exchange, &self.certificate, &self.root, &self.client, configured, &mut self.unknown_told);
            }
            _ => {}
        }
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
        if self.channels.watches_downloads() {
            capabilities.push(crate::downloads::EVENT.into());
        }
        // FL-02, MS-02: file operations name their process; files opened by messengers are registered.
        if self.channels.names_processes() {
            capabilities.extend(["file.process".to_string(), "app.file_transfer".to_string()]);
        }
        if dlp_media::storage_policy::enforcement_enabled() {
            capabilities.push("usb.policy".into());
            capabilities.push("usb.install_policy".into());
        }
        if notice::enabled() {
            capabilities.push("user.notice".into());
        }
        capabilities.extend(["removable.write.audit".to_string(), "file.quarantine".to_string(), "file.quarantine.release".to_string(), "media.eject".to_string()]);
        // Files written into the folders of cloud storage are reported, read and, when a rule says so, taken away.
        capabilities.push("file.cloud".into());
        // Many files within a short time on a medium, in a cloud folder or through the browser are a mass export: counted,
        // stopped when the officer says so, told with the person who did it.
        capabilities.push("bulk.export".into());
        // US-08 and PV-07: phones, Bluetooth and disc drives; commands of privileged accounts.
        if cfg!(windows) {
            capabilities.extend(["device.audit".to_string(), "command.audit".to_string()]);
        }
        #[cfg(windows)]
        {
            capabilities.push(crate::defender::CAPABILITY.into());
            capabilities.push("ransomware.behavior".into());
            if self.channels.ransomware_ready() {
                capabilities.push("ransomware.behavior_live".into());
            }
            if self.defender_events_live.load(Ordering::Acquire) {
                capabilities.push("defender.events_live".into());
            }
            capabilities.extend(crate::defender_status::capabilities(&self.defender_protection).map(str::to_string));
        }
        if extension {
            capabilities.push("web.upload".into());
        }
        // What is pasted into the desktop applications of AI services is judged by the rules for their sites.
        // Screenshots too: a picture on the clipboard and a file in the screenshot folders, by the rules of «screen».
        if crate::clipboard::enabled() {
            capabilities.extend([dlp_clip::CAPABILITY, dlp_clip::COPY_CAPABILITY, dlp_clip::SCREEN_CAPABILITY].map(str::to_string));
        }
        if self.can_watch {
            capabilities.extend(["watch.screen", "watch.hourly", "session.screen", "live.screen"].map(str::to_string));
        }
        capabilities
    }
}

/// Runs the agent until the stop is raised; returns the code the service ends with (0: stopped as it was told).
pub fn run(stop: StopToken) -> u32 {
    let root = fsx::data_root();
    if let Err(error) = std::fs::create_dir_all(&root) {
        log::error!("The data folder cannot be made ({})", error.kind());
        return EXIT_DATA_FOLDER;
    }
    let install_dir = fsx::install_dir();
    let service = session::is_system();

    // Events and files taken into quarantine name the person at the computer when they happen.
    let who = session::at_the_console();
    let Some(queue) = open_queue(&root, &who) else { return EXIT_QUEUE };
    let emit = queue::emitter(&queue);
    let certificate = AgentCertificate::load(&root);

    let policies = Policies::new();
    if policies.load(&root.join("policy.bin")).is_err() {
        log::error!("Policy integrity check failed; refusing altered policy cache");
        emit("agent.policy_error", json!({"reason": "cache_integrity"}), None);
    }
    // Reference documents and exports of exact data (hashes only), kept for a start without the server.
    let _ = dlp_content::sets::load(&root.join("content-sets.bin"));
    let analysis: Arc<dyn ContentAnalysis> = Arc::new(dlp_content::Analyzer::new(&install_dir));
    let interception = standard_interception(&install_dir);
    if !dlp_media::storage_policy::enforcement_enabled() {
        apply_storage_policy(interception.storage.as_ref(), &[], &root, &emit);
        #[cfg(windows)]
        crate::channels::apply_install_policy(&dlp_media::install_policy::Plan::default(), &root, &emit);
    }

    // Special control (7.18) and server sessions (7.17): orders, session identifiers and the spool are kept on
    // disk, so recording goes on across a restart and without the server; an order past its term is dropped here.
    let now = clock::now();
    let watch_orders = Arc::new(dlp_watch::WatchState::new(&root, now));
    let watch_sessions = Arc::new(dlp_watch::SessionState::new(&root, now));
    let spool = Arc::new(dlp_watch::WatchSpool::at(&root));
    let can_watch = dlp_watch::supervisor::available();
    let tap = Arc::new(dlp_watch::WatchTap::new(watch_orders.clone(), watch_sessions.clone(), spool.clone(), emit.clone()));
    let hooks = Hooks {
        frame: {
            let tap = tap.clone();
            Arc::new(move |trigger: &str| tap.frame(trigger))
        },
        shadow: {
            let (tap, who) = (tap.clone(), who.clone());
            Arc::new(move |path: &Path, channel: &str, filename: &str, destination: &str, truncated: bool| {
                tap.shadow_copy(&who(), path, channel, filename, destination, truncated)
            })
        },
    };

    // The texts of the window about a refusal and the watermark kept from the last exchange apply at once.
    dlp_core::look::load(&root);
    // The rule of mass export kept from the last answer of the server: a computer away from it counts as well.
    dlp_core::bulk::load(&root);
    let folders = settings::folders("DLP_WATCH_DIRECTORIES");
    let (channels, inspections) =
        Channels::new(&root, policies.clone(), emit.clone(), analysis.clone(), interception.clone(), who.clone(), hooks.clone(), folders.clone());
    let attached = channels.track_attached();
    if !service {
        channels.track_lab_volumes(&std::env::var("DLP_LAB_REMOVABLE_ROOTS").unwrap_or_default());
    }
    // The rules kept from the last exchange already apply, with or without the server.
    channels.enforce_media();
    // FL-02: the process behind each file operation in the folders, from the events of the kernel (the service has the
    // rights for them). MS-02: a file of those folders opened by a desktop messenger or an AI application is
    // registered.
    let (opened, openings) = std::sync::mpsc::sync_channel::<(crate::fileetw::Actor, String)>(256);
    let attribution = Arc::new(crate::fileetw::Attribution::new(Some(opened)));
    let attributed = !folders.is_empty() && match crate::fileetw::start(&folders, attribution.clone(), stop.clone()) {
        Ok(()) => {
            channels.attribute_with(attribution.clone());
            true
        }
        Err(error) => {
            log::info!("File operations are reported without their process: the events of the kernel are not available ({error})");
            false
        }
    };

    let mut threads: Vec<JoinHandle<()>> = Vec::new();
    let mut start = |name: &str, body: Box<dyn FnOnce() + Send>| threads.extend(spawn(name, body));

    #[cfg(windows)]
    {
        let (root, stop) = (root.clone(), stop.clone());
        start("quarantine-encryption", Box::new(move || {
            while !stop.stopped() {
                // Keep old files readable by the prior version until a signed update has passed probation.
                let pause = if update::pending_update(&root).is_some() {
                    Duration::from_secs(5)
                } else {
                    dlp_media::quarantine::encrypt_legacy(&root, &stop);
                    Duration::from_secs(3600)
                };
                if stop.wait(pause) {
                    break;
                }
            }
        }));
    }

    // Defender remediates threats under Windows policy. These threads record its verdicts and report readiness.
    #[cfg(windows)]
    let (defender_events_live, defender_protection) = {
        let events_live = Arc::new(AtomicBool::new(false));
        let protection = Arc::new(AtomicU8::new(0));
        let (event_root, event_queue, event_stop, ready) = (root.clone(), queue.clone(), stop.clone(), events_live.clone());
        start("defender-events", Box::new(move || crate::defender::run(&event_root, event_queue, &event_stop, ready)));
        let (status_stop, state) = (stop.clone(), protection.clone());
        start("defender-status", Box::new(move || crate::defender_status::run(&status_stop, &state)));
        (events_live, protection)
    };

    // Files a browser is about to send to a site: the extension asks this gate on the loopback address.
    let gate = match dlp_gate::BrowserGate::bind(dlp_gate::configured_port(), &root, policies.clone(), emit.clone(), analysis.clone()) {
        Ok(mut gate) => {
            let shadow = hooks.shadow.clone();
            gate.on_shadow(move |path: &Path, filename: &str, site: &str, truncated: bool| shadow(path, "web", filename, site, truncated));
            let in_front = tap.clone();
            gate.on_active(move |url: &str, title: &str| in_front.active_page(url, title));
            let (tap, who) = (tap.clone(), who.clone());
            gate.on_visit(move |url: &str, title: &str| tap.visit(&who(), url, title));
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
    // The watermark over the screen, while the console asks for it: the service keeps a helper in the session of the
    // person, an agent started by a person draws in its own session.
    #[cfg(windows)]
    {
        let (root, stop) = (root.clone(), stop.clone());
        if service {
            start("watermark", Box::new(move || crate::watermark::supervise(root, &stop)));
        } else {
            start("watermark", Box::new(move || crate::watermark::run_here(&root, &stop)));
        }
    }
    if attributed {
        let (observed, observations) = std::sync::mpsc::sync_channel(crate::ransomware::QUEUE_CAPACITY);
        let (watcher, tracing, watched, report, watch_stop) = (channels.clone(), attribution.clone(), folders.clone(), emit.clone(), stop.clone());
        start("ransomware-files", Box::new(move || {
            watcher.observe_ransomware_with(observed);
            crate::ransomware::run(observations, tracing, watched, report, &watch_stop);
        }));
        let (emit, stop) = (emit.clone(), stop.clone());
        start("application-files", Box::new(move || crate::fileetw::run_openings(openings, emit, &stop)));
    }
    // The folders the clients of cloud storage keep in step with the cloud (OneDrive, Google Drive, Dropbox, Yandex
    // Disk…): a file written there leaves the computer without a browser and without a medium.
    {
        let (channels, stop, watched) = (channels.clone(), stop.clone(), folders.clone());
        start("cloud-folders", Box::new(move || channels.run_cloud_watch(&watched, &stop)));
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
    // US-02: media that are not allowed are not installed by Windows at all (with the switch of the installation).
    #[cfg(windows)]
    if dlp_media::storage_policy::enforcement_enabled() {
        let (channels, stop) = (channels.clone(), stop.clone());
        start("install-policy", Box::new(move || channels.run_install_policy(&stop)));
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

    // The capture helpers and spool limits also run from the cached orders, even when TLS or the server address
    // cannot yet be configured. Uploads and live viewing join once a connection is configured.
    let watch_connection = Arc::new(OnceLock::new());
    let live_channel = Arc::new(OnceLock::<Arc<dlp_watch::LiveChannel>>::new());
    if can_watch {
        let live = live_channel.clone();
        let watched_session = Arc::new(move || live.get().and_then(|channel| channel.watched_session()));
        let supervisor = dlp_watch::WatchSupervisor::new(&root, watch_orders.clone(), watch_sessions.clone(), spool.clone(), emit.clone(), Some(watched_session));
        let uploader =
            dlp_watch::WatchUploader::new(watch_connection.clone(), spool.clone(), dlp_watch::SpoolRouter::new(watch_orders.clone(), watch_sessions.clone()), emit.clone());
        let (capture_stop, upload_stop) = (stop.clone(), stop.clone());
        start("watch-supervisor", Box::new(move || supervisor.run(&capture_stop)));
        start("watch-upload", Box::new(move || uploader.run(&upload_stop)));
    }

    // Everything above works from what the computer keeps. The server may not be reachable yet.
    let Some(connections) = connect(&stop, &certificate) else {
        for thread in threads {
            let _ = thread.join();
        }
        return 0;
    };
    let client = connections.client;
    let https = client.address().https;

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

    if can_watch {
        let live = Arc::new(dlp_watch::LiveChannel::new(connections.live, &root));
        let _ = watch_connection.set(connections.watch);
        let _ = live_channel.set(live.clone());
        let reporter = dlp_watch::SessionReporter::new(connections.sessions, watch_sessions.clone(), spool.clone());
        let poll = Duration::from_secs(settings::number("DLP_POLL_SECONDS", 5, 300, 60) as u64);
        let (live_stop, session_stop) = (stop.clone(), stop.clone());
        start("live", Box::new(move || live.run(&live_stop)));
        // The login of an administrator reaches the server on its own connection, before any frame of that session.
        start("sessions", Box::new(move || reporter.run(poll, &session_stop)));
    }

    let mut agent = Agent {
        exchange: Exchange::new(client.clone(), &root),
        releases: crate::releases::Releases::load(&root),
        told_decisions: crate::releases::Releases::kept_in(&root, "approval-notices.txt"),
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
        watch_spool: spool,
        tamper,
        who,
        command_accounts,
        #[cfg(windows)]
        defender_events_live,
        #[cfg(windows)]
        defender_protection,
        can_watch,
        https,
        last_purge: None,
        last_quarantine_sample: None,
        extension_watch: Default::default(),
        reported_drops: queue.dropped(),
        update_settings: update::Settings::from_env(),
        uninstaller: crate::uninstall::Uninstaller::default(),
        unknown_told: false,
    };

    let poll = settings::number("DLP_POLL_SECONDS", 5, 300, 60) as u64;
    let mut backoff = 5u64;
    let mut urgent_seen = 0i64;
    while !stop.stopped() {
        let pause = match agent.cycle() {
            Ok(()) => {
                backoff = 5;
                agent.unknown_told = false;
                agent.channels.server_is(Server::Answers);
                log::info!("Heartbeat and queue sync successful");
                // Ask sooner while a person waits for removable-media access or an officer needs fresh capture status.
                if agent.channels.waits_for_access() {
                    poll.min(5)
                } else if agent.watch_orders.any() {
                    poll.min(60)
                } else {
                    poll
                }
            }
            Err(error) => {
                // A failed cycle (network, malformed answer, local storage, missing token) is repeated with growing
                // pauses; the agent never ends because of one bad answer. Nothing that could hold a secret is logged.
                log::warn!("Server sync failed ({}); retry in {backoff}s", logging::describe(&error));
                agent.react(&error);
                match error {
                    ExchangeError::Unknown(_) | ExchangeError::Disabled(_) => agent.channels.server_is(Server::Refuses),
                    ExchangeError::Unreachable(_) => agent.channels.server_is(Server::Silent),
                    _ => {}
                }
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
                        agent.react(&error);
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
    0
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::testing::{Request, Stub};
    use dlp_core::http::NoIdentity;
    use dlp_core::identity::AgentIdentity;
    use std::sync::Mutex;

    fn scratch(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("dlp-agent-worker-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn quarantine_storage_is_sampled_initially_and_at_most_once_a_minute() {
        let root = scratch("quarantine-sample");
        let first = Instant::now();
        let mut previous = None;
        assert!(sample_quarantine_storage(&root, &mut previous, first).is_some());
        assert!(sample_quarantine_storage(&root, &mut previous, first + Duration::from_secs(59)).is_none());
        assert!(sample_quarantine_storage(&root, &mut previous, first + Duration::from_secs(60)).is_some());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A confirmed update renews the integrity baseline once; an update that is not this agent, or no update at
    /// all, leaves the baseline alone.
    #[test]
    fn a_confirmed_update_makes_its_files_the_integrity_baseline() {
        let root = scratch("settle-update");
        let marker = root.join("update-pending.json");
        let renewed = std::cell::Cell::new(0);
        let renew = || {
            renewed.set(renewed.get() + 1);
            Ok(())
        };

        assert_eq!(settle_update(&root, renew), None);
        // Another version on probation than the one running is not confirmed: it will be taken back.
        std::fs::write(&marker, json!({"version": "0.0.1", "ready": true, "at": "2026-12-21T05:00:00.0000000Z"}).to_string()).unwrap();
        assert_eq!(settle_update(&root, renew), None);
        assert!(marker.exists());
        assert_eq!(renewed.get(), 0);

        std::fs::write(&marker, json!({"version": dlp_core::AGENT_VERSION, "ready": true, "at": "2026-12-21T05:00:00.0000000Z"}).to_string()).unwrap();
        assert_eq!(settle_update(&root, renew).as_deref(), Some(dlp_core::AGENT_VERSION));
        assert!(!marker.exists());
        assert_eq!(renewed.get(), 1);
        // The next exchange finds nothing on probation.
        assert_eq!(settle_update(&root, renew), None);
        assert_eq!(renewed.get(), 1);

        // A baseline that could not be renewed does not hold the confirmation back.
        std::fs::write(&marker, json!({"version": dlp_core::AGENT_VERSION, "ready": true, "at": "2026-12-21T05:00:00.0000000Z"}).to_string()).unwrap();
        let refused = || Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert_eq!(settle_update(&root, refused).as_deref(), Some(dlp_core::AGENT_VERSION));
        assert!(!marker.exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The event about a restriction that did not take says why: the error the mechanism met, else the state.
    #[test]
    fn a_failed_restriction_is_reported_with_its_cause() {
        struct Storage(Option<&'static str>);
        impl RemovableStorage for Storage {
            fn mechanism(&self) -> &'static str {
                "test"
            }
            fn apply(&self, _policies: &[Value], _data_root: &Path) -> String {
                "failed".into()
            }
            fn last_failure(&self) -> Option<&'static str> {
                self.0
            }
            fn describe(&self, _volume: &str) -> Map<String, Value> {
                Map::new()
            }
            fn eject(&self, _device: &Map<String, Value>) -> Result<(), String> {
                Ok(())
            }
        }
        assert_eq!(enforcement_reason(&Storage(Some("UnauthorizedAccessException")), "failed"), "UnauthorizedAccessException");
        assert_eq!(enforcement_reason(&Storage(None), "conflict"), "conflict");
    }

    /// Removed at the order of the officer, the agent leaves no restriction of its own behind: no rule is in force and
    /// the storage policy is taken back before Windows Installer starts.
    #[test]
    fn the_restrictions_of_windows_go_before_the_agent_does() {
        #[derive(Default)]
        struct Storage(Mutex<Vec<usize>>);
        impl RemovableStorage for Storage {
            fn mechanism(&self) -> &'static str {
                "test"
            }
            fn apply(&self, policies: &[Value], _data_root: &Path) -> String {
                self.0.lock().unwrap().push(policies.len());
                "audit".into()
            }
            fn last_failure(&self) -> Option<&'static str> {
                None
            }
            fn describe(&self, _volume: &str) -> Map<String, Value> {
                Map::new()
            }
            fn eject(&self, _device: &Map<String, Value>) -> Result<(), String> {
                Ok(())
            }
        }
        let folder = scratch("lift");
        let (policies, storage) = (Policies::new(), Storage::default());
        policies.set(vec![json!({"id": "p1", "channel": "usb", "mode": "block", "usb_action": "deny_all"})]);
        let emit: Emit = Arc::new(|kind: &str, _: Value, _: Option<i32>| panic!("{kind}"));
        lift_restrictions(&policies, &storage, &folder, &emit);
        assert!(policies.get().is_empty() && !policies.observes("usb"));
        assert_eq!(*storage.0.lock().unwrap(), [0]);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A student logs off, another logs on and plugs a stick in before the agent next talks to its server: the
    /// events name the one at the computer when they happen.
    #[test]
    fn an_event_names_the_person_at_the_computer_when_it_happens() {
        let folder = scratch("who");
        let at_the_console = Arc::new(Mutex::new(r"KAZTBU\student.a".to_string()));
        let who: Who = {
            let at_the_console = at_the_console.clone();
            Arc::new(move || at_the_console.lock().unwrap().clone())
        };
        let queue = open_queue(&folder, &who).unwrap();
        let emit = queue::emitter(&queue);
        emit("usb.volume_connected", json!({"serial": "S1"}), None);
        *at_the_console.lock().unwrap() = r"KAZTBU\student.b".to_string();
        emit("usb.volume_connected", json!({"serial": "S2"}), None);
        let named: Vec<String> = queue.read(10).unwrap().into_iter().map(|event| event.username).collect();
        assert_eq!(named, [r"KAZTBU\student.a", r"KAZTBU\student.b"]);
        drop((emit, queue));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A queue file a power cut left damaged: before, the agent ended at every start — no channel ran, nothing was
    /// enforced, and the service said it stopped normally.
    #[test]
    fn a_damaged_queue_is_set_aside_a_new_one_is_made_and_the_server_is_told() {
        let folder = scratch("queue");
        std::fs::write(folder.join("queue.db"), b"written over after a power cut. ".repeat(256)).unwrap();
        let who: Who = Arc::new(|| r"KAZTBU\student".to_string());
        let queue = open_queue(&folder, &who).expect("a queue to work with");
        let events = queue.read(10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "agent.queue_reset");
        assert_eq!(events[0].details["reason"], json!("not_a_database"));
        let kept = events[0].details["kept_as"].as_str().unwrap().to_string();
        assert!(kept.starts_with("queue.db.damaged-"), "{kept}");
        assert_eq!(std::fs::read(folder.join(&kept)).unwrap(), b"written over after a power cut. ".repeat(256));
        drop(queue);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn the_events_are_delivered_also_when_the_heartbeat_is_refused_but_not_without_any_answer() {
        let delivered = std::cell::Cell::new(0);
        let deliver = || {
            delivered.set(delivered.get() + 1);
            Ok(())
        };
        let refused = deliver_after(Err(ExchangeError::Server("Heartbeat refused (422): user_groups".into())), deliver);
        assert!(matches!(refused, Err(ExchangeError::Server(_))), "the refusal stays the result of the cycle");
        assert_eq!(delivered.get(), 1);
        assert!(matches!(deliver_after(Err(ExchangeError::Unreachable("no answer".into())), deliver), Err(ExchangeError::Unreachable(_))));
        assert_eq!(delivered.get(), 1, "no delivery is tried without a server");
        assert!(deliver_after(Ok(()), deliver).is_ok());
        assert_eq!(delivered.get(), 2);

        // With the real exchange: a server that refuses the heartbeat (too many groups for it) takes the events.
        let folder = scratch("refused-heartbeat");
        let stub = Stub::start(|request: &Request| match request.path.as_str() {
            "/api/v1/agents/heartbeat" => (422, json!({"detail": "Не больше 500"})),
            _ => {
                let ids: Vec<Value> = request.json()["events"].as_array().unwrap().iter().map(|event| event["event_id"].clone()).collect();
                (200, json!({"accepted": ids}))
            }
        });
        let client = Arc::new(Client::new(&stub.address, Duration::from_secs(20), Arc::new(NoIdentity)).unwrap());
        client.set_token(Some("agent-token".into()));
        let exchange = Exchange::new(client, &folder);
        let queue = DurableQueue::open(&folder.join("queue.db")).unwrap();
        queue.add("file.removable_write", json!({"path": r"E:\отчёт.docx"}), None);
        let heartbeat = exchange.heartbeat("", &[], &Map::new(), &[], Reports::default()).map(drop);
        let outcome = deliver_after(heartbeat, || exchange.deliver(&queue).map(drop));
        assert!(matches!(outcome, Err(ExchangeError::Server(_))));
        assert!(queue.is_empty().unwrap());
        drop(queue);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_registration_the_server_does_not_know_is_kept_without_a_token_and_put_aside_with_one() {
        let folder = scratch("unknown");
        AgentIdentity { endpoint_id: "e-1".into(), agent_token: "old-token".into() }.save(&folder.join("identity.bin")).unwrap();
        std::fs::write(folder.join("client-cert.pem"), "a certificate of the old registration").unwrap();
        let stub = Stub::start(|_: &Request| (401, json!({"detail": "Регистрация агента отозвана", "agent": "unknown"})));
        let client = Arc::new(Client::new(&stub.address, Duration::from_secs(20), Arc::new(NoIdentity)).unwrap());
        let mut exchange = Exchange::new(client.clone(), &folder);
        let certificate = AgentCertificate::load(&folder);
        let mut told = false;
        // No token on the computer: everything stays as it is, and the journal says it once.
        assert!(!registration_lost(&mut exchange, &certificate, &folder, &client, false, &mut told));
        assert!(told && exchange.identity().is_some() && folder.join("identity.bin").exists() && client.has_token());
        assert!(!registration_lost(&mut exchange, &certificate, &folder, &client, false, &mut told));
        // With a token: put aside under another name, kept; the next exchange registers the computer anew.
        assert!(registration_lost(&mut exchange, &certificate, &folder, &client, true, &mut told));
        assert!(exchange.identity().is_none() && !client.has_token());
        let names: Vec<String> = std::fs::read_dir(&folder).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
        let aside = |name: &str| names.iter().find(|file| file.starts_with(&format!("{name}.unknown-"))).cloned();
        assert!(!folder.join("identity.bin").exists() && !folder.join("client-cert.pem").exists(), "{names:?}");
        assert_eq!(AgentIdentity::load(&folder.join(aside("identity.bin").unwrap())).unwrap().unwrap().endpoint_id, "e-1");
        assert_eq!(std::fs::read_to_string(folder.join(aside("client-cert.pem").unwrap())).unwrap(), "a certificate of the old registration");
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
