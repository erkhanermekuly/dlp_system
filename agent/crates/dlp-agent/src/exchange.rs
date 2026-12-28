//! The exchange of the agent with its server: enrolment by a token (AG-02), the policies in force, the heartbeat,
//! the delivery of queued events with repeats and without duplicates (AG-05).
//!
//! The requests and answers are those of the C# agent; the handlers are in `server/internal/console`.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dlp_core::http::{Client, HttpError, Reply};
use dlp_core::identity::AgentIdentity;
use dlp_core::queue::{DurableQueue, Telemetry};
use dlp_core::{dpapi, fsx, json, AGENT_VERSION};
use dlp_media::quarantine::StorageStatus;
use dlp_watch::spool::RecordingStatus;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Map, Value};

/// The server takes at most so many events in one delivery…
const BATCH_EVENTS: usize = 100;
/// …and reads at most 2 MiB of a request: a batch stays well below that, what does not fit goes in the next one.
const BATCH_BYTES: usize = 1 << 20;
/// What a heartbeat may tell the server: so many groups of the person, of so many bytes each, and so many receipts
/// of policies. More would have the whole heartbeat refused, and the computer would look gone.
const MAX_GROUPS: usize = 500;
const MAX_GROUP_BYTES: usize = 256;
const MAX_RECEIPTS: usize = 200;
const MAX_WATCH_RECORDINGS: usize = 64;

/// Omitted samples and a successful check with an empty result have different meanings.
#[derive(Default)]
pub struct Reports<'a> {
    pub recordings: Option<&'a [RecordingStatus]>,
    pub quarantine_storage: Option<StorageStatus>,
    pub browser_extensions: Option<&'a [Value]>,
}

#[derive(Debug)]
pub enum ExchangeError {
    /// Nothing can be done until the installation is put right (no enrolment token, a refused registration).
    Setup(String),
    /// No answer from the server: the network, TLS, a timeout. The cycle is repeated later.
    Unreachable(String),
    /// The server refused, or answered with something the agent cannot use; the cycle is repeated later.
    Server(String),
    /// The server does not know the registration of this agent: revoked, or never issued by it.
    Unknown(String),
    /// The agent was switched off in the console: the refusal is waited out.
    Disabled(String),
    /// The server refuses the certificate the agent presents and wants another one.
    Certificate(String),
    Disk(io::Error),
}

impl std::fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExchangeError::Setup(text)
            | ExchangeError::Unreachable(text)
            | ExchangeError::Server(text)
            | ExchangeError::Unknown(text)
            | ExchangeError::Disabled(text)
            | ExchangeError::Certificate(text) => f.write_str(text),
            ExchangeError::Disk(error) => write!(f, "local storage: {}", error.kind()),
        }
    }
}

impl std::error::Error for ExchangeError {}

impl From<HttpError> for ExchangeError {
    fn from(error: HttpError) -> Self {
        match error {
            HttpError::Transport(_) => ExchangeError::Unreachable(error.to_string()),
            _ => ExchangeError::Server(error.to_string()),
        }
    }
}

impl From<io::Error> for ExchangeError {
    fn from(error: io::Error) -> Self {
        ExchangeError::Disk(error)
    }
}

/// The name of this computer as the registry of devices shows it.
pub fn hostname() -> String {
    std::env::var("COMPUTERNAME").ok().filter(|name| !name.is_empty()).unwrap_or_else(|| "unknown".to_string())
}

/// «Microsoft Windows NT 10.0.26200.0»: the form the C# agent reported, kept because protocols of enforcement
/// tests on the server are tied to the system and the version of the agent.
pub fn os_version() -> String {
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;
        if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") {
            let major: u32 = key.get_value("CurrentMajorVersionNumber").unwrap_or(10);
            let minor: u32 = key.get_value("CurrentMinorVersionNumber").unwrap_or(0);
            let build: String = key.get_value("CurrentBuildNumber").unwrap_or_else(|_| "0".to_string());
            return format!("Microsoft Windows NT {major}.{minor}.{build}.0");
        }
    }
    std::env::consts::OS.to_string()
}

fn refusal(what: &str, reply: &Reply) -> String {
    format!("{what} ({}): {}", reply.status, reply.detail()).trim_end_matches([' ', ':']).to_string()
}

/// A refusal of the server as the agent acts on it. A 401 says beside its reason whether the server does not know
/// this registration («agent»: «unknown» — revoked or never issued; «disabled» — switched off in the console, which
/// is waited out) or refuses the certificate presented («certificate»: «renew»).
fn refused(what: &str, reply: &Reply) -> ExchangeError {
    let text = refusal(what, reply);
    if reply.status == 401 {
        let answer = reply.json().unwrap_or(Value::Null);
        match json::text(&answer, "agent") {
            "unknown" => return ExchangeError::Unknown(text),
            "disabled" => return ExchangeError::Disabled(text),
            _ => {}
        }
        if json::text(&answer, "certificate") == "renew" {
            return ExchangeError::Certificate(text);
        }
    }
    ExchangeError::Server(text)
}

/// What the server answered to a batch of events.
#[derive(Debug, Default, PartialEq)]
pub struct Delivery {
    /// Events the server has now (taken or known already): they left the queue.
    pub delivered: usize,
    /// Events the server will never take (malformed or too large for it): removed so that they do not block the queue.
    pub rejected: usize,
    /// Notices for the person asked for by policies: title and text.
    pub notices: Vec<(String, String)>,
}

/// The first events whose batch stays within `limit` bytes; at least one.
fn within_bytes(mut events: Vec<Telemetry>, limit: usize) -> Vec<Telemetry> {
    let mut size = r#"{"events":[]}"#.len();
    let mut count = 0;
    for event in &events {
        size += serde_json::to_vec(event).map_or(0, |bytes| bytes.len()) + 1;
        if count > 0 && size > limit {
            break;
        }
        count += 1;
    }
    events.truncate(count);
    events
}

pub struct Exchange {
    client: Arc<Client>,
    identity_path: PathBuf,
    pending_path: PathBuf,
    identity: Option<AgentIdentity>,
}

impl Exchange {
    /// Reads the registration kept on disk, if any. An unreadable one (another computer's file, a changed file)
    /// is reported in the journal: a new enrolment token is needed.
    pub fn new(client: Arc<Client>, root: &Path) -> Exchange {
        let identity_path = root.join("identity.bin");
        let identity = match AgentIdentity::load(&identity_path) {
            Ok(identity) => identity,
            Err(_) => {
                log::error!("Stored agent identity is unreadable; a new enrollment token is required");
                None
            }
        };
        if let Some(identity) = &identity {
            client.set_token(Some(identity.agent_token.clone()));
        }
        Exchange { client, identity_path, pending_path: root.join("pending-enrollment.bin"), identity }
    }

    pub fn identity(&self) -> Option<&AgentIdentity> {
        self.identity.as_ref()
    }

    /// Registers the computer when it is not registered yet, with the enrolment token `token` gives (asked only
    /// then); true when it was registered just now.
    ///
    /// The agent makes its own key before it asks and keeps it: when the answer is lost on the way, the repeated
    /// request with the same token and key gets the same registration back instead of «token already used».
    pub fn ensure_enrolled(&mut self, username: &str, token: impl FnOnce() -> Option<String>) -> Result<bool, ExchangeError> {
        if self.identity.is_some() {
            return Ok(false);
        }
        let token = token().filter(|token| !token.is_empty()).ok_or_else(|| ExchangeError::Setup("Set DLP_ENROLLMENT_TOKEN for enrollment".into()))?;
        let key = match fsx::read_protected(&self.pending_path) {
            Ok(Some(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
            _ => {
                let mut random = [0u8; 32];
                SystemRandom::new().fill(&mut random).map_err(|_| ExchangeError::Setup("no random numbers".into()))?;
                let key: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
                fsx::atomic_write(&self.pending_path, &dpapi::protect(key.as_bytes())?)?;
                key
            }
        };
        let reply = self.client.post_json(
            "api/v1/agents/enroll",
            &json!({
                "token": token,
                "agent_key": key,
                "hostname": hostname(),
                "username": username,
                "os": os_version(),
                "agent_version": AGENT_VERSION,
            }),
        )?;
        if !reply.ok() {
            // The server says why (token expired, already used, unknown); the journal keeps that, never the token.
            return Err(ExchangeError::Setup(refusal("Enrollment refused", &reply)));
        }
        let answer = reply.json()?;
        let identity = AgentIdentity { endpoint_id: json::text(&answer, "endpoint_id").to_string(), agent_token: json::text(&answer, "agent_token").to_string() };
        if identity.endpoint_id.is_empty() || identity.agent_token.is_empty() {
            return Err(ExchangeError::Server("Empty enrollment response".into()));
        }
        identity.save(&self.identity_path)?;
        fsx::remove(&self.pending_path)?;
        self.client.set_token(Some(identity.agent_token.clone()));
        self.identity = Some(identity);
        Ok(true)
    }

    /// Puts the registration kept on disk aside, renamed with `suffix` (kept for an administrator who wants it
    /// back), and forgets it: the server does not know it, and the computer registers again with a token.
    pub fn set_aside(&mut self, suffix: &str) -> io::Result<()> {
        fsx::set_aside(&self.identity_path, suffix)?;
        self.identity = None;
        self.client.set_token(None);
        Ok(())
    }

    /// The policies of this computer with everything that travels with them (orders of special control, the policy
    /// of server sessions, the version of the reference sets, the self-protection part, tasks of the search, the
    /// certificate the server pins for this agent).
    pub fn policy(&self) -> Result<Value, ExchangeError> {
        let reply = self.client.get("api/v1/agents/policy")?;
        if !reply.ok() {
            // The reason the server gives (a revoked registration, a certificate it wants) goes into the journal.
            return Err(refused("Policies refused", &reply));
        }
        let answer = reply.json()?;
        if !answer.get("policies").is_some_and(Value::is_array) {
            return Err(ExchangeError::Server("the policy answer holds no policies".into()));
        }
        Ok(answer)
    }

    /// Tells the server the agent is alive, who is at the computer and in which groups of the directory, which
    /// version of each policy it applies and with what result, and what it is able to do — as much of it as the
    /// server takes.
    pub fn heartbeat(
        &self, username: &str, groups: &[String], policy_state: &Map<String, Value>, capabilities: &[String], reports: Reports<'_>,
    ) -> Result<Value, ExchangeError> {
        // A name longer than the server keeps is dropped there anyway: it takes the place of no name it keeps.
        let groups: Vec<&String> = groups.iter().filter(|group| group.len() <= MAX_GROUP_BYTES).take(MAX_GROUPS).collect();
        let receipts: Map<String, Value> = policy_state.iter().take(MAX_RECEIPTS).map(|(policy, receipt)| (policy.clone(), receipt.clone())).collect();
        let mut body = json!({ "username": username, "user_groups": groups, "agent_version": AGENT_VERSION, "policy_state": receipts, "capabilities": capabilities });
        if let Some(recordings) = reports.recordings {
            body["watch_recordings"] = json!(&recordings[..recordings.len().min(MAX_WATCH_RECORDINGS)]);
        }
        if let Some(storage) = reports.quarantine_storage {
            body["quarantine_storage"] = json!(storage);
        }
        if let Some(browsers) = reports.browser_extensions {
            body["browser_extensions"] = json!(browsers);
        }
        let reply = self.client.post_json("api/v1/agents/heartbeat", &body)?;
        if !reply.ok() {
            return Err(refused("Heartbeat refused", &reply));
        }
        Ok(reply.json()?)
    }

    fn send(&self, batch: &[Telemetry]) -> Result<Reply, ExchangeError> {
        Ok(self.client.post_json("api/v1/agents/events:batch", &json!({ "events": batch }))?)
    }

    fn taken(answer: &Value) -> Vec<String> {
        json::strings(answer, "accepted").into_iter().chain(json::strings(answer, "duplicates")).map(str::to_string).collect()
    }

    fn notices(answer: &Value, into: &mut Vec<(String, String)>) {
        for notice in json::list(answer, "notices") {
            into.push((json::text(notice, "title").to_string(), json::text(notice, "text").to_string()));
        }
    }

    /// Sends the queue: up to ten batches of up to a hundred events and a megabyte, events of self-protection
    /// first. An event leaves the queue only when the server says it has it (taken now, or a duplicate of an
    /// earlier delivery whose answer was lost). A batch the server refuses for what is in it is halved until the
    /// event behind the refusal is found: one bad event must not hold back all that follow it.
    pub fn deliver(&self, queue: &DurableQueue) -> Result<Delivery, ExchangeError> {
        let mut delivery = Delivery::default();
        for _ in 0..10 {
            let batch = within_bytes(queue.read(BATCH_EVENTS)?, BATCH_BYTES);
            if batch.is_empty() {
                break;
            }
            if !self.deliver_part(queue, &batch, &mut delivery)? {
                // Nothing moved: do not spin on the same batch in this cycle.
                break;
            }
        }
        Ok(delivery)
    }

    /// Sends a part of a batch; true when any of its events left the queue.
    fn deliver_part(&self, queue: &DurableQueue, events: &[Telemetry], delivery: &mut Delivery) -> Result<bool, ExchangeError> {
        let reply = self.send(events)?;
        if reply.ok() {
            let answer = reply.json()?;
            let taken = Self::taken(&answer);
            delivery.delivered += taken.len();
            queue.ack(taken.iter().map(String::as_str))?;
            Self::notices(&answer, &mut delivery.notices);
            return Ok(!taken.is_empty());
        }
        // Refused for what the batch holds: larger than the server reads (413), an event malformed for it (422), the
        // identifier of an event held already (409: delivered under an earlier registration of this computer, or by
        // a delivery that ran at the same moment).
        if !matches!(reply.status, 409 | 413 | 422) {
            return Err(refused("Events refused", &reply));
        }
        if events.len() > 1 {
            let (first, second) = events.split_at(events.len() / 2);
            let moved = self.deliver_part(queue, first, delivery)?;
            return Ok(self.deliver_part(queue, second, delivery)? || moved);
        }
        let event = &events[0];
        match reply.status {
            409 => {
                log::warn!("The server holds an event of type {} under its identifier already; it was removed from the queue", event.event_type);
                delivery.delivered += 1;
            }
            413 => {
                log::warn!("An event of type {} is larger than the server takes; it was removed from the queue", event.event_type);
                delivery.rejected += 1;
            }
            _ => {
                log::warn!("The server refused an event of type {} as malformed; it was removed from the queue", event.event_type);
                delivery.rejected += 1;
            }
        }
        queue.ack([event.event_id.as_str()])?;
        Ok(true)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::testing::{Request, Stub};
    use dlp_core::http::NoIdentity;
    use std::time::Duration;

    fn scratch(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("dlp-agent-exchange-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    fn client(stub: &Stub) -> Arc<Client> {
        let client = Client::new(&stub.address, Duration::from_secs(20), Arc::new(NoIdentity)).unwrap();
        client.set_token(Some("agent-token".into()));
        Arc::new(client)
    }

    /// A server that reads 2 MiB of a request and takes every event of a batch it read — except those the test
    /// names in `refuse`: an event whose details hold that field gets the batch the status beside it.
    fn events_server(refuse: &'static [(&'static str, u16)]) -> Stub {
        Stub::start(move |request: &Request| {
            if request.body.len() > 2 << 20 {
                return (413, json!({"detail": "Запрос превышает 2 MiB"}));
            }
            let events = request.json()["events"].as_array().cloned().unwrap_or_default();
            for (field, status) in refuse {
                if events.iter().any(|event| event["details"].get(*field).is_some()) {
                    return (*status, json!({"detail": "refused"}));
                }
            }
            let ids: Vec<Value> = events.iter().map(|event| event["event_id"].clone()).collect();
            (200, json!({"accepted": ids, "duplicates": [], "notices": []}))
        })
    }

    fn delivered_types(stub: &Stub) -> Vec<String> {
        stub.to("/api/v1/agents/events:batch")
            .iter()
            .filter(|request| request.body.len() <= 2 << 20)
            .flat_map(|request| {
                let answer = request.json();
                answer["events"].as_array().unwrap().iter().map(|event| event["event_type"].as_str().unwrap().to_string()).collect::<Vec<_>>()
            })
            .collect()
    }

    /// Letters to a thousand long addresses each, queued by an agent that named every recipient: together more than
    /// the server reads. Before, the same oversized batch was refused at every exchange and nothing behind it came.
    #[test]
    fn events_more_than_a_delivery_the_server_reads_go_in_batches_it_takes() {
        let folder = scratch("bytes");
        let queue = DurableQueue::open(&folder.join("queue.db")).unwrap();
        let recipients: Vec<String> = (0..1000).map(|n| format!("{}{n}@gmail.com", "a".repeat(300))).collect();
        for _ in 0..7 {
            queue.add("web.message", json!({"subject": "Рассылка", "recipients": recipients, "recipients_count": 1000}), Some(2));
        }
        queue.add("usb.volume_connected", json!({"serial": "S1"}), None);
        let stub = events_server(&[]);
        let exchange = Exchange::new(client(&stub), &folder);
        let delivery = exchange.deliver(&queue).unwrap();
        assert_eq!((delivery.delivered, delivery.rejected), (8, 0));
        assert!(queue.is_empty().unwrap());
        let sizes: Vec<usize> = stub.requests().iter().map(|request| request.body.len()).collect();
        assert!(sizes.iter().all(|size| *size <= BATCH_BYTES + (400 << 10)), "{sizes:?}");
        assert_eq!(delivered_types(&stub).last().map(String::as_str), Some("usb.volume_connected"));
        drop(queue);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn an_event_larger_than_the_server_takes_leaves_the_queue_and_the_others_arrive() {
        let folder = scratch("too-large");
        let queue = DurableQueue::open(&folder.join("queue.db")).unwrap();
        queue.add("file.created", json!({"path": "a.txt"}), None);
        queue.add("file.created", json!({"path": "b.txt", "note": "x".repeat(3 << 20)}), None);
        queue.add("file.created", json!({"path": "c.txt"}), None);
        let stub = events_server(&[]);
        let exchange = Exchange::new(client(&stub), &folder);
        let delivery = exchange.deliver(&queue).unwrap();
        assert_eq!((delivery.delivered, delivery.rejected), (2, 1));
        assert!(queue.is_empty().unwrap());
        assert_eq!(delivered_types(&stub).len(), 2);
        drop(queue);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// One malformed event and one whose identifier the server holds already (delivered under an earlier
    /// registration of this computer) among many: the batch is halved until each is found; all others arrive.
    #[test]
    fn a_batch_refused_for_one_of_its_events_is_halved_until_that_event_is_found() {
        let folder = scratch("halved");
        let queue = DurableQueue::open(&folder.join("queue.db")).unwrap();
        for n in 0..40 {
            let details = match n {
                13 => json!({"malformed": true}),
                29 => json!({"taken": true}),
                _ => json!({"n": n}),
            };
            queue.add("file.created", details, None);
        }
        let stub = events_server(&[("malformed", 422), ("taken", 409)]);
        let exchange = Exchange::new(client(&stub), &folder);
        let delivery = exchange.deliver(&queue).unwrap();
        // The event the server holds counts as delivered; the malformed one as rejected.
        assert_eq!((delivery.delivered, delivery.rejected), (39, 1));
        assert!(queue.is_empty().unwrap());
        // Halving finds the two events with a few requests, not one request per event.
        assert!(stub.requests().len() < 30, "{} requests for 40 events", stub.requests().len());
        drop(queue);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_heartbeat_tells_no_more_groups_and_receipts_than_the_server_takes() {
        let stub = Stub::start(|_: &Request| (200, json!({"server_time": "now"})));
        let folder = scratch("heartbeat");
        let exchange = Exchange::new(client(&stub), &folder);
        let mut groups: Vec<String> = (0..520).map(|n| format!(r"KAZTBU\group-{n:03}")).collect();
        groups.insert(3, format!(r"KAZTBU\{}", "g".repeat(300)));
        let receipts: Map<String, Value> = (0..230).map(|n| (format!("policy-{n:03}"), json!({"version": 1, "status": "audit"}))).collect();
        let reports = Reports { recordings: Some(&[]), browser_extensions: Some(&[]), ..Default::default() };
        exchange.heartbeat(r"KAZTBU\it.admin", &groups, &receipts, &["usb.audit".to_string()], reports).unwrap();
        assert_eq!(stub.to("/api/v1/agents/heartbeat")[0].method, "POST");
        let told = stub.to("/api/v1/agents/heartbeat")[0].json();
        assert_eq!(told["watch_recordings"], json!([]));
        assert_eq!(told["browser_extensions"], json!([]));
        let named = told["user_groups"].as_array().unwrap();
        assert_eq!(named.len(), 500);
        assert!(named.iter().all(|group| group.as_str().unwrap().len() <= 256));
        assert_eq!(named[3], json!(r"KAZTBU\group-003"));
        assert_eq!(told["policy_state"].as_object().unwrap().len(), 200);
        assert!(told["policy_state"].get("policy-000").is_some() && told["policy_state"].get("policy-200").is_none());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn an_authenticated_heartbeat_includes_quarantine_storage_only_when_sampled() {
        let stub = Stub::start(|_: &Request| (200, json!({"server_time": "now"})));
        let folder = scratch("quarantine-storage");
        let exchange = Exchange::new(client(&stub), &folder);
        let storage = StorageStatus { used_bytes: 31, quota_bytes: 4_294_967_296, disk_free_bytes: 99_999_999, disk_reserve_bytes: 67_108_864 };
        let browsers = [json!({"browser":"brave.exe","status":"waiting"}), json!({"browser":"opera.exe","status":"missing"})];
        let reports = Reports { quarantine_storage: Some(storage), browser_extensions: Some(&browsers), ..Default::default() };
        exchange.heartbeat("", &[], &Map::new(), &[], reports).unwrap();
        exchange.heartbeat("", &[], &Map::new(), &[], Reports::default()).unwrap();
        let requests = stub.to("/api/v1/agents/heartbeat");
        assert_eq!(requests[0].authorization, "Bearer agent-token");
        assert_eq!(requests[0].json()["quarantine_storage"], json!({
            "used_bytes": 31, "quota_bytes": 4_294_967_296_u64, "disk_free_bytes": 99_999_999, "disk_reserve_bytes": 67_108_864,
        }));
        assert!(requests[1].json().get("quarantine_storage").is_none());
        assert_eq!(requests[0].json()["browser_extensions"], json!(browsers));
        assert!(requests[1].json().get("browser_extensions").is_none());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_refusal_tells_whether_the_registration_or_the_certificate_is_the_reason() {
        let folder = scratch("refusals");
        let answer = |body: Value| Stub::start(move |_: &Request| (401, body.clone()));
        let ask = |stub: &Stub| Exchange::new(client(stub), &folder).policy().unwrap_err();
        assert!(matches!(ask(&answer(json!({"detail": "Регистрация агента отозвана", "agent": "unknown"}))), ExchangeError::Unknown(_)));
        assert!(matches!(ask(&answer(json!({"detail": "Сертификат принадлежит другому агенту", "certificate": "renew"}))), ExchangeError::Certificate(_)));
        // Switched off in the console: waited out, the registration is kept.
        assert!(matches!(ask(&answer(json!({"detail": "Регистрация агента отозвана", "agent": "disabled"}))), ExchangeError::Disabled(_)));
        // An older server says only why.
        assert!(matches!(ask(&answer(json!({"detail": "Регистрация агента отозвана"}))), ExchangeError::Server(_)));
        let heartbeat = Exchange::new(client(&answer(json!({"detail": "x", "agent": "unknown"}))), &folder)
            .heartbeat("", &[], &Map::new(), &[], Reports::default()).unwrap_err();
        assert!(matches!(heartbeat, ExchangeError::Unknown(_)));
        let nobody = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let away = Arc::new(Client::new(&format!("http://{nobody}"), Duration::from_secs(5), Arc::new(NoIdentity)).unwrap());
        assert!(matches!(Exchange::new(away, &folder).policy().unwrap_err(), ExchangeError::Unreachable(_)));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_registration_set_aside_is_kept_on_disk_and_the_computer_registers_again_with_the_token() {
        let folder = scratch("again");
        let old = AgentIdentity { endpoint_id: "e-1".into(), agent_token: "old-token".into() };
        old.save(&folder.join("identity.bin")).unwrap();
        let stub = Stub::start(|request: &Request| match request.path.as_str() {
            "/api/v1/agents/enroll" => (201, json!({"endpoint_id": "e-2", "agent_token": request.json()["agent_key"], "poll_seconds": 60})),
            _ => (200, json!({"policies": []})),
        });
        let client = client(&stub);
        let mut exchange = Exchange::new(client.clone(), &folder);
        assert_eq!(exchange.identity().map(|identity| identity.endpoint_id.as_str()), Some("e-1"));
        exchange.set_aside("unknown-20261123T101500Z").unwrap();
        assert!(exchange.identity().is_none() && !client.has_token());
        assert_eq!(AgentIdentity::load(&folder.join("identity.bin.unknown-20261123T101500Z")).unwrap(), Some(old));
        assert!(matches!(exchange.ensure_enrolled("", || None), Err(ExchangeError::Setup(_))));
        assert!(exchange.ensure_enrolled(r"KAZTBU\student", || Some("new-token".into())).unwrap());
        assert_eq!(exchange.identity().unwrap().endpoint_id, "e-2");
        assert_eq!(stub.to("/api/v1/agents/enroll")[0].json()["token"], json!("new-token"));
        exchange.policy().unwrap();
        let key = stub.to("/api/v1/agents/enroll")[0].json()["agent_key"].as_str().unwrap().to_string();
        assert_eq!(stub.to("/api/v1/agents/policy")[0].authorization, format!("Bearer {key}"));
        assert_eq!(Exchange::new(client, &folder).identity().unwrap().endpoint_id, "e-2");
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
