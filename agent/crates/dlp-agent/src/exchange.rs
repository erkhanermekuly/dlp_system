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
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};

#[derive(Debug)]
pub enum ExchangeError {
    /// Nothing can be done until the installation is put right (no enrolment token, a refused registration).
    Setup(String),
    /// The server did not answer or refused; the cycle is repeated later.
    Server(String),
    Disk(io::Error),
}

impl std::fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExchangeError::Setup(text) | ExchangeError::Server(text) => f.write_str(text),
            ExchangeError::Disk(error) => write!(f, "local storage: {}", error.kind()),
        }
    }
}

impl std::error::Error for ExchangeError {}

impl From<HttpError> for ExchangeError {
    fn from(error: HttpError) -> Self {
        ExchangeError::Server(error.to_string())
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

/// What the server answered to a batch of events.
#[derive(Debug, Default, PartialEq)]
pub struct Delivery {
    /// Events the server has now (taken or known already): they left the queue.
    pub delivered: usize,
    /// Events the server will never take (malformed for it): removed so that they do not block the queue.
    pub rejected: usize,
    /// Notices for the person asked for by policies: title and text.
    pub notices: Vec<(String, String)>,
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

    /// Registers the computer when it is not registered yet; true when it was registered just now.
    ///
    /// The agent makes its own key before it asks and keeps it: when the answer is lost on the way, the repeated
    /// request with the same token and key gets the same registration back instead of «token already used».
    pub fn ensure_enrolled(&mut self, username: &str) -> Result<bool, ExchangeError> {
        if self.identity.is_some() {
            return Ok(false);
        }
        let token = std::env::var("DLP_ENROLLMENT_TOKEN")
            .ok()
            .filter(|token| !token.is_empty())
            .ok_or_else(|| ExchangeError::Setup("Set DLP_ENROLLMENT_TOKEN for enrollment".into()))?;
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
        std::env::remove_var("DLP_ENROLLMENT_TOKEN");
        self.client.set_token(Some(identity.agent_token.clone()));
        self.identity = Some(identity);
        Ok(true)
    }

    /// The policies of this computer with everything that travels with them (orders of special control, the policy
    /// of server sessions, the version of the reference sets, the self-protection part, tasks of the search).
    pub fn policy(&self) -> Result<Value, ExchangeError> {
        let reply = self.client.get("api/v1/agents/policy")?;
        if !reply.ok() {
            // The reason the server gives (a revoked registration, a certificate it wants) goes into the journal.
            return Err(ExchangeError::Server(format!("{} {}", reply.status, reply.detail())));
        }
        let answer = reply.json()?;
        if !answer.get("policies").is_some_and(Value::is_array) {
            return Err(ExchangeError::Server("the policy answer holds no policies".into()));
        }
        Ok(answer)
    }

    /// Tells the server the agent is alive, who is at the computer and in which groups of the directory, which
    /// version of each policy it applies and with what result, and what it is able to do.
    pub fn heartbeat(&self, username: &str, groups: &[String], policy_state: &Value, capabilities: &[String]) -> Result<Value, ExchangeError> {
        let reply = self.client.post_json(
            "api/v1/agents/heartbeat",
            &json!({ "username": username, "user_groups": groups, "agent_version": AGENT_VERSION, "policy_state": policy_state, "capabilities": capabilities }),
        )?;
        if !reply.ok() {
            return Err(ExchangeError::Server(refusal("Heartbeat refused", &reply)));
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

    /// Sends the queue: up to ten batches of a hundred, events of self-protection first. An event leaves the queue
    /// only when the server says it has it (taken now, or a duplicate of an earlier delivery whose answer was lost).
    /// An event the server refuses as malformed is found by sending the batch one by one and is removed: one bad
    /// event must not hold back all that follow it.
    pub fn deliver(&self, queue: &DurableQueue) -> Result<Delivery, ExchangeError> {
        let mut delivery = Delivery::default();
        for _ in 0..10 {
            let batch = queue.read(100)?;
            if batch.is_empty() {
                break;
            }
            let reply = self.send(&batch)?;
            if reply.ok() {
                let answer = reply.json()?;
                let taken = Self::taken(&answer);
                delivery.delivered += taken.len();
                queue.ack(taken.iter().map(String::as_str))?;
                Self::notices(&answer, &mut delivery.notices);
                if taken.is_empty() {
                    // Nothing moved: do not spin on the same batch in this cycle.
                    break;
                }
                continue;
            }
            if reply.status != 422 {
                return Err(ExchangeError::Server(refusal("Events refused", &reply)));
            }
            for event in &batch {
                let single = self.send(std::slice::from_ref(event))?;
                if single.ok() {
                    let answer = single.json()?;
                    let taken = Self::taken(&answer);
                    delivery.delivered += taken.len();
                    queue.ack(taken.iter().map(String::as_str))?;
                    Self::notices(&answer, &mut delivery.notices);
                } else if single.status == 422 {
                    log::warn!("The server refused an event of type {} as malformed; it was removed from the queue", event.event_type);
                    queue.ack([event.event_id.as_str()])?;
                    delivery.rejected += 1;
                } else {
                    return Err(ExchangeError::Server(refusal("Events refused", &single)));
                }
            }
        }
        Ok(delivery)
    }
}
