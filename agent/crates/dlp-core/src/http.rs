//! The connection of the agent to its server (ТЗ 2.1, AG-03, SC-01).
//!
//! HTTPS only, except the plain loopback address of a server on this very computer. With `DLP_SERVER_CA_FILE` the
//! agent trusts exactly the certificate authority in that file (the authority of the installation, made by
//! «dlp-server tls-init») and nobody else — not even the authorities Windows trusts — so nothing has to be put
//! into the certificate store of the computer. Without it the usual trust of Windows applies. The name in the
//! certificate must match the address in either case. Every TLS connection presents the client certificate of
//! the agent once it has one (mutual TLS); the key may live in the TPM, so signing is asked of a
//! [`ClientIdentity`], never done with key bytes held here.

use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use rustls::client::ResolvesClientCert;
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use serde_json::Value;

/// The certificate the agent presents, when it has one. Implemented by `dlp-identity` (key in the TPM or under
/// DPAPI); asked at every TLS handshake, so a renewed certificate is used by the next connection.
pub trait ClientIdentity: Send + Sync {
    fn certified_key(&self) -> Option<Arc<CertifiedKey>>;
}

/// No client certificate: before enrolment, in tests, over the loopback address.
pub struct NoIdentity;

impl ClientIdentity for NoIdentity {
    fn certified_key(&self) -> Option<Arc<CertifiedKey>> {
        None
    }
}

struct Resolver(Arc<dyn ClientIdentity>);

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientIdentity")
    }
}
impl ResolvesClientCert for Resolver {
    fn resolve(&self, _root_hint_subjects: &[&[u8]], _sigschemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.0.certified_key()
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[derive(Debug)]
pub enum HttpError {
    /// The address of the server is not acceptable (plain HTTP to another computer, no host).
    Address(String),
    /// TLS could not be set up: the file of the certificate authority is missing or holds no certificate.
    Trust(String),
    /// No answer: refused connection, failed handshake, timeout. The text names the kind, never a secret.
    Transport(String),
    /// The answer could not be read or is not what was expected.
    Body(String),
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpError::Address(text) => write!(f, "server address: {text}"),
            HttpError::Trust(text) => write!(f, "server trust: {text}"),
            HttpError::Transport(text) => write!(f, "no answer from the server: {text}"),
            HttpError::Body(text) => write!(f, "answer of the server: {text}"),
        }
    }
}

impl std::error::Error for HttpError {}

impl From<HttpError> for io::Error {
    fn from(error: HttpError) -> Self {
        io::Error::other(error.to_string())
    }
}

/// An answer of the server with any status: the caller decides what a 401, a 409 or a 422 means.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
    content_type: String,
}

impl Reply {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json(&self) -> Result<Value, HttpError> {
        serde_json::from_slice(&self.body).map_err(|error| HttpError::Body(format!("not JSON ({error})")))
    }

    pub fn content_type(&self) -> &str {
        &self.content_type
    }

    /// The reason the server gives for a refusal (`{"detail": "…"}`), shortened; never logged with secrets by the server.
    pub fn detail(&self) -> String {
        let said = self.json().ok().and_then(|value| value.get("detail").and_then(Value::as_str).map(str::to_string)).unwrap_or_else(|| self.text());
        said.chars().take(300).collect()
    }

    /// `Ok(self)` for 2xx, otherwise an error that carries the status and the reason.
    pub fn success(self) -> Result<Reply, HttpError> {
        if self.ok() {
            Ok(self)
        } else {
            Err(HttpError::Body(format!("{} {}", self.status, self.detail())))
        }
    }
}

/// The parts of a server address the agent needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerAddress {
    pub base: String,
    pub https: bool,
    pub loopback: bool,
}

/// Checks the address given at installation: HTTPS, or plain HTTP to this very computer only.
pub fn server_address(url: &str) -> Result<ServerAddress, HttpError> {
    let url = url.trim().trim_end_matches('/');
    let (scheme, rest) = url.split_once("://").ok_or_else(|| HttpError::Address("no scheme".into()))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        authority.rsplit_once(':').map_or(authority, |(host, port)| if port.chars().all(|c| c.is_ascii_digit()) { host } else { authority })
    };
    if host.is_empty() {
        return Err(HttpError::Address("no host".into()));
    }
    let loopback = host.eq_ignore_ascii_case("localhost") || host == "::1" || host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_loopback());
    let https = match scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" if loopback => false,
        "http" => return Err(HttpError::Address("HTTPS required for a server on another computer".into())),
        other => return Err(HttpError::Address(format!("unsupported scheme {other}"))),
    };
    Ok(ServerAddress { base: url.to_string(), https, loopback })
}

fn roots(pinned_ca: Option<&[u8]>) -> Result<RootCertStore, HttpError> {
    if let Some(pem) = pinned_ca {
        let mut store = RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(pem) {
            let certificate = certificate.map_err(|error| HttpError::Trust(format!("The pinned CA is damaged ({error})")))?;
            store.add(certificate).map_err(|error| HttpError::Trust(format!("The pinned CA: {error}")))?;
        }
        if store.is_empty() {
            return Err(HttpError::Trust("The pinned CA holds no certificate".into()));
        }
        return Ok(store);
    }
    let mut store = RootCertStore::empty();
    match std::env::var("DLP_SERVER_CA_FILE").ok().filter(|file| !file.trim().is_empty()) {
        Some(file) => {
            let certificates =
                CertificateDer::pem_file_iter(Path::new(&file)).map_err(|error| HttpError::Trust(format!("DLP_SERVER_CA_FILE cannot be read ({error})")))?;
            for certificate in certificates {
                let certificate = certificate.map_err(|error| HttpError::Trust(format!("DLP_SERVER_CA_FILE is damaged ({error})")))?;
                store.add(certificate).map_err(|error| HttpError::Trust(format!("DLP_SERVER_CA_FILE: {error}")))?;
            }
            if store.is_empty() {
                return Err(HttpError::Trust("DLP_SERVER_CA_FILE holds no certificate".into()));
            }
        }
        None => {
            // The usual trust of Windows; a certificate the store cannot parse is skipped.
            for certificate in rustls_native_certs::load_native_certs().certs {
                let _ = store.add(certificate);
            }
        }
    }
    Ok(store)
}

fn tls_config(identity: Arc<dyn ClientIdentity>, pinned_ca: Option<&[u8]>) -> Result<rustls::ClientConfig, HttpError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| HttpError::Trust(error.to_string()))?;
    let mut config = builder.with_root_certificates(roots(pinned_ca)?).with_client_cert_resolver(Arc::new(Resolver(identity)));
    // A session resumed from before the certificate was issued would carry no client certificate: the server in
    // «required» mode would refuse it. Every connection makes a full handshake.
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// How the connections of a [`Client`] are made; they are made anew when they are renewed.
struct Setup {
    timeout: Duration,
    tls: Option<Arc<rustls::ClientConfig>>,
}

impl Setup {
    fn builder(&self) -> ureq::AgentBuilder {
        let mut builder = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .redirects(0)
            .user_agent(concat!("UniversityDlpAgent/", env!("CARGO_PKG_VERSION")));
        if let Some(tls) = &self.tls {
            builder = builder.tls_config(tls.clone());
        }
        builder
    }

    fn connections(&self, generation: u64) -> Connections {
        Connections {
            generation,
            // A request and its answer end within the timeout, whatever the server does.
            exchange: self.builder().timeout(self.timeout).build(),
            // A package or the reference sets take as long as the link needs: hundreds of computers fetch one
            // release at once. Only a server that stops sending, or stops taking, for the timeout is given up.
            transfers: self.builder().timeout_read(self.timeout).timeout_write(self.timeout).build(),
        }
    }
}

/// The connections of a client, of one generation.
struct Connections {
    generation: u64,
    exchange: ureq::Agent,
    transfers: ureq::Agent,
}

/// One connection pool to the server, with the token of the agent on every request once it is known.
pub struct Client {
    setup: Setup,
    connections: Mutex<Connections>,
    address: ServerAddress,
    /// Shared by the pools made with [`Client::sharing_token`]: the token set after enrolment reaches them all.
    token: Arc<RwLock<Option<String>>>,
    /// Raised by [`Client::renew_connections`]; shared like the token, so that every pool renews its connections.
    generation: Arc<AtomicU64>,
}

/// Replies are JSON or small files; packages of updates are streamed to disk by [`Client::download`].
const MAX_REPLY: u64 = 256 << 20;

impl Client {
    pub fn new(server: &str, timeout: Duration, identity: Arc<dyn ClientIdentity>) -> Result<Client, HttpError> {
        Self::with_trust(server, timeout, identity, None)
    }

    /// Uses the supplied CA bytes for TLS without rereading a mutable file or
    /// consulting the system certificate store.
    pub fn new_with_ca(server: &str, timeout: Duration, identity: Arc<dyn ClientIdentity>, ca: &[u8]) -> Result<Client, HttpError> {
        Self::with_trust(server, timeout, identity, Some(ca))
    }

    fn with_trust(server: &str, timeout: Duration, identity: Arc<dyn ClientIdentity>, pinned_ca: Option<&[u8]>) -> Result<Client, HttpError> {
        let address = server_address(server)?;
        let tls = if address.https { Some(Arc::new(tls_config(identity, pinned_ca)?)) } else { None };
        let setup = Setup { timeout, tls };
        let connections = Mutex::new(setup.connections(0));
        Ok(Client { setup, connections, address, token: Arc::new(RwLock::new(None)), generation: Arc::new(AtomicU64::new(0)) })
    }

    /// This pool carries the token of `other` from now on, also one set or changed later, and renews its connections
    /// with those of `other`. The agent keeps several pools (events, uploads of recordings, the long poll of live
    /// control) and registers once.
    pub fn sharing_token(mut self, other: &Client) -> Client {
        self.token = other.token.clone();
        self.generation = other.generation.clone();
        self
    }

    /// The connections opened so far are not used again: the next request of every pool that shares the token opens
    /// a new one. A connection presents the certificate of its handshake for as long as it lives, so this is called
    /// whenever the certificate of the agent changes — a server that pins the new one refuses the old one, and one
    /// asked for a certificate must see none.
    pub fn renew_connections(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    fn pool(&self, transfer: bool) -> ureq::Agent {
        let wanted = self.generation.load(Ordering::SeqCst);
        let mut connections = self.connections.lock().unwrap_or_else(|e| e.into_inner());
        if connections.generation != wanted {
            *connections = self.setup.connections(wanted);
        }
        if transfer {
            connections.transfers.clone()
        } else {
            connections.exchange.clone()
        }
    }

    pub fn address(&self) -> &ServerAddress {
        &self.address
    }

    /// The token of the agent (after enrolment), sent as `Authorization: Bearer …`.
    pub fn set_token(&self, token: Option<String>) {
        *self.token.write().unwrap_or_else(|e| e.into_inner()) = token;
    }

    pub fn has_token(&self) -> bool {
        self.token.read().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    fn url(&self, path: &str) -> String {
        format!("{}/{}", self.address.base, path.trim_start_matches('/'))
    }

    fn request(&self, method: &str, path: &str) -> ureq::Request {
        self.request_on(false, method, path)
    }

    fn request_on(&self, transfer: bool, method: &str, path: &str) -> ureq::Request {
        let mut request = self.pool(transfer).request(method, &self.url(path));
        if let Some(token) = self.token.read().unwrap_or_else(|e| e.into_inner()).as_deref() {
            request = request.set("Authorization", &format!("Bearer {token}"));
        }
        request
    }

    fn reply(result: Result<ureq::Response, ureq::Error>) -> Result<Reply, HttpError> {
        let response = match result {
            Ok(response) => response,
            Err(ureq::Error::Status(_, response)) => response,
            Err(ureq::Error::Transport(transport)) => return Err(HttpError::Transport(describe_transport(&transport))),
        };
        let status = response.status();
        let content_type = response.header("Content-Type").unwrap_or("").to_string();
        let mut body = Vec::new();
        response.into_reader().take(MAX_REPLY + 1).read_to_end(&mut body).map_err(|error| HttpError::Body(error.kind().to_string()))?;
        if body.len() as u64 > MAX_REPLY {
            return Err(HttpError::Body("the answer is too large".into()));
        }
        Ok(Reply { status, body, content_type })
    }

    pub fn get(&self, path: &str) -> Result<Reply, HttpError> {
        Self::reply(self.request("GET", path).call())
    }

    /// As [`Self::get`], for an answer that may take long to come (the reference sets of the policies): there is no
    /// limit on the whole transfer, only on each wait for the network.
    pub fn fetch(&self, path: &str) -> Result<Reply, HttpError> {
        Self::reply(self.request_on(true, "GET", path).call())
    }

    pub fn post_json(&self, path: &str, body: &Value) -> Result<Reply, HttpError> {
        Self::reply(self.request("POST", path).send_json(body))
    }

    /// As [`Self::post_json`], on a connection that is closed after the answer: the request for the first
    /// certificate goes without one, and the next request must open a connection that presents it.
    pub fn post_json_closing(&self, path: &str, body: &Value) -> Result<Reply, HttpError> {
        Self::reply(self.request("POST", path).set("Connection", "close").send_json(body))
    }

    /// Sends bytes (a frame of the screen, a shadow copy) with their type and extra headers.
    pub fn post_bytes(&self, path: &str, content_type: &str, body: &[u8], headers: &[(&str, &str)]) -> Result<Reply, HttpError> {
        let mut request = self.request("POST", path).set("Content-Type", content_type);
        for (name, value) in headers {
            request = request.set(name, value);
        }
        Self::reply(request.send_bytes(body))
    }

    /// Streams an answer into a file (a package of an update); returns the status and the bytes written. The
    /// transfer has no limit as a whole, only each wait for the network has. Nothing is left behind when the server
    /// refuses, the answer stops coming (a [`HttpError::Transport`]) or the package is larger than `limit`.
    pub fn download(&self, path: &str, target: &Path, limit: u64) -> Result<(u16, u64), HttpError> {
        let response = match self.request_on(true, "GET", path).call() {
            Ok(response) => response,
            Err(ureq::Error::Status(status, _)) => return Ok((status, 0)),
            Err(ureq::Error::Transport(transport)) => return Err(HttpError::Transport(describe_transport(&transport))),
        };
        let status = response.status();
        let mut file = std::fs::File::create(target).map_err(|error| HttpError::Body(error.kind().to_string()))?;
        let written = copy_at_most(&mut response.into_reader(), &mut file, limit);
        drop(file);
        if written.is_err() {
            let _ = std::fs::remove_file(target);
        }
        written.map(|bytes| (status, bytes))
    }
}

/// Copies an answer into a file, at most `limit` bytes. A failure to read is one of the network (the server went
/// away, nothing came for the timeout), a failure to write one of the disk: the caller reports them differently.
fn copy_at_most(answer: &mut dyn Read, file: &mut dyn Write, limit: u64) -> Result<u64, HttpError> {
    let mut buffer = vec![0u8; 64 * 1024];
    let mut written = 0u64;
    loop {
        let read = match answer.read(&mut buffer) {
            Ok(0) => return Ok(written),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(HttpError::Transport(format!("the answer stopped coming ({})", error.kind()))),
        };
        written += read as u64;
        if written > limit {
            return Err(HttpError::Body("the package is too large".into()));
        }
        file.write_all(&buffer[..read]).map_err(|error| HttpError::Body(error.kind().to_string()))?;
    }
}

/// The kind of a failed connection, for the journal: «connection refused», «invalid peer certificate…», a timeout.
fn describe_transport(transport: &ureq::Transport) -> String {
    let mut text = format!("{:?}", transport.kind());
    if let Some(message) = transport.message() {
        text.push_str(": ");
        text.push_str(message);
    }
    if let Some(cause) = std::error::Error::source(transport) {
        text.push_str(&format!(" ({cause})"));
    }
    text.chars().take(300).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn only_https_or_the_plain_loopback_address_is_accepted() {
        assert_eq!(
            server_address("https://dlp.kaztbu.edu.kz:8443/").unwrap(),
            ServerAddress { base: "https://dlp.kaztbu.edu.kz:8443".into(), https: true, loopback: false }
        );
        assert!(server_address("http://127.0.0.1:8001").unwrap().loopback);
        assert!(!server_address("http://localhost:8001/").unwrap().https);
        assert!(server_address("http://[::1]:8001").unwrap().loopback);
        assert!(server_address("https://[::1]:8443").unwrap().https);
        assert!(matches!(server_address("http://192.168.1.10:8001"), Err(HttpError::Address(_))));
        assert!(matches!(server_address("http://127.0.0.1.evil.example"), Err(HttpError::Address(_))));
        assert!(matches!(server_address("ftp://127.0.0.1"), Err(HttpError::Address(_))));
        assert!(matches!(server_address("dlp.kaztbu.edu.kz"), Err(HttpError::Address(_))));
    }

    /// A one-request HTTP server on the loopback address; returns what the client sent.
    fn stub(status: &'static str, body: &'static str) -> (String, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let served = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 4096];
            loop {
                let read = stream.read(&mut buffer).unwrap();
                request.extend_from_slice(&buffer[..read]);
                let text = String::from_utf8_lossy(&request).into_owned();
                if let Some(head_end) = text.find("\r\n\r\n") {
                    let length = text
                        .lines()
                        .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                        .unwrap_or(0);
                    if request.len() >= head_end + 4 + length {
                        break;
                    }
                }
                if read == 0 {
                    break;
                }
            }
            let answer = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            stream.write_all(answer.as_bytes()).unwrap();
            String::from_utf8_lossy(&request).into_owned()
        });
        (address, served)
    }

    #[test]
    fn a_request_carries_the_token_and_any_status_comes_back_as_a_reply() {
        let (address, served) = stub("409 Conflict", "{\"detail\":\"Запись снята\"}");
        let client = Client::new(&address, Duration::from_secs(10), Arc::new(NoIdentity)).unwrap();
        client.set_token(Some("agent-token".into()));
        let reply = client.post_json("/api/v1/agents/heartbeat", &serde_json::json!({"username": "u"})).unwrap();
        assert_eq!(reply.status, 409);
        assert!(!reply.ok());
        assert_eq!(reply.detail(), "Запись снята");
        assert!(reply.clone().success().is_err());
        let request = served.join().unwrap();
        assert!(request.starts_with("POST /api/v1/agents/heartbeat HTTP/1.1"));
        assert!(request.contains("Authorization: Bearer agent-token"));
        assert!(request.ends_with("{\"username\":\"u\"}"));
    }

    #[test]
    fn a_pool_sharing_the_token_carries_the_one_set_later() {
        let (address, served) = stub("200 OK", "{\"watching\":false}");
        let main = Client::new(&address, Duration::from_secs(10), Arc::new(NoIdentity)).unwrap();
        let live = Client::new(&address, Duration::from_secs(80), Arc::new(NoIdentity)).unwrap().sharing_token(&main);
        assert!(!live.has_token());
        // Set on the main pool after enrolment, as the agent does: the live channel must see it too.
        main.set_token(Some("agent-token".into()));
        assert!(live.has_token());
        live.get("api/v1/agents/live").unwrap();
        assert!(served.join().unwrap().contains("Authorization: Bearer agent-token"));
    }

    #[test]
    fn a_server_that_is_not_there_is_a_transport_error() {
        let free = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let client = Client::new(&format!("http://{free}"), Duration::from_secs(5), Arc::new(NoIdentity)).unwrap();
        assert!(matches!(client.get("api/v1/agents/policy"), Err(HttpError::Transport(_))));
    }

    /// The pieces of the body of «/slow»: it comes whole, but takes about two seconds.
    const SLOW_PIECES: usize = 30;
    const PIECE: usize = 4096;

    /// A server on the loopback address that keeps its connections open, as the DLP server does, and counts them.
    /// «/slow» sends its body in pieces over about two seconds, «/stall» stops sending in the middle of its body,
    /// any other path answers `{}` at once.
    struct Patient {
        address: String,
        connections: Arc<std::sync::atomic::AtomicUsize>,
    }

    fn patient() -> Patient {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = connections.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                counted.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || serve_patiently(stream));
            }
        });
        Patient { address, connections }
    }

    /// The path of the next request on the connection (GET requests only: no body); `None` when the client left.
    fn next_path(stream: &mut std::net::TcpStream) -> Option<String> {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).ok()? == 0 {
                return None;
            }
            head.push(byte[0]);
        }
        String::from_utf8_lossy(&head).split(' ').nth(1).map(str::to_string)
    }

    fn serve_patiently(mut stream: std::net::TcpStream) {
        while let Some(path) = next_path(&mut stream) {
            let head = |length: usize| format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {length}\r\n\r\n");
            let served = match path.as_str() {
                "/slow" => stream.write_all(head(SLOW_PIECES * PIECE).as_bytes()).and_then(|()| {
                    for _ in 0..SLOW_PIECES {
                        std::thread::sleep(Duration::from_millis(70));
                        stream.write_all(&[7u8; PIECE])?;
                    }
                    Ok(())
                }),
                "/stall" => {
                    let _ = stream.write_all(head(64 * PIECE).as_bytes()).and_then(|()| stream.write_all(&[7u8; PIECE]));
                    std::thread::sleep(Duration::from_secs(5));
                    return;
                }
                _ => stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"),
            };
            if served.is_err() {
                return;
            }
        }
    }

    fn scratch_file(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("dlp-core-http-{name}-{}", uuid::Uuid::new_v4()))
    }

    #[test]
    fn a_package_slower_than_the_timeout_of_a_request_still_comes_whole() {
        let server = patient();
        // An exchange must end within a second; the package needs about two.
        let client = Client::new(&server.address, Duration::from_secs(1), Arc::new(NoIdentity)).unwrap();
        assert!(client.get("slow").is_err(), "an answer of the exchange is held to its timeout");
        let target = scratch_file("slow");
        assert_eq!(client.download("slow", &target, 1 << 20).unwrap(), (200, (SLOW_PIECES * PIECE) as u64));
        assert_eq!(std::fs::metadata(&target).unwrap().len(), (SLOW_PIECES * PIECE) as u64);
        std::fs::remove_file(&target).unwrap();
        // The reference sets come the same way.
        assert_eq!(client.fetch("slow").unwrap().body.len(), SLOW_PIECES * PIECE);
    }

    #[test]
    fn a_package_that_stops_coming_is_given_up_as_a_failure_of_the_network_and_nothing_is_left() {
        let server = patient();
        let client = Client::new(&server.address, Duration::from_secs(1), Arc::new(NoIdentity)).unwrap();
        let target = scratch_file("stall");
        let started = std::time::Instant::now();
        assert!(matches!(client.download("stall", &target, 1 << 20), Err(HttpError::Transport(_))));
        assert!(started.elapsed() < Duration::from_secs(4), "a stalled transfer is given up after the timeout");
        assert!(!target.exists());
        // A package larger than its manifest says is refused as such.
        let small = scratch_file("small");
        assert!(matches!(client.download("slow", &small, 1000), Err(HttpError::Body(_))));
        assert!(!small.exists());
    }

    #[test]
    fn renewed_connections_are_not_used_again_by_any_pool_that_shares_the_token() {
        let server = patient();
        let count = || server.connections.load(Ordering::SeqCst);
        let client = Client::new(&server.address, Duration::from_secs(10), Arc::new(NoIdentity)).unwrap();
        client.get("policy").unwrap();
        client.get("heartbeat").unwrap();
        assert_eq!(count(), 1, "a connection is kept for the next request");
        client.renew_connections();
        client.get("policy").unwrap();
        assert_eq!(count(), 2);
        let other = Client::new(&server.address, Duration::from_secs(10), Arc::new(NoIdentity)).unwrap().sharing_token(&client);
        other.get("live").unwrap();
        other.get("live").unwrap();
        assert_eq!(count(), 3);
        // The certificate changed: the pool of the uploads does not present the old one either.
        client.renew_connections();
        other.get("live").unwrap();
        assert_eq!(count(), 4);
        client.get("policy").unwrap();
        assert_eq!(count(), 5);
    }
}
