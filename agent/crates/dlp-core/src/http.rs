//! The connection of the agent to its server (ТЗ 2.1, AG-03, SC-01).
//!
//! HTTPS only, except the plain loopback address of a server on this very computer. With `DLP_SERVER_CA_FILE` the
//! agent trusts exactly the certificate authority in that file (the authority of the installation, made by
//! «dlp-server tls-init») and nobody else — not even the authorities Windows trusts — so nothing has to be put
//! into the certificate store of the computer. Without it the usual trust of Windows applies. The name in the
//! certificate must match the address in either case. Every TLS connection presents the client certificate of
//! the agent once it has one (mutual TLS); the key may live in the TPM, so signing is asked of a
//! [`ClientIdentity`], never done with key bytes held here.

use std::io::{self, Read};
use std::path::Path;
use std::sync::{Arc, RwLock};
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

fn roots() -> Result<RootCertStore, HttpError> {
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

fn tls_config(identity: Arc<dyn ClientIdentity>) -> Result<rustls::ClientConfig, HttpError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| HttpError::Trust(error.to_string()))?;
    let mut config = builder.with_root_certificates(roots()?).with_client_cert_resolver(Arc::new(Resolver(identity)));
    // A session resumed from before the certificate was issued would carry no client certificate: the server in
    // «required» mode would refuse it. Every connection makes a full handshake.
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// One connection pool to the server, with the token of the agent on every request once it is known.
pub struct Client {
    agent: ureq::Agent,
    address: ServerAddress,
    /// Shared by the pools made with [`Client::sharing_token`]: the token set after enrolment reaches them all.
    token: Arc<RwLock<Option<String>>>,
}

/// Replies are JSON or small files; packages of updates are streamed to disk by [`Client::download`].
const MAX_REPLY: u64 = 256 << 20;

impl Client {
    pub fn new(server: &str, timeout: Duration, identity: Arc<dyn ClientIdentity>) -> Result<Client, HttpError> {
        let address = server_address(server)?;
        let mut builder = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout(timeout)
            .redirects(0)
            .user_agent(concat!("UniversityDlpAgent/", env!("CARGO_PKG_VERSION")));
        if address.https {
            builder = builder.tls_config(Arc::new(tls_config(identity)?));
        }
        Ok(Client { agent: builder.build(), address, token: Arc::new(RwLock::new(None)) })
    }

    /// This pool carries the token of `other` from now on, also one set or changed later. The agent keeps several
    /// pools (events, uploads of recordings, the long poll of live control) and registers once.
    pub fn sharing_token(mut self, other: &Client) -> Client {
        self.token = other.token.clone();
        self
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
        let mut request = self.agent.request(method, &self.url(path));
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

    /// Streams an answer into a file (a package of an update); returns the status and the bytes written.
    /// Nothing is left behind when the server refuses or the package is larger than `limit`.
    pub fn download(&self, path: &str, target: &Path, limit: u64) -> Result<(u16, u64), HttpError> {
        let response = match self.request("GET", path).call() {
            Ok(response) => response,
            Err(ureq::Error::Status(status, _)) => return Ok((status, 0)),
            Err(ureq::Error::Transport(transport)) => return Err(HttpError::Transport(describe_transport(&transport))),
        };
        let status = response.status();
        let mut file = std::fs::File::create(target).map_err(|error| HttpError::Body(error.kind().to_string()))?;
        let written = io::copy(&mut response.into_reader().take(limit + 1), &mut file).map_err(|error| HttpError::Body(error.kind().to_string()));
        drop(file);
        match written {
            Ok(bytes) if bytes <= limit => Ok((status, bytes)),
            Ok(_) => {
                let _ = std::fs::remove_file(target);
                Err(HttpError::Body("the package is too large".into()))
            }
            Err(error) => {
                let _ = std::fs::remove_file(target);
                Err(error)
            }
        }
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
    use std::io::Write;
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
}
