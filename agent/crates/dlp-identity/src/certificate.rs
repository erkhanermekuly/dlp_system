//! The client certificate of the agent for mutual TLS with the server (ТЗ 2.1, AG-02, AG-03).
//!
//! After enrolment the agent makes a key of its own — in the TPM of the computer when there is one (the key
//! cannot be taken off the computer), otherwise a software key kept under the data protection of the computer —
//! and asks the server to sign it. Every TLS connection presents the certificate; 30 days before its end the
//! agent asks for a new one. Over the plain loopback address (the server on this very computer) there is no TLS
//! and nothing to present.
//!
//! The files are those of the C# agent, so an upgraded computer keeps its certificate and its key:
//!
//! ```text
//! client-cert.pem   the certificate issued by the server
//! client-key.tpm    the name of the key in the TPM, or
//! client-key.bin    the software key (PKCS#8) under the data protection of the computer
//! ```

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use dlp_core::http::{Client, ClientIdentity, HttpError};
use dlp_core::{clock, fsx, session};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};

use crate::csr;
use crate::key::{AgentKey, KeyError, SoftwareKey, Storage, TlsKey};
use crate::told;

/// A new certificate is asked for this long before the current one ends.
const RENEW_BEFORE: Duration = Duration::days(30);

/// The failures to get a certificate the server was told about, until a certificate comes.
const TOLD: &str = "certificate-failures.json";

fn cert_path(root: &Path) -> PathBuf {
    root.join("client-cert.pem")
}

fn tpm_path(root: &Path) -> PathBuf {
    root.join("client-key.tpm")
}

fn key_path(root: &Path) -> PathBuf {
    root.join("client-key.bin")
}

/// Why the agent has no (new) certificate. `reason()` is what the event `agent.certificate_failed` carries.
#[derive(Debug)]
pub enum CertificateError {
    /// No answer from the server.
    Http(HttpError),
    /// The server answered the request with this status.
    Refused(u16),
    /// The answer is not JSON or holds no certificate.
    Answer(String),
    /// The certificate in the answer or on disk cannot be read.
    Certificate(String),
    /// The server issued a certificate for a key that is not the key of this agent.
    NotForThisKey,
    /// No key could be made, read or used.
    Key(KeyError),
    /// The files of the certificate could not be read or written.
    Io(io::Error),
}

impl CertificateError {
    /// The kind of the failure under the name the C# agent reported it with, so the events of both agents read
    /// alike in the console.
    pub fn reason(&self) -> &'static str {
        match self {
            CertificateError::Http(_) | CertificateError::Refused(_) => "HttpRequestException",
            CertificateError::Answer(_) => "JsonException",
            CertificateError::Certificate(_) | CertificateError::NotForThisKey | CertificateError::Key(_) => "CryptographicException",
            CertificateError::Io(_) => "IOException",
        }
    }

    /// Whether the server is to be told of this failure (`agent.certificate_failed`). Not when it could not be
    /// reached at all — there is nobody to tell, and it is no fault of the certificate — and the same failure once:
    /// a certificate that is due is asked for at every exchange. Remembered in the data folder `root` until a
    /// certificate comes.
    pub fn worth_telling(&self, root: &Path) -> bool {
        let failure = match self {
            CertificateError::Http(HttpError::Transport(_)) => return false,
            CertificateError::Refused(status) => format!("refused {status}"),
            other => other.reason().to_string(),
        };
        told::first_time(&root.join(TOLD), &failure)
    }
}

impl fmt::Display for CertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CertificateError::Http(error) => write!(f, "{error}"),
            CertificateError::Refused(status) => write!(f, "the certificate request was answered with {status}"),
            CertificateError::Answer(text) => write!(f, "the answer to the certificate request: {text}"),
            CertificateError::Certificate(text) => write!(f, "the certificate: {text}"),
            CertificateError::NotForThisKey => f.write_str("the certificate issued is not for the key of this agent"),
            CertificateError::Key(error) => write!(f, "the key of the agent: {error}"),
            CertificateError::Io(error) => write!(f, "the files of the certificate: {}", error.kind()),
        }
    }
}

impl std::error::Error for CertificateError {}

impl From<HttpError> for CertificateError {
    fn from(error: HttpError) -> Self {
        CertificateError::Http(error)
    }
}

impl From<KeyError> for CertificateError {
    fn from(error: KeyError) -> Self {
        CertificateError::Key(error)
    }
}

impl From<io::Error> for CertificateError {
    fn from(error: io::Error) -> Self {
        CertificateError::Io(error)
    }
}

/// A certificate together with the key it was issued for.
#[derive(Clone)]
struct Held {
    certified: Arc<CertifiedKey>,
    expires: OffsetDateTime,
    storage: Storage,
}

impl Held {
    /// Joins a certificate and a key; refused when the certificate is for another key (the TLS handshake would
    /// fail at the server with nothing to tell why).
    fn new(certificate: CertificateDer<'static>, key: AgentKey) -> Result<Held, CertificateError> {
        let (_, parsed) = x509_parser::parse_x509_certificate(&certificate).map_err(|_| CertificateError::Certificate("not an X.509 certificate".into()))?;
        if parsed.public_key().raw != key.spki() {
            return Err(CertificateError::NotForThisKey);
        }
        let expires = parsed.validity().not_after.to_datetime();
        let storage = key.storage();
        let key: Arc<dyn SigningKey> = Arc::new(TlsKey(Arc::new(key)));
        Ok(Held { certified: Arc::new(CertifiedKey::new(vec![certificate], key)), expires, storage })
    }
}

fn certificate_from_pem(pem: &[u8]) -> Result<CertificateDer<'static>, CertificateError> {
    CertificateDer::from_pem_slice(pem).map_err(|error| CertificateError::Certificate(format!("not a certificate in PEM ({error})")))
}

/// `UniversityDlp-Agent-` and twelve random hexadecimal digits: the names the C# agent gave its keys.
pub(crate) fn tpm_key_name() -> Result<String, KeyError> {
    let mut random = [0u8; 6];
    SystemRandom::new().fill(&mut random).map_err(|_| KeyError("no random bytes for the name of the key".into()))?;
    Ok(format!("UniversityDlp-Agent-{}", random.iter().map(|byte| format!("{byte:02x}")).collect::<String>()))
}

/// `DLP_AGENT_KEY_STORAGE=software` keeps the key out of the TPM (a computer whose TPM misbehaves).
fn tpm_allowed() -> bool {
    std::env::var("DLP_AGENT_KEY_STORAGE").map_or(true, |storage| storage != "software")
}

/// How a new key is kept on disk once its certificate has arrived.
enum Kept {
    /// `client-key.tpm`: the name of the key in the TPM.
    TpmName(String),
    /// `client-key.bin`: the PKCS#8 of a software key, under the data protection of the computer.
    Pkcs8(Vec<u8>),
}

/// A key in the TPM when the computer has one and it is allowed; otherwise a software key.
fn make_key(tpm_allowed: bool, machine: bool) -> Result<(AgentKey, Kept), KeyError> {
    #[cfg(windows)]
    if tpm_allowed {
        let name = tpm_key_name()?;
        match crate::tpm::TpmKey::create(&name, machine) {
            Ok(key) => return Ok((AgentKey::Tpm(key), Kept::TpmName(name))),
            // No TPM, a TPM without elliptic curves, or the provider refused: a software key.
            Err(error) => log::info!("The key of the agent is not kept in the TPM ({error}); a software key is used"),
        }
    }
    #[cfg(not(windows))]
    let _ = (tpm_allowed, machine);
    let (key, pkcs8) = SoftwareKey::generate()?;
    Ok((AgentKey::Software(key), Kept::Pkcs8(pkcs8)))
}

fn delete_tpm_key(name: &str, machine: bool) {
    #[cfg(windows)]
    if let Err(error) = crate::tpm::TpmKey::delete(name, machine) {
        log::warn!("A key of the agent stays in the TPM ({error})");
    }
    #[cfg(not(windows))]
    let _ = (name, machine);
}

#[cfg(windows)]
fn open_tpm_key(name: &str, machine: bool) -> Result<AgentKey, KeyError> {
    crate::tpm::TpmKey::open(name, machine).map(AgentKey::Tpm)
}

#[cfg(not(windows))]
fn open_tpm_key(_name: &str, _machine: bool) -> Result<AgentKey, KeyError> {
    Err(KeyError("a key in a TPM is used on Windows only".into()))
}

/// The name of the key in the TPM that the files on disk point at, if any.
fn tpm_name_on_disk(root: &Path) -> Option<String> {
    fs::read_to_string(tpm_path(root)).ok().map(|name| name.trim().to_string()).filter(|name| !name.is_empty())
}

fn read(root: &Path, machine: bool) -> Result<Option<Held>, CertificateError> {
    let pem = match fs::read(cert_path(root)) {
        Ok(pem) => pem,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let certificate = certificate_from_pem(&pem)?;
    let key = if let Some(name) = tpm_name_on_disk(root) {
        open_tpm_key(&name, machine)?
    } else if let Some(pkcs8) = fsx::read_protected(&key_path(root))? {
        AgentKey::Software(SoftwareKey::from_pkcs8(&pkcs8)?)
    } else {
        return Ok(None);
    };
    Held::new(certificate, key).map(Some)
}

/// The certificate of this agent: loaded once, handed to the connection, replaced when renewed.
pub struct AgentCertificate {
    current: RwLock<Option<Held>>,
}

impl AgentCertificate {
    /// Loads the certificate kept on disk, if any. A certificate that cannot be used (the key is gone, the files
    /// come from another computer) is the same as none: the agent asks for a new one.
    pub fn load(root: &Path) -> Arc<AgentCertificate> {
        let current = read(root, session::is_system()).unwrap_or_else(|error| {
            log::warn!("The certificate of the agent on disk cannot be used: {error}");
            None
        });
        Arc::new(AgentCertificate { current: RwLock::new(current) })
    }

    /// What `dlp_core::http::Client::new` takes: asked at every handshake, so a renewed certificate is presented
    /// by the next connection.
    pub fn identity(self: &Arc<Self>) -> Arc<dyn ClientIdentity> {
        self.clone()
    }

    fn held(&self) -> Option<Held> {
        self.current.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Whether a certificate is to be asked for: none yet, or its end is near.
    pub fn due(&self, now: OffsetDateTime) -> bool {
        self.held().is_none_or(|held| held.expires - now < RENEW_BEFORE)
    }

    /// Where the key of the current certificate lives: «tpm», «software», or «none» without a certificate.
    pub fn key_storage(&self) -> &'static str {
        self.held().map_or("none", |held| held.storage.as_str())
    }

    /// When the current certificate ends.
    pub fn expires_at(&self) -> Option<OffsetDateTime> {
        self.held().map(|held| held.expires)
    }

    /// The SHA-256 of the certificate held, of its DER in hexadecimal: the way the server pins it.
    pub fn fingerprint(&self) -> Option<String> {
        let held = self.held()?;
        let der = held.certified.cert.first()?;
        Some(ring::digest::digest(&ring::digest::SHA256, der).as_ref().iter().map(|byte| format!("{byte:02x}")).collect())
    }

    /// Whether the certificate held is the one the server pinned for this agent («certificate_sha256» of the policy
    /// answer; "" when it pins none). Holding none agrees with anything: one is asked for anyway.
    pub fn agrees_with(&self, pinned: &str) -> bool {
        self.fingerprint().is_none_or(|held| held.eq_ignore_ascii_case(pinned.trim()))
    }

    /// Forgets the certificate held: no connection presents it any more, and a new one is due. For a server that
    /// pins another one or none — the certificate was reset in the console, or the answer to a renewal was lost on
    /// the way — and refuses this one. The files stay until a new certificate replaces them.
    pub fn forget(&self, client: &Client) {
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = None;
        // A connection presents the certificate of its handshake for as long as it lives.
        client.renew_connections();
    }

    /// Puts the files of the certificate and of its key aside, renamed with `suffix` (kept, not deleted), and forgets
    /// it: the registration it was issued for is gone. A key in the TPM stays there, named by the file set aside.
    pub fn set_aside(&self, root: &Path, suffix: &str, client: &Client) -> io::Result<()> {
        self.forget(client);
        for file in [cert_path(root), tpm_path(root), key_path(root)] {
            fsx::set_aside(&file, suffix)?;
        }
        Ok(())
    }

    /// Asks the server for a certificate when one is due and keeps it; true when a new one was received. The
    /// first one is asked for with the token of the agent; a renewal goes over a connection that already
    /// presents the current certificate. Call it over HTTPS only (`client.address().https`).
    pub fn ensure(&self, client: &Client, root: &Path, hostname: &str) -> Result<bool, CertificateError> {
        self.ensure_with(client, root, hostname, tpm_allowed())
    }

    fn ensure_with(&self, client: &Client, root: &Path, hostname: &str, tpm_allowed: bool) -> Result<bool, CertificateError> {
        if !self.due(clock::now()) {
            return Ok(false);
        }
        let machine = session::is_system();
        let (key, kept) = make_key(tpm_allowed, machine)?;
        // Until its name is on disk a new key in the TPM belongs to nobody: every failure takes it out again.
        let discard = |error: CertificateError| {
            if let Kept::TpmName(name) = &kept {
                delete_tpm_key(name, machine);
            }
            error
        };
        let (pem, held) = ask(client, hostname, key).map_err(&discard)?;
        let previous_tpm = tpm_name_on_disk(root);
        // One key file only: the loader takes the name of a key in the TPM first, so a stale one would hide a
        // software key.
        match &kept {
            Kept::TpmName(name) => {
                fsx::atomic_write(&tpm_path(root), name.as_bytes()).map_err(|error| discard(error.into()))?;
                fsx::remove(&key_path(root))?;
            }
            Kept::Pkcs8(pkcs8) => {
                fsx::write_protected(&key_path(root), pkcs8)?;
                fsx::remove(&tpm_path(root))?;
            }
        }
        fsx::atomic_write(&cert_path(root), pem.as_bytes())?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Some(held);
        // The server pins the new certificate from now on: a connection still open with the old one (another part of
        // the agent had it in hand) would be refused.
        client.renew_connections();
        told::forget(&root.join(TOLD));
        // The key of the certificate that was replaced is of no use any more.
        if let Some(previous) = previous_tpm.filter(|previous| !matches!(&kept, Kept::TpmName(name) if name == previous)) {
            delete_tpm_key(&previous, machine);
        }
        Ok(true)
    }
}

/// Sends the request and reads the answer: the certificate in PEM as the server wrote it, joined with the key.
fn ask(client: &Client, hostname: &str, key: AgentKey) -> Result<(String, Held), CertificateError> {
    let request = csr::certificate_request(hostname, &key)?;
    // The connection that asks has no certificate to present: it is closed after the answer, so the next
    // request opens one with the new certificate.
    let reply = client.post_json_closing("api/v1/agents/certificate", &json!({ "csr": STANDARD.encode(request) }))?;
    if !reply.ok() {
        return Err(CertificateError::Refused(reply.status));
    }
    let answer = reply.json().map_err(|_| CertificateError::Answer("not JSON".into()))?;
    let pem = answer.get("certificate").and_then(Value::as_str).ok_or_else(|| CertificateError::Answer("no certificate".into()))?.to_string();
    let held = Held::new(certificate_from_pem(pem.as_bytes())?, key)?;
    Ok((pem, held))
}

impl ClientIdentity for AgentCertificate {
    /// The certificate for a handshake. One that has ended is not presented: the server would refuse the
    /// connection itself, and the agent could not even ask for the next certificate with its token.
    fn certified_key(&self) -> Option<Arc<CertifiedKey>> {
        self.held().filter(|held| clock::now() < held.expires).map(|held| held.certified)
    }
}

/// For the self-test: makes a key the way the agent does, builds a certificate request with it, takes a key in
/// the TPM out again, and tells where the key went («tpm» or «software»).
pub fn try_key() -> Result<String, CertificateError> {
    let machine = session::is_system();
    let (key, kept) = make_key(tpm_allowed(), machine)?;
    let request = csr::certificate_request("self-test", &key);
    let storage = key.storage().as_str().to_string();
    drop(key);
    if let Kept::TpmName(name) = kept {
        delete_tpm_key(&name, machine);
    }
    if request?.len() < 64 {
        return Err(CertificateError::Key(KeyError("the certificate request is too short".into())));
    }
    Ok(storage)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der;
    use crate::testkit::{https_client, pem, sha256_hex, spki_of_a_new_key, unhex, Answer, Authority, Request, TempFolder, TestServer, DOTNET_PKCS8, DOTNET_POINT};
    use dlp_core::dpapi;
    use dlp_core::http::NoIdentity;
    use rustls::SupportedProtocolVersion;
    use std::sync::Mutex;
    use std::time::Duration as StdDuration;

    /// What the server of a check remembers: the certificates it issued and, per request, what was asked and
    /// the fingerprint of the certificate the connection presented ("" when none).
    #[derive(Default)]
    struct Seen {
        issued: Vec<Vec<u8>>,
        requests: Vec<(String, String)>,
    }

    /// A server that answers as the DLP server does: it signs certificate requests (the first certificate for
    /// ten days, so that a renewal is due at once; the following ones for a year) and tells any other request
    /// which certificate it was shown.
    fn issuing_server(authority: Arc<Authority>, versions: &[&'static SupportedProtocolVersion], seen: Arc<Mutex<Seen>>) -> TestServer {
        let tls = authority.server_tls(versions, false);
        TestServer::tls(tls, move |request: &Request| issue(&authority, &seen, request))
    }

    fn issue(authority: &Authority, seen: &Mutex<Seen>, request: &Request) -> Answer {
        let presented = request.peer.as_deref().map(sha256_hex).unwrap_or_default();
        let mut seen = seen.lock().unwrap();
        seen.requests.push((format!("{} {}", request.method, request.path), presented.clone()));
        if request.path == "/api/v1/agents/certificate" {
            let csr = STANDARD.decode(request.json()["csr"].as_str().unwrap()).unwrap();
            let days = if seen.issued.is_empty() { 10 } else { 365 };
            let certificate = authority.answer_request(&csr, Duration::days(days));
            seen.issued.push(certificate.clone());
            return Answer::json(200, json!({ "certificate": pem("CERTIFICATE", &certificate), "sha256": sha256_hex(&certificate) }));
        }
        Answer::json(200, json!({ "presented": presented }))
    }

    fn presented_to(client: &Client) -> String {
        client.get("api/v1/agents/policy").unwrap().json().unwrap()["presented"].as_str().unwrap().to_string()
    }

    /// Takes the key named in `client-key.tpm` out of the TPM when a check ends, passed or not.
    struct DiscardKeyOnDisk(PathBuf);

    impl Drop for DiscardKeyOnDisk {
        fn drop(&mut self) {
            if let Some(name) = tpm_name_on_disk(&self.0) {
                delete_tpm_key(&name, false);
            }
        }
    }

    /// Enrolment, use and renewal against a server that verifies client certificates, with the key in the TPM
    /// or in software.
    fn a_certificate_is_received_presented_and_renewed(tpm: bool, versions: &[&'static SupportedProtocolVersion]) {
        let folder = TempFolder::new("mtls");
        let root = folder.path();
        let _discard = DiscardKeyOnDisk(root.to_path_buf());
        let authority = Arc::new(Authority::new());
        let seen = Arc::new(Mutex::new(Seen::default()));
        let server = issuing_server(authority.clone(), versions, seen.clone());
        let ca_file = authority.write_pem(root);
        let storage = if tpm { "tpm" } else { "software" };

        let certificate = AgentCertificate::load(root);
        assert!(certificate.due(clock::now()));
        assert_eq!(certificate.key_storage(), "none");
        let client = https_client(&server.url, &ca_file, certificate.identity());
        // Before enrolment the connection presents nothing.
        assert_eq!(presented_to(&client), "");

        // The first certificate, asked for without one.
        assert!(certificate.ensure_with(&client, root, "DESKTOP-CHECK", tpm).unwrap());
        let first = seen.lock().unwrap().issued[0].clone();
        assert_eq!(seen.lock().unwrap().requests.last().unwrap(), &("POST /api/v1/agents/certificate".to_string(), String::new()));
        assert_eq!(certificate.key_storage(), storage);
        let left = certificate.expires_at().unwrap() - clock::now();
        assert!((left - Duration::days(10)).abs() < Duration::minutes(5), "{left}");
        assert_eq!(fs::read_to_string(cert_path(root)).unwrap(), pem("CERTIFICATE", &first));
        assert_eq!(tpm_path(root).exists(), tpm);
        assert_eq!(key_path(root).exists(), !tpm);
        let first_key = tpm_name_on_disk(root);
        // The next connection presents it: the server verified the signature the key made in the handshake.
        assert_eq!(presented_to(&client), sha256_hex(&first));

        // Less than 30 days are left: a renewal, asked for over a connection that presents the current one.
        assert!(certificate.due(clock::now()));
        assert!(certificate.ensure_with(&client, root, "DESKTOP-CHECK", tpm).unwrap());
        let second = seen.lock().unwrap().issued[1].clone();
        assert_ne!(first, second);
        assert_eq!(seen.lock().unwrap().requests.last().unwrap(), &("POST /api/v1/agents/certificate".to_string(), sha256_hex(&first)));
        // The certificate is swapped for the next connection.
        assert_eq!(presented_to(&client), sha256_hex(&second));
        assert_eq!(fs::read_to_string(cert_path(root)).unwrap(), pem("CERTIFICATE", &second));
        let second_key = tpm_name_on_disk(root);
        assert_eq!(second_key.is_some(), tpm);
        if tpm {
            // The key of the certificate that was replaced is no longer in the TPM; the new one is.
            assert_ne!(first_key, second_key);
            assert!(open_tpm_key(first_key.as_deref().unwrap(), false).is_err());
            assert!(open_tpm_key(second_key.as_deref().unwrap(), false).is_ok());
        }

        // A year is left: nothing to ask for.
        assert!(!certificate.due(clock::now()));
        assert!(!certificate.ensure_with(&client, root, "DESKTOP-CHECK", tpm).unwrap());
        assert_eq!(seen.lock().unwrap().issued.len(), 2);

        // After a restart the agent finds certificate and key on disk and presents them.
        let restarted = AgentCertificate::load(root);
        assert_eq!(restarted.key_storage(), storage);
        assert_eq!(restarted.expires_at(), certificate.expires_at());
        let client = https_client(&server.url, &ca_file, restarted.identity());
        assert_eq!(presented_to(&client), sha256_hex(&second));
    }

    #[test]
    fn a_software_key_gets_a_certificate_presents_it_and_renews_it_over_tls_1_3() {
        a_certificate_is_received_presented_and_renewed(false, &[&rustls::version::TLS13]);
    }

    #[test]
    fn a_software_key_gets_a_certificate_presents_it_and_renews_it_over_tls_1_2() {
        a_certificate_is_received_presented_and_renewed(false, &[&rustls::version::TLS12]);
    }

    /// The server pins another certificate than the one held (reset in the console, a lost answer to a renewal):
    /// the agent forgets it, the next connection presents none — not even one kept open from before — and the new
    /// certificate is asked for without it.
    #[test]
    fn a_certificate_the_server_does_not_pin_is_forgotten_and_a_new_one_is_asked_for_without_it() {
        let folder = TempFolder::new("forget");
        let root = folder.path();
        let authority = Arc::new(Authority::new());
        let seen = Arc::new(Mutex::new(Seen::default()));
        let server = issuing_server(authority.clone(), &[&rustls::version::TLS13], seen.clone());
        let certificate = AgentCertificate::load(root);
        let client = https_client(&server.url, &authority.write_pem(root), certificate.identity());
        assert!(certificate.agrees_with(""), "holding none agrees with anything");
        assert!(certificate.ensure_with(&client, root, "DESKTOP-CHECK", false).unwrap());
        assert!(certificate.ensure_with(&client, root, "DESKTOP-CHECK", false).unwrap());
        let held = seen.lock().unwrap().issued[1].clone();
        assert!(!certificate.due(clock::now()));
        assert_eq!(certificate.fingerprint(), Some(sha256_hex(&held)));
        assert!(certificate.agrees_with(&sha256_hex(&held).to_uppercase()));
        assert!(!certificate.agrees_with(""), "the server pins none: this one was reset");
        assert!(!certificate.agrees_with(&sha256_hex(&seen.lock().unwrap().issued[0])));
        // A connection that presents it is kept open for the next request.
        assert_eq!(presented_to(&client), sha256_hex(&held));

        certificate.forget(&client);
        assert!(certificate.due(clock::now()));
        assert_eq!((certificate.key_storage(), certificate.fingerprint()), ("none", None));
        assert_eq!(presented_to(&client), "", "the connection opened with the forgotten certificate is not used again");
        assert!(certificate.ensure_with(&client, root, "DESKTOP-CHECK", false).unwrap());
        let issued = seen.lock().unwrap().issued[2].clone();
        let asked = seen.lock().unwrap().requests.iter().rev().find(|(request, _)| request == "POST /api/v1/agents/certificate").cloned().unwrap();
        assert_eq!(asked.1, "", "the new certificate is asked for without the forgotten one");
        assert_eq!(presented_to(&client), sha256_hex(&issued));
        assert_eq!(fs::read_to_string(cert_path(root)).unwrap(), pem("CERTIFICATE", &issued));
    }

    /// Another part of the agent (the search for data at rest) had a connection in hand while the certificate was
    /// renewed: that connection, opened with the old certificate, is not used for what follows.
    #[test]
    fn a_connection_opened_before_a_renewal_does_not_present_the_old_certificate_afterwards() {
        let folder = TempFolder::new("in-hand");
        let root = folder.path();
        let authority = Arc::new(Authority::new());
        let seen = Arc::new(Mutex::new(Seen::default()));
        // «/slow» waits until the test lets it answer.
        let gate = Arc::new((Mutex::new((false, false)), std::sync::Condvar::new()));
        let server = {
            let (authority, seen, gate) = (authority.clone(), seen.clone(), gate.clone());
            TestServer::tls(authority.server_tls(&[&rustls::version::TLS13], false), move |request: &Request| {
                if request.path == "/slow" {
                    let (state, changed) = &*gate;
                    let mut state = state.lock().unwrap();
                    state.0 = true;
                    changed.notify_all();
                    while !state.1 {
                        state = changed.wait(state).unwrap();
                    }
                }
                issue(&authority, &seen, request)
            })
        };
        let certificate = AgentCertificate::load(root);
        let client = https_client(&server.url, &authority.write_pem(root), certificate.identity());
        // Ten days left: a renewal is due.
        assert!(certificate.ensure_with(&client, root, "DESKTOP-CHECK", false).unwrap());
        let first = seen.lock().unwrap().issued[0].clone();
        assert_eq!(presented_to(&client), sha256_hex(&first));
        std::thread::scope(|scope| {
            let in_hand = scope.spawn(|| client.get("slow").unwrap());
            let (state, changed) = &*gate;
            let mut arrived = state.lock().unwrap();
            while !arrived.0 {
                arrived = changed.wait(arrived).unwrap();
            }
            drop(arrived);
            assert!(certificate.ensure_with(&client, root, "DESKTOP-CHECK", false).unwrap());
            state.lock().unwrap().1 = true;
            changed.notify_all();
            in_hand.join().unwrap();
        });
        let renewed = seen.lock().unwrap().issued[1].clone();
        assert_eq!(presented_to(&client), sha256_hex(&renewed));
    }

    #[test]
    fn the_files_of_a_certificate_set_aside_are_kept_under_their_names_and_it_is_forgotten() {
        let folder = TempFolder::new("aside");
        let root = folder.path();
        let authority = Arc::new(Authority::new());
        let server = issuing_server(authority.clone(), &[&rustls::version::TLS13], Arc::new(Mutex::new(Seen::default())));
        let certificate = AgentCertificate::load(root);
        let client = https_client(&server.url, &authority.write_pem(root), certificate.identity());
        assert!(certificate.ensure_with(&client, root, "DESKTOP-CHECK", false).unwrap());
        let kept = (fs::read(cert_path(root)).unwrap(), fs::read(key_path(root)).unwrap());
        certificate.set_aside(root, "unknown-20261123T101500Z", &client).unwrap();
        assert!(no_files(root));
        assert_eq!(fs::read(root.join("client-cert.pem.unknown-20261123T101500Z")).unwrap(), kept.0);
        assert_eq!(fs::read(root.join("client-key.bin.unknown-20261123T101500Z")).unwrap(), kept.1);
        assert!(certificate.due(clock::now()) && certificate.certified_key().is_none());
        assert_eq!(presented_to(&client), "");
        assert_eq!(AgentCertificate::load(root).key_storage(), "none");
    }

    #[test]
    fn a_failure_to_get_a_certificate_is_told_once_and_never_when_the_server_is_not_there() {
        let folder = TempFolder::new("told-certificate");
        let root = folder.path();
        let certificate = AgentCertificate::load(root);
        let refused = answering(401, json!({ "detail": "Требуется сертификат агента", "certificate": "renew" }));
        let error = certificate.ensure_with(&plain_client(&refused), root, "DESKTOP-CHECK", false).unwrap_err();
        assert!(error.worth_telling(root));
        // At every following exchange the renewal is due and refused again: told no more.
        for _ in 0..5 {
            assert!(!certificate.ensure_with(&plain_client(&refused), root, "DESKTOP-CHECK", false).unwrap_err().worth_telling(root));
        }
        let other = certificate.ensure_with(&plain_client(&answering(403, json!({ "detail": "no" }))), root, "DESKTOP-CHECK", false).unwrap_err();
        assert!(other.worth_telling(root), "another refusal is told");
        let nobody = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let away = Client::new(&format!("http://{nobody}"), StdDuration::from_secs(5), Arc::new(NoIdentity)).unwrap();
        let unreachable = certificate.ensure_with(&away, root, "DESKTOP-CHECK", false).unwrap_err();
        assert!(matches!(unreachable, CertificateError::Http(HttpError::Transport(_))));
        assert!(!unreachable.worth_telling(root), "a server that is not there is not told anything");
        // A certificate came: a later refusal is news again.
        let authority = Arc::new(Authority::new());
        let server = issuing_server(authority.clone(), &[&rustls::version::TLS13], Arc::new(Mutex::new(Seen::default())));
        assert!(certificate.ensure_with(&https_client(&server.url, &authority.write_pem(root), certificate.identity()), root, "DESKTOP-CHECK", false).unwrap());
        certificate.forget(&plain_client(&refused));
        assert!(certificate.ensure_with(&plain_client(&refused), root, "DESKTOP-CHECK", false).unwrap_err().worth_telling(root));
    }

    #[cfg(windows)]
    #[test]
    fn a_key_in_the_tpm_gets_a_certificate_presents_it_and_renews_it() {
        let Some(_tpm) = crate::testkit::tpm_for_a_check() else { return };
        let before = crate::testkit::tpm_key_names();
        a_certificate_is_received_presented_and_renewed(true, &[&rustls::version::TLS13]);
        a_certificate_is_received_presented_and_renewed(true, &[&rustls::version::TLS12]);
        // Four keys were made, two were replaced by renewals, two went with the end of each run.
        assert_eq!(crate::testkit::tpm_key_names(), before);
    }

    /// A plain server on the loopback address that answers every request the same way.
    fn answering(status: u16, body: Value) -> TestServer {
        TestServer::plain(move |_request: &Request| Answer::json(status, body.clone()))
    }

    fn plain_client(server: &TestServer) -> Client {
        Client::new(&server.url, StdDuration::from_secs(20), Arc::new(NoIdentity)).unwrap()
    }

    fn no_files(root: &Path) -> bool {
        !cert_path(root).exists() && !tpm_path(root).exists() && !key_path(root).exists()
    }

    #[test]
    fn a_certificate_issued_for_another_key_is_refused_and_nothing_is_kept() {
        let folder = TempFolder::new("other-key");
        let authority = Authority::new();
        let other = authority.client_certificate(&spki_of_a_new_key(), Duration::days(365));
        let server = answering(200, json!({ "certificate": pem("CERTIFICATE", &other) }));
        let certificate = AgentCertificate::load(folder.path());
        let error = certificate.ensure_with(&plain_client(&server), folder.path(), "DESKTOP-CHECK", false).unwrap_err();
        assert!(matches!(error, CertificateError::NotForThisKey), "{error}");
        assert_eq!(error.reason(), "CryptographicException");
        assert!(no_files(folder.path()));
        assert_eq!(certificate.key_storage(), "none");
        assert!(certificate.certified_key().is_none());
    }

    #[test]
    fn a_refusal_a_wrong_answer_and_no_answer_are_told_apart() {
        let folder = TempFolder::new("refused");
        let certificate = AgentCertificate::load(folder.path());
        let ask = |server: &TestServer| certificate.ensure_with(&plain_client(server), folder.path(), "DESKTOP-CHECK", false).unwrap_err();

        let error = ask(&answering(401, json!({ "detail": "Требуется сертификат агента" })));
        assert!(matches!(error, CertificateError::Refused(401)), "{error}");
        assert_eq!(error.reason(), "HttpRequestException");

        let error = ask(&answering(200, json!({ "ok": true })));
        assert!(matches!(error, CertificateError::Answer(_)), "{error}");
        assert_eq!(error.reason(), "JsonException");

        let error = ask(&answering(200, json!({ "certificate": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" })));
        assert!(matches!(error, CertificateError::Certificate(_)), "{error}");
        assert_eq!(error.reason(), "CryptographicException");

        let nobody = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let client = Client::new(&format!("http://{nobody}"), StdDuration::from_secs(5), Arc::new(NoIdentity)).unwrap();
        let error = certificate.ensure_with(&client, folder.path(), "DESKTOP-CHECK", false).unwrap_err();
        assert!(matches!(error, CertificateError::Http(_)), "{error}");
        assert_eq!(error.reason(), "HttpRequestException");
        assert!(no_files(folder.path()));
    }

    #[cfg(windows)]
    #[test]
    fn a_key_made_in_the_tpm_for_a_request_that_fails_does_not_stay_there() {
        let Some(_tpm) = crate::testkit::tpm_for_a_check() else { return };
        let folder = TempFolder::new("refused-tpm");
        let certificate = AgentCertificate::load(folder.path());
        let before = crate::testkit::tpm_key_names();
        let refused = answering(403, json!({ "detail": "no" }));
        let error = certificate.ensure_with(&plain_client(&refused), folder.path(), "DESKTOP-CHECK", true).unwrap_err();
        assert!(matches!(error, CertificateError::Refused(403)), "{error}");
        let other = Authority::new().client_certificate(&spki_of_a_new_key(), Duration::days(365));
        let wrong = answering(200, json!({ "certificate": pem("CERTIFICATE", &other) }));
        let error = certificate.ensure_with(&plain_client(&wrong), folder.path(), "DESKTOP-CHECK", true).unwrap_err();
        assert!(matches!(error, CertificateError::NotForThisKey), "{error}");
        assert!(no_files(folder.path()));
        assert_eq!(crate::testkit::tpm_key_names(), before);
    }

    #[cfg(windows)]
    #[test]
    fn the_key_file_and_certificate_of_the_csharp_agent_are_loaded_and_presented() {
        let folder = TempFolder::new("csharp");
        let root = folder.path();
        let authority = Arc::new(Authority::new());
        // The C# agent: File.WriteAllBytes(client-key.bin, ProtectedData.Protect(key.ExportPkcs8PrivateKey(), null,
        // DataProtectionScope.LocalMachine)) and File.WriteAllText(client-cert.pem, pem).
        fs::write(key_path(root), dpapi::protect(&unhex(DOTNET_PKCS8)).unwrap()).unwrap();
        let issued = authority.client_certificate(&der::p256_spki(&unhex(DOTNET_POINT)), Duration::days(200));
        fs::write(cert_path(root), pem("CERTIFICATE", &issued)).unwrap();

        let certificate = AgentCertificate::load(root);
        assert_eq!(certificate.key_storage(), "software");
        assert!(!certificate.due(clock::now()));
        assert!(certificate.due(clock::now() + Duration::days(171)));
        let server = issuing_server(authority.clone(), &[&rustls::version::TLS13], Arc::new(Mutex::new(Seen::default())));
        let client = https_client(&server.url, &authority.write_pem(root), certificate.identity());
        assert_eq!(presented_to(&client), sha256_hex(&issued));
        // Nothing is due: the agent keeps what it has.
        assert!(!certificate.ensure(&client, root, "DESKTOP-CHECK").unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn a_server_that_demands_a_certificate_serves_the_agent_and_turns_a_stranger_away() {
        let folder = TempFolder::new("demanded");
        let root = folder.path();
        let authority = Authority::new();
        fs::write(key_path(root), dpapi::protect(&unhex(DOTNET_PKCS8)).unwrap()).unwrap();
        let issued = authority.client_certificate(&der::p256_spki(&unhex(DOTNET_POINT)), Duration::days(200));
        fs::write(cert_path(root), pem("CERTIFICATE", &issued)).unwrap();
        let ca_file = authority.write_pem(root);
        let certificate = AgentCertificate::load(root);
        // A certificate of another authority, for a key of its own: valid, but not of this installation.
        let foreign = TempFolder::new("foreign");
        let (_, pkcs8) = SoftwareKey::generate().unwrap();
        let spki = AgentKey::Software(SoftwareKey::from_pkcs8(&pkcs8).unwrap()).spki();
        fsx::write_protected(&key_path(foreign.path()), &pkcs8).unwrap();
        fs::write(cert_path(foreign.path()), pem("CERTIFICATE", &Authority::new().client_certificate(&spki, Duration::days(200)))).unwrap();
        let foreign = AgentCertificate::load(foreign.path());
        assert_eq!(foreign.key_storage(), "software");

        for versions in [&[&rustls::version::TLS13], &[&rustls::version::TLS12]] {
            let server = TestServer::tls(authority.server_tls(versions, true), |request: &Request| {
                Answer::json(200, json!({ "presented": request.peer.as_deref().map(sha256_hex).unwrap_or_default() }))
            });
            assert_eq!(presented_to(&https_client(&server.url, &ca_file, certificate.identity())), sha256_hex(&issued));
            assert!(https_client(&server.url, &ca_file, Arc::new(NoIdentity)).get("api/v1/agents/policy").is_err());
            assert!(https_client(&server.url, &ca_file, foreign.identity()).get("api/v1/agents/policy").is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_certificate_without_its_key_counts_as_none() {
        let folder = TempFolder::new("orphan");
        let root = folder.path();
        let issued = Authority::new().client_certificate(&der::p256_spki(&unhex(DOTNET_POINT)), Duration::days(200));
        fs::write(cert_path(root), pem("CERTIFICATE", &issued)).unwrap();
        // No key file at all.
        let certificate = AgentCertificate::load(root);
        assert_eq!(certificate.key_storage(), "none");
        assert!(certificate.due(clock::now()));
        // The key of another certificate.
        let (_, pkcs8) = SoftwareKey::generate().unwrap();
        fsx::write_protected(&key_path(root), &pkcs8).unwrap();
        assert!(AgentCertificate::load(root).certified_key().is_none());
        // A key file that was changed or comes from another computer.
        fs::write(key_path(root), b"not protected by this computer").unwrap();
        assert!(AgentCertificate::load(root).certified_key().is_none());
        // The name of a key that is not in the TPM (or no TPM at all).
        fs::remove_file(key_path(root)).unwrap();
        fs::write(tpm_path(root), "UniversityDlp-Agent-000000000000").unwrap();
        assert!(AgentCertificate::load(root).certified_key().is_none());
        // A certificate file that is no certificate.
        fs::write(cert_path(root), "no certificate").unwrap();
        assert_eq!(AgentCertificate::load(root).key_storage(), "none");
    }

    #[cfg(windows)]
    #[test]
    fn a_certificate_that_has_ended_is_not_presented_and_a_new_one_is_due() {
        let folder = TempFolder::new("ended");
        let root = folder.path();
        fs::write(key_path(root), dpapi::protect(&unhex(DOTNET_PKCS8)).unwrap()).unwrap();
        let ended = Authority::new().client_certificate(&der::p256_spki(&unhex(DOTNET_POINT)), Duration::hours(-2));
        fs::write(cert_path(root), pem("CERTIFICATE", &ended)).unwrap();
        let certificate = AgentCertificate::load(root);
        assert_eq!(certificate.key_storage(), "software");
        assert!(certificate.expires_at().unwrap() < clock::now());
        assert!(certificate.due(clock::now()));
        assert!(certificate.certified_key().is_none());
    }

    #[cfg(windows)]
    #[test]
    fn a_new_software_key_replaces_the_name_of_a_key_in_the_tpm() {
        let folder = TempFolder::new("switch");
        let root = folder.path();
        let authority = Arc::new(Authority::new());
        // What a computer whose TPM was cleared (or set aside with DLP_AGENT_KEY_STORAGE=software) has on disk.
        fs::write(tpm_path(root), "UniversityDlp-Agent-000000000000").unwrap();
        let server = issuing_server(authority.clone(), &[&rustls::version::TLS13], Arc::new(Mutex::new(Seen::default())));
        let certificate = AgentCertificate::load(root);
        let client = https_client(&server.url, &authority.write_pem(root), certificate.identity());
        assert!(certificate.ensure_with(&client, root, "DESKTOP-CHECK", false).unwrap());
        assert!(!tpm_path(root).exists());
        assert!(key_path(root).exists());
        assert_eq!(AgentCertificate::load(root).key_storage(), "software");
    }

    #[test]
    fn the_self_test_makes_a_key_tells_where_it_went_and_leaves_none_behind() {
        #[cfg(windows)]
        let _turn = crate::testkit::tpm_lock();
        #[cfg(windows)]
        let before = crate::testkit::tpm_key_names();
        let storage = try_key().unwrap();
        assert!(storage == "tpm" || storage == "software", "{storage}");
        #[cfg(windows)]
        assert_eq!(crate::testkit::tpm_key_names(), before);
    }

    #[test]
    fn the_name_of_a_key_in_the_tpm_is_the_one_the_csharp_agent_used() {
        let name = tpm_key_name().unwrap();
        let digits = name.strip_prefix("UniversityDlp-Agent-").unwrap();
        assert_eq!(digits.len(), 12);
        assert!(digits.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
        assert_ne!(name, tpm_key_name().unwrap());
    }
}
