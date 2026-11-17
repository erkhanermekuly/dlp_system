//! What the checks of this crate share: a folder that goes away, a certificate authority of a few lines that
//! signs the way the server does, and a small HTTP server on the loopback address, plain or with TLS that asks
//! for the certificate of the client.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use dlp_core::http::{Client, ClientIdentity};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned, SupportedProtocolVersion};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;
use time::OffsetDateTime;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::prelude::FromDer;

use crate::der::{self, bit_string, sequence, tlv, unsigned_integer};
use crate::key::AgentKey;

/// `ECDsa.Create(ECCurve.NamedCurves.nistP256).ExportPkcs8PrivateKey()` of .NET 10 on Windows — what the C#
/// agent kept in `client-key.bin` — for a key made for these checks, and the public point of that key.
pub(crate) const DOTNET_PKCS8: &str = "308187020100301306072A8648CE3D020106082A8648CE3D030107046D306B0201010420A0069F0338B4132FC3BE40DAB02ED965D7AD782AC696A4ED8575FE40CAFA59DAA1440342000496BD8EE7ED65AA66A0341C4E40BF63B8332FB5554935C6CF13E2273EEA9DE1D6DB85495B7B5B241515BF65D0C6AA5715B622C25F9F0B0B622F1BB669FF8C1646";
pub(crate) const DOTNET_POINT: &str = "0496BD8EE7ED65AA66A0341C4E40BF63B8332FB5554935C6CF13E2273EEA9DE1D6DB85495B7B5B241515BF65D0C6AA5715B622C25F9F0B0B622F1BB669FF8C1646";

pub(crate) fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex")).collect()
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

/// The public key of an agent key checks what that key signed.
pub(crate) fn verifies(key: &AgentKey, message: &[u8], signature: &[u8]) -> bool {
    let spki = key.spki();
    let point = der::p256_point(&spki).expect("a P-256 key");
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point).verify(message, signature).is_ok()
}

/// A folder for one check, removed with everything in it when the check ends.
pub(crate) struct TempFolder(PathBuf);

impl TempFolder {
    pub(crate) fn new(name: &str) -> TempFolder {
        let mut random = [0u8; 8];
        SystemRandom::new().fill(&mut random).expect("random");
        let path = std::env::temp_dir().join(format!("dlp-identity-{name}-{}", hex(&random)));
        std::fs::create_dir_all(&path).expect("a folder for the check");
        TempFolder(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFolder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The public key of a key nobody keeps: «another key» for a check.
pub(crate) fn spki_of_a_new_key() -> Vec<u8> {
    let random = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).expect("a key");
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &random).expect("a key");
    der::p256_spki(key.public_key().as_ref())
}

/// Deletes a key of a check from the TPM when the check ends, passed or not.
#[cfg(windows)]
pub(crate) struct DiscardTpmKey(pub(crate) String);

#[cfg(windows)]
impl Drop for DiscardTpmKey {
    fn drop(&mut self) {
        let _ = crate::tpm::TpmKey::delete(&self.0, false);
    }
}

/// Checks that make keys in the TPM run one at a time, so that each can tell that it left none behind.
#[cfg(windows)]
pub(crate) fn tpm_lock() -> std::sync::MutexGuard<'static, ()> {
    static TPM: Mutex<()> = Mutex::new(());
    TPM.lock().unwrap_or_else(|e| e.into_inner())
}

/// The turn of a check at the TPM, when this computer gives this user a key there; otherwise a note and nothing.
#[cfg(windows)]
pub(crate) fn tpm_for_a_check() -> Option<std::sync::MutexGuard<'static, ()>> {
    let turn = tpm_lock();
    let name = crate::certificate::tpm_key_name().expect("a name");
    match crate::tpm::TpmKey::create(&name, false) {
        Ok(key) => {
            drop(key);
            crate::tpm::TpmKey::delete(&name, false).expect("the probe key is deleted");
            Some(turn)
        }
        Err(error) => {
            eprintln!("NOTE: this computer gives this user no key in its TPM ({error}); the TPM is not exercised by this check");
            None
        }
    }
}

/// The names of the keys of the agent that this user has in the TPM (those of an agent installed here among
/// them), sorted; empty when the provider cannot be asked.
#[cfg(windows)]
pub(crate) fn tpm_key_names() -> Vec<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Security::Cryptography::{
        NCryptEnumKeys, NCryptFreeBuffer, NCryptFreeObject, NCryptKeyName, NCryptOpenStorageProvider, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_FLAGS, NCRYPT_HANDLE,
        NCRYPT_PROV_HANDLE,
    };
    let mut provider = NCRYPT_PROV_HANDLE::default();
    // SAFETY: the out pointer is valid; the handle is released below.
    if unsafe { NCryptOpenStorageProvider(&mut provider, MS_PLATFORM_CRYPTO_PROVIDER, 0) }.is_err() {
        return Vec::new();
    }
    let mut names = Vec::new();
    let mut state: *mut core::ffi::c_void = std::ptr::null_mut();
    loop {
        let mut entry: *mut NCryptKeyName = std::ptr::null_mut();
        // SAFETY: the provider allocates the entry and the state; both are released with NCryptFreeBuffer.
        if unsafe { NCryptEnumKeys(provider, PCWSTR::null(), &mut entry, &mut state, NCRYPT_FLAGS(0)) }.is_err() || entry.is_null() {
            break;
        }
        let name = unsafe { (*entry).pszName.to_string() }.unwrap_or_default();
        unsafe {
            let _ = NCryptFreeBuffer(entry.cast());
        }
        if name.starts_with("UniversityDlp-Agent-") {
            names.push(name);
        }
    }
    unsafe {
        if !state.is_null() {
            let _ = NCryptFreeBuffer(state);
        }
        let _ = NCryptFreeObject(NCRYPT_HANDLE(provider.0));
    }
    names.sort();
    names
}

pub(crate) fn pem(label: &str, der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let lines: Vec<&str> = encoded.as_bytes().chunks(64).map(|line| std::str::from_utf8(line).expect("base64")).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

fn name(common_name: &str) -> Vec<u8> {
    sequence(&[&tlv(der::SET, &sequence(&[&der::COMMON_NAME, &tlv(der::UTF8_STRING, common_name.as_bytes())]))])
}

fn utc_time(moment: OffsetDateTime) -> Vec<u8> {
    let text =
        format!("{:02}{:02}{:02}{:02}{:02}{:02}Z", moment.year() % 100, u8::from(moment.month()), moment.day(), moment.hour(), moment.minute(), moment.second());
    tlv(0x17, text.as_bytes())
}

fn extension(identifier: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let critical: &[u8] = if critical { &[0x01, 0x01, 0xFF] } else { &[] };
    sequence(&[&tlv(0x06, identifier), critical, &tlv(0x04, value)])
}

const BASIC_CONSTRAINTS: [u8; 3] = [0x55, 0x1D, 0x13];
const KEY_USAGE: [u8; 3] = [0x55, 0x1D, 0x0F];
const EXTENDED_KEY_USAGE: [u8; 3] = [0x55, 0x1D, 0x25];
const SUBJECT_ALTERNATIVE_NAME: [u8; 3] = [0x55, 0x1D, 0x11];
const SERVER_AUTHENTICATION: [u8; 10] = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const CLIENT_AUTHENTICATION: [u8; 10] = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// A certificate authority for one check: it signs the server of the check and, as the DLP server does for an
/// agent (`core.IssueAgentCertificate`), the certificate requests it is given.
pub(crate) struct Authority {
    key: EcdsaKeyPair,
    random: SystemRandom,
    subject: Vec<u8>,
    pub(crate) certificate: Vec<u8>,
}

impl Authority {
    pub(crate) fn new() -> Authority {
        let random = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).expect("a key");
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &random).expect("a key");
        let subject = name("University DLP test authority");
        let mut authority = Authority { key, random, subject, certificate: Vec::new() };
        let spki = der::p256_spki(authority.key.public_key().as_ref());
        let constraints = extension(&BASIC_CONSTRAINTS, true, &[0x30, 0x03, 0x01, 0x01, 0xFF]);
        let usage = extension(&KEY_USAGE, true, &[0x03, 0x02, 0x01, 0x06]);
        authority.certificate = authority.sign("University DLP test authority", &spki, time::Duration::days(-1), time::Duration::days(30), &[constraints, usage]);
        authority
    }

    /// A certificate from now + `from` to now + `until` for the public key given.
    fn sign(&self, common_name: &str, spki: &[u8], from: time::Duration, until: time::Duration, extensions: &[Vec<u8>]) -> Vec<u8> {
        let mut serial = [0u8; 12];
        self.random.fill(&mut serial).expect("random");
        serial[0] = (serial[0] & 0x7F) | 0x01;
        let now = OffsetDateTime::now_utc();
        let validity = sequence(&[&utc_time(now + from), &utc_time(now + until)]);
        let extensions = tlv(0xA3, &tlv(der::SEQUENCE, &extensions.concat()));
        let to_be_signed =
            sequence(&[&[0xA0, 0x03, 0x02, 0x01, 0x02], &unsigned_integer(&serial), &der::ECDSA_WITH_SHA256, &self.subject, &validity, &name(common_name), spki, &extensions]);
        let signature = self.key.sign(&self.random, &to_be_signed).expect("a signature");
        sequence(&[&to_be_signed, &der::ECDSA_WITH_SHA256, &bit_string(signature.as_ref())])
    }

    /// A certificate for client authentication that ends at now + `until` (in the past for one that has ended)
    /// and began an hour ago, or a day before its end if that is earlier.
    pub(crate) fn client_certificate(&self, spki: &[u8], until: time::Duration) -> Vec<u8> {
        let usage = extension(&KEY_USAGE, false, &[0x03, 0x02, 0x07, 0x80]);
        let purpose = extension(&EXTENDED_KEY_USAGE, false, &sequence(&[&CLIENT_AUTHENTICATION]));
        let from = time::Duration::hours(-1).min(until - time::Duration::days(1));
        self.sign("endpoint-of-the-check", spki, from, until, &[usage, purpose])
    }

    /// Signs a certificate request as the server does: the request must parse and be signed by its own key.
    pub(crate) fn answer_request(&self, request: &[u8], until: time::Duration) -> Vec<u8> {
        let (rest, parsed) = X509CertificationRequest::from_der(request).expect("a certificate request");
        assert!(rest.is_empty());
        parsed.verify_signature().expect("the request is signed by its key");
        self.client_certificate(parsed.certification_request_info.subject_pki.raw, until)
    }

    /// TLS for a server on 127.0.0.1 that asks every client for a certificate of this authority. With
    /// `certificate_demanded` a client without one does not get past the handshake; otherwise it is served too
    /// and the server decides per request, as the DLP server does (the first certificate is asked for without one).
    pub(crate) fn server_tls(&self, versions: &[&'static SupportedProtocolVersion], certificate_demanded: bool) -> Arc<ServerConfig> {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &self.random).expect("a key");
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &self.random).expect("a key");
        let address = extension(&SUBJECT_ALTERNATIVE_NAME, false, &[0x30, 0x06, 0x87, 0x04, 127, 0, 0, 1]);
        let purpose = extension(&EXTENDED_KEY_USAGE, false, &sequence(&[&SERVER_AUTHENTICATION]));
        let certificate =
            self.sign("127.0.0.1", &der::p256_spki(key.public_key().as_ref()), time::Duration::hours(-1), time::Duration::days(1), &[address, purpose]);
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(self.certificate.clone())).expect("the authority");
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
        let verifier = if certificate_demanded { verifier } else { verifier.allow_unauthenticated() }.build().expect("a verifier");
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .expect("protocol versions")
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![CertificateDer::from(certificate)], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec())))
            .expect("a server certificate");
        Arc::new(config)
    }

    /// The authority as the file `DLP_SERVER_CA_FILE` names.
    pub(crate) fn write_pem(&self, folder: &Path) -> PathBuf {
        let file = folder.join("server-ca.pem");
        std::fs::write(&file, pem("CERTIFICATE", &self.certificate)).expect("the authority file");
        file
    }
}

/// A client that trusts the authority in `ca_file` and nobody else. The trust is read from the environment of
/// the process when the client is made, so clients are made one at a time.
pub(crate) fn https_client(url: &str, ca_file: &Path, identity: Arc<dyn ClientIdentity>) -> Client {
    static ENVIRONMENT: Mutex<()> = Mutex::new(());
    let _one_at_a_time = ENVIRONMENT.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("DLP_SERVER_CA_FILE", ca_file);
    let client = Client::new(url, Duration::from_secs(30), identity);
    std::env::remove_var("DLP_SERVER_CA_FILE");
    client.expect("a client")
}

/// A request as the server of a check saw it.
pub(crate) struct Request {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) body: Vec<u8>,
    /// The certificate the client presented on this connection (DER).
    pub(crate) peer: Option<Vec<u8>>,
}

impl Request {
    pub(crate) fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("a JSON body")
    }
}

pub(crate) struct Answer {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

impl Answer {
    pub(crate) fn json(status: u16, value: Value) -> Answer {
        Answer { status, content_type: "application/json", body: value.to_string().into_bytes() }
    }

    pub(crate) fn bytes(body: &[u8]) -> Answer {
        Answer { status: 200, content_type: "application/octet-stream", body: body.to_vec() }
    }
}

type Handler = Arc<dyn Fn(&Request) -> Answer + Send + Sync>;

trait Connection: Read + Write {
    fn peer(&self) -> Option<Vec<u8>>;
    fn finish(&mut self);
}

impl Connection for TcpStream {
    fn peer(&self) -> Option<Vec<u8>> {
        None
    }

    fn finish(&mut self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
}

impl Connection for StreamOwned<ServerConnection, TcpStream> {
    fn peer(&self) -> Option<Vec<u8>> {
        self.conn.peer_certificates().and_then(|chain| chain.first()).map(|certificate| certificate.to_vec())
    }

    fn finish(&mut self) {
        self.conn.send_close_notify();
        let _ = self.flush();
    }
}

/// Reads one request; `None` when the client closed the connection (or sent something that is not HTTP).
fn read_request(stream: &mut dyn Connection) -> Option<(String, Vec<u8>)> {
    let mut received = Vec::new();
    let mut buffer = [0u8; 16 * 1024];
    loop {
        if let Some(head_end) = received.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&received[..head_end]).into_owned();
            let length = head.lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
            if received.len() >= head_end + 4 + length {
                return Some((head, received[head_end + 4..head_end + 4 + length].to_vec()));
            }
        }
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => return None,
            Ok(read) => received.extend_from_slice(&buffer[..read]),
        }
    }
}

/// Serves requests on one connection until the client leaves or asks for the connection to be closed.
fn converse(stream: &mut dyn Connection, handler: &Handler) {
    while let Some((head, body)) = read_request(stream) {
        let mut first = head.lines().next().unwrap_or("").split(' ');
        let request = Request { method: first.next().unwrap_or("").to_string(), path: first.next().unwrap_or("").to_string(), body, peer: stream.peer() };
        let close = head.to_ascii_lowercase().contains("connection: close");
        let answer = handler(&request);
        let head = format!(
            "HTTP/1.1 {} Answer\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
            answer.status,
            answer.content_type,
            answer.body.len(),
            if close { "close" } else { "keep-alive" }
        );
        if stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(&answer.body)).and_then(|()| stream.flush()).is_err() {
            return;
        }
        if close {
            stream.finish();
            return;
        }
    }
}

/// An HTTP server on a free port of the loopback address; it stops when dropped.
pub(crate) struct TestServer {
    pub(crate) url: String,
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    accepting: Option<JoinHandle<()>>,
}

impl TestServer {
    pub(crate) fn plain(handler: impl Fn(&Request) -> Answer + Send + Sync + 'static) -> TestServer {
        Self::start(None, Arc::new(handler))
    }

    pub(crate) fn tls(config: Arc<ServerConfig>, handler: impl Fn(&Request) -> Answer + Send + Sync + 'static) -> TestServer {
        Self::start(Some(config), Arc::new(handler))
    }

    fn start(tls: Option<Arc<ServerConfig>>, handler: Handler) -> TestServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
        let address = listener.local_addr().expect("the address");
        let url = format!("{}://{address}", if tls.is_some() { "https" } else { "http" });
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let accepting = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                // A connection the client keeps open and idle ends by itself.
                let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
                let handler = handler.clone();
                let tls = tls.clone();
                std::thread::spawn(move || match tls {
                    Some(config) => {
                        let Ok(connection) = ServerConnection::new(config) else { return };
                        converse(&mut StreamOwned::new(connection, stream), &handler);
                    }
                    None => {
                        let mut stream = stream;
                        converse(&mut stream, &handler);
                    }
                });
            }
        });
        TestServer { url, address, stop, accepting: Some(accepting) }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the thread that waits for the next connection.
        let _ = TcpStream::connect(self.address);
        if let Some(accepting) = self.accepting.take() {
            let _ = accepting.join();
        }
    }
}
