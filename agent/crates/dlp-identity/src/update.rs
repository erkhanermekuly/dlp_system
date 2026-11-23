//! Updates of the agent over the network (ТЗ 2.1, AG-07): the package is checked by the signature of its
//! manifest, by size, hash and publisher, installed by the helper script that sits beside the program, and taken
//! back when the new version does not start.
//!
//! What the agent trusts is put on the computer at installation, never taken from an answer of the server:
//!
//! ```text
//! DLP_UPDATE_PUBLIC_KEY_FILE     the ECDSA P-256 public key (PEM) that signs the manifests of releases;
//!                                without it the agent does not even ask for updates
//! DLP_UPDATE_SIGNER_THUMBPRINT   the certificate of the publisher (Authenticode) a package must be signed with
//! DLP_AUTO_UPDATE_ENABLED=true   install by itself; otherwise a package is only verified and staged
//! ```
//!
//! A package is one file: the program `dlp-agent.exe` itself, or a signed cabinet with the files of the program
//! folder (`dlp-agent.exe`, `dlp-inspect.exe`, `ocr\…`). Files in the data folder of the agent:
//!
//! ```text
//! updates\<version>\dlp-agent.exe | update.cab   the package; manifest.json and signature.base64 beside it
//! updates\<version>\verified-reported           the server was told once that the package is staged
//! updates\<version>\install-attempted           a version is installed once, not at every exchange
//! update-pending.json    left by the script while it exchanges the files and until the new version has
//!                        confirmed itself: the new version is on probation
//! update-status.json     what the server is told after the next heartbeat (installed, failed, rolled_back)
//! update-failures.json   the offers whose rejection the server was told about, by version and reason
//! ```
//!
//! Automatic rollback. `apply-update.ps1` keeps the program files in `previous\`, puts the new ones, leaves
//! `update-pending.json`, starts the services and waits. The new version removes the marker after its first
//! successful exchange with the server ([`confirm_update`]) and reports `installed`. If the services do not come
//! up, or the marker is still there after [`PROBATION`], the script puts `previous\` back, starts the old
//! version and leaves `rolled_back` with the reason for the server. Should the script be gone (the computer was
//! restarted meanwhile), the watchdog sees the overdue marker ([`rollback_due`]) and starts the same way back
//! ([`roll_back`]).

use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use dlp_core::http::{Client, HttpError};
use dlp_core::{clock, fsx, json};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::SubjectPublicKeyInfoDer;
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};

use crate::authenticode;
use crate::der;
use crate::told;

/// How long a new version has to make its first successful exchange with the server.
pub const PROBATION: Duration = Duration::minutes(10);

/// How much longer the watchdog waits before it acts in place of the script: the script, when it is alive, has
/// taken the update back by then, and two rollbacks never start together.
pub const WATCHDOG_GRACE: Duration = Duration::minutes(5);

/// The largest package the server keeps (`releaseLimit` of the server).
const MAX_PACKAGE: i64 = 96 * 1024 * 1024;

const PACKAGE_ROUTE: &str = "api/v1/agents/update/";

/// The rejected offers the server was told about.
const TOLD: &str = "update-failures.json";

fn pending_path(root: &Path) -> PathBuf {
    root.join("update-pending.json")
}

fn status_path(root: &Path) -> PathBuf {
    root.join("update-status.json")
}

/// What kind of file a package is; it decides the name it is staged under (Windows and the script read the
/// signature of a file by its kind).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// `dlp-agent.exe` alone.
    Executable,
    /// A cabinet with the files of the program folder.
    Cabinet,
    /// Something this agent cannot install.
    Unknown,
}

impl Kind {
    const ALL: [Kind; 3] = [Kind::Executable, Kind::Cabinet, Kind::Unknown];

    fn of(head: &[u8]) -> Kind {
        if head.starts_with(b"MZ") {
            Kind::Executable
        } else if head.starts_with(b"MSCF") {
            Kind::Cabinet
        } else {
            Kind::Unknown
        }
    }

    fn of_file(file: &Path) -> io::Result<Kind> {
        let mut head = Vec::with_capacity(4);
        fs::File::open(file)?.take(4).read_to_end(&mut head)?;
        Ok(Kind::of(&head))
    }

    fn file_name(self) -> &'static str {
        match self {
            Kind::Executable => "dlp-agent.exe",
            Kind::Cabinet => "update.cab",
            Kind::Unknown => "update.bin",
        }
    }
}

/// What the installation of the agent says about updates.
#[derive(Clone, Debug)]
pub struct Settings {
    /// `DLP_UPDATE_PUBLIC_KEY_FILE`: the pinned release key; `None`: no updates at all.
    pub public_key_file: Option<PathBuf>,
    /// `DLP_UPDATE_SIGNER_THUMBPRINT`: the pinned publisher; `None`: nothing is installed automatically.
    pub signer_thumbprint: Option<String>,
    /// `DLP_AUTO_UPDATE_ENABLED=true`.
    pub automatic: bool,
    /// The helper script installed beside the program; never a script fetched from the server.
    pub installer: PathBuf,
}

impl Settings {
    pub fn from_env() -> Settings {
        let named = |name: &str| std::env::var(name).ok().filter(|value| !value.trim().is_empty());
        Settings {
            public_key_file: named("DLP_UPDATE_PUBLIC_KEY_FILE").map(PathBuf::from),
            signer_thumbprint: named("DLP_UPDATE_SIGNER_THUMBPRINT"),
            automatic: std::env::var("DLP_AUTO_UPDATE_ENABLED").is_ok_and(|value| value == "true"),
            installer: fsx::install_dir().join("apply-update.ps1"),
        }
    }
}

/// Why an update was not staged or not installed. `reason()` is what the event `agent.update_failed` carries.
#[derive(Debug)]
pub enum UpdateError {
    /// No answer from the server, or a refusal.
    Http(HttpError),
    /// The answer of the server is not what an offer of an update looks like.
    Answer(String),
    /// The update did not pass a check (signature, version, platform, size, hash, publisher).
    Rejected(&'static str),
    /// A file of the update could not be read or written.
    Io(io::Error),
    /// What went wrong with an update the server offered, and the version it offered.
    Offer(String, Box<UpdateError>),
}

impl UpdateError {
    /// The kind of the failure under the name the C# agent reported it with.
    pub fn reason(&self) -> &'static str {
        match self {
            UpdateError::Http(_) => "HttpRequestException",
            UpdateError::Answer(_) => "JsonException",
            UpdateError::Rejected(_) => "CryptographicException",
            UpdateError::Io(_) => "IOException",
            UpdateError::Offer(_, error) => error.reason(),
        }
    }

    /// The version the server offered, when the failure is about an offer.
    pub fn offered(&self) -> Option<&str> {
        match self {
            UpdateError::Offer(version, _) => Some(version),
            _ => None,
        }
    }

    /// The failure itself, without the offer it is about.
    pub fn cause(&self) -> &UpdateError {
        match self {
            UpdateError::Offer(_, error) => error.cause(),
            other => other,
        }
    }

    /// No answer from the server, or an answer that stopped coming: a matter of the network, not of the update.
    pub fn unreachable(&self) -> bool {
        match self {
            UpdateError::Http(HttpError::Transport(_)) => true,
            UpdateError::Offer(_, error) => error.unreachable(),
            _ => false,
        }
    }

    /// Whether the server is to be told of this failure (`agent.update_failed`). Only an offer that failed: without
    /// an offer the server could not be reached, or refused the question, and knows why itself. And an offer once
    /// per version and reason — the server offers the same release at every exchange, and a rejection told every
    /// minute would fill the queue. Remembered in the data folder `root`.
    pub fn worth_telling(&self, root: &Path) -> bool {
        match self {
            UpdateError::Offer(version, error) if !error.unreachable() => told::first_time(&root.join(TOLD), &format!("{version} {error}")),
            _ => false,
        }
    }
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpdateError::Http(error) => write!(f, "{error}"),
            UpdateError::Answer(text) => write!(f, "the offer of an update: {text}"),
            UpdateError::Rejected(text) => f.write_str(text),
            UpdateError::Io(error) => write!(f, "the files of the update: {}", error.kind()),
            UpdateError::Offer(version, error) => write!(f, "{error} (version {version:?})"),
        }
    }
}

impl std::error::Error for UpdateError {}

impl From<HttpError> for UpdateError {
    fn from(error: HttpError) -> Self {
        UpdateError::Http(error)
    }
}

impl From<io::Error> for UpdateError {
    fn from(error: io::Error) -> Self {
        UpdateError::Io(error)
    }
}

/// A package that passed the checks of [`check`] and waits in the staging folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Staged {
    pub version: String,
    /// The SHA-256 of the package as the signed manifest states it (hexadecimal).
    pub sha256: String,
    pub package: PathBuf,
}

/// Three numbers of a version «1.2.3»; `None` for anything else.
fn version_numbers(version: &str) -> Option<[u64; 3]> {
    let mut numbers = [0u64; 3];
    let mut parts = version.split('.');
    for number in &mut numbers {
        let part = parts.next()?;
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        *number = part.parse().ok()?;
    }
    parts.next().is_none().then_some(numbers)
}

/// Checks the signature of a manifest with the pinned release key (ECDSA P-256, SHA-256, signature in ASN.1).
fn verify_manifest(key_file: &Path, manifest: &[u8], signature: &[u8]) -> Result<(), UpdateError> {
    let pem = fs::read(key_file)?;
    let key = SubjectPublicKeyInfoDer::from_pem_slice(&pem).map_err(|_| UpdateError::Rejected("The pinned release key is not a public key in PEM"))?;
    let point = der::p256_point(&key).ok_or(UpdateError::Rejected("The pinned release key is not an ECDSA P-256 key"))?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point).verify(manifest, signature).map_err(|_| UpdateError::Rejected("Update manifest signature rejected"))
}

fn sha256_of(file: &Path) -> io::Result<String> {
    let mut source = fs::File::open(file)?;
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = source.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(digest.finish().as_ref().iter().map(|byte| format!("{byte:02x}")).collect())
}

/// The package already in the staging folder, when it is the one the manifest describes.
fn staged_package(folder: &Path, sha256: &str) -> Option<PathBuf> {
    Kind::ALL.iter().map(|kind| folder.join(kind.file_name())).find(|file| sha256_of(file).is_ok_and(|actual| actual.eq_ignore_ascii_case(sha256)))
}

fn download(client: &Client, route: &str, folder: &Path, size: u64, sha256: &str) -> Result<PathBuf, UpdateError> {
    let temporary = folder.join("package.tmp");
    let checked = (|| {
        let (status, written) = client.download(route, &temporary, size)?;
        if !(200..300).contains(&status) {
            return Err(UpdateError::Http(HttpError::Body(format!("the package was answered with {status}"))));
        }
        if written != size {
            return Err(UpdateError::Rejected("Incomplete update"));
        }
        if !sha256_of(&temporary)?.eq_ignore_ascii_case(sha256) {
            return Err(UpdateError::Rejected("Update hash rejected"));
        }
        let package = folder.join(Kind::of_file(&temporary)?.file_name());
        fs::rename(&temporary, &package)?;
        Ok(package)
    })();
    if checked.is_err() {
        let _ = fsx::remove(&temporary);
    }
    checked
}

/// Asks the server for an update of this agent and, when one is offered, verifies and stages it. `Ok(None)`:
/// updates are not set up on this computer, or nothing is offered. The signature of the manifest is checked
/// before anything in it is believed.
pub fn check(client: &Client, root: &Path, settings: &Settings) -> Result<Option<Staged>, UpdateError> {
    check_as(client, root, settings, dlp_core::AGENT_VERSION)
}

fn check_as(client: &Client, root: &Path, settings: &Settings, running: &str) -> Result<Option<Staged>, UpdateError> {
    // Updates need a key put on the computer at installation, never one supplied by the server.
    let Some(key_file) = &settings.public_key_file else { return Ok(None) };
    let offer = client.get("api/v1/agents/update")?.success()?.json().map_err(|_| UpdateError::Answer("not JSON".into()))?;
    let update = match offer.get("update") {
        None => return Err(UpdateError::Answer("no update field".into())),
        Some(Value::Null) => return Ok(None),
        Some(update) => update,
    };
    take_offer(client, root, key_file, running, update).map_err(|error| UpdateError::Offer(offered_version(update), Box::new(error)))
}

/// The version an offer names, read before its signature is checked: only to tell one offer from another in what
/// the server is told, never believed. The identifier of the release when the manifest names none.
fn offered_version(update: &Value) -> String {
    let manifest: Option<Value> = update.get("manifest_json").and_then(Value::as_str).and_then(|text| serde_json::from_str(text).ok());
    let version = manifest.as_ref().map_or("", |manifest| json::text(manifest, "version"));
    let named = if version.is_empty() { json::text(update, "id") } else { version };
    named.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')).take(64).collect()
}

fn take_offer(client: &Client, root: &Path, key_file: &Path, running: &str, update: &Value) -> Result<Option<Staged>, UpdateError> {
    let field = |name: &str| update.get(name).and_then(Value::as_str).ok_or_else(|| UpdateError::Answer(format!("no {name}")));
    let manifest_text = field("manifest_json")?;
    let signature = STANDARD.decode(field("signature")?).map_err(|_| UpdateError::Rejected("Update manifest signature rejected"))?;
    verify_manifest(key_file, manifest_text.as_bytes(), &signature)?;

    let manifest: Value = serde_json::from_str(manifest_text).map_err(|_| UpdateError::Answer("the manifest is not JSON".into()))?;
    let version = json::text(&manifest, "version");
    let offered = version_numbers(version).ok_or(UpdateError::Rejected("Invalid version"))?;
    if json::text(&manifest, "platform") != "win-x64" {
        return Err(UpdateError::Rejected("Wrong platform"));
    }
    if let Some(running) = version_numbers(running) {
        // Right after an update the server still offers the version that was just installed.
        if offered == running {
            return Ok(None);
        }
        // The way back to an older version is a decision of the release, signed with it: a server that was
        // taken over cannot hand out an old release with known flaws.
        if offered < running && !json::flag(&manifest, "allow_downgrade") {
            return Err(UpdateError::Rejected("Update is older than this agent"));
        }
    }
    let size = json::number(&manifest, "size").filter(|size| (1..=MAX_PACKAGE).contains(size)).ok_or(UpdateError::Rejected("Update size rejected"))? as u64;
    let sha256 = json::text(&manifest, "sha256");
    let route = field("package_url")?;
    if !route.starts_with(PACKAGE_ROUTE) || route.contains("..") || route.contains(':') {
        return Err(UpdateError::Rejected("Invalid package route"));
    }

    let folder = root.join("updates").join(version);
    fs::create_dir_all(&folder)?;
    let package = match staged_package(&folder, sha256) {
        Some(package) => package,
        None => download(client, route, &folder, size, sha256)?,
    };
    fs::write(folder.join("manifest.json"), manifest_text)?;
    fs::write(folder.join("signature.base64"), STANDARD.encode(&signature))?;
    // Told once per package: repeated at every exchange it would bury a later «failed» or «rolled_back».
    let reported = folder.join("verified-reported");
    if !reported.exists() {
        let report = json!({ "version": version, "status": "verified", "message": "Pinned ECDSA signature and SHA256 verified; staged" });
        match client.post_json("api/v1/agents/update-status", &report) {
            Ok(reply) if reply.ok() => fs::write(&reported, clock::now_iso())?,
            Ok(reply) => log::warn!("The server did not take the status of the update ({})", reply.status),
            Err(error) => log::warn!("The status of the update was not sent: {error}"),
        }
    }
    Ok(Some(Staged { version: version.to_string(), sha256: sha256.to_string(), package }))
}

fn write_status(root: &Path, version: &str, status: &str, message: &str) -> io::Result<()> {
    let report = json!({ "version": version, "status": status, "message": message, "at": clock::now_iso() });
    fsx::atomic_write(&status_path(root), report.to_string().as_bytes())
}

/// Hands a staged update over to the helper script, when the installation allows automatic updates. `Ok(true)`:
/// the script was started and will stop the services. `authorize_stop` is what lets the services be stopped (the
/// self-protection of the agent grants it); it is called right before the script starts. A version is tried
/// once; a refusal is left in `update-status.json` for the server.
pub fn apply(staged: &Staged, root: &Path, settings: &Settings, authorize_stop: &dyn Fn() -> io::Result<()>) -> Result<bool, UpdateError> {
    apply_with(staged, root, settings, authorize_stop, &authenticode::signer_thumbprint, &launch)
}

type Publisher<'a> = &'a dyn Fn(&Path) -> Result<String, String>;
type Launcher<'a> = &'a dyn Fn(&Path, &[OsString]) -> io::Result<()>;

fn apply_with(
    staged: &Staged,
    root: &Path,
    settings: &Settings,
    authorize_stop: &dyn Fn() -> io::Result<()>,
    publisher: Publisher,
    launch: Launcher,
) -> Result<bool, UpdateError> {
    if !settings.automatic || !settings.installer.is_file() {
        return Ok(false);
    }
    // One version at a time: while a new version is on probation the next one waits.
    if pending_update(root).is_some() {
        return Ok(false);
    }
    let Some(folder) = staged.package.parent() else { return Ok(false) };
    let attempted = folder.join("install-attempted");
    if attempted.exists() {
        return Ok(false);
    }
    fs::write(&attempted, clock::now_iso())?;
    let refused = |status: &str, message: &'static str| {
        if let Err(error) = write_status(root, &staged.version, status, message) {
            log::warn!("The status of the update was not kept: {}", error.kind());
        }
        UpdateError::Rejected(message)
    };
    if Kind::of_file(&staged.package)? == Kind::Unknown {
        return Err(refused("unsupported", "The package is neither a program nor a cabinet"));
    }
    let Some(pinned) = settings.signer_thumbprint.as_deref() else {
        return Err(refused("failed", "Publisher is not pinned for this service"));
    };
    match publisher(&staged.package) {
        Ok(signer) if authenticode::same_thumbprint(&signer, pinned) => {}
        Ok(_) => return Err(refused("failed", "The package is signed by another publisher")),
        Err(code) => {
            log::warn!("The signature of the update {} was not accepted: {code}", staged.version);
            return Err(refused("failed", "A valid trusted Authenticode signature is required"));
        }
    }
    if let Err(error) = authorize_stop() {
        log::warn!("The stop of the services for the update was not authorised: {}", error.kind());
        return Err(refused("failed", "The stop of the services was not authorised"));
    }
    let arguments: [OsString; 6] = [
        "-StagedPackage".into(),
        staged.package.clone().into_os_string(),
        "-ExpectedSha256".into(),
        staged.sha256.clone().into(),
        "-ExpectedVersion".into(),
        staged.version.clone().into(),
    ];
    launch(&settings.installer, &arguments).map_err(|error| {
        log::warn!("The installer of the update could not be started: {}", error.kind());
        refused("failed", "The installer could not be started")
    })?;
    Ok(true)
}

/// Starts the helper script detached from the agent: it outlives the service it is about to stop.
fn launch(installer: &Path, arguments: &[OsString]) -> io::Result<()> {
    let mut command = std::process::Command::new(powershell()?);
    command
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(installer)
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command.spawn().map(drop)
}

/// Windows PowerShell of the system folder itself — never whatever a search path offers a service.
#[cfg(windows)]
fn powershell() -> io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buffer = [0u16; 260];
    // SAFETY: the buffer is valid for its length.
    let length = unsafe { GetSystemDirectoryW(Some(&mut buffer)) } as usize;
    if length == 0 || length >= buffer.len() {
        return Err(io::Error::other("the system folder is unknown"));
    }
    Ok(PathBuf::from(OsString::from_wide(&buffer[..length])).join("WindowsPowerShell").join("v1.0").join("powershell.exe"))
}

#[cfg(not(windows))]
fn powershell() -> io::Result<PathBuf> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "updates are installed on Windows only"))
}

/// A new version on probation: the script has kept the old files and waits for the first exchange of the new
/// version with the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingUpdate {
    /// The version the script installs; empty when the marker cannot be read.
    pub version: String,
    /// The new files are all in place. A marker that does not say so (the computer lost power while the files
    /// were exchanged, or the marker cannot be read) is never confirmed: such an update is taken back.
    pub ready: bool,
    /// When the script put the new files and started the new version.
    pub started_at: Option<OffsetDateTime>,
}

/// A JSON file as the script or the agent wrote it; Windows PowerShell likes to put a byte-order mark first.
fn read_json(file: &Path) -> io::Result<Option<Value>> {
    let bytes = match fs::read(file) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let text = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    serde_json::from_slice(text).map(Some).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// The update on probation, if any. While there is one the services must let themselves be stopped by the
/// script (it may have to take the update back), and no other update is installed.
pub fn pending_update(root: &Path) -> Option<PendingUpdate> {
    match read_json(&pending_path(root)) {
        Ok(None) => None,
        Ok(Some(marker)) => Some(PendingUpdate {
            version: json::text(&marker, "version").to_string(),
            ready: json::flag(&marker, "ready"),
            started_at: clock::parse(json::text(&marker, "at")),
        }),
        Err(_) => Some(PendingUpdate { version: String::new(), ready: false, started_at: None }),
    }
}

/// Ends the probation: called after a successful exchange with the server. When the version on probation is the
/// one running, the marker goes, `installed` is left for the server and the version is returned. A marker for
/// another version, or one whose files are not all in place, stays: what runs is not what the update promised,
/// and it is taken back.
pub fn confirm_update(root: &Path) -> io::Result<Option<String>> {
    confirm_as(root, dlp_core::AGENT_VERSION)
}

fn confirm_as(root: &Path, running: &str) -> io::Result<Option<String>> {
    let Some(pending) = pending_update(root) else { return Ok(None) };
    if !pending.ready || pending.version != running {
        log::warn!("The update on probation ({:?}, files in place: {}) is not this agent ({running}): it is not confirmed", pending.version, pending.ready);
        return Ok(None);
    }
    // The marker first: from this moment nobody takes the update back.
    fsx::remove(&pending_path(root))?;
    write_status(root, running, "installed", "The new version started and exchanged with the server")?;
    // The package did its work; the small files beside it still say that this version was tried.
    for kind in Kind::ALL {
        let _ = fsx::remove(&root.join("updates").join(running).join(kind.file_name()));
    }
    Ok(Some(pending.version))
}

/// Whether the watchdog must take an update back in place of the script: the marker is still there
/// [`PROBATION`] and [`WATCHDOG_GRACE`] after the new version was started — or after the watchdog itself began
/// to watch (`watching_since`), whichever is later: after a restart of the computer the new version gets its
/// full time again, and a clock that was moved does not cut it short.
pub fn rollback_due(pending: &PendingUpdate, now: OffsetDateTime, watching_since: OffsetDateTime) -> bool {
    let since = pending.started_at.filter(|started| *started <= now).map_or(watching_since, |started| started.max(watching_since));
    now - since >= PROBATION + WATCHDOG_GRACE
}

/// Starts the way back to the previous version through the helper script (it stops the services, puts
/// `previous\` back, starts them and leaves `rolled_back` with `reason` for the server). For the watchdog, when
/// [`rollback_due`] says so. The script does nothing when another instance of it is still at work.
pub fn roll_back(settings: &Settings, reason: &str, authorize_stop: &dyn Fn() -> io::Result<()>) -> io::Result<()> {
    roll_back_with(settings, reason, authorize_stop, &launch)
}

fn roll_back_with(settings: &Settings, reason: &str, authorize_stop: &dyn Fn() -> io::Result<()>, launch: Launcher) -> io::Result<()> {
    if !settings.installer.is_file() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "the helper script of updates is not installed"));
    }
    authorize_stop()?;
    launch(&settings.installer, &["-Rollback".into(), "-Reason".into(), reason.into()])
}

/// What the watchdog remembers of a probation between its looks.
pub struct ProbationWatch {
    since: OffsetDateTime,
    started: Option<OffsetDateTime>,
}

impl ProbationWatch {
    /// `now`: when the watchdog began to watch.
    pub fn new(now: OffsetDateTime) -> ProbationWatch {
        ProbationWatch { since: now, started: None }
    }

    /// One look at the marker; true when the way back is to be started now ([`rollback_due`]). The script is given
    /// [`WATCHDOG_GRACE`] to do its work before it is started once more.
    pub fn due(&mut self, root: &Path, now: OffsetDateTime) -> bool {
        let Some(pending) = pending_update(root) else {
            self.started = None;
            return false;
        };
        if !rollback_due(&pending, now, self.since) || self.started.is_some_and(|started| now >= started && now - started < WATCHDOG_GRACE) {
            return false;
        }
        self.started = Some(now);
        true
    }
}

/// The part of the watchdog that guards an update on probation: run it in a thread of the watchdog process, with
/// the same authorisation `apply` gets. It returns when `stop` is raised. Twice a minute it looks at the marker
/// and, when the script that installed the update is plainly gone and the new version has still not confirmed
/// itself, starts the way back.
pub fn watch_probation(root: &Path, settings: &Settings, stop: &dlp_core::stop::StopToken, authorize_stop: &dyn Fn() -> io::Result<()>) {
    let mut watch = ProbationWatch::new(clock::now());
    loop {
        if watch.due(root, clock::now()) {
            log::warn!("The update on probation was not confirmed and nobody waits on it any more: the previous version is put back");
            let reason = "The new version did not confirm an exchange with the server; the watchdog started the way back";
            if let Err(error) = roll_back(settings, reason, authorize_stop) {
                log::warn!("The way back could not be started: {}", error.kind());
            }
        }
        if stop.wait(std::time::Duration::from_secs(30)) {
            break;
        }
    }
}

/// Tells the server what became of an update (`update-status.json`, left by the script or by the agent) and
/// removes the file once the server has it. Call after a successful heartbeat. True when something was told.
pub fn report_status(client: &Client, root: &Path) -> Result<bool, HttpError> {
    let file = status_path(root);
    let report = match read_json(&file) {
        Ok(None) => return Ok(false),
        Ok(Some(report)) => report,
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            // A file that is not JSON will not get better: it must not be tried at every heartbeat forever.
            log::warn!("The status of the update is not JSON; it is dropped");
            let _ = fsx::remove(&file);
            return Ok(false);
        }
        // Busy for a moment: the next heartbeat tries again.
        Err(_) => return Ok(false),
    };
    let mut reply = client.post_json("api/v1/agents/update-status", &report)?;
    if matches!(reply.status, 400 | 422) && json::text(&report, "status") == "rolled_back" {
        // A server from before automatic rollback does not know the word; it still learns that the update failed.
        let message: String = format!("Rolled back: {}", json::text(&report, "message")).chars().take(1000).collect();
        let older = json!({ "version": json::text(&report, "version"), "status": "failed", "message": message });
        reply = client.post_json("api/v1/agents/update-status", &older)?;
    }
    if reply.ok() {
        let _ = fsx::remove(&file);
        return Ok(true);
    }
    if matches!(reply.status, 400 | 422) {
        log::warn!("The server refuses the status of the update ({}); it is dropped", reply.status);
        let _ = fsx::remove(&file);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{pem, sha256_hex, Answer, Request, TempFolder, TestServer};
    use dlp_core::http::NoIdentity;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    use std::cell::RefCell;
    use std::sync::{Arc, Mutex};
    use std::time::Duration as StdDuration;

    /// The release key of a check: the private half signs manifests, the public half is the file the agent pins.
    struct ReleaseKey {
        pair: EcdsaKeyPair,
        random: SystemRandom,
        public_file: PathBuf,
    }

    impl ReleaseKey {
        fn new(folder: &Path, name: &str) -> ReleaseKey {
            let random = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).unwrap();
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &random).unwrap();
            let public_file = folder.join(name);
            fs::write(&public_file, pem("PUBLIC KEY", &der::p256_spki(pair.public_key().as_ref()))).unwrap();
            ReleaseKey { pair, random, public_file }
        }

        /// The signature as `deployment/sign-release.py` writes it: ECDSA over SHA-256, ASN.1, base64.
        fn sign(&self, manifest: &str) -> String {
            STANDARD.encode(self.pair.sign(&self.random, manifest.as_bytes()).unwrap())
        }
    }

    /// The manifest of a release in its canonical form: keys sorted, no spaces.
    fn manifest_of(version: &str, package: &[u8]) -> String {
        format!(r#"{{"platform":"win-x64","sha256":"{}","size":{},"version":"{version}"}}"#, sha256_hex(package), package.len())
    }

    /// What the server of a check offers and what it saw.
    struct Release {
        manifest: String,
        signature: String,
        package: Vec<u8>,
        route: String,
        /// How the server answers a status report.
        status_reply: u16,
        requests: Vec<(String, Value)>,
    }

    impl Release {
        fn new(key: &ReleaseKey, version: &str, package: &[u8]) -> Arc<Mutex<Release>> {
            let manifest = manifest_of(version, package);
            let signature = key.sign(&manifest);
            Arc::new(Mutex::new(Release {
                manifest,
                signature,
                package: package.to_vec(),
                route: "api/v1/agents/update/release-1/package".into(),
                status_reply: 200,
                requests: Vec::new(),
            }))
        }
    }

    fn count(release: &Arc<Mutex<Release>>, request: &str) -> usize {
        release.lock().unwrap().requests.iter().filter(|(seen, _)| seen == request).count()
    }

    fn statuses(release: &Arc<Mutex<Release>>) -> Vec<Value> {
        release.lock().unwrap().requests.iter().filter(|(seen, _)| seen == "POST /api/v1/agents/update-status").map(|(_, body)| body.clone()).collect()
    }

    /// A server that offers one release the way the DLP server does (`agentUpdate`, `agentPackage`, `updateStatus`).
    fn release_server(release: Arc<Mutex<Release>>) -> TestServer {
        TestServer::plain(move |request: &Request| {
            let mut release = release.lock().unwrap();
            let body = if request.body.is_empty() { Value::Null } else { request.json() };
            release.requests.push((format!("{} {}", request.method, request.path), body.clone()));
            match request.path.as_str() {
                "/api/v1/agents/update" => Answer::json(
                    200,
                    json!({ "update": { "id": "release-1", "manifest_json": release.manifest, "signature": release.signature, "package_url": release.route } }),
                ),
                "/api/v1/agents/update/release-1/package" => Answer::bytes(&release.package),
                "/api/v1/agents/update-status" if release.status_reply == 200 => Answer::json(200, json!({ "ok": true })),
                // An older server knows the statuses of release 0.8.0 only.
                "/api/v1/agents/update-status" if json::text(&body, "status") == "rolled_back" => Answer::json(release.status_reply, json!({ "detail": "status" })),
                "/api/v1/agents/update-status" => Answer::json(200, json!({ "ok": true })),
                _ => Answer::json(404, json!({ "detail": "Not Found" })),
            }
        })
    }

    fn client_of(server: &TestServer) -> Client {
        Client::new(&server.url, StdDuration::from_secs(20), Arc::new(NoIdentity)).unwrap()
    }

    fn settings_of(key: &ReleaseKey, folder: &Path) -> Settings {
        let installer = folder.join("apply-update.ps1");
        fs::write(&installer, "# the helper script of a check; it is never run").unwrap();
        Settings { public_key_file: Some(key.public_file.clone()), signer_thumbprint: Some("87FBD690969080F40B15B911F2D6F8B61C24975B".into()), automatic: true, installer }
    }

    /// The names of what lies in the staging folder of a version, sorted.
    fn staged_files(root: &Path, version: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(root.join("updates").join(version))
            .map(|entries| entries.filter_map(|entry| entry.ok()).map(|entry| entry.file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_default();
        names.sort();
        names
    }

    const PROGRAM: &[u8] = b"MZ: the program of a check, not an executable";

    #[test]
    fn a_signed_update_is_verified_staged_and_told_to_the_server_once() {
        let folder = TempFolder::new("update");
        let root = folder.path();
        let key = ReleaseKey::new(root, "release-public.pem");
        let release = Release::new(&key, "9.9.9", PROGRAM);
        let server = release_server(release.clone());
        let client = client_of(&server);
        let settings = settings_of(&key, root);

        let staged = check(&client, root, &settings).unwrap().unwrap();
        assert_eq!(staged, Staged { version: "9.9.9".into(), sha256: sha256_hex(PROGRAM), package: root.join("updates").join("9.9.9").join("dlp-agent.exe") });
        assert_eq!(fs::read(&staged.package).unwrap(), PROGRAM);
        assert_eq!(staged_files(root, "9.9.9"), ["dlp-agent.exe", "manifest.json", "signature.base64", "verified-reported"]);
        assert_eq!(fs::read_to_string(root.join("updates/9.9.9/manifest.json")).unwrap(), release.lock().unwrap().manifest);
        assert_eq!(fs::read_to_string(root.join("updates/9.9.9/signature.base64")).unwrap(), release.lock().unwrap().signature);
        assert_eq!(
            statuses(&release),
            [json!({ "version": "9.9.9", "status": "verified", "message": "Pinned ECDSA signature and SHA256 verified; staged" })]
        );

        // The next exchange finds the package in place: it is neither fetched nor reported again.
        assert_eq!(check(&client, root, &settings).unwrap(), Some(staged.clone()));
        assert_eq!(count(&release, "GET /api/v1/agents/update"), 2);
        assert_eq!(count(&release, "GET /api/v1/agents/update/release-1/package"), 1);
        assert_eq!(statuses(&release).len(), 1);

        // A staged package that was changed on disk is not trusted: it is fetched anew.
        fs::write(&staged.package, b"MZ: changed after it was staged").unwrap();
        assert_eq!(check(&client, root, &settings).unwrap(), Some(staged.clone()));
        assert_eq!(count(&release, "GET /api/v1/agents/update/release-1/package"), 2);
        assert_eq!(fs::read(&staged.package).unwrap(), PROGRAM);
    }

    #[test]
    fn a_cabinet_and_a_package_of_no_known_kind_are_staged_under_their_own_names() {
        let folder = TempFolder::new("kinds");
        let root = folder.path();
        let key = ReleaseKey::new(root, "release-public.pem");
        let settings = settings_of(&key, root);
        for (version, package, name) in [("9.9.1", &b"MSCF\0\0\0\0 a cabinet of a check"[..], "update.cab"), ("9.9.2", &b"synthetic non-executable fixture"[..], "update.bin")] {
            let server = release_server(Release::new(&key, version, package));
            let staged = check(&client_of(&server), root, &settings).unwrap().unwrap();
            assert_eq!(staged.package, root.join("updates").join(version).join(name));
            assert_eq!(fs::read(&staged.package).unwrap(), package);
        }
    }

    #[test]
    fn a_signature_that_was_changed_or_made_by_another_key_is_rejected_before_anything_is_fetched() {
        let folder = TempFolder::new("tampered");
        let root = folder.path();
        let key = ReleaseKey::new(root, "release-public.pem");
        let settings = settings_of(&key, root);
        let rejected = |release: &Arc<Mutex<Release>>| {
            let server = release_server(release.clone());
            let error = check(&client_of(&server), root, &settings).unwrap_err();
            assert!(matches!(error.cause(), UpdateError::Rejected("Update manifest signature rejected")), "{error}");
            assert_eq!((error.reason(), error.offered()), ("CryptographicException", Some("9.9.9")));
            assert_eq!(count(release, "GET /api/v1/agents/update/release-1/package"), 0);
            assert!(statuses(release).is_empty());
            assert!(!root.join("updates").exists());
        };

        // The last byte of the signature flipped, as the self-test of the C# agent did.
        let release = Release::new(&key, "9.9.9", PROGRAM);
        let mut signature = STANDARD.decode(&release.lock().unwrap().signature).unwrap();
        *signature.last_mut().unwrap() ^= 1;
        release.lock().unwrap().signature = STANDARD.encode(signature);
        rejected(&release);

        // The manifest changed after it was signed: another package under the same signature.
        let release = Release::new(&key, "9.9.9", PROGRAM);
        release.lock().unwrap().manifest = manifest_of("9.9.9", b"MZ: another program");
        rejected(&release);

        // A manifest signed properly, by a key that is not the pinned one.
        let other = ReleaseKey::new(root, "other-public.pem");
        rejected(&Release::new(&other, "9.9.9", PROGRAM));

        // A signature that is not base64 at all.
        let release = Release::new(&key, "9.9.9", PROGRAM);
        release.lock().unwrap().signature = "not base64".into();
        rejected(&release);
    }

    #[test]
    fn a_pinned_key_that_is_missing_or_not_a_p256_key_stops_the_update() {
        let folder = TempFolder::new("pinned");
        let root = folder.path();
        let key = ReleaseKey::new(root, "release-public.pem");
        let server = release_server(Release::new(&key, "9.9.9", PROGRAM));
        let mut settings = settings_of(&key, root);

        settings.public_key_file = Some(root.join("missing.pem"));
        let error = check(&client_of(&server), root, &settings).unwrap_err();
        assert!(matches!(error.cause(), UpdateError::Io(_)), "{error}");
        assert_eq!(error.reason(), "IOException");

        fs::write(root.join("text.pem"), "not a key").unwrap();
        settings.public_key_file = Some(root.join("text.pem"));
        assert!(matches!(check(&client_of(&server), root, &settings).unwrap_err().cause(), UpdateError::Rejected("The pinned release key is not a public key in PEM")));

        // A public key of another kind (here: 91 bytes that are not a P-256 key).
        fs::write(root.join("other.pem"), pem("PUBLIC KEY", &[0x30; 91])).unwrap();
        settings.public_key_file = Some(root.join("other.pem"));
        assert!(matches!(check(&client_of(&server), root, &settings).unwrap_err().cause(), UpdateError::Rejected("The pinned release key is not an ECDSA P-256 key")));
        assert!(!root.join("updates").exists());
    }

    #[test]
    fn without_a_pinned_key_the_agent_does_not_ask_and_no_offer_is_no_update() {
        let folder = TempFolder::new("no-key");
        let root = folder.path();
        let key = ReleaseKey::new(root, "release-public.pem");
        let release = Release::new(&key, "9.9.9", PROGRAM);
        let server = release_server(release.clone());
        let mut settings = settings_of(&key, root);
        settings.public_key_file = None;
        assert_eq!(check(&client_of(&server), root, &settings).unwrap(), None);
        assert!(release.lock().unwrap().requests.is_empty());

        let nothing = TestServer::plain(|_request: &Request| Answer::json(200, json!({ "update": null })));
        assert_eq!(check(&client_of(&nothing), root, &settings_of(&key, root)).unwrap(), None);

        // A refusal and an answer that is no offer are told apart from «nothing offered».
        let refusing = TestServer::plain(|_request: &Request| Answer::json(401, json!({ "detail": "Требуется сертификат агента" })));
        let error = check(&client_of(&refusing), root, &settings_of(&key, root)).unwrap_err();
        assert!(matches!(error, UpdateError::Http(_)), "{error}");
        assert_eq!(error.reason(), "HttpRequestException");
        let odd = TestServer::plain(|_request: &Request| Answer::json(200, json!({ "ok": true })));
        let error = check(&client_of(&odd), root, &settings_of(&key, root)).unwrap_err();
        assert!(matches!(error, UpdateError::Answer(_)), "{error}");
        assert_eq!(error.reason(), "JsonException");
    }

    #[test]
    fn a_package_that_is_not_the_one_signed_is_rejected_and_not_kept() {
        let folder = TempFolder::new("mismatch");
        let root = folder.path();
        let key = ReleaseKey::new(root, "release-public.pem");
        let settings = settings_of(&key, root);
        let fetch = |sent: &[u8]| {
            let release = Release::new(&key, "9.9.9", PROGRAM);
            release.lock().unwrap().package = sent.to_vec();
            let server = release_server(release.clone());
            let error = check(&client_of(&server), root, &settings).unwrap_err();
            // Nothing of the package stays, and the server is not told that it was verified.
            assert!(staged_files(root, "9.9.9").is_empty(), "{:?}", staged_files(root, "9.9.9"));
            assert!(statuses(&release).is_empty());
            error
        };
        // The same size, another content.
        let mut other = PROGRAM.to_vec();
        other[10] ^= 0x20;
        assert!(matches!(fetch(&other).cause(), UpdateError::Rejected("Update hash rejected")));
        // Shorter than the manifest says.
        assert!(matches!(fetch(&PROGRAM[..PROGRAM.len() - 1]).cause(), UpdateError::Rejected("Incomplete update")));
        // Longer than the manifest says: the download stops at the size that was signed.
        let mut longer = PROGRAM.to_vec();
        longer.extend_from_slice(b" and more");
        assert!(matches!(fetch(&longer).cause(), UpdateError::Http(HttpError::Body(_))));
        // The server has no such package.
        let release = Release::new(&key, "9.9.9", PROGRAM);
        release.lock().unwrap().route = "api/v1/agents/update/release-2/package".into();
        let server = release_server(release);
        assert!(matches!(check(&client_of(&server), root, &settings).unwrap_err().cause(), UpdateError::Http(_)));
        assert!(staged_files(root, "9.9.9").is_empty());
    }

    /// The server offers the same release at every exchange (each minute) and the server may be away for weeks:
    /// neither must fill the queue of the agent with failures of the update.
    #[test]
    fn a_rejected_offer_is_told_once_per_version_and_reason_and_no_answer_is_never_told() {
        let folder = TempFolder::new("told-update");
        let root = folder.path();
        let key = ReleaseKey::new(root, "release-public.pem");
        let other = ReleaseKey::new(root, "other-public.pem");
        let settings = settings_of(&key, root);
        // A release signed by a key that is not the pinned one, offered at every exchange.
        let release = Release::new(&other, "9.9.9", PROGRAM);
        let server = release_server(release.clone());
        let client = client_of(&server);
        let error = check(&client, root, &settings).unwrap_err();
        assert_eq!((error.offered(), error.unreachable()), (Some("9.9.9"), false));
        assert!(error.worth_telling(root));
        for _ in 0..50 {
            assert!(!check(&client, root, &settings).unwrap_err().worth_telling(root));
        }
        // The next release, rejected for the same reason, is told; and so is another reason for it.
        {
            let mut release = release.lock().unwrap();
            release.manifest = manifest_of("9.9.10", PROGRAM);
            release.signature = other.sign(&release.manifest);
        }
        assert!(check(&client, root, &settings).unwrap_err().worth_telling(root));
        assert!(!check(&client, root, &settings).unwrap_err().worth_telling(root));
        {
            let mut release = release.lock().unwrap();
            release.signature = key.sign(&release.manifest);
            release.package[10] ^= 0x20;
        }
        let error = check(&client, root, &settings).unwrap_err();
        assert!(matches!(error.cause(), UpdateError::Rejected("Update hash rejected")), "{error}");
        assert!(error.worth_telling(root));
        assert!(!check(&client, root, &settings).unwrap_err().worth_telling(root));

        // No server at all: nothing to tell, however long it lasts.
        let nobody = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let away = Client::new(&format!("http://{nobody}"), StdDuration::from_secs(5), Arc::new(NoIdentity)).unwrap();
        for _ in 0..3 {
            let error = check(&away, root, &settings).unwrap_err();
            assert!(error.unreachable() && !error.worth_telling(root), "{error}");
        }
        // A server that refuses the question (it knows why) or gives no offer: nothing to tell either.
        let refusing = TestServer::plain(|_request: &Request| Answer::json(401, json!({ "detail": "Регистрация агента отозвана", "agent": "unknown" })));
        assert!(!check(&client_of(&refusing), root, &settings).unwrap_err().worth_telling(root));
    }

    #[test]
    fn a_manifest_for_another_platform_or_with_a_bad_version_size_or_route_is_rejected() {
        let folder = TempFolder::new("manifest");
        let root = folder.path();
        let key = ReleaseKey::new(root, "release-public.pem");
        let settings = settings_of(&key, root);
        let digest = sha256_hex(PROGRAM);
        let offered = |manifest: String, route: &str| {
            let release = Release::new(&key, "9.9.9", PROGRAM);
            {
                let mut release = release.lock().unwrap();
                release.signature = key.sign(&manifest);
                release.manifest = manifest;
                release.route = route.into();
            }
            let server = release_server(release.clone());
            let outcome = check(&client_of(&server), root, &settings);
            assert_eq!(count(&release, "GET /api/v1/agents/update/release-1/package"), 0);
            match outcome.unwrap_err() {
                UpdateError::Offer(_, error) => *error,
                other => panic!("a failure that is not about the offer: {other}"),
            }
        };
        let good_route = "api/v1/agents/update/release-1/package";
        let with = |platform: &str, size: &str, version: &str| format!(r#"{{"platform":"{platform}","sha256":"{digest}","size":{size},"version":"{version}"}}"#);
        let size = PROGRAM.len().to_string();

        assert!(matches!(offered(with("linux-x64", &size, "9.9.9"), good_route), UpdateError::Rejected("Wrong platform")));
        for version in ["9.9", "9.9.9.9", "9.9.x", "v9.9.9", "9..9", "../9.9.9", "9.9.9\n", ""] {
            assert!(matches!(offered(with("win-x64", &size, version.escape_default().to_string().as_str()), good_route), UpdateError::Rejected("Invalid version")), "{version:?}");
        }
        for size in ["0", "-5", "100663297", "\"45\""] {
            assert!(matches!(offered(with("win-x64", size, "9.9.9"), good_route), UpdateError::Rejected("Update size rejected")), "{size}");
        }
        for route in ["https://elsewhere.example/package", "api/v1/agents/update/../../users", "/api/v1/agents/update/release-1/package", "api/v1/agents/update/c:/package"] {
            assert!(matches!(offered(with("win-x64", &size, "9.9.9"), route), UpdateError::Rejected("Invalid package route")), "{route}");
        }
        assert!(matches!(offered("[1, 2]".into(), good_route), UpdateError::Rejected("Invalid version")));
        assert!(matches!(offered("not json".into(), good_route), UpdateError::Answer(_)));
        assert!(!root.join("updates").exists());
    }

    #[test]
    fn the_running_version_is_not_staged_again_and_an_older_one_needs_the_signed_permission() {
        let folder = TempFolder::new("downgrade");
        let root = folder.path();
        let key = ReleaseKey::new(root, "release-public.pem");
        let settings = settings_of(&key, root);
        let offered = |version: &str, allow_downgrade: bool, running: &str| {
            let manifest = format!(
                r#"{{"allow_downgrade":{allow_downgrade},"platform":"win-x64","sha256":"{}","size":{},"version":"{version}"}}"#,
                sha256_hex(PROGRAM),
                PROGRAM.len()
            );
            let release = Release::new(&key, version, PROGRAM);
            release.lock().unwrap().signature = key.sign(&manifest);
            release.lock().unwrap().manifest = manifest;
            let server = release_server(release);
            check_as(&client_of(&server), root, &settings, running)
        };
        // Right after an update the server still offers the version that now runs: nothing to do, no failure.
        assert_eq!(offered("0.9.1", false, "0.9.1").unwrap(), None);
        assert!(!root.join("updates").exists());
        // An older release without the permission to go back: a replayed release is not installed.
        assert!(matches!(offered("0.9.0", false, "0.9.1").unwrap_err().cause(), UpdateError::Rejected("Update is older than this agent")));
        assert!(matches!(offered("0.8.12", false, "0.9.1").unwrap_err().cause(), UpdateError::Rejected("Update is older than this agent")));
        assert!(!root.join("updates").exists());
        // With the permission inside the signed manifest it is staged; a newer one always is.
        assert_eq!(offered("0.9.0", true, "0.9.1").unwrap().unwrap().version, "0.9.0");
        assert_eq!(offered("0.10.0", false, "0.9.1").unwrap().unwrap().version, "0.10.0");
    }

    /// What `apply` did with the pieces it was given.
    #[derive(Default)]
    struct Handover {
        steps: RefCell<Vec<String>>,
        arguments: RefCell<Vec<OsString>>,
    }

    impl Handover {
        /// Runs `apply` with a publisher check that answers `publisher` and a launcher that only takes notes.
        fn apply(&self, staged: &Staged, root: &Path, settings: &Settings, publisher: Result<&str, &str>, stop_allowed: bool) -> Result<bool, UpdateError> {
            let authorize = || {
                self.steps.borrow_mut().push("authorize".into());
                if stop_allowed {
                    Ok(())
                } else {
                    Err(io::Error::new(io::ErrorKind::PermissionDenied, "not now"))
                }
            };
            let signer = |file: &Path| {
                self.steps.borrow_mut().push(format!("publisher of {}", file.file_name().unwrap().to_string_lossy()));
                publisher.map(str::to_string).map_err(str::to_string)
            };
            let launch = |installer: &Path, arguments: &[OsString]| {
                self.steps.borrow_mut().push(format!("launch {}", installer.file_name().unwrap().to_string_lossy()));
                *self.arguments.borrow_mut() = arguments.to_vec();
                Ok(())
            };
            apply_with(staged, root, settings, &authorize, &signer, &launch)
        }

        fn steps(&self) -> Vec<String> {
            self.steps.borrow().clone()
        }
    }

    /// A package in the staging folder, as `check` leaves it.
    fn stage(root: &Path, version: &str, name: &str, content: &[u8]) -> Staged {
        let folder = root.join("updates").join(version);
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join(name), content).unwrap();
        Staged { version: version.into(), sha256: sha256_hex(content), package: folder.join(name) }
    }

    fn status_file(root: &Path) -> Value {
        read_json(&status_path(root)).unwrap().unwrap_or(Value::Null)
    }

    const PINNED: &str = "87FBD690969080F40B15B911F2D6F8B61C24975B";

    #[test]
    fn a_staged_update_is_handed_to_the_script_once_after_the_publisher_and_the_stop_are_cleared() {
        let folder = TempFolder::new("apply");
        let root = folder.path();
        let key = ReleaseKey::new(root, "release-public.pem");
        let settings = settings_of(&key, root);
        let staged = stage(root, "9.9.9", "dlp-agent.exe", PROGRAM);
        let handover = Handover::default();

        // The thumbprint as the certificate dialog shows it names the same publisher.
        assert!(handover.apply(&staged, root, &settings, Ok("87 fb d6 90 96 90 80 f4 0b 15 b9 11 f2 d6 f8 b6 1c 24 97 5b"), true).unwrap());
        // The stop is authorised right before the script starts, and only after the publisher was checked.
        assert_eq!(handover.steps(), ["publisher of dlp-agent.exe", "authorize", "launch apply-update.ps1"]);
        let expected: Vec<OsString> =
            vec!["-StagedPackage".into(), staged.package.clone().into(), "-ExpectedSha256".into(), sha256_hex(PROGRAM).into(), "-ExpectedVersion".into(), "9.9.9".into()];
        assert_eq!(*handover.arguments.borrow(), expected);
        assert!(root.join("updates/9.9.9/install-attempted").exists());
        assert_eq!(status_file(root), Value::Null);

        // A version is tried once: the next exchange does not start the script again.
        assert!(!handover.apply(&staged, root, &settings, Ok(PINNED), true).unwrap());
        assert_eq!(handover.steps().len(), 3);
    }

    #[test]
    fn nothing_is_installed_when_automatic_updates_are_off_or_the_script_is_not_there() {
        let folder = TempFolder::new("apply-off");
        let root = folder.path();
        let key = ReleaseKey::new(root, "release-public.pem");
        let staged = stage(root, "9.9.9", "dlp-agent.exe", PROGRAM);
        let handover = Handover::default();

        let mut settings = settings_of(&key, root);
        settings.automatic = false;
        assert!(!handover.apply(&staged, root, &settings, Ok(PINNED), true).unwrap());

        let mut settings = settings_of(&key, root);
        settings.installer = root.join("no-such-script.ps1");
        assert!(!handover.apply(&staged, root, &settings, Ok(PINNED), true).unwrap());

        // Staged only: nothing was checked, nothing authorised, and the version may still be installed later.
        assert!(handover.steps().is_empty());
        assert!(!root.join("updates/9.9.9/install-attempted").exists());
        assert_eq!(status_file(root), Value::Null);
    }

    /// An update that must not be installed, and what the server is told about it.
    struct Refusal {
        what: &'static str,
        publisher: Result<&'static str, &'static str>,
        pinned: Option<&'static str>,
        stop_allowed: bool,
        package: &'static [u8],
        status: &'static str,
        message: &'static str,
    }

    #[test]
    fn an_update_that_may_not_be_installed_is_refused_with_a_status_for_the_server() {
        let key_folder = TempFolder::new("apply-key");
        let key = ReleaseKey::new(key_folder.path(), "release-public.pem");
        let installable = Refusal { what: "", publisher: Ok(PINNED), pinned: Some(PINNED), stop_allowed: true, package: PROGRAM, status: "failed", message: "" };
        let cases = [
            Refusal { what: "no publisher pinned", pinned: None, message: "Publisher is not pinned for this service", ..installable },
            Refusal { what: "no valid signature", publisher: Err("WinVerifyTrust 0x800B0100"), message: "A valid trusted Authenticode signature is required", ..installable },
            Refusal {
                what: "another publisher",
                publisher: Ok("0000000000000000000000000000000000000000"),
                message: "The package is signed by another publisher",
                ..installable
            },
            Refusal { what: "the stop is not authorised", stop_allowed: false, message: "The stop of the services was not authorised", ..installable },
            Refusal {
                what: "not a package",
                package: b"synthetic non-executable fixture",
                status: "unsupported",
                message: "The package is neither a program nor a cabinet",
                ..installable
            },
        ];
        for case in cases {
            let what = case.what;
            let folder = TempFolder::new("apply-refused");
            let root = folder.path();
            let mut settings = settings_of(&key, root);
            settings.signer_thumbprint = case.pinned.map(str::to_string);
            let staged = stage(root, "9.9.9", if case.package == PROGRAM { "dlp-agent.exe" } else { "update.bin" }, case.package);
            let handover = Handover::default();
            let error = handover.apply(&staged, root, &settings, case.publisher, case.stop_allowed).unwrap_err();
            assert!(matches!(error, UpdateError::Rejected(text) if text == case.message), "{what}: {error}");
            assert!(!handover.steps().iter().any(|step| step.starts_with("launch")), "{what}");
            let report = status_file(root);
            assert_eq!((json::text(&report, "version"), json::text(&report, "status"), json::text(&report, "message")), ("9.9.9", case.status, case.message), "{what}");
            assert!(clock::parse(json::text(&report, "at")).is_some(), "{what}");
            // Refused once, not at every exchange.
            assert!(!handover.apply(&staged, root, &settings, case.publisher, case.stop_allowed).unwrap(), "{what}");
        }
    }

    #[test]
    fn while_a_new_version_is_on_probation_the_next_update_waits() {
        let folder = TempFolder::new("apply-pending");
        let root = folder.path();
        let key = ReleaseKey::new(root, "release-public.pem");
        let settings = settings_of(&key, root);
        let staged = stage(root, "9.9.10", "dlp-agent.exe", PROGRAM);
        let handover = Handover::default();
        fs::write(pending_path(root), r#"{"version":"9.9.9","ready":true,"at":"2026-11-17T09:30:00.0000000Z"}"#).unwrap();
        assert!(!handover.apply(&staged, root, &settings, Ok(PINNED), true).unwrap());
        assert!(handover.steps().is_empty());
        assert!(!root.join("updates/9.9.10/install-attempted").exists());
        // Once the probation is over the update is installed.
        fs::remove_file(pending_path(root)).unwrap();
        assert!(handover.apply(&staged, root, &settings, Ok(PINNED), true).unwrap());
    }

    #[test]
    fn the_new_version_confirms_its_update_and_leaves_installed_for_the_server() {
        let folder = TempFolder::new("confirm");
        let root = folder.path();
        assert_eq!(pending_update(root), None);
        assert_eq!(confirm_as(root, "9.9.9").unwrap(), None);
        assert_eq!(status_file(root), Value::Null);

        // The marker as the script writes it, and the package the update came from.
        let staged = stage(root, "9.9.9", "update.cab", b"MSCF a cabinet");
        fs::write(root.join("updates/9.9.9/install-attempted"), "2026-11-17T09:29:00.0000000+00:00").unwrap();
        fs::write(pending_path(root), r#"{"version":"9.9.9","ready":true,"at":"2026-11-17T09:30:00.1234567Z"}"#).unwrap();
        let pending = pending_update(root).unwrap();
        assert_eq!(pending.version, "9.9.9");
        assert!(pending.ready);
        assert_eq!(pending.started_at.map(clock::iso).as_deref(), Some("2026-11-17T09:30:00.1234567+00:00"));

        assert_eq!(confirm_as(root, "9.9.9").unwrap().as_deref(), Some("9.9.9"));
        assert_eq!(pending_update(root), None);
        let report = status_file(root);
        assert_eq!((json::text(&report, "version"), json::text(&report, "status")), ("9.9.9", "installed"));
        // The package is no longer needed; that the version was tried is still known.
        assert!(!staged.package.exists());
        assert!(root.join("updates/9.9.9/install-attempted").exists());
        // Confirming again changes nothing.
        assert_eq!(confirm_as(root, "9.9.9").unwrap(), None);
    }

    #[test]
    fn an_update_is_not_confirmed_by_another_version_or_before_its_files_are_all_in_place() {
        let folder = TempFolder::new("unconfirmed");
        let root = folder.path();
        let unconfirmed = |marker: &[u8], running: &str| {
            fs::write(pending_path(root), marker).unwrap();
            assert_eq!(confirm_as(root, running).unwrap(), None);
            assert_eq!(status_file(root), Value::Null);
            pending_update(root).expect("the marker stays for the script or the watchdog")
        };
        // The old version runs (the way back was cut short), or the program is not what the manifest promised.
        assert_eq!(unconfirmed(br#"{"version":"9.9.9","ready":true,"at":"2026-11-17T09:30:00Z"}"#, "9.9.8").version, "9.9.9");
        // The computer lost power while the files were exchanged.
        assert!(!unconfirmed(br#"{"version":"9.9.9","ready":false,"at":"2026-11-17T09:30:00Z"}"#, "9.9.9").ready);
        // A marker that cannot be read.
        let unreadable = unconfirmed(b"{\"version\":\"9.9", "9.9.9");
        assert_eq!(unreadable, PendingUpdate { version: String::new(), ready: false, started_at: None });
        // Windows PowerShell writes a byte-order mark when asked for UTF-8; such a marker is still read.
        fs::write(pending_path(root), b"\xEF\xBB\xBF{\"version\":\"9.9.9\",\"ready\":true,\"at\":\"2026-11-17T09:30:00Z\"}").unwrap();
        assert_eq!(confirm_as(root, "9.9.9").unwrap().as_deref(), Some("9.9.9"));
    }

    #[test]
    fn the_watchdog_takes_an_update_back_only_after_the_script_had_its_time() {
        let started = OffsetDateTime::from_unix_timestamp(1_794_906_000).unwrap();
        let pending = PendingUpdate { version: "9.9.9".into(), ready: true, started_at: Some(started) };
        let minutes = Duration::minutes;
        // The watchdog runs since before the update (it was restarted with it): the script has ten minutes, and
        // five more to finish the way back itself.
        let watching = started - minutes(1);
        assert!(!rollback_due(&pending, started + minutes(9), watching));
        assert!(!rollback_due(&pending, started + minutes(14), watching));
        assert!(rollback_due(&pending, started + minutes(15), watching));
        // The computer was restarted eight minutes into the probation: the new version gets its time again.
        let watching = started + minutes(8);
        assert!(!rollback_due(&pending, started + minutes(16), watching));
        assert!(rollback_due(&pending, started + minutes(23), watching));
        // The computer was switched off for a day: nothing is taken back the moment it starts.
        let watching = started + Duration::days(1);
        assert!(!rollback_due(&pending, watching + minutes(1), watching));
        assert!(rollback_due(&pending, watching + minutes(15), watching));
        // A marker without a readable time, or with a time that is still ahead (the clock was set back): the
        // time is counted from when the watchdog began to watch.
        let watching = started;
        for odd in [None, Some(started + Duration::days(3))] {
            let pending = PendingUpdate { version: String::new(), ready: false, started_at: odd };
            assert!(!rollback_due(&pending, started + minutes(14), watching));
            assert!(rollback_due(&pending, started + minutes(15), watching));
        }
        assert_eq!(PROBATION, minutes(10));
    }

    #[test]
    fn the_watchdog_starts_the_way_back_once_and_again_only_after_the_script_had_its_time() {
        let folder = TempFolder::new("watch");
        let root = folder.path();
        let began = OffsetDateTime::from_unix_timestamp(1_794_906_000).unwrap();
        let minutes = Duration::minutes;
        let marker_at = |moment: OffsetDateTime| fs::write(pending_path(root), format!(r#"{{"version":"9.9.9","ready":true,"at":"{}"}}"#, clock::iso(moment))).unwrap();
        let mut watch = ProbationWatch::new(began);
        // Nothing is on probation.
        assert!(!watch.due(root, began + minutes(60)));
        // An update is installed an hour later: the script that installed it has its time.
        marker_at(began + minutes(60));
        assert!(!watch.due(root, began + minutes(70)));
        assert!(!watch.due(root, began + minutes(74)));
        // Still not confirmed and not taken back: the script is gone, the watchdog starts the way back.
        assert!(watch.due(root, began + minutes(75)));
        // The script is at work now; it is not started again at every look.
        assert!(!watch.due(root, began + minutes(76)));
        assert!(!watch.due(root, began + minutes(79)));
        // It did not get it done (the marker is still there): once more.
        assert!(watch.due(root, began + minutes(80)));
        // The marker is gone — the old version is back, or the new one confirmed itself after all.
        fs::remove_file(pending_path(root)).unwrap();
        assert!(!watch.due(root, began + minutes(81)));
        // The next update is watched from the start.
        marker_at(began + minutes(100));
        assert!(!watch.due(root, began + minutes(114)));
        assert!(watch.due(root, began + minutes(115)));
    }

    #[test]
    fn the_watch_of_a_probation_ends_with_the_watchdog_and_authorises_nothing_meanwhile() {
        let folder = TempFolder::new("watch-stop");
        let root = folder.path();
        let key = ReleaseKey::new(root, "release-public.pem");
        let settings = settings_of(&key, root);
        // An update that was installed just now: nothing is due.
        fs::write(pending_path(root), format!(r#"{{"version":"9.9.9","ready":true,"at":"{}"}}"#, clock::now_iso())).unwrap();
        let stop = dlp_core::stop::StopToken::new();
        let service_stops = stop.clone();
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(StdDuration::from_millis(300));
            service_stops.stop();
        });
        let authorised = std::cell::Cell::new(0);
        let watching = std::time::Instant::now();
        watch_probation(root, &settings, &stop, &|| {
            authorised.set(authorised.get() + 1);
            Ok(())
        });
        stopper.join().unwrap();
        assert!(watching.elapsed() < StdDuration::from_secs(20));
        assert_eq!(authorised.get(), 0);
        assert!(pending_update(root).is_some());
    }

    #[test]
    fn the_way_back_is_started_through_the_script_after_the_stop_is_authorised() {
        let folder = TempFolder::new("rollback");
        let root = folder.path();
        let key = ReleaseKey::new(root, "release-public.pem");
        let settings = settings_of(&key, root);
        let steps = RefCell::new(Vec::new());
        let launch = |installer: &Path, arguments: &[OsString]| {
            steps.borrow_mut().push(format!("launch {} {:?}", installer.file_name().unwrap().to_string_lossy(), arguments));
            Ok(())
        };
        let allowed = || {
            steps.borrow_mut().push("authorize".to_string());
            Ok(())
        };
        roll_back_with(&settings, "No exchange with the server", &allowed, &launch).unwrap();
        assert_eq!(*steps.borrow(), ["authorize", r#"launch apply-update.ps1 ["-Rollback", "-Reason", "No exchange with the server"]"#]);

        // Not authorised, or no script: nothing is started.
        steps.borrow_mut().clear();
        let refused = || Err(io::Error::new(io::ErrorKind::PermissionDenied, "not now"));
        assert!(roll_back_with(&settings, "why", &refused, &launch).is_err());
        let mut without = settings.clone();
        without.installer = root.join("no-such-script.ps1");
        assert_eq!(roll_back_with(&without, "why", &allowed, &launch).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(steps.borrow().is_empty());
    }

    #[test]
    fn the_status_the_script_left_is_told_to_the_server_and_removed() {
        let folder = TempFolder::new("status");
        let root = folder.path();
        let key = ReleaseKey::new(root, "release-public.pem");
        let release = Release::new(&key, "9.9.9", PROGRAM);
        let server = release_server(release.clone());
        let client = client_of(&server);

        // Nothing to tell.
        assert!(!report_status(&client, root).unwrap());
        assert!(statuses(&release).is_empty());

        // What the script writes after a rollback, byte-order mark of Windows PowerShell included.
        let left = "\u{feff}{\"version\":\"9.9.9\",\"status\":\"rolled_back\",\"message\":\"The new version did not confirm an exchange with the server within 10 minutes (service: Stopped)\",\"at\":\"2026-11-17T09:40:00.0000000Z\"}";
        fs::write(status_path(root), left).unwrap();
        assert!(report_status(&client, root).unwrap());
        let told = statuses(&release);
        assert_eq!(told.len(), 1);
        assert_eq!((json::text(&told[0], "version"), json::text(&told[0], "status")), ("9.9.9", "rolled_back"));
        assert!(json::text(&told[0], "message").starts_with("The new version did not confirm"));
        assert!(!status_path(root).exists());

        // A server from before automatic rollback refuses the word: it is told «failed» with the reason.
        release.lock().unwrap().status_reply = 422;
        fs::write(status_path(root), left).unwrap();
        assert!(report_status(&client, root).unwrap());
        let told = statuses(&release);
        assert_eq!(told.len(), 3);
        assert_eq!(json::text(&told[2], "status"), "failed");
        assert!(json::text(&told[2], "message").starts_with("Rolled back: The new version did not confirm"));
        assert!(!status_path(root).exists());

        // A file that is not JSON is dropped instead of being tried forever.
        fs::write(status_path(root), "{\"version\":").unwrap();
        assert!(!report_status(&client, root).unwrap());
        assert!(!status_path(root).exists());
        assert_eq!(statuses(&release).len(), 3);
    }

    #[test]
    fn a_status_the_server_could_not_take_is_kept_for_the_next_heartbeat() {
        let folder = TempFolder::new("status-kept");
        let root = folder.path();
        write_status(root, "9.9.9", "installed", "The new version started and exchanged with the server").unwrap();
        let busy = TestServer::plain(|_request: &Request| Answer::json(503, json!({ "detail": "later" })));
        assert!(!report_status(&client_of(&busy), root).unwrap());
        assert!(status_path(root).exists());
        let nobody = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let client = Client::new(&format!("http://{nobody}"), StdDuration::from_secs(5), Arc::new(NoIdentity)).unwrap();
        assert!(report_status(&client, root).is_err());
        assert!(status_path(root).exists());
        // A status the server will never take (a version too long for it) is dropped.
        let never = TestServer::plain(|_request: &Request| Answer::json(422, json!({ "detail": "version" })));
        assert!(!report_status(&client_of(&never), root).unwrap());
        assert!(!status_path(root).exists());
    }

    #[test]
    fn settings_come_from_the_environment_of_the_service() {
        // The only check that changes these variables; nothing else in the crate reads them.
        let names = ["DLP_UPDATE_PUBLIC_KEY_FILE", "DLP_UPDATE_SIGNER_THUMBPRINT", "DLP_AUTO_UPDATE_ENABLED"];
        let before: Vec<Option<OsString>> = names.iter().map(std::env::var_os).collect();
        for name in names {
            std::env::remove_var(name);
        }
        let unset = Settings::from_env();
        std::env::set_var("DLP_UPDATE_PUBLIC_KEY_FILE", r"C:\Program Files\UniversityDlp\release-public.pem");
        std::env::set_var("DLP_UPDATE_SIGNER_THUMBPRINT", PINNED);
        std::env::set_var("DLP_AUTO_UPDATE_ENABLED", "true");
        let set = Settings::from_env();
        std::env::set_var("DLP_AUTO_UPDATE_ENABLED", "yes");
        std::env::set_var("DLP_UPDATE_SIGNER_THUMBPRINT", "  ");
        let odd = Settings::from_env();
        for (name, value) in names.iter().zip(before) {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
        assert!(unset.public_key_file.is_none() && unset.signer_thumbprint.is_none() && !unset.automatic);
        assert_eq!(unset.installer.file_name().unwrap(), "apply-update.ps1");
        assert_eq!(set.public_key_file.as_deref(), Some(Path::new(r"C:\Program Files\UniversityDlp\release-public.pem")));
        assert_eq!(set.signer_thumbprint.as_deref(), Some(PINNED));
        assert!(set.automatic);
        // Only the word «true» switches automatic updates on, as in the C# agent.
        assert!(!odd.automatic && odd.signer_thumbprint.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn the_script_is_started_by_windows_powershell_with_its_arguments_and_outlives_the_call() {
        // A folder with a space in its name, as «Program Files» has.
        let folder = TempFolder::new("launch a script");
        let root = folder.path();
        let script = root.join("apply-update.ps1");
        fs::write(
            &script,
            "param([string]$StagedPackage, [string]$ExpectedSha256, [string]$ExpectedVersion)\r\n\
             [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'seen.txt'), \"$StagedPackage|$ExpectedSha256|$ExpectedVersion\")\r\n",
        )
        .unwrap();
        let package = root.join("updates").join("9.9.9").join("dlp-agent.exe");
        launch(&script, &["-StagedPackage".into(), package.clone().into(), "-ExpectedSha256".into(), "abc123".into(), "-ExpectedVersion".into(), "9.9.9".into()]).unwrap();
        let seen = root.join("seen.txt");
        let waiting = std::time::Instant::now();
        while !seen.exists() && waiting.elapsed() < StdDuration::from_secs(60) {
            std::thread::sleep(StdDuration::from_millis(200));
        }
        // The file is written in one piece, but may be seen a moment before its content is there.
        std::thread::sleep(StdDuration::from_millis(300));
        assert_eq!(fs::read_to_string(&seen).unwrap(), format!("{}|abc123|9.9.9", package.display()));
    }

    #[cfg(windows)]
    #[test]
    fn the_helper_script_installs_confirms_and_takes_back_updates_with_the_services_played_by_stand_ins() {
        // The script itself needs the real services and the rights of the system account. Here its own functions
        // run whole updates in a scratch folder (see testdata/apply-update.check.ps1): only the services, the
        // environment of the service and the Authenticode signature are stand-ins.
        let folder = TempFolder::new("script");
        let crate_folder = Path::new(env!("CARGO_MANIFEST_DIR"));
        let script = crate_folder.join("..").join("..").join("installer").join("apply-update.ps1");
        assert!(script.is_file(), "{} is part of the agent", script.display());
        let mut check = std::process::Command::new(powershell().unwrap());
        check
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(crate_folder.join("testdata").join("apply-update.check.ps1"))
            .arg("-Script")
            .arg(&script)
            .arg("-Work")
            .arg(folder.path())
            // The script and the agent must agree on the names of the services and on the length of the probation.
            .args(["-ExpectAgentService", dlp_core::SERVICE_NAME, "-ExpectGuardService", dlp_core::GUARD_SERVICE_NAME])
            .args(["-ExpectProbationMinutes", &PROBATION.whole_minutes().to_string()]);
        // cargo is a program built like the agent: no version resource, and «cargo 1.2.3» for --version. The one
        // of the toolchain is taken, not the launcher of rustup, which answers under its own name only.
        let cargo = std::env::var_os("RUSTUP_HOME")
            .zip(std::env::var_os("RUSTUP_TOOLCHAIN"))
            .map(|(home, toolchain)| PathBuf::from(home).join("toolchains").join(toolchain).join("bin").join("cargo.exe"))
            .filter(|cargo| cargo.is_file());
        if let Some(cargo) = cargo {
            check.arg("-ProgramWithoutVersionResource").arg(cargo);
        }
        let output = check.output().unwrap();
        let told = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success() && told.trim_end().ends_with("OK"), "{told}\n{}", String::from_utf8_lossy(&output.stderr));
        // What the check could not exercise on this computer, it says.
        told.lines().filter(|line| line.starts_with("NOTE")).for_each(|note| eprintln!("{note}"));
    }
}
