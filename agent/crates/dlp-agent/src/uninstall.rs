//! Applies the console's removal order through Windows Installer.

use std::path::Path;
use std::process::Child;
use std::time::Duration;

use dlp_core::http::Client;
use dlp_core::identity::AgentIdentity;
use dlp_core::session;
use dlp_identity::AgentCertificate;
use dlp_protect::authorize::{self, RemovalTarget};
use dlp_protect::cli;
use serde_json::json;

pub const CAPABILITY: &str = "selfprotect.console_uninstall";

/// Called by the deferred LocalSystem action in the MSI's removal transaction.
/// The running agent must have started the operation and the server must still
/// issue its one-time authorization for this device.
pub fn authorize_installer(root: &Path) -> i32 {
    match removal_step(session::is_system(), authorize::current(root), authorize::removal_target(root)) {
        RemovalStep::Refuse => cli::deny(root, true, "no_console_removal_order"),
        RemovalStep::Approved => cli::stop_approved(root),
        RemovalStep::Claim(target) if claim(root, &target) => cli::stop_for_removal(root),
        RemovalStep::Claim(_) => cli::deny(root, true, "console_approval_unavailable"),
    }
}

#[derive(Debug, PartialEq)]
enum RemovalStep {
    Refuse,
    /// The server gave its one-time authorization minutes ago: Windows Installer asks again (a repeated removal).
    Approved,
    Claim(RemovalTarget),
}

/// What the installer's action does. The installed product is not looked up here: Windows Installer takes it off its
/// lists (UpgradeCodeUnpublish) before it runs this action, and the lookup refused every removal ordered from the
/// console (agents 0.9.16–0.9.24). The running agent looks it up before it stages the order, and the marks lie in a
/// folder only LocalSystem reads and writes.
fn removal_step(system: bool, grant: Option<authorize::Grant>, target: Option<RemovalTarget>) -> RemovalStep {
    if !system {
        return RemovalStep::Refuse;
    }
    if grant.is_some_and(|grant| grant.purpose == authorize::REMOVE) {
        return RemovalStep::Approved;
    }
    target.map_or(RemovalStep::Refuse, RemovalStep::Claim)
}

fn claim(root: &Path, target: &RemovalTarget) -> bool {
    let Some(trust) = trusted_connection(target, false) else { return false };
    let Ok(Some(identity)) = AgentIdentity::load(&root.join("identity.bin")) else { return false };
    if identity.endpoint_id != target.endpoint_id {
        return false;
    }
    let certificate = AgentCertificate::load(root);
    let timeout = Duration::from_secs(10);
    let client = match trust {
        RemovalTrust::Https(ca) => Client::new_with_ca(&target.server, timeout, certificate.identity(), &ca),
        RemovalTrust::Loopback => Client::new(&target.server, timeout, certificate.identity()),
    };
    let Ok(client) = client else { return false };
    client.set_token(Some(identity.agent_token));
    client.post_json("api/v1/agents/uninstall/claim", &json!({})).ok().is_some_and(|reply| {
        reply.status == 200 && reply.json().ok().and_then(|body| body.get("authorized").and_then(|value| value.as_bool())) == Some(true)
    })
}

enum RemovalTrust {
    Https(Vec<u8>),
    Loopback,
}

#[cfg(windows)]
fn trusted_connection(target: &RemovalTarget, initialize: bool) -> Option<RemovalTrust> {
    use std::io::Read;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WOW64_64KEY};
    use winreg::RegKey;

    const KEY: &str = r"SOFTWARE\UniversityDlp\Agent";
    const VALUE: &str = "ConsoleRemovalTrust";
    if !dlp_protect::folder::settings_are_managed() {
        return None;
    }
    let address = dlp_core::http::server_address(&target.server).ok()?;
    let (trust, certificate) = if address.https {
        let path = target.ca_file.as_deref().filter(|path| !path.trim().is_empty())?;
        let mut pem = Vec::new();
        const MAX_CA_BYTES: usize = 1024 * 1024;
        std::fs::File::open(path).ok()?.take((MAX_CA_BYTES + 1) as u64).read_to_end(&mut pem).ok()?;
        if pem.is_empty() || pem.len() > MAX_CA_BYTES {
            return None;
        }
        let digest = dlp_core::fsx::sha256_hex_of(&pem);
        (RemovalTrust::Https(pem), digest)
    } else {
        let host = address.base.strip_prefix("http://")?.split('/').next()?;
        if !["127.0.0.1", "[::1]"].into_iter().any(|loopback| host == loopback || host.strip_prefix(loopback).is_some_and(|port| port.starts_with(':'))) {
            return None;
        }
        (RemovalTrust::Loopback, "loopback".to_string())
    };
    let trusted = json!({ "server": target.server, "ca": certificate }).to_string();
    let permissions = KEY_QUERY_VALUE | KEY_WOW64_64KEY | if initialize { KEY_SET_VALUE } else { 0 };
    let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(KEY, permissions).ok()?;
    let matches = match key.get_value::<String, _>(VALUE) {
        Ok(previous) => previous == trusted,
        Err(error) if initialize && error.kind() == std::io::ErrorKind::NotFound => key.set_value(VALUE, &trusted).is_ok(),
        Err(_) => false,
    };
    matches.then_some(trust)
}

#[cfg(not(windows))]
fn trusted_connection(_target: &RemovalTarget, _initialize: bool) -> Option<RemovalTrust> {
    None
}

#[derive(Default)]
pub struct Uninstaller {
    process: Option<Child>,
}

impl Uninstaller {
    pub fn available(&self, target: &RemovalTarget) -> bool {
        session::is_system() && installed_product().is_some() && trusted_connection(target, true).is_some()
    }

    /// Returns true while uninstall work is underway. Defer software updates
    /// while the operations would compete for the same services and files.
    /// `before` runs once ahead of each start of the installer: it takes back what must not outlive the agent.
    pub fn apply(&mut self, pending: bool, root: &Path, target: &RemovalTarget, before: impl FnOnce()) -> bool {
        if let Some(process) = &mut self.process {
            match process.try_wait() {
                Ok(None) => return true,
                Ok(Some(status)) => {
                    if !status.success() {
                        log::error!("Windows Installer returned an error while removing the agent: {status}");
                    }
                }
                Err(error) => {
                    log::error!("The removal process could not be checked ({})", error.kind());
                    return true;
                }
            }
            authorize::revoke(root);
            self.process = None;
        }
        if !pending || !session::is_system() || trusted_connection(target, false).is_none() || authorize::granted(root) {
            return false;
        }
        let Some(product) = installed_product() else { return false };
        before();
        match authorize::stage_removal(root, target.clone()).and_then(|_| start_installer(root, &product)) {
            Ok(process) => {
                self.process = Some(process);
                true
            }
            Err(error) => {
                authorize::revoke(root);
                log::error!("Console removal could not start Windows Installer ({})", error.kind());
                false
            }
        }
    }
}

#[cfg(windows)]
fn installed_product() -> Option<String> {
    use std::os::windows::ffi::OsStringExt;
    use windows::core::{w, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows::Win32::System::ApplicationInstallationAndServicing::{
        MsiEnumRelatedProductsW, MsiGetComponentPathW, INSTALLSTATE_LOCAL,
    };

    // The UpgradeCode and executable component GUID are stable across the MSI releases.
    const UPGRADE_CODE: PCWSTR = w!("{FCEF760E-AC91-4D0F-8067-F5AD72B40691}");
    const AGENT_COMPONENT: PCWSTR = w!("{E2DC9EE5-7641-4F9A-9B87-078356CB07A7}");
    let current = std::env::current_exe().ok()?.canonicalize().ok()?;
    let mut found = None;
    // SAFETY: Windows Installer writes the product code to a 39-character
    // GUID buffer. The component path buffer and its size are passed together.
    for index in 0..64 {
        let mut product = [0u16; 39];
        let status = unsafe { MsiEnumRelatedProductsW(UPGRADE_CODE, None, index, PWSTR(product.as_mut_ptr())) };
        if status == ERROR_NO_MORE_ITEMS.0 {
            return found;
        }
        if status != ERROR_SUCCESS.0 {
            return None;
        }
        let mut path = [0u16; 32768];
        let mut size = path.len() as u32;
        let state = unsafe {
            MsiGetComponentPathW(PCWSTR(product.as_ptr()), AGENT_COMPONENT, Some(PWSTR(path.as_mut_ptr())), Some(&mut size))
        };
        if state != INSTALLSTATE_LOCAL {
            continue;
        }
        let candidate = std::path::PathBuf::from(std::ffi::OsString::from_wide(path.get(..size as usize)?));
        let same_path = candidate.canonicalize().is_ok_and(|candidate| candidate.as_os_str().eq_ignore_ascii_case(current.as_os_str()));
        if same_path {
            if found.is_some() {
                return None;
            }
            found = Some(String::from_utf16(&product[..38]).ok()?);
        }
    }
    None
}

#[cfg(not(windows))]
fn installed_product() -> Option<String> {
    None
}

#[cfg(windows)]
fn start_installer(root: &Path, product: &str) -> std::io::Result<Child> {
    use std::os::windows::{ffi::OsStringExt, process::CommandExt};
    use std::process::{Command, Stdio};
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;

    let mut system = [0u16; 32768];
    // SAFETY: Windows receives the full writable slice.
    let size = unsafe { GetSystemDirectoryW(Some(&mut system)) } as usize;
    if size == 0 || size >= system.len() {
        return Err(std::io::Error::last_os_error());
    }
    let system = std::path::PathBuf::from(std::ffi::OsString::from_wide(&system[..size]));
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    Command::new(system.join("msiexec.exe"))
        .args(["/x", product, "/qn", "/norestart", "/l*v"])
        .arg(root.join("console-uninstall.log"))
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

#[cfg(not(windows))]
fn start_installer(_root: &Path, _product: &str) -> std::io::Result<Child> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "Windows Installer is unavailable"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_installer_is_let_through_by_the_order_and_not_by_its_own_lists() {
        let target = || RemovalTarget { server: "https://dlp.example".into(), ca_file: None, endpoint_id: "device-1".into() };
        let grant = |purpose: &str| authorize::Grant::for_check(purpose);
        // An order the running agent staged is claimed from the server, whatever Windows Installer lists by then.
        assert_eq!(removal_step(true, None, Some(target())), RemovalStep::Claim(target()));
        // The approval already claimed stands for its minutes.
        assert_eq!(removal_step(true, Some(grant(authorize::REMOVE)), None), RemovalStep::Approved);
        // No order, an update under way, another account: refused.
        assert_eq!(removal_step(true, None, None), RemovalStep::Refuse);
        assert_eq!(removal_step(true, Some(grant(authorize::UPDATE)), None), RemovalStep::Refuse);
        assert_eq!(removal_step(false, Some(grant(authorize::REMOVE)), Some(target())), RemovalStep::Refuse);
    }
}
