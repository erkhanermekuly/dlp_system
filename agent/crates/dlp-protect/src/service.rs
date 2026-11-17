//! The two services of the agent as the service control manager knows them (ТЗ 2.1, SP-01, SP-02): their state,
//! their configuration, their security descriptor.
//!
//! Everything the watchdog and the watch decide is decided over [`ServiceManager`], so the decisions are checked
//! with a manager made for the check; [`system`] is the real one.
//!
//! The hardened descriptor is what makes the plain commands fail (SP-01: «changing its parameters is forbidden
//! without the password»). Ordinary users may look at the service and nothing else. The administrators of the
//! computer may start and stop it — a stop the service itself refuses without an authorisation, and reports —
//! but not change its configuration, delete it or rewrite the descriptor: `sc config`, `sc delete` and
//! `sc sdset` answer «access denied». The system account keeps full control, so the agent and its watchdog can
//! put a changed configuration back. An authorisation given by a person opens the descriptor again
//! ([`release`]), so that an installer or the administrator of DLP can reconfigure or delete the service.
//!
//! What the descriptor does not cover is the key of the service in the registry, which the administrators may
//! write: the configuration is therefore read from that key, so a start type or a program path changed there is
//! seen and put back like one changed through the manager.

use std::sync::Arc;

/// SYSTEM: full control. Administrators: query, start, stop, interrogate. Interactive and authenticated users:
/// query only. The descriptor of the C# agent, with one difference: the C# one gave SYSTEM the same rights as
/// the administrators, without «change configuration», so nothing could put a changed start type back.
pub const HARDENED_SDDL: &str =
    "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPWPDTLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;AU)";

/// What Windows gives a new service, with full control for SYSTEM: administrators manage the service again.
pub const RELEASED_SDDL: &str =
    "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

/// The start type «automatic» (`SERVICE_AUTO_START`).
pub const AUTO_START: u32 = 2;

/// Codes of the service control manager the decisions depend on.
pub const ACCESS_DENIED: u32 = 5;
pub const DOES_NOT_EXIST: u32 = 1060;
/// The exit code of a service that has not run since the computer started.
pub const NEVER_STARTED: u32 = 1077;
pub const SHUTDOWN_IN_PROGRESS: u32 = 1115;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunState {
    Running,
    Starting,
    Stopping,
    Stopped,
    /// There is no such service.
    Missing,
    /// The manager did not answer; nothing is concluded from that.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub state: RunState,
    /// How the service ended last: 0 when it stopped itself, [`NEVER_STARTED`], or the code of its failure (1067
    /// when its process was ended).
    pub exit_code: u32,
}

/// The settings of a service that decide whether and what it runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub binary_path: String,
    pub start_type: u32,
    pub account: String,
}

/// What the agent asks of the service control manager. Errors are the codes of Windows.
pub trait ServiceManager: Send + Sync {
    fn status(&self, name: &str) -> Status;
    /// The configuration that will be in force when the service next starts: what the key of the service in the
    /// registry holds, which is where a change made through the manager and one made by hand both end up.
    fn config(&self, name: &str) -> Option<Config>;
    /// The value `Environment` of the service key: the settings of the agent (the address of the server among
    /// them). `Some(empty)` when the service has none, `None` when the key cannot be read.
    fn environment(&self, name: &str) -> Option<Vec<String>>;
    /// The access list of the service in the security descriptor definition language.
    fn descriptor(&self, name: &str) -> Option<String>;
    /// Starts the service; a service that already runs is no error.
    fn start(&self, name: &str) -> Result<(), u32>;
    /// Sends the stop control; a service that does not run is no error.
    fn stop(&self, name: &str) -> Result<(), u32>;
    /// Changes the start type, the binary path, or both; `Ok` when they are in place afterwards.
    fn configure(&self, name: &str, start_type: Option<u32>, binary_path: Option<&str>) -> Result<(), u32>;
    fn set_descriptor(&self, name: &str, sddl: &str) -> Result<(), u32>;
}

/// The service control manager of this computer.
pub fn system() -> Arc<dyn ServiceManager> {
    Arc::new(imp::Scm)
}

/// Puts the hardened descriptor on a service; true when it is in place afterwards. Needs the system account
/// (the owner of the service) or a descriptor that still lets the caller rewrite it. Call at installation; the
/// watch does it at every start of the agent.
pub fn harden_service(name: &str) -> bool {
    harden(system().as_ref(), name)
}

/// Opens the descriptor of a service for the administrators again; true when that is in place afterwards. The
/// services do it themselves when they stop under an authorisation.
pub fn release_service(name: &str) -> bool {
    release(system().as_ref(), name)
}

pub(crate) fn harden(services: &dyn ServiceManager, name: &str) -> bool {
    put(services, name, HARDENED_SDDL)
}

pub(crate) fn release(services: &dyn ServiceManager, name: &str) -> bool {
    put(services, name, RELEASED_SDDL)
}

fn put(services: &dyn ServiceManager, name: &str, sddl: &str) -> bool {
    // What the call answers is not what is believed: the descriptor is read back. A caller without the right to
    // rewrite it (an administrator facing a hardened service) simply gets «false».
    let _ = services.set_descriptor(name, sddl);
    services.descriptor(name).is_some_and(|now| same_access(&now, sddl))
}

// ---- the access list of a service, read from its text ----

const START: u32 = 0x0010; // RP
const STOP: u32 = 0x0020; // WP
const PAUSE: u32 = 0x0040; // DT
const CHANGE_CONFIG: u32 = 0x0002; // DC
const DELETE: u32 = 0x0001_0000; // SD
const WRITE_DAC: u32 = 0x0004_0000; // WD
const WRITE_OWNER: u32 = 0x0008_0000; // WO
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_EXECUTE: u32 = 0x2000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

/// The rights that let their holder stop the agent or take it apart.
const CONTROL: u32 = START | STOP | PAUSE | CHANGE_CONFIG | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL | GENERIC_EXECUTE | GENERIC_WRITE;

/// The rights of a service by their two letters.
const RIGHTS: &[(&str, u32)] = &[
    ("CC", 0x0001),
    ("DC", CHANGE_CONFIG),
    ("LC", 0x0004),
    ("SW", 0x0008),
    ("RP", START),
    ("WP", STOP),
    ("DT", PAUSE),
    ("LO", 0x0080),
    ("CR", 0x0100),
    ("SD", DELETE),
    ("RC", 0x0002_0000),
    ("WD", WRITE_DAC),
    ("WO", WRITE_OWNER),
    ("GA", GENERIC_ALL),
    ("GX", GENERIC_EXECUTE),
    ("GW", GENERIC_WRITE),
    ("GR", 0x8000_0000),
];

/// Accounts that stand for «anybody at the computer», by their short and their full names: interactive users,
/// authenticated users, everyone, the users of the computer, anonymous, guests, the users and guests of a domain.
const ANYBODY: &[&str] = &["IU", "S-1-5-4", "AU", "S-1-5-11", "WD", "S-1-1-0", "BU", "S-1-5-32-545", "AN", "S-1-5-7", "BG", "S-1-5-32-546", "DU", "DG", "LG"];

/// The full names of the accounts the descriptors of the agent mention, to compare a descriptor whoever wrote it.
const SHORT_NAMES: &[(&str, &str)] = &[("S-1-5-18", "SY"), ("S-1-5-32-544", "BA"), ("S-1-5-4", "IU"), ("S-1-5-11", "AU"), ("S-1-5-6", "SU")];

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    /// «A» allows; anything else («D», «OA»…) is kept as written.
    kind: String,
    rights: u32,
    account: String,
}

fn rights(text: &str) -> Option<u32> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).ok();
    }
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    // Two letters a right: reading by pairs is what keeps «SD» followed by «CC» from looking like «DC».
    let mut mask = 0;
    for pair in text.as_bytes().chunks(2) {
        let pair = std::str::from_utf8(pair).ok()?;
        mask |= RIGHTS.iter().find(|(letters, _)| *letters == pair)?.1;
    }
    Some(mask)
}

/// The entries of the access list (the part «D:») of a descriptor; `None` when the text is not understood.
fn entries(sddl: &str) -> Option<Vec<Entry>> {
    let text: String = sddl.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_uppercase();
    let start = text.find("D:")?;
    let list = &text[start + 2..];
    // The list ends where the audit list («S:») begins.
    let list = list.find(")S:").map_or(list, |end| &list[..end + 1]);
    let first = list.find('(')?;
    let mut found = Vec::new();
    for entry in list[first..].split(')').filter(|entry| !entry.is_empty()) {
        let fields: Vec<&str> = entry.strip_prefix('(')?.split(';').collect();
        if fields.len() < 6 {
            return None;
        }
        let account = SHORT_NAMES.iter().find(|(full, _)| *full == fields[5]).map_or(fields[5], |(_, short)| short);
        found.push(Entry { kind: fields[0].to_string(), rights: rights(fields[2])?, account: account.to_string() });
    }
    Some(found)
}

/// Whether two descriptors give the same rights to the same accounts, in whatever order and spelling.
pub fn same_access(left: &str, right: &str) -> bool {
    match (entries(left), entries(right)) {
        (Some(mut left), Some(mut right)) => {
            left.sort();
            right.sort();
            left == right
        }
        _ => false,
    }
}

/// True when the descriptor lets anybody at the computer start, stop, reconfigure or delete the service: its
/// protection was taken off. A descriptor that is not understood is not called an attack.
pub fn weakened(sddl: &str) -> bool {
    entries(sddl).is_some_and(|entries| {
        entries.iter().any(|entry| entry.kind == "A" && entry.rights & CONTROL != 0 && ANYBODY.contains(&entry.account.as_str()))
    })
}

#[cfg(windows)]
mod imp {
    use super::{Config, RunState, ServiceManager, Status, ACCESS_DENIED, DOES_NOT_EXIST};
    use windows::core::{Error, HSTRING, PCWSTR, PWSTR};
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_EXPAND_SZ};
    use winreg::{RegKey, RegValue};
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    use windows::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
        QueryServiceObjectSecurity, QueryServiceStatusEx, SetServiceObjectSecurity, StartServiceW, ENUM_SERVICE_TYPE, QUERY_SERVICE_CONFIGW,
        SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_STOP, SERVICE_ERROR, SERVICE_NO_CHANGE,
        SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_START, SERVICE_START_TYPE, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP,
    };

    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const ALREADY_RUNNING: u32 = 1056;
    const NOT_ACTIVE: u32 = 1062;
    const SPECIFIC_ERROR: u32 = 1066;
    const INSUFFICIENT_BUFFER: u32 = 122;

    pub struct Scm;

    /// The code of Windows behind an error of the API.
    fn code(error: &Error) -> u32 {
        (error.code().0 as u32) & 0xFFFF
    }

    /// A handle of the manager or of a service, closed when it goes out of scope.
    struct Handle(SC_HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle came from OpenSCManagerW or OpenServiceW and is closed once.
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }

    /// Opens a service with the access asked for; the manager stays open as long as the service is used.
    fn open(name: &str, access: u32) -> Result<(Handle, Handle), u32> {
        // SAFETY: the name is a valid NUL-terminated string for the duration of the call.
        unsafe {
            let manager = Handle(OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT).map_err(|e| code(&e))?);
            let service = Handle(OpenServiceW(manager.0, &HSTRING::from(name), access).map_err(|e| code(&e))?);
            Ok((manager, service))
        }
    }

    /// Takes a string the API allocated, and frees it.
    unsafe fn take(text: PWSTR) -> Option<String> {
        if text.is_null() {
            return None;
        }
        // SAFETY (caller): `text` is a NUL-terminated string allocated with LocalAlloc.
        let value = unsafe { text.to_string().ok() };
        unsafe {
            let _ = LocalFree(Some(HLOCAL(text.0.cast())));
        }
        value
    }

    unsafe fn text(value: PWSTR) -> String {
        if value.is_null() {
            String::new()
        } else {
            // SAFETY (caller): `value` points into the buffer QueryServiceConfigW filled.
            unsafe { value.to_string().unwrap_or_default() }
        }
    }

    /// The key of a service in the registry.
    fn key(name: &str, access: u32) -> Option<RegKey> {
        RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(format!("SYSTEM\\CurrentControlSet\\Services\\{name}"), access).ok()
    }

    /// The configuration as the manager holds it.
    fn asked_of_the_manager(name: &str) -> Option<Config> {
        let (_manager, service) = open(name, SERVICE_QUERY_CONFIG).ok()?;
        let mut needed = 0u32;
        // SAFETY: the first call asks for the size only; the second gets a buffer of that size, aligned for the
        // structure (u64), and the strings the structure points at lie inside the same buffer.
        unsafe {
            match QueryServiceConfigW(service.0, None, 0, &mut needed) {
                Err(error) if code(&error) == INSUFFICIENT_BUFFER => {}
                _ => return None,
            }
            let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
            let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
            QueryServiceConfigW(service.0, Some(config), needed, &mut needed).ok()?;
            Some(Config {
                binary_path: text((*config).lpBinaryPathName),
                start_type: (*config).dwStartType.0,
                account: text((*config).lpServiceStartName),
            })
        }
    }

    /// Changes the configuration through the manager.
    fn ask_the_manager(name: &str, start_type: Option<u32>, binary_path: Option<&str>) -> Result<(), u32> {
        let (_manager, service) = open(name, SERVICE_CHANGE_CONFIG)?;
        let binary = binary_path.map(HSTRING::from);
        let binary = binary.as_ref().map_or(PCWSTR::null(), |path| PCWSTR(path.as_ptr()));
        // SAFETY: the path, when given, outlives the call; everything not named stays as it is.
        unsafe {
            ChangeServiceConfigW(
                service.0,
                ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                SERVICE_START_TYPE(start_type.unwrap_or(SERVICE_NO_CHANGE)),
                SERVICE_ERROR(SERVICE_NO_CHANGE),
                binary,
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
            )
        }
        .map_err(|e| code(&e))
    }

    /// A path as the manager keeps it in the registry: a string in which variables may stand.
    fn expandable(path: &str) -> RegValue {
        let bytes = path.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect();
        RegValue { bytes, vtype: REG_EXPAND_SZ }
    }

    impl ServiceManager for Scm {
        fn status(&self, name: &str) -> Status {
            let unknown = Status { state: RunState::Unknown, exit_code: 0 };
            let service = match open(name, SERVICE_QUERY_STATUS) {
                Ok((_manager, service)) => service,
                Err(DOES_NOT_EXIST) => return Status { state: RunState::Missing, exit_code: 0 },
                Err(_) => return unknown,
            };
            let mut buffer = [0u8; std::mem::size_of::<SERVICE_STATUS_PROCESS>()];
            let mut needed = 0u32;
            // SAFETY: the buffer is as large as the structure the call fills.
            if unsafe { QueryServiceStatusEx(service.0, SC_STATUS_PROCESS_INFO, Some(&mut buffer[..]), &mut needed) }.is_err() {
                return unknown;
            }
            // SAFETY: the call succeeded, so the buffer holds a SERVICE_STATUS_PROCESS; it is read unaligned.
            let found: SERVICE_STATUS_PROCESS = unsafe { std::ptr::read_unaligned(buffer.as_ptr().cast()) };
            let state = match found.dwCurrentState.0 {
                1 => RunState::Stopped,
                2 | 5 => RunState::Starting,
                3 => RunState::Stopping,
                // Running, and paused or pausing: its process lives.
                4 | 6 | 7 => RunState::Running,
                _ => RunState::Unknown,
            };
            let exit_code = if found.dwWin32ExitCode == SPECIFIC_ERROR { found.dwServiceSpecificExitCode } else { found.dwWin32ExitCode };
            Status { state, exit_code }
        }

        fn config(&self, name: &str) -> Option<Config> {
            let mut config = asked_of_the_manager(name)?;
            // The hardened descriptor keeps the administrators from changing the service through the manager, but
            // the key of the service in the registry is theirs to write, and the manager takes what it holds at
            // the next start of the computer. So what the key holds is what counts as the configuration — it
            // also shows every change made through the manager, which writes it there.
            if let Some(key) = key(name, KEY_READ) {
                if let Ok(start_type) = key.get_value::<u32, _>("Start") {
                    config.start_type = start_type;
                }
                if let Ok(binary_path) = key.get_value::<String, _>("ImagePath") {
                    config.binary_path = binary_path;
                }
                if let Ok(account) = key.get_value::<String, _>("ObjectName") {
                    config.account = account;
                }
            }
            Some(config)
        }

        fn environment(&self, name: &str) -> Option<Vec<String>> {
            let key = key(name, KEY_READ)?;
            match key.get_value::<Vec<String>, _>("Environment") {
                Ok(lines) => Some(lines),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(Vec::new()),
                Err(_) => None,
            }
        }

        fn descriptor(&self, name: &str) -> Option<String> {
            let (_manager, service) = open(name, READ_CONTROL).ok()?;
            let mut needed = 0u32;
            // SAFETY: as in `config`: the size first, then a buffer of that size; the text the conversion
            // allocates is freed by `take`.
            unsafe {
                match QueryServiceObjectSecurity(service.0, DACL_SECURITY_INFORMATION.0, None, 0, &mut needed) {
                    Err(error) if code(&error) == INSUFFICIENT_BUFFER => {}
                    _ => return None,
                }
                let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
                let descriptor = PSECURITY_DESCRIPTOR(buffer.as_mut_ptr().cast());
                QueryServiceObjectSecurity(service.0, DACL_SECURITY_INFORMATION.0, Some(descriptor), needed, &mut needed).ok()?;
                let mut sddl = PWSTR::null();
                ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &mut sddl, None).ok()?;
                take(sddl)
            }
        }

        fn start(&self, name: &str) -> Result<(), u32> {
            let (_manager, service) = open(name, SERVICE_START)?;
            // SAFETY: a valid handle, no arguments for the service.
            match unsafe { StartServiceW(service.0, None) }.map_err(|e| code(&e)) {
                Err(ALREADY_RUNNING) => Ok(()),
                other => other,
            }
        }

        fn stop(&self, name: &str) -> Result<(), u32> {
            let (_manager, service) = open(name, SERVICE_STOP)?;
            let mut status = SERVICE_STATUS::default();
            // SAFETY: a valid handle and a valid structure for the answer.
            match unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) }.map_err(|e| code(&e)) {
                Err(NOT_ACTIVE) => Ok(()),
                other => other,
            }
        }

        fn configure(&self, name: &str, start_type: Option<u32>, binary_path: Option<&str>) -> Result<(), u32> {
            let asked = ask_the_manager(name, start_type, binary_path);
            // A value changed in the registry behind the manager's back may be one the manager believes it
            // already has and so does not write: what is still wrong in the key afterwards is put right there.
            if let Some(key) = key(name, KEY_READ | KEY_SET_VALUE) {
                if let Some(start_type) = start_type.filter(|wanted| key.get_value::<u32, _>("Start").ok() != Some(*wanted)) {
                    let _ = key.set_value("Start", &start_type);
                }
                if let Some(path) = binary_path.filter(|wanted| key.get_value::<String, _>("ImagePath").ok().as_deref() != Some(*wanted)) {
                    let _ = key.set_raw_value("ImagePath", &expandable(path));
                }
            }
            // Believed when it reads back as asked.
            let in_place = self.config(name).is_some_and(|now| {
                start_type.is_none_or(|wanted| now.start_type == wanted) && binary_path.is_none_or(|wanted| now.binary_path == wanted)
            });
            match (in_place, asked) {
                (true, _) => Ok(()),
                (false, Err(code)) => Err(code),
                (false, Ok(())) => Err(ACCESS_DENIED),
            }
        }

        fn set_descriptor(&self, name: &str, sddl: &str) -> Result<(), u32> {
            let (_manager, service) = open(name, WRITE_DAC)?;
            let mut descriptor = PSECURITY_DESCRIPTOR::default();
            // SAFETY: the conversion allocates the descriptor, which is freed after it was applied.
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), SDDL_REVISION_1, &mut descriptor, None)
                    .map_err(|e| code(&e))?;
                let set = SetServiceObjectSecurity(service.0, DACL_SECURITY_INFORMATION, descriptor).map_err(|e| code(&e));
                let _ = LocalFree(Some(HLOCAL(descriptor.0)));
                set
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{Config, RunState, ServiceManager, Status};

    /// Stage 2 (Linux, macOS) brings the service managers of those systems; until then there are no services.
    pub struct Scm;

    const UNSUPPORTED: u32 = 50;

    impl ServiceManager for Scm {
        fn status(&self, _name: &str) -> Status {
            Status { state: RunState::Missing, exit_code: 0 }
        }
        fn config(&self, _name: &str) -> Option<Config> {
            None
        }
        fn environment(&self, _name: &str) -> Option<Vec<String>> {
            None
        }
        fn descriptor(&self, _name: &str) -> Option<String> {
            None
        }
        fn start(&self, _name: &str) -> Result<(), u32> {
            Err(UNSUPPORTED)
        }
        fn stop(&self, _name: &str) -> Result<(), u32> {
            Err(UNSUPPORTED)
        }
        fn configure(&self, _name: &str, _start_type: Option<u32>, _binary_path: Option<&str>) -> Result<(), u32> {
            Err(UNSUPPORTED)
        }
        fn set_descriptor(&self, _name: &str, _sddl: &str) -> Result<(), u32> {
            Err(UNSUPPORTED)
        }
    }
}

#[cfg(test)]
pub(crate) mod fake {
    //! A service control manager for the checks: services are entries of a table, and every call that would
    //! change a real service is written down.

    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;

    #[derive(Clone, Debug)]
    pub struct Service {
        pub status: Status,
        pub config: Config,
        pub environment: Vec<String>,
        pub descriptor: String,
        /// What `start` answers; `Ok` also makes the service run.
        pub start: Result<(), u32>,
        /// What `stop` answers; `Ok` also makes the service stop, unless it refuses to.
        pub stop: Result<(), u32>,
        pub obeys_stop: bool,
        /// What a change of the configuration or of the descriptor answers.
        pub change: Result<(), u32>,
    }

    impl Service {
        pub fn running(binary_path: &str) -> Service {
            Service {
                status: Status { state: RunState::Running, exit_code: 0 },
                config: Config { binary_path: binary_path.to_string(), start_type: AUTO_START, account: "LocalSystem".to_string() },
                environment: vec!["DLP_SERVER_URL=https://dlp.example".to_string()],
                descriptor: HARDENED_SDDL.to_string(),
                start: Ok(()),
                stop: Ok(()),
                obeys_stop: true,
                change: Ok(()),
            }
        }
    }

    #[derive(Default)]
    pub struct Services {
        pub table: Mutex<BTreeMap<String, Service>>,
        pub calls: Mutex<Vec<String>>,
    }

    impl Services {
        pub fn with(services: &[(&str, Service)]) -> Services {
            let fake = Services::default();
            for (name, service) in services {
                fake.table.lock().unwrap().insert(name.to_string(), service.clone());
            }
            fake
        }

        /// Changes a service as somebody at the computer would.
        pub fn alter(&self, name: &str, change: impl FnOnce(&mut Service)) {
            change(self.table.lock().unwrap().get_mut(name).unwrap());
        }

        pub fn remove(&self, name: &str) {
            self.table.lock().unwrap().remove(name);
        }

        pub fn get(&self, name: &str) -> Service {
            self.table.lock().unwrap().get(name).unwrap().clone()
        }

        /// The calls made so far that would have changed a service; the list is emptied.
        pub fn take_calls(&self) -> Vec<String> {
            std::mem::take(&mut *self.calls.lock().unwrap())
        }

        fn note(&self, call: String) {
            self.calls.lock().unwrap().push(call);
        }
    }

    impl ServiceManager for Services {
        fn status(&self, name: &str) -> Status {
            self.table.lock().unwrap().get(name).map_or(Status { state: RunState::Missing, exit_code: 0 }, |service| service.status)
        }

        fn config(&self, name: &str) -> Option<Config> {
            self.table.lock().unwrap().get(name).map(|service| service.config.clone())
        }

        fn environment(&self, name: &str) -> Option<Vec<String>> {
            self.table.lock().unwrap().get(name).map(|service| service.environment.clone())
        }

        fn descriptor(&self, name: &str) -> Option<String> {
            self.table.lock().unwrap().get(name).map(|service| service.descriptor.clone())
        }

        fn start(&self, name: &str) -> Result<(), u32> {
            self.note(format!("start {name}"));
            let mut table = self.table.lock().unwrap();
            let service = table.get_mut(name).ok_or(DOES_NOT_EXIST)?;
            service.start?;
            service.status = Status { state: RunState::Running, exit_code: 0 };
            Ok(())
        }

        fn stop(&self, name: &str) -> Result<(), u32> {
            self.note(format!("stop {name}"));
            let mut table = self.table.lock().unwrap();
            let service = table.get_mut(name).ok_or(DOES_NOT_EXIST)?;
            service.stop?;
            if service.obeys_stop {
                service.status = Status { state: RunState::Stopped, exit_code: 0 };
            }
            Ok(())
        }

        fn configure(&self, name: &str, start_type: Option<u32>, binary_path: Option<&str>) -> Result<(), u32> {
            self.note(format!("configure {name} start_type={start_type:?} binary_path={binary_path:?}"));
            let mut table = self.table.lock().unwrap();
            let service = table.get_mut(name).ok_or(DOES_NOT_EXIST)?;
            service.change?;
            if let Some(start_type) = start_type {
                service.config.start_type = start_type;
            }
            if let Some(binary_path) = binary_path {
                service.config.binary_path = binary_path.to_string();
            }
            Ok(())
        }

        fn set_descriptor(&self, name: &str, sddl: &str) -> Result<(), u32> {
            self.note(format!("set_descriptor {name} {}", if sddl == HARDENED_SDDL { "hardened" } else { "released" }));
            let mut table = self.table.lock().unwrap();
            let service = table.get_mut(name).ok_or(DOES_NOT_EXIST)?;
            service.change?;
            service.descriptor = sddl.to_string();
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{Service, Services};
    use super::*;

    /// The descriptor Windows gives a new service, as `sc sdshow` prints it.
    const DEFAULT: &str = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)";
    /// The descriptor the C# agent put on its service.
    const OF_THE_CSHARP_AGENT: &str = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPWPDTLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;AU)";

    #[test]
    fn a_descriptor_that_lets_anybody_stop_the_service_is_loosened() {
        // The two descriptors of the self-test of the C# agent.
        assert!(weakened("D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPWPDTLOCRRC;;;IU)"));
        assert!(!weakened(OF_THE_CSHARP_AGENT));
        assert!(!weakened(HARDENED_SDDL));
        assert!(!weakened(RELEASED_SDDL));
        assert!(!weakened(DEFAULT));
        // Stop for authenticated users, everything for everyone, a change of configuration for the users group —
        // by short name, by full name, in lower case, with spaces.
        assert!(weakened("D:(A;;CCLCSWWPLOCRRC;;;AU)"));
        assert!(weakened("D:(A;;GA;;;WD)"));
        assert!(weakened("d:(a;;ccdclc;;;bu)"));
        assert!(weakened("D:(A;;CCLCSWRPWPDTLOCRRC;;;SY) (A;;0x20;;;S-1-5-11)"));
        assert!(weakened("O:SYG:SYD:(A;;CCLCSWLOCRRC;;;IU)(A;;SD;;;S-1-1-0)"));
        // A refusal is not a permission, and an administrator is not anybody.
        assert!(!weakened("D:(D;;RPWP;;;IU)(A;;CCLCSWLOCRRC;;;IU)"));
        assert!(!weakened("D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"));
        // The C# agent looked for the letters anywhere in the rights: «delete» followed by «query» read as
        // «change configuration» (…SD CC…). Neither is a right over the running of the service here.
        assert!(!weakened("D:(A;;RCCC;;;IU)"));
        // What is not understood is not called an attack.
        assert!(!weakened(""));
        assert!(!weakened("D:(A;;XXYY;;;IU)"));
        assert!(!weakened("sc.exe: access denied"));
    }

    #[test]
    fn descriptors_are_compared_by_what_they_grant() {
        assert!(same_access(HARDENED_SDDL, HARDENED_SDDL));
        // Another order, full names of the accounts, numbers for the rights, an audit list after the access list.
        assert!(same_access(
            HARDENED_SDDL,
            "O:SYG:SYD:(A;;CCLCSWLOCRRC;;;S-1-5-11)(A;;0x2018d;;;IU)(A;;CCLCSWRPWPDTLOCRRC;;;S-1-5-32-544)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-18)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)"
        ));
        assert!(!same_access(HARDENED_SDDL, RELEASED_SDDL));
        assert!(!same_access(HARDENED_SDDL, OF_THE_CSHARP_AGENT));
        assert!(!same_access(HARDENED_SDDL, DEFAULT));
        assert!(!same_access(HARDENED_SDDL, ""));
        assert!(!same_access("", ""));
        // The administrators may stop the hardened service but not reconfigure or delete it.
        let hardened = entries(HARDENED_SDDL).unwrap();
        let administrators = hardened.iter().find(|entry| entry.account == "BA").unwrap();
        assert_ne!(administrators.rights & STOP, 0);
        assert_eq!(administrators.rights & (CHANGE_CONFIG | DELETE | WRITE_DAC | WRITE_OWNER), 0);
        let system = hardened.iter().find(|entry| entry.account == "SY").unwrap();
        assert_eq!(system.rights & (CHANGE_CONFIG | WRITE_DAC), CHANGE_CONFIG | WRITE_DAC);
    }

    #[test]
    fn hardening_is_believed_only_when_the_descriptor_reads_back_hardened() {
        let services = Services::with(&[("UniversityDlpAgent", Service::running(r"C:\Program Files\UniversityDlp\dlp-agent.exe"))]);
        services.alter("UniversityDlpAgent", |service| service.descriptor = DEFAULT.to_string());
        assert!(harden(&services, "UniversityDlpAgent"));
        assert!(same_access(&services.get("UniversityDlpAgent").descriptor, HARDENED_SDDL));
        assert!(release(&services, "UniversityDlpAgent"));
        assert!(same_access(&services.get("UniversityDlpAgent").descriptor, RELEASED_SDDL));
        // Without the right to rewrite the descriptor nothing changes, and that is what is answered.
        services.alter("UniversityDlpAgent", |service| service.change = Err(ACCESS_DENIED));
        assert!(!harden(&services, "UniversityDlpAgent"));
        assert!(!harden(&services, "NoSuchService"));
    }

    /// The calls that only read are made against the real manager: a service every Windows has, and one that
    /// does not exist. Nothing is changed.
    #[cfg(windows)]
    #[test]
    fn the_manager_of_this_computer_answers_about_a_real_service_and_a_missing_one() {
        let services = system();
        let known = "EventLog";
        let status = services.status(known);
        assert_eq!(status.state, RunState::Running);
        let config = services.config(known).unwrap();
        assert!(config.binary_path.to_lowercase().contains("svchost"), "{}", config.binary_path);
        assert_eq!(config.start_type, AUTO_START);
        assert!(!config.account.is_empty());
        // The configuration is the one of the registry key, which an administrator can write: the path as it is
        // kept there, with its variable, not as the manager spells it out.
        let key = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE).open_subkey(r"SYSTEM\CurrentControlSet\Services\EventLog").unwrap();
        assert_eq!(config.binary_path, key.get_value::<String, _>("ImagePath").unwrap());
        assert_eq!(config.account, key.get_value::<String, _>("ObjectName").unwrap());
        assert!(services.environment(known).is_some());
        let descriptor = services.descriptor(known).unwrap();
        let granted = entries(&descriptor).unwrap_or_default();
        assert!(granted.iter().any(|entry| entry.account == "BA" && entry.rights & STOP != 0), "{descriptor}");

        let missing = "UniversityDlpNoSuchService";
        assert_eq!(services.status(missing).state, RunState::Missing);
        assert_eq!(services.config(missing), None);
        assert_eq!(services.environment(missing), None);
        assert_eq!(services.descriptor(missing), None);
        assert_eq!(services.start(missing), Err(DOES_NOT_EXIST));
        assert_eq!(services.stop(missing), Err(DOES_NOT_EXIST));
        assert_eq!(services.configure(missing, Some(AUTO_START), None), Err(DOES_NOT_EXIST));
        assert_eq!(services.set_descriptor(missing, HARDENED_SDDL), Err(DOES_NOT_EXIST));
        assert!(!harden_service(missing));
        assert!(!release_service(missing));
    }
}
