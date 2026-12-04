//! Processes as the recording needs them: the agent a capture helper belongs to, the helpers the agent keeps,
//! and the start of this program in another of its modes inside a logon session (the capture helper, the probe
//! of the idle time).

use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::time::Duration;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{FILETIME, HANDLE, WAIT_OBJECT_0};
use windows::Win32::Security::{DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenSessionId, TOKEN_ACCESS_MASK, TOKEN_DUPLICATE};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess, OpenProcessToken, TerminateProcess, WaitForSingleObject,
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, STARTUPINFOW,
};

use crate::win::{os_error, wide, Handle};

/// All the access a token can give, whatever that is for the caller (MAXIMUM_ALLOWED).
const MAXIMUM_ALLOWED: TOKEN_ACCESS_MASK = TOKEN_ACCESS_MASK(0x0200_0000);

/// What the helper needs to run; nothing else of the environment of the agent (the enrolment token, for one)
/// is handed to a process on the desktop of a person.
const INHERITED: [&str; 10] = ["SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "PATH", "TEMP", "TMP", "PROGRAMFILES", "PROGRAMDATA", "DLP_WATCH_CPU_PERCENT", "DLP_CLIPBOARD_HISTORY"];

/// Another process, held by a handle: the handle keeps naming that process even after its number is used again.
pub struct Process {
    handle: Handle,
}

impl Process {
    /// Opens a running process to watch for its end.
    pub fn open(id: u32) -> io::Result<Process> {
        // SAFETY: plain values in, a handle out, owned by the result.
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, false, id) }.map_err(os_error)?;
        Ok(Process { handle: Handle(handle) })
    }

    /// Waits for the process to end; true when it has.
    pub fn wait(&self, time: Duration) -> bool {
        // SAFETY: the handle is valid while `self` lives.
        unsafe { WaitForSingleObject(self.handle.0, u32::try_from(time.as_millis()).unwrap_or(u32::MAX - 1)) == WAIT_OBJECT_0 }
    }

    pub fn exited(&self) -> bool {
        self.wait(Duration::ZERO)
    }

    /// The code the process ended with; `None` while it runs.
    pub fn exit_code(&self) -> Option<i32> {
        if !self.exited() {
            return None;
        }
        let mut code = 0u32;
        // SAFETY: the handle is valid; `code` is a valid place for the answer.
        unsafe { GetExitCodeProcess(self.handle.0, &mut code) }.ok().map(|()| code as i32)
    }

    pub fn kill(&self) {
        // SAFETY: the handle is valid; ending a process that has ended already fails harmlessly.
        unsafe {
            let _ = TerminateProcess(self.handle.0, u32::MAX);
        }
    }
}

fn span(time: FILETIME) -> Duration {
    Duration::from_nanos(((u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)) * 100)
}

/// The processor time this process has used so far, in the kernel and outside it.
pub(crate) fn own_processor_time() -> Duration {
    let (mut created, mut ended, mut kernel, mut user) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
    // SAFETY: the pseudo-handle of this process needs no closing; the four places are valid.
    match unsafe { GetProcessTimes(GetCurrentProcess(), &mut created, &mut ended, &mut kernel, &mut user) } {
        Ok(()) => span(kernel) + span(user),
        Err(_) => Duration::ZERO,
    }
}

/// The environment of a helper as Windows takes it: «NAME=value» in the order of the names, each closed by a
/// zero, the whole by one more. `data_root`: the data folder, for a helper that works in it.
fn environment(data_root: Option<&Path>) -> Vec<u16> {
    let mut variables: Vec<(String, OsString)> = INHERITED
        .iter()
        .filter_map(|name| Some((name.to_string(), std::env::var_os(name).filter(|value| !value.is_empty())?)))
        .chain(data_root.map(|root| ("DLP_AGENT_DATA".to_string(), root.as_os_str().to_owned())))
        .collect();
    variables.sort_by_key(|(name, _)| name.to_uppercase());
    let mut block = Vec::new();
    for (name, value) in variables {
        let mut line = OsString::from(name);
        line.push("=");
        line.push(value);
        block.extend(wide(line));
    }
    block.push(0);
    block
}

/// Starts the capture helper (this same program with `--capture-session`) inside a logon session.
pub(crate) fn start_helper(session: u32, data_root: &Path) -> io::Result<Process> {
    start_in_session(session, &format!("--capture-session {}", std::process::id()), Some(data_root))
}

/// Starts this same program with the arguments given inside a logon session.
///
/// The helper gets a copy of the token of the agent itself. For another session the copy is moved there first:
/// the helper then runs as the system on the desktop of that person, where it can read the screen and where the
/// person cannot end it without the rights of an administrator. Moving a token to a session needs a privilege
/// (SeTcbPrivilege) that a service running as the system holds; an agent started by a person starts the helper
/// in its own session with its own rights.
pub fn start_in_session(session: u32, arguments: &str, data_root: Option<&Path>) -> io::Result<Process> {
    let program = std::env::current_exe()?;
    let directory = program.parent().map(Path::to_path_buf).unwrap_or_default();
    let mut command_line = OsString::from("\"");
    command_line.push(&program);
    command_line.push(format!("\" {arguments}"));
    let mut command_line = wide(command_line);
    let environment = environment(data_root);
    // No console window appears on the desktop of the person; the interactive desktop is named because a service
    // has none of its own.
    let mut desktop = wide("winsta0\\default");
    let directory = wide(&directory);
    let startup = STARTUPINFOW { cb: std::mem::size_of::<STARTUPINFOW>() as u32, lpDesktop: PWSTR(desktop.as_mut_ptr()), ..Default::default() };
    let mut created = PROCESS_INFORMATION::default();
    // SAFETY: every handle is owned by a `Handle` and closed; the texts end with a zero and outlive the call; the
    // command line is a buffer Windows may write to, as it asks.
    unsafe {
        let mut own = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &mut own).map_err(os_error)?;
        let own = Handle(own);
        let mut token = HANDLE::default();
        DuplicateTokenEx(own.0, MAXIMUM_ALLOWED, None, SecurityImpersonation, TokenPrimary, &mut token).map_err(os_error)?;
        let token = Handle(token);
        if session != crate::wts::current() {
            SetTokenInformation(token.0, TokenSessionId, std::ptr::from_ref(&session).cast(), std::mem::size_of::<u32>() as u32).map_err(os_error)?;
        }
        CreateProcessAsUserW(
            Some(token.0),
            PCWSTR::null(),
            Some(PWSTR(command_line.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            Some(environment.as_ptr().cast()),
            PCWSTR(directory.as_ptr()),
            &startup,
            &mut created,
        )
        .map_err(os_error)?;
        drop(Handle(created.hThread));
        Ok(Process { handle: Handle(created.hProcess) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_helper_is_given_the_data_folder_and_nothing_secret_of_the_agent() {
        std::env::set_var("DLP_ENROLLMENT_TOKEN", "must not travel");
        let block = environment(Some(Path::new("C:\\ProgramData\\UniversityDlp")));
        let bare = environment(None);
        std::env::remove_var("DLP_ENROLLMENT_TOKEN");
        // A helper that does not work in the data folder (the probe of the idle time) is not told where it is.
        assert!(!String::from_utf16_lossy(&bare).contains("DLP_AGENT_DATA") && bare.len() < block.len());
        assert_eq!(&bare[bare.len() - 2..], [0, 0]);
        assert_eq!(&block[block.len() - 2..], [0, 0], "the block ends with an empty line");
        let lines: Vec<String> = block[..block.len() - 2].split(|unit| *unit == 0).map(String::from_utf16_lossy).collect();
        assert!(lines.contains(&"DLP_AGENT_DATA=C:\\ProgramData\\UniversityDlp".to_string()));
        assert!(lines.iter().any(|line| line.to_uppercase().starts_with("SYSTEMROOT=")));
        let names: Vec<String> = lines.iter().map(|line| line.split('=').next().unwrap_or("").to_uppercase()).collect();
        assert!(names.iter().all(|name| name == "DLP_AGENT_DATA" || INHERITED.contains(&name.as_str())), "{names:?}");
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted, "Windows wants the names in order");
    }

    #[test]
    fn this_process_is_seen_running_and_its_processor_time_only_grows() {
        let own = Process::open(std::process::id()).unwrap();
        assert!(!own.exited());
        assert_eq!(own.exit_code(), None);
        let before = own_processor_time();
        let mut busy = 0u64;
        for n in 0..20_000_000u64 {
            busy = busy.wrapping_mul(31).wrapping_add(n);
        }
        assert!(std::hint::black_box(busy) != 1);
        assert!(own_processor_time() >= before);
        assert!(Process::open(0).is_err(), "the idle process cannot be watched");
    }
}
