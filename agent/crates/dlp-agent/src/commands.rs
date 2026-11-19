//! PV-07 (ТЗ 2.1, 7.17, «Ж»): the commands of PowerShell and of the command line of privileged accounts. The server
//! names those accounts with the policies («commands»: the list of «Пользователи и роли → Привилегированные»); while the
//! list is not empty the agent reads two journals of Windows from where it stopped:
//!
//! - Microsoft-Windows-PowerShell/Operational, event 4104: the text of every script block PowerShell runs. The agent, a
//!   service of the system, switches this logging on (the policy «Turn on PowerShell Script Block Logging»);
//! - Security, event 4688: a new process with its command line, for programs started from cmd.exe, powershell.exe or
//!   pwsh.exe and for those shells themselves. It needs the audit of process creation with the command line, set by
//!   the group policy of the domain; without it the journal has no such events and nothing is sent from it.
//!
//! Each command of a listed account becomes «command.executed». Values that look like passwords are masked and a
//! command is cut at 2000 characters; nothing of it is written to the journal of the agent.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde_json::{json, Value};

use dlp_core::stop::StopToken;
use dlp_core::{fsx, Emit};

use crate::printing::{attribute, element, unescape};

pub const POWERSHELL: &str = "Microsoft-Windows-PowerShell/Operational";
pub const SECURITY: &str = "Security";
/// How often the journals are read.
const LOOK: Duration = Duration::from_secs(5);
/// At most this many events of a journal are read in one look.
const BATCH: usize = 200;
/// A command longer than this is cut.
const LIMIT: usize = 2000;

/// The accounts whose commands are registered, in the form events are matched in (lower case, no domain).
pub type Accounts = Arc<RwLock<Vec<String>>>;

/// The account part of «DOMAIN\user» or «user@domain», lower case.
pub fn account_name(value: &str) -> String {
    let value = value.trim();
    let value = value.rsplit(['\\', '/']).next().unwrap_or(value);
    let value = value.split('@').next().unwrap_or(value);
    value.to_lowercase()
}

/// The list the server sends with the policies: «commands»: {«accounts»: [...]}.
pub fn parse_accounts(answer: &Value) -> Vec<String> {
    answer
        .get("commands")
        .and_then(|commands| commands.get("accounts"))
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_str).map(account_name).filter(|name| !name.is_empty()).collect())
        .unwrap_or_default()
}

/// One command, as a journal tells it.
#[derive(Debug, Default, PartialEq)]
pub struct Command {
    pub record: u64,
    pub at: String,
    /// powershell | cmd | process
    pub shell: String,
    pub text: String,
    pub program: String,
    pub parent: String,
    /// The account as the journal names it: «DOMAIN\user», or a SID that is still to be resolved.
    pub user: String,
}

/// The value of «<Data Name="name">…</Data>».
fn data(xml: &str, name: &str) -> Option<String> {
    let key = format!("<Data Name=\"{name}\"");
    let start = xml.find(&key)? + key.len();
    let rest = &xml[start..];
    if rest.starts_with("/>") {
        return Some(String::new());
    }
    let open = rest.find('>')? + 1;
    let end = rest[open..].find("</Data>")?;
    Some(unescape(&rest[open..open + end]))
}

fn program(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_lowercase()
}

const SHELLS: [&str; 3] = ["cmd.exe", "powershell.exe", "pwsh.exe"];

/// Reads event 4104 of PowerShell or 4688 of the security journal; None for anything else and for a process that has
/// nothing to do with a shell.
pub fn parse(xml: &str) -> Option<Command> {
    let record = element(xml, "EventRecordID")?.trim().parse().ok()?;
    let at = attribute(xml, "TimeCreated", "SystemTime").map(unescape).unwrap_or_default();
    match element(xml, "EventID")?.trim() {
        "4104" => {
            let text = data(xml, "ScriptBlockText")?;
            Some(Command {
                record,
                at,
                shell: "powershell".into(),
                text,
                program: data(xml, "Path").map(|path| program(&path)).unwrap_or_default(),
                parent: String::new(),
                user: attribute(xml, "Security", "UserID").unwrap_or_default().to_string(),
            })
        }
        "4688" => {
            let new = data(xml, "NewProcessName").unwrap_or_default();
            let parent = data(xml, "ParentProcessName").unwrap_or_default();
            let (new, parent) = (program(&new), program(&parent));
            let shell = if SHELLS.contains(&new.as_str()) {
                if new == "cmd.exe" { "cmd" } else { "powershell" }
            } else if SHELLS.contains(&parent.as_str()) {
                "process"
            } else {
                return None;
            };
            let domain = data(xml, "SubjectDomainName").unwrap_or_default();
            let name = data(xml, "SubjectUserName").unwrap_or_default();
            Some(Command {
                record,
                at,
                shell: shell.into(),
                text: data(xml, "CommandLine").unwrap_or_default(),
                program: new,
                parent,
                user: if domain.is_empty() { name } else { format!("{domain}\\{name}") },
            })
        }
        _ => None,
    }
}

/// Hides what looks like a password in a command: «-Password x», «/p:x», «password=x», a string turned into a secure
/// string. The rest of the command stays as typed.
pub fn mask(command: &str) -> String {
    let mut words: Vec<String> = Vec::new();
    let mut hide_next = false;
    for word in command.split(' ') {
        let lower = word.to_lowercase();
        if hide_next && !word.is_empty() {
            words.push("***".into());
            hide_next = false;
            continue;
        }
        let flag = lower.trim_start_matches(['-', '/']);
        if (lower.starts_with('-') || lower.starts_with('/'))
            && ["password", "pass", "pwd", "p", "secret", "token", "key", "credential"].contains(&flag.trim_end_matches(':'))
            && !flag.contains(':')
        {
            words.push(word.to_string());
            hide_next = true;
            continue;
        }
        if let Some(at) = ["password=", "pwd=", "pass=", "secret=", "token=", "/p:", "-p:"].iter().find_map(|key| lower.find(key).map(|at| at + key.len())) {
            words.push(format!("{}***", &word[..at]));
            continue;
        }
        if lower.contains("convertto-securestring") {
            hide_next = true;
        }
        words.push(word.to_string());
    }
    words.join(" ")
}

fn cut(text: &str) -> (String, bool) {
    let mut out: String = text.chars().take(LIMIT).collect();
    let cut = out.len() < text.len();
    if cut {
        out.push('…');
    }
    (out, cut)
}

pub fn details(command: &Command, user: &str) -> Value {
    let (text, truncated) = cut(&mask(command.text.trim()));
    json!({
        "shell": command.shell,
        "command": text,
        "command_truncated": truncated,
        "program": command.program,
        "parent_program": command.parent,
        "account": user,
        "executed_at": command.at,
        "journal_record": command.record,
    })
}

/// Where the journals are read from: Windows, or a script in the tests.
pub trait Journals: Send + Sync {
    /// Switches the logging of PowerShell script blocks on; true when it was off.
    fn enable_powershell(&self) -> Result<bool, String>;
    fn read(&self, channel: &str, query: &str, newest_first: bool, limit: usize) -> Result<Vec<String>, String>;
    /// «DOMAIN\user» of a SID.
    fn account(&self, sid: &str) -> Option<String>;
}

fn cursor_file(root: &Path, channel: &str) -> PathBuf {
    root.join(if channel == SECURITY { "commands-security.txt" } else { "commands-powershell.txt" })
}

fn query(channel: &str, after: u64) -> String {
    let id = if channel == SECURITY { 4688 } else { 4104 };
    format!("*[System[(EventID={id}) and (EventRecordID > {after})]]")
}

/// Reads the journals until `stop`, while the server names at least one privileged account.
pub fn run(root: PathBuf, journals: Arc<dyn Journals>, accounts: Accounts, emit: Emit, stop: &StopToken) {
    let mut cursors: Vec<(&str, Option<u64>)> = vec![(POWERSHELL, None), (SECURITY, None)];
    let mut enabled = false;
    let mut reported = false;
    while !stop.wait(LOOK) {
        let listed = accounts.read().map(|list| list.clone()).unwrap_or_default();
        if listed.is_empty() {
            continue;
        }
        if !enabled {
            match journals.enable_powershell() {
                Ok(switched) => {
                    if switched {
                        log::info!("The logging of PowerShell script blocks was switched on (PV-07)");
                    }
                    enabled = true;
                }
                Err(error) => {
                    if !reported {
                        log::warn!("The logging of PowerShell script blocks cannot be switched on: {error}");
                        emit("agent.capability_error", json!({"channel": "command", "reason": "powershell_logging_unavailable"}), None);
                        reported = true;
                    }
                }
            }
        }
        for (channel, cursor) in cursors.iter_mut() {
            let path = cursor_file(&root, channel);
            let start = match cursor {
                Some(record) => *record,
                None => {
                    // The first look: commands run before the agent are not its business.
                    let known = std::fs::read_to_string(&path).ok().and_then(|text| text.trim().parse().ok());
                    let newest = || {
                        journals.read(channel, "*", true, 1).ok().and_then(|events| events.first().and_then(|xml| element(xml, "EventRecordID")?.trim().parse().ok()))
                    };
                    match known.or_else(newest) {
                        Some(record) => {
                            *cursor = Some(record);
                            record
                        }
                        None => continue, // the journal cannot be read (Security needs the rights of the service)
                    }
                }
            };
            let Ok(events) = journals.read(channel, &query(channel, start), false, BATCH) else { continue };
            let mut last = start;
            for xml in &events {
                let Some(command) = parse(xml) else {
                    if let Some(record) = element(xml, "EventRecordID").and_then(|text| text.trim().parse().ok()) {
                        last = last.max(record);
                    }
                    continue;
                };
                last = last.max(command.record);
                let user = if command.user.starts_with("S-1-") { journals.account(&command.user).unwrap_or_else(|| command.user.clone()) } else { command.user.clone() };
                if !listed.contains(&account_name(&user)) {
                    continue;
                }
                emit("command.executed", details(&command, &user), None);
            }
            if last > start {
                *cursor = Some(last);
                if let Err(error) = fsx::atomic_write(&path, last.to_string().as_bytes()) {
                    log::warn!("The position in the journal of commands cannot be kept ({})", error.kind());
                }
            }
        }
    }
}

#[cfg(windows)]
pub use windows_journals::WindowsJournals;

#[cfg(windows)]
mod windows_journals {
    use windows::core::{HSTRING, PWSTR};
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE};
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    use super::Journals;

    const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging";

    /// The journals of this computer.
    pub struct WindowsJournals;

    impl Journals for WindowsJournals {
        fn enable_powershell(&self) -> Result<bool, String> {
            let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
            if let Ok(key) = machine.open_subkey_with_flags(POLICY, KEY_READ) {
                if key.get_value::<u32, _>("EnableScriptBlockLogging").ok() == Some(1) {
                    return Ok(false);
                }
            }
            let (key, _) = machine.create_subkey_with_flags(POLICY, KEY_WRITE).map_err(|error| error.to_string())?;
            key.set_value("EnableScriptBlockLogging", &1u32).map_err(|error| error.to_string())?;
            Ok(true)
        }

        fn read(&self, channel: &str, query: &str, newest_first: bool, limit: usize) -> Result<Vec<String>, String> {
            crate::printing::read_channel(channel, query, newest_first, limit)
        }

        fn account(&self, sid: &str) -> Option<String> {
            // SAFETY: the SID is converted into a buffer the system allocates and freed with LocalFree; the lookup writes
            // at most the lengths it is given.
            unsafe {
                let mut binary = PSID::default();
                ConvertStringSidToSidW(&HSTRING::from(sid), &mut binary).ok()?;
                let mut name = [0u16; 256];
                let mut domain = [0u16; 256];
                let (mut name_length, mut domain_length) = (name.len() as u32, domain.len() as u32);
                let mut kind = SID_NAME_USE::default();
                let found = LookupAccountSidW(None, binary, Some(PWSTR(name.as_mut_ptr())), &mut name_length, Some(PWSTR(domain.as_mut_ptr())), &mut domain_length, &mut kind);
                let _ = LocalFree(Some(HLOCAL(binary.0)));
                found.ok()?;
                let name = String::from_utf16_lossy(&name[..name_length as usize]);
                let domain = String::from_utf16_lossy(&domain[..domain_length as usize]);
                Some(if domain.is_empty() { name } else { format!("{domain}\\{name}") })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn powershell(record: u64, text: &str, sid: &str) -> String {
        format!(
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-PowerShell"/><EventID>4104</EventID><TimeCreated SystemTime="2026-11-19T08:00:00.0000000Z"/><EventRecordID>{record}</EventRecordID><Channel>Microsoft-Windows-PowerShell/Operational</Channel><Security UserID="{sid}"/></System><EventData><Data Name="MessageNumber">1</Data><Data Name="MessageTotal">1</Data><Data Name="ScriptBlockText">{text}</Data><Data Name="ScriptBlockId">x</Data><Data Name="Path"/></EventData></Event>"#
        )
    }

    fn process(record: u64, new: &str, parent: &str, command: &str, user: &str) -> String {
        format!(
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4688</EventID><TimeCreated SystemTime="2026-11-19T08:01:00.0000000Z"/><EventRecordID>{record}</EventRecordID><Channel>Security</Channel></System><EventData><Data Name="SubjectUserSid">S-1-5-21-1</Data><Data Name="SubjectUserName">{user}</Data><Data Name="SubjectDomainName">KAZTBU</Data><Data Name="NewProcessName">{new}</Data><Data Name="CommandLine">{command}</Data><Data Name="ParentProcessName">{parent}</Data></EventData></Event>"#
        )
    }

    #[test]
    fn commands_are_read_from_both_journals() {
        let script = parse(&powershell(7, "Get-ADUser -Filter * | Export-Csv C:\\temp\\users.csv &amp; whoami", "S-1-5-21-9")).unwrap();
        assert_eq!((script.shell.as_str(), script.record, script.user.as_str()), ("powershell", 7, "S-1-5-21-9"));
        assert_eq!(script.text, "Get-ADUser -Filter * | Export-Csv C:\\temp\\users.csv & whoami");
        let started = parse(&process(9, r"C:\Windows\System32\robocopy.exe", r"C:\Windows\System32\cmd.exe", r"robocopy D:\data \\nas\share /E", "a.admin")).unwrap();
        assert_eq!((started.shell.as_str(), started.program.as_str(), started.parent.as_str(), started.user.as_str()), ("process", "robocopy.exe", "cmd.exe", "KAZTBU\\a.admin"));
        let shell = parse(&process(10, r"C:\Windows\System32\cmd.exe", r"C:\Windows\explorer.exe", "cmd.exe /c dir", "a.admin")).unwrap();
        assert_eq!(shell.shell, "cmd");
        // A process that has nothing to do with a shell is not a command.
        assert!(parse(&process(11, r"C:\Program Files\App\app.exe", r"C:\Windows\explorer.exe", "app.exe", "a.admin")).is_none());
        assert!(parse("<Event><System><EventID>307</EventID><EventRecordID>1</EventRecordID></System></Event>").is_none());
    }

    #[test]
    fn passwords_in_commands_are_masked_and_long_commands_cut() {
        assert_eq!(mask("net user ivanov /add /p:Secret123"), "net user ivanov /add /p:***");
        assert_eq!(mask("Connect-Server -Password Qwerty12 -Name db"), "Connect-Server -Password *** -Name db");
        assert_eq!(mask("sqlcmd -S db -U sa -P Secret!"), "sqlcmd -S db -U sa -P ***");
        assert_eq!(mask("curl https://x/?token=abc&x=1"), "curl https://x/?token=***");
        assert_eq!(mask("ConvertTo-SecureString Pa55word -AsPlainText"), "ConvertTo-SecureString *** -AsPlainText");
        assert_eq!(mask("Get-Process -Name explorer"), "Get-Process -Name explorer");
        let long = "x".repeat(LIMIT + 10);
        let (text, cut) = cut(&long);
        assert!(cut && text.chars().count() == LIMIT + 1);
    }

    #[test]
    fn accounts_come_with_the_policies_in_the_form_events_are_matched_in() {
        let answer = json!({"commands": {"accounts": ["KAZTBU\\A.Admin", "root@kaztbu.local", ""]}});
        assert_eq!(parse_accounts(&answer), ["a.admin", "root"]);
        assert!(parse_accounts(&json!({})).is_empty());
    }

    struct Script {
        powershell: Mutex<Vec<String>>,
        security: Mutex<Vec<String>>,
    }

    impl Journals for Script {
        fn enable_powershell(&self) -> Result<bool, String> {
            Ok(true)
        }
        fn read(&self, channel: &str, query: &str, newest_first: bool, _limit: usize) -> Result<Vec<String>, String> {
            let events = if channel == POWERSHELL { self.powershell.lock().unwrap().clone() } else { self.security.lock().unwrap().clone() };
            if newest_first {
                return Ok(events.last().cloned().into_iter().collect());
            }
            let after: u64 = query.split("EventRecordID > ").nth(1).and_then(|rest| rest.trim_end_matches(")]]").parse().ok()).unwrap_or(0);
            Ok(events.into_iter().filter(|xml| element(xml, "EventRecordID").and_then(|t| t.trim().parse::<u64>().ok()).unwrap_or(0) > after).collect())
        }
        fn account(&self, sid: &str) -> Option<String> {
            (sid == "S-1-5-21-9").then(|| "KAZTBU\\a.admin".to_string())
        }
    }

    #[test]
    fn only_commands_of_listed_accounts_run_after_the_start_are_sent() {
        let root = std::env::temp_dir().join(format!("dlp-commands-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let journals = Arc::new(Script {
            powershell: Mutex::new(vec![powershell(1, "old command", "S-1-5-21-9")]),
            security: Mutex::new(vec![process(1, r"C:\x\cmd.exe", r"C:\x\explorer.exe", "cmd", "a.admin")]),
        });
        let accounts: Accounts = Arc::new(RwLock::new(vec!["a.admin".into()]));
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = seen.clone();
        let emit: Emit = Arc::new(move |kind: &str, details: Value, _| sink.lock().unwrap().push(format!("{kind}:{}:{}", details["account"].as_str().unwrap_or(""), details["command"].as_str().unwrap_or(""))));
        let stop = StopToken::new();
        let runner = {
            let (root, journals, accounts, stop) = (root.clone(), journals.clone(), accounts.clone(), stop.clone());
            std::thread::spawn(move || run(root, journals, accounts, emit, &stop))
        };
        std::thread::sleep(Duration::from_millis(6500)); // the first look takes the newest records as the start
        journals.powershell.lock().unwrap().push(powershell(2, "Remove-Item -Recurse D:\\data", "S-1-5-21-9"));
        journals.powershell.lock().unwrap().push(powershell(3, "Get-Date", "S-1-5-21-8")); // not listed
        journals.security.lock().unwrap().push(process(2, r"C:\x\net.exe", r"C:\x\cmd.exe", "net user x /add /p:Pw1", "a.admin"));
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while seen.lock().unwrap().len() < 2 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        stop.stop();
        runner.join().unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(*seen.lock().unwrap(), ["command.executed:KAZTBU\\a.admin:Remove-Item -Recurse D:\\data", "command.executed:KAZTBU\\a.admin:net user x /add /p:***"]);
    }
}
