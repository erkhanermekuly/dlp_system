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
//!
//! What would silence this channel is an attempt on the protection («agent.tamper.*»): a journal cleared, and the
//! logging of script blocks switched off after the agent switched it on — it is switched on again.

use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use dlp_core::stop::StopToken;
use dlp_core::{fsx, Emit};

use crate::printing::{attribute, element, newest_record, record_number, unescape};

pub const POWERSHELL: &str = "Microsoft-Windows-PowerShell/Operational";
pub const SECURITY: &str = "Security";
/// How often the journals are read.
const LOOK: Duration = Duration::from_secs(5);
/// How often the logging of script blocks is looked at again once it is on: a group policy or an administrator of
/// the computer may have switched it off since.
const RECHECK: Duration = Duration::from_secs(60);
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
    let record = record_number(xml)?;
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
        // The names looked for are Latin, and only Latin letters change here: every position found in the lower case
        // is the same in the word. A full lower case changes the length of some letters (İ, the sign of the kelvin),
        // and a position taken from it cut the word at the wrong place, or past its end.
        let lower = word.to_ascii_lowercase();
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
    let mut reader = Reader::new(root, journals, emit);
    while !stop.wait(LOOK) {
        let listed = accounts.read().map(|list| list.clone()).unwrap_or_default();
        if listed.is_empty() {
            continue;
        }
        reader.look(&listed, Instant::now());
    }
}

/// What the reading of the journals keeps from one look to the next.
struct Reader {
    root: PathBuf,
    journals: Arc<dyn Journals>,
    emit: Emit,
    /// The number of the last record read from each journal; `None` until a look found where to begin.
    cursors: Vec<(&'static str, Option<u64>)>,
    /// The logging of script blocks was found on, or switched on, at least once.
    logging_on: bool,
    /// When it was last found on; it is looked at again after [`RECHECK`].
    logging_seen: Option<Instant>,
    /// What is wrong with the logging now was told: once, until it is right again.
    logging_told: bool,
}

impl Reader {
    fn new(root: PathBuf, journals: Arc<dyn Journals>, emit: Emit) -> Reader {
        Reader { root, journals, emit, cursors: vec![(POWERSHELL, None), (SECURITY, None)], logging_on: false, logging_seen: None, logging_told: false }
    }

    /// One look at both journals for the commands of the listed accounts.
    fn look(&mut self, listed: &[String], now: Instant) {
        self.keep_logging_on(now);
        for index in 0..self.cursors.len() {
            self.read_journal(index, listed);
        }
    }

    /// The commands of PowerShell are in the journal only while the logging of script blocks is on: switched on at
    /// the first look, it is kept on. Switched off afterwards, it is switched on again and the attempt is reported.
    fn keep_logging_on(&mut self, now: Instant) {
        if self.logging_seen.is_some_and(|seen| now.saturating_duration_since(seen) < RECHECK) {
            return;
        }
        match self.journals.enable_powershell() {
            Ok(switched) => {
                if switched && self.logging_on && !self.logging_told {
                    log::warn!("The logging of PowerShell script blocks had been switched off: it was switched on again (PV-07)");
                    dlp_protect::tamper(&self.emit, "logging_disabled", json!({"channel": "command", "journal": POWERSHELL, "restored": true}));
                } else if switched {
                    log::info!("The logging of PowerShell script blocks was switched on (PV-07)");
                }
                self.logging_on = true;
                self.logging_told = false;
                self.logging_seen = Some(now);
            }
            Err(error) => {
                if !self.logging_told {
                    log::warn!("The logging of PowerShell script blocks cannot be switched on: {error}");
                    if self.logging_on {
                        // It was on: somebody switched it off since and keeps the agent from switching it on.
                        dlp_protect::tamper(&self.emit, "logging_disabled", json!({"channel": "command", "journal": POWERSHELL, "restored": false}));
                    } else {
                        (self.emit)("agent.capability_error", json!({"channel": "command", "reason": "powershell_logging_unavailable"}), None);
                    }
                    self.logging_told = true;
                }
            }
        }
    }

    /// The number of the newest record of a journal, 0 for an empty one.
    fn newest(&self, channel: &str) -> Result<u64, String> {
        newest_record(self.journals.read(channel, "*", true, 1))
    }

    fn read_journal(&mut self, index: usize, listed: &[String]) {
        let (channel, cursor) = self.cursors[index];
        let start = match cursor {
            Some(record) => record,
            None => {
                // The first look: commands run before the agent are not its business.
                let known = std::fs::read_to_string(cursor_file(&self.root, channel)).ok().and_then(|text| text.trim().parse().ok());
                // Neither kept nor readable: the journal cannot be read (Security needs the rights of the service).
                let Some(record) = known.or_else(|| self.newest(channel).ok()) else { return };
                self.cursors[index].1 = Some(record);
                record
            }
        };
        let Ok(events) = self.journals.read(channel, &query(channel, start), false, BATCH) else { return };
        if events.is_empty() {
            if self.cleared(index, start) {
                // What came into the journal since it was cleared is read at once.
                self.read_journal(index, listed);
            }
            return;
        }
        let mut last = start;
        for xml in &events {
            // A record that cannot be handled is passed over: it stops neither this thread nor the reading after it,
            // and it is not read again at every look.
            if std::panic::catch_unwind(AssertUnwindSafe(|| self.report(xml, listed))).is_err() {
                log::warn!("A record of the journal {channel} could not be handled: it is passed over");
            }
            if let Some(record) = record_number(xml) {
                last = last.max(record);
            }
        }
        if last > start {
            self.move_to(index, last);
        }
    }

    /// The command of one record, sent when its account is listed.
    fn report(&self, xml: &str, listed: &[String]) {
        let Some(command) = parse(xml) else { return };
        let user = if command.user.starts_with("S-1-") { self.journals.account(&command.user).unwrap_or_else(|| command.user.clone()) } else { command.user.clone() };
        if listed.contains(&account_name(&user)) {
            (self.emit)("command.executed", details(&command, &user), None);
        }
    }

    /// A journal whose newest record lies below the position kept was cleared (wevtutil cl, the Event Viewer): its
    /// records are numbered from 1 again, and asking for those after the position would find nothing for weeks. The
    /// commands it held are gone: an attempt on the protection. The journal is read again from its beginning.
    fn cleared(&mut self, index: usize, position: u64) -> bool {
        let channel = self.cursors[index].0;
        if position == 0 {
            return false;
        }
        match self.newest(channel) {
            Ok(newest) if newest < position => {
                log::warn!("The journal {channel} was cleared: it is read again from its beginning (PV-07)");
                dlp_protect::tamper(&self.emit, "journal_cleared", json!({"channel": "command", "journal": channel, "position": position, "newest": newest}));
                self.move_to(index, 0);
                true
            }
            _ => false,
        }
    }

    fn move_to(&mut self, index: usize, record: u64) {
        let channel = self.cursors[index].0;
        self.cursors[index].1 = Some(record);
        if let Err(error) = fsx::atomic_write(&cursor_file(&self.root, channel), record.to_string().as_bytes()) {
            log::warn!("The position in the journal of commands cannot be kept ({})", error.kind());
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

    /// Letters whose lower case is longer or shorter than they are (İ, the sign of the kelvin) before a password:
    /// the password is still hidden, and the command is cut where the word really is.
    #[test]
    fn letters_that_change_their_length_in_lower_case_do_not_break_the_masking() {
        assert_eq!(mask("cmd /c echo İİİİİİİİİİpassword=x"), "cmd /c echo İİİİİİİİİİpassword=***");
        assert_eq!(mask("\u{212A}\u{212A}\u{212A}\u{212A}жж/p:x"), "\u{212A}\u{212A}\u{212A}\u{212A}жж/p:***");
        assert_eq!(mask("ΩΩẞẞ-P:Секрет1 Get-Item"), "ΩΩẞẞ-P:*** Get-Item");
        assert_eq!(mask("İTOKEN=abc"), "İTOKEN=***");
        // A letter that is not a Latin one is not taken for one: the word is no flag.
        assert_eq!(mask("-\u{212A}ey value"), "-\u{212A}ey value");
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
        /// The logging of script blocks, as the setting of the computer has it.
        logging: Mutex<bool>,
        /// The setting cannot be written (its key closed to the agent).
        locked: Mutex<bool>,
    }

    impl Script {
        fn new(powershell: Vec<String>, security: Vec<String>) -> Script {
            Script { powershell: Mutex::new(powershell), security: Mutex::new(security), logging: Mutex::new(false), locked: Mutex::new(false) }
        }
    }

    impl Journals for Script {
        fn enable_powershell(&self) -> Result<bool, String> {
            let mut logging = self.logging.lock().unwrap();
            if *logging {
                return Ok(false);
            }
            if *self.locked.lock().unwrap() {
                return Err("Отказано в доступе".into());
            }
            *logging = true;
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
            // A fault in the lookup of one account, whatever its cause.
            assert_ne!(sid, "S-1-5-21-666", "the lookup of this account fails");
            (sid == "S-1-5-21-9").then(|| "KAZTBU\\a.admin".to_string())
        }
    }

    fn scratch() -> PathBuf {
        let root = std::env::temp_dir().join(format!("dlp-commands-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    type Sent = Arc<Mutex<Vec<(String, Value, Option<i32>)>>>;

    fn recorder() -> (Emit, Sent) {
        let sent: Sent = Arc::default();
        let sink = sent.clone();
        (Arc::new(move |kind: &str, details: Value, priority: Option<i32>| sink.lock().unwrap().push((kind.to_string(), details, priority))), sent)
    }

    /// Runs the reading as the agent does until `done` holds of what was sent, at most 15 seconds; the thread must end
    /// normally.
    fn run_until(root: &Path, journals: &Arc<Script>, done: impl Fn(&[(String, Value, Option<i32>)]) -> bool) -> Vec<(String, Value, Option<i32>)> {
        let (emit, sent) = recorder();
        let accounts: Accounts = Arc::new(RwLock::new(vec!["a.admin".into()]));
        let stop = StopToken::new();
        let runner = {
            let (root, journals, stop): (PathBuf, Arc<dyn Journals>, StopToken) = (root.to_path_buf(), journals.clone(), stop.clone());
            std::thread::spawn(move || run(root, journals, accounts, emit, &stop))
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        while !done(&sent.lock().unwrap()) && Instant::now() < deadline && !runner.is_finished() {
            std::thread::sleep(Duration::from_millis(100));
        }
        stop.stop();
        assert!(runner.join().is_ok(), "the reading of the journals ended with a fault");
        let sent = sent.lock().unwrap().clone();
        sent
    }

    fn commands(sent: &[(String, Value, Option<i32>)]) -> Vec<String> {
        sent.iter().filter(|(kind, _, _)| kind == "command.executed").map(|(_, details, _)| details["command"].as_str().unwrap_or("").to_string()).collect()
    }

    /// The journal of PowerShell was cleared while the agent kept its position at 50: its records are numbered from 1
    /// again. They are read, and the clearing is reported as an attempt on the protection.
    #[test]
    fn a_cleared_journal_is_read_again_from_its_beginning_and_the_clearing_is_reported() {
        let root = scratch();
        std::fs::write(root.join("commands-powershell.txt"), "50").unwrap();
        let journals = Arc::new(Script::new(
            vec![powershell(1, "Get-ChildItem C:\\Users", "S-1-5-21-9"), powershell(2, "Remove-Item -Recurse D:\\data", "S-1-5-21-9"), powershell(3, "whoami", "S-1-5-21-9")],
            Vec::new(),
        ));
        let sent = run_until(&root, &journals, |sent| commands(sent).len() >= 3);
        let kept = std::fs::read_to_string(root.join("commands-powershell.txt")).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(commands(&sent), ["Get-ChildItem C:\\Users", "Remove-Item -Recurse D:\\data", "whoami"]);
        let cleared: Vec<&(String, Value, Option<i32>)> = sent.iter().filter(|(kind, _, _)| kind.starts_with("agent.tamper.")).collect();
        assert_eq!(cleared.len(), 1, "{sent:?}");
        assert_eq!(cleared[0].0, "agent.tamper.journal_cleared");
        assert_eq!(cleared[0].1, json!({"channel": "command", "journal": POWERSHELL, "position": 50, "newest": 3}));
        assert_eq!(cleared[0].2, Some(dlp_core::queue::URGENT));
        assert_eq!(kept, "3");
    }

    /// Emptied altogether (nothing came after the clearing yet): the reading begins again with the first record.
    #[test]
    fn an_emptied_journal_is_reported_once_and_read_from_its_first_record() {
        let root = scratch();
        std::fs::write(root.join("commands-powershell.txt"), "184000").unwrap();
        let journals = Arc::new(Script::new(Vec::new(), Vec::new()));
        let (emit, sent) = recorder();
        let mut reader = Reader::new(root.clone(), journals.clone(), emit);
        let listed = vec!["a.admin".to_string()];
        let start = Instant::now();
        reader.look(&listed, start);
        reader.look(&listed, start + LOOK);
        journals.powershell.lock().unwrap().push(powershell(1, "Get-Date", "S-1-5-21-9"));
        reader.look(&listed, start + LOOK * 2);
        let _ = std::fs::remove_dir_all(&root);
        let sent = sent.lock().unwrap().clone();
        let kinds: Vec<&str> = sent.iter().map(|(kind, _, _)| kind.as_str()).collect();
        assert_eq!(kinds, ["agent.tamper.journal_cleared", "command.executed"]);
        assert_eq!(sent[0].1["newest"], 0);
    }

    /// A record whose handling fails (here the lookup of its account) is passed over: the thread goes on, the next
    /// record is sent and the position moves past both.
    #[test]
    fn a_record_that_cannot_be_handled_is_passed_over() {
        let root = scratch();
        std::fs::write(root.join("commands-powershell.txt"), "1").unwrap();
        let journals = Arc::new(Script::new(
            vec![powershell(1, "old", "S-1-5-21-9"), powershell(2, "Get-Secret", "S-1-5-21-666"), powershell(3, "Get-Date", "S-1-5-21-9")],
            Vec::new(),
        ));
        let sent = run_until(&root, &journals, |sent| !commands(sent).is_empty());
        let kept = std::fs::read_to_string(root.join("commands-powershell.txt")).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(commands(&sent), ["Get-Date"]);
        assert_eq!(kept, "3");
    }

    /// The logging of script blocks switched off after the start (a group policy, an administrator): it is switched
    /// on again at the next check and the attempt is reported; a setting the agent can no longer write is reported
    /// once, until it is right again.
    #[test]
    fn logging_switched_off_after_the_start_is_switched_on_again_and_reported() {
        let root = scratch();
        let journals = Arc::new(Script::new(vec![powershell(1, "old", "S-1-5-21-9")], Vec::new()));
        let (emit, sent) = recorder();
        let mut reader = Reader::new(root.clone(), journals.clone(), emit);
        let listed = vec!["a.admin".to_string()];
        let start = Instant::now();
        let tampering = || sent.lock().unwrap().iter().filter(|(kind, _, _)| kind.starts_with("agent.")).map(|(kind, details, _)| (kind.clone(), details.clone())).collect::<Vec<_>>();
        // Off in a fresh Windows: switched on at the first look, which is no attempt on anything.
        reader.look(&listed, start);
        assert!(*journals.logging.lock().unwrap() && tampering().is_empty());
        *journals.logging.lock().unwrap() = false;
        reader.look(&listed, start + LOOK);
        assert!(!*journals.logging.lock().unwrap(), "looked at again before the check is due");
        reader.look(&listed, start + RECHECK + LOOK);
        assert!(*journals.logging.lock().unwrap());
        let restored = ("agent.tamper.logging_disabled".to_string(), json!({"channel": "command", "journal": POWERSHELL, "restored": true}));
        assert_eq!(tampering(), std::slice::from_ref(&restored));
        reader.look(&listed, start + RECHECK * 2 + LOOK);
        assert_eq!(tampering().len(), 1, "logging that stayed on is no news");
        // Switched off, and the agent kept from switching it on.
        *journals.logging.lock().unwrap() = false;
        *journals.locked.lock().unwrap() = true;
        for checks in 3..6 {
            reader.look(&listed, start + RECHECK * checks + LOOK);
        }
        let refused = ("agent.tamper.logging_disabled".to_string(), json!({"channel": "command", "journal": POWERSHELL, "restored": false}));
        assert_eq!(tampering(), [restored.clone(), refused.clone()]);
        *journals.locked.lock().unwrap() = false;
        reader.look(&listed, start + RECHECK * 6 + LOOK);
        assert!(*journals.logging.lock().unwrap());
        assert_eq!(tampering(), [restored, refused], "the end of a refusal already told is not told again");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Without the rights to write the setting at all, the channel says once that it cannot work.
    #[test]
    fn logging_that_cannot_be_switched_on_at_all_is_a_missing_capability() {
        let root = scratch();
        let journals = Arc::new(Script::new(Vec::new(), Vec::new()));
        *journals.locked.lock().unwrap() = true;
        let (emit, sent) = recorder();
        let mut reader = Reader::new(root.clone(), journals, emit);
        let start = Instant::now();
        for looks in 0..3 {
            reader.look(&["a.admin".to_string()], start + LOOK * looks);
        }
        let _ = std::fs::remove_dir_all(&root);
        let sent = sent.lock().unwrap().clone();
        assert_eq!(sent, [("agent.capability_error".to_string(), json!({"channel": "command", "reason": "powershell_logging_unavailable"}), None)]);
    }

    #[test]
    fn only_commands_of_listed_accounts_run_after_the_start_are_sent() {
        let root = std::env::temp_dir().join(format!("dlp-commands-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let journals = Arc::new(Script::new(
            vec![powershell(1, "old command", "S-1-5-21-9")],
            vec![process(1, r"C:\x\cmd.exe", r"C:\x\explorer.exe", "cmd", "a.admin")],
        ));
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
