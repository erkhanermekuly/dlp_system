//! Control of programs (ТЗ 2.1, MS-03): a policy of the channel «app» forbids running desktop messengers, desktop
//! applications of AI services, or any program named by its executable, on the computers it is given to; in audit
//! mode the launch is registered.
//!
//! Stage 1 acts after the fact ([`Timing::AfterOperation`]): the running programs of the people at the computer
//! are looked over every second or two, and a forbidden one is closed. A kernel driver (stage 2) may refuse the
//! launch itself behind the same trait.
//!
//! A messenger is recognised by more than its file name: by the product and company written into the executable
//! (so a renamed `Telegram.exe` is still Telegram) and, for an app from the Store, by its package folder.
//! Programs of session 0 (services), the agent's own programs and the processes Windows itself cannot do without
//! are never touched, whatever a policy names.
//!
//! One application is one finding: Discord and WhatsApp start half a dozen processes each, and the officer is
//! told once that the application was closed, or launched, not once per process.
//!
//! Registration of the files a messenger sends (MS-02, «desirable») is not here: without a kernel driver it needs
//! a kernel trace session, which could not be built and exercised on the computer this crate was written on.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

use serde_json::{json, Value};

use dlp_core::intercept::{ProgramControl, ProgramFinding, Timing};
use dlp_core::{json as fields, policy, texts};

/// A messenger or an application of an AI service the console offers by name.
pub struct Application {
    /// The identifier a policy carries in `value`.
    pub id: &'static str,
    /// The name the person is told.
    pub name: &'static str,
    /// File names of its executables, in lower case.
    executables: &'static [&'static str],
    /// The product names its executables carry, in lower case.
    products: &'static [&'static str],
    /// A word of the company name its executables carry, in lower case: a product name alone («Signal») is too
    /// common a word to close a program for.
    companies: &'static [&'static str],
    /// The package names of its Store editions (the folder under `WindowsApps` up to the first «_»), in lower case.
    packages: &'static [&'static str],
    /// The site of the service («chatgpt.com», «web.telegram.org»): what is pasted into the desktop application is
    /// decided by the rules of the channel «web» for that site (`dlp-clip`), as if it were pasted into the site.
    pub site: &'static str,
}

/// The messengers and the applications of AI services known by name. One table: a new one is one more row. An
/// application that carries the package of another (the Codex application runs as `ChatGPT.exe`) stands before it.
pub const CATALOGUE: &[Application] = &[
    Application {
        id: "telegram",
        name: "Telegram",
        executables: &["telegram.exe"],
        products: &["telegram desktop", "telegram"],
        companies: &["telegram"],
        packages: &["telegrammessengerllp.telegramdesktop", "38833ff26ba1d.unigrampreview"],
        site: "web.telegram.org",
    },
    Application {
        id: "whatsapp",
        name: "WhatsApp",
        executables: &["whatsapp.exe", "whatsapp.root.exe"],
        products: &["whatsapp"],
        companies: &["whatsapp", "meta platforms", "facebook"],
        packages: &["5319275a.whatsappdesktop", "5319275a.whatsappbeta"],
        site: "web.whatsapp.com",
    },
    Application {
        id: "viber",
        name: "Viber",
        executables: &["viber.exe"],
        products: &["viber"],
        companies: &["viber", "rakuten"],
        packages: &["2414fc7a.viber"],
        site: "viber.com",
    },
    Application {
        id: "signal",
        name: "Signal",
        executables: &["signal.exe"],
        products: &["signal"],
        companies: &["signal messenger", "signal technology", "open whisper"],
        packages: &[],
        site: "signal.org",
    },
    Application {
        id: "discord",
        name: "Discord",
        executables: &["discord.exe", "discordptb.exe", "discordcanary.exe"],
        products: &["discord", "discord ptb", "discord canary"],
        companies: &["discord"],
        packages: &[],
        site: "discord.com",
    },
    Application {
        id: "skype",
        name: "Skype",
        executables: &["skype.exe"],
        products: &["skype"],
        companies: &["skype", "microsoft"],
        packages: &["microsoft.skypeapp"],
        site: "web.skype.com",
    },
    Application {
        id: "wechat",
        name: "WeChat",
        executables: &["wechat.exe", "weixin.exe", "wechatappex.exe"],
        products: &["wechat", "weixin", "微信"],
        companies: &["tencent"],
        packages: &["tencentwechatlimited.forwindows10", "tencentwechatlimited.wechatuwp"],
        site: "web.wechat.com",
    },
    // Applications of AI services. What their executables say about themselves was read from the applications
    // installed on a computer of the university (Codex 26.1111, Copilot) or is what their publishers name them.
    Application {
        id: "codex",
        name: "Codex (OpenAI)",
        executables: &["codex.exe"],
        products: &["codex"],
        companies: &["openai"],
        packages: &["openai.codex"],
        site: "chatgpt.com",
    },
    Application {
        id: "chatgpt",
        name: "ChatGPT",
        executables: &["chatgpt.exe"],
        products: &["chatgpt"],
        companies: &["openai"],
        packages: &["openai.chatgpt-desktop"],
        site: "chatgpt.com",
    },
    Application {
        id: "claude",
        name: "Claude",
        executables: &["claude.exe"],
        products: &["claude"],
        companies: &["anthropic"],
        packages: &["claude", "anthropic.claude"],
        site: "claude.ai",
    },
    Application {
        id: "copilot",
        name: "Microsoft Copilot",
        executables: &["copilotapp.exe", "copilotapphost.exe"],
        products: &["copilot", "microsoft copilot"],
        companies: &["microsoft"],
        packages: &["microsoft.copilot"],
        site: "copilot.microsoft.com",
    },
    Application {
        id: "perplexity",
        name: "Perplexity",
        executables: &["perplexity.exe"],
        products: &["perplexity"],
        companies: &["perplexity"],
        packages: &["perplexityai.perplexity"],
        site: "perplexity.ai",
    },
    Application {
        id: "deepseek",
        name: "DeepSeek",
        executables: &["deepseek.exe"],
        products: &["deepseek"],
        companies: &["deepseek"],
        packages: &["deepseek.deepseek"],
        site: "chat.deepseek.com",
    },
];

/// Processes Windows or the session of the person cannot do without. A policy that names one of them is a
/// mistake of the officer; carried out, it would end the session or the computer.
const NEVER_CLOSED: &[&str] = &[
    "system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe", "dwm.exe", "fontdrvhost.exe",
    "logonui.exe", "userinit.exe", "sihost.exe", "taskhostw.exe", "explorer.exe",
];

const MECHANISM: &str = "agent.process.terminate";
const NOTICE_TITLE: &str = "University DLP";
const CLOSED_TEXT: &str = "Программа «{0}» закрыта: её запуск на этом компьютере запрещён политикой «{1}». Обратитесь в службу информационной безопасности.";
const REGISTERED_TEXT: &str = "Запуск программы «{0}» зарегистрирован по политике «{1}».";

/// A running program, as far as the decision needs it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    pub session: u32,
    /// When it started (the clock of Windows, in 100 ns): with the pid, what tells this process from a later one
    /// that got the same number. 0 when the process could not be opened.
    pub started: u64,
    /// The file name of its executable («Telegram.exe»).
    pub program: String,
    /// The full path of its executable; empty when the process could not be opened.
    pub path: String,
    /// «ProductName», «CompanyName» and «OriginalFilename» of the version information of the executable.
    pub product: String,
    pub company: String,
    pub original: String,
}

impl Process {
    fn key(&self) -> (u32, u64) {
        (self.pid, self.started)
    }
}

/// The package of a Store app the path lies in: «…\WindowsApps\5319275A.WhatsAppDesktop_2.2445.7.0_x64__cv1g1gvanyjgm\…»
/// → «5319275a.whatsappdesktop».
fn package(path: &str) -> Option<String> {
    let path = path.to_lowercase().replace('/', "\\");
    let folder = path.split("\\windowsapps\\").nth(1)?.split('\\').next()?;
    let name = folder.split('_').next()?;
    (!name.is_empty() && name.len() < folder.len()).then(|| name.to_string())
}

/// The messenger of the catalogue a process belongs to, if any.
pub fn recognise(process: &Process) -> Option<&'static Application> {
    let program = process.program.to_lowercase();
    let product = process.product.trim().to_lowercase();
    let company = process.company.to_lowercase();
    // An original name read from a translated resource of Windows carries «.mui» after it.
    let original = process.original.trim().to_lowercase();
    let original = original.strip_suffix(".mui").unwrap_or(&original);
    let package = package(&process.path);
    CATALOGUE.iter().find(|application| {
        let by_name = application.executables.contains(&program.as_str());
        let by_package = package.as_deref().is_some_and(|package| application.packages.contains(&package));
        let of_the_company = application.companies.iter().any(|word| company.contains(word));
        let by_version = of_the_company && (application.products.contains(&product.as_str()) || application.executables.contains(&original));
        by_name || by_package || by_version
    })
}

/// What a policy names: a messenger of the catalogue, or a program by the name of its executable.
enum Target {
    Known(&'static Application),
    Executable(String),
}

/// A policy of the channel «app», read once per sweep.
struct Rule<'a> {
    policy: &'a Value,
    targets: Vec<Target>,
    /// `block`: the program is closed. `audit`, `alert` and whatever a newer server may send: it is registered.
    close: bool,
}

fn rules(policies: &[Value]) -> Vec<Rule<'_>> {
    policies
        .iter()
        .filter(|policy| fields::text(policy, "channel") == "app" && fields::text(policy, "condition") == "application")
        .map(|policy| {
            let targets = fields::text(policy, "value")
                .split([',', ';', '\n'])
                .map(|name| name.trim().to_lowercase())
                .filter(|name| !name.is_empty())
                .map(|name| match CATALOGUE.iter().find(|application| application.id == name) {
                    Some(application) => Target::Known(application),
                    // «anydesk» is taken for «anydesk.exe».
                    None if name.contains('.') => Target::Executable(name),
                    None => Target::Executable(format!("{name}.exe")),
                })
                .collect();
            Rule { policy, targets, close: fields::text(policy, "mode") == "block" }
        })
        .collect()
}

/// The processes the agent never touches.
#[derive(Clone, Debug, Default)]
pub struct Exempt {
    /// The agent itself.
    pub pid: u32,
    /// The folder of the agent's programs (its helpers run in the sessions of the people), in lower case with a
    /// closing backslash; empty: none.
    pub folder: String,
}

impl Exempt {
    pub fn of(install_dir: &Path) -> Exempt {
        let mut folder = install_dir.to_string_lossy().to_lowercase().replace('/', "\\");
        if !folder.is_empty() && !folder.ends_with('\\') {
            folder.push('\\');
        }
        Exempt { pid: std::process::id(), folder }
    }

    fn covers(&self, process: &Process) -> bool {
        process.session == 0
            || process.pid == self.pid
            || (!self.folder.is_empty() && process.path.to_lowercase().replace('/', "\\").starts_with(&self.folder))
            || NEVER_CLOSED.contains(&process.program.to_lowercase().as_str())
    }
}

/// What the policies say about one application that runs now.
pub struct Verdict<'a> {
    /// The identifier of the catalogue («telegram»), or the executable a policy named («anydesk.exe»).
    pub application: String,
    /// The name the person is told.
    pub name: String,
    /// A policy forbids it: its processes are to be closed.
    pub close: bool,
    /// The policies that decided: those that forbid when it is closed, those that watch otherwise.
    pub policies: Vec<&'a Value>,
    /// Its processes, the oldest first.
    pub processes: Vec<&'a Process>,
}

/// The running applications the policies of the channel «app» are about. Pure: a list of processes in, verdicts out.
pub fn decide<'a>(processes: &'a [Process], policies: &'a [Value], exempt: &Exempt) -> Vec<Verdict<'a>> {
    let rules = rules(policies);
    let mut verdicts: BTreeMap<String, Verdict<'a>> = BTreeMap::new();
    for process in processes.iter().filter(|process| !exempt.covers(process)) {
        let known = recognise(process);
        let program = process.program.to_lowercase();
        let original = process.original.trim().to_lowercase();
        let mut named = None;
        let matching: Vec<&Rule> = rules
            .iter()
            .filter(|rule| {
                rule.targets.iter().any(|target| match target {
                    Target::Known(application) => known.is_some_and(|known| known.id == application.id),
                    Target::Executable(name) => {
                        let found = program == *name || original == *name;
                        if found && named.is_none() {
                            named = Some(name.clone());
                        }
                        found
                    }
                })
            })
            .collect();
        if matching.is_empty() {
            continue;
        }
        let close = matching.iter().any(|rule| rule.close);
        let (application, name) = match (known, named) {
            (Some(known), _) => (known.id.to_string(), known.name.to_string()),
            (None, Some(named)) => (named, process.program.clone()),
            (None, None) => continue,
        };
        let verdict = verdicts
            .entry(application.clone())
            .or_insert_with(|| Verdict { application, name, close: false, policies: Vec::new(), processes: Vec::new() });
        if close && !verdict.close {
            // A policy that forbids outranks those that only watch: they did not decide.
            verdict.close = true;
            verdict.policies.clear();
        }
        for rule in matching.iter().filter(|rule| rule.close == verdict.close) {
            if !verdict.policies.iter().any(|policy| std::ptr::eq(*policy, rule.policy)) {
                verdict.policies.push(rule.policy);
            }
        }
        verdict.processes.push(process);
    }
    let mut verdicts: Vec<Verdict<'a>> = verdicts.into_values().collect();
    for verdict in &mut verdicts {
        verdict.processes.sort_by_key(|process| (process.started, process.pid));
    }
    verdicts
}

/// The running programs and the way to close one: Windows, or a table made for a check.
/// The programs running in the sessions of people on this computer (not session 0).
pub fn running() -> Vec<Process> {
    imp::Windows::default().list()
}

/// The selected programs with their start times, without reading file metadata for every running process.
pub fn running_named(names: &[&str]) -> Option<Vec<Process>> {
    imp::running_named(names)
}

/// One running program by its number: where its executable lies and what it says about itself. `None` when the
/// process has ended or may not be opened. Asked by the watch over the clipboard for the program in front.
pub fn describe(pid: u32) -> Option<Process> {
    imp::describe(pid)
}

pub trait ProcessTable: Send + Sync {
    /// The programs of the sessions of people (not session 0).
    fn list(&self) -> Vec<Process>;
    /// Ends a process. `Err`: why it could not be ended («access_denied», «error_<code>»).
    fn terminate(&self, process: &Process) -> Result<(), String>;
}

#[derive(Default)]
struct Memory {
    /// The processes whose launch was registered: once per process.
    registered: BTreeSet<(u32, u64)>,
    /// The processes that could not be closed: reported once, tried again at every sweep.
    stuck: BTreeSet<(u32, u64)>,
}

/// Control of programs with the standard means of Windows.
pub struct Programs {
    table: Box<dyn ProcessTable>,
    exempt: Exempt,
    memory: Mutex<Memory>,
}

impl Programs {
    /// `install_dir`: the folder of the agent's own programs, which are never touched.
    pub fn new(install_dir: &Path) -> Programs {
        Programs::over(Box::new(imp::Windows::default()), Exempt::of(install_dir))
    }

    /// Control over a table of processes other than the one of Windows.
    pub fn over(table: Box<dyn ProcessTable>, exempt: Exempt) -> Programs {
        Programs { table, exempt, memory: Mutex::new(Memory::default()) }
    }

    fn close(&self, verdict: &Verdict, memory: &mut Memory) -> Option<ProgramFinding> {
        let mut closed = Vec::new();
        let mut stuck = Vec::new();
        for process in &verdict.processes {
            match self.table.terminate(process) {
                Ok(()) => closed.push(*process),
                // Said once per process; the next sweep tries again without saying it again.
                Err(reason) if memory.stuck.insert(process.key()) => stuck.push((*process, reason)),
                Err(_) => {}
            }
        }
        let (process, status, reason) = match (stuck.first(), closed.first()) {
            (Some((process, reason)), _) => (*process, "failed", Some(reason.clone())),
            (None, Some(process)) => (*process, "terminated", None),
            (None, None) => return None,
        };
        let mut details = json!({
            "application": verdict.application,
            "program": process.program,
            "path": process.path,
            "product": process.product,
            "company": process.company,
            "pid": process.pid,
            "enforcement_status": status,
            "enforcement_mechanism": MECHANISM,
            "blocked_by": verdict.policies.iter().map(|policy| policy::reference(policy)).collect::<Vec<_>>(),
        });
        if let Some(reason) = reason {
            details["enforcement_reason"] = json!(reason);
        }
        // The person is told what was done, never what was only tried.
        let notice = (status == "terminated").then(|| {
            let policy = verdict.policies.first().map_or("", |policy| fields::text(policy, "name"));
            (NOTICE_TITLE.to_string(), texts::say(CLOSED_TEXT, &[&verdict.name, policy]))
        });
        Some(ProgramFinding { event_type: "app.launch_blocked".to_string(), details, notice })
    }

    fn register(&self, verdict: &Verdict, memory: &mut Memory) -> Option<ProgramFinding> {
        let already_runs = verdict.processes.iter().any(|process| memory.registered.contains(&process.key()));
        let fresh: Vec<&Process> = verdict.processes.iter().copied().filter(|process| memory.registered.insert(process.key())).collect();
        // More processes of an application whose launch was registered are its helpers, not another launch.
        let process = fresh.first().filter(|_| !already_runs)?;
        let details = json!({
            "application": verdict.application,
            "program": process.program,
            "path": process.path,
            "product": process.product,
            "enforcement_status": "audit",
            "matched_by": verdict.policies.iter().map(|policy| policy::reference(policy)).collect::<Vec<_>>(),
        });
        let notice = verdict
            .policies
            .iter()
            .find(|policy| fields::flag(policy, "notify_user"))
            .map(|policy| (NOTICE_TITLE.to_string(), texts::say(REGISTERED_TEXT, &[&verdict.name, fields::text(policy, "name")])));
        Some(ProgramFinding { event_type: "app.launched".to_string(), details, notice })
    }
}

impl ProgramControl for Programs {
    fn timing(&self) -> Timing {
        Timing::AfterOperation
    }

    fn sweep(&self, policies: &[Value]) -> Vec<ProgramFinding> {
        let mut memory = self.memory.lock().unwrap_or_else(|e| e.into_inner());
        if !policies.iter().any(|policy| fields::text(policy, "channel") == "app") {
            // Nothing is watched: the processes are not even listed, and a policy given later starts afresh.
            *memory = Memory::default();
            return Vec::new();
        }
        let processes = self.table.list();
        let mut findings = Vec::new();
        for verdict in decide(&processes, policies, &self.exempt) {
            let finding = if verdict.close { self.close(&verdict, &mut memory) } else { self.register(&verdict, &mut memory) };
            findings.extend(finding);
        }
        let alive: BTreeSet<(u32, u64)> = processes.iter().map(Process::key).collect();
        memory.registered.retain(|key| alive.contains(key));
        memory.stuck.retain(|key| alive.contains(key));
        findings
    }
}

#[cfg(windows)]
mod imp {
    use super::{Process, ProcessTable};
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use windows::core::{w, HSTRING, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
    use windows::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_TERMINATE,
    };

    const ACCESS_DENIED: u32 = 5;
    /// What opening a process that has already ended answers.
    const INVALID_PARAMETER: u32 = 87;

    /// What the version information of an executable says; read once per process, not once per sweep.
    #[derive(Clone, Default)]
    struct Version {
        product: String,
        company: String,
        original: String,
    }

    #[derive(Default)]
    pub struct Windows {
        versions: Mutex<BTreeMap<(u32, u64), Version>>,
    }

    /// A handle of a process or of a snapshot, closed when it goes out of scope.
    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the handle was opened by this module and is closed once.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    fn started(process: &Owned) -> u64 {
        let (mut created, mut exited, mut kernel, mut user) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
        // SAFETY: a valid handle and four valid structures for the answer.
        if unsafe { GetProcessTimes(process.0, &mut created, &mut exited, &mut kernel, &mut user) }.is_err() {
            return 0;
        }
        (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime)
    }

    fn image_path(process: &Owned) -> String {
        let mut buffer = vec![0u16; 1024];
        let mut length = buffer.len() as u32;
        // SAFETY: the buffer is valid for the length passed; the call sets the length it wrote.
        if unsafe { QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, PWSTR(buffer.as_mut_ptr()), &mut length) }.is_err() {
            return String::new();
        }
        String::from_utf16_lossy(&buffer[..length as usize])
    }

    /// One string of the version information («ProductName»…) in the language given.
    fn version_string(data: &[u8], language: (u16, u16), name: &str) -> Option<String> {
        let block = HSTRING::from(format!("\\StringFileInfo\\{:04x}{:04x}\\{name}", language.0, language.1));
        let mut value = std::ptr::null_mut();
        let mut length = 0u32;
        // SAFETY: `data` is the block GetFileVersionInfoW filled; the answer points into it and is copied at once.
        unsafe {
            if !VerQueryValueW(data.as_ptr().cast(), &block, &mut value, &mut length).as_bool() || value.is_null() || length == 0 {
                return None;
            }
            let text = std::slice::from_raw_parts(value.cast::<u16>(), length as usize);
            let text = String::from_utf16_lossy(text);
            Some(text.trim_end_matches('\0').trim().to_string()).filter(|text| !text.is_empty())
        }
    }

    fn version(path: &str) -> Version {
        if path.is_empty() {
            return Version::default();
        }
        let file = HSTRING::from(path);
        // SAFETY: the name is NUL-terminated; the buffer has the size the first call asked for.
        let data = unsafe {
            let size = GetFileVersionInfoSizeW(&file, None);
            if size == 0 {
                return Version::default();
            }
            let mut data = vec![0u8; size as usize];
            if GetFileVersionInfoW(&file, None, size, data.as_mut_ptr().cast()).is_err() {
                return Version::default();
            }
            data
        };
        // The languages the file names for its strings, then the ones most files use (US English: Unicode, Latin-1).
        let mut languages: Vec<(u16, u16)> = Vec::new();
        let mut value = std::ptr::null_mut();
        let mut length = 0u32;
        // SAFETY: as in `version_string`; the answer is an array of pairs of 16-bit numbers.
        unsafe {
            if VerQueryValueW(data.as_ptr().cast(), w!("\\VarFileInfo\\Translation"), &mut value, &mut length).as_bool() && !value.is_null() {
                let (pairs, _) = std::slice::from_raw_parts(value.cast::<u16>(), length as usize / 2).as_chunks::<2>();
                languages.extend(pairs.iter().map(|pair| (pair[0], pair[1])));
            }
        }
        languages.extend([(0x0409, 0x04B0), (0x0409, 0x04E4), (0x0000, 0x04B0)]);
        let read = |name: &str| languages.iter().find_map(|language| version_string(&data, *language, name)).unwrap_or_default();
        Version { product: read("ProductName"), company: read("CompanyName"), original: read("OriginalFilename") }
    }

    fn snapshot() -> Option<Vec<Process>> {
        let mut found = Vec::new();
        // SAFETY: the snapshot is closed when `snapshot` goes out of scope; the entry is valid for both calls.
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
            let snapshot = Owned(snapshot);
            let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
            Process32FirstW(snapshot.0, &mut entry).ok()?;
            loop {
                let pid = entry.th32ProcessID;
                let mut session = 0u32;
                // Session 0 holds the services: its processes are not opened at all.
                if pid != 0 && ProcessIdToSessionId(pid, &mut session).is_ok() && session != 0 {
                    let name = &entry.szExeFile;
                    let name = String::from_utf16_lossy(&name[..name.iter().position(|unit| *unit == 0).unwrap_or(name.len())]);
                    found.push(Process { pid, session, program: name, ..Process::default() });
                }
                if Process32NextW(snapshot.0, &mut entry).is_err() {
                    break;
                }
            }
        }
        Some(found)
    }

    pub fn running_named(names: &[&str]) -> Option<Vec<Process>> {
        let mut found = snapshot()?;
        found.retain(|process| names.iter().any(|name| process.program.eq_ignore_ascii_case(name)));
        for process in &mut found {
            // SAFETY: only the creation time is read and the handle is closed by Owned.
            if let Ok(handle) = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, process.pid) } {
                process.started = started(&Owned(handle));
            }
        }
        Some(found)
    }

    impl ProcessTable for Windows {
        fn list(&self) -> Vec<Process> {
            let mut found = snapshot().unwrap_or_default();
            let mut versions = self.versions.lock().unwrap_or_else(|e| e.into_inner());
            for process in &mut found {
                // SAFETY: the handle is closed when `opened` goes out of scope.
                let Ok(opened) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, process.pid) }) else { continue };
                let opened = Owned(opened);
                process.started = started(&opened);
                process.path = image_path(&opened);
                let version = versions.entry(process.key()).or_insert_with(|| version(&process.path)).clone();
                (process.product, process.company, process.original) = (version.product, version.company, version.original);
            }
            versions.retain(|key, _| found.iter().any(|process| process.key() == *key));
            found
        }

        fn terminate(&self, process: &Process) -> Result<(), String> {
            let reason = |error: &windows::core::Error| match (error.code().0 as u32) & 0xFFFF {
                ACCESS_DENIED => "access_denied".to_string(),
                code => format!("error_{code}"),
            };
            // SAFETY: the handle is closed when `opened` goes out of scope.
            let opened = match unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, false, process.pid) } {
                Ok(handle) => Owned(handle),
                // It ended by itself in the meantime: what the policy wants is the case.
                Err(error) if (error.code().0 as u32) & 0xFFFF == INVALID_PARAMETER => return Ok(()),
                Err(error) => return Err(reason(&error)),
            };
            // The number may have gone to another program since the list was taken: that one is left alone.
            if process.started != 0 && started(&opened) != process.started {
                return Ok(());
            }
            // SAFETY: a valid handle opened with the right to end the process.
            unsafe { TerminateProcess(opened.0, 1) }.map_err(|error| reason(&error))
        }
    }

    pub fn describe(pid: u32) -> Option<Process> {
        let mut session = 0u32;
        // SAFETY: a valid place for the answer; the handle is closed when `opened` goes out of scope.
        let opened = unsafe {
            if pid == 0 || ProcessIdToSessionId(pid, &mut session).is_err() {
                return None;
            }
            Owned(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?)
        };
        let path = image_path(&opened);
        let program = path.rsplit(['\\', '/']).next().unwrap_or_default().to_string();
        if program.is_empty() {
            return None;
        }
        let version = version(&path);
        Some(Process { pid, session, started: started(&opened), program, path, product: version.product, company: version.company, original: version.original })
    }

    /// The version information of a file, for the checks.
    #[cfg(test)]
    pub fn company_of(path: &str) -> String {
        version(path).company
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{Process, ProcessTable};

    /// Stage 2 (Linux, macOS) lists and ends processes with the means of those systems.
    #[derive(Default)]
    pub struct Windows;

    pub fn describe(_pid: u32) -> Option<Process> {
        None
    }

    pub fn running_named(_names: &[&str]) -> Option<Vec<Process>> {
        None
    }

    impl ProcessTable for Windows {
        fn list(&self) -> Vec<Process> {
            Vec::new()
        }

        fn terminate(&self, _process: &Process) -> Result<(), String> {
            Err("unsupported".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn process(pid: u32, program: &str) -> Process {
        let path = format!(r"C:\Users\student\AppData\Roaming\App\{program}");
        Process { pid, session: 1, started: u64::from(pid) * 10, program: program.to_string(), path, ..Process::default() }
    }

    fn telegram(pid: u32, program: &str) -> Process {
        Process { product: "Telegram Desktop".into(), company: "Telegram FZ-LLC".into(), original: "Telegram.exe".into(), ..process(pid, program) }
    }

    fn policy(id: &str, value: &str, mode: &str) -> Value {
        json!({"id": id, "version": 3, "name": format!("Политика {id}"), "channel": "app", "condition": "application", "value": value, "mode": mode})
    }

    fn nobody() -> Exempt {
        Exempt { pid: 4242, folder: r"c:\program files\universitydlp\".to_string() }
    }

    #[test]
    fn a_messenger_is_recognised_by_its_name_its_version_information_and_its_package() {
        let id = |process: &Process| recognise(process).map(|application| application.id);
        assert_eq!(id(&process(1, "Telegram.exe")), Some("telegram"));
        assert_eq!(id(&process(1, "VIBER.EXE")), Some("viber"));
        assert_eq!(id(&process(1, "DiscordPTB.exe")), Some("discord"));
        assert_eq!(id(&process(1, "Weixin.exe")), Some("wechat"));
        // Renamed: the executable still says what it is.
        assert_eq!(id(&telegram(1, "notes.exe")), Some("telegram"));
        let renamed = Process { product: "".into(), company: "Signal Messenger, LLC".into(), original: "Signal.exe".into(), ..process(1, "calc.exe") };
        assert_eq!(id(&renamed), Some("signal"));
        // An app from the Store, whatever its executable is called.
        let package_folder = r"C:\Program Files\WindowsApps\5319275A.WhatsAppDesktop_2.2445.7.0_x64__cv1g1gvanyjgm";
        let store = Process { path: format!(r"{package_folder}\app\Client.exe"), ..process(1, "Client.exe") };
        assert_eq!(id(&store), Some("whatsapp"));
        assert_eq!(package(r"C:\Program Files\WindowsApps\Microsoft.SkypeApp_15.1_x64__kzf8qxf38zg5c\Skype\Skype.exe").as_deref(), Some("microsoft.skypeapp"));
        assert_eq!(package(r"C:\Program Files\WindowsApps\Telegram.exe"), None);
        assert_eq!(package(r"C:\Tools\Telegram.exe"), None);

        // Not a messenger: a product of the same name by somebody else, a name that only contains one, a product of
        // the same company that is another product.
        let namesake = Process { product: "Signal".into(), company: "Acme Instruments".into(), ..process(1, "analyzer.exe") };
        assert_eq!(id(&namesake), None);
        assert_eq!(id(&process(1, "telegram-backup.exe")), None);
        let office = Process { product: "Skype for Business".into(), company: "Microsoft Corporation".into(), original: "lync.exe".into(), ..process(1, "lync.exe") };
        assert_eq!(id(&office), None);
        assert_eq!(id(&process(1, "winword.exe")), None);

        // The catalogue is one table with the identifiers the console sends.
        assert_eq!(
            CATALOGUE.iter().map(|application| application.id).collect::<Vec<_>>(),
            ["telegram", "whatsapp", "viber", "signal", "discord", "skype", "wechat", "codex", "chatgpt", "claude", "copilot", "perplexity", "deepseek"]
        );
        for application in CATALOGUE {
            let lists = [application.executables, application.products, application.companies, application.packages];
            assert!(lists.iter().all(|list| list.iter().all(|entry| *entry == entry.to_lowercase())), "{} is compared in lower case", application.id);
        }
    }

    #[test]
    fn an_application_of_an_ai_service_is_recognised_and_names_the_site_of_its_service() {
        let found = |process: &Process| recognise(process).map(|application| (application.id, application.site));
        assert_eq!(found(&process(1, "ChatGPT.exe")), Some(("chatgpt", "chatgpt.com")));
        assert_eq!(found(&process(1, "claude.exe")), Some(("claude", "claude.ai")));
        assert_eq!(found(&process(1, "Perplexity.exe")), Some(("perplexity", "perplexity.ai")));
        // As they are installed on a computer of the university: Copilot by what its executable says, the Codex
        // application — which runs as «ChatGPT.exe» — by its package.
        let copilot = Process { product: "Copilot".into(), company: "Microsoft Corporation".into(), original: "copilotapp.exe".into(), ..process(1, "copilotapp.exe") };
        assert_eq!(found(&copilot), Some(("copilot", "copilot.microsoft.com")));
        let renamed = Process { program: "notes.exe".into(), ..copilot.clone() };
        assert_eq!(found(&renamed), Some(("copilot", "copilot.microsoft.com")));
        let codex = Process {
            path: r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1111.9664.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe".into(),
            product: "Codex".into(),
            company: "OpenAI OpCo, LLC".into(),
            original: "chrome.exe".into(),
            ..process(1, "ChatGPT.exe")
        };
        assert_eq!(found(&codex), Some(("codex", "chatgpt.com")));
        // Another product of the same company is not the assistant.
        let office = Process { product: "Microsoft Office".into(), company: "Microsoft Corporation".into(), original: "winword.exe".into(), ..process(1, "winword.exe") };
        assert_eq!(found(&office), None);
        // Every application of the catalogue has the site of its service: what is pasted into it is judged by its rules.
        assert_eq!(found(&process(1, "Telegram.exe")), Some(("telegram", "web.telegram.org")));
        assert!(CATALOGUE.iter().all(|application| !application.site.is_empty()));
    }

    #[cfg(windows)]
    #[test]
    fn a_running_program_is_described_by_its_number() {
        let own = describe(std::process::id()).unwrap();
        assert_eq!(own.pid, std::process::id());
        assert!(own.path.to_lowercase().ends_with(&own.program.to_lowercase()) && own.program.to_lowercase().ends_with(".exe"), "{own:?}");
        assert!(own.started != 0);
        assert_eq!(describe(0), None);
    }

    #[test]
    fn a_forbidden_program_is_to_be_closed_and_a_watched_one_registered() {
        let processes = vec![
            telegram(10, "Telegram.exe"),
            process(11, "AnyDesk.exe"),
            process(12, "winword.exe"),
            process(13, "Viber.exe"),
            Process { original: "AnyDesk.exe".into(), ..process(14, "helper.exe") },
        ];
        let policies = vec![
            policy("p-block", "telegram, whatsapp ,ANYDESK.EXE", "block"),
            policy("p-audit", "viber;telegram", "audit"),
            policy("p-alert", "viber", "alert"),
            json!({"id": "p-file", "version": 1, "channel": "file", "condition": "application", "value": "winword.exe", "mode": "block"}),
            json!({"id": "p-other", "version": 1, "channel": "app", "condition": "keyword", "value": "winword.exe", "mode": "block"}),
        ];
        let verdicts = decide(&processes, &policies, &nobody());
        let brief: Vec<(&str, bool, Vec<u32>, Vec<&str>)> = verdicts
            .iter()
            .map(|verdict| {
                let pids = verdict.processes.iter().map(|process| process.pid).collect();
                let ids = verdict.policies.iter().map(|policy| fields::text(policy, "id")).collect();
                (verdict.application.as_str(), verdict.close, pids, ids)
            })
            .collect();
        assert_eq!(
            brief,
            vec![
                // Named by its executable; the copy under another name is found by its original name.
                ("anydesk.exe", true, vec![11, 14], vec!["p-block"]),
                // Forbidden by one policy and watched by another: the one that forbids decides.
                ("telegram", true, vec![10], vec!["p-block"]),
                ("viber", false, vec![13], vec!["p-audit", "p-alert"]),
            ]
        );
        assert_eq!(verdicts[0].name, "AnyDesk.exe");
        assert_eq!(verdicts[1].name, "Telegram");
        // «anydesk» without the extension names the same program; a mode this agent does not know only watches.
        let loose = vec![policy("p", "anydesk", "quarantine")];
        let verdicts = decide(&processes, &loose, &nobody());
        assert_eq!((verdicts.len(), verdicts[0].close, verdicts[0].processes.len()), (1, false, 2));
        assert!(decide(&processes, &[], &nobody()).is_empty());
    }

    #[test]
    fn services_the_agent_itself_and_what_windows_needs_are_never_touched() {
        let policies = vec![policy("p", "telegram, svchost.exe, csrss.exe, explorer.exe, dlp-inspect.exe, dlp-agent.exe", "block")];
        let processes = vec![
            // A service.
            Process { session: 0, ..telegram(20, "Telegram.exe") },
            // The agent itself, and its helper in the session of the person.
            Process { pid: 4242, ..process(0, "dlp-agent.exe") },
            Process { path: r"C:\Program Files\UniversityDlp\dlp-inspect.exe".into(), ..process(21, "dlp-inspect.exe") },
            Process { path: r"C:/Program Files/UniversityDLP/dlp-agent.exe".into(), ..process(22, "dlp-agent.exe") },
            // What the session of the person cannot do without.
            process(23, "svchost.exe"),
            process(24, "csrss.exe"),
            process(25, "Explorer.EXE"),
        ];
        assert!(decide(&processes, &policies, &nobody()).is_empty());
        // The same messenger in the session of a person is closed.
        let processes = vec![telegram(26, "Telegram.exe")];
        assert_eq!(decide(&processes, &policies, &nobody()).len(), 1);
        // The folder of the agent is told from a folder that only begins alike.
        let exempt = Exempt::of(Path::new(r"C:\Program Files\UniversityDlp"));
        assert_eq!(exempt.folder, r"c:\program files\universitydlp\");
        assert!(!exempt.covers(&Process { path: r"C:\Program Files\UniversityDlpCopy\Telegram.exe".into(), ..process(27, "Telegram.exe") }));
    }

    /// A table of processes for the checks: what runs is a list, and ending a process removes it from the list.
    #[derive(Default)]
    struct Table {
        running: Mutex<Vec<Process>>,
        protected: Mutex<Vec<u32>>,
        listed: Mutex<u32>,
    }

    impl ProcessTable for Arc<Table> {
        fn list(&self) -> Vec<Process> {
            *self.listed.lock().unwrap() += 1;
            self.running.lock().unwrap().clone()
        }

        fn terminate(&self, process: &Process) -> Result<(), String> {
            if self.protected.lock().unwrap().contains(&process.pid) {
                return Err("access_denied".to_string());
            }
            self.running.lock().unwrap().retain(|running| running.pid != process.pid);
            Ok(())
        }
    }

    fn bench(running: Vec<Process>) -> (Arc<Table>, Programs) {
        let table = Arc::new(Table { running: Mutex::new(running), ..Table::default() });
        let programs = Programs::over(Box::new(table.clone()), nobody());
        (table, programs)
    }

    #[test]
    fn a_forbidden_messenger_is_closed_and_the_person_is_told_why() {
        let (table, programs) = bench(vec![telegram(10, "tg.exe"), process(12, "winword.exe")]);
        let policies = vec![policy("p-block", "telegram", "block")];
        let findings = programs.sweep(&policies);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].event_type, "app.launch_blocked");
        assert_eq!(
            findings[0].details,
            json!({
                "application": "telegram",
                "program": "tg.exe",
                "path": r"C:\Users\student\AppData\Roaming\App\tg.exe",
                "product": "Telegram Desktop",
                "company": "Telegram FZ-LLC",
                "pid": 10,
                "enforcement_status": "terminated",
                "enforcement_mechanism": "agent.process.terminate",
                "blocked_by": [{"policy_id": "p-block", "version": 3}],
            })
        );
        let (title, text) = findings[0].notice.clone().unwrap();
        assert_eq!(title, "University DLP");
        assert_eq!(text, texts::say(CLOSED_TEXT, &["Telegram", "Политика p-block"]));
        assert!(text.contains("Telegram") && text.contains("Политика p-block") && !text.contains("{0}"));
        // The text is one of those the foundation translates.
        assert!(texts::say_in("en", CLOSED_TEXT, &["Telegram", "X"]).starts_with("The program «Telegram» was closed"));
        assert_eq!(table.running.lock().unwrap().iter().map(|process| process.pid).collect::<Vec<_>>(), [12]);
        assert_eq!(programs.timing(), Timing::AfterOperation);

        // Nothing forbidden runs: nothing is said. Started again, it is closed and reported again.
        assert!(programs.sweep(&policies).is_empty());
        table.running.lock().unwrap().push(telegram(30, "tg.exe"));
        assert_eq!(programs.sweep(&policies)[0].details["pid"], json!(30));
    }

    #[test]
    fn an_application_of_many_processes_is_one_finding() {
        let discord = |pid| Process { product: "Discord".into(), company: "Discord Inc.".into(), ..process(pid, "Discord.exe") };
        let (table, programs) = bench(vec![discord(43), discord(41), discord(42)]);
        let findings = programs.sweep(&[policy("p", "discord", "block")]);
        assert_eq!(findings.len(), 1);
        // The oldest process stands for the application.
        assert_eq!(findings[0].details["pid"], json!(41));
        assert!(table.running.lock().unwrap().is_empty());
    }

    #[test]
    fn a_program_that_cannot_be_closed_is_reported_as_such_once_and_tried_again() {
        let (table, programs) = bench(vec![process(50, "AnyDesk.exe")]);
        table.protected.lock().unwrap().push(50);
        let policies = vec![policy("p", "anydesk.exe", "block")];
        let findings = programs.sweep(&policies);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].details["enforcement_status"], json!("failed"));
        assert_eq!(findings[0].details["enforcement_reason"], json!("access_denied"));
        assert_eq!(findings[0].details["application"], json!("anydesk.exe"));
        // Nobody is told a program was closed when it was not.
        assert_eq!(findings[0].notice, None);
        assert!(programs.sweep(&policies).is_empty());
        assert!(programs.sweep(&policies).is_empty());
        // The next attempt succeeds: now it is closed, and said.
        table.protected.lock().unwrap().clear();
        let findings = programs.sweep(&policies);
        assert_eq!(findings[0].details["enforcement_status"], json!("terminated"));
        assert!(findings[0].details.get("enforcement_reason").is_none());
        assert!(findings[0].notice.is_some());
    }

    #[test]
    fn a_watched_program_is_registered_once_per_launch() {
        let viber = |pid| Process { product: "Viber".into(), company: "Viber Media S.à r.l.".into(), ..process(pid, "Viber.exe") };
        let (table, programs) = bench(vec![viber(60), process(12, "winword.exe")]);
        let asks_to_tell = json!({
            "id": "p-alert", "version": 1, "name": "Мессенджеры", "channel": "app", "condition": "application", "value": "viber",
            "mode": "alert", "notify_user": true,
        });
        let policies = vec![policy("p-audit", "viber", "audit"), asks_to_tell];
        let findings = programs.sweep(&policies);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].event_type, "app.launched");
        assert_eq!(
            findings[0].details,
            json!({
                "application": "viber",
                "program": "Viber.exe",
                "path": r"C:\Users\student\AppData\Roaming\App\Viber.exe",
                "product": "Viber",
                "enforcement_status": "audit",
                "matched_by": [{"policy_id": "p-audit", "version": 3}, {"policy_id": "p-alert", "version": 1}],
            })
        );
        // One of the policies asks for the person to be told.
        let (_, text) = findings[0].notice.clone().unwrap();
        assert!(text.contains("Viber") && text.contains("Мессенджеры"));
        // It keeps running and is not registered again, nor are the helpers it starts.
        assert!(programs.sweep(&policies).is_empty());
        table.running.lock().unwrap().push(viber(61));
        assert!(programs.sweep(&policies).is_empty());
        assert_eq!(table.running.lock().unwrap().len(), 3);
        // Closed by the person and started again: a new launch.
        table.running.lock().unwrap().retain(|process| process.program != "Viber.exe");
        assert!(programs.sweep(&policies).is_empty());
        table.running.lock().unwrap().push(viber(62));
        assert_eq!(programs.sweep(&policies)[0].details["program"], json!("Viber.exe"));
        // Without a policy that asks for it, nobody is told.
        let (_, quiet) = bench(vec![viber(63)]);
        assert_eq!(quiet.sweep(&policies[..1])[0].notice, None);
    }

    #[test]
    fn without_a_policy_for_programs_the_processes_are_not_even_listed() {
        let (table, programs) = bench(vec![telegram(10, "Telegram.exe")]);
        assert!(programs.sweep(&[]).is_empty());
        assert!(programs.sweep(&[json!({"id": "p", "channel": "usb", "mode": "block"})]).is_empty());
        assert_eq!(*table.listed.lock().unwrap(), 0);
        // A policy that was withdrawn and given again registers what runs afresh.
        let audit = vec![policy("p", "telegram", "audit")];
        assert_eq!(programs.sweep(&audit).len(), 1);
        assert!(programs.sweep(&audit).is_empty());
        assert!(programs.sweep(&[]).is_empty());
        assert_eq!(programs.sweep(&audit).len(), 1);
    }

    /// The real table of Windows, without rights: a program of the system is started under a name nothing else
    /// has, found among the processes of this session with what its executable says about itself, and closed.
    #[cfg(windows)]
    #[test]
    fn a_real_program_is_found_among_the_processes_of_this_session_and_closed() {
        use std::process::{Command, Stdio};
        if dlp_core::session::current_session() == 0 {
            // Run as a service, the checks have no session of a person to look at.
            return;
        }
        let scratch = crate::testing::Scratch::new("programs");
        let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let name = format!("dlp-protect-check-{}.exe", uuid::Uuid::new_v4().simple());
        let copy = scratch.path().join(&name);
        std::fs::copy(Path::new(&system).join("System32").join("sort.exe"), &copy).unwrap();
        assert!(imp::company_of(&copy.to_string_lossy()).contains("Microsoft"));
        // `sort` waits for its input, which never comes.
        let mut child = Command::new(&copy).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();

        let programs = Programs::new(Path::new(r"C:\Program Files\UniversityDlp"));
        let policies = vec![policy("p-real", &name, "block")];
        let findings = programs.sweep(&policies);
        let outcome = child.wait().unwrap();
        assert_eq!(findings.len(), 1, "{findings:?}");
        let details = &findings[0].details;
        assert_eq!(details["application"], json!(name.to_lowercase()));
        assert_eq!(details["pid"], json!(child.id()));
        assert_eq!(details["enforcement_status"], json!("terminated"));
        assert!(details["path"].as_str().unwrap().to_lowercase().ends_with(&name.to_lowercase()));
        assert!(details["company"].as_str().unwrap().contains("Microsoft"));
        assert_eq!(outcome.code(), Some(1));
        assert!(programs.sweep(&policies).is_empty());
    }
}
