//! Which program stands in front of the person: the desktop application of an AI service or of a messenger, a
//! passing window of Windows, or anything else.
//!
//! The applications are those of the catalogue of programs (`dlp_protect::programs::CATALOGUE`) that name the
//! site of their service: one table for the control of programs and for this watch. An installation may name
//! more programs with `DLP_AI_PROGRAMS` («cursor.exe=cursor.com;lmstudio.exe=lmstudio.ai»): each is watched like
//! the application of the site named after it.

use dlp_protect::programs::{self, Process};

/// The setting that names further programs: «program.exe=site», split by semicolons.
pub const PROGRAMS_SWITCH: &str = "DLP_AI_PROGRAMS";

/// The desktop application of an AI service or of a messenger (Telegram, WhatsApp, Viber…).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Application {
    /// The identifier of the catalogue («chatgpt»), or the executable an installation named («cursor.exe»).
    pub id: String,
    /// The name the person is told.
    pub name: String,
    /// The site of the service: the rules of the channel «web» for this site decide.
    pub site: String,
}

/// What stands in front of the person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Front {
    /// The application of an AI service or of a messenger: what lies on the clipboard is judged for it.
    Ai(Application),
    /// A window of Windows itself that comes and goes while the person stays where they were — the history of
    /// the clipboard, the panel of emoji, the screen clipping, a notice — or nothing that can be told. Nothing
    /// changes: what was taken away stays away.
    Passing,
    /// Another program: what was taken away for an AI application is given back.
    Other,
}

/// Programs of Windows whose windows pass in front without the person leaving the application they work in.
const PASSING: &[&str] = &[
    "textinputhost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "screenclippinghost.exe",
    "csrss.exe",
    "lockapp.exe",
    "logonui.exe",
    "dwm.exe",
];

/// The programs an installation named beyond the catalogue.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extras(Vec<(String, String)>);

fn file_name(name: &str) -> bool {
    name.len() > 4 && name.ends_with(".exe") && name.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-'))
}

fn domain(site: &str) -> bool {
    let labels: Vec<&str> = site.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-') && label.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'))
}

impl Extras {
    /// Reads «program.exe=site;…». An entry that is not a file name and a domain is left out, as are entries
    /// beyond the fiftieth.
    pub fn parse(setting: &str) -> Extras {
        let mut programs: Vec<(String, String)> = Vec::new();
        for entry in setting.split([';', ',', '\n']) {
            let Some((program, site)) = entry.split_once('=') else { continue };
            let (program, site) = (program.trim().to_lowercase(), site.trim().trim_end_matches('.').to_lowercase());
            if file_name(&program) && domain(&site) && !programs.iter().any(|(known, _)| *known == program) && programs.len() < 50 {
                programs.push((program, site));
            }
        }
        Extras(programs)
    }

    /// The programs named at installation or by group policy.
    pub fn configured() -> Extras {
        Extras::parse(&std::env::var(PROGRAMS_SWITCH).unwrap_or_default())
    }

    fn site(&self, program: &str) -> Option<&str> {
        self.0.iter().find(|(known, _)| known == program).map(|(_, site)| site.as_str())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The AI application a process belongs to, if any: one of the catalogue, or a program the installation named
/// (by the name of its executable, or by the name its executable was built with).
pub fn application(process: &Process, extras: &Extras) -> Option<Application> {
    if let Some(known) = programs::recognise(process).filter(|known| !known.site.is_empty()) {
        return Some(Application { id: known.id.to_string(), name: known.name.to_string(), site: known.site.to_string() });
    }
    let program = process.program.to_lowercase();
    let original = process.original.trim().to_lowercase();
    let named = [program.as_str(), original.as_str()]
        .into_iter()
        .find_map(|name| extras.site(name).map(|site| Application { id: name.to_string(), name: process.program.clone(), site: site.to_string() }));
    named
}

/// What a process in front is. `None`: the process could not be looked at (it has ended, or it is one of the
/// system): nothing is concluded from it.
pub fn classify(process: Option<&Process>, extras: &Extras) -> Front {
    let Some(process) = process else { return Front::Passing };
    if let Some(application) = application(process, extras) {
        return Front::Ai(application);
    }
    if PASSING.contains(&process.program.to_lowercase().as_str()) {
        return Front::Passing;
    }
    Front::Other
}

/// The watched applications of the catalogue (AI services and messengers): identifier, name, site.
pub fn catalogue() -> Vec<Application> {
    programs::CATALOGUE
        .iter()
        .filter(|known| !known.site.is_empty())
        .map(|known| Application { id: known.id.to_string(), name: known.name.to_string(), site: known.site.to_string() })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(program: &str) -> Process {
        Process { pid: 7, session: 1, started: 70, program: program.to_string(), path: format!(r"C:\Apps\{program}"), ..Process::default() }
    }

    #[test]
    fn the_program_in_front_is_an_ai_application_a_passing_window_or_something_else() {
        let none = Extras::default();
        let chatgpt = Application { id: "chatgpt".into(), name: "ChatGPT".into(), site: "chatgpt.com".into() };
        assert_eq!(classify(Some(&process("ChatGPT.exe")), &none), Front::Ai(chatgpt));
        let copilot = Process { product: "Copilot".into(), company: "Microsoft Corporation".into(), ..process("renamed.exe") };
        assert!(matches!(classify(Some(&copilot), &none), Front::Ai(application) if application.id == "copilot" && application.site == "copilot.microsoft.com"));
        // A messenger is watched as the web version of its service: what may not reach web.telegram.org may not be
        // pasted into Telegram either.
        assert!(matches!(classify(Some(&process("Telegram.exe")), &none), Front::Ai(application) if application.id == "telegram" && application.site == "web.telegram.org"));
        assert_eq!(classify(Some(&process("WINWORD.EXE")), &none), Front::Other);
        assert_eq!(classify(Some(&process("explorer.exe")), &none), Front::Other);
        // The history of the clipboard, a notice of the agent, a process that cannot be looked at.
        assert_eq!(classify(Some(&process("TextInputHost.exe")), &none), Front::Passing);
        assert_eq!(classify(Some(&process("csrss.exe")), &none), Front::Passing);
        assert_eq!(classify(None, &none), Front::Passing);
        assert_eq!(catalogue().iter().map(|application| application.id.as_str()).collect::<Vec<_>>(), ["telegram", "whatsapp", "viber", "signal", "discord", "skype", "wechat", "codex", "chatgpt", "claude", "copilot", "perplexity", "deepseek"]);
    }

    #[test]
    fn an_installation_names_further_programs_by_their_file_and_site() {
        let extras = Extras::parse(" Cursor.exe = Cursor.com ; lmstudio.exe=lmstudio.ai.;bad;=x.com;notes=notes.com;a.exe=nodomain;b.exe=-x.com; cursor.exe=other.com");
        assert_eq!(extras, Extras(vec![("cursor.exe".into(), "cursor.com".into()), ("lmstudio.exe".into(), "lmstudio.ai".into())]));
        assert!(Extras::parse("").is_empty() && !extras.is_empty());
        let cursor = Application { id: "cursor.exe".into(), name: "Cursor.exe".into(), site: "cursor.com".into() };
        assert_eq!(classify(Some(&process("Cursor.exe")), &extras), Front::Ai(cursor));
        // A copy under another name is found by the name its executable was built with.
        let renamed = Process { original: "LMStudio.exe".into(), ..process("study.exe") };
        assert!(matches!(classify(Some(&renamed), &extras), Front::Ai(application) if application.id == "lmstudio.exe" && application.name == "study.exe"));
        assert_eq!(classify(Some(&process("Cursor.exe")), &Extras::default()), Front::Other);
        // The catalogue comes first.
        let own = Extras::parse("chatgpt.exe=example.com");
        assert!(matches!(classify(Some(&process("ChatGPT.exe")), &own), Front::Ai(application) if application.site == "chatgpt.com"));
        // No more than fifty.
        let many: String = (0..80).map(|n| format!("p{n}.exe=s{n}.example;")).collect();
        assert_eq!(Extras::parse(&many).0.len(), 50);
    }
}
