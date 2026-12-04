//! Documents, archives and pictures are read by the content module, `dlp-inspect.exe`: a separate short-lived
//! process built from the code that reads documents on the server (`server/internal/inspect`,
//! `server/cmd/dlp-inspect`), so the server and the computer always agree and there is one parser to maintain.
//! The file never leaves the computer.
//!
//! A parser reads what strangers wrote, so it is given nothing it could misuse and no way to hurt the agent
//! (CI-10): its own process, held in a job with capped processor time and memory and ended with all of its
//! children when its time is out; an environment without the secrets of the agent; no window; the answer only on
//! its output. What is wrong with a file is an answer («not_inspected» and the reason); what is wrong with the
//! module itself — it is missing, it cannot be started — is an error.
//!
//! A module ended by force tells nothing of the file, so it is told the time it has (`DLP_INSPECT_BUDGET`), less
//! than the time after which it is ended: when that is out it answers with what it has found and says that the
//! file was read in part («time_limit»).

use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use dlp_core::content::{Counts, Inspection};
use dlp_core::json;
use dlp_core::stop::StopToken;
use serde_json::Value;

use crate::ocr;

/// The file of the content module beside the agent.
pub const MODULE_NAME: &str = if cfg!(windows) { "dlp-inspect.exe" } else { "dlp-inspect" };

/// The variables of the agent's environment the module is given: what a program needs to start and to find its
/// temporary folder. Everything else — the address of the server, tokens, the data folder — stays with the agent.
const PASSED_VARIABLES: [&str; 6] = ["PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PROGRAMDATA"];

/// The longest answer read: the text for the rules on words is at most 400 000 characters, the rest is counts.
/// A module that writes more is not ours.
const MAX_ANSWER_BYTES: u64 = 8 << 20;

/// How often the wait for the answer looks at the stop signal and the clock.
const POLL: Duration = Duration::from_millis(50);
/// How often the wait for the end of a module that has answered looks whether it has ended: it ends at once,
/// and every file read pays this wait.
const EXIT_POLL: Duration = Duration::from_millis(1);

/// How long the output may stay open after the module itself has ended (a stranger holds its other end).
const OUTPUT_GRACE: Duration = Duration::from_secs(2);

/// The bounds of one reading; those of the C# agent (`ParserJob.cs`, `InspectIsolated`, `DocumentReader`).
#[derive(Clone, Copy, Debug)]
struct Limits {
    /// The time the module is told it has for a file on its way — to a removable medium, to a site
    /// (`DLP_INSPECT_BUDGET`). When it is out the reader begins no further member of an archive, and a second
    /// later the module answers with what it has found, marked as read in part: a module stopped by force
    /// tells nothing of the file at all.
    budget: Duration,
    /// The same for the search for data at rest, under the cap on processor time.
    budget_low_priority: Duration,
    /// The time by the clock after which the module is ended by force, for a file on its way.
    wall: Duration,
    /// The same for the search for data at rest, which reads at the lowest priority.
    wall_low_priority: Duration,
    /// The processor time of the module and of each reader of pictures it starts. (Held by the job of Windows;
    /// stage 2 brings the mechanisms of the other systems.)
    #[cfg_attr(not(windows), allow(dead_code))]
    processor: Duration,
    /// The memory of the module and of each reader of pictures it starts.
    memory: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            budget: Duration::from_secs(8),
            budget_low_priority: Duration::from_secs(10),
            wall: Duration::from_secs(10),
            wall_low_priority: Duration::from_secs(30),
            processor: Duration::from_secs(12),
            memory: 384 << 20,
        }
    }
}

/// What the environment of the agent says about Tesseract: `DLP_TESSERACT` (a program, or «off»),
/// `TESSDATA_PREFIX` (its folder of languages), `DLP_OCR_LANGUAGES` (default kaz+rus+eng).
#[derive(Clone, Debug, Default)]
struct ReaderSettings {
    tesseract: Option<OsString>,
    data: Option<OsString>,
    languages: Option<String>,
}

impl ReaderSettings {
    fn of_the_agent() -> Self {
        ReaderSettings {
            tesseract: std::env::var_os("DLP_TESSERACT"),
            data: std::env::var_os("TESSDATA_PREFIX"),
            languages: std::env::var("DLP_OCR_LANGUAGES").ok(),
        }
    }
}

#[derive(Debug, PartialEq)]
struct Tesseract {
    program: PathBuf,
    data: PathBuf,
    languages: String,
}

/// Tesseract next to the agent (folder «ocr») or named by `DLP_TESSERACT`, with those of the wanted languages
/// that are installed in its folder of languages — as the C# agent found it (`ImageText.FindTesseract`).
fn find_tesseract(settings: &ReaderSettings, install_dir: &Path) -> Option<Tesseract> {
    let named = settings.tesseract.as_deref().filter(|named| !named.to_string_lossy().trim().is_empty());
    if named.is_some_and(|named| named.eq_ignore_ascii_case("off")) {
        return None;
    }
    let program = named.map(PathBuf::from).unwrap_or_else(|| install_dir.join("ocr").join(if cfg!(windows) { "tesseract.exe" } else { "tesseract" }));
    if !program.is_file() {
        return None;
    }
    let data = match settings.data.as_deref().filter(|data| !data.is_empty()) {
        Some(data) => PathBuf::from(data),
        None => program.parent()?.join("tessdata"),
    };
    let wanted = settings.languages.as_deref().filter(|wanted| !wanted.is_empty()).unwrap_or("kaz+rus+eng");
    let languages: Vec<&str> = wanted
        .split('+')
        .map(str::trim)
        .filter(|language| !language.is_empty() && language.chars().all(|c| c.is_ascii_alphanumeric()) && data.join(format!("{language}.traineddata")).is_file())
        .collect();
    (!languages.is_empty()).then(|| Tesseract { program, data, languages: languages.join("+") })
}

/// Runs the content module: one short-lived process for every file read. Cheap to keep and to share between the
/// channels; several files may be read at once.
pub struct Inspector {
    module: PathBuf,
    install_dir: PathBuf,
    limits: Limits,
    /// `None`: what the environment of the agent says, asked anew for every file.
    readers: Option<ReaderSettings>,
    /// The program the module runs as «<program> --ocr-image» to read a picture with the OCR of Windows: the
    /// agent itself when Windows can read; found out once, when the first file is read.
    second_reader: OnceLock<Option<PathBuf>>,
}

enum Outcome {
    Answered(Vec<u8>),
    TimedOut,
    Failed,
}

impl Inspector {
    /// `install_dir`: the folder of the agent, where the module (`dlp-inspect.exe`) and Tesseract (`ocr`) are.
    /// `DLP_INSPECT_EXE` names another module.
    pub fn new(install_dir: &Path) -> Inspector {
        let module = std::env::var_os("DLP_INSPECT_EXE").filter(|named| !named.is_empty()).map(PathBuf::from).unwrap_or_else(|| install_dir.join(MODULE_NAME));
        Inspector { module, install_dir: install_dir.to_path_buf(), limits: Limits::default(), readers: None, second_reader: OnceLock::new() }
    }

    /// The program run as the content module.
    pub fn module(&self) -> &Path {
        &self.module
    }

    fn second_reader(&self) -> Option<&Path> {
        self.second_reader.get_or_init(|| if ocr::windows_available() { std::env::current_exe().ok() } else { None }).as_deref()
    }

    /// The environment of the module: the few variables a program needs, the time and the memory it has, and
    /// what tells it how to read pictures.
    fn environment(&self, low_priority: bool) -> Vec<(OsString, OsString)> {
        let mut environment: Vec<(OsString, OsString)> = PASSED_VARIABLES.iter().filter_map(|name| Some((OsString::from(name), std::env::var_os(name)?))).collect();
        let mut set = |name: &str, value: &OsStr| environment.push((OsString::from(name), value.to_os_string()));
        let budget = if low_priority { self.limits.budget_low_priority } else { self.limits.budget };
        set("DLP_INSPECT_BUDGET", OsStr::new(&budget.as_secs_f64().to_string()));
        // The module is written in Go, whose runtime lets its memory grow to twice what is in use before it
        // collects: told to stay under three quarters of the cap of the job, it collects earlier instead of
        // being ended at the cap.
        set("GOMEMLIMIT", OsStr::new(&(self.limits.memory / 4 * 3).to_string()));
        let settings = self.readers.clone().unwrap_or_else(ReaderSettings::of_the_agent);
        match find_tesseract(&settings, &self.install_dir) {
            Some(tesseract) => {
                set("DLP_TESSERACT", tesseract.program.as_os_str());
                set("TESSDATA_PREFIX", tesseract.data.as_os_str());
                set("DLP_OCR_LANGUAGES", OsStr::new(&tesseract.languages));
            }
            // Left to itself the module would look for a Tesseract on the PATH: the agent reads with the one
            // delivered with it or named to it, or with none.
            None => set("DLP_TESSERACT", OsStr::new("off")),
        }
        if let Some(program) = self.second_reader() {
            set("DLP_OCR_EXTRA", program.as_os_str());
        }
        environment
    }

    /// Reads one file. `low_priority`: the search for data at rest — the person at the computer comes first, the
    /// reading may take longer. The stop signal ends a reading at once, like the end of its time.
    pub fn inspect(&self, file: &Path, low_priority: bool, stop: &StopToken) -> io::Result<Inspection> {
        // An agent that is already stopping starts nothing.
        if stop.stopped() {
            return Ok(Inspection::unread("timeout"));
        }
        let mut command = Command::new(&self.module);
        command.arg(file).env_clear().envs(self.environment(low_priority)).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
        confine::prepare(&mut command, low_priority);
        let mut child = command.spawn()?;
        let limit = if low_priority { self.limits.wall_low_priority } else { self.limits.wall };
        let outcome = confine::Confinement::hold(&child, &self.limits).and_then(|confinement| {
            let outcome = attend(&mut child, limit, stop);
            // Whatever the outcome, nothing the module started outlives the reading.
            confinement.end();
            outcome
        });
        let _ = child.kill();
        let _ = child.wait();
        Ok(match outcome? {
            Outcome::Answered(answer) => inspection(&answer).unwrap_or_else(|| Inspection::unread("parser_failed")),
            Outcome::TimedOut => Inspection::unread("timeout"),
            Outcome::Failed => Inspection::unread("parser_failed"),
        })
    }
}

/// Waits for the answer and the end of the module, within the time allowed and until the stop signal.
fn attend(child: &mut Child, limit: Duration, stop: &StopToken) -> io::Result<Outcome> {
    let deadline = Instant::now() + limit;
    let Some(mut output) = child.stdout.take() else { return Ok(Outcome::Failed) };
    let (sender, receiver) = mpsc::channel();
    // The output is read on a thread of its own: a read cannot be given a time limit, a wait for its result can.
    std::thread::Builder::new().name("content-module-output".into()).spawn(move || {
        let mut answer = Vec::new();
        let read = (&mut output).take(MAX_ANSWER_BYTES + 1).read_to_end(&mut answer);
        let _ = sender.send(read.map(|_| answer));
    })?;
    let mut ended: Option<Instant> = None;
    let answer = loop {
        match receiver.recv_timeout(POLL) {
            Ok(Ok(answer)) => break answer,
            Ok(Err(_)) | Err(RecvTimeoutError::Disconnected) => return Ok(Outcome::Failed),
            Err(RecvTimeoutError::Timeout) => {}
        }
        if stop.stopped() || Instant::now() >= deadline {
            return Ok(Outcome::TimedOut);
        }
        // The module has ended, yet its output is not closed: some other process got hold of the other end of
        // the pipe. The answer cannot be told to be whole, and waiting for the stranger would cost the whole time.
        if matches!(child.try_wait(), Ok(Some(_))) && ended.get_or_insert_with(Instant::now).elapsed() > OUTPUT_GRACE {
            return Ok(Outcome::Failed);
        }
    };
    if answer.len() as u64 > MAX_ANSWER_BYTES {
        return Ok(Outcome::Failed);
    }
    // The answer is whole: the module has nothing left to do but end.
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(if status.success() { Outcome::Answered(answer) } else { Outcome::Failed });
        }
        if stop.stopped() || Instant::now() >= deadline {
            return Ok(Outcome::TimedOut);
        }
        std::thread::sleep(EXIT_POLL);
    }
}

/// A count as the module writes it: a whole number, whether written «2» or «2.0».
fn whole(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| value.as_f64().filter(|number| number.fract() == 0.0 && number.abs() < 1e15).map(|number| number as i64))
}

/// The classifiers of an answer. The module of the server writes a list of `{id, count}`; the parser of the C#
/// agent wrote an object `{id: count}`: both are read.
fn counts_of(answer: &Value) -> Counts {
    let mut counts = Counts::new();
    let mut count = |id: &str, value: &Value| {
        if let Some(times) = whole(value).filter(|times| *times > 0 && !id.is_empty()) {
            counts.insert(id.to_string(), times);
        }
    };
    match answer.get("classifications") {
        Some(Value::Array(items)) => items.iter().for_each(|item| count(json::text(item, "id"), &item["count"])),
        Some(Value::Object(items)) => items.iter().for_each(|(id, value)| count(id, value)),
        _ => {}
    }
    counts
}

/// The module leaves out of its answer what is zero or false. The parser of the C# agent always told whether
/// text was read from pictures, how many documents and members an archive had, and how many parts of each kind
/// stayed unread in a file read in part; the events of the agent carry these fields, so they are put back.
fn complete(answer: &mut Value) {
    let archive = matches!(json::text(answer, "format"), "zip" | "rar" | "7z" | "tar" | "gzip" | "bzip2" | "xz");
    let partial = json::flag(answer, "partial");
    let Some(fields) = answer.as_object_mut() else { return };
    fields.entry("ocr").or_insert(Value::Bool(false));
    let mut counted: Vec<&str> = Vec::new();
    if archive {
        counted.extend(["archive_documents", "archive_members"]);
    }
    if partial {
        counted.extend(["unread_encrypted", "unread_damaged", "unread_limit"]);
    }
    for name in counted {
        fields.entry(name).or_insert(Value::from(0));
    }
}

/// The answer of the module as the channels read it; `None` when it is not an answer at all. Counts and key
/// containers are taken only from a file that was inspected.
fn inspection(answer: &[u8]) -> Option<Inspection> {
    let mut answer: Value = serde_json::from_slice(answer).ok()?;
    let status = json::text(&answer, "status").to_string();
    if !answer.is_object() || status.is_empty() {
        return None;
    }
    complete(&mut answer);
    let inspected = status == "inspected";
    Some(Inspection {
        reason: json::text(&answer, "reason").to_string(),
        format: json::text_or(&answer, "format", "unknown").to_string(),
        text: if inspected { json::text(&answer, "text").to_string() } else { String::new() },
        counts: if inspected { counts_of(&answer) } else { Counts::new() },
        key_containers: if inspected { json::strings(&answer, "key_containers").into_iter().filter(|kind| !kind.is_empty()).map(String::from).collect() } else { Vec::new() },
        status,
        answer,
    })
}

#[cfg(windows)]
mod confine {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::{ChildExt, CommandExt};
    use std::process::{Child, Command};

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_LIMIT_PROCESS_TIME,
    };
    use windows::Win32::System::Threading::{ResumeThread, CREATE_NO_WINDOW, CREATE_SUSPENDED, IDLE_PRIORITY_CLASS, PROCESS_CREATION_FLAGS};

    use super::Limits;

    /// The module starts suspended, so that not one instruction of it runs outside its job; without a console
    /// window; at the lowest priority for the search for data at rest (its readers of pictures inherit that).
    pub fn prepare(command: &mut Command, low_priority: bool) {
        let priority = if low_priority { IDLE_PRIORITY_CLASS } else { PROCESS_CREATION_FLAGS(0) };
        command.creation_flags((CREATE_NO_WINDOW | CREATE_SUSPENDED | priority).0);
    }

    fn failed(what: &str, error: windows::core::Error) -> io::Error {
        io::Error::other(format!("content module: {what}: {error}"))
    }

    /// The job of one reading: the bounds of the module and of everything it starts.
    pub struct Confinement {
        job: HANDLE,
    }

    impl Confinement {
        /// Puts the module, started suspended, into a job with its bounds and lets it run.
        pub fn hold(child: &Child, limits: &Limits) -> io::Result<Confinement> {
            // SAFETY: the job handle is owned by the value returned (closed when it is dropped, on every path); the
            // handles of the process and of its first thread are those of a child this function borrows; the
            // limits are a plain structure of the size given.
            unsafe {
                let confinement = Confinement { job: CreateJobObjectW(None, PCWSTR::null()).map_err(|error| failed("no job", error))? };
                let mut bounds = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
                bounds.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_TIME | JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                bounds.BasicLimitInformation.PerProcessUserTimeLimit = i64::try_from(limits.processor.as_nanos() / 100).unwrap_or(i64::MAX);
                bounds.ProcessMemoryLimit = limits.memory;
                SetInformationJobObject(
                    confinement.job,
                    JobObjectExtendedLimitInformation,
                    (&raw const bounds).cast::<c_void>(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
                .map_err(|error| failed("no bounds", error))?;
                AssignProcessToJobObject(confinement.job, HANDLE(child.as_raw_handle())).map_err(|error| failed("not put into its job", error))?;
                // Only now does the first instruction of the module run.
                if ResumeThread(HANDLE(child.main_thread_handle().as_raw_handle())) == u32::MAX {
                    return Err(failed("not let run", windows::core::Error::from_win32()));
                }
                Ok(confinement)
            }
        }

        /// Ends the module and everything it started.
        pub fn end(&self) {
            // SAFETY: the handle is a job this value owns.
            unsafe {
                let _ = TerminateJobObject(self.job, 1);
            }
        }
    }

    impl Drop for Confinement {
        fn drop(&mut self) {
            // SAFETY: the handle is owned and closed once; the job ends its processes when its last handle closes.
            unsafe {
                let _ = CloseHandle(self.job);
            }
        }
    }
}

// Stage 2 (Linux, macOS) puts the mechanisms of those systems behind the same type; until then the module there
// is held to its time by the clock only.
#[cfg(not(windows))]
mod confine {
    use std::io;
    use std::process::{Child, Command};

    use super::Limits;

    pub fn prepare(_command: &mut Command, _low_priority: bool) {}

    pub struct Confinement;

    impl Confinement {
        pub fn hold(_child: &Child, _limits: &Limits) -> io::Result<Confinement> {
            Ok(Confinement)
        }

        pub fn end(&self) {}
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use serde_json::{json, Map};
    use std::fs;

    /// A program the tests run, built from `examples/`. Cargo builds the examples when the tests are run whole
    /// («cargo test -p dlp-content») and leaves them alone when a test is named or «--lib» is given; a program
    /// that is missing, or older than its own source, would test nothing, so that is said aloud.
    fn example(name: &str) -> PathBuf {
        const REMEDY: &str = "run «cargo test -p dlp-content» once without the name of a test, so that cargo builds the programs of the tests";
        let tests = std::env::current_exe().unwrap();
        // Where cargo keeps the test program differs between its versions; the examples are in a folder above it.
        let built = tests.ancestors().map(|folder| folder.join("examples").join(format!("{name}.exe"))).find(|program| program.is_file());
        let program = built.unwrap_or_else(|| panic!("the program {name} is not built: {REMEDY}"));
        let changed = |file: &Path| fs::metadata(file).and_then(|file| file.modified()).unwrap();
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples").join(format!("{name}.rs"));
        assert!(changed(&program) >= changed(&source), "the program {name} is older than its source: {REMEDY}");
        program
    }

    /// The stand-in for the content module (`examples/stub_inspect.rs`).
    fn stub_program() -> PathBuf {
        example("stub_inspect")
    }

    /// The mode «--ocr-image» of the agent as a program of its own (`examples/ocr_image.rs`).
    fn ocr_program() -> PathBuf {
        example("ocr_image")
    }

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Folder {
            let path = std::env::temp_dir().join(format!("dlp-content-inspect-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&path).unwrap();
            Folder(path)
        }

        fn file(&self, name: &str, content: impl AsRef<[u8]>) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, content).unwrap();
            path
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// An inspector of the stand-in module (`examples/stub_inspect.rs`), which does what the file it is given says.
    fn stub(folder: &Folder) -> Inspector {
        Inspector {
            module: stub_program(),
            install_dir: folder.0.clone(),
            limits: Limits { wall: Duration::from_secs(20), ..Limits::default() },
            readers: Some(ReaderSettings::default()),
            second_reader: OnceLock::from(None),
        }
    }

    fn read(inspector: &Inspector, file: &Path) -> Inspection {
        inspector.inspect(file, false, &StopToken::new()).unwrap()
    }

    fn counts(pairs: &[(&str, i64)]) -> Counts {
        pairs.iter().map(|(id, count)| (id.to_string(), *count)).collect()
    }

    #[test]
    fn the_answer_of_the_module_is_what_the_channels_are_told() {
        let folder = Folder::new();
        let inspector = stub(&folder);
        let answer = json!({"status": "inspected", "text": "ИИН 900515300018 в архиве", "format": "zip",
            "classifications": [{"count": 2, "id": "kz_iin"}, {"count": 1.0, "id": "eds_key"}, {"count": 0, "id": "kz_bin"}, {"count": 1.5, "id": "kz_phone"}, {"count": 3}, "x"],
            "key_containers": ["pkcs12", "", 7], "archive_documents": 3, "archive_members": 5, "partial": true,
            "unread_encrypted": 1, "unread_damaged": 0, "unread_limit": 0, "ocr": true});
        let inspection = read(&inspector, &folder.file("архив с пробелом.zip", format!("print\n{answer}")));
        assert!(inspection.inspected());
        assert_eq!((inspection.status.as_str(), inspection.reason.as_str(), inspection.format.as_str()), ("inspected", "", "zip"));
        assert_eq!(inspection.text, "ИИН 900515300018 в архиве");
        assert_eq!(inspection.counts, counts(&[("kz_iin", 2), ("eds_key", 1)]));
        assert_eq!(inspection.key_containers, ["pkcs12"]);
        assert_eq!(inspection.answer, answer);
        let mut details = Map::new();
        inspection.describe(&mut details);
        assert_eq!(
            Value::Object(details),
            json!({"detected_format": "zip", "archive_documents": 3, "archive_members": 5, "partial": true, "unread_encrypted": 1, "unread_damaged": 0, "unread_limit": 0, "ocr": true})
        );

        // The parser of the C# agent wrote the counts as an object: read too.
        let old = json!({"status": "inspected", "text": "", "format": "pdf", "classifications": {"kz_iin": 1, "credentials": 4, "kz_bin": 0}, "key_containers": []});
        let inspection = read(&inspector, &folder.file("old.pdf", format!("print\n{old}")));
        assert_eq!(inspection.counts, counts(&[("credentials", 4), ("kz_iin", 1)]));
        assert!(inspection.key_containers.is_empty());

        // The module leaves out what is zero or false; an event of the agent tells it all the same, as before.
        let described = |name: &str, answer: Value| {
            let mut details = Map::new();
            read(&inspector, &folder.file(name, format!("print\n{answer}"))).describe(&mut details);
            Value::Object(details)
        };
        assert_eq!(
            described("sparse.rar", json!({"status": "inspected", "text": "x", "format": "rar", "partial": true, "unread_damaged": 2, "limit": "time_limit"})),
            json!({"detected_format": "rar", "archive_documents": 0, "archive_members": 0, "partial": true, "unread_encrypted": 0, "unread_damaged": 2, "unread_limit": 0, "limit": "time_limit", "ocr": false})
        );
        assert_eq!(described("plain.docx", json!({"status": "inspected", "text": "x", "format": "docx"})), json!({"detected_format": "docx", "ocr": false}));
        assert_eq!(described("scan.pdf", json!({"status": "not_inspected", "reason": "ocr_unavailable", "format": "pdf", "partial": false})), json!({"detected_format": "pdf", "partial": false, "ocr": false}));

        // A file that was not inspected has neither counts nor keys nor text, whatever the answer holds.
        let unread = json!({"status": "not_inspected", "reason": "encrypted", "format": "7z", "text": "x", "classifications": [{"id": "kz_iin", "count": 1}], "key_containers": ["jks"]});
        let inspection = read(&inspector, &folder.file("locked.7z", format!("print\n{unread}")));
        assert!(!inspection.inspected());
        assert_eq!((inspection.reason.as_str(), inspection.format.as_str()), ("encrypted", "7z"));
        assert!(inspection.counts.is_empty() && inspection.key_containers.is_empty() && inspection.text.is_empty());

        // An answer without a format, as for a file the module could not open.
        let inspection = read(&inspector, &folder.file("gone.txt", "print\n{\"status\":\"not_inspected\",\"reason\":\"unreadable\"}\n"));
        assert_eq!((inspection.status.as_str(), inspection.reason.as_str(), inspection.format.as_str()), ("not_inspected", "unreadable", "unknown"));
    }

    #[test]
    fn a_module_that_fails_or_answers_nonsense_is_a_failed_parser() {
        let folder = Folder::new();
        let inspector = stub(&folder);
        let good = r#"{"status":"inspected","format":"text","text":"ИИН 900515300018","classifications":[{"id":"kz_iin","count":1}]}"#;
        for (name, script) in [
            ("a good answer and a failure", format!("exit 3\n{good}")),
            ("no answer and a failure", "exit 1\n".to_string()),
            ("no answer", "print\n".to_string()),
            ("half an answer", format!("print\n{}", &good[..40])),
            ("words", "print\nfatal error: out of memory".to_string()),
            ("a list", "print\n[1, 2]".to_string()),
            ("an answer without a status", "print\n{\"format\":\"text\"}".to_string()),
            ("a status that is not a word", "print\n{\"status\":7}".to_string()),
            ("an answer without end", "flood\n".to_string()),
        ] {
            let inspection = read(&inspector, &folder.file("sample.txt", script));
            assert_eq!(inspection, Inspection::unread("parser_failed"), "{name}");
        }
        // The same answer with a clean end is taken.
        assert!(read(&inspector, &folder.file("sample.txt", format!("print\n{good}\n"))).inspected());
    }

    #[test]
    fn a_missing_module_is_an_error_not_an_answer() {
        let folder = Folder::new();
        let mut inspector = stub(&folder);
        inspector.module = folder.0.join(MODULE_NAME);
        let error = inspector.inspect(&folder.file("a.txt", "x"), false, &StopToken::new()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        // By default the module is looked for beside the agent.
        assert_eq!(Inspector::new(&folder.0).module().file_name(), Some(OsStr::new(MODULE_NAME)));
    }

    fn gone(process: u32) -> bool {
        use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
        use windows::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
        // SAFETY: the handle is opened and closed here.
        unsafe {
            match OpenProcess(PROCESS_SYNCHRONIZE, false, process) {
                Ok(handle) => {
                    let ended = WaitForSingleObject(handle, 5000) == WAIT_OBJECT_0;
                    let _ = CloseHandle(handle);
                    ended
                }
                Err(_) => true,
            }
        }
    }

    #[test]
    fn a_module_out_of_time_is_ended_with_everything_it_started() {
        let folder = Folder::new();
        let mut inspector = stub(&folder);
        inspector.limits.wall = Duration::from_millis(1500);
        let idle = folder.file("idle.txt", "sleep\n");
        let noted = folder.0.join("started.txt");
        let script = folder.file("tree.txt", format!("tree\n{}\n{}\n", idle.display(), noted.display()));
        let started = Instant::now();
        let inspection = read(&inspector, &script);
        assert_eq!(inspection, Inspection::unread("timeout"));
        assert!(started.elapsed() >= Duration::from_millis(1500) && started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
        // The module had started a program of its own (a reader of pictures does the same): it is gone too.
        let processes: Vec<u32> = fs::read_to_string(&noted).unwrap().split_whitespace().map(|id| id.parse().unwrap()).collect();
        assert_eq!(processes.len(), 2, "the module and the program it started");
        for process in processes {
            assert!(gone(process), "process {process} outlived its reading");
        }
    }

    #[test]
    fn the_search_for_data_at_rest_is_given_more_time_and_the_lowest_priority() {
        use windows::Win32::System::Threading::IDLE_PRIORITY_CLASS;
        let folder = Folder::new();
        let mut inspector = stub(&folder);
        inspector.limits.wall = Duration::from_millis(300);
        inspector.limits.wall_low_priority = Duration::from_secs(20);
        // A reading that takes a second: too long for a file on its way, not for the search.
        let slow = folder.file("slow.txt", "priority 1000\n");
        assert_eq!(read(&inspector, &slow), Inspection::unread("timeout"));
        let inspection = inspector.inspect(&slow, true, &StopToken::new()).unwrap();
        assert!(inspection.inspected());
        assert_eq!(inspection.text, IDLE_PRIORITY_CLASS.0.to_string());
        inspector.limits.wall = Duration::from_secs(20);
        assert_ne!(read(&inspector, &folder.file("fast.txt", "priority 0\n")).text, IDLE_PRIORITY_CLASS.0.to_string());
    }

    #[test]
    fn the_stop_signal_ends_a_reading_at_once() {
        let folder = Folder::new();
        let inspector = stub(&folder);
        let stop = StopToken::new();
        let raiser = stop.clone();
        let raised = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            raiser.stop();
        });
        let started = Instant::now();
        let inspection = inspector.inspect(&folder.file("idle.txt", "sleep\n"), false, &stop).unwrap();
        raised.join().unwrap();
        assert_eq!(inspection, Inspection::unread("timeout"));
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
        // An agent that is already stopping reads nothing.
        assert_eq!(inspector.inspect(&folder.file("idle.txt", "sleep\n"), true, &stop).unwrap(), Inspection::unread("timeout"));
    }

    #[test]
    fn the_module_is_held_to_its_memory_and_its_processor_time() {
        let folder = Folder::new();
        let mut inspector = stub(&folder);
        // 512 MiB asked where 384 MiB are allowed: the module ends without an answer.
        let started = Instant::now();
        assert_eq!(read(&inspector, &folder.file("greedy.txt", "memory 512\n")), Inspection::unread("parser_failed"));
        // Within its bound it works.
        assert!(read(&inspector, &folder.file("modest.txt", "memory 64\n")).inspected());
        assert!(started.elapsed() < Duration::from_secs(15), "{:?}", started.elapsed());
        // A parser that never stops computing is ended by its processor time, well before the clock.
        inspector.limits.processor = Duration::from_secs(1);
        let started = Instant::now();
        assert_eq!(read(&inspector, &folder.file("busy.txt", "spin\n")), Inspection::unread("parser_failed"));
        assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    }

    fn environment_of(inspector: &Inspector, folder: &Folder, low_priority: bool) -> std::collections::BTreeMap<String, String> {
        let inspection = inspector.inspect(&folder.file("environment.txt", "environment\n"), low_priority, &StopToken::new()).unwrap();
        assert!(inspection.inspected());
        inspection.text.lines().filter_map(|line| line.split_once('=')).map(|(name, value)| (name.to_uppercase(), value.to_string())).collect()
    }

    #[test]
    fn the_module_is_given_no_more_of_the_environment_than_it_needs() {
        let folder = Folder::new();
        let mut inspector = stub(&folder);
        // What the agent holds in its own environment: the address of its server, a token of enrolment.
        let secret = format!("DLP_TEST_SECRET_{}", uuid::Uuid::new_v4().simple()).to_uppercase();
        std::env::set_var(&secret, "token-of-the-agent");
        let seen = environment_of(&inspector, &folder, false);
        std::env::remove_var(&secret);
        assert!(!seen.contains_key(&secret));
        assert!(!seen.values().any(|value| value.contains("token-of-the-agent")));
        for name in seen.keys() {
            assert!(PASSED_VARIABLES.contains(&name.as_str()) || ["DLP_TESSERACT", "DLP_INSPECT_BUDGET", "GOMEMLIMIT"].contains(&name.as_str()), "the module was given {name}");
        }
        for name in ["USERNAME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "COMPUTERNAME"] {
            assert!(std::env::var_os(name).is_none() || !seen.contains_key(name), "the module was given {name}");
        }
        for name in ["PATH", "SYSTEMROOT", "TEMP"] {
            assert_eq!(seen.get(name).map(String::as_str), std::env::var(name).ok().as_deref(), "{name}");
        }
        // The module is told the time it has — less than the time after which it is ended by force, and a little
        // more for the search for data at rest — and to keep its memory under the cap of its job.
        assert_eq!(seen.get("DLP_INSPECT_BUDGET").map(String::as_str), Some("8"));
        assert_eq!(seen.get("GOMEMLIMIT").map(String::as_str), Some("301989888"));
        assert_eq!(environment_of(&inspector, &folder, true).get("DLP_INSPECT_BUDGET").map(String::as_str), Some("10"));
        let bounds = Limits::default();
        assert!(bounds.budget + Duration::from_secs(1) < bounds.wall && bounds.budget_low_priority + Duration::from_secs(1) < bounds.processor);
        // No Tesseract beside the agent: the module is told not to look for one, and there is no second reader.
        assert_eq!(seen.get("DLP_TESSERACT").map(String::as_str), Some("off"));
        assert!(!seen.contains_key("DLP_OCR_EXTRA") && !seen.contains_key("TESSDATA_PREFIX") && !seen.contains_key("DLP_OCR_LANGUAGES"));

        // Tesseract delivered with the agent, two of its three languages installed, and the OCR of Windows.
        let data = folder.0.join("ocr").join("tessdata");
        fs::create_dir_all(&data).unwrap();
        let program = folder.0.join("ocr").join("tesseract.exe");
        for delivered in [&program, &data.join("rus.traineddata"), &data.join("eng.traineddata")] {
            fs::write(delivered, "").unwrap();
        }
        let agent = folder.file("dlp-agent.exe", "");
        inspector.second_reader = OnceLock::from(Some(agent.clone()));
        let seen = environment_of(&inspector, &folder, false);
        assert_eq!(seen.get("DLP_TESSERACT"), Some(&program.display().to_string()));
        assert_eq!(seen.get("TESSDATA_PREFIX"), Some(&data.display().to_string()));
        assert_eq!(seen.get("DLP_OCR_LANGUAGES").map(String::as_str), Some("rus+eng"));
        assert_eq!(seen.get("DLP_OCR_EXTRA"), Some(&agent.display().to_string()));
    }

    #[test]
    fn tesseract_is_found_as_the_c_sharp_agent_found_it() {
        let folder = Folder::new();
        let install = folder.0.join("agent");
        let data = install.join("ocr").join("tessdata");
        fs::create_dir_all(&data).unwrap();
        let settings = |tesseract: Option<&str>, data: Option<&Path>, languages: Option<&str>| ReaderSettings {
            tesseract: tesseract.map(OsString::from),
            data: data.map(|data| data.as_os_str().to_os_string()),
            languages: languages.map(String::from),
        };
        // Nothing delivered: nothing found.
        assert_eq!(find_tesseract(&ReaderSettings::default(), &install), None);
        let program = folder.file("agent/ocr/tesseract.exe", "");
        // The program without a language it can read in is no reader.
        assert_eq!(find_tesseract(&ReaderSettings::default(), &install), None);
        for language in ["kaz", "rus", "eng", "deu"] {
            folder.file(&format!("agent/ocr/tessdata/{language}.traineddata"), "");
        }
        let found = |languages: &str| Some(Tesseract { program: program.clone(), data: data.clone(), languages: languages.to_string() });
        assert_eq!(find_tesseract(&ReaderSettings::default(), &install), found("kaz+rus+eng"));
        assert_eq!(find_tesseract(&settings(Some("  "), None, Some("")), &install), found("kaz+rus+eng"));
        // The languages wanted, in the order wanted, those installed only; a name that is not a language is no path.
        assert_eq!(find_tesseract(&settings(None, None, Some(" deu + rus ++ fra+../tessdata/kaz+kaz")), &install), found("deu+rus+kaz"));
        assert_eq!(find_tesseract(&settings(None, None, Some("fra+ita")), &install), None);
        // Turned off, in any case of letters.
        assert_eq!(find_tesseract(&settings(Some("off"), None, None), &install), None);
        assert_eq!(find_tesseract(&settings(Some("OFF"), None, None), &install), None);
        // Another program, with its own folder of languages or one named apart.
        let other = folder.file("other.exe", "");
        assert_eq!(find_tesseract(&settings(Some(&other.display().to_string()), None, None), &install), None);
        let elsewhere = folder.0.join("languages");
        fs::create_dir_all(&elsewhere).unwrap();
        folder.file("languages/kaz.traineddata", "");
        assert_eq!(
            find_tesseract(&settings(Some(&other.display().to_string()), Some(&elsewhere), None), &install),
            Some(Tesseract { program: other.clone(), data: elsewhere.clone(), languages: "kaz".into() })
        );
        assert_eq!(find_tesseract(&settings(None, Some(&elsewhere), Some("rus+kaz")), &install), Some(Tesseract { program, data: elsewhere, languages: "kaz".into() }));
        assert_eq!(find_tesseract(&settings(Some(&folder.0.join("absent.exe").display().to_string()), None, None), &install), None);
    }

    // ---------------------------------------------------------------- the module itself, when it is built

    /// The content module from the package under test, or the local `agent\dist` package.
    fn real(folder: &Folder) -> Option<Inspector> {
        let dist = std::env::var_os("DLP_AGENT_DIST").map(PathBuf::from)
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dist"));
        let module = dist.join(MODULE_NAME);
        if !module.is_file() {
            println!("skipped: the content module is not built ({})", module.display());
            return None;
        }
        Some(Inspector { module, install_dir: folder.0.clone(), limits: Limits::default(), readers: Some(ReaderSettings::default()), second_reader: OnceLock::from(None) })
    }

    fn sample(name: &str) -> Vec<u8> {
        fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../server/internal/inspect/testdata").join(name)).unwrap()
    }

    fn crc32(data: &[u8]) -> u32 {
        static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
        let table = TABLE.get_or_init(|| {
            let mut table = [0u32; 256];
            for (byte, entry) in table.iter_mut().enumerate() {
                *entry = (0..8).fold(byte as u32, |crc, _| if crc & 1 == 1 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 });
            }
            table
        });
        !data.iter().fold(u32::MAX, |crc, byte| table[((crc ^ u32::from(*byte)) & 0xff) as usize] ^ (crc >> 8))
    }

    /// A ZIP archive of stored members.
    fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let (mut out, mut directory) = (Vec::new(), Vec::new());
        for (name, data) in entries {
            let offset = out.len() as u32;
            // Version 2.0, names in UTF-8, stored, 1 January 1980, checksum, sizes, the length of the name.
            let mut header = Vec::new();
            for field in [20u16, 0x0800, 0, 0, 0x21] {
                header.extend_from_slice(&field.to_le_bytes());
            }
            for field in [crc32(data), data.len() as u32, data.len() as u32] {
                header.extend_from_slice(&field.to_le_bytes());
            }
            header.extend_from_slice(&(name.len() as u16).to_le_bytes());
            header.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&header);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            directory.extend_from_slice(b"PK\x01\x02");
            directory.extend_from_slice(&20u16.to_le_bytes());
            directory.extend_from_slice(&header);
            // No comment, the first disk, no attributes.
            directory.extend_from_slice(&[0u8; 10]);
            directory.extend_from_slice(&offset.to_le_bytes());
            directory.extend_from_slice(name.as_bytes());
        }
        let start = out.len() as u32;
        out.extend_from_slice(&directory);
        out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        for _ in 0..2 {
            out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        }
        out.extend_from_slice(&(directory.len() as u32).to_le_bytes());
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    /// A tar archive of ordinary files.
    fn tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in entries {
            let mut header = [0u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            header[100..108].copy_from_slice(b"0000600\0");
            header[108..116].copy_from_slice(b"0000000\0");
            header[116..124].copy_from_slice(b"0000000\0");
            header[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
            header[136..148].copy_from_slice(b"00000000000\0");
            header[148..156].copy_from_slice(b"        ");
            header[156] = b'0';
            header[257..265].copy_from_slice(b"ustar\x0000");
            let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
            header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            out.extend_from_slice(&header);
            out.extend_from_slice(data);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    /// A gzip stream of stored blocks.
    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
        let blocks: Vec<&[u8]> = data.chunks(0xffff).collect();
        for (index, block) in blocks.iter().enumerate() {
            out.push(u8::from(index + 1 == blocks.len()));
            out.extend_from_slice(&(block.len() as u16).to_le_bytes());
            out.extend_from_slice(&(!(block.len() as u16)).to_le_bytes());
            out.extend_from_slice(block);
        }
        out.extend_from_slice(&crc32(data).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out
    }

    fn docx(text: &str) -> Vec<u8> {
        let document =
            format!(r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>"#);
        zip(&[("[Content_Types].xml", br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#), ("word/document.xml", document.as_bytes())])
    }

    fn odt(text: &str) -> Vec<u8> {
        let content = format!(
            r#"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:text><text:p>{text}</text:p></office:text></office:body></office:document-content>"#
        );
        zip(&[("mimetype", b"application/vnd.oasis.opendocument.text"), ("content.xml", content.as_bytes())])
    }

    /// The Cyrillic code page of Windows, in which most older files of Kazakhstan are written.
    fn windows_1251(text: &str) -> Vec<u8> {
        text.chars().map(|c| if c.is_ascii() { c as u8 } else { (c as u32 - 0x410 + 0xc0) as u8 }).collect()
    }

    /// The smallest Office 97 container whose directory names an «EncryptedPackage» stream: a Word file with a password.
    fn encrypted_office() -> Vec<u8> {
        let mut file = vec![0u8; 1024];
        file[..8].copy_from_slice(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
        file[0x1e] = 9;
        for (at, name) in [(512, "Root Entry"), (512 + 128, "EncryptedPackage")] {
            for (index, unit) in name.encode_utf16().enumerate() {
                file[at + 2 * index..at + 2 * index + 2].copy_from_slice(&unit.to_le_bytes());
            }
        }
        file
    }

    const IIN: &str = "900515300018";

    /// The samples and the expectations of the tests of the server (`server/internal/inspect/inspect_test.go`) and of
    /// the self-test of the C# agent (`agent-windows/ArchiveSelfTest.cs`), through the module the agent runs.
    #[test]
    fn the_real_module_reads_files_by_their_bytes_and_opens_archives() {
        let folder = Folder::new();
        let Some(inspector) = real(&folder) else { return };
        let mut checks = 0;
        let mut expect = |name: &str, content: &[u8], status: &str, reason: &str, format: &str, found: &[&str]| {
            let inspection = read(&inspector, &folder.file(name, content));
            let fits = inspection.status == status
                && (reason.is_empty() || inspection.reason == reason)
                && (format.is_empty() || inspection.format == format)
                && found.iter().all(|id| inspection.counts.get(*id).is_some_and(|count| *count > 0))
                && (inspection.inspected() || (inspection.counts.is_empty() && inspection.text.is_empty()));
            assert!(fits, "{name}: expected {status}/{reason}/{format} with {found:?}, got {}/{}/{} with {:?}", inspection.status, inspection.reason, inspection.format, inspection.counts);
            checks += 1;
            inspection
        };

        // Archives made by the real programs: RAR 5, 7-Zip, Info-ZIP.
        expect("plain.rar", &sample("plain.rar"), "inspected", "", "rar", &["kz_iin", "confidential_marker"]);
        let solid = expect("solid.rar", &sample("solid.rar"), "inspected", "", "rar", &["kz_iin"]);
        assert_eq!(json::number(&solid.answer, "archive_documents"), Some(3), "a solid RAR was not read member by member");
        expect("plain.7z", &sample("plain.7z"), "inspected", "", "7z", &["kz_iin"]);
        for name in ["encrypted-files.rar", "encrypted-headers.rar", "encrypted-files.7z", "encrypted-headers.7z", "encrypted-zipcrypto.zip", "encrypted-aes.zip"] {
            expect(name, &sample(name), "not_inspected", "encrypted", "", &[]);
        }

        // A ZIP with a Word document and a clean text; an ODT in a ZIP in a .tar.gz.
        let word = docx(&format!("Заявление. ИИН {IIN}."));
        let zipped = expect("documents.zip", &zip(&[("заявление.docx", &word), ("readme.txt", "Обычный текст.".as_bytes())]), "inspected", "", "zip", &["kz_iin"]);
        assert_eq!(json::number(&zipped.answer, "archive_documents"), Some(2), "not every document of a ZIP was read");
        assert_eq!(zipped.counts, counts(&[("kz_iin", 1)]));
        assert!(zipped.text.contains(IIN), "the text for the rules on words is missing");
        let card = odt(&format!("Номер карты 4111 1111 1111 1111, ИИН {IIN}"));
        let nested = gzip(&tar(&[("inner.zip", &zip(&[("карта.odt", &card)])), ("clean.txt", "ничего".as_bytes())]));
        expect("nested.tar.gz", &nested, "inspected", "", "gzip", &["kz_iin", "payment_card"]);

        // An encrypted member hides what it holds: nothing else found means «not inspected»; a finding next to it stands.
        let locked = sample("encrypted-zipcrypto.zip");
        expect("clean-with-locked.zip", &zip(&[("locked.zip", &locked), ("readme.txt", "Обычный текст.".as_bytes())]), "not_inspected", "encrypted", "", &[]);
        let partial = expect("found-with-locked.zip", &zip(&[("locked.zip", &locked), ("заявление.docx", &word)]), "inspected", "", "", &["kz_iin"]);
        assert!(json::flag(&partial.answer, "partial"), "an archive with an unreadable member was not marked partial");
        let mut details = Map::new();
        partial.describe(&mut details);
        // The archive, the archive inside it with its one locked member, the document.
        assert_eq!(
            Value::Object(details),
            json!({"detected_format": "zip", "archive_documents": 1, "archive_members": 3, "partial": true, "unread_encrypted": 1, "unread_damaged": 0, "unread_limit": 0, "ocr": false})
        );

        // Limits: an archive nested too deep, a picture larger than is read.
        let mut deep = format!("ИИН {IIN}").into_bytes();
        for _ in 0..7 {
            deep = zip(&[("level.zip", &deep)]);
        }
        expect("deep.zip", &deep, "not_inspected", "archive_depth", "", &[]);
        let mut huge = vec![0xff, 0xd8, 0xff, 0xe0];
        huge.resize((dlp_core::content::MAX_DOCUMENT_BYTES + 1) as usize, 0);
        expect("huge.jpg", &huge, "not_inspected", "size_limit", "picture", &[]);

        // The type is told by the bytes: a document renamed to a picture, a program renamed to text.
        expect("фото отпуска.jpg", &word, "inspected", "", "docx", &["kz_iin"]);
        let mut program = b"MZ\x90\x00".to_vec();
        program.resize(4096, 0);
        expect("clean-notes.txt", &program, "not_inspected", "unsupported_format", "program", &[]);

        // RTF with a Cyrillic code page and \u letters of Kazakh («құпия»); OpenDocument; an older code page; UTF-16.
        let kazakh: String = [1179, 1201, 1087, 1080, 1103].iter().map(|code| format!("\\u{code}?")).collect();
        let rtf = format!(r"{{\rtf1\ansi\ansicpg1251{{\fonttbl{{\f0 Arial;}}}}{{\*\generator Test;}}\f0 \'c8\'c8\'cd {IIN} {kazakh}\par}}");
        expect("письмо.rtf", rtf.as_bytes(), "inspected", "", "rtf", &["kz_iin", "confidential_marker"]);
        expect("карта.odt", &card, "inspected", "", "odt", &["payment_card"]);
        expect("старый.txt", &windows_1251("Паспорт N12345678, конфиденциально"), "inspected", "", "text", &["kz_id_document", "confidential_marker"]);
        let mut unicode = vec![0xff, 0xfe];
        unicode.extend(format!("ИИН {IIN}").encode_utf16().flat_map(u16::to_le_bytes));
        expect("unicode.txt", &unicode, "inspected", "", "text", &["kz_iin"]);
        expect("договор.docx", &encrypted_office(), "not_inspected", "encrypted", "ms_office_encrypted", &[]);

        // The detectors the agent shares with the server, each value once across the documents of an archive.
        let requisites = "БИН 100540000008, тел. +7 701 123 45 67. Обработка персональных данных. Диагноз: здоров.";
        expect("реквизиты.txt", requisites.as_bytes(), "inspected", "", "text", &["kz_bin", "kz_phone", "personal_data_marker", "medical_data"]);
        let twice = zip(&[("a.txt", format!("ИИН {IIN}").as_bytes()), ("b.txt", format!("снова ИИН {IIN}, тел. +7 701 123 45 67 и 8 (701) 123-45-67").as_bytes())]);
        assert_eq!(expect("twice.zip", &twice, "inspected", "", "zip", &[]).counts, counts(&[("kz_iin", 1), ("kz_phone", 1)]));
        // What the module counts for a text, the agent counts for the same text held in memory.
        assert_eq!(expect("same.txt", requisites.as_bytes(), "inspected", "", "", &[]).counts, crate::tally::counts(requisites));

        // A key of an electronic signature under the name of a photo: known by its bytes.
        let mut key = vec![0x30, 0x82, 0x0a, 0x10, 0x02, 0x01, 0x03, 0x30, 0x82, 0x09, 0xd6, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x82, 0x09, 0xc7];
        key.resize(2600, 0x5a);
        let disguised = expect("отпуск.jpg", &key, "inspected", "", "", &["eds_key"]);
        assert_eq!(disguised.key_containers, ["pkcs12"]);
        assert_eq!(disguised.key_containers, crate::key_containers(&key));
        assert_eq!(disguised.counts, counts(&[("eds_key", 1)]));

        // A clean file is inspected and holds nothing; an empty one has nothing to read.
        let clean = expect("clean.txt", "Расписание занятий на осенний семестр.".as_bytes(), "inspected", "", "text", &[]);
        assert!(clean.counts.is_empty() && clean.key_containers.is_empty());
        expect("empty.txt", b"", "not_inspected", "unsupported_format", "unknown", &[]);
        assert_eq!(checks, 28);

        // A file that is gone, a folder, a file another program holds for itself: answers, not errors.
        let stop = StopToken::new();
        let gone = inspector.inspect(&folder.0.join("gone.txt"), false, &stop).unwrap();
        assert_eq!(gone, Inspection { answer: json!({"status": "not_inspected", "reason": "unreadable", "format": "unknown", "ocr": false}), ..Inspection::unread("unreadable") });
        assert_eq!(inspector.inspect(&folder.0, false, &stop).unwrap().reason, "unreadable");
        let held = folder.file("held.txt", format!("ИИН {IIN}"));
        {
            use std::os::windows::fs::OpenOptionsExt;
            let _exclusive = fs::OpenOptions::new().read(true).share_mode(0).open(&held).unwrap();
            assert_eq!(inspector.inspect(&held, true, &stop).unwrap().reason, "unreadable");
        }
        assert!(inspector.inspect(&held, true, &stop).unwrap().inspected());
        {
            // A file another program holds with the right to delete or rename it — an editor that saves through a
            // temporary file, a browser finishing a download — is read, as the C# parser read it.
            use std::os::windows::fs::OpenOptionsExt;
            const GENERIC_READ: u32 = 0x8000_0000;
            const DELETE: u32 = 0x0001_0000;
            let _for_deletion = fs::OpenOptions::new().access_mode(GENERIC_READ | DELETE).share_mode(7).open(&held).unwrap();
            assert_eq!(inspector.inspect(&held, false, &stop).unwrap().counts, counts(&[("kz_iin", 1)]));
        }

        // A path longer than the classic limit of Windows, as folders on a removable medium may be.
        let deep = (0..12).fold(folder.0.clone(), |path, _| path.join("очень длинное имя папки для проверки"));
        fs::create_dir_all(&deep).unwrap();
        let far = deep.join("заявление.txt");
        fs::write(&far, format!("ИИН {IIN}")).unwrap();
        assert!(far.as_os_str().len() > 400);
        assert_eq!(inspector.inspect(&far, false, &stop).unwrap().counts, counts(&[("kz_iin", 1)]));
    }

    /// Files larger than a document held in memory, read as the parser of the C# agent read them
    /// (`agent-windows/DocumentReader.cs`, `ReadFile`).
    #[test]
    fn the_real_module_reads_large_files_from_the_disk() {
        let folder = Folder::new();
        let Some(mut inspector) = real(&folder) else { return };
        // Check the parser's streaming behavior independently of how quickly this test host schedules it.
        inspector.limits.budget = Duration::from_secs(30);
        inspector.limits.wall = Duration::from_secs(35);
        inspector.limits.processor = Duration::from_secs(30);
        let document = dlp_core::content::MAX_DOCUMENT_BYTES as usize;

        // An export of a database: a text of 60 MiB is found by its beginning.
        let line = format!("Студент Образцов, ИИН {IIN}, тел. +7 701 123 45 67\n");
        let export = line.repeat((60 << 20) / line.len() + 1);
        let inspection = read(&inspector, &folder.file("выгрузка.csv", &export.as_bytes()[..60 << 20]));
        assert!(inspection.inspected() && inspection.format == "text", "{:?}", inspection.reason);
        assert_eq!(inspection.counts, counts(&[("kz_iin", 1), ("kz_phone", 1)]));
        assert!(!json::flag(&inspection.answer, "partial") && inspection.text.contains(IIN));

        // An archive larger than a document is read from the disk member by member.
        let word = docx(&format!("Заявление. ИИН {IIN}."));
        let video = vec![0u8; 14 << 20];
        let archive = zip(&[("video.mp4", &video), ("disk.img", &video), ("заявление.docx", &word)]);
        assert!(archive.len() > document);
        let inspection = read(&inspector, &folder.file("архив.zip", &archive));
        assert!(inspection.inspected() && inspection.format == "zip", "{:?}", inspection.reason);
        assert_eq!(inspection.counts, counts(&[("kz_iin", 1)]));
        assert_eq!((json::number(&inspection.answer, "archive_documents"), json::number(&inspection.answer, "archive_members")), (Some(1), Some(3)));
        assert!(!json::flag(&inspection.answer, "partial"));
        // A member larger than a document is left out and said so; what stands beside it is found.
        let huge = vec![0u8; document + 1];
        let inspection = read(&inspector, &folder.file("с фильмом.zip", zip(&[("film.mkv", &huge), ("заявление.docx", &word)])));
        assert_eq!(inspection.counts, counts(&[("kz_iin", 1)]));
        assert_eq!((json::flag(&inspection.answer, "partial"), json::text(&inspection.answer, "limit"), json::number(&inspection.answer, "unread_limit")), (true, "size_limit", Some(1)));
        // The same in a tar archive, read as a stream.
        let inspection = read(&inspector, &folder.file("архив.tar", tar(&[("video.mp4", &video), ("disk.img", &video), ("notes.txt", format!("ИИН {IIN}").as_bytes())])));
        assert!(inspection.inspected() && inspection.format == "tar", "{:?}", inspection.reason);
        assert_eq!(inspection.counts, counts(&[("kz_iin", 1)]));

        // A key of an electronic signature is known by the beginning of a file of any size.
        let mut key = vec![0x30, 0x82, 0x0a, 0x10, 0x02, 0x01, 0x03, 0x30, 0x82, 0x09, 0xd6, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x82, 0x09, 0xc7];
        key.resize(document + 1, 0);
        let inspection = read(&inspector, &folder.file("отпуск.mov", &key));
        assert!(inspection.inspected());
        assert_eq!((inspection.counts.clone(), inspection.key_containers.as_slice()), (counts(&[("eds_key", 1)]), &["pkcs12".to_string()][..]));
        assert_eq!((json::flag(&inspection.answer, "partial"), json::text(&inspection.answer, "limit")), (true, "size_limit"));

        // Any other large file that is neither a text nor an archive is not read.
        let mut program = b"MZ\x90\x00".to_vec();
        program.resize(document + 1, 0);
        let inspection = read(&inspector, &folder.file("setup.exe", &program));
        assert_eq!((inspection.status.as_str(), inspection.reason.as_str(), inspection.format.as_str()), ("not_inspected", "size_limit", "program"));
    }

    /// A reading that takes longer than the module is given ends with what was found, marked as read in part —
    /// inside the time after which the module would be ended by force and nothing would be known.
    #[test]
    fn the_real_module_answers_in_time_with_what_it_has_found() {
        let folder = Folder::new();
        let Some(mut inspector) = real(&folder) else { return };
        inspector.limits.budget = Duration::from_secs(1);
        inspector.limits.budget_low_priority = Duration::from_secs(1);
        // A small document with an IIN, then journals each of which takes the detectors of the module seconds.
        let journal = "Запись журнала: заявление принято, сумма 4500 тг, отдел кадров.\n".repeat(40_000);
        let first = format!("ИИН {IIN}");
        let mut members: Vec<(&str, &[u8])> = vec![("first.txt", first.as_bytes())];
        members.extend(std::iter::repeat_n(("journal.txt", journal.as_bytes()), 6));
        let archive = folder.file("журналы.zip", zip(&members));
        for low_priority in [false, true] {
            let started = Instant::now();
            let inspection = inspector.inspect(&archive, low_priority, &StopToken::new()).unwrap();
            let took = started.elapsed();
            // A busy host may exhaust the parser's budget before it has inspected the first member.
            // A parser-timeout answer still proves it returned before the agent's hard deadline.
            if !inspection.inspected() {
                assert_eq!(inspection.reason, "time_limit", "after {took:?}");
                assert!(inspection.counts.is_empty());
                continue;
            }
            assert_eq!(inspection.counts, counts(&[("kz_iin", 1)]));
            assert_eq!((json::flag(&inspection.answer, "partial"), json::text(&inspection.answer, "limit")), (true, "time_limit"));
            let documents = json::number_or(&inspection.answer, "archive_documents", 0);
            assert!((1..7).contains(&documents), "{documents} documents read");
        }
    }

    /// Text on pictures (CI-05): the module reads with Tesseract and, through «--ocr-image», with the OCR of Windows.
    /// The sample is drawn, with made-up numbers (`server/internal/inspect/testdata/kazakh-id.jpg`).
    #[test]
    fn the_real_module_reads_text_on_pictures_with_the_readers_of_this_computer() {
        let folder = Folder::new();
        let Some(mut inspector) = real(&folder) else { return };
        let picture = folder.file("куәлік.jpg", sample("kazakh-id.jpg"));

        // No reader at all: the picture is not inspected, and the reason says why.
        let unread = read(&inspector, &picture);
        assert_eq!((unread.status.as_str(), unread.reason.as_str(), unread.format.as_str()), ("not_inspected", "ocr_unavailable", "picture"));

        // The OCR of Windows alone, asked the way the agent is asked: «<program> --ocr-image».
        let windows = ocr::windows_available();
        if windows {
            inspector.second_reader = OnceLock::from(Some(ocr_program()));
            let inspection = read(&inspector, &picture);
            assert!(inspection.inspected() && json::flag(&inspection.answer, "ocr"), "{:?}", inspection.answer);
            assert!(inspection.counts.contains_key("kz_iin"), "read by Windows: {:?}", inspection.text);
            // The same picture under another name and inside a Word document.
            assert!(read(&inspector, &folder.file("отпуск.bin", sample("kazakh-id.jpg"))).counts.contains_key("kz_iin"));
            let document = zip(&[
                ("[Content_Types].xml", b"<Types/>"),
                ("word/document.xml", br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>"#),
                ("word/media/image1.jpeg", &sample("kazakh-id.jpg")),
            ]);
            let inspection = read(&inspector, &folder.file("справка.docx", document));
            assert!(inspection.counts.contains_key("kz_iin") && inspection.format == "docx", "{:?}", inspection.answer);
        } else {
            println!("skipped: Windows has no OCR language on this computer");
        }

        // Tesseract of the project with Kazakh, alone and together with Windows.
        let built = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../output/ocr/windows-x64/tesseract.exe");
        let settings = ReaderSettings { tesseract: Some(built.clone().into_os_string()), ..ReaderSettings::default() };
        if !find_tesseract(&settings, &folder.0).is_some_and(|tesseract| tesseract.languages.contains("kaz")) {
            println!("skipped: Tesseract with Kazakh is not built ({})", built.display());
            return;
        }
        inspector.readers = Some(settings);
        for second in [None, windows.then(ocr_program)] {
            let both = second.is_some();
            inspector.second_reader = OnceLock::from(second);
            let inspection = read(&inspector, &picture);
            assert!(inspection.inspected() && json::flag(&inspection.answer, "ocr"), "{:?}", inspection.answer);
            // «Жеке куәлік» names the card and «құпия» is a grif: read with their own letters. A number both
            // readers read is counted once.
            assert_eq!(inspection.counts, counts(&[("confidential_marker", 1), ("kz_id_document", 1), ("kz_iin", 1)]), "both readers: {both}; {:?}", inspection.text);
        }
    }
}
