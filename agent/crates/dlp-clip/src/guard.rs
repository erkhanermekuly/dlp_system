//! The decisions of the watch over the clipboard, apart from Windows: a desk tells who is in front and what
//! lies on the clipboard, a judge says whether it may be pasted there.
//!
//! * The `clipboard` channel checks new text regardless of the program in front. A refused copy is cleared and
//!   never restored. Its decision is reported only after the desktop confirms the clear.
//! * When the application of an AI service comes to the front, or something is copied while it is there, the
//!   content of the clipboard is judged by the rules for the site of that service. A text is judged at once, in
//!   memory. Files and pictures take time to read: the clipboard is emptied first and filled again when they may
//!   be pasted, so nothing is pasted before the answer.
//! * Content that may not be pasted is taken off the clipboard and kept in memory; the person is told why. When
//!   another program comes to the front it is put back: only the AI application never saw it. Something copied in
//!   between is what the person wants now, and stays.
//! * Something copied while a content is judged is never taken for that content: it is judged in its turn.
//! * One content is judged once for one application under one set of rules: coming back to the application with
//!   the same content raises no second event, and the person is reminded at most once in two minutes.
//! * Whatever program is in front, a picture that reaches the clipboard — a screenshot taken with PrintScreen,
//!   Win+Shift+S, the snipping tool or any other program — is judged by the rules of the channel «screen» before it
//!   can be pasted: the clipboard is emptied while its text is read. A picture they refuse (personal data, a card,
//!   a bank account on it) is taken away for good and the person is told why; nothing else on the clipboard is read.

use std::time::{Duration, Instant};
use std::sync::{Arc, Mutex};

use dlp_gate::{Answer, ClipboardDecision};

use crate::apps::{Application, Front};
use crate::clip::Clip;

/// How often the person is told again about the same content.
pub const REMIND: Duration = Duration::from_secs(120);

/// What came of putting a content on the clipboard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Put {
    /// The clipboard was written under this number. The next look checks any subsequent sequence change.
    Written(u32),
    /// Something newer was copied; nothing is owed. What is there now is judged in its turn.
    Newer,
    /// Another program holds the clipboard: try again.
    Busy,
}

/// The desktop of the session of a person, as far as the watch needs it.
pub trait Desk {
    /// What stands in front.
    fn front(&mut self) -> Front;
    /// The number Windows gives every change of the clipboard.
    fn sequence(&mut self) -> u32;
    /// What lies on the clipboard, with its number; `None` when another program holds the clipboard right now.
    fn read(&mut self) -> Option<(u32, Clip)>;
    /// Empties the clipboard when its content still has this number. What the content needs to be put back whole
    /// and that was not read for it (its formatting, the rest of a long text) is kept in `clip.forms` first. The
    /// number of the empty clipboard, read at once after it was emptied; `None` when it was not emptied:
    /// something was copied since, or another program holds the clipboard.
    fn empty(&mut self, clip: &mut Clip, sequence: u32) -> Option<u32>;
    /// Puts a content on the clipboard when nothing was copied since `sequence`.
    fn put(&mut self, clip: &Clip, sequence: u32) -> Put;
    /// Takes what was refused out of the history of the clipboard, where Windows keeps one.
    fn forget(&mut self) {}
    /// Whether a picture lies on the clipboard, asked without opening it.
    fn picture(&mut self) -> bool {
        false
    }
    /// The program that put the content on the clipboard, when Windows tells it.
    fn owner(&mut self) -> String {
        String::new()
    }
    /// Checks the text of one update. A refused update is cleared while the clipboard is still open.
    fn inspect_copy(&mut self, _inspect: impl FnOnce(&str, &str, bool) -> Option<ClipboardDecision>) -> Option<(u32, Option<ClipboardDecision>)> {
        None
    }
    /// The text representations of a temporary clipboard entry, for a policy check before restoration.
    fn held_text(&self, clip: &Clip) -> (String, String) {
        (crate::clip::normalize_copy(&clip.text), String::new())
    }
}

/// Says whether a content may be pasted into an application.
pub trait Judge {
    /// Whether any rule could concern the clipboard at all.
    fn watching(&self) -> bool;
    /// Changes when the rules change: an answer given under other rules is asked for again.
    fn generation(&self) -> u64;
    /// Judges and reports. Called once for one content, one application and one set of rules.
    fn judge(&self, clip: &Clip, application: &Application) -> Answer;
    fn copy_generation(&self) -> Option<u64> {
        None
    }
    fn judge_copy(&self, _plain: &str, _html: &str, _partial: bool) -> Option<ClipboardDecision> {
        None
    }
    fn report_copy(&self, _decision: ClipboardDecision) {}
    /// Whether a rule concerns screenshots.
    fn screens(&self) -> bool {
        false
    }
    /// Changes when the rules for screenshots change.
    fn screen_generation(&self) -> u64 {
        self.generation()
    }
    /// Judges a picture on the clipboard as a screenshot and reports. Called once for one picture and one set of rules.
    fn judge_shot(&self, _clip: &Clip, _program: &str) -> Answer {
        Answer { allowed: true, status: "off".to_string(), ..Answer::default() }
    }
}

/// Content taken off the clipboard.
struct Held {
    clip: Clip,
    /// The number of the emptied clipboard: while it stands, nothing was copied since.
    sequence: u32,
    /// The application it was refused for.
    application: String,
    generation: u64,
    /// False: it may be pasted, but the clipboard could not be filled again yet.
    refused: bool,
}

/// The content of this number may be pasted into this application.
struct Passed {
    sequence: u32,
    application: String,
    generation: u64,
}

/// The last answer, kept by what the content was, never the content itself.
struct Last {
    fingerprint: u64,
    application: String,
    generation: u64,
    answer: Answer,
    told: Instant,
}

struct CheckedShot {
    sequence: u32,
    generation: u64,
    program: String,
}

/// The copied text watcher and the foreground watcher share the last checked and reported updates.
#[derive(Clone, Default)]
pub(crate) struct CopyUpdates(Arc<Mutex<CopyState>>);

#[derive(Default)]
struct CopyState {
    checked: Option<(u32, u64)>,
    reported: Option<(u32, u64)>,
}

pub struct Guard<D: Desk, J: Judge> {
    desk: D,
    judge: J,
    tell: Box<dyn Fn(&str) + Send>,
    held: Option<Held>,
    passed: Option<Passed>,
    last: Option<Last>,
    /// Last clipboard update inspected by the all-application text policy, and its rules.
    copied: CopyUpdates,
    /// The last clipboard sequence checked for a screenshot and the source of any restored picture.
    shot: Option<CheckedShot>,
    /// The last screenshot judged, by what it was.
    last_shot: Option<Last>,
}

impl<D: Desk, J: Judge> Guard<D, J> {
    /// `tell`: how the person is told that something was taken off the clipboard.
    pub fn new(desk: D, judge: J, tell: impl Fn(&str) + Send + 'static) -> Guard<D, J> {
        Guard { desk, judge, tell: Box::new(tell), held: None, passed: None, last: None, copied: CopyUpdates::default(), shot: None, last_shot: None }
    }

    #[cfg(windows)]
    pub(crate) fn with_updates(mut self, copied: CopyUpdates) -> Self {
        self.copied = copied;
        self
    }

    /// Whether any rule concerns the clipboard: without one the watch need not look at the desktop at all.
    pub fn watching(&self) -> bool {
        self.copies() || self.judge.watching() || self.judge.screens() || self.held.is_some()
    }

    /// Whether copied text is inspected independently of the current program.
    pub fn copies(&self) -> bool {
        self.judge.copy_generation().is_some()
    }

    /// Whether a rule concerns screenshots.
    pub fn screens(&self) -> bool {
        self.judge.screens()
    }

    /// The judge, for screenshots saved as files.
    pub fn judge(&self) -> &J {
        &self.judge
    }

    /// Tells the person something, as the watch does.
    pub fn say(&self, message: &str) {
        (self.tell)(message)
    }

    /// Whether content is kept off the clipboard right now.
    pub fn holds(&self) -> bool {
        self.held.as_ref().is_some_and(|held| held.refused)
    }

    /// One look at the desktop.
    pub fn step(&mut self, now: Instant) {
        self.watch_copy();
        // Content that may be pasted but could not be put back at once is owed before anything else.
        if self.held.as_ref().is_some_and(|held| !held.refused) {
            self.release();
        }
        if self.judge.screens() {
            self.screenshot(now);
        }
        match self.desk.front() {
            Front::Passing => {}
            Front::Other => self.release(),
            Front::Ai(application) => self.watch(&application, now),
        }
    }

    /// Gives back what was taken away: another program is in front, the rules are gone, the agent stops.
    pub fn release(&mut self) {
        let Some(held) = self.held.take() else { return };
        match self.restore(&held.clip, held.sequence) {
            // A content that may be pasted, owed since its answer: it is there now under its new number.
            Put::Written(sequence) if !held.refused => {
                if held.application.is_empty() {
                    if let Some(shot) = self.shot.as_mut().filter(|shot| shot.sequence == held.sequence) {
                        shot.sequence = sequence;
                    }
                } else {
                    self.passed = Some(Passed { sequence, application: held.application, generation: held.generation });
                }
            }
            Put::Written(_) | Put::Newer => {}
            Put::Busy => self.held = Some(held),
        }
    }

    #[cfg(any(windows, test))]
    pub(crate) fn finish(&mut self) {
        let deadline = Instant::now() + Duration::from_millis(250);
        self.release();
        while self.held.is_some() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
            self.release();
        }
    }

    pub(crate) fn watch_copy(&mut self) {
        self.watch_copy_notified(false);
    }

    pub(crate) fn watch_copy_notified(&mut self, notified: bool) {
        let mut copied = self.copied.0.lock().unwrap_or_else(|e| e.into_inner());
        let Some(generation) = self.judge.copy_generation() else {
            *copied = CopyState::default();
            return;
        };
        if notified {
            // Windows can announce a change before the owner has rendered it and advanced the sequence.
            // Invalidate the cache even if that rendering fails for now, so the next poll will retry.
            copied.checked = None;
        } else if copied.checked == Some((self.desk.sequence(), generation)) {
            return;
        }
        let Some((sequence, decision)) = self.desk.inspect_copy(|plain, html, partial| self.judge.judge_copy(plain, html, partial)) else { return };
        let update = Some((sequence, generation));
        copied.checked = update;
        let Some(decision) = decision else { return };
        if copied.reported == update && !decision.blocks() {
            return;
        }
        copied.reported = update;
        drop(copied);
        self.report_copy(decision);
    }

    fn report_copy(&mut self, decision: ClipboardDecision) {
        if decision.blocks() {
            self.desk.forget();
            (self.tell)(&decision.message);
        }
        self.judge.report_copy(decision);
    }

    fn restore(&mut self, clip: &Clip, sequence: u32) -> Put {
        if self.copies() {
            if self.desk.sequence() != sequence {
                return Put::Newer;
            }
            let (plain, html) = self.desk.held_text(clip);
            if let Some(decision) = self.judge.judge_copy(&plain, &html, clip.cut).filter(ClipboardDecision::blocks) {
                // The text is already off the clipboard. It must not be restored when the general rules now forbid it.
                self.report_copy(decision);
                return Put::Newer;
            }
        }
        self.desk.put(clip, sequence)
    }

    /// A picture that reached the clipboard, whatever program is in front: judged as a screenshot before it can be
    /// pasted anywhere; one the rules refuse is taken away for good.
    fn screenshot(&mut self, now: Instant) {
        let sequence = self.desk.sequence();
        let generation = self.judge.screen_generation();
        let checked = self.shot.as_ref().filter(|shot| shot.sequence == sequence);
        if checked.is_some_and(|shot| shot.generation == generation) || self.held.as_ref().is_some_and(|held| held.sequence == sequence) {
            return;
        }
        if !self.desk.picture() {
            self.shot = Some(CheckedShot { sequence, generation, program: String::new() });
            return;
        }
        let program = checked.map_or_else(|| self.desk.owner(), |shot| shot.program.clone());
        let Some((read_sequence, mut clip)) = self.desk.read() else { return };
        if read_sequence != sequence {
            return;
        }
        let mut shot = CheckedShot { sequence, generation, program };
        if clip.image.is_empty() {
            // A picture beside a text or files is their rendering, not a screenshot: they are judged as what they are.
            self.shot = Some(shot);
            return;
        }
        let fingerprint = clip.fingerprint();
        let known = self.last_shot.as_ref()
            .filter(|last| last.fingerprint == fingerprint && last.generation == generation && last.application == shot.program)
            .map(|last| (last.answer.clone(), last.told));
        if known.as_ref().is_some_and(|(answer, _)| answer.allowed) {
            self.shot = Some(shot);
            return;
        }
        // Until the answer the picture cannot be pasted anywhere. Another program holding the clipboard: next look.
        let Some(emptied) = self.desk.empty(&mut clip, sequence) else { return };
        let (answer, told) = match known {
            Some((answer, told)) => (answer, Some(told)),
            None => (self.judge.judge_shot(&clip, &shot.program), None),
        };
        let program = shot.program.clone();
        if answer.allowed {
            match self.desk.put(&clip, emptied) {
                Put::Written(number) => {
                    shot.sequence = number;
                    self.shot = Some(shot);
                }
                // Something was copied meanwhile: that is judged at the next look.
                Put::Newer => self.shot = None,
                // Owed: the next looks put it back.
                Put::Busy => {
                    self.held = Some(Held { clip, sequence: emptied, application: String::new(), generation, refused: false });
                    shot.sequence = emptied;
                    self.shot = Some(shot);
                }
            }
            self.last_shot = Some(Last { fingerprint, application: program, generation, answer, told: now });
            return;
        }
        self.desk.forget();
        shot.sequence = emptied;
        self.shot = Some(shot);
        let remind = told.is_none_or(|told| now.saturating_duration_since(told) >= REMIND);
        if remind && !answer.message.is_empty() {
            (self.tell)(&answer.message);
        }
        self.last_shot = Some(Last { fingerprint, application: program, generation, answer, told: if remind { now } else { told.unwrap_or(now) } });
    }

    fn watch(&mut self, application: &Application, now: Instant) {
        if !self.judge.watching() {
            self.passed = None;
            return self.release();
        }
        let generation = self.judge.generation();
        let sequence = self.desk.sequence();
        if let Some(held) = self.held.take() {
            if sequence == held.sequence {
                if held.application == application.id && held.generation == generation {
                    self.held = Some(held);
                    return;
                }
                // Another AI application came to the front, or the rules changed: the same content, judged again.
                return self.decide(held.clip, held.sequence, application, generation, true, now);
            }
            // Something was copied since: what was kept is not what the person works with any more.
        }
        if self.passed.as_ref().is_some_and(|passed| passed.sequence == sequence && passed.application == application.id && passed.generation == generation) {
            return;
        }
        let Some((sequence, clip)) = self.desk.read() else { return };
        if clip.is_empty() {
            self.passed = Some(Passed { sequence, application: application.id.clone(), generation });
            return;
        }
        self.decide(clip, sequence, application, generation, false, now);
    }

    fn decide(&mut self, mut clip: Clip, mut sequence: u32, application: &Application, generation: u64, mut emptied: bool, now: Instant) {
        let fingerprint = clip.fingerprint();
        let known = self
            .last
            .as_ref()
            .filter(|last| last.fingerprint == fingerprint && last.application == application.id && last.generation == generation)
            .map(|last| (last.answer.clone(), last.told));
        // Reading files and pictures takes time: until the answer, nothing of them can be pasted. A clipboard that
        // cannot be emptied now — something was copied since it was read, another program holds it — is looked at
        // again at the next look: what is judged is always what lies on the clipboard.
        if known.is_none() && clip.slow() && !emptied {
            let Some(number) = self.desk.empty(&mut clip, sequence) else { return };
            emptied = true;
            sequence = number;
        }
        let (answer, told) = match known {
            Some((answer, told)) => (answer, Some(told)),
            None => (self.judge.judge(&clip, application), None),
        };
        if answer.allowed {
            if emptied {
                match self.restore(&clip, sequence) {
                    Put::Written(number) => sequence = number,
                    // Something was copied while this was judged: that is not what was judged, nothing of it is
                    // passed, and the next look judges it.
                    Put::Newer => {
                        self.last = Some(Last { fingerprint, application: application.id.clone(), generation, answer, told: now });
                        return;
                    }
                    // Owed: the next looks put it back.
                    Put::Busy => self.held = Some(Held { clip, sequence, application: application.id.clone(), generation, refused: false }),
                }
            }
            self.passed = Some(Passed { sequence, application: application.id.clone(), generation });
            self.last = Some(Last { fingerprint, application: application.id.clone(), generation, answer, told: now });
            return;
        }
        if !emptied {
            if let Some(number) = self.desk.empty(&mut clip, sequence) {
                emptied = true;
                sequence = number;
            }
        }
        if emptied {
            self.desk.forget();
            self.held = Some(Held { clip, sequence, application: application.id.clone(), generation, refused: true });
        }
        // A clipboard another program holds open could not be emptied: the next look tries again, and the answer
        // kept below keeps the content from being judged and reported twice.
        let remind = told.is_none_or(|told| now.saturating_duration_since(told) >= REMIND);
        if remind && !answer.message.is_empty() && emptied {
            let hint = dlp_core::texts::say(" В других программах это содержимое снова будет в буфере обмена.", &[]);
            (self.tell)(&format!("{}{hint}", answer.message));
        }
        self.last = Some(Last { fingerprint, application: application.id.clone(), generation, answer, told: if remind { now } else { told.unwrap_or(now) } });
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::rc::Rc;
    use std::sync::{Arc, Mutex};

    /// A desktop as a check stages it.
    #[derive(Default)]
    pub(crate) struct Stage {
        pub front: Option<Front>,
        pub owner: Option<String>,
        pub clip: Clip,
        pub sequence: u32,
        /// Another program holds the clipboard: it cannot be read, emptied or filled.
        pub busy: bool,
        /// Number of attempts to put content that will fail before the other program lets go.
        pub busy_puts: usize,
        /// The desktop refuses an otherwise valid attempt to clear a copied text.
        pub clear_fails: bool,
        pub forgotten: u32,
        pub reads: u32,
        /// Copied by the person right after the next reading, before the watch can do anything with what it read.
        pub after_read: Option<Clip>,
    }

    impl Stage {
        pub fn copy(&mut self, clip: Clip) {
            self.clip = clip;
            self.sequence += 1;
        }
    }

    #[derive(Clone, Default)]
    pub(crate) struct FakeDesk(pub Rc<RefCell<Stage>>);

    impl Desk for FakeDesk {
        fn front(&mut self) -> Front {
            self.0.borrow().front.clone().unwrap_or(Front::Other)
        }
        fn sequence(&mut self) -> u32 {
            self.0.borrow().sequence
        }
        fn read(&mut self) -> Option<(u32, Clip)> {
            let mut stage = self.0.borrow_mut();
            stage.reads += 1;
            if stage.busy {
                return None;
            }
            // As the desk of Windows: the forms kept to be put back are not read.
            let read = (stage.sequence, Clip { forms: Vec::new(), ..stage.clip.clone() });
            if let Some(newer) = stage.after_read.take() {
                stage.copy(newer);
            }
            Some(read)
        }
        fn empty(&mut self, clip: &mut Clip, sequence: u32) -> Option<u32> {
            let mut stage = self.0.borrow_mut();
            if stage.busy || stage.sequence != sequence {
                return None;
            }
            clip.forms = stage.clip.forms.clone();
            stage.copy(Clip::default());
            Some(stage.sequence)
        }
        fn put(&mut self, clip: &Clip, sequence: u32) -> Put {
            let mut stage = self.0.borrow_mut();
            if stage.busy {
                return Put::Busy;
            }
            if stage.busy_puts > 0 {
                stage.busy_puts -= 1;
                return Put::Busy;
            }
            if stage.sequence != sequence {
                return Put::Newer;
            }
            stage.copy(clip.clone());
            Put::Written(stage.sequence)
        }
        fn forget(&mut self) {
            self.0.borrow_mut().forgotten += 1;
        }
        fn picture(&mut self) -> bool {
            !self.0.borrow().clip.image.is_empty()
        }
        fn owner(&mut self) -> String {
            self.0.borrow().owner.clone().unwrap_or_else(|| "SnippingTool.exe".into())
        }
        fn inspect_copy(&mut self, inspect: impl FnOnce(&str, &str, bool) -> Option<ClipboardDecision>) -> Option<(u32, Option<ClipboardDecision>)> {
            let (sequence, clip) = self.read()?;
            let plain = crate::clip::normalize_copy(&clip.text);
            let html = self.0.borrow().clip.forms.iter().find(|(format, _)| *format == 65000)
                .map_or_else(String::new, |(_, bytes)| crate::html::text(bytes));
            let decision = inspect(&plain, &html, clip.cut);
            if decision.as_ref().is_some_and(ClipboardDecision::blocks) {
                if self.0.borrow().clear_fails {
                    return None;
                }
                self.empty(&mut Clip::default(), sequence)?;
            }
            Some((sequence, decision))
        }
    }

    /// Refuses whatever holds «ИИН» (a text) or is named «secret» (a file), and a picture when told to.
    #[derive(Clone, Default)]
    pub(crate) struct Words {
        pub asked: Rc<RefCell<Vec<(String, String)>>>,
        pub off: Rc<RefCell<bool>>,
        pub generation: Rc<RefCell<u64>>,
        pub pictures_refused: bool,
    }

    impl Judge for Words {
        fn watching(&self) -> bool {
            !*self.off.borrow()
        }
        fn generation(&self) -> u64 {
            *self.generation.borrow()
        }
        fn judge(&self, clip: &Clip, application: &Application) -> Answer {
            let what = if !clip.text.is_empty() { clip.text.clone() } else if !clip.files.is_empty() { format!("{:?}", clip.files) } else { "picture".to_string() };
            self.asked.borrow_mut().push((application.id.clone(), what));
            let refused = clip.text.contains("ИИН") || clip.files.iter().any(|file| file.to_string_lossy().contains("secret")) || (self.pictures_refused && clip.picture().is_some());
            Answer {
                allowed: !refused,
                status: if refused { "blocked" } else { "clean" }.to_string(),
                findings: Vec::new(),
                policies: Vec::new(),
                message: if refused { format!("убрано для {}", application.name) } else { String::new() },
                ..Answer::default()
            }
        }
    }

    pub(crate) fn chatgpt() -> Application {
        Application { id: "chatgpt".into(), name: "ChatGPT".into(), site: "chatgpt.com".into() }
    }

    fn claude() -> Application {
        Application { id: "claude".into(), name: "Claude".into(), site: "claude.ai".into() }
    }

    fn text(text: &str) -> Clip {
        Clip { text: text.to_string(), ..Clip::default() }
    }

    struct Bench {
        stage: Rc<RefCell<Stage>>,
        judge: Words,
        told: Arc<Mutex<Vec<String>>>,
        guard: Guard<FakeDesk, Words>,
        now: Instant,
    }

    impl Bench {
        fn new(judge: Words) -> Bench {
            let stage = Rc::new(RefCell::new(Stage::default()));
            let told = Arc::new(Mutex::new(Vec::new()));
            let said = told.clone();
            let guard = Guard::new(FakeDesk(stage.clone()), judge.clone(), move |message: &str| said.lock().unwrap().push(message.to_string()));
            Bench { stage, judge, told, guard, now: Instant::now() }
        }

        fn front(&mut self, front: Front) {
            self.stage.borrow_mut().front = Some(front);
            self.guard.step(self.now);
        }

        fn copy(&mut self, clip: Clip) {
            self.stage.borrow_mut().copy(clip);
            self.guard.step(self.now);
        }

        fn clipboard(&self) -> Clip {
            self.stage.borrow().clip.clone()
        }

        fn asked(&self) -> usize {
            self.judge.asked.borrow().len()
        }

        fn told(&self) -> usize {
            self.told.lock().unwrap().len()
        }
    }

    #[test]
    fn nothing_is_read_while_no_ai_application_is_in_front() {
        let mut bench = Bench::new(Words::default());
        bench.front(Front::Other);
        bench.copy(text("ИИН 900515300018"));
        bench.front(Front::Passing);
        assert_eq!((bench.stage.borrow().reads, bench.asked()), (0, 0));
        assert_eq!(bench.clipboard(), text("ИИН 900515300018"));
    }

    #[test]
    fn forbidden_text_is_taken_away_for_the_ai_application_and_given_back_elsewhere() {
        let mut bench = Bench::new(Words::default());
        bench.copy(text("Иванов, ИИН 900515300018"));
        bench.front(Front::Ai(chatgpt()));
        assert!(bench.clipboard().is_empty() && bench.guard.holds());
        assert!(bench.told.lock().unwrap()[0].starts_with("убрано для ChatGPT"));
        assert_eq!(bench.stage.borrow().forgotten, 1);
        // While the application stays in front the clipboard stays empty and nothing is asked again.
        for _ in 0..5 {
            bench.guard.step(bench.now);
        }
        assert_eq!((bench.asked(), bench.told()), (1, 1));
        // The history of the clipboard or a notice passes in front: nothing changes.
        bench.front(Front::Passing);
        assert!(bench.clipboard().is_empty());
        // Back in the text editor the content is there again.
        bench.front(Front::Other);
        assert_eq!(bench.clipboard(), text("Иванов, ИИН 900515300018"));
        assert!(!bench.guard.holds());
        // Returning with the same content: taken away again, without a second event or a second notice.
        bench.front(Front::Ai(chatgpt()));
        assert!(bench.clipboard().is_empty());
        assert_eq!((bench.asked(), bench.told()), (1, 1));
        // Two minutes later the person is reminded; still no second event.
        bench.front(Front::Other);
        bench.now += REMIND;
        bench.front(Front::Ai(chatgpt()));
        assert_eq!((bench.asked(), bench.told()), (1, 2));
    }

    #[test]
    fn shutdown_restores_a_web_scoped_hold_after_a_briefly_busy_clipboard() {
        let mut bench = Bench::new(Words::default());
        let entry = text("ИИН 900515300018");
        bench.copy(entry.clone());
        bench.front(Front::Ai(chatgpt()));
        assert!(bench.clipboard().is_empty() && bench.guard.holds());

        bench.stage.borrow_mut().busy_puts = 2;
        bench.guard.finish();
        assert_eq!(bench.clipboard(), entry);
    }

    #[test]
    fn clean_text_is_never_touched_and_is_judged_once() {
        let mut bench = Bench::new(Words::default());
        bench.copy(text("Подготовь план занятия"));
        bench.front(Front::Ai(chatgpt()));
        let sequence = bench.stage.borrow().sequence;
        for _ in 0..5 {
            bench.guard.step(bench.now);
        }
        assert_eq!(bench.clipboard(), text("Подготовь план занятия"));
        assert_eq!(bench.stage.borrow().sequence, sequence, "the clipboard was written to");
        assert_eq!((bench.asked(), bench.told(), bench.stage.borrow().reads), (1, 0, 1));
        // Copied again in the application itself: the same content is not judged twice.
        bench.copy(text("Подготовь план занятия"));
        assert_eq!(bench.asked(), 1);
        bench.copy(text("Другой вопрос"));
        assert_eq!(bench.asked(), 2);
    }

    #[test]
    fn what_is_copied_while_the_application_is_in_front_is_judged_too() {
        let mut bench = Bench::new(Words::default());
        bench.front(Front::Ai(chatgpt()));
        bench.copy(text("ИИН 900515300018"));
        assert!(bench.clipboard().is_empty() && bench.guard.holds());
        // The person copies something else in the application: the old content is dropped, the new one judged.
        bench.copy(text("обычный ответ"));
        assert_eq!(bench.clipboard(), text("обычный ответ"));
        assert!(!bench.guard.holds());
        bench.front(Front::Other);
        assert_eq!(bench.clipboard(), text("обычный ответ"), "an older content was put over a newer one");
    }

    /// A file is read for seconds; meanwhile the person copies a text with personal data in another program. The
    /// file may be pasted, but what lies on the clipboard now is the text: it is never passed for the file.
    #[test]
    fn what_is_copied_while_a_file_is_judged_is_judged_in_its_turn() {
        /// Copies a text with an IIN, as the person does in another program, while the file is being read.
        struct Copying(Rc<RefCell<Stage>>, Words);
        impl Judge for Copying {
            fn watching(&self) -> bool {
                true
            }
            fn generation(&self) -> u64 {
                0
            }
            fn judge(&self, clip: &Clip, application: &Application) -> Answer {
                if !clip.files.is_empty() {
                    self.0.borrow_mut().copy(text("Иванов, ИИН 900515300018"));
                }
                self.1.judge(clip, application)
            }
        }
        let stage = Rc::new(RefCell::new(Stage::default()));
        let words = Words::default();
        let mut guard = Guard::new(FakeDesk(stage.clone()), Copying(stage.clone(), words.clone()), |_: &str| {});
        let now = Instant::now();
        stage.borrow_mut().front = Some(Front::Ai(chatgpt()));
        stage.borrow_mut().copy(Clip { files: vec![PathBuf::from(r"C:\Docs\menu.txt")], ..Clip::default() });
        guard.step(now);
        assert_eq!(stage.borrow().clip, text("Иванов, ИИН 900515300018"), "the file was put over what was copied meanwhile");
        // To the text editor and back to the application: the text is judged and taken away.
        stage.borrow_mut().front = Some(Front::Other);
        guard.step(now);
        stage.borrow_mut().front = Some(Front::Ai(chatgpt()));
        guard.step(now);
        assert!(stage.borrow().clip.is_empty() && guard.holds(), "the text copied while the file was read was passed unjudged");
        assert_eq!(words.asked.borrow().last().map(|asked| asked.1.clone()).as_deref(), Some("Иванов, ИИН 900515300018"));
        stage.borrow_mut().front = Some(Front::Other);
        guard.step(now);
        assert_eq!(stage.borrow().clip, text("Иванов, ИИН 900515300018"));
    }

    /// The person copies a file and at once a text: the file was read, but it is no longer what lies there.
    #[test]
    fn a_file_that_is_no_longer_on_the_clipboard_is_not_judged() {
        let mut bench = Bench::new(Words::default());
        bench.front(Front::Ai(chatgpt()));
        bench.stage.borrow_mut().after_read = Some(text("ИИН 900515300018"));
        bench.copy(Clip { files: vec![PathBuf::from(r"C:\Docs\secret.xlsx")], ..Clip::default() });
        bench.guard.step(bench.now);
        assert!(bench.clipboard().is_empty() && bench.guard.holds());
        assert_eq!(*bench.judge.asked.borrow(), [("chatgpt".to_string(), "ИИН 900515300018".to_string())], "a file no longer on the clipboard was judged");
        assert_eq!(bench.told(), 1);
        bench.front(Front::Other);
        assert_eq!(bench.clipboard(), text("ИИН 900515300018"));
    }

    #[test]
    fn what_is_put_back_keeps_the_forms_it_came_with() {
        let mut bench = Bench::new(Words::default());
        let formatted = Clip { text: "Иванов, ИИН 900515300018".into(), forms: vec![(49_161, "{\\rtf1 \\b ИИН\\b0}".as_bytes().to_vec()), (49_420, vec![2, 0, 0, 0])], ..Clip::default() };
        bench.copy(formatted.clone());
        bench.front(Front::Ai(chatgpt()));
        assert!(bench.clipboard().is_empty() && bench.guard.holds());
        bench.front(Front::Other);
        assert_eq!(bench.clipboard(), formatted, "the formatting of the text was lost");
    }

    #[test]
    fn files_and_pictures_cannot_be_pasted_before_the_answer() {
        /// A judge that looks at the clipboard while it reads the file.
        struct Slow(Rc<RefCell<Stage>>, Words, Rc<RefCell<Vec<bool>>>);
        impl Judge for Slow {
            fn watching(&self) -> bool {
                true
            }
            fn generation(&self) -> u64 {
                0
            }
            fn judge(&self, clip: &Clip, application: &Application) -> Answer {
                self.2.borrow_mut().push(self.0.borrow().clip.is_empty());
                self.1.judge(clip, application)
            }
        }
        let stage = Rc::new(RefCell::new(Stage::default()));
        let empty_while_read = Rc::new(RefCell::new(Vec::new()));
        let mut guard = Guard::new(FakeDesk(stage.clone()), Slow(stage.clone(), Words { pictures_refused: true, ..Words::default() }, empty_while_read.clone()), |_: &str| {});
        let now = Instant::now();
        stage.borrow_mut().front = Some(Front::Ai(chatgpt()));

        let clean = Clip { files: vec![PathBuf::from(r"C:\Docs\menu.txt")], ..Clip::default() };
        stage.borrow_mut().copy(clean.clone());
        guard.step(now);
        assert_eq!(stage.borrow().clip, clean, "a file that may be pasted was not given back");
        let secret = Clip { files: vec![PathBuf::from(r"C:\Docs\secret.xlsx")], ..Clip::default() };
        stage.borrow_mut().copy(secret.clone());
        guard.step(now);
        assert!(stage.borrow().clip.is_empty() && guard.holds());
        let screenshot = Clip { image: crate::clip::tests::bitmap(2, 2), ..Clip::default() };
        stage.borrow_mut().copy(screenshot.clone());
        guard.step(now);
        assert!(stage.borrow().clip.is_empty() && guard.holds());
        // Text is judged in memory at once, with the clipboard as it is.
        stage.borrow_mut().copy(text("обычный текст"));
        guard.step(now);
        assert_eq!(*empty_while_read.borrow(), [true, true, true, false]);
        stage.borrow_mut().front = Some(Front::Other);
        guard.step(now);
        assert_eq!(stage.borrow().clip, text("обычный текст"));
    }

    #[test]
    fn content_refused_for_one_application_is_judged_again_for_another_and_under_new_rules() {
        let mut bench = Bench::new(Words::default());
        bench.copy(text("ИИН 900515300018"));
        bench.front(Front::Ai(chatgpt()));
        bench.front(Front::Ai(claude()));
        assert!(bench.clipboard().is_empty());
        assert_eq!(*bench.judge.asked.borrow(), [("chatgpt".to_string(), "ИИН 900515300018".to_string()), ("claude".to_string(), "ИИН 900515300018".to_string())]);
        assert_eq!(bench.told(), 2);
        // The rules change while the content is kept: asked again, once.
        *bench.judge.generation.borrow_mut() = 1;
        bench.guard.step(bench.now);
        bench.guard.step(bench.now);
        assert_eq!(bench.asked(), 3);
        // The rules are withdrawn: everything is given back, and nothing is read any more.
        *bench.judge.off.borrow_mut() = true;
        bench.guard.step(bench.now);
        assert_eq!(bench.clipboard(), text("ИИН 900515300018"));
        assert!(!bench.guard.watching());
        let reads = bench.stage.borrow().reads;
        bench.copy(text("ещё ИИН"));
        assert_eq!(bench.stage.borrow().reads, reads);
    }

    #[test]
    fn a_clipboard_held_by_another_program_is_tried_again_and_nothing_is_lost() {
        let mut bench = Bench::new(Words::default());
        bench.copy(text("ИИН 900515300018"));
        bench.stage.borrow_mut().busy = true;
        bench.front(Front::Ai(chatgpt()));
        // It can neither be read nor emptied now.
        assert_eq!(bench.asked(), 0);
        bench.stage.borrow_mut().busy = false;
        bench.guard.step(bench.now);
        assert!(bench.clipboard().is_empty() && bench.guard.holds());
        // Leaving while the clipboard is held: what was taken away is owed until it can be put back.
        bench.stage.borrow_mut().busy = true;
        bench.front(Front::Other);
        assert!(bench.clipboard().is_empty() && bench.guard.holds());
        bench.stage.borrow_mut().busy = false;
        bench.guard.step(bench.now);
        assert_eq!(bench.clipboard(), text("ИИН 900515300018"));
        assert_eq!((bench.asked(), bench.told()), (1, 1));
    }

    #[test]
    fn a_file_that_may_be_pasted_is_owed_when_the_clipboard_cannot_be_filled_at_once() {
        /// Makes the clipboard busy at the moment the file has been read.
        struct Busy(Rc<RefCell<Stage>>);
        impl Judge for Busy {
            fn watching(&self) -> bool {
                true
            }
            fn generation(&self) -> u64 {
                0
            }
            fn judge(&self, _clip: &Clip, _application: &Application) -> Answer {
                self.0.borrow_mut().busy = true;
                Answer { allowed: true, status: "clean".into(), ..Answer::default() }
            }
        }
        let stage = Rc::new(RefCell::new(Stage::default()));
        let mut guard = Guard::new(FakeDesk(stage.clone()), Busy(stage.clone()), |_: &str| {});
        let now = Instant::now();
        let file = Clip { files: vec![PathBuf::from(r"C:\Docs\menu.txt")], ..Clip::default() };
        stage.borrow_mut().copy(file.clone());
        stage.borrow_mut().front = Some(Front::Ai(chatgpt()));
        guard.step(now);
        assert!(stage.borrow().clip.is_empty() && !guard.holds());
        stage.borrow_mut().busy = false;
        guard.step(now);
        assert_eq!(stage.borrow().clip, file);
        // When the agent stops, what is kept is given back.
        stage.borrow_mut().copy(Clip { files: vec![PathBuf::from(r"C:\Docs\secret.txt")], ..Clip::default() });
        let mut refusing = Guard::new(FakeDesk(stage.clone()), Words::default(), |_: &str| {});
        refusing.step(now);
        assert!(stage.borrow().clip.is_empty());
        refusing.release();
        assert_eq!(stage.borrow().clip.files, vec![PathBuf::from(r"C:\Docs\secret.txt")]);
    }

    /// Rules for screenshots only: a picture whose bytes say «IIN» is refused.
    #[derive(Clone, Default)]
    struct Shots {
        asked: Rc<RefCell<Vec<String>>>,
    }

    impl Judge for Shots {
        fn watching(&self) -> bool {
            false
        }
        fn generation(&self) -> u64 {
            1
        }
        fn judge(&self, _clip: &Clip, _application: &Application) -> Answer {
            unreachable!("no rule for the browser")
        }
        fn screens(&self) -> bool {
            true
        }
        fn judge_shot(&self, clip: &Clip, program: &str) -> Answer {
            self.asked.borrow_mut().push(program.to_string());
            let refused = clip.image.windows(3).any(|part| part == b"IIN");
            Answer { allowed: !refused, status: if refused { "blocked" } else { "clean" }.into(), message: if refused { "снимок удалён".into() } else { String::new() }, ..Answer::default() }
        }
    }

    #[test]
    fn a_screenshot_with_protected_data_is_taken_off_the_clipboard_for_good_whatever_program_is_in_front() {
        let stage = Rc::new(RefCell::new(Stage { front: Some(Front::Other), ..Stage::default() }));
        let told = Arc::new(Mutex::new(Vec::<String>::new()));
        let said = told.clone();
        let judge = Shots::default();
        let mut guard = Guard::new(FakeDesk(stage.clone()), judge.clone(), move |message: &str| said.lock().unwrap().push(message.to_string()));
        let now = Instant::now();
        assert!(guard.watching() && guard.screens());
        // A text is none of the watch's business: not even read.
        stage.borrow_mut().copy(text("Иванов, ИИН 900515300018"));
        guard.step(now);
        assert_eq!(stage.borrow().reads, 0);
        // A screenshot with an IIN on it: judged, taken away, the person told.
        let secret = Clip { image: b"BM...IIN 900515300018...".to_vec(), ..Clip::default() };
        stage.borrow_mut().copy(secret.clone());
        guard.step(now);
        assert_eq!(judge.asked.borrow().as_slice(), ["SnippingTool.exe"]);
        assert!(stage.borrow().clip.is_empty(), "the screenshot is still on the clipboard");
        assert_eq!((told.lock().unwrap().len(), stage.borrow().forgotten), (1, 1));
        // Never given back, whatever comes to the front.
        stage.borrow_mut().front = Some(Front::Passing);
        guard.step(now);
        stage.borrow_mut().front = Some(Front::Other);
        guard.step(now);
        assert!(stage.borrow().clip.is_empty());
        // Taken again: away again, without a second reading or a second notice within two minutes.
        stage.borrow_mut().copy(secret);
        guard.step(now + Duration::from_secs(5));
        assert!(stage.borrow().clip.is_empty());
        assert_eq!((judge.asked.borrow().len(), told.lock().unwrap().len()), (1, 1));
        // A harmless screenshot: judged once and put back; looking again changes nothing.
        let harmless = Clip { image: b"BM...a chart...".to_vec(), ..Clip::default() };
        stage.borrow_mut().copy(harmless.clone());
        guard.step(now);
        assert_eq!(stage.borrow().clip.image, harmless.image);
        let sequence = stage.borrow().sequence;
        guard.step(now);
        guard.step(now);
        assert_eq!((stage.borrow().sequence, judge.asked.borrow().len()), (sequence, 2));
    }
}
