//! The decisions of the watch over the clipboard, apart from Windows: a desk tells who is in front and what
//! lies on the clipboard, a judge says whether it may be pasted there.
//!
//! * While another program is in front nothing is read and nothing is touched.
//! * When the application of an AI service comes to the front, or something is copied while it is there, the
//!   content of the clipboard is judged by the rules for the site of that service. A text is judged at once, in
//!   memory. Files and pictures take time to read: the clipboard is emptied first and filled again when they may
//!   be pasted, so nothing is pasted before the answer.
//! * Content that may not be pasted is taken off the clipboard and kept in memory; the person is told why. When
//!   another program comes to the front it is put back: only the AI application never saw it. Something copied in
//!   between is what the person wants now, and stays.
//! * One content is judged once for one application under one set of rules: coming back to the application with
//!   the same content raises no second event, and the person is reminded at most once in two minutes.

use std::time::{Duration, Instant};

use dlp_gate::Answer;

use crate::apps::{Application, Front};
use crate::clip::Clip;

/// How often the person is told again about the same content.
pub const REMIND: Duration = Duration::from_secs(120);

/// The desktop of the session of a person, as far as the watch needs it.
pub trait Desk {
    /// What stands in front.
    fn front(&mut self) -> Front;
    /// The number Windows gives every change of the clipboard.
    fn sequence(&mut self) -> u32;
    /// What lies on the clipboard, with its number; `None` when another program holds the clipboard right now.
    fn read(&mut self) -> Option<(u32, Clip)>;
    /// Empties the clipboard when its content still has this number; true when it is empty now.
    fn empty(&mut self, sequence: u32) -> bool;
    /// Puts a content on the clipboard when nothing was copied since `sequence`. False: the clipboard is held by
    /// another program, try again; true: done, or something newer is there and nothing is owed.
    fn put(&mut self, clip: &Clip, sequence: u32) -> bool;
    /// Takes what was refused out of the history of the clipboard, where Windows keeps one.
    fn forget(&mut self) {}
}

/// Says whether a content may be pasted into an application.
pub trait Judge {
    /// Whether any rule could concern the clipboard at all.
    fn watching(&self) -> bool;
    /// Changes when the rules change: an answer given under other rules is asked for again.
    fn generation(&self) -> u64;
    /// Judges and reports. Called once for one content, one application and one set of rules.
    fn judge(&self, clip: &Clip, application: &Application) -> Answer;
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

pub struct Guard<D: Desk, J: Judge> {
    desk: D,
    judge: J,
    tell: Box<dyn Fn(&str) + Send>,
    held: Option<Held>,
    passed: Option<Passed>,
    last: Option<Last>,
}

impl<D: Desk, J: Judge> Guard<D, J> {
    /// `tell`: how the person is told that something was taken off the clipboard.
    pub fn new(desk: D, judge: J, tell: impl Fn(&str) + Send + 'static) -> Guard<D, J> {
        Guard { desk, judge, tell: Box::new(tell), held: None, passed: None, last: None }
    }

    /// Whether any rule concerns the clipboard: without one the watch need not look at the desktop at all.
    pub fn watching(&self) -> bool {
        self.judge.watching() || self.held.is_some()
    }

    /// Whether content is kept off the clipboard right now.
    pub fn holds(&self) -> bool {
        self.held.as_ref().is_some_and(|held| held.refused)
    }

    /// One look at the desktop.
    pub fn step(&mut self, now: Instant) {
        // Content that may be pasted but could not be put back at once is owed before anything else.
        if self.held.as_ref().is_some_and(|held| !held.refused) {
            self.release();
        }
        match self.desk.front() {
            Front::Passing => {}
            Front::Other => self.release(),
            Front::Ai(application) => self.watch(&application, now),
        }
    }

    /// Gives back what was taken away: another program is in front, the rules are gone, the agent stops.
    pub fn release(&mut self) {
        if let Some(held) = self.held.take() {
            if !self.desk.put(&held.clip, held.sequence) {
                self.held = Some(held);
            }
        }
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

    fn decide(&mut self, clip: Clip, mut sequence: u32, application: &Application, generation: u64, mut emptied: bool, now: Instant) {
        let fingerprint = clip.fingerprint();
        let known = self
            .last
            .as_ref()
            .filter(|last| last.fingerprint == fingerprint && last.application == application.id && last.generation == generation)
            .map(|last| (last.answer.clone(), last.told));
        // Reading files and pictures takes time: until the answer, nothing of them can be pasted.
        if known.is_none() && clip.slow() && !emptied && self.desk.empty(sequence) {
            emptied = true;
            sequence = self.desk.sequence();
        }
        let (answer, told) = match known {
            Some((answer, told)) => (answer, Some(told)),
            None => (self.judge.judge(&clip, application), None),
        };
        if answer.allowed {
            if emptied {
                if self.desk.put(&clip, sequence) {
                    sequence = self.desk.sequence();
                } else {
                    // Owed: the next looks put it back.
                    self.held = Some(Held { clip, sequence, application: application.id.clone(), generation, refused: false });
                }
            }
            self.passed = Some(Passed { sequence, application: application.id.clone(), generation });
            self.last = Some(Last { fingerprint, application: application.id.clone(), generation, answer, told: now });
            return;
        }
        if !emptied && self.desk.empty(sequence) {
            emptied = true;
            sequence = self.desk.sequence();
        }
        if emptied {
            self.desk.forget();
            self.held = Some(Held { clip, sequence, application: application.id.clone(), generation, refused: true });
        }
        // A clipboard another program holds open could not be emptied: the next look tries again, and the answer
        // kept below keeps the content from being judged and reported twice.
        let remind = told.is_none_or(|told| now.saturating_duration_since(told) >= REMIND);
        if remind && !answer.message.is_empty() {
            (self.tell)(&answer.message);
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
        pub clip: Clip,
        pub sequence: u32,
        /// Another program holds the clipboard: it cannot be read, emptied or filled.
        pub busy: bool,
        pub forgotten: u32,
        pub reads: u32,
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
            (!stage.busy).then(|| (stage.sequence, stage.clip.clone()))
        }
        fn empty(&mut self, sequence: u32) -> bool {
            let mut stage = self.0.borrow_mut();
            if stage.busy || stage.sequence != sequence {
                return false;
            }
            stage.copy(Clip::default());
            true
        }
        fn put(&mut self, clip: &Clip, sequence: u32) -> bool {
            let mut stage = self.0.borrow_mut();
            if stage.busy {
                return false;
            }
            if stage.sequence == sequence {
                stage.copy(clip.clone());
            }
            true
        }
        fn forget(&mut self) {
            self.0.borrow_mut().forgotten += 1;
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
        assert_eq!(*bench.told.lock().unwrap(), ["убрано для ChatGPT"]);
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
                Answer { allowed: true, status: "clean".into(), findings: Vec::new(), policies: Vec::new(), message: String::new() }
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
}
