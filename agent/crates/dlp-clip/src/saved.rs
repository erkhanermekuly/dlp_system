//! Screenshots saved as files. Win+PrintScreen and the snipping tool of Windows save them in the folder «Снимки
//! экрана» of the person (OneDrive keeps it where it moved it). A new picture there is read like a screenshot on the
//! clipboard once it is written whole; one the rules of the channel «screen» refuse is deleted and the person is
//! told. Pictures that were there before the watch started are left alone.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use dlp_gate::Answer;

/// The kinds of files screenshot tools save.
const PICTURES: [&str; 6] = ["png", "jpg", "jpeg", "bmp", "gif", "webp"];

pub struct SavedShots {
    folders: Vec<PathBuf>,
    /// Files seen and their size: a new file is judged once its size stood still between two looks.
    seen: HashMap<PathBuf, Option<u64>>,
    started: bool,
}

fn picture(path: &Path) -> bool {
    path.extension().and_then(|extension| extension.to_str()).is_some_and(|extension| PICTURES.contains(&extension.to_ascii_lowercase().as_str()))
}

impl SavedShots {
    pub fn new(folders: Vec<PathBuf>) -> SavedShots {
        SavedShots { folders, seen: HashMap::new(), started: false }
    }

    pub fn folders(&self) -> &[PathBuf] {
        &self.folders
    }

    /// One look at the folders: `judge` is asked about each new picture written whole; a refused one is deleted.
    pub fn step(&mut self, judge: impl Fn(&Path) -> Answer, tell: impl Fn(&str)) {
        let mut present: Vec<(PathBuf, u64)> = Vec::new();
        for folder in &self.folders {
            let Ok(entries) = std::fs::read_dir(folder) else { continue };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(about) = entry.metadata() else { continue };
                if about.is_file() && picture(&path) {
                    present.push((path, about.len()));
                }
            }
        }
        if !self.started {
            // What was there before: not the person's doing now.
            self.started = true;
            self.seen = present.into_iter().map(|(path, _)| (path, None)).collect();
            return;
        }
        self.seen.retain(|path, _| path.exists());
        for (path, size) in present {
            match self.seen.get(&path).copied() {
                // Judged already, or there before the watch.
                Some(None) => {}
                // Written whole since the last look: judged now.
                Some(Some(before)) if before == size && size > 0 => {
                    self.seen.insert(path.clone(), None);
                    let answer = judge(&path);
                    if !answer.allowed {
                        match dlp_core::fsx::remove(&path) {
                            Ok(()) => tell(&answer.message),
                            Err(error) => log::warn!("A refused screenshot could not be deleted ({})", error.kind()),
                        }
                    }
                }
                // New, or still being written.
                _ => {
                    self.seen.insert(path, Some(size));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn answer(allowed: bool) -> Answer {
        Answer { allowed, status: if allowed { "clean" } else { "blocked" }.into(), message: "Снимок экрана удалён".into(), ..Answer::default() }
    }

    #[test]
    fn a_new_screenshot_is_judged_once_written_and_a_refused_one_is_deleted() {
        let folder = std::env::temp_dir().join(format!("dlp-saved-shots-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("старый.png"), b"old picture").unwrap();
        let mut shots = SavedShots::new(vec![folder.clone(), folder.join("missing")]);
        let asked = RefCell::new(Vec::<String>::new());
        let told = RefCell::new(Vec::<String>::new());
        let judge = |path: &Path| {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            asked.borrow_mut().push(name.clone());
            answer(!name.contains("иин"))
        };
        shots.step(judge, |message| told.borrow_mut().push(message.into()));
        std::fs::write(folder.join("Снимок экрана иин.png"), b"picture with an IIN").unwrap();
        std::fs::write(folder.join("Снимок экрана.png"), b"harmless picture").unwrap();
        std::fs::write(folder.join("заметка.txt"), b"not a picture").unwrap();
        // First seen: not yet judged (it may still be written).
        shots.step(judge, |message| told.borrow_mut().push(message.into()));
        assert!(asked.borrow().is_empty());
        shots.step(judge, |message| told.borrow_mut().push(message.into()));
        let mut judged = asked.borrow().clone();
        judged.sort();
        assert_eq!(judged, ["Снимок экрана иин.png", "Снимок экрана.png"]);
        assert!(!folder.join("Снимок экрана иин.png").exists(), "the refused screenshot is still there");
        assert!(folder.join("Снимок экрана.png").exists() && folder.join("старый.png").exists());
        assert_eq!(told.borrow().len(), 1);
        // Judged once.
        shots.step(judge, |message| told.borrow_mut().push(message.into()));
        assert_eq!(asked.borrow().len(), 2);
        let _ = std::fs::remove_dir_all(&folder);
    }
}
