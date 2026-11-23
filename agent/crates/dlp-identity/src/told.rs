//! Failures that are told to the server once. A refused renewal of the certificate or a rejected update comes back
//! at every exchange, every minute: told each time it would fill the queue and bury the events that matter.

use std::path::Path;

use dlp_core::fsx;

/// How many failures a file remembers; the oldest is forgotten first.
const KEPT: usize = 32;

/// True the first time `failure` is given for `file`, which remembers it from then on. A file that cannot be read
/// counts as empty: a failure told twice is better than one never told.
pub(crate) fn first_time(file: &Path, failure: &str) -> bool {
    let mut told: Vec<String> = std::fs::read(file).ok().and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default();
    if told.iter().any(|known| known == failure) {
        return false;
    }
    told.push(failure.to_string());
    let forgotten = told.len().saturating_sub(KEPT);
    told.drain(..forgotten);
    let kept = serde_json::to_vec(&told).map_err(std::io::Error::other).and_then(|bytes| fsx::atomic_write(file, &bytes));
    if let Err(error) = kept {
        log::warn!("A failure told to the server was not remembered ({})", error.kind());
    }
    true
}

/// The trouble is over: what comes next is told again.
pub(crate) fn forget(file: &Path) {
    if let Err(error) = fsx::remove(file) {
        log::warn!("The failures told to the server were not forgotten ({})", error.kind());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TempFolder;

    #[test]
    fn a_failure_is_told_once_until_it_is_forgotten() {
        let folder = TempFolder::new("told");
        let file = folder.path().join("told.json");
        assert!(first_time(&file, "9.9.9 Update hash rejected"));
        assert!(!first_time(&file, "9.9.9 Update hash rejected"));
        assert!(first_time(&file, "9.9.10 Update hash rejected"));
        assert!(first_time(&file, "9.9.9 Wrong platform"));
        forget(&file);
        assert!(first_time(&file, "9.9.9 Update hash rejected"));
        // A file somebody broke counts as empty; the oldest failures make room for new ones.
        std::fs::write(&file, b"not json").unwrap();
        assert!(first_time(&file, "refused 401"));
        for n in 0..KEPT {
            assert!(first_time(&file, &format!("failure {n}")));
        }
        assert!(first_time(&file, "refused 401"), "forgotten to make room");
        assert!(!first_time(&file, &format!("failure {}", KEPT - 1)));
    }
}
