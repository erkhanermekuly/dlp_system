//! The analysis of content of the University DLP agent (ТЗ 2.1, 5.2, CI-01 … CI-11).
//!
//! The agent itself runs what is quick and needs no parser, at once and without the network:
//!
//! * [`tally`] — the twelve built-in detectors of the server (IIN, BIN, IBAN, cards, phones, identity documents,
//!   credentials, the dictionaries of markers in Russian, Kazakh and English), with the same counting;
//! * [`sets`] — reference documents (shares of a document found by its shingles) and exports of exact data
//!   (rows found by keyed hashes), as the server gives them to the computers whose policies name them;
//! * [`key_containers`] — containers of private keys known by the first bytes of a file.
//!
//! Documents, archives and pictures are read by the content module — `dlp-inspect.exe`, built from the code that
//! reads documents on the server — which [`inspect`] runs as a separate short-lived process with capped time and
//! memory and without the secrets of the agent in its environment (CI-10). Text on pictures is read by Tesseract
//! and by the OCR built into Windows ([`ocr`]), which the content module reaches through the agent's own
//! «--ocr-image» mode. The file never leaves the computer.
//!
//! [`Analyzer`] puts the parts behind the interface the channels use (`dlp_core::content::ContentAnalysis`).

pub mod inspect;
mod keys;
pub mod ocr;
pub mod sets;
pub mod tally;
mod text;

use std::io;
use std::path::Path;

use dlp_core::content::{ContentAnalysis, Counts, Inspection};
use dlp_core::stop::StopToken;

pub use inspect::Inspector;
pub use keys::key_containers;
pub use tally::Tally;

/// The analysis of content as the channels of the agent use it: removable media, the browser gate, the search
/// for data at rest.
pub struct Analyzer {
    inspector: Inspector,
}

impl Analyzer {
    /// `install_dir`: the folder of the agent (`dlp_core::fsx::install_dir()`), where the content module and
    /// Tesseract are delivered.
    pub fn new(install_dir: &Path) -> Analyzer {
        Analyzer { inspector: Inspector::new(install_dir) }
    }

    /// The content module this analysis runs.
    pub fn inspector(&self) -> &Inspector {
        &self.inspector
    }
}

impl ContentAnalysis for Analyzer {
    fn inspect(&self, file: &Path, low_priority: bool, stop: &StopToken) -> io::Result<Inspection> {
        self.inspector.inspect(file, low_priority, stop)
    }

    fn counts(&self, text: &str) -> Counts {
        tally::counts(text)
    }

    fn add_set_matches(&self, text: &str, counts: &mut Counts) {
        sets::add_matches(text, counts);
    }

    fn set_finding(&self, classification: &str) -> Option<String> {
        sets::describe(classification)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use dlp_core::content::{EDM_PREFIX, FINGERPRINT_PREFIX};
    use dlp_core::{json, texts};
    use serde_json::Value;
    use std::sync::Arc;

    #[test]
    fn the_channels_are_served_through_the_interface_of_the_core() {
        let _turn = sets::IN_FORCE.lock().unwrap_or_else(|e| e.into_inner());
        let folder = std::env::temp_dir().join(format!("dlp-content-analyzer-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        let analysis: Arc<dyn ContentAnalysis> = Arc::new(Analyzer::new(&folder));

        // A letter of web mail: the detectors over the text held in memory.
        let letter = "Список: Иванов, ИИН 900515300018, тел. 8 701 123 45 67. Петрова — без номера. Конфиденциально.";
        let mut counts = analysis.counts(letter);
        assert_eq!(Inspection::classifications(&counts), serde_json::json!([{"id": "confidential_marker", "count": 1}, {"id": "kz_iin", "count": 1}, {"id": "kz_phone", "count": 1}]));

        // No sets in force: nothing is added and nothing is named.
        let kept = folder.join("content-sets.bin");
        sets::clear(&kept).unwrap();
        analysis.add_set_matches(letter, &mut counts);
        assert_eq!(counts.len(), 3);

        // The sets of the server put in force: rows of an export and a share of a document are found and named.
        let vectors: Value = serde_json::from_str(include_str!("../testdata/sets-vectors.json")).unwrap();
        sets::replace(&serde_json::to_vec(&vectors["answer"]).unwrap(), &kept).unwrap();
        analysis.add_set_matches(letter, &mut counts);
        let export = format!("{EDM_PREFIX}0b5a7c1e-0000-4000-8000-000000000003");
        assert_eq!(counts.get(&export), Some(&1));
        let whole = json::text(&json::list(&vectors, "matches")[0], "text");
        let mut found = Counts::new();
        analysis.add_set_matches(whole, &mut found);
        let document = format!("{FINGERPRINT_PREFIX}0b5a7c1e-0000-4000-8000-000000000001");
        assert_eq!(found.get(&document), Some(&100));
        texts::force(Some("ru"));
        assert_eq!(analysis.set_finding(&export).as_deref(), Some("данные из выгрузки «Студенты»"));
        assert_eq!(analysis.set_finding(&document).as_deref(), Some("фрагмент документа «Положение о ПДн»"));
        texts::force(None);
        assert_eq!(analysis.set_finding("kz_iin"), None);

        // The policies name no set any more.
        sets::clear(&kept).unwrap();
        assert_eq!(analysis.set_finding(&export), None);

        // There is no content module in this folder: that is an error for the caller, not an answer about the file.
        let file = folder.join("a.txt");
        std::fs::write(&file, "ИИН 900515300018").unwrap();
        if std::env::var_os("DLP_INSPECT_EXE").is_none() {
            assert_eq!(analysis.inspect(&file, false, &StopToken::new()).unwrap_err().kind(), io::ErrorKind::NotFound);
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
