//! Completed Chromium downloads identified by the rename of their temporary file.

use std::path::Path;

use dlp_core::content::Counts;
use dlp_core::{json, texts};
use dlp_media::{block, rules};
use serde_json::Value;

pub const EVENT: &str = "file.download";
pub const MECHANISM: &str = "agent.download";

fn partial(path: &Path) -> bool {
    path.extension().and_then(|ext| ext.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("crdownload"))
}

pub fn completed(from: &Path, to: &Path) -> bool {
    from.parent() == to.parent() && to.file_name().is_some() && partial(from) && !partial(to)
}

pub fn applies(policy: &Value) -> bool {
    json::text(policy, "channel") == "download" && matches!(json::text(policy, "mode"), "audit" | "alert" | "block")
}

pub fn matches(policy: &Value, path: &str, filename: &str, counts: &Counts, content: Option<&str>, unread: Option<&str>) -> bool {
    let haystack = rules::lower(&format!("{path} {filename}"));
    if rules::exceptions(policy).iter().any(|exception| !exception.starts_with('@') && haystack.contains(exception.as_str())) {
        return false;
    }
    let value = json::text(policy, "value");
    match json::text(policy, "condition") {
        "any" => true,
        "extension" => rules::extension_listed(value, filename),
        "classifier" => rules::classifier_found(policy, counts),
        "uninspected" => block::unread(value, unread),
        "fingerprint" | "edm" => block::found_in_set(policy, Some(counts)),
        "keyword" => rules::keyword_found(value, &haystack, content),
        "regex" => rules::expression_found(value, &haystack, content),
        _ => false,
    }
}

pub fn tell(filename: &str, policy: &str, reference: &str) {
    let message = texts::say(
        "Скачивание файла «{0}» запрещено политикой «{1}». Файл перемещён в карантин. Обратитесь в службу информационной безопасности и сообщите номер {2}.",
        &[filename, policy, reference],
    );
    #[cfg(not(test))]
    dlp_core::notice::tell("University DLP", &message, 60);
    #[cfg(test)]
    let _ = message;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_rename_from_a_chromium_temporary_file_in_the_same_folder_counts() {
        let check = |from: &str, to: &str| completed(Path::new(from), Path::new(to));
        assert!(check("downloads/Unconfirmed 33.crdownload", "downloads/report.csv"));
        assert!(check("downloads/report.CRDOWNLOAD", "downloads/report (1).csv"));
        assert!(!check("downloads/old.csv", "downloads/new.csv"));
        assert!(!check("downloads/Unconfirmed 33.crdownload", "downloads/report.csv.crdownload"));
        assert!(!check("downloads/report.crdownload", "elsewhere/report.csv"));
    }
}
