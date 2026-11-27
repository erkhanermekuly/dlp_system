//! Block of a file on a removable medium: the decisions (US-05, PL-04).
//!
//! A file policy in the mode Block with the location «съёмный носитель» asks the agent to take a matching file
//! off the medium. Whether a file matches is decided here the way the server decides it for the event (channel,
//! location, exceptions, condition — `server/internal/core/rules.go`), so the agent never takes away a file the
//! server would not have called a match. The mechanism that takes the file away is [`crate::quarantine`].

use dlp_core::content::{Counts, EDM_PREFIX, FINGERPRINT_PREFIX};
use dlp_core::json;
use serde_json::Value;

use crate::rules;

/// A published file policy that asks to block on removable media.
pub fn blocks(policy: &Value) -> bool {
    json::text(policy, "channel") == "file" && json::text(policy, "mode") == "block" && matches!(json::text(policy, "location"), "removable" | "untrusted_removable")
}

/// A published file policy that asks to block in the folders of cloud storage (OneDrive, Google Drive, Dropbox…):
/// a file written there leaves the computer without a browser and without a medium.
pub fn blocks_in_cloud(policy: &Value) -> bool {
    json::text(policy, "channel") == "file" && json::text(policy, "mode") == "block" && json::text(policy, "location") == "cloud"
}

/// Decides the rule for a file in a folder of cloud storage, as [`matches`] does for a file on a medium: the
/// exceptions, then the condition. There is no medium, so the condition «untrusted» never matches.
pub fn matches_in_cloud(policy: &Value, path: &str, provider: &str, counts: Option<&Counts>, content: Option<&str>, unread: Option<&str>) -> bool {
    if !blocks_in_cloud(policy) {
        return false;
    }
    let haystack = rules::lower(&format!("{path} {} {provider} cloud_storage", file_name(path)));
    if rules::excepted(policy, &haystack) {
        return false;
    }
    let rule = json::text(policy, "value");
    match json::text(policy, "condition") {
        "any" => true,
        "extension" => rules::extension_listed(rule, path),
        "classifier" => counts.is_some_and(|counts| rules::classifier_found(policy, counts)),
        "uninspected" => content.is_none() && self::unread(rule, unread),
        "fingerprint" | "edm" => found_in_set(policy, counts),
        "keyword" => rules::keyword_found(rule, &haystack, content),
        "regex" => rules::expression_found(rule, &haystack, content),
        _ => false,
    }
}

/// The rule can be decided only after the content has been read.
pub fn needs_content(policy: &Value) -> bool {
    matches!(json::text(policy, "condition"), "classifier" | "keyword" | "regex" | "uninspected" | "fingerprint" | "edm")
}

/// The conditions on a reference document (the percent of it found; «minimum_matches» is the percent needed) and
/// on an export of exact data (the rows of it found).
pub fn found_in_set(policy: &Value, counts: Option<&Counts>) -> bool {
    let prefix = if json::text(policy, "condition") == "fingerprint" { FINGERPRINT_PREFIX } else { EDM_PREFIX };
    let set = format!("{prefix}{}", json::text(policy, "value"));
    counts.and_then(|counts| counts.get(&set)).is_some_and(|found| *found >= rules::minimum(policy))
}

/// The condition «Содержимое не проверено» (CI-09): the file could not be read, for one of the reasons the rule
/// names (encrypted, damaged, unsupported_format, size_limit…), or for any reason when it names none.
pub fn unread(rule: &str, reason: Option<&str>) -> bool {
    reason.is_some_and(|reason| rule.trim().is_empty() || rules::terms(rule).any(|named| rules::lower(named) == rules::lower(reason)))
}

/// Whether the medium is on the trusted list the server sent with this policy.
pub fn trusted(policy: &Value, serial: &str) -> bool {
    !serial.is_empty() && json::strings(policy, "trusted_serials").contains(&serial)
}

/// The name of a file without its folders, for a path of Windows whatever system the agent is built for.
fn file_name(path: &str) -> &str {
    match path.rfind(['\\', '/']) {
        Some(separator) => &path[separator + 1..],
        // «E:report.txt»: a path relative to the current folder of a drive.
        None if path.as_bytes().get(1) == Some(&b':') => &path[2..],
        None => path,
    }
}

/// Decides the rule for a file on a removable medium. `counts` and `content` are `None` when the content was not
/// read: a rule that needs the content then does not match, except the rule on content that could not be read,
/// which is decided by `unread` — why it could not.
pub fn matches(policy: &Value, path: &str, serial: &str, counts: Option<&Counts>, content: Option<&str>, unread: Option<&str>) -> bool {
    if !blocks(policy) {
        return false;
    }
    let trusted = trusted(policy, serial);
    if json::text(policy, "location") == "untrusted_removable" && trusted {
        return false;
    }
    let haystack = rules::lower(&format!("{path} {} {serial} removable_storage", file_name(path)));
    if rules::excepted(policy, &haystack) {
        return false;
    }
    let rule = json::text(policy, "value");
    match json::text(policy, "condition") {
        "any" => true,
        "untrusted" => !trusted,
        "extension" => rules::extension_listed(rule, path),
        "classifier" => counts.is_some_and(|counts| rules::classifier_found(policy, counts)),
        "uninspected" => content.is_none() && self::unread(rule, unread),
        "fingerprint" | "edm" => found_in_set(policy, counts),
        "keyword" => rules::keyword_found(rule, &haystack, content),
        "regex" => rules::expression_found(rule, &haystack, content),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dlp_core::content::KEY_CLASSIFIER;
    use serde_json::json;

    fn found(id: &str, count: i64) -> Counts {
        Counts::from([(id.to_string(), count)])
    }

    #[test]
    fn a_classifier_rule_takes_a_file_only_from_an_untrusted_medium_and_only_with_enough_findings() {
        let rule = json!({
            "id": "p1", "name": "ИИН", "version": 1, "channel": "file", "mode": "block", "location": "untrusted_removable",
            "condition": "classifier", "value": "kz_iin", "minimum_matches": 2,
            "exceptions": ["allowed-folder"], "trusted_serials": ["TRUSTED-1"],
        });
        let two = found("kz_iin", 2);
        assert!(matches(&rule, r"E:\a.pdf", "STICK-1", Some(&two), Some("x"), None));
        // A medium without a serial number is not trusted.
        assert!(matches(&rule, r"E:\a.pdf", "", Some(&two), Some("x"), None));
        assert!(!matches(&rule, r"E:\a.pdf", "TRUSTED-1", Some(&two), Some("x"), None));
        assert!(!matches(&rule, r"E:\Allowed-Folder\a.pdf", "STICK-1", Some(&two), Some("x"), None));
        assert!(!matches(&rule, r"E:\a.pdf", "STICK-1", Some(&found("kz_iin", 1)), Some("x"), None));
        assert!(!matches(&rule, r"E:\a.pdf", "STICK-1", None, None, None));
        assert!(needs_content(&rule));
        assert!(blocks(&rule));
    }

    #[test]
    fn a_rule_that_does_not_block_on_removable_media_takes_nothing() {
        let audit = json!({"channel": "file", "mode": "audit", "location": "removable", "condition": "any", "value": ""});
        let anywhere = json!({"channel": "file", "mode": "block", "location": "any", "condition": "any", "value": ""});
        let usb = json!({"channel": "usb", "mode": "block", "location": "removable", "condition": "any", "value": ""});
        for rule in [&audit, &anywhere, &usb, &json!({})] {
            assert!(!blocks(rule));
            assert!(!matches(rule, r"E:\a.pdf", "S", None, None, None));
        }
        let every = json!({"channel": "file", "mode": "block", "location": "removable", "condition": "any", "value": ""});
        assert!(matches(&every, r"E:\a.pdf", "S", None, None, None));
        assert!(!needs_content(&every));
    }

    #[test]
    fn a_rule_on_an_extension_is_decided_by_the_name_alone() {
        let rule = json!({"channel": "file", "mode": "block", "location": "removable", "condition": "extension", "value": "pdf, .DOCX"});
        assert!(matches(&rule, r"E:\Report.PDF", "S", None, None, None));
        assert!(matches(&rule, r"E:\x\y.docx", "S", None, None, None));
        assert!(!matches(&rule, r"E:\pdf.txt", "S", None, None, None));
        assert!(!needs_content(&rule));
    }

    #[test]
    fn a_rule_on_words_looks_at_the_name_and_at_the_content() {
        let rule = json!({"channel": "file", "mode": "block", "location": "removable", "condition": "keyword", "value": "секретно, приказ"});
        assert!(matches(&rule, r"E:\a.txt", "S", None, Some("Совершенно СЕКРЕТНО"), None));
        assert!(matches(&rule, r"E:\Приказ 12.txt", "S", None, None, None));
        assert!(!matches(&rule, r"E:\a.txt", "S", None, Some("обычный текст"), None));
        assert!(needs_content(&rule));
        let expression = json!({"channel": "file", "mode": "block", "location": "removable", "condition": "regex", "value": r"дсп-\d+"});
        assert!(matches(&expression, r"E:\a.txt", "S", None, Some("гриф ДСП-17"), None));
        assert!(!matches(&expression, r"E:\a.txt", "S", None, None, None));
        let broken = json!({"channel": "file", "mode": "block", "location": "removable", "condition": "regex", "value": "(("});
        assert!(!matches(&broken, r"E:\((.txt", "S", None, Some("(("), None));
    }

    #[test]
    fn a_rule_on_untrusted_media_spares_the_trusted_medium() {
        let rule = json!({"channel": "file", "mode": "block", "location": "removable", "condition": "untrusted", "value": "", "trusted_serials": ["TRUSTED-1", 5]});
        assert!(matches(&rule, r"E:\a.txt", "STICK-1", None, None, None));
        assert!(matches(&rule, r"E:\a.txt", "", None, None, None));
        assert!(!matches(&rule, r"E:\a.txt", "TRUSTED-1", None, None, None));
        assert!(trusted(&rule, "TRUSTED-1") && !trusted(&rule, "") && !trusted(&json!({}), "TRUSTED-1"));
    }

    #[test]
    fn an_exception_is_looked_for_in_the_path_the_name_the_serial_and_the_kind_of_device() {
        let by_serial = json!({"channel": "file", "mode": "block", "location": "removable", "condition": "any", "value": "", "exceptions": ["lab-exempt"]});
        assert!(!matches(&by_serial, r"E:\a.txt", "LAB-EXEMPT-7", None, None, None));
        assert!(matches(&by_serial, r"E:\a.txt", "STICK-1", None, None, None));
        let by_kind = json!({"channel": "file", "mode": "block", "location": "removable", "condition": "any", "value": "", "exceptions": ["removable_storage"]});
        assert!(!matches(&by_kind, r"E:\a.txt", "STICK-1", None, None, None));
        assert_eq!(file_name(r"E:\x\y.docx"), "y.docx");
        assert_eq!(file_name("E:/x/y.docx"), "y.docx");
        assert_eq!(file_name("E:y.docx"), "y.docx");
        assert_eq!(file_name("y.docx"), "y.docx");
    }

    #[test]
    fn a_file_that_could_not_be_read_is_decided_by_the_reason() {
        let named = json!({"channel": "file", "mode": "block", "location": "removable", "condition": "uninspected", "value": "encrypted, Damaged"});
        assert!(matches(&named, r"E:\a.zip", "S", None, None, Some("encrypted")));
        assert!(matches(&named, r"E:\a.zip", "S", None, None, Some("damaged")));
        assert!(!matches(&named, r"E:\a.zip", "S", None, None, Some("size_limit")));
        // A file that was read is not «not inspected», whatever is said beside it.
        assert!(!matches(&named, r"E:\a.zip", "S", None, Some(""), Some("encrypted")));
        assert!(!matches(&named, r"E:\a.zip", "S", None, None, None));
        let any = json!({"channel": "file", "mode": "block", "location": "removable", "condition": "uninspected", "value": " "});
        assert!(matches(&any, r"E:\a.zip", "S", None, None, Some("timeout")));
        assert!(unread("", Some("timeout")) && !unread("", None) && !unread("encrypted", Some("timeout")));
        assert!(needs_content(&named));
    }

    #[test]
    fn a_share_of_a_reference_document_or_rows_of_an_export_are_counted_against_the_rule() {
        let set = "0b0e6f0e-8c35-4d57-9a3b-0d3a1f6d2c11";
        let document = json!({"channel": "file", "mode": "block", "location": "removable", "condition": "fingerprint", "value": set, "minimum_matches": 30});
        let export = json!({"channel": "file", "mode": "block", "location": "removable", "condition": "edm", "value": set});
        assert!(matches(&document, r"E:\a.docx", "S", Some(&found(&format!("fingerprint:{set}"), 40)), Some("x"), None));
        assert!(!matches(&document, r"E:\a.docx", "S", Some(&found(&format!("fingerprint:{set}"), 29)), Some("x"), None));
        assert!(!matches(&document, r"E:\a.docx", "S", Some(&found(&format!("edm:{set}"), 40)), Some("x"), None));
        assert!(matches(&export, r"E:\a.xlsx", "S", Some(&found(&format!("edm:{set}"), 1)), Some("x"), None));
        assert!(!found_in_set(&export, None));
        assert!(needs_content(&document) && needs_content(&export));
    }

    #[test]
    fn a_key_of_an_electronic_signature_is_a_classifier_like_any_other() {
        let rule = json!({"channel": "file", "mode": "block", "location": "removable", "condition": "classifier", "value": KEY_CLASSIFIER, "minimum_matches": 1});
        assert!(matches(&rule, r"E:\отпуск.jpg", "S", Some(&found(KEY_CLASSIFIER, 1)), Some(""), None));
    }
}
