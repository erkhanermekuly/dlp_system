//! The parts of a rule decision that every channel shares: how texts are compared, how the value of a rule is
//! read as a list, how a rule on words, on an expression, on an extension or on a classifier is decided. The
//! server decides the same rules for the events it receives (`server/internal/core/rules.go`, `matches`); the two
//! must agree, so a channel never writes these comparisons anew.

use dlp_core::content::Counts;
use dlp_core::json;
use regex::{Regex, RegexBuilder};
use serde_json::Value;

/// Lower case, letter by letter and without regard to the place of a letter in its word — as the server and the
/// C# agent compare, so «Σ» at the end of a word is the same letter as anywhere else.
pub fn lower(text: &str) -> String {
    text.chars().flat_map(char::to_lowercase).collect()
}

/// The value of a rule read as a list: «pdf, .DOCX» → «pdf», «.DOCX».
pub fn terms(rule: &str) -> impl Iterator<Item = &str> {
    rule.split(',').map(str::trim).filter(|term| !term.is_empty())
}

/// How many findings the rule asks for: «minimum_matches», never less than one.
pub fn minimum(policy: &Value) -> i64 {
    json::number(policy, "minimum_matches").map_or(1, |wanted| wanted.max(1))
}

/// The exceptions of a rule, in lower case; empty ones are left out.
pub fn exceptions(policy: &Value) -> Vec<String> {
    json::strings(policy, "exceptions").into_iter().filter(|exception| !exception.is_empty()).map(lower).collect()
}

/// Whether an exception of the rule is found in what is known of the operation (`haystack`, in lower case).
pub fn excepted(policy: &Value, haystack: &str) -> bool {
    exceptions(policy).iter().any(|exception| haystack.contains(exception.as_str()))
}

/// The condition «extension»: the name ends with one of the listed extensions.
pub fn extension_listed(rule: &str, name: &str) -> bool {
    let name = lower(name);
    terms(rule).map(|term| lower(term.trim_start_matches('.'))).any(|extension| !extension.is_empty() && name.ends_with(&format!(".{extension}")))
}

/// The condition «classifier»: the classifier the rule names was found often enough.
pub fn classifier_found(policy: &Value, counts: &Counts) -> bool {
    counts.get(json::text(policy, "value")).is_some_and(|found| *found >= minimum(policy))
}

/// The condition «keyword»: one of the words is in what is known of the operation (`haystack`, in lower case) or
/// in the content, when it was read.
pub fn keyword_found(rule: &str, haystack: &str, content: Option<&str>) -> bool {
    let words: Vec<String> = terms(rule).map(lower).collect();
    if words.iter().any(|word| haystack.contains(word.as_str())) {
        return true;
    }
    // The content may be long: it is lowered only when the name did not decide, and only once.
    match content {
        Some(text) if !words.is_empty() => {
            let text = lower(text);
            words.iter().any(|word| text.contains(word.as_str()))
        }
        _ => false,
    }
}

/// The expression of a rule «regex», matched without regard to case. The engine reads a text in time linear in
/// its length, so an expression cannot stall the agent and needs no time limit; an expression it does not accept
/// (one stored by an earlier release may use syntax that needs backtracking) is an error for the caller to report.
pub fn expression(rule: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(rule).case_insensitive(true).build()
}

/// The condition «regex» over what is known of the operation and over the content, when it was read. An
/// expression the engine does not accept never matches: a rule that cannot be decided never takes a file away.
pub fn expression_found(rule: &str, haystack: &str, content: Option<&str>) -> bool {
    match expression(rule) {
        Ok(expression) => expression.is_match(haystack) || content.is_some_and(|text| expression.is_match(text)),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn texts_are_compared_without_regard_to_case_in_any_alphabet() {
        assert_eq!(lower("Совершенно СЕКРЕТНО"), "совершенно секретно");
        assert_eq!(lower("ҚҰПИЯ Құжат"), "құпия құжат");
        // The same letter wherever it stands, as the server lowers it.
        assert_eq!(lower("ΟΔΟΣ"), "οδοσ");
    }

    #[test]
    fn the_value_of_a_rule_is_a_list_without_empty_members() {
        assert_eq!(terms(" pdf, .DOCX ,, ").collect::<Vec<_>>(), vec!["pdf", ".DOCX"]);
        assert_eq!(terms("").count(), 0);
        assert_eq!(minimum(&json!({"minimum_matches": 3})), 3);
        assert_eq!(minimum(&json!({"minimum_matches": 0})), 1);
        assert_eq!(minimum(&json!({})), 1);
    }

    #[test]
    fn an_extension_is_the_end_of_the_name_after_a_dot() {
        assert!(extension_listed("pdf, .DOCX", r"E:\Report.PDF"));
        assert!(extension_listed("pdf, .DOCX", r"E:\x\y.docx"));
        assert!(!extension_listed("pdf, .DOCX", r"E:\pdf.txt"));
        assert!(!extension_listed(" , . ", r"E:\a."));
    }

    #[test]
    fn a_word_is_looked_for_in_the_name_and_in_the_content() {
        assert!(keyword_found("секретно, приказ", "e:\\a.txt", Some("Совершенно СЕКРЕТНО")));
        assert!(keyword_found("секретно, Приказ", "e:\\приказ 12.txt", None));
        assert!(!keyword_found("секретно, приказ", "e:\\a.txt", Some("обычный текст")));
    }

    #[test]
    fn an_expression_the_engine_refuses_never_matches() {
        assert!(expression_found(r"дсп-\d{3}", "e:\\отчёт.txt", Some("Гриф ДСП-042")));
        assert!(expression_found(r"^e:\\отч", "e:\\отчёт.txt", None));
        assert!(!expression_found(r"дсп-\d{3}", "e:\\отчёт.txt", Some("обычный текст")));
        assert!(!expression_found("(unclosed", "(unclosed", Some("(unclosed")));
        // Syntax of the former engine that would need backtracking is refused, not run.
        assert!(!expression_found(r"(a+)+\1$", "aaaa", None));
        assert!(expression(r"(a+)+\1$").is_err());
        assert!(expression("приказ № ?[0-9]+").is_ok_and(|expression| expression.is_match("ПРИКАЗ №17")));
    }

    #[test]
    fn exceptions_are_found_without_regard_to_case_and_empty_ones_mean_nothing() {
        let policy = json!({"exceptions": ["Allowed-Folder", "", 7]});
        assert_eq!(exceptions(&policy), vec!["allowed-folder"]);
        assert!(excepted(&policy, "e:\\allowed-folder\\a.pdf"));
        assert!(!excepted(&policy, "e:\\a.pdf"));
        assert!(!excepted(&json!({}), "e:\\a.pdf"));
    }
}
