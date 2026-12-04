//! The rules of the channel «web»: whether a file on its way to a site, or a letter sent from web mail, matches
//! a policy. Decided the way the server decides it for the event (`server/internal/core/rules.go`, `matches`):
//! exceptions by file name and site, then the condition — so the browser never refuses what the server would not
//! have called a match, and every refusal is an event the server recognises as one.

use dlp_core::content::Counts;
use dlp_core::json;
use dlp_media::{block, rules};
use serde_json::Value;

/// A policy of the channel «web».
pub fn for_web(policy: &Value) -> bool {
    json::text(policy, "channel") == "web"
}

/// A policy on copied clipboard text, independent of the current or destination application.
pub fn for_clipboard(policy: &Value) -> bool {
    json::text(policy, "channel") == "clipboard"
}

pub fn matches_clipboard(policy: &Value, sending: &Sending) -> bool {
    for_clipboard(policy)
        && matches!(json::text(policy, "condition"), "any" | "classifier" | "keyword" | "regex" | "fingerprint" | "edm")
        && decide(policy, sending)
}

/// A policy that refuses what is sent through a browser.
pub fn blocks(policy: &Value) -> bool {
    for_web(policy) && json::text(policy, "mode") == "block"
}

/// A policy that holds what is sent through a browser until the security officer lets it through (PL-04): what it
/// matches does not leave the browser, and the person may ask for it.
pub fn holds(policy: &Value) -> bool {
    for_web(policy) && json::text(policy, "mode") == "approval"
}

/// A policy of the channel «screen»: screenshots — a picture that reaches the clipboard, a file the screenshot tools
/// of Windows save.
pub fn for_screen(policy: &Value) -> bool {
    json::text(policy, "channel") == "screen"
}

/// A policy that takes away the screenshots it matches.
pub fn blocks_screen(policy: &Value) -> bool {
    for_screen(policy) && json::text(policy, "mode") == "block"
}

/// Decides a rule of the channel «screen» for a screenshot: its name is the program that took it or the name of its
/// file, it goes to no site; the exceptions and the condition are those of the channel «web».
pub fn matches_screen(policy: &Value, sending: &Sending) -> bool {
    for_screen(policy) && !matches!(json::text(policy, "condition"), "extension" | "uninspected" | "untrusted") && decide(policy, sending)
}

/// What a browser is about to send: a file, or a letter.
#[derive(Clone, Copy, Debug)]
pub struct Sending<'a> {
    /// The name of the file; "" for a letter.
    pub filename: &'a str,
    /// The site it goes to.
    pub site: &'a str,
    /// What the detectors and the reference sets found.
    pub counts: &'a Counts,
    /// The text, when it was read.
    pub content: Option<&'a str>,
    /// The recipients of a letter, when all of them are known: an exception may spare the letter by them. `None`
    /// for a file, and for a letter whose list was cut — a recipient that was dropped could be an outside one.
    pub recipients: Option<&'a [String]>,
    pub letter: bool,
    /// Why the content of a file could not be read, when it could not.
    pub unread: Option<&'a str>,
}

/// Decides a rule of the channel «web». A letter has no file name and is decided by its content only: the
/// conditions «any file» and «extension» are about files. An exception also spares a letter when every one of
/// its recipients matches an exception: «@kaztbu.edu.kz» lets through letters written only to addresses of the
/// university.
pub fn matches(policy: &Value, sending: &Sending) -> bool {
    for_web(policy) && decide(policy, sending)
}

/// The exceptions and the condition of a rule, whatever its channel.
fn decide(policy: &Value, sending: &Sending) -> bool {
    let condition = json::text(policy, "condition");
    if sending.letter && matches!(condition, "any" | "extension") {
        return false;
    }
    let Some(haystack) = applicable(policy, sending) else { return false };
    let rule = json::text(policy, "value");
    match condition {
        "any" => true,
        "extension" => rules::extension_listed(rule, sending.filename),
        "classifier" => rules::classifier_found(policy, sending.counts),
        // A letter is decided by its text only; a file that could not be read by the reasons the rule names.
        "uninspected" => !sending.letter && sending.content.is_none() && block::unread(rule, sending.unread),
        "fingerprint" | "edm" => block::found_in_set(policy, Some(sending.counts)),
        "keyword" => rules::keyword_found(rule, &haystack, sending.content),
        "regex" => rules::expression_found(rule, &haystack, sending.content),
        _ => false,
    }
}

/// Whether a failed inspection prevents an in-scope protective rule from deciding on the file.
pub(crate) fn needs_file_content(policy: &Value, sending: &Sending) -> bool {
    !sending.letter && (blocks(policy) || holds(policy))
        && matches!(json::text(policy, "condition"), "classifier" | "fingerprint" | "edm" | "keyword" | "regex")
        && applicable(policy, sending).is_some()
}

/// The normalized name and site for a rule whose scope and exceptions let it apply.
fn applicable(policy: &Value, sending: &Sending) -> Option<String> {
    // WB-04: a rule limited to sites (domains, and the categories the server expanded into domains) concerns only
    // those sites and their subdomains.
    if !on_listed_site(policy, sending.site) {
        return None;
    }
    let haystack = rules::lower(&format!("{} {}", sending.filename, sending.site));
    let exceptions = rules::exceptions(policy);
    // «@domain» names a domain of recipients or of sites, never a part of a name: a file called
    // «счёт@kaztbu.edu.kz.pdf» is not sent to the university.
    if exceptions.iter().any(|exception| !exception.starts_with('@') && haystack.contains(exception.as_str())) {
        return None;
    }
    // A file sent to a site is spared by «@domain» when the site is that domain (the university portal, its web
    // mail); a letter or a message only by its recipients.
    if !sending.letter && on_domains(sending.site, &exceptions) {
        return None;
    }
    // A recipient is spared only when an exception matches the end of the address (its domain): «@kaztbu.edu.kz»
    // spares «dean@kaztbu.edu.kz», not a crafted «x@kaztbu.edu.kz.evil.com».
    if let Some(recipients) = sending.recipients.filter(|recipients| !recipients.is_empty() && !exceptions.is_empty()) {
        let spared = |recipient: &String| {
            let address = rules::lower(recipient);
            exceptions.iter().any(|exception| address.ends_with(exception.as_str()))
        };
        if recipients.iter().all(spared) {
            return None;
        }
    }
    Some(haystack)
}

/// Whether a site is one of the «@domain» exceptions or a subdomain of one: «@kaztbu.edu.kz» covers
/// «mail.kaztbu.edu.kz», not «kaztbu.edu.kz.evil.com».
pub fn on_domains(site: &str, exceptions: &[String]) -> bool {
    let site = rules::lower(site.trim().trim_end_matches('.'));
    !site.is_empty()
        && exceptions.iter().filter_map(|exception| exception.strip_prefix('@')).any(|domain| !domain.is_empty() && (site == domain || site.ends_with(&format!(".{domain}"))))
}

/// Whether the site is among the sites of the rule («site_domains»); a rule without them concerns every site.
pub fn on_listed_site(policy: &Value, site: &str) -> bool {
    let Some(domains) = policy.get("site_domains").and_then(Value::as_array).filter(|list| !list.is_empty()) else {
        return true;
    };
    let site = rules::lower(site.trim_end_matches('.'));
    domains.iter().filter_map(Value::as_str).map(rules::lower).any(|domain| !domain.is_empty() && (site == domain || site.ends_with(&format!(".{domain}"))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_limited_to_sites_concerns_those_sites_and_their_subdomains_only() {
        let rule = serde_json::json!({"site_domains": ["drive.google.com", "dropbox.com"]});
        assert!(on_listed_site(&rule, "drive.google.com"));
        assert!(on_listed_site(&rule, "www.Dropbox.com"));
        assert!(!on_listed_site(&rule, "notdropbox.com"));
        assert!(!on_listed_site(&rule, "dropbox.com.evil.org"));
        assert!(!on_listed_site(&rule, "mail.kaztbu.edu.kz"));
        assert!(on_listed_site(&serde_json::json!({}), "anything.example"));
        assert!(on_listed_site(&serde_json::json!({"site_domains": []}), "anything.example"));
    }
    use dlp_media::feedback;
    use serde_json::json;

    fn found(id: &str, count: i64) -> Counts {
        Counts::from([(id.to_string(), count)])
    }

    fn file<'a>(filename: &'a str, site: &'a str, counts: &'a Counts, content: Option<&'a str>) -> Sending<'a> {
        Sending { filename, site, counts, content, recipients: None, letter: false, unread: None }
    }

    fn letter<'a>(counts: &'a Counts, content: &'a str, recipients: &'a [String]) -> Sending<'a> {
        Sending { filename: "", site: "mail.kaztbu.edu.kz", counts, content: Some(content), recipients: Some(recipients), letter: true, unread: None }
    }

    fn addresses(list: &[&str]) -> Vec<String> {
        list.iter().map(|address| address.to_string()).collect()
    }

    fn iin_rule() -> Value {
        json!({"id": "w1", "name": "ИИН в браузере", "version": 1, "channel": "web", "mode": "block",
            "condition": "classifier", "value": "kz_iin", "minimum_matches": 1, "exceptions": ["portal.kaztbu"]})
    }

    #[test]
    fn a_rule_of_the_web_channel_is_decided_by_what_was_found_and_where_the_file_goes() {
        let rule = iin_rule();
        let one = found("kz_iin", 1);
        let none = Counts::new();
        assert!(matches(&rule, &file("a.pdf", "web.whatsapp.com", &one, Some(""))));
        assert!(!matches(&rule, &file("a.pdf", "portal.kaztbu.edu.kz", &one, Some(""))));
        assert!(!matches(&rule, &file("a.pdf", "web.whatsapp.com", &none, Some(""))));
        // A rule of another channel says nothing about a browser.
        let file_rule = json!({"channel": "file", "mode": "block", "location": "removable", "condition": "any", "value": ""});
        assert!(!matches(&file_rule, &file("a.pdf", "web.whatsapp.com", &one, Some(""))));
        assert!(blocks(&rule) && for_web(&rule));
        assert!(!blocks(&file_rule) && !for_web(&file_rule));
        assert!(!blocks(&json!({"channel": "web", "mode": "audit"})));
    }

    #[test]
    fn the_receipt_for_a_browser_rule_agrees_with_the_gate_on_what_blocks() {
        let rule = iin_rule();
        assert!(blocks(&rule));
        assert_eq!(feedback::status(&rule, "audit", true), "browser");
        assert_eq!(feedback::status(&rule, "audit", false), "no_browser_extension");
        let audit = json!({"channel": "web", "mode": "audit", "condition": "any"});
        assert!(!blocks(&audit));
        assert_eq!(feedback::status(&audit, "audit", false), "audit");
    }

    #[test]
    fn a_letter_is_decided_by_its_content_and_never_by_rules_about_files() {
        let rule = iin_rule();
        let any = json!({"id": "w2", "name": "Учёт", "version": 1, "channel": "web", "mode": "audit", "condition": "any", "value": ""});
        let by_extension = json!({"channel": "web", "mode": "block", "condition": "extension", "value": "pdf"});
        let one = found("kz_iin", 1);
        let none = Counts::new();
        let outside = addresses(&["dean@kaztbu.edu.kz", "someone@gmail.com"]);
        assert!(matches(&rule, &letter(&one, "", &outside)));
        assert!(!matches(&rule, &letter(&none, "", &outside)));
        assert!(!matches(&any, &letter(&one, "", &outside)));
        assert!(matches(&any, &file("a.pdf", "mail.kaztbu.edu.kz", &one, Some(""))));
        assert!(!matches(&by_extension, &letter(&one, "report.pdf", &outside)));
        assert!(matches(&by_extension, &file("report.PDF", "mail.kaztbu.edu.kz", &none, None)));
    }

    #[test]
    fn an_exception_spares_a_letter_only_when_it_spares_every_recipient() {
        let rule = json!({"id": "w3", "name": "ИИН наружу", "version": 1, "channel": "web", "mode": "block",
            "condition": "classifier", "value": "kz_iin", "minimum_matches": 1, "exceptions": ["@kaztbu.edu.kz"]});
        let one = found("kz_iin", 1);
        let outside = addresses(&["dean@kaztbu.edu.kz", "someone@gmail.com"]);
        let inside = addresses(&["dean@kaztbu.edu.kz", "HR@Kaztbu.edu.kz"]);
        let crafted = addresses(&["x@kaztbu.edu.kz.evil.com"]);
        assert!(matches(&rule, &letter(&one, "", &outside)));
        assert!(!matches(&rule, &letter(&one, "", &inside)));
        assert!(matches(&rule, &letter(&one, "", &crafted)));
        // A letter to nobody, or one whose list of recipients was cut, is never spared by its recipients.
        assert!(matches(&rule, &letter(&one, "", &[])));
        let cut = Sending { recipients: None, ..letter(&one, "", &inside) };
        assert!(matches(&rule, &cut));
    }

    #[test]
    fn a_file_that_could_not_be_read_is_decided_by_the_reason_and_a_letter_never_is() {
        let rule = json!({"channel": "web", "mode": "block", "condition": "uninspected", "value": "encrypted,damaged"});
        let none = Counts::new();
        let unread = |filename: &'static str, reason: &'static str| Sending { unread: Some(reason), ..file(filename, "mail.kaztbu.edu.kz", &none, None) };
        assert!(matches(&rule, &unread("архив.7z", "encrypted")));
        assert!(matches(&rule, &unread("архив.7z", "damaged")));
        assert!(!matches(&rule, &unread("фото.heic", "unsupported_format")));
        assert!(!matches(&rule, &Sending { letter: true, ..unread("письмо", "encrypted") }));
        // A file that was read is not «not inspected».
        assert!(!matches(&rule, &Sending { content: Some(""), ..unread("архив.7z", "encrypted") }));
    }

    #[test]
    fn words_expressions_and_reference_sets_are_looked_for_in_files_and_in_letters() {
        let none = Counts::new();
        let nobody: Vec<String> = Vec::new();
        let words = json!({"channel": "web", "mode": "block", "condition": "keyword", "value": "секретно, приказ"});
        assert!(matches(&words, &file("a.txt", "web.telegram.org", &none, Some("Совершенно СЕКРЕТНО"))));
        assert!(matches(&words, &file("Приказ 12.txt", "web.telegram.org", &none, None)));
        assert!(!matches(&words, &file("a.txt", "web.telegram.org", &none, Some("обычный текст"))));
        assert!(matches(&words, &letter(&none, "Тема\nсекретно", &nobody)));
        let expression = json!({"channel": "web", "mode": "block", "condition": "regex", "value": r"дсп-\d+"});
        assert!(matches(&expression, &letter(&none, "гриф ДСП-17", &nobody)));
        assert!(!matches(&expression, &letter(&none, "обычный текст", &nobody)));
        let set = "0b0e6f0e-8c35-4d57-9a3b-0d3a1f6d2c11";
        let students = json!({"channel": "web", "mode": "block", "condition": "edm", "value": set, "minimum_matches": 2});
        let rows = found(&format!("edm:{set}"), 2);
        assert!(matches(&students, &file("список.xlsx", "web.telegram.org", &rows, Some("текст"))));
        assert!(matches(&students, &letter(&rows, "текст", &nobody)));
        assert!(!matches(&students, &file("список.xlsx", "web.telegram.org", &none, Some("текст"))));
    }
}
