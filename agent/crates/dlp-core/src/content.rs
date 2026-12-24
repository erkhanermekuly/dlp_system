//! What the rest of the agent asks of the analysis of content (ТЗ 2.1, 5.2, CI-01 … CI-11).
//!
//! The channels — removable media, the browser gate, the search for data at rest — decide by what a file or a
//! text holds. They do not read documents themselves: they ask a [`ContentAnalysis`]. `dlp-content` implements
//! it: the detectors and the reference sets work inside the agent, at once and without the network; documents,
//! archives and pictures are read by the content module in a separate short-lived process with capped time and
//! memory (CI-10). The file never leaves the computer.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use serde_json::{Map, Value};

use crate::stop::StopToken;

/// Classifier of private-key containers: the keys of an electronic digital signature (ЭЦП) and other private keys.
pub const KEY_CLASSIFIER: &str = "eds_key";
/// A found share of a reference document is counted under «fingerprint:<id of the set>».
pub const FINGERPRINT_PREFIX: &str = "fingerprint:";
/// Found rows of an export of exact data are counted under «edm:<id of the set>».
pub const EDM_PREFIX: &str = "edm:";
/// The largest document, or member of an archive, that is read.
pub const MAX_DOCUMENT_BYTES: u64 = 25 << 20;

/// How many times each classifier was found («kz_iin» → 2), each value once.
pub type Counts = BTreeMap<String, i64>;

/// An ИИН by its shape: twelve digits with a date of birth (YYMMDD) and the digit of century and sex 0–6 count as an
/// ИИН whatever their control digit. Decisions of the owner: 16.11.2026 for what a person sends, after a letter with
/// an ИИН whose last digit was changed went out; 25.11.2026 for every file and every picture («любой файл с ИИН, любое
/// фото с ИИН не должен пройти»). The control digit is computed from the other eleven, so a changed one hides
/// nothing; and a reader of pictures now and then takes one digit for another, which must not let a photo of an
/// identity card through. The detectors count this way everywhere (`dlp-content`, and `IINsByShape` in
/// server/internal/core/rules.go; deploy/mail/rspamd/dlp.lua for the mail server). A БИН never has this shape: its
/// fifth and sixth digits (40–63) are no day of a month.
///
/// The numbers of that shape in a text, each once: written together (060613555221) or as a whole number in groups
/// split by single spaces or dashes (060613 555221, 0606-1355-5221). Only the whole grouped number counts, never a
/// part of a longer one: the first twelve digits of a card number are no ИИН.
///
/// A number of eleven digits is looked at with a zero before it: the ИИН of everybody born in 2000–2009 begins with
/// a zero, and a spreadsheet that takes the ИИН for a number drops it («60203550486»). A telephone number never
/// fits: after the zero its third and fourth digits are no month.
///
/// Digits inside a code of letters and digits ([`inside_code`]) are no ИИН: a table of UUIDs on the screen gave one now
/// and then («70520026-721d-48e5-…»), and the screenshot was deleted. Only digits written together, with no letter glued
/// to them and a right control digit, count even there: a file name or a link may carry an ИИН beside such a code.
pub fn iins_by_shape(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let digit = |at: usize| bytes.get(at).is_some_and(u8::is_ascii_digit);
    let shaped = |candidate: &str| {
        let d: Vec<u32> = candidate.bytes().map(|byte| u32::from(byte - b'0')).collect();
        d.len() == 12 && d.iter().any(|x| *x != d[0]) && (1..=12).contains(&(d[2] * 10 + d[3])) && (1..=31).contains(&(d[4] * 10 + d[5])) && d[6] <= 6
    };
    let mut found: Vec<String> = Vec::new();
    let mut consider = |candidate: String, start: usize, end: usize, together: bool| {
        let candidate = if candidate.len() == 11 { format!("0{candidate}") } else { candidate };
        if candidate.len() != 12 || !shaped(&candidate) || found.contains(&candidate) {
            return;
        }
        let (inside, glued) = inside_code(bytes, start, end);
        if !inside || (together && !glued && iin_control(&candidate)) {
            found.push(candidate);
        }
    };
    let mut at = 0;
    while at < bytes.len() {
        if !digit(at) || (at > 0 && digit(at - 1)) {
            at += 1;
            continue;
        }
        let mut groups: Vec<String> = Vec::new();
        let mut current = String::new();
        let mut next = at;
        while next < bytes.len() {
            let byte = bytes[next];
            if byte.is_ascii_digit() {
                current.push(byte as char);
                next += 1;
            } else if (byte == b' ' || byte == b'-') && !current.is_empty() && digit(next + 1) {
                groups.push(std::mem::take(&mut current));
                next += 1;
            } else {
                break;
            }
        }
        if !current.is_empty() {
            groups.push(current);
        }
        let mut start = at;
        for group in &groups {
            consider(group.clone(), start, start + group.len(), true);
            start += group.len() + 1;
        }
        let whole: String = groups.concat();
        if groups.len() > 1 && (whole.len() == 12 || whole.len() == 11) {
            consider(whole, at, next, false);
        }
        at = next.max(at + 1);
    }
    found
}

/// The control digit of twelve digits: weights 1…11, and 3…11, 1, 2 when the first sum gives 10.
fn iin_control(twelve: &str) -> bool {
    let d: Vec<u32> = twelve.bytes().map(|byte| u32::from(byte - b'0')).collect();
    let sum = |weights: [u32; 11]| d.iter().zip(weights).map(|(digit, weight)| digit * weight).sum::<u32>() % 11;
    let control = match sum([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]) {
        10 => sum([3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2]),
        first => first,
    };
    control == d[11]
}

/// How far from the digits a code is looked at, in bytes on either side: longer than a UUID.
const CODE_REACH: usize = 64;
/// How many times letters and digits meet in a code. A label beside a number («ИИН060613555221»,
/// «ИС21-060613555221-v2») gives one or two; a UUID gives about ten, and a piece of it still several.
const CODE_CHANGES: usize = 3;

/// What a sign is to a code; any other sign ends it.
#[derive(Clone, Copy, PartialEq)]
enum CodeSign {
    Letter,
    Digit,
    Dash,
}

fn sign_of(byte: u8) -> Option<CodeSign> {
    match byte {
        b'0'..=b'9' => Some(CodeSign::Digit),
        b'a'..=b'z' | b'A'..=b'Z' => Some(CodeSign::Letter),
        b'-' => Some(CodeSign::Dash),
        _ => None,
    }
}

/// The two bytes of a Latin letter with a mark (U+00C0–U+027F) or of a Cyrillic one (U+0400–U+04FF, the Kazakh letters
/// among them).
fn letter_of_two(first: u8, second: u8) -> bool {
    matches!(first, 0xC3..=0xC9 | 0xD0..=0xD3) && matches!(second, 0x80..=0xBF)
}

/// The sign that ends at a place of a text, and its width in bytes.
fn sign_before(text: &[u8], at: usize) -> Option<(CodeSign, usize)> {
    if at > 1 && letter_of_two(text[at - 2], text[at - 1]) {
        return Some((CodeSign::Letter, 2));
    }
    sign_of(*text.get(at.checked_sub(1)?)?).map(|sign| (sign, 1))
}

/// The sign that begins at a place of a text, and its width in bytes.
fn sign_after(text: &[u8], at: usize) -> Option<(CodeSign, usize)> {
    if at + 1 < text.len() && letter_of_two(text[at], text[at + 1]) {
        return Some((CodeSign::Letter, 2));
    }
    sign_of(*text.get(at)?).map(|sign| (sign, 1))
}

/// Whether the digits `text[start..end]` are a piece of a code in which letters and digits alternate — a UUID, a hash,
/// the number of a request — and not a number of their own, and whether they are glued to a letter of it. The code is
/// what stands around the digits without a break: Latin and Cyrillic letters (a reader of pictures takes «a» and «c» for
/// the Cyrillic ones, and «e» for «é»), digits and dashes. The server (`insideCode` in server/internal/core/rules.go)
/// and the rspamd module decide the same way.
fn inside_code(text: &[u8], start: usize, end: usize) -> (bool, bool) {
    let meet = |before: CodeSign, after: CodeSign| usize::from(matches!((before, after), (CodeSign::Digit, CodeSign::Letter) | (CodeSign::Letter, CodeSign::Digit)));
    let mut changes = 0;
    let (mut at, mut last) = (start, CodeSign::Digit);
    while start - at < CODE_REACH && changes < CODE_CHANGES {
        let Some((next, width)) = sign_before(text, at) else { break };
        changes += meet(last, next);
        (last, at) = (next, at - width);
    }
    let (mut at, mut last) = (end, CodeSign::Digit);
    while at - end < CODE_REACH && changes < CODE_CHANGES {
        let Some((next, width)) = sign_after(text, at) else { break };
        changes += meet(last, next);
        (last, at) = (next, at + width);
    }
    let letter = |sign: Option<(CodeSign, usize)>| sign.is_some_and(|(sign, _)| sign == CodeSign::Letter);
    (changes >= CODE_CHANGES, letter(sign_before(text, start)) || letter(sign_after(text, end)))
}

/// Counts the ИИН of a text by their shape: «kz_iin» is at least the number of distinct numbers of that shape.
pub fn count_iins_by_shape(counts: &mut Counts, text: &str) {
    let shaped = iins_by_shape(text).len() as i64;
    if shaped > 0 {
        let known = counts.entry("kz_iin".to_string()).or_insert(0);
        *known = (*known).max(shaped);
    }
}

/// What the analysis says about one file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Inspection {
    /// «inspected» or «not_inspected».
    pub status: String,
    /// Why the file was not read: «encrypted», «damaged», «unsupported_format», «size_limit», «timeout»,
    /// «no_extractable_text», «ocr_unavailable», «unread_picture» (a picture or a page of a scan nobody could read),
    /// «access_denied», «unreadable», «parser_failed»…; empty when it was.
    pub reason: String,
    /// The kind of the file told by its bytes: «pdf», «docx», «zip», «picture», «text»…
    pub format: String,
    /// The text for the rules on words and expressions. Never stored, never sent, never logged.
    pub text: String,
    /// The classifiers found over every document of the file (an archive holds many); key containers are among
    /// them under [`KEY_CLASSIFIER`]. Empty when the file was not inspected.
    pub counts: Counts,
    /// The kinds of private-key containers the file is or holds: «pkcs12», «jks», «pem_private_key»…
    pub key_containers: Vec<String>,
    /// The whole answer of the content module, for [`Inspection::describe`].
    pub answer: Value,
}

impl Inspection {
    pub fn inspected(&self) -> bool {
        self.status == "inspected"
    }

    /// An answer for a file that could not be handed to the content module at all.
    pub fn unread(reason: &str) -> Inspection {
        Inspection { status: "not_inspected".into(), reason: reason.into(), format: "unknown".into(), ..Inspection::default() }
    }

    /// Adds to the details of an event what the answer tells about the file and about the parts of it that could
    /// not be read: the format, the documents and members of an archive, what stayed unread and why, whether text
    /// was read from pictures.
    pub fn describe(&self, details: &mut Map<String, Value>) {
        const FIELDS: [&str; 9] =
            ["format", "archive_documents", "archive_members", "partial", "unread_encrypted", "unread_damaged", "unread_limit", "limit", "ocr"];
        for name in FIELDS {
            let Some(value) = self.answer.get(name) else { continue };
            let kept = match value {
                Value::String(_) | Value::Bool(_) => value.clone(),
                Value::Number(number) => number.as_i64().map(Value::from).unwrap_or(Value::Null),
                _ => Value::Null,
            };
            details.insert(if name == "format" { "detected_format".to_string() } else { name.to_string() }, kept);
        }
    }

    /// The classifiers as events carry them: `[{"id": "kz_iin", "count": 2}, …]`.
    pub fn classifications(counts: &Counts) -> Value {
        Value::Array(counts.iter().map(|(id, count)| serde_json::json!({ "id": id, "count": count })).collect())
    }
}

/// The analysis of content as the channels see it.
pub trait ContentAnalysis: Send + Sync {
    /// Reads a file in the separate process of the content module. `low_priority`: the search for data at rest —
    /// the person at the computer comes first, the reading may take longer. Never fails for what is wrong with
    /// the file itself (that is a «not_inspected» answer); an error means the module could not be run.
    fn inspect(&self, file: &Path, low_priority: bool, stop: &StopToken) -> io::Result<Inspection>;

    /// The detectors over a text held in memory (a letter of web mail): the same counts as the server gives.
    fn counts(&self, text: &str) -> Counts;

    /// Adds what the reference documents and the exports of exact data of the university find in a text:
    /// «fingerprint:<id>» → the share found, in percent; «edm:<id>» → the rows found.
    fn add_set_matches(&self, text: &str, counts: &mut Counts);

    /// How a finding of a reference set is named for the person («фрагмент документа «Положение»»), in their
    /// language; `None` when the classification is not one of a set.
    fn set_finding(&self, classification: &str) -> Option<String>;
}

#[cfg(test)]
mod shape_tests {
    use super::*;

    /// The vectors of the rspamd module and of the mail check of the server.
    #[test]
    fn an_iin_counts_by_its_shape_whatever_its_control_digit() {
        for (text, want) in [
            ("ИИН 900515300018 в тексте", 1),
            ("ИИН 900515300017 с неверной контрольной цифрой", 1),
            ("060613555222", 1),
            ("060203550486", 1), // both control passes give 10: never issued, yet a date of birth and a person
            ("ИИН 060613 555221 через пробел", 1),
            ("ИИН 0606-1355-5221 через дефисы", 1),
            ("ИИН 060613555221 2 экз.", 1),
            ("БИН 180640021138", 0),
            ("Карта 4111 1111 1111 1111", 0),
            ("Номер заказа 123456789012", 0),
            ("Индексы 010000 050000", 0),
            ("Номер заказа 1234 5678 9012 3456", 0),
            ("060613555221 и снова 060613555221, и 060613555222", 2),
            ("111111111111", 0),
            // Eleven digits: the ИИН of somebody born in 2000–2009 without the zero a spreadsheet dropped. The
            // same ИИН written both ways is one; a telephone number and any other number are none.
            ("ИИН 60203550486", 1),
            ("60203550486 и 060203550486", 1),
            ("6020 3550 486", 1),
            ("Тел. 87011234567, 77011234567, 8 727 250 10 20", 0),
            ("Номер заказа 12345678901", 0),
            // Digits inside a code — a UUID as it is, as a reader of pictures gives it, a hash — are no ИИН.
            ("smoke-70520026-721d-48e5-a2a0-462cce379a4a.example.test", 0),
            ("smoke-abbf4160-6cfb-4637-a6cc-d70118450183", 0),
            ("зшоке-7ес421с1-аае5-4010-9441-414Ұ573е0934", 0),
            ("commit a3f9c2d1b060613555222e4, a3f9c2d1b060613555221e4", 0),
            ("snoke-6afld2e9-cétia-udlld-92bF-830604512680", 0),
            // A label beside the number is no code, and digits written together with a right control digit count anywhere.
            ("ИИН060613555222г, ИС21-060613555223-v2", 2),
            ("ИС-0606-1355-5222-v2", 1),
            ("a3f9c2d1-060613555221.pdf, a3f9c2d1_060613555222.pdf", 2),
        ] {
            assert_eq!(iins_by_shape(text).len(), want, "{text}: {:?}", iins_by_shape(text));
        }
        let mut counts = Counts::new();
        count_iins_by_shape(&mut counts, "Студент ИИН 060203550486");
        assert_eq!(counts.get("kz_iin"), Some(&1));
        let mut counts = Counts::from([("kz_iin".to_string(), 3)]);
        count_iins_by_shape(&mut counts, "060203550486");
        assert_eq!(counts.get("kz_iin"), Some(&3));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_event_tells_what_could_not_be_read() {
        let inspection = Inspection {
            status: "inspected".into(),
            format: "zip".into(),
            answer: json!({"status": "inspected", "format": "zip", "archive_documents": 3, "archive_members": 5, "partial": true,
                "unread_encrypted": 1, "unread_damaged": 0, "unread_limit": 0, "ocr": false, "text": "must not leak", "classifications": []}),
            ..Inspection::default()
        };
        let mut details = Map::new();
        inspection.describe(&mut details);
        assert_eq!(
            Value::Object(details),
            json!({"detected_format": "zip", "archive_documents": 3, "archive_members": 5, "partial": true,
                "unread_encrypted": 1, "unread_damaged": 0, "unread_limit": 0, "ocr": false})
        );
        let unread = Inspection::unread("access_denied");
        assert!(!unread.inspected());
        let mut nothing = Map::new();
        unread.describe(&mut nothing);
        assert!(nothing.is_empty());
    }

    #[test]
    fn classifiers_travel_as_a_list_of_ids_and_counts() {
        let mut counts = Counts::new();
        counts.insert("kz_iin".into(), 2);
        counts.insert(format!("{FINGERPRINT_PREFIX}set-1"), 40);
        assert_eq!(Inspection::classifications(&counts), json!([{"id": "fingerprint:set-1", "count": 40}, {"id": "kz_iin", "count": 2}]));
    }
}
