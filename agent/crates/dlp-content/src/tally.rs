//! The built-in detectors of the agent (ТЗ 2.1, CI-01 … CI-03): the same twelve classifiers, rules and counting as
//! the server (`server/internal/core/rules.go`, `Tally`), so a rule is decided alike on the computer and in the
//! console. A tally is fed the text of every document of a file (an archive holds many) and counts each distinct
//! value once across all of them; markers and credentials are counted every time they occur. The values themselves
//! stay in the tally: only the counts come out.
//!
//! The agent runs the detectors itself over a text held in memory (a letter of web mail), at once and without
//! the network. Files are counted by the content module, which is the code of the server.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use dlp_core::content::{Counts, KEY_CLASSIFIER};
use regex::Regex;

use crate::text::{char_after, char_before, expression, head, is_digit, is_word, lower, unicode_space, upper_char};

/// The longest text of one document that is searched, in characters; the rest of a longer text is not searched.
pub const MAX_TEXT_PER_DOCUMENT: usize = 2_000_000;

/// The distinct values remembered for one classifier: a file with more of them is counted up to this number.
const MAX_DISTINCT_VALUES: usize = 100_000;

/// The classifiers, in the order the server lists them.
pub const CATALOG: [&str; 12] = [
    "kz_iin",
    "kz_bin",
    "iban_kz",
    "payment_card",
    "kz_phone",
    "kz_id_document",
    "credentials",
    KEY_CLASSIFIER,
    "student_records",
    "confidential_marker",
    "personal_data_marker",
    "medical_data",
];

struct Detectors {
    card: Regex,
    phone: Regex,
    document: Regex,
    iban: Regex,
    private_key: Regex,
    secret: Regex,
    dictionaries: [(&'static str, Regex); 4],
}

/// The expressions of the server, letter for letter (`rules.go`).
static DETECTORS: LazyLock<Detectors> = LazyLock::new(|| Detectors {
    // Digits in groups split by single spaces or dashes, 13–19 digits in all.
    card: expression(r"[0-9](?:[ -]?[0-9]){12,18}"),
    // +7 or 8, then a code beginning with 7 (Kazakhstan; Russia's codes begin with 3, 4, 8 or 9) and seven digits.
    phone: expression(r"(?:\+7|8)[ \t(-]*7[0-9]{2}[ \t)-]*[0-9]{3}[ \t-]*[0-9]{2}[ \t-]*[0-9]{2}"),
    // The number of an identity card (9 digits) or passport (N and 8 digits) shortly after a word that names it. On
    // a photo read by OCR the number may stand on the next line, so line breaks are allowed between the word and the
    // number. That the number does not run on into further digits is checked where the matches are counted.
    // Between the words of a name any space of Unicode may stand, as a typesetter puts a no-break space there.
    document: expression(&unicode_space(
        r"(?i)(?:удостоверени[еяю]\s+личности|уд\.\s*личн\.?|жеке\s+куәлі[кг]\S*|төлқұжат\S*|паспорт\S*|identity\s+card|id\s+card|passport)[^0-9]{0,40}?(?:№\s*)?(N?[0-9]{8,9})",
    )),
    // Digital form and bank statements with the account printed in groups of four.
    iban: expression(r"(?i)KZ[0-9]{2}(?:[\p{Zs}\t]*[A-Z0-9]{4}){4}"),
    private_key: expression(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    // Around the sign of an assignment any space of Unicode may stand, and the value ends at one.
    secret: expression(&unicode_space(r"(?i)(?:password|пароль|api[_-]?key|secret)\s*[:=]\s*\S{6,}")),
    // Dictionaries of the markers, in Russian, Kazakh and English (CI-03): each is an expression over the
    // lower-cased text, so that the inflected forms of a word are found too. Between the words of a marker any
    // space may stand, a line break among them: on a photo read by OCR the words fall on different lines.
    // Medical data are told by the documents that carry them (a card, a certificate, a diagnosis, a sick leave,
    // a policy of medical insurance), not by the words of bookkeeping.
    dictionaries: [
        (
            "student_records",
            expression(&unicode_space(concat!(
                r"список\S*\s+студент|экзаменационн\S*\s+ведомост|ведомост\S*\s+успеваемост|зач[её]тн\S*\s+книжк|журнал\S*\s+успеваемост|транскрипт|",
                r"студенттер\s+тізім|емтихан\s+ведомос|бағалау\s+ведомос|сынақ\s+кітапша|",
                r"student\s+roster|grade\s?book|grade\s+report|transcript\s+of\s+records",
            ))),
        ),
        (
            "confidential_marker",
            expression(&unicode_space(concat!(
                r"конфиденциальн|коммерческ\S*\s+тайн|для\s+служебного\s+пользования|не\s+для\s+распространения|",
                r"құпия|қызметтік\s+пайдалану\s+үшін|таратуға\s+жатпайды|",
                r"confidential|internal\s+use\s+only|not\s+for\s+distribution|do\s+not\s+distribute",
            ))),
        ),
        (
            "personal_data_marker",
            expression(&unicode_space(concat!(
                r"персональн\S*\s+данн|",
                r"дербес\s+деректер|жеке\s+деректер|",
                r"personal\s+data|personally\s+identifiable|personal\s+information",
            ))),
        ),
        (
            "medical_data",
            expression(&unicode_space(concat!(
                r"медицинск\S*\s+карт|врачебн\S*\s+тайн|диагноз|",
                r"медицинск\S*\s+справк|медицинск\S*\s+заключени|истори\S*\s+болезн|амбулаторн\S*\s+карт|эпикриз|анамнез|",
                r"лист\S*\s+(?:временной\s+)?нетрудоспособност|больничн\S*\s+лист|справк\S*\s+об\s+инвалидности|групп\S*\s+инвалидности|075/[уy]|086/[уy]|",
                r"медицинск\S*\s+страховк|медицинск\S*\s+полис|страхов\S*\s+медицинск\S*\s+полис|полис\S*\s+(?:\S+\s+){0,3}медицинск\S*\s+страхован|",
                r"медициналық\s+карта|дәрігерлік\s+құпия|диагнозы|",
                r"медициналық\s+анықтама|медициналық\s+қорытынды|ауру\s+тарихы|еңбекке\s+жарамсыздық\s+парағ|мүгедектік\s+тобы|медициналық\s+сақтандыру\s+полис|",
                r"medical\s+record|diagnosis|health\s+record|",
                r"medical\s+certificate|medical\s+history|sick\s+leave|discharge\s+summary|health\s+insurance|medical\s+insurance",
            ))),
        ),
    ],
});

/// Counts what the detectors find in the documents of one file.
#[derive(Default)]
pub struct Tally {
    distinct: HashMap<&'static str, HashSet<String>>,
    occurrences: HashMap<&'static str, i64>,
}

impl Tally {
    pub fn new() -> Self {
        Self::default()
    }

    fn value(&mut self, id: &'static str, value: String) {
        let values = self.distinct.entry(id).or_default();
        if values.len() < MAX_DISTINCT_VALUES {
            values.insert(value);
        }
    }

    fn occurred(&mut self, id: &'static str, times: usize) {
        if times > 0 {
            *self.occurrences.entry(id).or_default() += times as i64;
        }
    }

    /// Counts the text of one document.
    pub fn add(&mut self, text: &str) -> &mut Self {
        let text = head(text, MAX_TEXT_PER_DOCUMENT);
        let detectors = &*DETECTORS;

        // An ИИН is counted by its shape, in every text: a file, a picture read by OCR, a letter.
        for candidate in dlp_core::content::iins_by_shape(text) {
            self.value("kz_iin", candidate);
        }
        // Runs of exactly 12 digits that are a БИН (it never has the shape of an ИИН).
        let bytes = text.as_bytes();
        let mut at = 0;
        while at < bytes.len() {
            if !bytes[at].is_ascii_digit() {
                at += 1;
                continue;
            }
            let start = at;
            while at < bytes.len() && bytes[at].is_ascii_digit() {
                at += 1;
            }
            if at - start == 12 && valid_bin(&text[start..at]) {
                self.value("kz_bin", text[start..at].to_string());
            }
        }

        // Numbers must stand apart from other digits: a card inside a longer run of digits is not a card.
        let apart = |start: usize, end: usize| !char_before(text, start).is_some_and(is_digit) && !char_after(text, end).is_some_and(is_digit);
        for found in detectors.card.find_iter(text) {
            if !apart(found.start(), found.end()) {
                continue;
            }
            let number: String = found.as_str().chars().filter(|c| *c != ' ' && *c != '-').collect();
            if valid_card(&number) {
                self.value("payment_card", number);
            }
        }
        // A card printed next to another number: after an IIN in a row of a table («900515300018 4400 4301 2345 6789»)
        // or before its expiry date («4111 1111 1111 1111 12/27»). The leftmost run above takes digits of the neighbour
        // there and finds nothing, so the whole groups of each run are tried as well (cards_in_groups).
        for (start, end, groups) in digit_group_runs(text) {
            if !apart(start, end) {
                continue;
            }
            for number in cards_in_groups(&groups) {
                self.value("payment_card", number);
            }
        }
        for found in detectors.phone.find_iter(text) {
            if !apart(found.start(), found.end()) {
                continue;
            }
            // One number written with +7 or with 8, with or without brackets, is one number: its last ten digits.
            let digits: String = found.as_str().chars().filter(char::is_ascii_digit).collect();
            self.value("kz_phone", digits[digits.len().saturating_sub(10)..].to_string());
        }
        for found in detectors.document.captures_iter(text) {
            if let Some(number) = found.get(1).filter(|number| !char_after(text, number.end()).is_some_and(is_digit)) {
                self.value("kz_id_document", number.as_str().to_ascii_uppercase());
            }
        }
        for found in detectors.iban.find_iter(text) {
            if char_before(text, found.start()).is_some_and(is_word) || char_after(text, found.end()).is_some_and(is_word) {
                continue;
            }
            let candidate: String = found.as_str().chars().filter(|c| !c.is_whitespace()).map(upper_char).collect();
            if valid_iban(&candidate) {
                self.value("iban_kz", candidate);
            }
        }

        self.occurred("credentials", detectors.private_key.find_iter(text).count());
        let assignments = detectors.secret.find_iter(text).filter(|found| !char_before(text, found.start()).is_some_and(is_word)).count();
        self.occurred("credentials", assignments);

        let lowered = lower(text);
        for (id, words) in &detectors.dictionaries {
            self.occurred(id, words.find_iter(&lowered).count());
        }
        self
    }

    /// Counts containers of private keys found by the bytes of a file (classifier «eds_key»).
    pub fn add_key_containers(&mut self, count: usize) {
        self.occurred(KEY_CLASSIFIER, count);
    }

    /// Whether any detector found anything.
    pub fn found(&self) -> bool {
        !self.result().is_empty()
    }

    /// How many times each classifier was found; classifiers that found nothing are left out.
    pub fn result(&self) -> Counts {
        let mut counts = Counts::new();
        for id in CATALOG {
            let count = self.distinct.get(id).map_or(0, |values| values.len() as i64) + self.occurrences.get(id).copied().unwrap_or(0);
            if count > 0 {
                counts.insert(id.to_string(), count);
            }
        }
        counts
    }
}

/// How many times each classifier is found in one text.
pub fn counts(text: &str) -> Counts {
    Tally::new().add(text).result()
}

/// Twelve digits that are not all the same.
fn twelve_digits(value: &str) -> Option<[u32; 12]> {
    let bytes = value.as_bytes();
    if bytes.len() != 12 || !bytes.iter().all(u8::is_ascii_digit) || bytes.iter().all(|digit| *digit == bytes[0]) {
        return None;
    }
    let mut digits = [0u32; 12];
    for (digit, byte) in digits.iter_mut().zip(bytes) {
        *digit = u32::from(byte - b'0');
    }
    Some(digits)
}

/// The twelfth digit of an IIN or a BIN: weights 1…11, and 3…11, 1, 2 when the first sum gives 10.
fn control(digits: &[u32; 12]) -> bool {
    let weighed = |weights: [u32; 11]| digits.iter().zip(weights).map(|(digit, weight)| digit * weight).sum::<u32>() % 11;
    let mut check = weighed([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    if check == 10 {
        check = weighed([3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2]);
    }
    check != 10 && check == digits[11]
}

/// An individual identification number of Kazakhstan: the date of birth (YYMMDD), the digit of century and sex
/// (0 for some foreign citizens, 1–6) and the control digit. The register is not asked.
pub fn valid_iin(value: &str) -> bool {
    let Some(digits) = twelve_digits(value) else { return false };
    let (month, day) = (digits[2] * 10 + digits[3], digits[4] * 10 + digits[5]);
    (1..=12).contains(&month) && (1..=31).contains(&day) && digits[6] <= 6 && control(&digits)
}

/// A business identification number of Kazakhstan: year and month of registration (YYMM), the type of
/// organisation (4, 5 or 6), an attribute digit 0–3 and the control digit, computed as for the IIN.
pub fn valid_bin(value: &str) -> bool {
    let Some(digits) = twelve_digits(value) else { return false };
    let month = digits[2] * 10 + digits[3];
    (1..=12).contains(&month) && (4..=6).contains(&digits[4]) && digits[5] <= 3 && control(&digits)
}

/// An IBAN of Kazakhstan: KZ, two check digits, 16 letters or digits, and MOD 97. Spaces between its groups and
/// small letters are allowed, as on the server.
pub fn valid_iban(value: &str) -> bool {
    let compact: Vec<char> = value.split_whitespace().flat_map(str::chars).map(upper_char).collect();
    let shaped = compact.len() == 20
        && compact[0] == 'K'
        && compact[1] == 'Z'
        && compact[2..4].iter().all(char::is_ascii_digit)
        && compact[4..].iter().all(|c| c.is_ascii_digit() || c.is_ascii_uppercase());
    if !shaped {
        return false;
    }
    let mut remainder = 0u32;
    for c in compact[4..].iter().chain(&compact[..4]) {
        remainder = match c.to_digit(10) {
            Some(digit) => (remainder * 10 + digit) % 97,
            None => (remainder * 100 + (*c as u32 - 'A' as u32) + 10) % 97,
        };
    }
    remainder == 1
}

/// The stretches of ASCII digits joined by single spaces or dashes («4111 1111-1111 1111»): their byte offsets in the
/// text and their groups of digits.
fn digit_group_runs(text: &str) -> Vec<(usize, usize, Vec<&str>)> {
    let bytes = text.as_bytes();
    let digit = |at: usize| at < bytes.len() && bytes[at].is_ascii_digit();
    let mut runs = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if !digit(at) {
            at += 1;
            continue;
        }
        let start = at;
        let mut groups = Vec::new();
        loop {
            let begin = at;
            while digit(at) {
                at += 1;
            }
            groups.push(&text[begin..at]);
            if at < bytes.len() && (bytes[at] == b' ' || bytes[at] == b'-') && digit(at + 1) {
                at += 1;
                continue;
            }
            break;
        }
        runs.push((start, at, groups));
    }
    runs
}

/// The card numbers made of whole consecutive groups of one run of digits, the longest from each group on. A card is
/// 13 to 19 digits whose groups but the last have at least four digits — amounts printed with the thousands apart
/// («1 234 567 890») are no card — and whose neighbouring groups differ in length from its own first and last group:
/// a table of four-digit numbers or a list of thirteen-digit barcodes is no card either. The server finds cards the
/// same way (CardsInGroups in server/internal/core/rules.go).
pub fn cards_in_groups(groups: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut first = 0;
    while first < groups.len() {
        let mut found: Option<(usize, String)> = None;
        let mut digits = 0;
        for last in first..groups.len() {
            if last > first && groups[last - 1].len() < 4 {
                break;
            }
            digits += groups[last].len();
            if digits > 19 {
                break;
            }
            let bounded = (first == 0 || groups[first - 1].len() != groups[first].len()) && (last + 1 == groups.len() || groups[last + 1].len() != groups[last].len());
            if digits >= 13 && bounded {
                let candidate = groups[first..=last].concat();
                if valid_card(&candidate) {
                    found = Some((last, candidate));
                }
            }
        }
        match found {
            Some((last, number)) => {
                out.push(number);
                first = last + 1;
            }
            None => first += 1,
        }
    }
    out
}

/// A payment card number: its length, a prefix of a known payment system and the Luhn sum.
pub fn valid_card(number: &str) -> bool {
    let digits = number.as_bytes();
    let length = digits.len();
    if !(13..=19).contains(&length) || !digits.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let prefix = |width: usize| digits[..width].iter().fold(0u32, |value, digit| value * 10 + u32::from(digit - b'0'));
    let known = if digits[0] == b'4' {
        // Visa
        matches!(length, 13 | 16 | 19)
    } else if (51..=55).contains(&prefix(2)) || (2221..=2720).contains(&prefix(4)) {
        // Mastercard
        length == 16
    } else if matches!(prefix(2), 34 | 37) {
        // American Express
        length == 15
    } else if (2200..=2204).contains(&prefix(4)) || matches!(prefix(2), 62 | 35) {
        // Мир, UnionPay, JCB
        length >= 16
    } else {
        false
    };
    if !known {
        return false;
    }
    let mut sum = 0u32;
    for (place, digit) in digits.iter().rev().enumerate() {
        let mut value = u32::from(digit - b'0');
        if place % 2 == 1 {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum += value;
    }
    sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use super::*;
    use dlp_core::json;
    use serde_json::Value;

    /// What the server counts for the same texts (`server/internal/core/vectors_test.go` writes the file).
    fn vectors() -> Value {
        serde_json::from_str(include_str!("../testdata/tally-vectors.json")).unwrap()
    }

    fn expected(vector: &Value) -> Counts {
        vector["counts"].as_object().unwrap().iter().map(|(id, count)| (id.clone(), count.as_i64().unwrap())).collect()
    }

    #[test]
    fn the_detectors_count_what_the_server_counts() {
        let vectors = vectors();
        let texts = json::list(&vectors, "vectors");
        assert!(texts.len() >= 40, "only {} texts", texts.len());
        let mut found = HashSet::new();
        for vector in texts {
            let got = counts(json::text(vector, "text"));
            assert_eq!(got, expected(vector), "{}", json::text(vector, "name"));
            found.extend(got.into_keys());
        }
        // Every classifier that reads text is exercised; containers of keys are known by the bytes of a file.
        for id in CATALOG {
            assert!(found.contains(id) || id == KEY_CLASSIFIER, "no vector finds {id}");
        }
    }

    #[test]
    fn only_the_first_two_million_characters_of_a_document_are_searched() {
        let vectors = vectors();
        assert_eq!(json::number(&vectors, "max_tally_runes"), Some(MAX_TEXT_PER_DOCUMENT as i64));
        let long = json::list(&vectors, "long");
        assert_eq!(long.len(), 3);
        for vector in long {
            let text = json::text(vector, "unit").repeat(json::number_or(vector, "times", 0) as usize) + json::text(vector, "tail");
            assert_eq!(counts(&text), expected(vector), "{}", json::text(vector, "name"));
        }
    }

    #[test]
    fn a_value_is_counted_once_across_the_documents_of_a_file() {
        let vectors = vectors();
        let sequences = json::list(&vectors, "sequences");
        assert!(!sequences.is_empty());
        for vector in sequences {
            let mut tally = Tally::new();
            for text in json::strings(vector, "texts") {
                tally.add(text);
            }
            tally.add_key_containers(json::number_or(vector, "key_containers", 0) as usize);
            assert_eq!(tally.result(), expected(vector), "{}", json::text(vector, "name"));
            assert_eq!(tally.found(), !expected(vector).is_empty());
        }
    }

    #[test]
    fn numbers_are_checked_as_the_server_checks_them() {
        let vectors = vectors();
        type Check = fn(&str) -> bool;
        let checks: [(&str, Check); 4] = [("iin", valid_iin), ("bin", valid_bin), ("iban", valid_iban), ("card", valid_card)];
        for (kind, valid) in checks {
            let samples = json::list(&vectors["validators"], kind);
            assert!(samples.len() >= 10, "{kind}");
            for sample in samples {
                let value = json::text(sample, "value");
                assert_eq!(valid(value), json::flag(sample, "valid"), "{kind} {value:?}");
            }
        }
        // The checks of the self-test of the C# agent.
        assert!(!valid_iin("901315300018"));
        assert!(valid_card("4111111111111111") && !valid_card("4111111111111112") && !valid_card("9999999999999995"));
    }

    #[test]
    fn the_values_themselves_never_leave_the_tally() {
        let result = counts("ИИН 900515300018, пароль: hunter2secret, карта 4111 1111 1111 1111");
        let told = serde_json::to_string(&result).unwrap();
        assert_eq!(told, r#"{"credentials":1,"kz_iin":1,"payment_card":1}"#);
    }
}
