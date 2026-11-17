//! Text read the way the server reads it. The server (Go) is the truth of what a rule finds, so the agent takes
//! its notions and not those of Rust where the two part: what white space is in a regular expression, what the
//! small form of a letter is, what counts as a letter or a digit. The vectors written by the server
//! (`testdata/*.json`) hold the agent to it.

use std::sync::LazyLock;

use regex::Regex;

/// Compiles an expression written as the server writes it, so that the two sources can be compared by eye. The
/// engine of the server (RE2) takes `\s` for five characters and `\b` for a boundary of ASCII words; the engine of
/// Rust would take every space of Unicode — a no-break space among them — and every letter of Unicode. Both
/// engines search in time linear in the text, so a hostile document cannot stall the agent.
pub(crate) fn expression(pattern: &str) -> Regex {
    let pattern = pattern.replace(r"\s", r"[\t\n\f\r ]").replace(r"\S", r"[^\t\n\f\r ]").replace(r"\b", r"(?-u:\b)");
    // The expressions are constants of this crate: one that does not compile is a mistake in the source, found
    // by the first test that touches it.
    Regex::new(&pattern).unwrap_or_else(|error| panic!("a built-in expression does not compile: {error}"))
}

/// Gives `\s` and `\S` of an expression the meaning they had in the detectors of the C# agent: every space of
/// Unicode, a no-break space among them. The server writes the detectors that keep this meaning — identity
/// documents, assignments of passwords — the same way (`unicodeSpace` in `rules.go`).
pub(crate) fn unicode_space(pattern: &str) -> String {
    pattern.replace(r"\s", r"[\f\n\r\t\v\x{85}\p{Z}]").replace(r"\S", r"[^\f\n\r\t\v\x{85}\p{Z}]")
}

static LETTER: LazyLock<Regex> = LazyLock::new(|| expression(r"^\p{L}$"));
static DECIMAL: LazyLock<Regex> = LazyLock::new(|| expression(r"^\p{Nd}$"));

fn of_class(class: &Regex, c: char) -> bool {
    let mut buffer = [0u8; 4];
    class.is_match(c.encode_utf8(&mut buffer))
}

/// A letter as the server knows one: the general category L. (`char::is_alphabetic` also takes Roman numerals,
/// circled letters and marks of vowels.)
pub(crate) fn is_letter(c: char) -> bool {
    if c.is_ascii() {
        c.is_ascii_alphabetic()
    } else {
        of_class(&LETTER, c)
    }
}

/// A digit as the server knows one: the general category Nd, the decimal digits of every script.
/// (`char::is_numeric` also takes superscripts, fractions and Roman numerals.)
pub(crate) fn is_digit(c: char) -> bool {
    if c.is_ascii() {
        c.is_ascii_digit()
    } else {
        of_class(&DECIMAL, c)
    }
}

/// A character of a word: a letter, a digit or an underscore.
pub(crate) fn is_word(c: char) -> bool {
    c == '_' || is_letter(c) || is_digit(c)
}

pub(crate) fn char_before(text: &str, at: usize) -> Option<char> {
    text[..at].chars().next_back()
}

pub(crate) fn char_after(text: &str, at: usize) -> Option<char> {
    text[at..].chars().next()
}

/// The small form of a letter, one character for one as the server maps it. `str::to_lowercase` differs in two
/// places: it writes the capital I with a dot as «i» and a combining dot, and a sigma at the end of a word in its
/// final form.
pub(crate) fn lower_char(c: char) -> char {
    if c.is_ascii() {
        return c.to_ascii_lowercase();
    }
    let mut mapped = c.to_lowercase();
    match (mapped.next(), mapped.next()) {
        (Some(one), None) => one,
        _ if c == '\u{130}' => 'i',
        _ => c,
    }
}

pub(crate) fn lower(text: &str) -> String {
    text.chars().map(lower_char).collect()
}

/// The capital form of a letter, one character for one. A letter Rust would write with several capitals («ß» as
/// «SS») stays as it is: the server has no single capital for it either, or one that is no Latin letter.
pub(crate) fn upper_char(c: char) -> char {
    if c.is_ascii() {
        return c.to_ascii_uppercase();
    }
    let mut mapped = c.to_uppercase();
    match (mapped.next(), mapped.next()) {
        (Some(one), None) => one,
        _ => c,
    }
}

/// The beginning of a text: at most this many characters.
pub(crate) fn head(text: &str, characters: usize) -> &str {
    // Every character takes at least one byte: a text of fewer bytes is short enough.
    if text.len() <= characters {
        return text;
    }
    match text.char_indices().nth(characters) {
        Some((end, _)) => &text[..end],
        None => text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_and_digits_are_those_of_the_server() {
        for letter in ['a', 'Z', 'я', 'Ә', 'қ', 'ǅ', '\u{1d400}', '日'] {
            assert!(is_letter(letter) && is_word(letter) && !is_digit(letter), "{letter}");
        }
        for digit in ['0', '9', '\u{663}', '\u{e53}', '\u{ff19}'] {
            assert!(is_digit(digit) && is_word(digit) && !is_letter(digit), "{digit}");
        }
        // A Roman numeral, a superscript, a fraction, a circled digit, a combining accent: neither to the server.
        for other in ['\u{2167}', '\u{b2}', '\u{bd}', '\u{2460}', '\u{301}', ' ', '-', '№'] {
            assert!(!is_word(other), "{other}");
        }
        assert!(is_word('_') && !is_letter('_'));
    }

    #[test]
    fn letters_change_case_one_for_one() {
        assert_eq!(lower("ЁЛКА Құпия \u{130}ZM\u{130}R \u{39f}\u{394}\u{39f}\u{3a3} \u{1e9e}"), "ёлка құпия izmir \u{3bf}\u{3b4}\u{3bf}\u{3c3} \u{df}");
        assert_eq!(upper_char('\u{17f}'), 'S');
        assert_eq!(upper_char('\u{df}'), '\u{df}');
        assert_eq!(upper_char('\u{212a}'), '\u{212a}');
        assert_eq!(upper_char('я'), 'Я');
    }

    #[test]
    fn a_long_text_is_cut_by_characters_not_bytes() {
        assert_eq!(head("привет", 3), "при");
        assert_eq!(head("привет", 6), "привет");
        assert_eq!(head("привет", 60), "привет");
        assert_eq!(head("", 0), "");
        assert_eq!(head("a\u{1d400}b", 2), "a\u{1d400}");
    }

    #[test]
    fn white_space_and_word_boundaries_of_an_expression_are_those_of_the_server() {
        let spaced = expression(r"a\s+b");
        assert!(spaced.is_match("a \t\n\r\x0cb"));
        assert!(!spaced.is_match("a\u{a0}b") && !spaced.is_match("a\u{2003}b") && !spaced.is_match("a\x0bb"));
        let unspaced = expression(r"^\S{3}$");
        assert!(unspaced.is_match("a\u{a0}b") && !unspaced.is_match("a b"));
        let bounded = expression(r"[0-9]{2}\b");
        assert!(bounded.is_match("12я") && bounded.is_match("12") && bounded.is_match("12-") && !bounded.is_match("12a") && !bounded.is_match("12_"));
        // The detectors that keep the white space of the C# agent take every space of Unicode for one.
        let wide = expression(&unicode_space(r"^a\s+b\S$"));
        assert!(wide.is_match("a\u{a0}\u{2009} \x0b\u{85}\u{3000}\tbc") && wide.is_match("a b\u{200b}"));
        assert!(!wide.is_match("a\u{200b}bc") && !wide.is_match("a b\u{a0}") && !wide.is_match("a b\u{2028}"));
    }
}
