//! What comes from a browser is bounded and cleaned before it is used: names, sites, subjects and addresses go
//! into events and into the names of temporary files, the text of a letter goes to the detectors.

/// The longest prefix of a text that is at most `length` characters as the browser and the C# agent count them
/// (UTF-16 units), never cutting a character in two.
pub fn clip(text: &str, length: usize) -> &str {
    let mut units = 0;
    for (at, character) in text.char_indices() {
        units += character.len_utf16();
        if units > length {
            return &text[..at];
        }
    }
    text
}

/// A value of a header or of a field as it is kept: no control characters, no blanks around it, bounded.
pub fn clean(value: &str, length: usize) -> String {
    let kept: String = value.chars().filter(|character| !character.is_control()).collect();
    clip(kept.trim(), length).to_string()
}

fn hexadecimal(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).map(|digit| digit as u8)
}

/// The byte an escape («%D0») at this place of the text stands for, when there is an escape there.
fn escaped(bytes: &[u8], at: usize) -> Option<u8> {
    if bytes.get(at) != Some(&b'%') {
        return None;
    }
    let high = hexadecimal(*bytes.get(at + 1)?)?;
    let low = hexadecimal(*bytes.get(at + 2)?)?;
    Some(high << 4 | low)
}

/// Adds the text a run of escapes stands for; `written` is the run as it was written.
fn push_run(decoded: &mut String, run: &[u8], written: &str) {
    let mut done = 0;
    while done < run.len() {
        match std::str::from_utf8(&run[done..]) {
            Ok(valid) => {
                decoded.push_str(valid);
                return;
            }
            Err(error) => {
                let bad = done + error.valid_up_to();
                decoded.push_str(std::str::from_utf8(&run[done..bad]).unwrap_or_default());
                // An escape that is not text is kept in the letters it was written with.
                decoded.push_str(&written[bad * 3..bad * 3 + 3]);
                done = bad + 1;
            }
        }
    }
}

/// Reads a name the extension wrote with `encodeURIComponent`: «%D0%B0» becomes «а». What does not decode to
/// text stays as it was written.
pub fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut decoded = String::with_capacity(text.len());
    let mut at = 0;
    while at < bytes.len() {
        // A run of escapes is decoded as a whole: one letter may take several of them.
        let start = at;
        let mut run = Vec::new();
        while let Some(byte) = escaped(bytes, at) {
            run.push(byte);
            at += 3;
        }
        if run.is_empty() {
            // An ordinary character; a percent sign that starts no escape is one too.
            let length = text[at..].chars().next().map_or(1, char::len_utf8);
            decoded.push_str(&text[at..at + length]);
            at += length;
        } else {
            push_run(&mut decoded, &run, &text[start..at]);
        }
    }
    decoded
}

/// The extension a temporary file gets: the one of the name when it is short and plain — it tells the content
/// module what the file is — otherwise «.bin». Nothing else of the name reaches the disk.
pub fn kept_extension(filename: &str) -> String {
    let name = filename.rsplit(['\\', '/']).next().unwrap_or(filename);
    let plain = |extension: &str| (1..=8).contains(&extension.len()) && extension.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    match name.rfind('.').map(|dot| dlp_media::rules::lower(&name[dot + 1..])) {
        Some(extension) if plain(&extension) => format!(".{extension}"),
        _ => ".bin".to_string(),
    }
}

/// The address of a page without its query and fragment, when it is a page of the web: «https://host/path».
pub fn page_address(url: &str) -> Option<String> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let rest = &rest[..rest.find(['?', '#']).unwrap_or(rest.len())];
    let (host, path) = match rest.find('/') {
        Some(slash) => (&rest[..slash], &rest[slash..]),
        None => (rest, "/"),
    };
    if host.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{}{path}", host.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_from_the_browser_is_cleaned_and_bounded() {
        assert_eq!(clean("  ведомость\r\n.txt\u{7}  ", 260), "ведомость.txt");
        assert_eq!(clean("абвгд", 3), "абв");
        assert_eq!(clean("", 10), "");
        // Characters outside the basic plane count as two, as the browser counts them, and are never cut in half.
        assert_eq!(clip("a😀b", 2), "a");
        assert_eq!(clip("a😀b", 3), "a😀");
        assert_eq!(clip("abc", 100), "abc");
    }

    #[test]
    fn a_name_written_by_the_extension_is_read_back() {
        assert_eq!(unescape("%D0%B2%D0%B5%D0%B4%D0%BE%D0%BC%D0%BE%D1%81%D1%82%D1%8C.txt"), "ведомость.txt");
        assert_eq!(unescape("a%20b%2Fc"), "a b/c");
        assert_eq!(unescape("plain name.pdf"), "plain name.pdf");
        assert_eq!(unescape("отчёт 100%.pdf"), "отчёт 100%.pdf");
        // What is not an escape, or does not decode to text, stays as it was written.
        assert_eq!(unescape("100%zz"), "100%zz");
        assert_eq!(unescape("%"), "%");
        assert_eq!(unescape("%4"), "%4");
        assert_eq!(unescape("%FF%41"), "%FFA");
        assert_eq!(unescape("%D0x"), "%D0x");
        assert_eq!(unescape("%41%"), "A%");
        assert_eq!(unescape("%41%zz"), "A%zz");
    }

    #[test]
    fn only_a_short_plain_extension_reaches_the_disk() {
        assert_eq!(kept_extension("ведомость.TXT"), ".txt");
        assert_eq!(kept_extension("архив.tar.gz"), ".gz");
        assert_eq!(kept_extension("file"), ".bin");
        assert_eq!(kept_extension("name."), ".bin");
        assert_eq!(kept_extension("a.verylongextension"), ".bin");
        assert_eq!(kept_extension("a.p d"), ".bin");
        assert_eq!(kept_extension("a.док"), ".bin");
        assert_eq!(kept_extension(r"..\..\evil.exe"), ".exe");
        assert_eq!(kept_extension(r"a.txt\b"), ".bin");
    }

    #[test]
    fn the_address_of_a_page_loses_its_query_and_only_pages_of_the_web_count() {
        assert_eq!(page_address("https://Mail.Kaztbu.edu.kz/inbox/1?token=secret#top").as_deref(), Some("https://mail.kaztbu.edu.kz/inbox/1"));
        assert_eq!(page_address("http://localhost:8080").as_deref(), Some("http://localhost:8080/"));
        assert_eq!(page_address("HTTPS://example.com/A/b").as_deref(), Some("https://example.com/A/b"));
        assert_eq!(page_address("chrome://settings/"), None);
        assert_eq!(page_address("file:///C:/Users/x/doc.pdf"), None);
        assert_eq!(page_address("https:///path"), None);
        assert_eq!(page_address("not an address"), None);
    }
}
