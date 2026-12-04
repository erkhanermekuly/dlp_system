//! Text of the Windows HTML clipboard fragment. Decode it in memory without running HTML or reading resources.

/// `CF_HTML` offsets are byte offsets from the start of the clipboard data. Some producers also place the
/// standard fragment comments in the HTML; use those when no valid offsets are available.
fn fragment(bytes: &[u8]) -> &[u8] {
    let header = String::from_utf8_lossy(&bytes[..bytes.len().min(1024)]);
    let offset = |name: &str| {
        header.lines().find_map(|line| line.strip_prefix(name))?.trim().parse::<usize>().ok()
    };
    if let (Some(start), Some(end)) = (offset("StartFragment:"), offset("EndFragment:")) {
        if start < end && start < bytes.len() {
            return &bytes[start..end.min(bytes.len())];
        }
    }
    const START: &str = "<!--StartFragment-->";
    const END: &str = "<!--EndFragment-->";
    let marker = |text: &[u8], tag: &str| text.windows(tag.len()).position(|part| part.eq_ignore_ascii_case(tag.as_bytes()));
    if let Some(start) = marker(bytes, START) {
        let fragment = &bytes[start + START.len()..];
        return &fragment[..marker(fragment, END).unwrap_or(fragment.len())];
    }
    // An HTML-only application can supply bare HTML. In a CF_HTML header, skip Version, SourceURL and offsets.
    bytes.iter().position(|byte| *byte == b'<').map_or(bytes, |start| &bytes[start..])
}

fn entity(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'), "lt" => Some('<'), "gt" => Some('>'), "quot" => Some('"'), "apos" => Some('\''),
        "nbsp" | "ensp" | "emsp" | "thinsp" | "Tab" => Some(' '), "NewLine" => Some('\n'),
        "ndash" | "mdash" | "minus" => Some('-'), "zwnj" | "zwj" | "ZeroWidthSpace" => Some('\u{200b}'),
        _ => {
            let digits = name.strip_prefix('#')?;
            let value = if let Some(hex) = digits.strip_prefix(['x', 'X']) { u32::from_str_radix(hex, 16).ok()? } else { digits.parse().ok()? };
            char::from_u32(value)
        }
    }
}

/// Finds the end of a tag without treating `>` in an attribute value as the end.
fn tag_end(html: &str) -> Option<usize> {
    let mut quote = 0;
    for (at, byte) in html.bytes().enumerate().skip(1) {
        match (quote, byte) {
            (0, b'>') => return Some(at + 1),
            (0, b'\'' | b'"') => quote = byte,
            (open, byte) if open == byte => quote = 0,
            _ => {}
        }
    }
    None
}

pub fn text(bytes: &[u8]) -> String {
    let bytes = bytes.split(|byte| *byte == 0).next().unwrap_or_default();
    let fragment = String::from_utf8_lossy(fragment(bytes));
    let mut html = fragment.as_ref();
    let mut text = String::new();
    let mut hidden = String::new();
    while !html.is_empty() {
        if let Some(comment) = html.strip_prefix("<!--") {
            let Some((_, rest)) = comment.split_once("-->") else { break };
            html = rest;
            continue;
        }
        if html.starts_with('<') && html.as_bytes().get(1).is_some_and(|byte| byte.is_ascii_alphabetic() || matches!(*byte, b'/' | b'!' | b'?')) {
            let Some(end) = tag_end(html) else { break };
            let raw = &html[1..end - 1];
            let closing = raw.starts_with('/');
            let name = raw.trim_start_matches('/').split(|ch: char| ch.is_ascii_whitespace() || ch == '/').next().unwrap_or_default().to_ascii_lowercase();
            if !hidden.is_empty() {
                if closing && name == hidden { hidden.clear(); }
            } else if !closing && matches!(name.as_str(), "script" | "style" | "head" | "template") {
                hidden = name;
            } else if matches!(name.as_str(), "address" | "article" | "blockquote" | "br" | "div" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "li" | "p" | "pre" | "section" | "table" | "td" | "th" | "tr")
                && !text.ends_with('\n')
            {
                text.push('\n');
            }
            html = &html[end..];
            continue;
        }
        if hidden.is_empty() && html.starts_with('&') {
            let tail = &html[1..];
            let end = tail.bytes().take(20).position(|byte| byte == b';');
            if let Some((code, end)) = end.and_then(|end| entity(&tail[..end]).map(|code| (code, end))) {
                text.push(code);
                html = &tail[end + 1..];
                continue;
            }
        }
        let Some(ch) = html.chars().next() else { break };
        if hidden.is_empty() { text.push(ch); }
        html = &html[ch.len_utf8()..];
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_html_text_preserves_inline_text_decodes_entities_and_skips_source_metadata() {
        let bytes = b"Version:1.0\r\nSourceURL:https://example.test/hidden\r\n<html><body>ignore<!--StartFragment--><b title='a > b'>KZ</b>86&nbsp;125K&#x20;ZT50 0410 0100<style>hide</style><br>&#49;2<!--EndFragment-->ignore</body></html>\0padding";
        assert_eq!(text(bytes), "KZ86 125K ZT50 0410 0100\n12");
    }

    #[test]
    fn byte_offsets_cover_only_the_selection() {
        let header = "Version:1.0\r\nStartFragment:0000000000\r\nEndFragment:0000000000\r\n";
        let prefix = "<p>До</p>";
        let selection = "<span>ИИН&#58; 900515300018</span>";
        let start = header.len() + prefix.len();
        let end = start + selection.len();
        let html = format!("Version:1.0\r\nStartFragment:{start:010}\r\nEndFragment:{end:010}\r\n{prefix}{selection}<p>После</p>");
        assert_eq!(text(html.as_bytes()), "ИИН: 900515300018");
    }
}
