//! What lies on the clipboard, as far as it is judged: text, files, a picture. The other forms a program puts
//! there beside them (the same text as HTML or RTF) say the same thing again and are not read; those a person
//! would miss are kept when the content is taken off the clipboard, and put back with it.
//!
//! The clipboard keeps each form as a block of bytes; the forms read and written here are those of Windows:
//! text as UTF-16 closed by a zero, a list of files as `DROPFILES`, a picture as a device-independent bitmap.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;

/// The text of the clipboard (`CF_UNICODETEXT`).
pub const TEXT: u32 = 13;
/// The files copied in Explorer (`CF_HDROP`).
pub const FILES: u32 = 15;
/// A picture: a screenshot, a copied image (`CF_DIB`).
pub const PICTURE: u32 = 8;

/// The content of the clipboard that is judged, and that is put back when it was taken away.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Clip {
    /// "" when there is no text. A text longer than is read is its beginning, and `cut` says so.
    pub text: String,
    /// The text on the clipboard goes on beyond `text`: it is judged by its beginning, as a long letter is, and
    /// it is never taken for an empty clipboard. Put back whole, from `forms`.
    pub cut: bool,
    pub files: Vec<PathBuf>,
    /// A device-independent bitmap as the clipboard holds it; empty when there is no picture.
    pub image: Vec<u8>,
    /// Forms of the content that are not judged but would be missed if they were lost: the formatting of a text
    /// (RTF, HTML), whether files were cut or copied (Explorer moves cut files), the whole of a text longer than
    /// is read. By the number of the form; taken when the content is taken off the clipboard, put back with it.
    pub forms: Vec<(u32, Vec<u8>)>,
}

impl Clip {
    pub fn is_empty(&self) -> bool {
        self.text.trim().is_empty() && !self.cut && self.files.is_empty() && self.image.is_empty()
    }

    /// What is judged of the picture: a picture beside a text or beside files is a rendering of them (a range of
    /// cells copied in a spreadsheet), so it is read only when it stands alone.
    pub fn picture(&self) -> Option<&[u8]> {
        (self.text.trim().is_empty() && !self.cut && self.files.is_empty() && !self.image.is_empty()).then_some(self.image.as_slice())
    }

    /// Files and pictures are read by the content module, which takes time; a text is judged at once.
    pub fn slow(&self) -> bool {
        !self.files.is_empty() || self.picture().is_some()
    }

    /// Tells one content from another without keeping it: the text, the picture, and the files by their place,
    /// size and time of change (a file saved anew is another content).
    pub fn fingerprint(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.text.hash(&mut hasher);
        self.cut.hash(&mut hasher);
        self.image.hash(&mut hasher);
        for file in &self.files {
            file.hash(&mut hasher);
            if let Ok(about) = std::fs::metadata(file) {
                about.len().hash(&mut hasher);
                about.modified().ok().hash(&mut hasher);
            }
        }
        hasher.finish()
    }
}

/// The text of a block of `CF_UNICODETEXT`: up to its first zero.
pub fn parse_text(bytes: &[u8]) -> String {
    let (pairs, _) = bytes.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).take_while(|unit| *unit != 0).collect();
    String::from_utf16_lossy(&units)
}

/// Whether the beginning of a block of `CF_UNICODETEXT` holds the zero that closes the text: when it does, the text
/// is whole however large the block is.
pub fn text_closed(bytes: &[u8]) -> bool {
    bytes.as_chunks::<2>().0.contains(&[0, 0])
}

/// A text as a block of `CF_UNICODETEXT`.
pub fn text_block(text: &str) -> Vec<u8> {
    text.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect()
}

/// Standard formatting spaces from rich-text sources should behave like regular separators in classifiers.
pub fn normalize_copy(text: &str) -> String {
    text.chars().filter_map(|ch| match ch {
        '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}' => None,
        '\u{a0}' | '\u{2000}'..='\u{200a}' | '\u{202f}' => Some(' '),
        '\u{2010}'..='\u{2015}' | '\u{2212}' => Some('-'),
        _ => Some(ch),
    }).collect()
}

fn number(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The size of the head of `DROPFILES`: the offset of the names, a point, two flags.
const DROP_HEAD: usize = 20;

/// The files of a block of `CF_HDROP`: after the head come the names, each closed by a zero, the list by one
/// more. A block that is not what it claims to be names no files.
pub fn parse_files(bytes: &[u8]) -> Vec<PathBuf> {
    let (Some(offset), Some(wide)) = (number(bytes, 0), number(bytes, 16)) else { return Vec::new() };
    let Some(names) = bytes.get(offset as usize..) else { return Vec::new() };
    let mut files = Vec::new();
    if wide != 0 {
        let (pairs, _) = names.as_chunks::<2>();
        let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
        for name in units.split(|unit| *unit == 0) {
            if name.is_empty() {
                break;
            }
            files.push(PathBuf::from(String::from_utf16_lossy(name)));
        }
    } else {
        // Names in the code page of the system: programs of this century write the wide form.
        for name in names.split(|byte| *byte == 0) {
            if name.is_empty() {
                break;
            }
            files.push(PathBuf::from(String::from_utf8_lossy(name).into_owned()));
        }
    }
    files
}

/// A list of files as a block of `CF_HDROP`.
pub fn files_block(files: &[PathBuf]) -> Vec<u8> {
    let mut block = Vec::new();
    block.extend((DROP_HEAD as u32).to_le_bytes());
    block.extend([0u8; 12]); // the point of a drop and whether it lies outside the window: none
    block.extend(1u32.to_le_bytes()); // wide names
    for file in files {
        block.extend(file.to_string_lossy().encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes));
    }
    block.extend([0u8; 2]);
    block
}

/// The bitmap of the clipboard as a file the content module reads (BMP): the head of a file before it, which
/// says where the pixels begin — after the head of the bitmap, its colour masks and its palette. `None` when the
/// block is not a bitmap.
pub fn picture_file(bitmap: &[u8]) -> Option<Vec<u8>> {
    const FILE_HEAD: usize = 14;
    const BITFIELDS: u32 = 3;
    let head = number(bitmap, 0)? as usize;
    if head < 40 || head > bitmap.len() {
        return None;
    }
    let depth = u16::from_le_bytes(bitmap.get(14..16)?.try_into().ok()?) as u32;
    let compression = number(bitmap, 16)?;
    let used = number(bitmap, 32)? as usize;
    let colours = match (used, depth) {
        (0, 1..=8) => 1usize << depth,
        (used, _) => used.min(256),
    };
    // The plain head keeps the three masks of «bit fields» after itself; the longer heads keep them inside.
    let masks = if head == 40 && compression == BITFIELDS { 12 } else { 0 };
    let pixels = head + masks + colours * 4;
    if pixels > bitmap.len() {
        return None;
    }
    let mut file = Vec::with_capacity(FILE_HEAD + bitmap.len());
    file.extend(b"BM");
    file.extend(((FILE_HEAD + bitmap.len()) as u32).to_le_bytes());
    file.extend([0u8; 4]);
    file.extend(((FILE_HEAD + pixels) as u32).to_le_bytes());
    file.extend(bitmap);
    Some(file)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A bitmap of the plain kind: 24 bits a pixel, white.
    pub(crate) fn bitmap(width: u32, height: u32) -> Vec<u8> {
        let row = (width as usize * 3).div_ceil(4) * 4;
        let mut bitmap = Vec::new();
        bitmap.extend(40u32.to_le_bytes());
        bitmap.extend(width.to_le_bytes());
        bitmap.extend(height.to_le_bytes());
        bitmap.extend(1u16.to_le_bytes());
        bitmap.extend(24u16.to_le_bytes());
        bitmap.extend([0u8; 24]);
        bitmap.extend(vec![0xFFu8; row * height as usize]);
        bitmap
    }

    #[test]
    fn text_travels_as_utf16_closed_by_a_zero() {
        let block = text_block("ИИН 900515300018 😀");
        assert_eq!(&block[block.len() - 2..], [0, 0]);
        assert_eq!(parse_text(&block), "ИИН 900515300018 😀");
        // What follows the zero is not the text; a block cut in the middle of a unit loses that unit only.
        let mut longer = block.clone();
        longer.extend(text_block("хвост"));
        assert_eq!(parse_text(&longer), "ИИН 900515300018 😀");
        assert_eq!(parse_text(&block[..5]), "ИИ");
        assert_eq!(parse_text(&[]), "");
    }

    #[test]
    fn a_text_read_by_its_beginning_is_never_taken_for_an_empty_clipboard() {
        let block = text_block("ИИН 900515300018");
        assert!(text_closed(&block));
        // The beginning of a block whose text goes on: no zero in it.
        assert!(!text_closed(&block[..block.len() - 2]));
        assert!(!text_closed(&[]));
        // A text whose first megabytes are blanks still holds what follows them.
        let beginning = Clip { text: " ".repeat(10), cut: true, ..Clip::default() };
        assert!(!beginning.is_empty() && beginning.picture().is_none());
        assert_ne!(beginning.fingerprint(), Clip { text: " ".repeat(10), ..Clip::default() }.fingerprint());
        // The forms kept to be put back are not the content: they do not make it another one.
        let formatted = Clip { text: "а".into(), forms: vec![(49_000, b"{\\rtf1 a}".to_vec())], ..Clip::default() };
        assert_eq!(formatted.fingerprint(), Clip { text: "а".into(), ..Clip::default() }.fingerprint());
    }

    #[test]
    fn a_list_of_files_is_read_back_as_it_was_written() {
        let files = vec![PathBuf::from(r"C:\Users\student\Documents\ведомость.xlsx"), PathBuf::from(r"\\nas\общая\a b.pdf")];
        let block = files_block(&files);
        assert_eq!(parse_files(&block), files);
        assert_eq!(parse_files(&files_block(&[])), Vec::<PathBuf>::new());
        // A block that is not a list of files names none, whatever it holds.
        assert!(parse_files(&[]).is_empty());
        assert!(parse_files(&[1, 2, 3]).is_empty());
        let mut lying = block.clone();
        lying[..4].copy_from_slice(&10_000u32.to_le_bytes());
        assert!(parse_files(&lying).is_empty());
        // Names in the code page of the system.
        let mut narrow = Vec::new();
        narrow.extend(20u32.to_le_bytes());
        narrow.extend([0u8; 16]);
        narrow.extend(b"C:\\a.txt\0C:\\b.txt\0\0");
        assert_eq!(parse_files(&narrow), vec![PathBuf::from(r"C:\a.txt"), PathBuf::from(r"C:\b.txt")]);
    }

    #[test]
    fn a_bitmap_of_the_clipboard_becomes_a_picture_file() {
        let bitmap = bitmap(4, 2);
        let file = picture_file(&bitmap).unwrap();
        assert_eq!(&file[..2], b"BM");
        assert_eq!(u32::from_le_bytes(file[2..6].try_into().unwrap()) as usize, file.len());
        assert_eq!(u32::from_le_bytes(file[10..14].try_into().unwrap()), 14 + 40);
        assert_eq!(&file[14..], &bitmap[..]);
        // 16 bits with colour masks after the plain head; 8 bits with a full palette.
        let mut masked = bitmap.clone();
        masked[14..16].copy_from_slice(&16u16.to_le_bytes());
        masked[16..20].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(u32::from_le_bytes(picture_file(&masked).unwrap()[10..14].try_into().unwrap()), 14 + 40 + 12);
        let mut indexed = bitmap.clone();
        indexed[14..16].copy_from_slice(&8u16.to_le_bytes());
        indexed.extend(vec![0u8; 1024]);
        assert_eq!(u32::from_le_bytes(picture_file(&indexed).unwrap()[10..14].try_into().unwrap()), 14 + 40 + 1024);
        // Not a bitmap: too short, a head that is no head, pixels that would begin after the end.
        assert_eq!(picture_file(&[]), None);
        assert_eq!(picture_file(&[40, 0, 0, 0]), None);
        assert_eq!(picture_file(&bitmap[..39]), None);
        let mut short = bitmap[..40].to_vec();
        short[14..16].copy_from_slice(&8u16.to_le_bytes());
        assert_eq!(picture_file(&short), None);
    }

    #[test]
    fn a_picture_is_judged_only_when_it_stands_alone_and_one_content_is_told_from_another() {
        let picture = Clip { image: bitmap(2, 2), ..Clip::default() };
        assert!(picture.picture().is_some() && picture.slow() && !picture.is_empty());
        // A range of cells: the text and its rendering.
        let cells = Clip { text: "а\tб".into(), image: bitmap(2, 2), ..Clip::default() };
        assert!(cells.picture().is_none() && !cells.slow());
        let files = Clip { files: vec![PathBuf::from(r"C:\nowhere\a.txt")], ..Clip::default() };
        assert!(files.slow());
        assert!(Clip::default().is_empty() && Clip { text: " \r\n".into(), ..Clip::default() }.is_empty());

        assert_eq!(cells.fingerprint(), cells.clone().fingerprint());
        assert_ne!(cells.fingerprint(), Clip { text: "а\tв".into(), ..cells.clone() }.fingerprint());
        assert_ne!(picture.fingerprint(), Clip { image: bitmap(2, 3), ..Clip::default() }.fingerprint());
        // A file saved anew is another content.
        let folder = std::env::temp_dir().join(format!("dlp-clip-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("список.txt");
        std::fs::write(&file, "один").unwrap();
        let copied = Clip { files: vec![file.clone()], ..Clip::default() };
        let before = copied.fingerprint();
        assert_eq!(before, copied.fingerprint());
        std::fs::write(&file, "один и два").unwrap();
        assert_ne!(before, copied.fingerprint());
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
