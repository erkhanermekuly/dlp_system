//! Text on pictures read by the OCR built into Windows: photos and scans of documents (an identity card, a
//! passport, a statement). Nothing is sent anywhere: the text is read on this computer.
//!
//! The content module reads pictures with two readers (`server/internal/inspect/ocr.go`): Tesseract, delivered
//! with the agent, knows the Kazakh letters; the OCR of Windows is surer of Russian print and of digits. The
//! second one lives here, because it is a part of Windows and not a program: the content module runs the agent
//! itself as «dlp-agent --ocr-image», the picture on its input, the text on its output ([`serve_stdin`]).
//!
//! Windows reads Russian (Cyrillic and Latin letters, digits), otherwise the languages of the user profile or
//! English. It has no Kazakh: the letters ә, ғ, қ, ң, ө, ұ, ү, һ, і are read as near Russian ones.

use std::io::{self, Read, Write};

use dlp_core::content::MAX_DOCUMENT_BYTES;

/// Digits split by single spaces («9005 1530 0018») are joined, so that an IIN or a document number printed in
/// one piece is found as it would be in text: OCR sometimes splits a long number into groups.
pub fn normalize(text: &str) -> String {
    let bytes = text.as_bytes();
    let between_digits = |at: usize| at > 0 && bytes[at - 1].is_ascii_digit() && bytes.get(at + 1).is_some_and(u8::is_ascii_digit);
    // A space and a digit are one byte each, so the bytes around a space tell whether it stands between digits.
    text.char_indices().filter(|(at, c)| !(*c == ' ' && between_digits(*at))).map(|(_, c)| c).collect()
}

#[cfg(windows)]
mod imp {
    use std::sync::OnceLock;

    use windows::core::{Result, HSTRING};
    use windows::Globalization::Language;
    use windows::Graphics::Imaging::{BitmapAlphaMode, BitmapDecoder, BitmapInterpolationMode, BitmapPixelFormat, BitmapTransform, ColorManagementMode, ExifOrientationMode};
    use windows::Media::Ocr::OcrEngine;
    use windows::Storage::Streams::{DataWriter, InMemoryRandomAccessStream};

    /// A picture larger than this on its long side is reduced first: enough for printed text, lighter to read.
    const LONGEST_SIDE: u32 = 4000;

    /// The reader, made once: Russian when Windows has it, else the languages of the user profile, else English.
    static ENGINE: OnceLock<Option<OcrEngine>> = OnceLock::new();

    fn create() -> Result<OcrEngine> {
        for tag in ["ru", "ru-RU"] {
            let language = Language::CreateLanguage(&HSTRING::from(tag))?;
            if OcrEngine::IsLanguageSupported(&language)? {
                return OcrEngine::TryCreateFromLanguage(&language);
            }
        }
        OcrEngine::TryCreateFromUserProfileLanguages().or_else(|_| OcrEngine::TryCreateFromLanguage(&Language::CreateLanguage(&HSTRING::from("en-US"))?))
    }

    pub fn engine() -> Option<&'static OcrEngine> {
        ENGINE.get_or_init(|| create().ok()).as_ref()
    }

    pub fn read(engine: &OcrEngine, picture: &[u8]) -> Result<String> {
        let stream = InMemoryRandomAccessStream::new()?;
        let writer = DataWriter::CreateDataWriter(&stream)?;
        writer.WriteBytes(picture)?;
        writer.StoreAsync()?.get()?;
        writer.FlushAsync()?.get()?;
        writer.DetachStream()?;
        stream.Seek(0)?;
        let decoder = BitmapDecoder::CreateAsync(&stream)?.get()?;
        let (width, height) = (decoder.OrientedPixelWidth()?, decoder.OrientedPixelHeight()?);
        if width == 0 || height == 0 {
            return Ok(String::new());
        }
        let longest = f64::from(LONGEST_SIDE.min(OcrEngine::MaxImageDimension()?));
        let scale = (longest / f64::from(width.max(height))).min(1.0);
        let scaled = |side: u32| ((f64::from(side) * scale).round_ties_even() as u32).max(1);
        let transform = BitmapTransform::new()?;
        transform.SetScaledWidth(scaled(decoder.PixelWidth()?))?;
        transform.SetScaledHeight(scaled(decoder.PixelHeight()?))?;
        transform.SetInterpolationMode(BitmapInterpolationMode::Fant)?;
        let bitmap = decoder
            .GetSoftwareBitmapTransformedAsync(
                BitmapPixelFormat::Bgra8,
                BitmapAlphaMode::Premultiplied,
                &transform,
                ExifOrientationMode::RespectExifOrientation,
                ColorManagementMode::DoNotColorManage,
            )?
            .get()?;
        let result = engine.RecognizeAsync(&bitmap)?.get()?;
        let mut lines = Vec::new();
        for line in result.Lines()? {
            lines.push(line.Text()?.to_string_lossy());
        }
        Ok(super::normalize(&lines.join("\n")))
    }

    pub fn language(engine: &OcrEngine) -> Result<String> {
        Ok(engine.RecognizerLanguage()?.LanguageTag()?.to_string_lossy())
    }
}

/// Whether the OCR of Windows can read text on this computer: Windows has a language for it.
#[cfg(windows)]
pub fn windows_available() -> bool {
    imp::engine().is_some()
}

/// The language the OCR of Windows reads in («ru», «en-US»…); empty when it cannot read.
#[cfg(windows)]
pub fn windows_language() -> String {
    imp::engine().and_then(|engine| imp::language(engine).ok()).unwrap_or_default()
}

/// The text of one picture, line by line — "" for a picture without text. `None` when the picture was not read: it
/// cannot be decoded (not a picture after all, a format without a decoder here, a damaged file) or Windows cannot
/// read text. The two are told apart because a picture nobody could read was not looked at, and a file with one is
/// not passed as inspected.
#[cfg(windows)]
pub fn read_with_windows(picture: &[u8]) -> Option<String> {
    if picture.is_empty() {
        return None;
    }
    imp::engine().and_then(|engine| imp::read(engine, picture).ok())
}

// Stage 2 (Linux, macOS) has no reader built into the system: Tesseract alone reads there.
#[cfg(not(windows))]
pub fn windows_available() -> bool {
    false
}

#[cfg(not(windows))]
pub fn windows_language() -> String {
    String::new()
}

#[cfg(not(windows))]
pub fn read_with_windows(_picture: &[u8]) -> Option<String> {
    None
}

/// The exit code of «--ocr-image» for a picture that was not read (see [`read_with_windows`]).
pub const EXIT_NOT_READ: i32 = 3;

/// The mode «--ocr-image» of the agent, run by the content module: a picture on the standard input, its text in
/// UTF-8 on the standard output. The exit code is 0 when the picture was read and the answer written — an empty
/// answer for a picture without text; [`EXIT_NOT_READ`] when the picture could not be read; 1 when the answer
/// could not be written.
pub fn serve_stdin() -> i32 {
    let mut picture = Vec::new();
    // The content module never hands over more than the largest document it reads itself.
    let read = io::stdin().lock().take(MAX_DOCUMENT_BYTES + 1).read_to_end(&mut picture);
    let text = match read {
        Ok(_) if picture.len() as u64 <= MAX_DOCUMENT_BYTES => read_with_windows(&picture),
        _ => None,
    };
    let Some(text) = text else { return EXIT_NOT_READ };
    let mut output = io::stdout().lock();
    match output.write_all(text.as_bytes()).and_then(|()| output.flush()) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digits_split_by_single_spaces_are_joined() {
        assert_eq!(normalize("ИИН 9005 1530 0018"), "ИИН 900515300018");
        assert_eq!(normalize("1 2 3"), "123");
        assert_eq!(normalize("№ 012345678\nЖСН 9005 1530 0018\n2024 год"), "№ 012345678\nЖСН 900515300018\n2024 год");
        // Two spaces, a line end or a letter keep numbers apart.
        assert_eq!(normalize("12  34 a 56\n78 б 9"), "12  34 a 56\n78 б 9");
        assert_eq!(normalize(" 1 "), " 1 ");
        assert_eq!(normalize(""), "");
    }

    #[cfg(windows)]
    #[test]
    fn windows_reads_the_numbers_on_a_picture_of_an_identity_card() {
        if !windows_available() {
            println!("skipped: Windows has no OCR language on this computer");
            return;
        }
        assert!(!windows_language().is_empty());
        let sample = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../server/internal/inspect/testdata/kazakh-id.jpg");
        let text = read_with_windows(&std::fs::read(sample).unwrap()).expect("the sample is read");
        println!("read by Windows ({}): {text:?}", windows_language());
        // Made-up numbers of the sample; Windows has no Kazakh, so only what does not depend on its letters is asked.
        assert!(text.contains("900515300018"), "{text:?}");
        assert!(text.contains("012345678"), "{text:?}");
        // The reader can be asked from any thread, any number of times.
        // What is no picture is not read — which is not the same as a picture without text.
        let again = std::thread::spawn(|| read_with_windows(b"\xff\xd8\xff not a picture after all")).join().unwrap();
        assert_eq!(again, None);
        assert_eq!(read_with_windows(b""), None);
        assert_eq!(read_with_windows(b"plain text"), None);
    }
}
