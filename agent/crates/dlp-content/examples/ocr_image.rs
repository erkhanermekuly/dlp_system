//! What the mode «--ocr-image» of the agent does, as a program of its own: a picture on the standard input, the
//! text the OCR of Windows reads on it, in UTF-8, on the standard output.
//!
//! The content module runs the program named by `DLP_OCR_EXTRA` as «<program> --ocr-image» for every picture it
//! meets. In the agent that program is `dlp-agent.exe` itself, whose main function hands the mode to
//! `dlp_content::ocr::serve_stdin()`; the tests of `dlp-content` name this program instead.
//!
//!     ocr_image --ocr-image < photo.jpg

fn main() {
    if std::env::args().nth(1).as_deref() != Some("--ocr-image") {
        eprintln!("usage: ocr_image --ocr-image < picture");
        std::process::exit(2);
    }
    std::process::exit(dlp_content::ocr::serve_stdin());
}
