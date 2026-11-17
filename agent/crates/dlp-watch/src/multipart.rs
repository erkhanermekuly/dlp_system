//! `multipart/form-data` in the plain form browsers send: a bare boundary, quoted field names, no content type on
//! text fields. Form parsers on servers differ in how much beyond that they accept.

/// A form being put together; [`Form::finish`] gives the content type and the body for `Client::post_bytes`.
pub(crate) struct Form {
    boundary: String,
    body: Vec<u8>,
}

impl Form {
    /// `kind` tells the forms of the agent apart in a capture of the traffic («dlp-frame-…», «dlp-live-…»).
    pub fn new(kind: &str) -> Form {
        Form { boundary: format!("dlp-{kind}-{}", uuid::Uuid::new_v4().simple()), body: Vec::new() }
    }

    fn part(&mut self, headers: &str, content: &[u8]) {
        self.body.extend_from_slice(format!("--{}\r\n{headers}\r\n\r\n", self.boundary).as_bytes());
        self.body.extend_from_slice(content);
        self.body.extend_from_slice(b"\r\n");
    }

    pub fn field(&mut self, name: &str, value: &str) {
        self.part(&format!("Content-Disposition: form-data; name=\"{name}\""), value.as_bytes());
    }

    pub fn file(&mut self, name: &str, filename: &str, content_type: &str, content: &[u8]) {
        self.part(&format!("Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\nContent-Type: {content_type}"), content);
    }

    pub fn finish(mut self) -> (String, Vec<u8>) {
        self.body.extend_from_slice(format!("--{}--\r\n", self.boundary).as_bytes());
        (format!("multipart/form-data; boundary={}", self.boundary), self.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_form_is_written_the_way_browsers_write_it() {
        let mut form = Form::new("frame");
        form.field("trigger", "window");
        form.file("frame", "frame.jpg", "image/jpeg", &[0xFF, 0xD8, 0xFF]);
        let (content_type, body) = form.finish();
        let boundary = content_type.strip_prefix("multipart/form-data; boundary=").unwrap();
        assert!(boundary.starts_with("dlp-frame-") && boundary.len() == "dlp-frame-".len() + 32 && !boundary.contains('"'));
        let mut expected = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"trigger\"\r\n\r\nwindow\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"frame\"; filename=\"frame.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n"
        )
        .into_bytes();
        expected.extend_from_slice(&[0xFF, 0xD8, 0xFF]);
        expected.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        assert_eq!(body, expected);
    }
}
