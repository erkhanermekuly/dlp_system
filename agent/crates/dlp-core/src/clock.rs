//! Time as the server reads it: ISO 8601 in UTC.

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// «2026-11-17T09:30:00.1234567+00:00»: the form the C# agent wrote, so stored and sent times stay alike.
pub fn iso(moment: OffsetDateTime) -> String {
    let utc = moment.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:07}+00:00",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second(),
        utc.nanosecond() / 100
    )
}

pub fn now_iso() -> String {
    iso(now())
}

/// «20261123T101500Z»: a moment in UTC as a part of a file name.
pub fn file_stamp(moment: OffsetDateTime) -> String {
    let utc = moment.to_offset(time::UtcOffset::UTC);
    format!("{:04}{:02}{:02}T{:02}{:02}{:02}Z", utc.year(), u8::from(utc.month()), utc.day(), utc.hour(), utc.minute(), utc.second())
}

/// Reads a time of the server or of the C# agent («…Z», «…+00:00», with or without fractions).
pub fn parse(text: &str) -> Option<OffsetDateTime> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    OffsetDateTime::parse(text, &Rfc3339).ok()
}

/// Milliseconds that only grow, for intervals (not a date).
pub fn ticks() -> u64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_written_time_is_read_back() {
        let moment = OffsetDateTime::from_unix_timestamp(1_794_906_000).unwrap() + time::Duration::microseconds(123_456);
        let text = iso(moment);
        assert_eq!(text, "2026-11-17T09:00:00.1234560+00:00");
        assert_eq!(parse(&text), Some(moment));
        assert_eq!(file_stamp(moment), "20261117T090000Z");
        assert_eq!(parse("2026-11-17T09:00:00Z").map(|t| t.unix_timestamp()), Some(1_794_906_000));
        assert_eq!(parse(""), None);
        assert_eq!(parse("yesterday"), None);
    }
}
