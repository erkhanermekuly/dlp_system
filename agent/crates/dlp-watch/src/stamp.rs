//! Moments as the files of the agent carry them: in the text of a file («2026-11-17T09:30:00.1234567+00:00», the
//! round-trip form of .NET that the C# agent wrote) and in the name of a spool entry (the ticks of .NET, 100 ns
//! since the year 1, nineteen digits), so that what the C# agent left on an upgraded computer is read and sent.

use serde::{Deserialize, Deserializer, Serializer};
use time::OffsetDateTime;

use dlp_core::clock;

/// The ticks of .NET at the Unix epoch.
const UNIX_EPOCH_TICKS: i64 = 621_355_968_000_000_000;
/// A Windows FILETIME (100 ns since 1601) at the Unix epoch.
const UNIX_EPOCH_FILETIME: i64 = 116_444_736_000_000_000;

/// The ticks of .NET of a moment: the first nineteen characters of the name of a spool entry.
pub fn ticks(moment: OffsetDateTime) -> i64 {
    (moment.unix_timestamp_nanos() / 100) as i64 + UNIX_EPOCH_TICKS
}

pub fn from_ticks(ticks: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos((ticks as i128 - UNIX_EPOCH_TICKS as i128) * 100).ok()
}

/// The moment of a FILETIME (the logon time Terminal Services report).
pub fn from_filetime(filetime: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos((filetime as i128 - UNIX_EPOCH_FILETIME as i128) * 100).ok()
}

/// Reads a moment of the server or of the C# agent. Beyond ISO 8601 with a zone it takes a moment without one,
/// which is read as UTC: an order must never fail to end because of how its term was written.
pub fn parse(text: &str) -> Option<OffsetDateTime> {
    let text = text.trim();
    clock::parse(text).or_else(|| {
        let time = text.get(11..)?;
        let zoned = time.ends_with(['Z', 'z']) || time.contains(['+', '-']);
        if zoned {
            None
        } else {
            clock::parse(&format!("{text}Z"))
        }
    })
}

/// A moment as a text field of a file.
pub mod text {
    use super::*;

    pub fn serialize<S: Serializer>(moment: &OffsetDateTime, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&clock::iso(*moment))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<OffsetDateTime, D::Error> {
        let text = String::deserialize(deserializer)?;
        parse(&text).ok_or_else(|| serde::de::Error::custom("not a moment"))
    }
}

/// A moment that may not have come yet. The C# agent wrote «never» as the first moment of its calendar
/// (0001-01-01), and so it stays in the file.
pub mod optional {
    use super::*;

    const NEVER: &str = "0001-01-01T00:00:00+00:00";

    pub fn serialize<S: Serializer>(moment: &Option<OffsetDateTime>, serializer: S) -> Result<S::Ok, S::Error> {
        match moment {
            Some(moment) => serializer.serialize_str(&clock::iso(*moment)),
            None => serializer.serialize_str(NEVER),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<OffsetDateTime>, D::Error> {
        let text = String::deserialize(deserializer)?;
        Ok(parse(&text).filter(|moment| moment.year() > 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticks_are_those_of_the_names_the_csharp_agent_gave_its_spool_entries() {
        // new DateTimeOffset(2026, 11, 11, 9, 0, 0, TimeSpan.Zero).UtcTicks
        let moment = clock::parse("2026-11-11T09:00:00+00:00").unwrap();
        assert_eq!(ticks(moment), 639_299_844_000_000_000);
        assert_eq!(from_ticks(639_299_844_000_000_000), Some(moment));
        assert_eq!(format!("{:019}", ticks(moment)).len(), 19);
        // new DateTimeOffset(DateTime.FromFileTimeUtc(134073252000000000)).ToString("O")
        assert_eq!(from_filetime(134_073_252_000_000_000).map(clock::iso).as_deref(), Some("2025-11-11T09:00:00.0000000+00:00"));
    }

    #[test]
    fn a_moment_is_read_however_the_server_or_the_old_agent_wrote_it() {
        let expected = clock::parse("2026-12-01T09:00:00Z");
        assert!(expected.is_some());
        for written in ["2026-12-01T09:00:00.000000+00:00", "2026-12-01T09:00:00+00:00", "2026-12-01 09:00:00Z", "2026-12-01T09:00:00", "2026-12-01T15:00:00+06:00"] {
            assert_eq!(parse(written), expected, "{written}");
        }
        for written in ["", "next month", "2026-12-01", "2026-12-01T09:00:00+", "2026-13-01T09:00:00Z"] {
            assert_eq!(parse(written), None, "{written}");
        }
    }
}
