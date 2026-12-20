//! UTC date/time helpers shared by the core, CLI, and feed adapters.
//!
//! The formatting helpers intentionally retain the two RFC3339 representations
//! used by the application: database timestamps use fixed milliseconds and
//! `Z`, while the older feed/query timestamps use automatic 0/3/6/9-digit
//! precision and an explicit numeric offset.

use time::{
    format_description::{well_known::Rfc3339, FormatItem},
    macros::format_description,
    Date, OffsetDateTime, Time, UtcOffset,
};

const DATE_FORMAT: &[FormatItem<'static>] = format_description!("[year]-[month]-[day]");
const DATETIME_SECONDS_Z: &[FormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");
const DATETIME_MILLIS_Z: &[FormatItem<'static>] = format_description!(
    "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
);
const DATETIME_COMPACT: &[FormatItem<'static>] =
    format_description!("[year][month][day]-[hour][minute][second]");
const RFC3339_SECONDS_OFFSET: &[FormatItem<'static>] = format_description!(
    "[year]-[month]-[day]T[hour]:[minute]:[second][offset_hour sign:mandatory]:[offset_minute]"
);
const RFC3339_MILLIS_OFFSET: &[FormatItem<'static>] = format_description!(
    "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3][offset_hour sign:mandatory]:[offset_minute]"
);
const RFC3339_MICROS_OFFSET: &[FormatItem<'static>] = format_description!(
    "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:6][offset_hour sign:mandatory]:[offset_minute]"
);
const RFC3339_NANOS_OFFSET: &[FormatItem<'static>] = format_description!(
    "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9][offset_hour sign:mandatory]:[offset_minute]"
);

/// Current UTC time.
pub fn now_utc() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// Parse an RFC3339 timestamp without changing its offset.
pub fn parse_rfc3339(value: &str) -> Result<OffsetDateTime, time::error::Parse> {
    OffsetDateTime::parse(value, &Rfc3339)
}

/// Parse a database timestamp, treating a timestamp without an offset as UTC.
pub fn parse_datetime(value: &str) -> Option<OffsetDateTime> {
    parse_rfc3339(value)
        .or_else(|_| OffsetDateTime::parse(&format!("{value}Z"), &Rfc3339))
        .ok()
        .map(|dt| dt.to_offset(UtcOffset::UTC))
}

/// Parse an ISO calendar date (`YYYY-MM-DD`).
pub fn parse_date(value: &str) -> Result<Date, time::error::Parse> {
    Date::parse(value, DATE_FORMAT)
}

/// Convert a calendar date to UTC midnight.
pub fn date_at_utc_midnight(date: Date) -> OffsetDateTime {
    date.with_time(Time::MIDNIGHT).assume_utc()
}

/// Format a date as `YYYY-MM-DD`.
pub fn format_date(date: Date) -> String {
    date.format(DATE_FORMAT).expect("the date format is valid")
}

/// Format a UTC timestamp with whole seconds and a `Z` suffix.
pub fn format_datetime_seconds_utc(dt: OffsetDateTime) -> String {
    dt.to_offset(UtcOffset::UTC)
        .format(DATETIME_SECONDS_Z)
        .expect("the UTC datetime format is valid")
}

/// Format a UTC timestamp with fixed milliseconds and a `Z` suffix.
pub fn format_rfc3339_millis_utc(dt: OffsetDateTime) -> String {
    dt.to_offset(UtcOffset::UTC)
        .format(DATETIME_MILLIS_Z)
        .expect("the RFC3339 millisecond format is valid")
}

/// Format a timestamp for report filenames (`YYYYMMDD-HHMMSS`).
pub fn format_compact_utc(dt: OffsetDateTime) -> String {
    dt.to_offset(UtcOffset::UTC)
        .format(DATETIME_COMPACT)
        .expect("the compact datetime format is valid")
}

/// Format RFC3339 with automatic 0/3/6/9-digit precision and a numeric offset.
///
/// This matches the default representation used by the previous timestamps:
/// UTC values end in `+00:00`, not `Z`.
pub fn format_rfc3339(dt: OffsetDateTime) -> String {
    let nanos = dt.nanosecond();
    let format = if nanos == 0 {
        RFC3339_SECONDS_OFFSET
    } else if nanos % 1_000_000 == 0 {
        RFC3339_MILLIS_OFFSET
    } else if nanos % 1_000 == 0 {
        RFC3339_MICROS_OFFSET
    } else {
        RFC3339_NANOS_OFFSET
    };
    dt.format(format).expect("the RFC3339 format is valid")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_timestamp_formats_keep_their_precision() {
        let dt = parse_rfc3339("2026-01-02T03:04:05.006007008Z").unwrap();
        assert_eq!(format_datetime_seconds_utc(dt), "2026-01-02T03:04:05Z");
        assert_eq!(format_rfc3339_millis_utc(dt), "2026-01-02T03:04:05.006Z");
        assert_eq!(format_rfc3339(dt), "2026-01-02T03:04:05.006007008+00:00");

        let whole = parse_rfc3339("2026-01-02T03:04:05Z").unwrap();
        assert_eq!(format_rfc3339(whole), "2026-01-02T03:04:05+00:00");
        let millis = parse_rfc3339("2026-01-02T03:04:05.006Z").unwrap();
        assert_eq!(format_rfc3339(millis), "2026-01-02T03:04:05.006+00:00");
        let micros = parse_rfc3339("2026-01-02T03:04:05.006007Z").unwrap();
        assert_eq!(format_rfc3339(micros), "2026-01-02T03:04:05.006007+00:00");
        let offset = parse_rfc3339("2026-01-02T03:04:05.006007008+05:30").unwrap();
        assert_eq!(format_rfc3339(offset), "2026-01-02T03:04:05.006007008+05:30");
    }

    #[test]
    fn database_timestamps_without_offset_are_interpreted_as_utc() {
        let dt = parse_datetime("2026-01-02T03:04:05.006").unwrap();
        assert_eq!(format_rfc3339_millis_utc(dt), "2026-01-02T03:04:05.006Z");
        assert!(parse_datetime("not-a-timestamp").is_none());
    }
}
