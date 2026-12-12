//! Small timestamp compatibility layer backed by maintained Jiff primitives.
//!
//! Persisted timestamps retain the existing RFC 3339 representation. This is
//! intentionally limited to the formats used by webGEMcli, not a general date API.
use std::ops::{Add, Sub};
use std::str::FromStr;

/// Namespace for `Utc::now()`.
pub struct Utc;

pub struct Local;

/// A UTC instant.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DateTime(jiff::Timestamp);

#[derive(Clone, Copy, Debug)]
pub struct TimeDelta(jiff::SignedDuration);

impl Utc {
    pub fn now() -> DateTime {
        DateTime(jiff::Timestamp::now())
    }
}

impl Local {
    pub fn now() -> LocalDateTime {
        LocalDateTime(jiff::ZonedDateTime::now())
    }
}

pub struct LocalDateTime(jiff::ZonedDateTime);

impl LocalDateTime {
    pub fn format(&self, pattern: &str) -> String {
        // Chrono's bare %3f is milliseconds without a decimal point.
        self.0.strftime(pattern).to_string()
    }
}

impl DateTime {
    /// RFC 3339 with the original precision and a `+00:00` offset.
    pub fn to_rfc3339(&self) -> String {
        self.0
            .display_with_offset(jiff::tz::Offset::UTC)
            .to_string()
    }

    /// RFC 3339 with millisecond precision and a `Z` suffix.
    pub fn to_rfc3339_millis(&self) -> String {
        let mut value = String::new();
        jiff::fmt::temporal::DateTimePrinter::new()
            .precision(Some(3))
            .print_timestamp(&self.0, &mut value)
            .expect("writing a timestamp to String cannot fail");
        value
    }

    pub fn format(&self, pattern: &str) -> String {
        self.0.strftime(pattern).to_string()
    }
}

impl FromStr for DateTime {
    type Err = jiff::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value.parse().map(Self)
    }
}

impl TimeDelta {
    pub fn seconds(seconds: i64) -> Self {
        Self(jiff::SignedDuration::from_secs(seconds))
    }

    pub fn num_milliseconds(self) -> i64 {
        self.0.as_millis().clamp(i64::MIN as i128, i64::MAX as i128) as i64
    }

    pub fn to_std(self) -> Result<std::time::Duration, jiff::Error> {
        self.0.try_into()
    }
}

impl Add<TimeDelta> for DateTime {
    type Output = Self;

    fn add(self, rhs: TimeDelta) -> Self {
        Self(self.0 + rhs.0)
    }
}

impl Sub<TimeDelta> for DateTime {
    type Output = Self;

    fn sub(self, rhs: TimeDelta) -> Self {
        Self(self.0 - rhs.0)
    }
}

impl Sub for DateTime {
    type Output = TimeDelta;

    fn sub(self, rhs: Self) -> TimeDelta {
        TimeDelta(self.0.duration_since(rhs.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn historical_timestamps_keep_precision_and_offsets() {
        for value in [
            "2026-12-12T08:09:10+00:00",
            "2026-12-12T08:09:10.123+00:00",
            "2026-12-12T08:09:10.123456789+00:00",
        ] {
            assert_eq!(value.parse::<DateTime>().unwrap().to_rfc3339(), value);
        }
        let value: DateTime = "2026-12-12T16:09:10.123456789+08:00".parse().unwrap();
        assert_eq!(value.to_rfc3339_millis(), "2026-12-12T08:09:10.123Z");
        assert_eq!(value.format("%Y%m%d_%H%M%S"), "20261212_080910");
        assert_eq!(
            (value + TimeDelta::seconds(2) - value).num_milliseconds(),
            2000
        );
        assert!((value - (value + TimeDelta::seconds(1))).to_std().is_err());
    }

    #[test]
    fn snapshot_ids_keep_existing_local_format() {
        let local = LocalDateTime(
            "2026-12-12T16:09:10.123+08:00[Asia/Shanghai]"
                .parse()
                .unwrap(),
        );
        assert_eq!(local.format("%Y%m%d_%H%M%S_%3f"), "20261212_160910_123");
    }
}
