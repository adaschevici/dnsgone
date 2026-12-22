//! A minimal calendar date (proleptic Gregorian, no time zone).
//!
//! The crate only needs to parse `YYYY-MM-DD`, compare dates and count the
//! days between two of them, so it carries this small type instead of a
//! date-time dependency. The core never reads the clock: callers pass "today".

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A calendar date between 0001-01-01 and 9999-12-31.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    // Field order gives the derived `Ord` chronological meaning.
    year: u16,
    month: u8,
    day: u8,
}

/// Why a date could not be parsed or built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DateError {
    /// The text is not exactly `YYYY-MM-DD` in ASCII digits.
    #[error("date must look like YYYY-MM-DD")]
    Format,
    /// The fields do not name a real day.
    #[error("date is out of range")]
    Range,
}

const SECONDS_PER_DAY: u64 = 86_400;

fn is_leap(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

impl Date {
    /// Builds a date, rejecting days that do not exist.
    pub fn new(year: u16, month: u8, day: u8) -> Result<Self, DateError> {
        if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
            return Err(DateError::Range);
        }
        if day == 0 || day > days_in_month(year, month) {
            return Err(DateError::Range);
        }
        Ok(Self { year, month, day })
    }

    /// The UTC date for a Unix timestamp in seconds.
    ///
    /// Returns an error for timestamps after the year 9999.
    pub fn from_unix_seconds(seconds: u64) -> Result<Self, DateError> {
        let days = i64::try_from(seconds / SECONDS_PER_DAY).map_err(|_| DateError::Range)?;
        Self::from_days_since_epoch(days)
    }

    /// Days since 1970-01-01; negative before it.
    ///
    /// Algorithm: Howard Hinnant, "chrono-Compatible Low-Level Date
    /// Algorithms" (`days_from_civil`). All intermediate values fit in `i64`
    /// for the supported year range.
    pub fn days_since_epoch(self) -> i64 {
        let m = i64::from(self.month);
        let d = i64::from(self.day);
        let y = i64::from(self.year) - i64::from(m <= 2);
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400);
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    /// Inverse of [`Date::days_since_epoch`] (`civil_from_days`).
    pub fn from_days_since_epoch(days: i64) -> Result<Self, DateError> {
        // 0001-01-01 ..= 9999-12-31
        if !(-719_162..=2_932_896).contains(&days) {
            return Err(DateError::Range);
        }
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        Self::new(
            u16::try_from(year).map_err(|_| DateError::Range)?,
            u8::try_from(month).map_err(|_| DateError::Range)?,
            u8::try_from(day).map_err(|_| DateError::Range)?,
        )
    }

    /// Whole days from `self` to `later`; negative if `later` is earlier.
    pub fn days_until(self, later: Date) -> i64 {
        later.days_since_epoch() - self.days_since_epoch()
    }
}

impl FromStr for Date {
    type Err = DateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let b = s.as_bytes();
        let &[y0, y1, y2, y3, b'-', m0, m1, b'-', d0, d1] = b else {
            return Err(DateError::Format);
        };
        let digit = |c: u8| -> Result<u16, DateError> {
            if c.is_ascii_digit() {
                Ok(u16::from(c - b'0'))
            } else {
                Err(DateError::Format)
            }
        };
        let year = digit(y0)? * 1000 + digit(y1)? * 100 + digit(y2)? * 10 + digit(y3)?;
        let month = digit(m0)? * 10 + digit(m1)?;
        let day = digit(d0)? * 10 + digit(d1)?;
        // Both values are at most 99, so the conversions cannot fail.
        Self::new(
            year,
            u8::try_from(month).map_err(|_| DateError::Range)?,
            u8::try_from(day).map_err(|_| DateError::Range)?,
        )
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl Serialize for Date {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Date {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn d(s: &str) -> Date {
        s.parse().unwrap()
    }

    #[test]
    fn parses_and_prints() {
        assert_eq!(d("2027-01-02").to_string(), "2027-01-02");
        assert_eq!(d("0001-01-01").to_string(), "0001-01-01");
    }

    #[test]
    fn rejects_bad_text() {
        for s in [
            "",
            "2027-1-2",
            "2027/01/02",
            "2027-01-02 ",
            "２０２７-01-02",
            "+027-01-02",
            "2027-01-0x",
            "20270102",
        ] {
            assert_eq!(s.parse::<Date>(), Err(DateError::Format), "{s:?}");
        }
    }

    #[test]
    fn rejects_days_that_do_not_exist() {
        for s in [
            "2027-00-10",
            "2027-13-01",
            "2027-04-31",
            "2027-02-29",
            "2100-02-29",
            "0000-01-01",
            "2027-01-00",
        ] {
            assert_eq!(s.parse::<Date>(), Err(DateError::Range), "{s:?}");
        }
        assert!("2028-02-29".parse::<Date>().is_ok());
        assert!("2000-02-29".parse::<Date>().is_ok());
    }

    #[test]
    fn epoch_and_known_days() {
        assert_eq!(d("1970-01-01").days_since_epoch(), 0);
        assert_eq!(d("1969-12-31").days_since_epoch(), -1);
        assert_eq!(d("2000-03-01").days_since_epoch(), 11_017);
        assert_eq!(d("2026-12-17").days_until(d("2027-01-02")), 16);
        assert_eq!(d("2027-01-02").days_until(d("2026-12-17")), -16);
    }

    #[test]
    fn unix_seconds() {
        assert_eq!(Date::from_unix_seconds(0), Ok(d("1970-01-01")));
        assert_eq!(Date::from_unix_seconds(86_399), Ok(d("1970-01-01")));
        assert_eq!(Date::from_unix_seconds(86_400), Ok(d("1970-01-02")));
        // 2026-12-17T14:38:12Z
        assert_eq!(Date::from_unix_seconds(1_797_518_292), Ok(d("2026-12-17")));
        assert_eq!(Date::from_unix_seconds(u64::MAX), Err(DateError::Range));
    }

    #[test]
    fn ordering_is_chronological() {
        assert!(d("2026-12-31") < d("2027-01-01"));
        assert!(d("2027-01-31") < d("2027-02-01"));
    }

    proptest! {
        #[test]
        fn parse_never_panics(s in ".{0,24}") {
            let _ = s.parse::<Date>();
        }

        #[test]
        fn days_round_trip(days in -719_162i64..=2_932_896) {
            let date = Date::from_days_since_epoch(days).unwrap();
            prop_assert_eq!(date.days_since_epoch(), days);
            prop_assert_eq!(date.to_string().parse::<Date>().unwrap(), date);
        }

        #[test]
        fn out_of_range_days_are_rejected(days in prop_oneof![i64::MIN..-719_162, 2_932_897..i64::MAX]) {
            prop_assert_eq!(Date::from_days_since_epoch(days), Err(DateError::Range));
        }
    }
}
