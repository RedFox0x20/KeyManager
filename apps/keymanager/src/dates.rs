//! Dates as people write and read them.

use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{Span, Timestamp, ZonedDateTime};

/// Lifetime of a new OpenPGP key unless the user chooses another one. It can be
/// extended at any time, and ends the use of a key whose owner lost it.
pub const DEFAULT_LIFETIME: &str = "3y";

/// Reads a date in the future: `never`, `90d`, `4w`, `6m`, `3y` or
/// `2030-12-31`.
///
/// The result is in seconds since 1970. A key with a date is still valid on
/// that day.
pub fn parse_expiry(text: &str) -> Result<Option<u64>, String> {
    let help = || "use `never`, a lifetime such as 90d, 6m or 3y, or a date such as 2030-12-31";
    let text = text.trim().to_ascii_lowercase();
    if text == "never" {
        return Ok(None);
    }
    let day = if let Ok(date) = text.parse::<Date>() {
        date
    } else {
        let unit = text.chars().last().ok_or_else(help)?;
        let number = text.strip_suffix(unit).unwrap_or_default();
        let number: i64 = number.parse().map_err(|_| help())?;
        let span = match unit {
            'd' => Span::new().try_days(number),
            'w' => Span::new().try_weeks(number),
            'm' => Span::new().try_months(number),
            'y' => Span::new().try_years(number),
            _ => return Err(help().to_owned()),
        };
        span.and_then(|span| ZonedDateTime::now().date().checked_add(span))
            .map_err(|_| help())?
    };
    let end = day
        .tomorrow()
        .and_then(|day| day.to_zoned_datetime(TimeZone::system()))
        .map_err(|_| help())?;
    let now = Timestamp::now();
    if end.timestamp() <= now {
        return Err("the date is in the past".to_owned());
    }
    u64::try_from(end.timestamp().as_second())
        .map(Some)
        .map_err(|_| help().to_owned())
}

/// Shows a length of time, rounded up to minutes.
pub fn span(time: std::time::Duration) -> String {
    let minutes = time.as_secs().div_ceil(60);
    let count = |number: u64, unit: &str| {
        let plural = if number == 1 { "" } else { "s" };
        format!("{number} {unit}{plural}")
    };
    match (minutes / 60, minutes % 60) {
        (0, minutes) => count(minutes, "minute"),
        (hours, 0) => count(hours, "hour"),
        (hours, minutes) => format!("{} {}", count(hours, "hour"), count(minutes, "minute")),
    }
}

/// Shows a time in the user's time zone, in the format of `strftime`.
fn show(seconds: u64, format: &str) -> String {
    i64::try_from(seconds)
        .ok()
        .and_then(|seconds| Timestamp::from_second(seconds).ok())
        .map_or_else(
            || "unknown".to_owned(),
            |time| {
                let time = time.to_zoned_datetime(TimeZone::system());
                time.strftime(format).to_string()
            },
        )
}

/// Shows a time as a date in the user's time zone.
pub fn format(seconds: u64) -> String {
    show(seconds, "%Y-%m-%d")
}

/// Shows a time to the minute in the user's time zone.
pub fn format_time(seconds: u64) -> String {
    show(seconds, "%Y-%m-%d %H:%M")
}

/// Shows a time to the second, and names the user's time zone.
pub fn format_exact(seconds: u64) -> String {
    show(seconds, "%Y-%m-%d %H:%M:%S %Z")
}

/// Shows the last day on which something can be used.
pub fn format_expiry(seconds: Option<u64>) -> String {
    seconds.map_or_else(|| "never".to_owned(), |end| format(end.saturating_sub(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_date_is_shown_as_it_was_entered() {
        let expiry = parse_expiry("2090-02-28").unwrap();
        assert_eq!(format_expiry(expiry), "2090-02-28");
    }

    #[test]
    fn lifetimes_count_from_today() {
        let day = 24 * 60 * 60;
        let now = u64::try_from(Timestamp::now().as_second()).unwrap();
        for (text, days) in [
            ("1d", 1..=2),
            ("2w", 14..=15),
            ("1m", 28..=32),
            ("1Y", 365..=367),
        ] {
            let expiry = parse_expiry(text).unwrap().unwrap();
            assert!(days.contains(&((expiry - now) / day)), "{text}");
        }
    }

    #[test]
    fn unusable_dates_are_refused() {
        for text in [
            "",
            "soon",
            "3",
            "y",
            "-1y",
            "2001-01-01",
            "2030-13-01",
            "3h",
            "é",
        ] {
            assert!(parse_expiry(text).is_err(), "{text}");
        }
    }

    #[test]
    fn default_lifetime_is_valid() {
        assert!(parse_expiry(DEFAULT_LIFETIME).unwrap().is_some());
        assert_eq!(parse_expiry("never"), Ok(None));
    }
}
