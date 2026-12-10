//! Fallback timestamp formats for `time_created` values that are not the
//! ISO / RFC 3339 shapes masstin's own parsers write. Custom rules keep the
//! vendor's timestamp as it comes, and two vendors in the rule library do
//! not write ISO: Zscaler ZPA logs `LogTimestamp` in C asctime form
//! ("Fri May 31 17:35:42 2019"), and Cloudflare Logpush can be configured
//! to write `CreatedAt` as a Unix epoch in seconds, milliseconds,
//! microseconds or nanoseconds. Every place that reads a timeline (the
//! loaders, the hunt, `merge`, the parsers' own sort) tries its usual
//! formats first and then this one.

use chrono::{Datelike, NaiveDate, NaiveDateTime, Timelike};

/// asctime ("Fri May 31 17:35:42 2019", also "Fri May  1 ..." and without
/// the weekday), the same with the year after the day ("Apr 13 2026
/// 09:00:15", Cisco ASA with `logging timestamp`), slashed dates
/// ("2026/04/13 09:15:18", Palo Alto), and Unix epoch (10 digits =
/// seconds, 13 = ms, 16 = µs, 19 = ns; seconds may carry a fraction,
/// "1744530015.123", Squid). Returns naive UTC.
pub fn parse_fallback(raw: &str) -> Option<NaiveDateTime> {
    let s = raw.trim().trim_matches('"');
    if s.is_empty() {
        return None;
    }
    // epoch seconds with a fraction
    if let Some((secs, frac)) = s.split_once('.') {
        if secs.len() == 10 && secs.bytes().all(|c| c.is_ascii_digit())
            && !frac.is_empty() && frac.len() <= 9 && frac.bytes().all(|c| c.is_ascii_digit())
        {
            let nanos: u32 = format!("{:0<9}", frac).parse().ok()?;
            return chrono::DateTime::from_timestamp(secs.parse().ok()?, nanos).map(|d| d.naive_utc());
        }
    }
    if s.chars().all(|c| c.is_ascii_digit()) {
        let n: i128 = s.parse().ok()?;
        let (secs, nanos) = match s.len() {
            10 => (n, 0),
            13 => (n / 1_000, (n % 1_000) * 1_000_000),
            16 => (n / 1_000_000, (n % 1_000_000) * 1_000),
            19 => (n / 1_000_000_000, n % 1_000_000_000),
            _ => return None,
        };
        return chrono::DateTime::from_timestamp(secs as i64, nanos as u32).map(|d| d.naive_utc());
    }
    // asctime, with or without the weekday, single or double space before
    // the day of month
    let squeezed: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    for f in [
        "%a %b %d %H:%M:%S %Y", "%b %d %H:%M:%S %Y", "%a %b %d %H:%M:%S %Z %Y",
        "%b %d %Y %H:%M:%S", "%b %d %Y %H:%M:%S%.f",
        "%Y/%m/%d %H:%M:%S", "%Y/%m/%d %H:%M:%S%.f",
    ] {
        if let Ok(dt) = NaiveDateTime::parse_from_str(&squeezed, f) {
            return Some(dt);
        }
    }
    None
}

/// What a parser writes into `time_created`: a value already in one of
/// masstin's own shapes (RFC 3339, `YYYY-MM-DDTHH:MM:SS[.f][Z]`,
/// `YYYY-MM-DD HH:MM:SS[.f]`) is kept exactly as it came; a value only the
/// fallback understands (asctime, epoch) is rewritten as ISO UTC so the
/// CSV stays homogeneous; anything else is kept as it came and will be
/// reported as unparseable downstream.
pub fn normalise_for_csv(raw: &str) -> String {
    normalise_for_csv_bounded(raw, None)
}

/// A syslog (RFC 3164) stamp carries no year: "Apr 13 09:14:22". Given the
/// last day the file can hold (its logrotate suffix, or the day after it
/// was last written), the year is that day's, or the one before when the
/// stamp would fall after it (a file written in January holding December
/// lines), as parse-linux dates its syslog files. Taken as UTC.
pub fn syslog_without_year(raw: &str, bound: NaiveDate) -> Option<NaiveDateTime> {
    let squeezed: String = raw.trim().split_whitespace().collect::<Vec<_>>().join(" ");
    let mut parts = squeezed.splitn(3, ' ');
    let (mon, day, time) = (parts.next()?, parts.next()?, parts.next()?);
    if mon.len() != 3 || !day.bytes().all(|c| c.is_ascii_digit()) || time.contains(' ') {
        return None;
    }
    let at = |y: i32| -> Option<NaiveDateTime> {
        let text = format!("{} {} {} {}", mon, day, y, time);
        NaiveDateTime::parse_from_str(&text, "%b %d %Y %H:%M:%S%.f")
            .or_else(|_| NaiveDateTime::parse_from_str(&text, "%b %d %Y %H:%M:%S"))
            .ok()
    };
    let dt = at(bound.year())?;
    if dt.date() > bound { at(bound.year() - 1) } else { Some(dt) }
}

/// `normalise_for_csv`, plus syslog stamps without a year when the file
/// gives a bound (see `syslog_without_year`).
pub fn normalise_for_csv_bounded(raw: &str, bound: Option<NaiveDate>) -> String {
    let t = raw.trim();
    if let Some(b) = bound {
        if let Some(dt) = syslog_without_year(t, b) {
            return iso(dt);
        }
    }
    if t.is_empty() {
        return String::new();
    }
    if chrono::DateTime::parse_from_rfc3339(t).is_ok() || chrono::DateTime::parse_from_rfc3339(&t.replacen(' ', "T", 1)).is_ok() {
        return t.to_string();
    }
    let bare = t.trim_end_matches('Z').replacen(' ', "T", 1);
    for f in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S"] {
        if NaiveDateTime::parse_from_str(&bare, f).is_ok() {
            return t.to_string();
        }
    }
    match parse_fallback(t) {
        Some(dt) => iso(dt),
        None => t.to_string(),
    }
}

/// The instant a rule's `time_base` names: RFC 3339, `YYYY-MM-DD HH:MM:SS`
/// (with `T` too, a fraction, a final `Z`) or a date alone, its midnight.
/// UTC when it carries no offset.
pub fn parse_base(raw: &str) -> Option<NaiveDateTime> {
    let t = raw.trim();
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(t).or_else(|_| chrono::DateTime::parse_from_rfc3339(&t.replacen(' ', "T", 1))) {
        return Some(dt.naive_utc());
    }
    let bare = t.trim_end_matches('Z').replacen(' ', "T", 1);
    for f in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S"] {
        if let Ok(dt) = NaiveDateTime::parse_from_str(&bare, f) {
            return Some(dt);
        }
    }
    NaiveDate::parse_from_str(t, "%Y-%m-%d").ok().and_then(|d| d.and_hms_opt(0, 0, 0))
}

/// A time kept as a count of seconds from an instant (a capture's start, a
/// device's boot): `raw` seconds after `base`, as ISO UTC. The count is a
/// whole number or one with a fraction, never negative. None when `raw` is
/// not such a number or the sum is out of range; the caller then treats the
/// value as any other time.
pub fn seconds_from_base(raw: &str, base: NaiveDateTime) -> Option<String> {
    let s = raw.trim().trim_matches('"');
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    if whole.is_empty() || whole.len() > 12 || !whole.bytes().all(|c| c.is_ascii_digit()) || frac.len() > 9 || !frac.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if s.contains('.') && frac.is_empty() {
        return None;
    }
    let secs: i64 = whole.parse().ok()?;
    let nanos: i64 = if frac.is_empty() { 0 } else { format!("{:0<9}", frac).parse().ok()? };
    let dt = base.checked_add_signed(chrono::Duration::try_seconds(secs)?)?.checked_add_signed(chrono::Duration::nanoseconds(nanos))?;
    // past the four-digit years a timeline's time is written with: not a time
    if dt.year() > 9999 {
        return None;
    }
    Some(iso(dt))
}

fn iso(dt: NaiveDateTime) -> String {
    if dt.and_utc().timestamp_subsec_nanos() == 0 {
        dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
    } else {
        dt.format("%Y-%m-%dT%H:%M:%S%.fZ").to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::{normalise_for_csv, parse_fallback};

    #[test]
    fn csv_values_come_out_iso() {
        assert_eq!(normalise_for_csv("Fri May 31 17:35:42 2019"), "2019-05-31T17:35:42Z");
        assert_eq!(normalise_for_csv("1684862313"), "2023-05-23T17:18:33Z");
        assert_eq!(normalise_for_csv("1684862313500"), "2023-05-23T17:18:33.500Z");
        assert_eq!(normalise_for_csv("2023-05-24T02:48:33+09:30"), "2023-05-24T02:48:33+09:30", "masstin's own shapes are kept as they come");
        assert_eq!(normalise_for_csv("2020-09-19T03:21:47.000Z"), "2020-09-19T03:21:47.000Z");
        assert_eq!(normalise_for_csv("2020-09-19 03:21:47"), "2020-09-19 03:21:47");
        assert_eq!(normalise_for_csv("not a date"), "not a date");
    }

    #[test]
    fn asctime_and_epoch() {
        let t = parse_fallback("Fri May 31 17:35:42 2019").unwrap();
        assert_eq!(t.to_string(), "2019-05-31 17:35:42");
        assert_eq!(parse_fallback("Wed May  1 09:05:00 2024").unwrap().to_string(), "2024-05-01 09:05:00");
        assert_eq!(parse_fallback("1684862313").unwrap().to_string(), "2023-05-23 17:18:33");
        assert_eq!(parse_fallback("1684862313000").unwrap().to_string(), "2023-05-23 17:18:33");
        assert_eq!(parse_fallback("1684862313000000000").unwrap().to_string(), "2023-05-23 17:18:33");
        assert!(parse_fallback("2023-05-24T02:48:33+09:30").is_none(), "ISO is for the regular parsers");
        assert!(parse_fallback("12345").is_none());
        assert!(parse_fallback("").is_none());
    }

    #[test]
    fn vendor_shapes_from_the_rule_library() {
        assert_eq!(normalise_for_csv("2026/04/13 09:15:18"), "2026-04-13T09:15:18Z");
        assert_eq!(normalise_for_csv("1744530015.123"), "2025-04-13T07:40:15.123Z");
        assert_eq!(normalise_for_csv("Apr 13 2026 09:00:15"), "2026-04-13T09:00:15Z");
    }

    #[test]
    fn syslog_year_comes_from_the_file() {
        use chrono::NaiveDate;
        let b = NaiveDate::from_ymd_opt(2026, 10, 9);
        assert_eq!(super::normalise_for_csv_bounded("Apr 13 09:14:22", b), "2026-04-13T09:14:22Z");
        // a January file holding December lines
        let jan = NaiveDate::from_ymd_opt(2026, 1, 2);
        assert_eq!(super::normalise_for_csv_bounded("Dec 31 23:59:01", jan), "2025-12-31T23:59:01Z");
        assert_eq!(super::normalise_for_csv_bounded("Apr  3 09:14:22", b), "2026-04-03T09:14:22Z");
        // without a bound the stamp is left as it came
        assert_eq!(normalise_for_csv("Apr 13 09:14:22"), "Apr 13 09:14:22");
        // ISO is never touched
        assert_eq!(super::normalise_for_csv_bounded("2026-04-13T09:14:22Z", b), "2026-04-13T09:14:22Z");
    }
}

/// A time bound typed by a person (`--start-time`, `--end-time`,
/// `--investigation-from`, `--seed-from`, `--seed-to`), as naive UTC.
///
/// Read: `YYYY-MM-DD HH:MM:SS`, with `T` between date and time, without
/// the seconds, with a fraction (dropped), and a date alone, which is its
/// first second, or its last when `end_of_day` (an end bound of
/// `2026-10-20` takes the whole day in). A zone at the end is applied:
/// `Z`, `+0200`, ` -0500`, `+02:00`; without one the time is UTC.
pub fn time_bound(raw: &str, end_of_day: bool) -> Option<NaiveDateTime> {
    let s = raw.trim().trim_matches('"').trim();
    // the zone, if any, after the date (whose own dashes end at byte 10)
    let (body, offset_secs): (&str, i64) = if let Some(b) = s.strip_suffix(['Z', 'z']) {
        (b, 0)
    } else {
        match s.char_indices().rev().find(|(_, c)| *c == '+' || *c == '-') {
            Some((i, sign)) if i >= 10 => {
                let digits: String = s[i + 1..].chars().filter(|c| *c != ':').collect();
                if digits.len() == 4 && digits.bytes().all(|c| c.is_ascii_digit()) {
                    let h: i64 = digits[..2].parse().ok()?;
                    let m: i64 = digits[2..].parse().ok()?;
                    if h > 14 || m > 59 {
                        return None;
                    }
                    let secs = h * 3600 + m * 60;
                    (&s[..i], if sign == '-' { -secs } else { secs })
                } else {
                    return None;
                }
            }
            _ => (s, 0),
        }
    };
    let body = body.trim();
    let naive = ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M"]
        .iter()
        .find_map(|f| NaiveDateTime::parse_from_str(body, f).ok())
        .or_else(|| {
            let d = NaiveDate::parse_from_str(body, "%Y-%m-%d").ok()?;
            if end_of_day { d.and_hms_opt(23, 59, 59) } else { d.and_hms_opt(0, 0, 0) }
        })?;
    let naive = naive.with_nanosecond(0).unwrap_or(naive);
    naive.checked_sub_signed(chrono::Duration::seconds(offset_secs))
}

#[cfg(test)]
mod time_bound_tests {
    use super::time_bound;

    fn at(s: &str, end: bool) -> String {
        time_bound(s, end).map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string()).unwrap_or_else(|| "-".into())
    }

    #[test]
    fn the_shapes_a_person_types() {
        assert_eq!(at("2026-01-05 10:20:30", false), "2026-01-05 10:20:30");
        assert_eq!(at("2026-01-05T10:20:30", false), "2026-01-05 10:20:30");
        assert_eq!(at("2026-01-05 10:20", false), "2026-01-05 10:20:00");
        assert_eq!(at("2026-01-05 10:20:30.750", false), "2026-01-05 10:20:30");
        assert_eq!(at(" \"2026-01-05 10:20:30\" ", false), "2026-01-05 10:20:30");
    }

    #[test]
    fn a_date_alone_is_its_first_second_or_its_last() {
        assert_eq!(at("2026-01-05", false), "2026-01-05 00:00:00");
        assert_eq!(at("2026-10-20", true), "2026-10-20 23:59:59");
    }

    #[test]
    fn a_zone_is_applied_not_dropped() {
        assert_eq!(at("2026-01-05 10:20:30 -0000", false), "2026-01-05 10:20:30");
        assert_eq!(at("2026-01-05 10:20:30 +0200", false), "2026-01-05 08:20:30");
        assert_eq!(at("2026-01-05T10:20:30+02:00", false), "2026-01-05 08:20:30");
        assert_eq!(at("2026-01-05 22:00:00 -0500", false), "2026-01-06 03:00:00");
        assert_eq!(at("2026-01-05T10:20:30Z", false), "2026-01-05 10:20:30");
        assert_eq!(at("2026-01-05 +0200", false), "2026-01-04 22:00:00");
    }

    #[test]
    fn what_is_not_a_time_is_refused_without_a_panic() {
        for bad in ["", "2026", "2026-13-05", "yesterday", "2026-01-05 25:00:00", "2026-01-05 10:20:30 +2", "20261-01-05", "2026-01-05 10:20:30 +9900", "ñññññññññññññññññññññ"] {
            assert_eq!(at(bad, false), "-", "{}", bad);
        }
    }
}

#[cfg(test)]
mod base_tests {
    use super::{parse_base, seconds_from_base};

    fn base(s: &str) -> chrono::NaiveDateTime {
        parse_base(s).unwrap()
    }

    #[test]
    fn a_count_of_seconds_is_added_to_the_base() {
        let b = base("2015-01-01T00:00:00Z");
        assert_eq!(seconds_from_base("0", b).unwrap(), "2015-01-01T00:00:00Z");
        assert_eq!(seconds_from_base("1", b).unwrap(), "2015-01-01T00:00:01Z");
        assert_eq!(seconds_from_base("86400", b).unwrap(), "2015-01-02T00:00:00Z");
        assert_eq!(seconds_from_base("5011199", b).unwrap(), "2015-02-27T23:59:59Z", "the last second of LANL's 58 days");
        assert_eq!(seconds_from_base(" 150885 ", b).unwrap(), "2015-01-02T17:54:45Z");
        assert_eq!(seconds_from_base("1.5", b).unwrap(), "2015-01-01T00:00:01.500Z");
        assert_eq!(seconds_from_base("\"7\"", b).unwrap(), "2015-01-01T00:00:07Z");
    }

    #[test]
    fn the_base_is_read_in_the_shapes_a_rule_writes() {
        for s in ["2015-01-01", "2015-01-01 00:00:00", "2015-01-01T00:00:00", "2015-01-01T00:00:00Z", "2015-01-01T01:00:00+01:00", "2015-01-01T00:00:00.000Z"] {
            assert_eq!(seconds_from_base("60", base(s)).unwrap(), "2015-01-01T00:01:00Z", "{s}");
        }
        for bad in ["", "2015", "2015-13-01", "yesterday", "1420070400", "2015-01-01 25:00:00"] {
            assert!(parse_base(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn what_is_not_a_count_is_left_to_the_usual_reading() {
        let b = base("2015-01-01");
        for bad in ["", "-1", "1e3", "12:00", "2015-01-01T00:00:00Z", "1.", ".5", "1.0000000001", "1234567890123", "abc", "1 2"] {
            assert!(seconds_from_base(bad, b).is_none(), "{bad}");
        }
        // a count that would leave the calendar does not panic
        assert!(seconds_from_base("999999999999", base("9999-12-31")).is_none());
    }
}
