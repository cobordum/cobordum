//! Translate standard five-field weekdays into the cron crate's Sunday=1
//! indexing. The crate intersects the two day selectors. Five-field cron
//! instead accepts either selector when both are restricted.
use super::*;
use chrono::{Datelike, Duration, LocalResult, TimeZone, Timelike};
use std::collections::BTreeSet;

fn invalid_day() -> DomainError {
    DomainError::validation("invalid day of week in cron schedule")
}

fn weekday(s: &str) -> DomainResult<u8> {
    let n = match s.to_ascii_lowercase().as_str() {
        "sun" | "sunday" => 0,
        "mon" | "monday" => 1,
        "tue" | "tuesday" => 2,
        "wed" | "wednesday" => 3,
        "thu" | "thursday" => 4,
        "fri" | "friday" => 5,
        "sat" | "saturday" => 6,
        _ if s.bytes().all(|c| c.is_ascii_digit()) => s.parse().map_err(|_| invalid_day())?,
        _ => return Err(invalid_day()),
    };
    (n <= 7).then_some(n).ok_or_else(invalid_day)
}

fn weekdays(field: &str) -> DomainResult<String> {
    if matches!(field, "*" | "?") {
        return Ok("*".to_owned());
    }
    let mut days = BTreeSet::new();
    for term in field.split(',') {
        let (part, step) = match term.split_once('/') {
            Some((part, step)) => {
                let step = step.parse::<u8>().map_err(|_| invalid_day())?;
                if step == 0 {
                    return Err(invalid_day());
                }
                (part, step)
            }
            None => (term, 1),
        };
        let (start, end) = if part == "*" {
            (0, 6)
        } else if let Some((lo, hi)) = part.split_once('-') {
            let start = weekday(lo)?;
            let mut end = weekday(hi)?;
            if start > 0 && end == 0 && hi.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
                end = 7;
            }
            (start, end)
        } else {
            let start = weekday(part)?;
            (start, if term.contains('/') { 7 } else { start })
        };
        if end < start {
            return Err(invalid_day());
        }
        days.extend((start..=end).step_by(usize::from(step)).map(|d| d % 7 + 1));
    }
    Ok(days
        .into_iter()
        .map(|d| d.to_string())
        .collect::<Vec<_>>()
        .join(","))
}

fn parse(fields: &[&str], dom: &str, dow: &str) -> DomainResult<Schedule> {
    let expr = format!("0 {} {} {dom} {} {dow}", fields[0], fields[1], fields[3]);
    Schedule::from_str(&expr)
        .map_err(|e| DomainError::validation(format!("invalid 5-field cron schedule: {e}")))
}

/// Validate the expression and timezone. Use next_fire_utc to compute
/// occurrences since one library Schedule cannot express day disjunction.
pub fn validate_cron_schedule(expr: &str, timezone: &str) -> DomainResult<(Schedule, Tz)> {
    let trimmed = expr.trim();
    if trimmed.starts_with("TZ=") || trimmed.starts_with("CRON_TZ=") {
        return Err(DomainError::validation(
            "use the timezone field instead of a TZ= or CRON_TZ= prefix",
        ));
    }
    if expr.len() > 256 || !expr.is_ascii() {
        return Err(DomainError::validation(
            "cron expression exceeds 256 bytes or is not ASCII",
        ));
    }
    let fields: Vec<_> = trimmed.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(DomainError::validation(
            "expected a 5-field cron expression (minute hour dom month dow)",
        ));
    }
    let tz = parse_timezone(timezone)?;
    Ok((parse(&fields, fields[2], &weekdays(fields[4])?)?, tz))
}

pub(super) fn parse_timezone(timezone: &str) -> DomainResult<Tz> {
    if timezone.is_empty() || timezone.len() > 64 || timezone.eq_ignore_ascii_case("Local") {
        return Err(DomainError::validation("expected an IANA timezone name"));
    }
    timezone
        .parse()
        .map_err(|_| DomainError::validation(format!("invalid IANA timezone '{timezone}'")))
}

/// Select the first matching instant strictly after 'after' in UTC order.
pub fn next_fire_utc(
    expr: &str,
    timezone: &str,
    after: DateTime<Utc>,
) -> DomainResult<DateTime<Utc>> {
    following(expr, timezone, after)?
        .ok_or_else(|| DomainError::validation("cron schedule never fires"))
}

// A valid schedule can reach the end of the calendar. Treat exhaustion
// separately from malformed definitions restored from an older database.
pub(super) fn following(
    expr: &str,
    timezone: &str,
    after: DateTime<Utc>,
) -> DomainResult<Option<DateTime<Utc>>> {
    let (schedule, tz) = validate_cron_schedule(expr, timezone)?;
    let fields: Vec<_> = expr.split_whitespace().collect();
    let restricted = |s: &str| !s.starts_with('*') && s != "?";
    let schedules = if restricted(fields[2]) && restricted(fields[4]) {
        vec![
            parse(&fields, fields[2], "*")?,
            parse(&fields, "*", &weekdays(fields[4])?)?,
        ]
    } else {
        vec![schedule]
    };
    if !(1970..=2100).contains(&after.year()) {
        return Err(DomainError::validation(
            "cron evaluation year outside 1970–2100",
        ));
    }
    let mut local = after.with_timezone(&tz);
    if let LocalResult::Ambiguous(_, later) = tz.from_local_datetime(&local.naive_local())
        && later > local
    {
        // A wall-clock search can skip a matching minute that repeats with a
        // smaller local time. Scan just this fold in increasing physical time.
        let mut minute = after
            .with_second(0)
            .and_then(|d| d.with_nanosecond(0))
            .ok_or_else(|| DomainError::validation("invalid cron time"))?
            + Duration::minutes(1);
        while minute <= later {
            if schedules
                .iter()
                .any(|s| s.includes(minute.with_timezone(&tz)))
            {
                return Ok(Some(minute));
            }
            minute += Duration::minutes(1);
        }
        local = later;
    }
    Ok(schedules
        .iter()
        .filter_map(|s| s.after(&local).find(|t| *t > local))
        .min()
        .map(|t| t.with_timezone(&Utc)))
}
