//! Half-open model usage windows and local calendar buckets. All comparisons
//! use instants. In a fall-back transition two hours may share a wall label.
use crate::error::{DomainError, DomainResult};
use chrono::{
    DateTime, Datelike, Days, Duration, Months, NaiveDate, Offset, TimeZone, Timelike, Utc,
};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};

pub const MAX_BUCKETS: usize = 400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Interval {
    Hour,
    Day,
    Week,
    Month,
}

#[derive(Debug, Clone)]
pub struct BucketPlan {
    pub interval: Interval,
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub starts: Vec<DateTime<Tz>>,
}

fn invalid() -> DomainError {
    DomainError::validation("invalid or unrepresentable usage window")
}

pub fn validate_window(
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
) -> DomainResult<()> {
    if [since, until]
        .into_iter()
        .flatten()
        .any(|t| t.minute() != 0 || t.second() != 0 || t.nanosecond() != 0)
    {
        return Err(DomainError::validation(
            "usage bounds must be whole UTC hours",
        ));
    }
    if let (Some(a), Some(b)) = (since, until)
        && a >= b
    {
        return Err(DomainError::validation("until must be later than since"));
    }
    Ok(())
}

pub fn hour_at(t: DateTime<Utc>) -> DomainResult<DateTime<Utc>> {
    t.date_naive()
        .and_hms_opt(t.hour(), 0, 0)
        .map(|d| d.and_utc())
        .ok_or_else(invalid)
}

/// Return the earliest valid local time of a calendar day. A midnight
/// transition can skip one or more wall-clock hours or an entire day.
fn start_of_day(day: NaiveDate, tz: Tz) -> DomainResult<DateTime<Tz>> {
    let midnight = day.and_hms_opt(0, 0, 0).ok_or_else(invalid)?;
    for hours in 0..=24 {
        let local = midnight
            .checked_add_signed(Duration::hours(hours))
            .ok_or_else(invalid)?;
        if let Some(t) = tz.from_local_datetime(&local).earliest() {
            return Ok(t);
        }
    }
    Err(invalid())
}

impl BucketPlan {
    pub fn new(
        since: DateTime<Utc>,
        until: DateTime<Utc>,
        tz: Tz,
        interval: Option<Interval>,
    ) -> DomainResult<Self> {
        validate_window(Some(since), Some(until))?;
        let width = until - since;
        let interval = interval.unwrap_or(if width <= Duration::days(92) {
            Interval::Day
        } else if width <= Duration::days(730) {
            Interval::Week
        } else {
            Interval::Month
        });
        let local = since.with_timezone(&tz);
        let date = local.date_naive();
        let mut current = match interval {
            Interval::Hour => local,
            Interval::Day => start_of_day(date, tz)?,
            Interval::Week => {
                let monday = date
                    .checked_sub_days(Days::new(u64::from(date.weekday().num_days_from_monday())))
                    .ok_or_else(invalid)?;
                start_of_day(monday, tz)?
            }
            Interval::Month => start_of_day(date.with_day(1).ok_or_else(invalid)?, tz)?,
        };
        let mut starts = Vec::new();
        while current < until {
            if starts.len() >= MAX_BUCKETS {
                return Err(DomainError::validation("usage window exceeds 400 buckets"));
            }
            if current.offset().fix().local_minus_utc() % 3600 != 0 {
                return Err(DomainError::validation(
                    "timezone must have a whole-hour UTC offset at each bucket start",
                ));
            }
            starts.push(current);
            let day = current.date_naive();
            current = match interval {
                Interval::Hour => current
                    .checked_add_signed(Duration::hours(1))
                    .ok_or_else(invalid)?,
                Interval::Day => start_of_day(day.succ_opt().ok_or_else(invalid)?, tz)?,
                Interval::Week => {
                    start_of_day(day.checked_add_days(Days::new(7)).ok_or_else(invalid)?, tz)?
                }
                Interval::Month => start_of_day(
                    day.with_day(1)
                        .and_then(|d| d.checked_add_months(Months::new(1)))
                        .ok_or_else(invalid)?,
                    tz,
                )?,
            }
        }
        Ok(Self {
            interval,
            since,
            until,
            starts,
        })
    }

    pub fn index(&self, instant: DateTime<Utc>) -> Option<usize> {
        if instant < self.since || instant >= self.until {
            return None;
        }
        self.starts
            .partition_point(|start| *start <= instant)
            .checked_sub(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }
    #[test]
    fn adjacent_windows_partition_their_shared_boundary_and_include_empty_buckets() {
        let a = at("2024-01-31T12:00:00Z");
        let b = at("2024-03-01T00:00:00Z");
        let plan = BucketPlan::new(a, b, chrono_tz::UTC, Some(Interval::Month)).unwrap();
        assert_eq!(plan.starts.len(), 2);
        assert_eq!(plan.index(a - Duration::nanoseconds(1)), None);
        assert_eq!(plan.index(a), Some(0));
        assert_eq!(plan.index(at("2024-02-01T00:00:00Z")), Some(1));
        assert_eq!(plan.index(b), None);
        assert!(BucketPlan::new(a, b, chrono_tz::UTC, Some(Interval::Hour)).is_err());
        assert!(BucketPlan::new(a, b, chrono_tz::Asia::Kathmandu, None).is_err());
        assert!(validate_window(Some(a), Some(a)).is_err());
        assert!(validate_window(Some(a + Duration::seconds(1)), None).is_err());
    }
    #[test]
    fn local_ticks_are_distinct_and_weeks_still_begin_on_monday() {
        let tz = chrono_tz::Europe::Madrid;
        let a = at("2024-10-27T00:00:00Z");
        let b = at("2024-10-27T03:00:00Z");
        let plan = BucketPlan::new(a, b, tz, Some(Interval::Hour)).unwrap();
        assert_eq!(plan.starts.len(), 3);
        assert_eq!(plan.starts[0].hour(), plan.starts[1].hour());
        assert_ne!(plan.starts[0], plan.starts[1]);
        for i in 0..3 {
            assert_eq!(plan.index(a + Duration::hours(i)), Some(i as usize));
        }
        let plan = BucketPlan::new(a, b + Duration::days(1), tz, Some(Interval::Week)).unwrap();
        assert_eq!(plan.starts.len(), 2);
        assert!(
            plan.starts
                .iter()
                .all(|t| t.weekday() == chrono::Weekday::Mon && t.hour() == 0)
        );
        assert_eq!(plan.starts[1] - plan.starts[0], Duration::hours(169));
        let plan = BucketPlan::new(
            at("2024-03-31T00:00:00Z"),
            at("2024-04-01T00:00:00Z"),
            tz,
            None,
        )
        .unwrap();
        assert_eq!(plan.starts[1] - plan.starts[0], Duration::hours(23));
    }
}
