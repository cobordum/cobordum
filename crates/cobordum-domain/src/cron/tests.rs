use super::*;
use chrono::{Datelike, Timelike};

fn utc(at: &str) -> DateTime<Utc> {
    at.parse().unwrap()
}

#[test]
fn standard_weekdays_and_either_restricted_day_selector_match() {
    let sunday = utc("2026-12-20T08:00:00Z");
    let monday = utc("2026-12-21T09:00:00Z");
    for day in ["1-5", "1", "MON", "Mon-Fri", "1,3,5", "1-5/2"] {
        assert_eq!(
            next_fire_utc(&format!("0 9 * * {day}"), "UTC", sunday).unwrap(),
            monday,
            "{day}"
        );
    }
    for day in ["0", "7", "SUN", "6-7", "*/2"] {
        assert_eq!(
            next_fire_utc(&format!("0 9 * * {day}"), "UTC", sunday).unwrap(),
            sunday + chrono::Duration::hours(1),
            "{day}"
        );
    }
    assert_eq!(
        next_fire_utc("0 9 23 * MON", "UTC", sunday).unwrap(),
        monday
    );
    assert_eq!(
        next_fire_utc("0 9 23 * MON", "UTC", monday).unwrap(),
        utc("2026-12-23T09:00:00Z")
    );
    for day in ["8", "1-8", "*/0", "1-/2", "MON,T", "1,,3"] {
        assert!(
            validate_cron_schedule(&format!("0 0 * * {day}"), "UTC").is_err(),
            "{day}"
        );
    }
}

#[test]
fn timezone_fold_returns_next_instant_in_real_time_and_skips_spring_gap() {
    let ny = "America/New_York";
    assert_eq!(
        next_fire_utc("30 1 * * *", ny, utc("2026-11-01T05:30:00Z")).unwrap(),
        utc("2026-11-01T06:30:00Z")
    );
    assert_eq!(
        next_fire_utc("30 1 * * *", ny, utc("2026-11-01T06:15:00Z")).unwrap(),
        utc("2026-11-01T06:30:00Z")
    );
    assert_eq!(
        next_fire_utc("30 2 * * *", ny, utc("2026-03-08T06:59:59Z")).unwrap(),
        utc("2026-03-09T06:30:00Z")
    );
    // Independent minute-by-minute oracle across an hour and a half-hour
    // fold. Subsecond starts must never refire the current minute.
    for (tz, start) in [
        ("America/New_York", "2026-11-01T04:30:00Z"),
        ("Australia/Lord_Howe", "2026-04-04T13:45:00Z"),
        ("Europe/Madrid", "2026-10-24T23:15:00Z"),
    ] {
        let zone = tz.parse::<Tz>().unwrap();
        for n in 0..180 {
            let at = utc(start) + chrono::Duration::minutes(n);
            let want = (1..=90)
                .map(|d| at + chrono::Duration::minutes(d))
                .find(|v| {
                    let local = v.with_timezone(&zone);
                    local.weekday() == chrono::Weekday::Sun && local.minute() % 15 == 0
                })
                .unwrap();
            assert_eq!(
                next_fire_utc("*/15 * * * 0", tz, at + chrono::Duration::milliseconds(999))
                    .unwrap(),
                want,
                "{tz} {at}"
            );
        }
    }
}

#[test]
fn cron_template_data_is_not_reinterpreted_as_code() {
    let at = utc("2026-12-21T00:00:00Z");
    let rendered = render_cron_template(
        "{{.trigger.name}} {{ .trigger.local_date }}",
        "{{.trigger.fired_at}}",
        at,
        None,
        "America/New_York",
    )
    .unwrap();
    assert_eq!(rendered, "{{.trigger.fired_at}} 2026-12-20");
    assert_eq!(
        render_cron_template("Run {{trigger_name}}", "Daily", at, None, "UTC").unwrap(),
        "Run Daily"
    );
    for bad in [
        "{{.trigger.name}",
        "{{unrecognized}}",
        "{{ template \"x\" }}",
        "{{ printf \"%99999s\" .trigger.name }}",
    ] {
        assert!(
            render_cron_template(bad, "n", at, None, "UTC").is_err(),
            "{bad}"
        );
    }
    assert!(render_cron_template("x", "n", at, None, "unknown").is_err());
    assert!(
        render_cron_template(
            &"{{.trigger.name}}".repeat(1500),
            &"n".repeat(64),
            at,
            None,
            "UTC"
        )
        .is_err()
    );
}
