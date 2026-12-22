//! Normalize an agent's scheduling tool arguments before queue admission.
use super::{
    DateTime, Deserialize, DomainError, DomainResult, Utc, next_fire_utc, render_cron_template,
};
use chrono::Duration;
use serde_json::Value;

pub const MAX_SELF_DELAY_SECONDS: i64 = 365 * 86_400;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    message: String,
    timestamp: Option<DateTime<Utc>>,
    delay_seconds: Option<i64>,
    cron: Option<String>,
    timezone: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reminder {
    Once {
        message: String,
        at: DateTime<Utc>,
    },
    Recurring {
        message: String,
        schedule: String,
        timezone: String,
        next_fire_at: DateTime<Utc>,
    },
}

impl Reminder {
    pub fn parse(args: &Value, now: DateTime<Utc>, trigger_name: &str) -> DomainResult<Self> {
        if !args
            .as_object()
            .is_some_and(|fields| fields.values().all(|v| !v.is_null()))
        {
            return Err(DomainError::validation(
                "expected scheduling arguments without nulls",
            ));
        }
        let args = Arguments::deserialize(args)
            .map_err(|e| DomainError::validation(format!("invalid reminder: {e}")))?;
        let message = args.message.trim().to_owned();
        if message.is_empty() {
            return Err(DomainError::validation(
                "a reminder needs a nonempty message",
            ));
        }
        let invalid_time = || {
            DomainError::validation("a reminder must be in the future and at most 365 days away")
        };
        let at = match (args.cron, args.timestamp, args.delay_seconds, args.timezone) {
            (Some(expr), None, None, zone) => {
                let schedule = expr.trim().to_owned();
                let timezone = zone.unwrap_or_else(|| "UTC".into());
                let next_fire_at = next_fire_utc(&schedule, &timezone, now)?;
                render_cron_template(&message, trigger_name, next_fire_at, None, &timezone)?;
                return Ok(Self::Recurring {
                    message,
                    schedule,
                    timezone,
                    next_fire_at,
                });
            }
            (None, Some(at), None, None) => at,
            (None, None, Some(seconds), None) => {
                let delta = Duration::try_seconds(seconds).ok_or_else(invalid_time)?;
                now.checked_add_signed(delta).ok_or_else(invalid_time)?
            }
            _ => {
                return Err(DomainError::validation(
                    "choose one of timestamp, delay_seconds or cron, with timezone only for cron",
                ));
            }
        };
        if at <= now || at - now > Duration::seconds(MAX_SELF_DELAY_SECONDS) {
            return Err(invalid_time());
        }
        Ok(Self::Once { message, at })
    }
}
