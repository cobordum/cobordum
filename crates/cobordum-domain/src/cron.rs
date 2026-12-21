use crate::error::{DomainError, DomainResult};
use crate::public_id::PublicId;
use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use cron::Schedule;
use serde::{Deserialize, Serialize};
use std::str::FromStr;

pub const MAX_TEMPLATE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CronTriggerTarget {
    Agent {
        agent_id: PublicId,
        delivery_mode: String, // queued | steering
    },
    Profile {
        agent_profile_id: PublicId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_name: Option<String>,
    },
    Integration {
        integration_id: PublicId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_profile_id: Option<PublicId>,
        settings: serde_json::Value,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronTrigger {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub name: String,
    pub schedule: String,
    pub timezone: String,
    pub message_template: String,
    pub target: CronTriggerTarget,
    pub enabled: bool,
    pub next_fire_at: Option<DateTime<Utc>>,
    pub last_fired_at: Option<DateTime<Utc>>,
    pub failure_report: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Validates a 5-field cron expression + IANA timezone (rejects `TZ=`/`CRON_TZ=`/`Local`).
pub fn validate_cron_schedule(expr: &str, timezone: &str) -> DomainResult<(Schedule, Tz)> {
    let trimmed = expr.trim();
    if trimmed.starts_with("TZ=") || trimmed.starts_with("CRON_TZ=") {
        return Err(DomainError::validation(
            "cron expression must not include TZ= or CRON_TZ= prefix; use the timezone field",
        ));
    }
    let fields: Vec<&str> = trimmed.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(DomainError::validation(
            "cron schedule must be a standard 5-field expression (minute hour dom month dow)",
        ));
    }
    if timezone.is_empty() || timezone.eq_ignore_ascii_case("Local") {
        return Err(DomainError::validation(
            "timezone must be a valid IANA timezone name (not empty or Local)",
        ));
    }
    let tz: Tz = timezone
        .parse()
        .map_err(|_| DomainError::validation(format!("invalid IANA timezone '{timezone}'")))?;
    // `cron` crate expects 6 or 7 fields (sec min hour dom month dow [year]); prepend "0 "
    let six_field = format!("0 {trimmed}");
    let schedule = Schedule::from_str(&six_field)
        .map_err(|e| DomainError::validation(format!("invalid 5-field cron schedule: {e}")))?;
    Ok((schedule, tz))
}

pub fn next_fire_utc(
    expr: &str,
    timezone: &str,
    after: DateTime<Utc>,
) -> DomainResult<DateTime<Utc>> {
    let (schedule, tz) = validate_cron_schedule(expr, timezone)?;
    let local_after = after.with_timezone(&tz);
    let next = schedule
        .after(&local_after)
        .next()
        .ok_or_else(|| DomainError::validation("cron schedule never fires"))?;
    Ok(next.with_timezone(&Utc))
}

/// Safe sandboxed cron message template renderer supporting Cobordum's trigger variables:
/// `{{.trigger.name}}`, `{{.trigger.fired_at}}`, `{{.trigger.last_fired_at}}`, `{{.trigger.local_date}}`.
pub fn render_cron_template(
    template: &str,
    trigger_name: &str,
    due_at: DateTime<Utc>,
    last_fired_at: Option<DateTime<Utc>>,
    timezone: &str,
) -> DomainResult<String> {
    if template.len() > MAX_TEMPLATE_BYTES {
        return Err(DomainError::validation(
            "cron message template exceeds 64 KiB",
        ));
    }
    if template.contains('\0') {
        return Err(DomainError::validation(
            "cron message template cannot contain NUL bytes",
        ));
    }
    if template.contains("{{template") || template.contains("{{block") {
        return Err(DomainError::validation(
            "nested template/block directives are forbidden in cron templates",
        ));
    }
    let tz: Tz = timezone.parse().unwrap_or(chrono_tz::UTC);
    let local_date = due_at.with_timezone(&tz).format("%Y-%m-%d").to_string();
    let fired_at = due_at.to_rfc3339();
    let last_fired = last_fired_at.map(|t| t.to_rfc3339()).unwrap_or_default();

    let rendered = template
        .replace("{{.trigger.name}}", trigger_name)
        .replace("{{ .trigger.name }}", trigger_name)
        .replace("{{.trigger.fired_at}}", &fired_at)
        .replace("{{ .trigger.fired_at }}", &fired_at)
        .replace("{{.trigger.last_fired_at}}", &last_fired)
        .replace("{{ .trigger.last_fired_at }}", &last_fired)
        .replace("{{.trigger.local_date}}", &local_date)
        .replace("{{ .trigger.local_date }}", &local_date);

    if rendered.len() > MAX_TEMPLATE_BYTES {
        return Err(DomainError::validation(
            "rendered cron message exceeds 64 KiB",
        ));
    }
    Ok(rendered)
}

pub fn cron_idempotency_key(trigger_id: PublicId, due_at: DateTime<Utc>) -> String {
    format!(
        "cron_trigger:{}:{}",
        trigger_id.encode(),
        due_at.to_rfc3339()
    )
}
