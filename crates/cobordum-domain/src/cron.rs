use crate::error::{DomainError, DomainResult};
use crate::public_id::PublicId;
use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use cron::Schedule;
use serde::{Deserialize, Serialize};
use std::str::FromStr;

mod reminders;
pub use reminders::{MAX_SELF_DELAY_SECONDS, Reminder};

pub const MAX_TEMPLATE_BYTES: usize = 64 * 1024;

fn queued() -> String {
    "queued".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CronTriggerTarget {
    Agent {
        agent_id: PublicId,
        #[serde(default = "queued")]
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

impl CronTrigger {
    /// Apply to a private copy and commit it together with the actual work.
    /// A manual admission never consumes a pending scheduled occurrence.
    pub fn record_firing(
        &mut self,
        now: DateTime<Utc>,
        scheduled_for: Option<DateTime<Utc>>,
    ) -> DomainResult<()> {
        if let Some(due) = scheduled_for {
            if !self.enabled || self.next_fire_at != Some(due) || due > now {
                return Err(DomainError::conflict("schedule changed or is not yet due"));
            }
            // Coalesce missed times. Anchor the message to the oldest, then
            // plan the next occurrence strictly after the scheduler's clock.
            self.next_fire_at = calendar::following(&self.schedule, &self.timezone, now)?;
            self.enabled = self.next_fire_at.is_some();
        }
        self.last_fired_at = Some(now);
        self.failure_report = None;
        self.updated_at = now.max(self.updated_at);
        Ok(())
    }
}

mod calendar;
pub use calendar::{next_fire_utc, validate_cron_schedule};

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
    let tz = calendar::parse_timezone(timezone)?;
    let local_date = due_at.with_timezone(&tz).format("%Y-%m-%d").to_string();
    let fired_at = due_at.to_rfc3339();
    let last_fired = last_fired_at.map(|t| t.to_rfc3339()).unwrap_or_default();
    let mut rendered = String::with_capacity(template.len());
    let mut rest = template;
    let mut append = |text: &str| -> DomainResult<()> {
        if text.len() > MAX_TEMPLATE_BYTES - rendered.len() {
            return Err(DomainError::validation(
                "rendered cron message exceeds 64 KiB",
            ));
        }
        rendered.push_str(text);
        Ok(())
    };
    // Visit the template once. Never interpret braces from substituted data.
    while let Some((literal, tail)) = rest.split_once("{{") {
        append(literal)?;
        let (expression, remainder) = tail
            .split_once("}}")
            .ok_or_else(|| DomainError::validation("unterminated cron template expression"))?;
        let text = match expression.trim() {
            ".trigger.name" | "trigger_name" => trigger_name,
            ".trigger.fired_at" => &fired_at,
            ".trigger.last_fired_at" => &last_fired,
            ".trigger.local_date" => &local_date,
            _ => return Err(DomainError::validation("unknown cron template expression")),
        };
        append(text)?;
        rest = remainder;
    }
    append(rest)?;
    Ok(rendered)
}

pub fn cron_idempotency_key(trigger_id: PublicId, due_at: DateTime<Utc>) -> String {
    format!(
        "cron_trigger:{}:{}",
        trigger_id.encode(),
        due_at.to_rfc3339()
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
