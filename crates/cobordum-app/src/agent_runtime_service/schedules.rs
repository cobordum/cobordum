//! Scheduling tools manage agent-created work. The ownership marker is set
//! on the server's resource row and cannot be supplied in a content block.
use super::*;
use crate::platform_service::{KIND_CRON_TRIGGER, crons};
use cobordum_domain::cron::{CronTrigger, CronTriggerTarget, Reminder};
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};
use serde_json::{Value, json};

fn mine(row: &StoredResource, agent: &AgentRecord) -> bool {
    row.org_id.as_ref() == Some(&agent.org_id.encode())
        && row.project_id.as_ref() == Some(&agent.project_id.encode())
        && row.payload["scheduled_by_agent_id"] == agent.id.encode()
        && match row.kind.as_str() {
            KIND_AGENT_INPUT => {
                row.parent_id.as_ref() == Some(&agent.id.encode())
                    && row.payload["agent_id"] == agent.id.encode()
                    && row.state.as_deref() == Some("scheduled")
            }
            KIND_CRON_TRIGGER => {
                row.payload["target"]["type"] == "agent"
                    && row.payload["target"]["agent_id"] == agent.id.encode()
            }
            _ => false,
        }
}

impl AgentRuntimeService {
    pub(super) async fn schedule_tool(
        &self,
        agent: &AgentRecord,
        tc: &ToolCallRecord,
        caller: TaintLevel,
    ) -> DomainResult<(String, Option<Value>, TaintLevel)> {
        let fields = tc
            .input
            .as_object()
            .ok_or_else(|| DomainError::validation("expected scheduling arguments"))?;
        let mut tx = self.lock_tree(agent).await?;
        let current = tx
            .lock(KIND_AGENT, &agent.id.encode())
            .await?
            .filter(|r| {
                r.org_id.as_ref() == Some(&agent.org_id.encode())
                    && r.project_id.as_ref() == Some(&agent.project_id.encode())
                    && r.state.as_deref() == Some("active")
                    && r.payload["current_config_id"] == agent.current_config_id.encode()
            })
            .ok_or_else(|| DomainError::conflict("scheduling agent changed or was archived"))?;
        let live = AgentRecord::deserialize(&current.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let taint = live.taint_level.join(caller).join(tc.taint);
        let now = self.deps.clock.now();
        let data = match tc.name.as_str() {
            "list_scheduled_messages" if fields.is_empty() => list(&mut *tx, &live).await?,
            "create_scheduled_message" => {
                self.create_reminder(&mut *tx, &live, tc, taint, now)
                    .await?
            }
            "delete_scheduled_message" if fields.len() == 1 => {
                let id = fields
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| DomainError::validation("expected a reminder id"))?;
                let id = PublicId::parse_any(id)?;
                cancel(&mut *tx, &live, id, now).await?;
                json!({"id":id,"deleted":true})
            }
            _ => return Err(DomainError::validation("invalid scheduling arguments")),
        };
        tx.commit().await?;
        Ok((data.to_string(), Some(data), taint))
    }

    // One stable ID per tool call. A retry cannot create a second reminder.
    async fn create_reminder(
        &self,
        tx: &mut dyn ResourceWritePort,
        live: &AgentRecord,
        tc: &ToolCallRecord,
        taint: TaintLevel,
        now: DateTime<Utc>,
    ) -> DomainResult<Value> {
        let call = tc.id;
        let id = PublicId::from_uuid(IdKind::CronTrigger, call.uuid())?;
        let name = format!("reminder-{id}");
        let data = match Reminder::parse(&tc.input, now, &name)? {
            Reminder::Recurring {
                message,
                schedule,
                timezone,
                next_fire_at,
            } => {
                let trigger = CronTrigger {
                    id,
                    org_id: live.org_id,
                    project_id: live.project_id,
                    name,
                    schedule,
                    timezone,
                    message_template: message,
                    target: CronTriggerTarget::Agent {
                        agent_id: live.id,
                        delivery_mode: "queued".into(),
                    },
                    enabled: true,
                    next_fire_at: Some(next_fire_at),
                    last_fired_at: None,
                    failure_report: None,
                    created_at: now,
                    updated_at: now,
                };

                stage_recurring(tx, live, &trigger, taint).await?;
                json!({"id":id,"kind":"cron","schedule":trigger.schedule,"timezone":trigger.timezone,"next_fire_at":trigger.next_fire_at})
            }
            Reminder::Once { message, at } => {
                let mut input = self.content_input(
                    live,
                    vec![ContentBlock::Text {
                        text: message,
                        metadata: Some(json!({"scheduled_by_agent":true})),
                    }],
                    AgentInputDeliveryMode::Queued,
                    None,
                    None,
                    Some(at),
                    taint,
                )?;
                if at <= input.created_at {
                    return Err(DomainError::validation("scheduled time has passed"));
                }
                input.id = PublicId::from_uuid(IdKind::AgentInput, call.uuid())?;
                let mut row = Self::input_resource(&input, None, false)?;
                row.payload["scheduled_by_agent_id"] = json!(live.id);
                tx.stage_input(row, MAX_SCHEDULED_AGENT_CONTENT_INPUTS, Vec::new(), &mut [])
                    .await?;
                json!({"id":input.id,"kind":"one_time","scheduled_for":at,"state":"scheduled"})
            }
        };
        Ok(data)
    }
}

async fn stage_recurring(
    tx: &mut dyn ResourceWritePort,
    live: &AgentRecord,
    trigger: &CronTrigger,
    taint: TaintLevel,
) -> DomainResult<()> {
    let rows = tx
        .list(
            KIND_CRON_TRIGGER,
            ResourceFilter {
                org_id: Some(&live.org_id.encode()),
                project_id: Some(&live.project_id.encode()),
                ..Default::default()
            },
        )
        .await?;
    if rows.iter().filter(|r| mine(r, live)).count() >= MAX_SELF_SCHEDULED_CRONS {
        return Err(DomainError::conflict("self-scheduled cron limit reached"));
    }
    if rows.iter().any(|r| r.name.as_ref() == Some(&trigger.name)) {
        return Err(DomainError::conflict("schedule already exists"));
    }
    let mut row = crons::record(trigger, None)?;
    row.payload["scheduled_by_agent_id"] = json!(live.id);
    row.payload["initial_taint"] = json!(taint);
    tx.insert(&row).await?;

    Ok(())
}

async fn cancel(
    tx: &mut dyn ResourceWritePort,
    live: &AgentRecord,
    id: PublicId,
    now: DateTime<Utc>,
) -> DomainResult<()> {
    let kind = match id.kind() {
        IdKind::AgentInput => KIND_AGENT_INPUT,
        IdKind::CronTrigger => KIND_CRON_TRIGGER,
        _ => return Err(DomainError::validation("expected a schedule or input id")),
    };
    let row = tx
        .lock(kind, &id.encode())
        .await?
        .filter(|r| mine(r, live))
        .ok_or_else(|| DomainError::not_found("reminder not found"))?;
    if kind == KIND_CRON_TRIGGER {
        tx.remove(&row, now).await?;
    } else {
        let mut canceled = row.clone();
        canceled.state = Some("canceled".into());
        canceled.payload["state"] = json!("canceled");
        canceled.updated_at = now;
        tx.replace(&row, &canceled).await?;
    }

    Ok(())
}

async fn list(tx: &mut dyn ResourceWritePort, agent: &AgentRecord) -> DomainResult<Value> {
    let org = agent.org_id.encode();
    let project = agent.project_id.encode();
    let filter = ResourceFilter {
        org_id: Some(&org),
        project_id: Some(&project),
        ..Default::default()
    };
    let inputs = tx
        .list(
            KIND_AGENT_INPUT,
            ResourceFilter {
                parent_id: Some(&agent.id.encode()),
                state: Some("scheduled"),
                ..filter
            },
        )
        .await?;
    let once = inputs
        .into_iter()
        .filter(|r| mine(r, agent))
        .map(|r| {
            json!({
                "id":r.id,"kind":"one_time","scheduled_for":r.payload["scheduled_for"],
                "content_blocks":r.payload["content_blocks"],"created_at":r.created_at
            })
        })
        .collect::<Vec<_>>();
    let rows = tx.list(KIND_CRON_TRIGGER, filter).await?;
    let recurring=rows.into_iter().filter(|r|mine(r,agent)).map(|r| {
        json!({
            "id":r.id,"kind":"cron","schedule":r.payload["schedule"],"timezone":r.payload["timezone"],
            "message":r.payload["message_template"],"next_fire_at":r.payload["next_fire_at"],"enabled":r.payload["enabled"]
        })
    }).collect::<Vec<_>>();
    Ok(json!({"scheduled_messages":once,"cron_schedules":recurring}))
}
