//! Automatic and manual firings have one admission path. The trigger, optional
//! profile launch, queue entry and replay record commit before any dispatch.
use super::crons::{checked_target, decode, locked, record};
use super::*;
use crate::agent_runtime_service::Replay;
use crate::auth_org_service::KIND_ORG;
use cobordum_domain::error::ErrorCode;
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};
use serde_json::json;

pub(crate) const CRON_DELIVERY: &str = "cron_delivery";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CronRun {
    pub cron_trigger_id: PublicId,
    pub status: String,
    pub agent_id: Option<PublicId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_input_id: Option<PublicId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integration_id: Option<PublicId>,
    pub last_fired_at: DateTime<Utc>,
    pub next_fire_at: Option<DateTime<Utc>>,
}

enum Dispatch {
    Input(AgentInputRecord),
    Delivery(StoredResource),
    AlreadyAdmitted,
}

impl Dispatch {
    async fn start(self, service: &PlatformService) {
        match self {
            Self::Input(input) => service.runtime.dispatch_async(input).await,
            Self::Delivery(job) => {
                service.runtime.try_start_delivery(job);
            }
            Self::AlreadyAdmitted => {}
        }
    }
}

impl PlatformService {
    pub async fn run_cron(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
        key: Option<&str>,
    ) -> DomainResult<CronRun> {
        let replay = Replay::new(ctx, org, project, &format!("crons/{id}/run"), key)?;
        let (mut tx, _) = self
            .auth_org
            .project_write(ctx, org, project, Action::AgentOperate)
            .await?;
        let (row, trigger) = locked(&mut *tx, org, project, id).await?;
        if let Some(result) = replay.locked::<CronRun>(&mut *tx).await? {
            return Ok(result);
        }
        let now = self.deps.clock.now();
        let (result, work) = stage_occurrence(&mut *tx, &row, trigger, None, now).await?;
        replay.stage(&mut *tx, &result, now).await?;
        tx.commit().await?;
        work.start(self).await;
        Ok(result)
    }

    pub(super) async fn maint_fire_due_cron_triggers(
        &self,
        now: DateTime<Utc>,
    ) -> DomainResult<usize> {
        let mut rows = StateRows::new(self.deps.resources.as_ref(), KIND_CRON_TRIGGER, "enabled");
        let mut fired = 0;
        while let Some(row) = rows.next().await? {
            let Ok(trigger) = CronTrigger::deserialize(&row.payload) else {
                continue;
            };
            let Some(due) = trigger.next_fire_at else {
                continue;
            };
            if !trigger.enabled
                || due > now
                || decode(&row, trigger.org_id, trigger.project_id).is_err()
            {
                continue;
            }
            match self.fire_occurrence(&row, trigger.clone(), due, now).await {
                Ok(true) => fired += 1,
                Ok(false) => {} // another scheduler or edit took precedence
                Err(error) => {
                    let mut failed = trigger;
                    let retry = matches!(
                        error.code,
                        ErrorCode::AgentBacklogFull
                            | ErrorCode::InternalError
                            | ErrorCode::StateTransitionConflict
                            | ErrorCode::ServiceUnavailable
                    );
                    failed.failure_report = Some(json!({
                        "code":format!("{:?}",error.code),"message":error.message,"failed_at":now,"will_retry":retry
                    }));
                    if !retry {
                        failed.next_fire_at =
                            next_fire_utc(&failed.schedule, &failed.timezone, now).ok();
                        failed.enabled = failed.next_fire_at.is_some();
                    }
                    failed.updated_at = now.max(failed.updated_at);
                    let update = record(&failed, Some(&row))?;
                    self.deps
                        .resources
                        .compare_and_write(vec![(Some(row), update)])
                        .await?;
                }
            }
        }
        Ok(fired)
    }

    async fn fire_occurrence(
        &self,
        row: &StoredResource,
        trigger: CronTrigger,
        due: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> DomainResult<bool> {
        let mut tx = self.deps.resources.begin_resource_write().await?;
        if tx.lock(KIND_ORG, &trigger.org_id.encode()).await?.is_none()
            || !tx
                .lock(KIND_PROJECT, &trigger.project_id.encode())
                .await?
                .is_some_and(|p| p.org_id == row.org_id && p.state.as_deref() == Some("active"))
            || tx.lock(KIND_CRON_TRIGGER, &row.id).await?.as_ref() != Some(row)
        {
            return Ok(false);
        }
        let (_, work) = stage_occurrence(&mut *tx, row, trigger, Some(due), now).await?;
        tx.commit().await?;
        work.start(self).await;
        Ok(true)
    }
}

async fn stage_occurrence(
    tx: &mut dyn ResourceWritePort,
    row: &StoredResource,
    mut trigger: CronTrigger,
    scheduled: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> DomainResult<(CronRun, Dispatch)> {
    let due = scheduled.unwrap_or(now);
    let rendered = render_cron_template(
        &trigger.message_template,
        &trigger.name,
        due,
        trigger.last_fired_at,
        &trigger.timezone,
    )?;
    let target = checked_target(tx, &mut trigger).await?;
    trigger.record_firing(now, scheduled)?;
    let key = if scheduled.is_some() {
        cron_idempotency_key(trigger.id, due)
    } else {
        format!("manual:{}:{}", trigger.id, Uuid::new_v4())
    };
    let mut update = record(&trigger, Some(row))?;
    let mut result = CronRun {
        cron_trigger_id: trigger.id,
        status: "fired".into(),
        agent_id: None,
        agent_input_id: None,
        integration_id: None,
        last_fired_at: now,
        next_fire_at: trigger.next_fire_at,
    };
    let (agent_id, delivery_mode, launch) = match &trigger.target {
        CronTriggerTarget::Agent {
            agent_id,
            delivery_mode,
        } => {
            let mode = if delivery_mode == "steering" {
                AgentInputDeliveryMode::Steering
            } else {
                AgentInputDeliveryMode::Queued
            };
            (*agent_id, mode, None)
        }
        CronTriggerTarget::Profile { agent_name, .. } => {
            // A legacy scheduler could crash after inserting the input but
            // before updating the trigger. Never launch another agent for it.
            if scheduled.is_some()
                && let Some(input) = tx
                    .list(
                        KIND_AGENT_INPUT,
                        ResourceFilter {
                            org_id: row.org_id.as_deref(),
                            project_id: row.project_id.as_deref(),
                            name: Some(&key),
                            ..Default::default()
                        },
                    )
                    .await?
                    .first()
            {
                if input
                    .payload
                    .pointer("/content_blocks/0/metadata/cron_trigger_id")
                    .and_then(|v| v.as_str())
                    != Some(&row.id)
                {
                    return Err(DomainError::new(
                        ErrorCode::IdempotencyKeyConflict,
                        "cron input key already used",
                    ));
                }
                tx.replace(row, &update).await?;
                return Ok((result, Dispatch::AlreadyAdmitted));
            }
            let profile = AgentProfile::deserialize(&target.payload)
                .map_err(|e| DomainError::internal(e.to_string()))?;
            let aid = PublicId::new(IdKind::Agent);
            let agent = profile_agent(tx, aid, profile, agent_name.clone(), now).await?;
            (aid, AgentInputDeliveryMode::Queued, Some((target, agent)))
        }
        CronTriggerTarget::Integration {
            integration_id,
            agent_profile_id,
            settings,
        } => {
            let job = StoredResource {
                id: key.clone(),
                kind: CRON_DELIVERY.into(),
                org_id: row.org_id.clone(),
                project_id: row.project_id.clone(),
                parent_id: Some(integration_id.encode()),
                name: Some(trigger.id.encode()),
                state: Some("pending".into()),
                payload: json!({"attempts":0,"source":{"type":"cron","body":{
                    "trigger_id":trigger.id,"trigger_name":trigger.name,"integration_id":integration_id,
                    "agent_profile_id":agent_profile_id,"idempotency_key":key,"message":rendered,"settings":settings,"fired_at":due
                }}}),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            };
            update.payload["last_run_id"] = json!(job.id);
            tx.insert(&job).await?;
            tx.replace(row, &update).await?;
            result.status = "queued".into();
            result.integration_id = Some(*integration_id);
            return Ok((result, Dispatch::Delivery(job)));
        }
    };
    let input = AgentInputRecord {
        id: PublicId::new(IdKind::AgentInput),
        org_id: trigger.org_id,
        project_id: trigger.project_id,
        agent_id,
        input_kind: AgentInputKind::Content,
        delivery_mode,
        state: AgentInputState::Received,
        content_blocks: vec![ContentBlock::Text {
            text: rendered,
            metadata: Some(json!({
                "cron_trigger_id":trigger.id,"cron_trigger_name":trigger.name,
            })),
        }],
        initial_taint: if row.payload.get("scheduled_by_agent_id").is_some() {
            if row.payload["scheduled_by_agent_id"] != agent_id.encode() {
                return Err(DomainError::conflict("self-schedule owner mismatch"));
            }
            TaintLevel::deserialize(&row.payload["initial_taint"])
                .map_err(|_| DomainError::conflict("missing self-schedule provenance"))?
        } else {
            TaintLevel::Trusted
        },
        actor_id: None,
        idempotency_key: Some(key.clone()),
        scheduled_for: scheduled,
        backlog_order: 0,
        created_at: now,
    };
    let resource = StoredResource {
        id: input.id.encode(),
        org_id: row.org_id.clone(),
        project_id: row.project_id.clone(),
        parent_id: Some(agent_id.encode()),
        kind: KIND_AGENT_INPUT.into(),
        name: Some(key),
        state: Some("received".into()),
        payload: serde_json::to_value(&input).map_err(|e| DomainError::internal(e.to_string()))?,
        created_at: now,
        updated_at: now,
        deleted_at: None,
    };
    let saved = tx
        .stage_cron_input(
            (row.clone(), update),
            launch,
            resource,
            MAX_PENDING_AGENT_CONTENT_INPUTS,
        )
        .await?
        .ok_or_else(|| {
            DomainError::new(
                ErrorCode::StateTransitionConflict,
                "cron trigger or profile changed",
            )
        })?;
    let admitted = AgentInputRecord::deserialize(&saved.payload)
        .map_err(|e| DomainError::internal(e.to_string()))?;
    result.agent_id = Some(agent_id);
    result.agent_input_id = Some(admitted.id);
    let dispatch = if admitted.id == input.id {
        Dispatch::Input(admitted)
    } else {
        Dispatch::AlreadyAdmitted
    };
    Ok((result, dispatch))
}

async fn profile_agent(
    tx: &mut dyn ResourceWritePort,
    agent_id: PublicId,
    prof: AgentProfile,
    agent_name: Option<String>,
    now: DateTime<Utc>,
) -> DomainResult<StoredResource> {
    let agent = AgentRecord {
        id: agent_id,
        org_id: prof.org_id,
        project_id: prof.project_id,
        root_agent_id: agent_id,
        parent_agent_id: None,
        subagent_key: None,
        agent_profile_id: Some(prof.id),
        factory_provider_target: None,
        current_config_id: prof.current_config_id,
        state: AgentState::Active,
        activity_state: AgentActivityState::Idle,
        name: agent_name.unwrap_or_else(|| {
            format!(
                "{}-cron",
                prof.name.chars().take(59).collect::<String>().trim()
            )
        }),
        depth: 0,
        turn_counter: 0,
        sandbox_mode_override: None,
        taint_level: TaintLevel::Trusted,
        swarm_run_id: None,
        swarm_max_total_agents: None,
        swarm_max_messages_per_agent: None,
        last_turn_failure: None,
        created_at: now,
        updated_at: now,
        archived_at: None,
    };

    Box::pin(AgentRuntimeService::stage_initial_machines(tx, &agent)).await?;
    AgentRuntimeService::agent_resource(&agent)
}
