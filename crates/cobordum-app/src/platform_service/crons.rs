//! Schedule definitions are project resources. All writers take the project
//! lock and change the exact live row rather than saving a stale preview.
use super::*;
use crate::agent_runtime_service::Replay;
use cobordum_domain::error::ErrorCode;
use cobordum_domain::identity::resource_name;
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn enabled() -> bool {
    true
}
fn utc() -> String {
    "UTC".into()
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CronDraft {
    pub name: String,
    #[serde(rename = "cron", alias = "schedule")]
    pub schedule: String,
    #[serde(default = "utc")]
    pub timezone: String,
    pub message_template: Option<String>,
    pub target: CronTriggerTarget,
    #[serde(default = "enabled")]
    pub enabled: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CronPatch {
    pub name: Option<String>,
    #[serde(rename = "cron", alias = "schedule")]
    pub schedule: Option<String>,
    pub timezone: Option<String>,
    pub message_template: Option<String>,
    pub enabled: Option<bool>,
    pub target: Option<CronTargetEdit>,
}

/// The target ID is immutable. On an update, omitting delivery_mode must
/// preserve an existing steering target instead of applying create defaults.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CronTargetEdit {
    Agent {
        agent_id: PublicId,
        delivery_mode: Option<String>,
    },
    Profile {
        agent_profile_id: PublicId,
        agent_name: Option<String>,
    },
    Integration {
        integration_id: PublicId,
        agent_profile_id: Option<PublicId>,
        settings: Value,
    },
}

impl CronTargetEdit {
    fn apply(self, current: &mut CronTriggerTarget) -> DomainResult<()> {
        match (current, self) {
            (
                CronTriggerTarget::Agent {
                    agent_id,
                    delivery_mode,
                },
                Self::Agent {
                    agent_id: id,
                    delivery_mode: mode,
                },
            ) if *agent_id == id => {
                if let Some(mode) = mode {
                    *delivery_mode = mode
                }
            }
            (
                CronTriggerTarget::Profile {
                    agent_profile_id,
                    agent_name,
                },
                Self::Profile {
                    agent_profile_id: id,
                    agent_name: name,
                },
            ) if *agent_profile_id == id => {
                if let Some(name) = name {
                    *agent_name = Some(name)
                }
            }
            (
                CronTriggerTarget::Integration {
                    integration_id,
                    agent_profile_id,
                    settings,
                },
                Self::Integration {
                    integration_id: id,
                    agent_profile_id: profile,
                    settings: config,
                },
            ) if *integration_id == id && (profile.is_none() || *agent_profile_id == profile) => {
                *settings = config
            }
            _ => {
                return Err(DomainError::validation(
                    "cron target type and identity are immutable",
                ));
            }
        }
        Ok(())
    }
}

pub(super) fn missing() -> DomainError {
    DomainError::not_found("cron trigger not found in project")
}

pub(super) fn decode(
    row: &StoredResource,
    org: PublicId,
    project: PublicId,
) -> DomainResult<CronTrigger> {
    let trigger =
        CronTrigger::deserialize(&row.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if row.kind != KIND_CRON_TRIGGER
        || row.org_id.as_ref() != Some(&org.encode())
        || row.project_id.as_ref() != Some(&project.encode())
        || trigger.org_id != org
        || trigger.project_id != project
        || trigger.id.kind() != IdKind::CronTrigger
        || row.id != trigger.id.encode()
    {
        return Err(missing());
    }
    Ok(trigger)
}

pub(super) async fn locked(
    tx: &mut dyn ResourceWritePort,
    org: PublicId,
    project: PublicId,
    id: PublicId,
) -> DomainResult<(StoredResource, CronTrigger)> {
    let row = tx
        .lock(KIND_CRON_TRIGGER, &id.encode())
        .await?
        .ok_or_else(missing)?;
    let trigger = decode(&row, org, project)?;
    Ok((row, trigger))
}

pub(crate) fn record(
    trigger: &CronTrigger,
    prior: Option<&StoredResource>,
) -> DomainResult<StoredResource> {
    let mut payload =
        serde_json::to_value(trigger).map_err(|e| DomainError::internal(e.to_string()))?;
    for key in ["last_run_id", "scheduled_by_agent_id", "initial_taint"] {
        if let Some(value) = prior.and_then(|row| row.payload.get(key)) {
            payload[key] = value.clone();
        }
    }
    Ok(StoredResource {
        id: trigger.id.encode(),
        org_id: Some(trigger.org_id.encode()),
        project_id: Some(trigger.project_id.encode()),
        parent_id: Some(trigger.project_id.encode()),
        kind: KIND_CRON_TRIGGER.into(),
        name: Some(trigger.name.clone()),
        state: Some(
            if trigger.enabled {
                "enabled"
            } else {
                "disabled"
            }
            .into(),
        ),
        payload,
        created_at: trigger.created_at,
        updated_at: trigger.updated_at,
        deleted_at: None,
    })
}

async fn check_name(tx: &mut dyn ResourceWritePort, trigger: &CronTrigger) -> DomainResult<()> {
    let rows = tx
        .list(
            KIND_CRON_TRIGGER,
            ResourceFilter {
                org_id: Some(&trigger.org_id.encode()),
                project_id: Some(&trigger.project_id.encode()),
                ..Default::default()
            },
        )
        .await?;
    if rows
        .iter()
        .any(|r| r.id != trigger.id.encode() && r.name.as_ref() == Some(&trigger.name))
    {
        return Err(DomainError::conflict(
            "cron trigger name already exists in project",
        ));
    }
    Ok(())
}

pub(super) async fn scoped_target(
    tx: &mut dyn ResourceWritePort,
    trigger: &CronTrigger,
    id: PublicId,
) -> DomainResult<StoredResource> {
    let kind = match id.kind() {
        IdKind::Agent => KIND_AGENT,
        IdKind::AgentProfile => KIND_AGENT_PROFILE,
        IdKind::Integration => KIND_INTEGRATION,
        _ => return Err(DomainError::validation("invalid cron target ID type")),
    };
    tx.lock(kind, &id.encode())
        .await?
        .filter(|r| {
            r.org_id.as_ref() == Some(&trigger.org_id.encode())
                && r.project_id.as_ref() == Some(&trigger.project_id.encode())
                && r.id == id.encode()
                && r.payload["id"] == r.id
                && r.payload["org_id"] == trigger.org_id.encode()
                && r.payload["project_id"] == trigger.project_id.encode()
        })
        .ok_or_else(|| DomainError::not_found("cron target not found in project"))
}

fn validate_settings(value: &Value) -> DomainResult<()> {
    // The trigger may carry action settings only. Network destinations
    // and credentials belong to the separately managed integration.
    let settings = value.as_object().ok_or_else(|| {
        DomainError::validation("integration schedule settings must be an object")
    })?;
    if settings.keys().any(|k| {
        matches!(
            k.to_ascii_lowercase().as_str(),
            "webhook_url" | "endpoint_url" | "api_base_url" | "headers"
        ) || Integration::CREDENTIAL_FIELDS
            .iter()
            .any(|f| f.eq_ignore_ascii_case(k))
    }) {
        return Err(DomainError::validation(
            "configure the destination and credentials on the integration",
        ));
    }
    Ok(())
}

pub(super) async fn checked_target(
    tx: &mut dyn ResourceWritePort,
    trigger: &mut CronTrigger,
) -> DomainResult<StoredResource> {
    // Keep the request fingerprint intact. Normalize the materialized target
    // here, including when a schedule saved by an older binary fires.
    if let CronTriggerTarget::Profile {
        agent_name: Some(name),
        ..
    } = &mut trigger.target
    {
        *name = resource_name(name)?;
    }
    let bad = || DomainError::validation("invalid cron target or delivery mode");
    match &trigger.target {
        CronTriggerTarget::Agent {
            agent_id,
            delivery_mode,
        } => {
            if agent_id.kind() != IdKind::Agent
                || !matches!(delivery_mode.as_str(), "queued" | "steering")
            {
                return Err(bad());
            }
            let row = scoped_target(tx, trigger, *agent_id).await?;
            if row.state.as_deref() != Some("active") {
                return Err(DomainError::conflict("cron target agent is archived"));
            }
            Ok(row)
        }
        CronTriggerTarget::Profile {
            agent_profile_id, ..
        } => {
            if agent_profile_id.kind() != IdKind::AgentProfile {
                return Err(bad());
            }
            scoped_target(tx, trigger, *agent_profile_id).await
        }
        CronTriggerTarget::Integration {
            integration_id,
            agent_profile_id,
            settings,
        } => {
            if integration_id.kind() != IdKind::Integration {
                return Err(bad());
            }
            validate_settings(settings)?;
            if let Some(id) = agent_profile_id {
                if id.kind() != IdKind::AgentProfile {
                    return Err(bad());
                }
                scoped_target(tx, trigger, *id).await?;
            }
            let row = scoped_target(tx, trigger, *integration_id).await?;
            let integration = Integration::deserialize(&row.payload)
                .map_err(|e| DomainError::internal(e.to_string()))?;
            if !integration.kind.supports_schedule() {
                return Err(DomainError::validation(
                    "integration does not support schedules",
                ));
            }
            if !integration.enabled || !integration.connected {
                return Err(DomainError::conflict("cron integration is unavailable"));
            }
            if !["webhook_url", "endpoint_url"]
                .iter()
                .any(|key| integration.settings[*key].is_string())
            {
                return Err(DomainError::validation(
                    "a scheduled integration requires a configured webhook endpoint",
                ));
            }
            Ok(row)
        }
    }
}

fn schedule(trigger: &mut CronTrigger, now: DateTime<Utc>, replan: bool) -> DomainResult<()> {
    let next = next_fire_utc(&trigger.schedule, &trigger.timezone, now)?;
    if replan {
        trigger.next_fire_at = trigger.enabled.then_some(next)
    }
    if trigger.message_template.trim().is_empty()
        && !matches!(trigger.target, CronTriggerTarget::Integration { .. })
    {
        return Err(DomainError::validation(
            "an agent or profile trigger requires a nonempty message_template",
        ));
    }
    render_cron_template(
        &trigger.message_template,
        &trigger.name,
        trigger.next_fire_at.unwrap_or(next),
        trigger.last_fired_at,
        &trigger.timezone,
    )?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct Created {
    id: PublicId,
    fingerprint: String,
}

/// Keep the delivery pointer paired with the read snapshot. Only selected
/// results need a delivery lookup after filtering and keyset pagination.
#[derive(Debug)]
pub struct CronSnapshot {
    pub trigger: CronTrigger,
    last_run_id: Option<String>,
}

impl CronSnapshot {
    fn new(trigger: CronTrigger, row: &StoredResource) -> Self {
        Self {
            trigger,
            last_run_id: row.payload["last_run_id"].as_str().map(str::to_owned),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CronLastRun {
    pub state: &'static str,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub failure_message: Option<&'static str>,
}

impl PlatformService {
    pub async fn list_crons(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
    ) -> DomainResult<Vec<CronSnapshot>> {
        self.auth_org.get_project(ctx, org, project).await?;
        self.deps
            .resources
            .list(
                KIND_CRON_TRIGGER,
                Some(&org.encode()),
                Some(&project.encode()),
                None,
                false,
            )
            .await?
            .iter()
            .map(|row| Ok(CronSnapshot::new(decode(row, org, project)?, row)))
            .collect()
    }
    pub async fn get_cron(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
    ) -> DomainResult<CronSnapshot> {
        self.auth_org.get_project(ctx, org, project).await?;
        let row = self
            .deps
            .resources
            .get(KIND_CRON_TRIGGER, &id.encode())
            .await?
            .ok_or_else(missing)?;
        Ok(CronSnapshot::new(decode(&row, org, project)?, &row))
    }
    pub async fn cron_last_run(
        &self,
        ctx: &AuthContext,
        snapshot: &CronSnapshot,
    ) -> DomainResult<Option<CronLastRun>> {
        let t = &snapshot.trigger;
        ctx.require_project(t.org_id, t.project_id, Action::ProjectRead)?;
        let (CronTriggerTarget::Integration { integration_id, .. }, Some(id)) =
            (&t.target, &snapshot.last_run_id)
        else {
            return Ok(None);
        };
        let Some(row) = self
            .deps
            .resources
            .get(CRON_DELIVERY, id)
            .await?
            .filter(|r| {
                r.name.as_ref() == Some(&t.id.encode())
                    && r.org_id.as_ref() == Some(&t.org_id.encode())
                    && r.project_id.as_ref() == Some(&t.project_id.encode())
                    && r.parent_id.as_ref() == Some(&integration_id.encode())
            })
        else {
            return Ok(None);
        };
        let (state, failure_message) = match row.state.as_deref() {
            Some("pending") => ("queued", None),
            Some("sending") => ("processing", None),
            Some("delivered") => ("completed", None),
            Some("canceled") => ("failed", Some("Integration unavailable at delivery")),
            _ => ("failed", Some("Integration delivery failed")),
        };
        Ok(Some(CronLastRun {
            state,
            created_at: row.created_at,
            updated_at: row.updated_at,
            failure_message,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_cron_trigger(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        name: &str,
        schedule: &str,
        timezone: &str,
        message_template: &str,
        target: CronTriggerTarget,
    ) -> DomainResult<CronTrigger> {
        Ok(self
            .save_cron(
                ctx,
                org,
                project,
                CronDraft {
                    name: name.into(),
                    schedule: schedule.into(),
                    timezone: timezone.into(),
                    message_template: Some(message_template.into()),
                    target,
                    enabled: true,
                },
                None,
            )
            .await?
            .0
            .trigger)
    }

    pub async fn save_cron(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        mut draft: CronDraft,
        key: Option<&str>,
    ) -> DomainResult<(CronSnapshot, bool)> {
        let replay = Replay::new(ctx, org, project, "crons/create", key)?;
        draft.name = resource_name(&draft.name)?;
        draft.schedule = draft.schedule.trim().to_owned();
        let fingerprint = hex::encode(Sha256::digest(
            serde_json::to_vec(&draft).map_err(|e| DomainError::internal(e.to_string()))?,
        ));
        let (mut tx, _) = self
            .auth_org
            .project_write(ctx, org, project, Action::ProjectManage)
            .await?;
        if let Some(saved) = replay.locked::<Created>(&mut *tx).await? {
            if saved.fingerprint != fingerprint {
                return Err(DomainError::new(
                    ErrorCode::IdempotencyKeyConflict,
                    "cron key already used with a different request",
                ));
            }
            let (row, trigger) = locked(&mut *tx, org, project, saved.id).await?;
            return Ok((CronSnapshot::new(trigger, &row), false));
        }
        let now = self.deps.clock.now();
        let mut trigger = CronTrigger {
            id: PublicId::new(IdKind::CronTrigger),
            org_id: org,
            project_id: project,
            name: draft.name,
            schedule: draft.schedule,
            timezone: draft.timezone,
            message_template: draft.message_template.unwrap_or_default(),
            target: draft.target,
            enabled: draft.enabled,
            next_fire_at: None,
            last_fired_at: None,
            failure_report: None,
            created_at: now,
            updated_at: now,
        };
        schedule(&mut trigger, now, true)?;
        checked_target(&mut *tx, &mut trigger).await?;
        check_name(&mut *tx, &trigger).await?;
        tx.insert(&record(&trigger, None)?).await?;
        replay
            .stage(
                &mut *tx,
                &Created {
                    id: trigger.id,
                    fingerprint,
                },
                now,
            )
            .await?;
        tx.commit().await?;
        Ok((
            CronSnapshot {
                trigger,
                last_run_id: None,
            },
            true,
        ))
    }

    pub async fn update_cron(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
        patch: CronPatch,
    ) -> DomainResult<CronSnapshot> {
        let (mut tx, _) = self
            .auth_org
            .project_write(ctx, org, project, Action::ProjectManage)
            .await?;
        let (row, mut trigger) = locked(&mut *tx, org, project, id).await?;
        let before = (
            trigger.enabled,
            trigger.schedule.clone(),
            trigger.timezone.clone(),
        );
        let target_edited = patch.target.is_some();
        if let Some(value) = patch.name {
            trigger.name = resource_name(&value)?;
            check_name(&mut *tx, &trigger).await?;
        }
        if let Some(value) = patch.message_template {
            trigger.message_template = value;
        }
        if let Some(value) = patch.timezone {
            trigger.timezone = value;
        }
        if let Some(value) = patch.schedule {
            trigger.schedule = value.trim().to_owned();
        }
        if let Some(value) = patch.enabled {
            trigger.enabled = value;
        }
        if let Some(edit) = patch.target {
            edit.apply(&mut trigger.target)?;
        }
        let replan = before.0 != trigger.enabled
            || before.1 != trigger.schedule
            || before.2 != trigger.timezone;
        let now = self.deps.clock.now();
        schedule(&mut trigger, now, replan)?;
        if trigger.enabled || target_edited {
            checked_target(&mut *tx, &mut trigger).await?;
        }
        trigger.updated_at = now.max(trigger.updated_at);
        tx.replace(&row, &record(&trigger, Some(&row))?).await?;
        tx.commit().await?;
        Ok(CronSnapshot::new(trigger, &row))
    }

    pub async fn delete_cron(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
    ) -> DomainResult<()> {
        let (mut tx, _) = self
            .auth_org
            .project_write(ctx, org, project, Action::ProjectManage)
            .await?;
        let (row, _) = locked(&mut *tx, org, project, id).await?;
        tx.remove(&row, self.deps.clock.now()).await?;
        tx.commit().await
    }
}
