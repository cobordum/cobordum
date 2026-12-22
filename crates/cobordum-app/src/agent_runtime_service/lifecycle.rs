//! A live configuration change or control is an attributed durable input.
//! Commit its state, input and sequenced event before notifying consumers.
use super::configuration::{Replay, decode, in_project};
use super::*;
use crate::platform_service::{KIND_MACHINE, KIND_MACHINE_POOL, retire_agent_machines};
use cobordum_domain::identity::ExternalActorParams;
use cobordum_domain::rbac::PrincipalKind;
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};

#[derive(Debug, Default)]
pub struct CancelResult {
    pub event: Option<AgentEvent>,
    pub runtime_cancel_requested: bool,
}

impl CancelResult {
    pub fn affected(&self) -> bool {
        self.event.is_some() || self.runtime_cancel_requested
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct ConfigChange {
    pub(super) previous: PublicId,
    pub(super) current: PublicId,
    pub(super) input: AgentInputRecord,
    pub(super) event: AgentEvent,
}

#[derive(Debug)]
pub struct LiveConfigResult {
    pub config: AgentConfigRecord,
    pub input: AgentInputRecord,
    pub event: AgentEvent,
}

pub(super) struct Termination {
    machine: PublicId,
    runtime: PublicId,
    process: PublicId,
}

pub(super) async fn terminations(
    tx: &mut dyn ResourceWritePort,
    agent: &AgentRecord,
    matches: impl Fn(&StoredResource) -> bool,
) -> DomainResult<Vec<Termination>> {
    let rows = tx
        .list(
            KIND_PROCESS,
            ResourceFilter {
                org_id: Some(&agent.org_id.encode()),
                project_id: Some(&agent.project_id.encode()),
                parent_id: Some(&agent.id.encode()),
                ..Default::default()
            },
        )
        .await?;
    let mut result = Vec::new();
    for row in rows {
        if in_project(&row, agent.org_id, agent.project_id)
            && row.payload["agent_id"] == agent.id.encode()
            && matches(&row)
            && let Some(runtime) = row.payload["runtime_id"].as_str()
            && let Ok(runtime) = PublicId::parse(IdKind::DaemonRuntime, runtime)
            && let Ok(process) = decode::<ProcessRecord>(&row)
            && process.state.is_live()
        {
            result.push(Termination {
                machine: process.machine_id,
                runtime,
                process: process.id,
            });
        }
    }
    Ok(result)
}

impl AgentRuntimeService {
    pub(crate) async fn stop_revoked_processes(&self, rows: Vec<StoredResource>) {
        let stops = rows
            .into_iter()
            .filter_map(|row| {
                let process = decode::<ProcessRecord>(&row).ok()?;
                let runtime =
                    PublicId::parse(IdKind::DaemonRuntime, row.payload["runtime_id"].as_str()?)
                        .ok()?;
                process.state.is_live().then_some(Termination {
                    machine: process.machine_id,
                    runtime,
                    process: process.id,
                })
            })
            .collect();
        self.stop_processes(stops).await;
    }

    pub(super) async fn stop_processes(&self, requests: Vec<Termination>) {
        if requests.is_empty() {
            return;
        }
        let Some(dispatch) = self.get_daemon_dispatch().await else {
            return;
        };
        for request in requests {
            if let Err(e) = dispatch
                .dispatch_message(
                    request.machine,
                    request.runtime,
                    DaemonWsMessage::ProcessTerminate {
                        process_id: request.process,
                    },
                )
                .await
            {
                tracing::warn!(process_id=%request.process, code=?e.code, "daemon termination could not be dispatched");
            }
        }
    }

    pub async fn attached_machines(
        &self,
        ctx: &AuthContext,
        agent: &AgentRecord,
        cfg: &AgentConfigRecord,
    ) -> DomainResult<Vec<Machine>> {
        ctx.require_project(agent.org_id, agent.project_id, Action::AgentRead)?;
        if agent.current_config_id != cfg.id
            || cfg.org_id != agent.org_id
            || cfg.project_id != agent.project_id
        {
            return Err(DomainError::not_found("agent config not found"));
        }
        if agent.state != AgentState::Active
            || cfg
                .compiled
                .definition
                .machine_sources
                .as_ref()
                .is_none_or(Vec::is_empty)
        {
            return Ok(Vec::new());
        }
        let mut machines = self
            .resolve_agent_granted_machines(agent, &cfg.compiled)
            .await?;
        let sources = cfg
            .compiled
            .definition
            .machine_sources
            .as_deref()
            .unwrap_or_default();
        machines.retain(|machine| {
            machine.kind == MachineKind::Byo || machine.owner_agent_id == Some(agent.id)
        });
        machines.sort_by_key(|machine| {
            (
                sources
                    .iter()
                    .position(|source| source.machine_name.as_ref() == Some(&machine.name))
                    .unwrap_or(usize::MAX),
                machine.created_at,
                machine.id,
            )
        });
        Ok(machines)
    }

    pub(super) async fn stage_control(
        &self,
        tx: &mut dyn ResourceWritePort,
        ctx: &AuthContext,
        agent: &AgentRecord,
        config: Option<PublicId>,
        actor: Option<ExternalActorParams>,
    ) -> DomainResult<(AgentInputRecord, AgentEvent)> {
        let now = self.deps.clock.now();
        let kind = if config.is_some() {
            AgentInputKind::ConfigChange
        } else {
            AgentInputKind::Control
        };
        let mut input = AgentInputRecord {
            id: PublicId::new(IdKind::AgentInput),
            org_id: agent.org_id,
            project_id: agent.project_id,
            agent_id: agent.id,
            input_kind: kind,
            delivery_mode: AgentInputDeliveryMode::Immediate,
            state: AgentInputState::Resolved,
            actor_id: (actor.is_none()
                && matches!(
                    ctx.principal_kind,
                    PrincipalKind::User | PrincipalKind::OrgApiKey
                ))
            .then_some(ctx.principal_id),
            initial_taint: agent.taint_level,
            idempotency_key: None,
            scheduled_for: None,
            backlog_order: 0,
            content_blocks: Vec::new(),
            created_at: now,
        };
        Self::stage_input_actor(tx, &mut input, actor).await?;
        let mut row = Self::input_resource(&input, None, false)?;
        let control_type = config.is_none().then_some(AgentControlType::CancelCurrent);
        if let Some(id) = config {
            row.payload["agent_config_id"] = serde_json::json!(id);
        } else {
            row.payload["control_type"] = serde_json::json!(control_type);
        }
        tx.insert(&row).await?;
        let mut event = AgentEvent {
            id: PublicId::new(IdKind::AgentEvent),
            org_id: agent.org_id,
            project_id: agent.project_id,
            agent_id: agent.id,
            agent_profile_id: agent.agent_profile_id,
            parent_agent_id: agent.parent_agent_id,
            root_agent_id: agent.root_agent_id,
            turn_id: PublicId::new(IdKind::AgentTurn),
            turn_sequence: agent.turn_counter.max(1),
            is_opening_event: false,
            sequence: 0,
            event_kind: AgentEventKind::AgentInput,
            created_at: now,
            payload: AgentEventPayload::AgentInput {
                agent_input_id: input.id,
                input_kind: kind,
                actor_id: input.actor_id,
                input_idempotency_key: None,
                control_type,
                interaction_id: None,
                agent_config_id: config,
                content_blocks: Vec::new(),
            },
        };
        tx.append_sequenced_event(&mut event).await?;
        Ok((input, event))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_agent_config_live(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
        source: &str,
        format: ConfigSourceFormat,
        expected: Option<PublicId>,
    ) -> DomainResult<(AgentConfigRecord, AgentEvent)> {
        let source = ConfigSource {
            source: source.to_owned(),
            source_format: format,
        };
        let changed = self
            .change_agent_config(ctx, org, project, id, (source, expected), None)
            .await?;
        Ok((changed.config, changed.event))
    }

    pub async fn change_agent_config(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
        (source, expected): (ConfigSource, Option<PublicId>),
        key: Option<&str>,
    ) -> DomainResult<LiveConfigResult> {
        ctx.require_project(org, project, Action::ProjectManage)?;
        ctx.require_project(org, project, Action::AgentOperate)?;
        let replay = Replay::new(ctx, org, project, &format!("update/{id}"), key)?;
        let prior: Option<ConfigChange> = replay.prior(self).await?;
        let receipt = if let Some(change) = prior {
            change
        } else {
            let agent = self.get_agent(ctx, org, project, id).await?;
            let old = self
                .project_config(ctx, org, project, agent.current_config_id)
                .await?;
            let mut cfg = self.prepare_revision(&old, &source).await?;
            let mut tx = self
                .project_write(ctx, org, project, Action::ProjectManage)
                .await?;
            if let Some(change) = replay.locked(&mut *tx).await? {
                change
            } else {
                let (change, stops) = self
                    .stage_live_config(&mut *tx, ctx, id, expected, &mut cfg)
                    .await?;
                replay
                    .stage(&mut *tx, &change, change.event.created_at)
                    .await?;
                self.commit_events(tx, std::slice::from_ref(&change.event))
                    .await?;
                self.stop_processes(stops).await;
                change
            }
        };
        Ok(LiveConfigResult {
            config: self
                .project_config(ctx, org, project, receipt.current)
                .await?,
            event: receipt.event,
            input: receipt.input,
        })
    }

    pub(super) async fn prepare_revision(
        &self,
        old: &AgentConfigRecord,
        source: &ConfigSource,
    ) -> DomainResult<AgentConfigRecord> {
        let requested = compile_agent_config(&source.source, source.source_format)?;
        let old_model = &old.compiled.definition.model;
        let new_model = &requested.definition.model;
        let binding = old.configured_model_id.filter(|_| {
            old_model.provider_config == new_model.provider_config
                && old_model.name == new_model.name
        });
        self.prepare_compiled_config(
            old.org_id,
            old.project_id,
            &source.source,
            source.source_format,
            binding,
            requested,
        )
        .await
    }

    pub(super) async fn stage_live_config(
        &self,
        tx: &mut dyn ResourceWritePort,
        ctx: &AuthContext,
        id: PublicId,
        expected: Option<PublicId>,
        cfg: &mut AgentConfigRecord,
    ) -> DomainResult<(ConfigChange, Vec<Termination>)> {
        let missing = || DomainError::not_found("agent not found in project");
        let (org, project) = (cfg.org_id, cfg.project_id);
        ctx.require_project(org, project, Action::AgentOperate)?;
        ctx.require_project(org, project, Action::ProjectManage)?;
        let row = tx
            .lock(KIND_AGENT, &id.encode())
            .await?
            .filter(|r| in_project(r, org, project))
            .ok_or_else(missing)?;
        let mut agent: AgentRecord = decode(&row)?;
        if agent.state != AgentState::Active {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "cannot update config of archived agent",
            ));
        }
        let previous = agent.current_config_id;
        if expected.is_some_and(|id| id != previous) {
            return Err(DomainError::conflict("expected_current_config_id mismatch"));
        }
        let old_row = tx
            .lock(KIND_AGENT_CONFIG, &previous.encode())
            .await?
            .filter(|r| in_project(r, org, project))
            .ok_or_else(missing)?;
        let old: AgentConfigRecord = decode(&old_row)?;
        let before = &old.compiled.definition;
        let after = &cfg.compiled.definition;
        if (before.instruction != after.instruction || before.tools != after.tools)
            && tx.lock(KIND_ASSISTANT, &id.encode()).await?.is_some()
        {
            return Err(DomainError::forbidden(
                "managed assistant instructions and tools cannot be replaced",
            ));
        }
        let changed_machines = before.machine_sources != after.machine_sources;
        Self::stage_config(tx, cfg).await?;
        let now = self.deps.clock.now();
        let stops = if changed_machines {
            release_removed_machines(tx, &agent, &old, cfg, now).await?
        } else {
            Vec::new()
        };
        agent.current_config_id = cfg.id;
        agent.updated_at = now.max(agent.updated_at);
        let mut next = Self::agent_resource(&agent)?;
        next.created_at = row.created_at;
        tx.replace(&row, &next).await?;
        let (input, event) = self
            .stage_control(tx, ctx, &agent, Some(cfg.id), None)
            .await?;
        Ok((
            ConfigChange {
                previous,
                current: cfg.id,
                input,
                event,
            },
            stops,
        ))
    }

    pub async fn cancel_agent(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        agent: PublicId,
    ) -> DomainResult<bool> {
        self.cancel_agent_as(ctx, org, project, agent, None)
            .await
            .map(|c| c.affected())
    }

    pub async fn cancel_agent_as(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
        actor: Option<ExternalActorParams>,
    ) -> DomainResult<CancelResult> {
        ctx.require_project(org, project, Action::AgentOperate)?;
        if let Some(params) = &actor {
            if ctx.principal_kind != PrincipalKind::OrgApiKey {
                return Err(DomainError::validation(
                    "only an organization key may supply an external actor",
                ));
            }
            params.validate()?;
        }
        let agent = self.get_agent(ctx, org, project, id).await?;
        if agent.state != AgentState::Active || agent.activity_state == AgentActivityState::Idle {
            return Ok(CancelResult::default());
        }
        self.cancel_current(&agent, ctx, actor.as_ref()).await
    }
}

async fn release_removed_machines(
    tx: &mut dyn ResourceWritePort,
    agent: &AgentRecord,
    old: &AgentConfigRecord,
    new: &AgentConfigRecord,
    now: DateTime<Utc>,
) -> DomainResult<Vec<Termination>> {
    let sources = |cfg: &AgentConfigRecord| {
        cfg.compiled
            .definition
            .machine_sources
            .clone()
            .unwrap_or_default()
    };
    let (old_sources, new_sources) = (sources(old), sources(new));
    let removed = |name: &str, pool: bool| {
        let matches = |s: &cobordum_domain::agent_config::MachineSourceConfig| {
            if pool {
                s.machine_pool_name.as_deref() == Some(name)
            } else {
                s.machine_name.as_deref() == Some(name)
            }
        };
        old_sources.iter().any(matches) && !new_sources.iter().any(matches)
    };
    let scope = ResourceFilter {
        org_id: Some(&agent.org_id.encode()),
        ..Default::default()
    };
    let pools: BTreeSet<_> = tx
        .list(KIND_MACHINE_POOL, scope)
        .await?
        .into_iter()
        .filter(|row| row.name.as_deref().is_some_and(|name| removed(name, true)))
        .map(|r| r.id)
        .collect();
    let machines: BTreeSet<_> = tx
        .list(KIND_MACHINE, scope)
        .await?
        .into_iter()
        .filter(|row| {
            row.name.as_deref().is_some_and(|name| removed(name, false))
                || row.parent_id.as_ref().is_some_and(|id| pools.contains(id))
        })
        .map(|r| r.id)
        .collect();
    let stops = terminations(tx, agent, |r| {
        r.payload["machine_id"]
            .as_str()
            .is_some_and(|id| machines.contains(id))
    })
    .await?;
    retire_agent_machines(tx, agent, Some(&pools), now).await?;
    Ok(stops)
}
