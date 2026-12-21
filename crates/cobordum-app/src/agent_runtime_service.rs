use crate::audit_service::AuditService;
use crate::context::AppDeps;
use crate::contract_broker::ContractBrokerService;
use crate::secret_skill_memory_service::SecretSkillMemoryService;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use cobordum_domain::agent_config::{
    AgentConfigRecord, CompiledAgentConfig, ConfigSourceFormat, ConfigToolType,
    MemoryStoreAccess, compile_agent_config, derive_subagent_config,
};
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::events::{
    AgentEvent, AgentEventKind, AgentEventPayload, ContentBlock, InteractionUpdatePayload,
    MAX_TOOL_RESULT_INLINE_BYTES, ModelOutputDeltaEvent, ModelUsage,
    SseStreamEvent, TOOL_RESULT_PREVIEW_BYTES, ToolCallUpdateEvent, validate_input_content_blocks,
};
use cobordum_domain::execution::{
    AgentActivityState, AgentControlType, AgentInputDeliveryMode, AgentInputKind, AgentInputState,
    AgentState, DEFAULT_LEASE_DURATION_SECONDS, MAX_PENDING_AGENT_CONTENT_INPUTS, ToolCallCaller,
    ToolCallOutcome, ToolCallState, ToolCallType,
};
use cobordum_domain::guardrails::{
    evaluate_text_guardrails, evaluate_tool_execution_guardrails,
};
use cobordum_domain::interaction::{
    AgentInteraction, AgentInteractionKind, AgentInteractionState, InteractionForm,
    InteractionOption, InteractionQuestion, InteractionResolution, is_permission_approved,
};
use cobordum_domain::permission::ToolPermissionMode;
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext};
use cobordum_domain::sandbox_contract::{
    Capability, ExecutionIntent, SandboxContract, SandboxIsolationMode, TaintLevel,
};
use cobordum_domain::tool_catalog::{builtin_tool_catalog, capability_for_tool};
use cobordum_ports::event_bus::WorkerControlSignal;
use cobordum_ports::model_provider::{
    ModelApiFormat, ModelApiVariant, ModelChatMessage, ModelInvokeRequest, ModelToolSpec,
};
use cobordum_ports::sandbox_zone::BrokerDecision;
use cobordum_ports::storage::StoredResource;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

pub const KIND_AGENT_CONFIG: &str = "agent_config";
pub const KIND_AGENT_PROFILE: &str = "agent_profile";
pub const KIND_AGENT: &str = "agent";
pub const KIND_AGENT_INPUT: &str = "agent_input";
pub const KIND_AGENT_TURN: &str = "agent_turn";
pub const KIND_TOOL_CALL: &str = "tool_call";
pub const KIND_INTERACTION: &str = "agent_interaction";
pub const KIND_ARTIFACT: &str = "artifact";
pub const KIND_MODEL_PROVIDER: &str = "model_provider_config";
pub const KIND_CONFIGURED_MODEL: &str = "configured_model";
pub const KIND_USAGE_RECORD: &str = "model_usage_record";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentProfile {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub name: String,
    pub description: String,
    pub current_config_id: PublicId,
    pub current_generation: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub root_agent_id: PublicId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_agent_id: Option<PublicId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subagent_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_profile_id: Option<PublicId>,
    pub current_config_id: PublicId,
    pub state: AgentState,
    pub activity_state: AgentActivityState,
    pub name: String,
    pub depth: u32,
    pub turn_counter: i64,
    #[serde(default)]
    pub sandbox_mode_override: Option<SandboxIsolationMode>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentInputRecord {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub agent_id: PublicId,
    pub input_kind: AgentInputKind,
    pub delivery_mode: AgentInputDeliveryMode,
    pub state: AgentInputState,
    pub content_blocks: Vec<ContentBlock>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<PublicId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheduled_for: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallRecord {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub agent_id: PublicId,
    pub turn_id: PublicId,
    pub provider_call_id: String,
    pub caller: ToolCallCaller,
    pub tool_type: ToolCallType,
    pub name: String,
    pub input: serde_json::Value,
    pub state: ToolCallState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ToolCallOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub structured_data: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub agent_id: PublicId,
    pub content_type: String,
    pub filename: Option<String>,
    pub digest: String,
    pub size_bytes: usize,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnRunSummary {
    pub turn_id: PublicId,
    pub final_response: String,
    pub invoked_tools: Vec<String>,
    pub triggered_guardrails: Vec<String>,
    pub contract_violations: usize,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub latency_ms: u64,
    pub paused_on_interaction: Option<PublicId>,
    pub paused_on_custom_tool: Option<PublicId>,
}

#[derive(Clone)]
pub struct AgentRuntimeService {
    deps: Arc<AppDeps>,
    audit: AuditService,
    contract_broker: ContractBrokerService,
    secret_skill_memory: SecretSkillMemoryService,
}

impl std::fmt::Debug for AgentRuntimeService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentRuntimeService").finish()
    }
}

impl AgentRuntimeService {
    pub fn new(
        deps: Arc<AppDeps>,
        audit: AuditService,
        contract_broker: ContractBrokerService,
        secret_skill_memory: SecretSkillMemoryService,
    ) -> Self {
        Self {
            deps,
            audit,
            contract_broker,
            secret_skill_memory,
        }
    }

    // ==================== AGENT CONFIGS & PROFILES ====================

    pub async fn create_agent_config(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        source: &str,
        source_format: ConfigSourceFormat,
    ) -> DomainResult<AgentConfigRecord> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        self.create_agent_config_internal(org_id, project_id, source, source_format)
            .await
    }

    pub async fn create_agent_config_internal(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        source: &str,
        source_format: ConfigSourceFormat,
    ) -> DomainResult<AgentConfigRecord> {
        let compiled = compile_agent_config(source, source_format)?;
        // Deduplicate exact identical source + effective hash in project
        let existing = self
            .deps
            .resources
            .list(
                KIND_AGENT_CONFIG,
                Some(&org_id.encode()),
                Some(&project_id.encode()),
                None,
                false,
            )
            .await?;
        for r in existing {
            if let Ok(cfg) = serde_json::from_value::<AgentConfigRecord>(r.payload)
                && cfg.source == source
                && cfg.effective_definition_hash == compiled.effective_definition_hash
            {
                return Ok(cfg);
            }
        }
        let now = self.deps.clock.now();
        let rec = AgentConfigRecord {
            id: PublicId::new(IdKind::AgentConfig),
            org_id,
            project_id,
            source: source.to_owned(),
            source_format,
            effective_definition_hash: compiled.effective_definition_hash.clone(),
            compiled,
            created_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: rec.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: Some(project_id.encode()),
                parent_id: Some(project_id.encode()),
                kind: KIND_AGENT_CONFIG.to_owned(),
                name: Some(rec.effective_definition_hash.clone()),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&rec)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(rec)
    }

    pub async fn get_agent_config(&self, config_id: PublicId) -> DomainResult<AgentConfigRecord> {
        let rec = self
            .deps
            .resources
            .get(KIND_AGENT_CONFIG, &config_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("agent config not found"))?;
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))
    }

    pub async fn create_agent_profile(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        name: &str,
        description: &str,
        config_id: PublicId,
    ) -> DomainResult<AgentProfile> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        let cfg = self.get_agent_config(config_id).await?;
        if cfg.org_id != org_id || cfg.project_id != project_id {
            return Err(DomainError::not_found("agent config not found in project"));
        }
        let now = self.deps.clock.now();
        let profile = AgentProfile {
            id: PublicId::new(IdKind::AgentProfile),
            org_id,
            project_id,
            name: name.trim().to_owned(),
            description: description.to_owned(),
            current_config_id: config_id,
            current_generation: 1,
            created_at: now,
            updated_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: profile.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: Some(project_id.encode()),
                parent_id: Some(project_id.encode()),
                kind: KIND_AGENT_PROFILE.to_owned(),
                name: Some(profile.name.clone()),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&profile)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(profile)
    }

    pub async fn advance_profile_config(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        profile_id: PublicId,
        expected_current_config_id: PublicId,
        new_config_id: PublicId,
    ) -> DomainResult<AgentProfile> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        let rec = self
            .deps
            .resources
            .get(KIND_AGENT_PROFILE, &profile_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("agent profile not found"))?;
        let mut profile: AgentProfile = serde_json::from_value(rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if profile.org_id != org_id || profile.project_id != project_id {
            return Err(DomainError::not_found("agent profile not found in project"));
        }
        if profile.current_config_id != expected_current_config_id {
            return Err(DomainError::new(
                ErrorCode::Conflict,
                "expected_current_config_id mismatch",
            ));
        }
        let cfg = self.get_agent_config(new_config_id).await?;
        if cfg.org_id != org_id || cfg.project_id != project_id {
            return Err(DomainError::not_found("agent config not found in project"));
        }
        profile.current_config_id = new_config_id;
        profile.current_generation += 1;
        profile.updated_at = self.deps.clock.now();
        self.deps
            .resources
            .upsert(StoredResource {
                id: profile.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: Some(project_id.encode()),
                parent_id: Some(project_id.encode()),
                kind: KIND_AGENT_PROFILE.to_owned(),
                name: Some(profile.name.clone()),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&profile)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: profile.created_at,
                updated_at: profile.updated_at,
                deleted_at: None,
            })
            .await?;
        Ok(profile)
    }

    // ==================== AGENT LAUNCH & LIFECYCLE ====================

    #[allow(clippy::too_many_arguments)]
    pub async fn launch_agent(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        config_id: PublicId,
        profile_id: Option<PublicId>,
        name: Option<String>,
        initial_message: Option<String>,
        sandbox_mode_override: Option<SandboxIsolationMode>,
        execute_synchronously: bool,
    ) -> DomainResult<(AgentRecord, Option<TurnRunSummary>)> {
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        let cfg = self.get_agent_config(config_id).await?;
        if cfg.org_id != org_id || cfg.project_id != project_id {
            return Err(DomainError::not_found("agent config not found in project"));
        }
        let now = self.deps.clock.now();
        let agent_id = PublicId::new(IdKind::Agent);
        let agent = AgentRecord {
            id: agent_id,
            org_id,
            project_id,
            root_agent_id: agent_id,
            parent_agent_id: None,
            subagent_key: None,
            agent_profile_id: profile_id,
            current_config_id: config_id,
            state: AgentState::Active,
            activity_state: AgentActivityState::Idle,
            name: name.unwrap_or_else(|| format!("agent-{}", &agent_id.encode()[4..12])),
            depth: 0,
            turn_counter: 0,
            sandbox_mode_override,
            created_at: now,
            updated_at: now,
            archived_at: None,
        };
        self.save_agent(&agent).await?;

        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Agent,
                "agent.launched",
                Some(agent_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"config_id": config_id.encode(), "name": agent.name}),
            )
            .await;

        let mut summary = None;
        if let Some(msg) = initial_message
            && !msg.trim().is_empty()
        {
            let blocks = vec![ContentBlock::Text {
                text: msg,
                metadata: None,
            }];
            let input = self
                .enqueue_input_internal(
                    &agent,
                    blocks,
                    AgentInputDeliveryMode::Queued,
                    Some(ctx.principal_id),
                    None,
                    None,
                )
                .await?;
            if execute_synchronously {
                summary = Some(self.run_agent_turn(agent.id, input).await?);
            } else {
                let svc = self.clone();
                tokio::spawn(async move {
                    if let Err(e) = svc.run_agent_turn(agent_id, input).await {
                        tracing::error!(agent_id = %agent_id, error = %e, "background agent turn failed");
                    }
                });
            }
        }
        let latest = self.get_agent_internal(agent_id).await?;
        Ok((latest, summary))
    }

    pub async fn get_agent(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
    ) -> DomainResult<AgentRecord> {
        ctx.require_project(org_id, project_id, Action::AgentRead)?;
        let a = self.get_agent_internal(agent_id).await?;
        if a.org_id != org_id || a.project_id != project_id {
            return Err(DomainError::not_found("agent not found in project"));
        }
        Ok(a)
    }

    pub async fn get_agent_internal(&self, agent_id: PublicId) -> DomainResult<AgentRecord> {
        let rec = self
            .deps
            .resources
            .get(KIND_AGENT, &agent_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("agent not found"))?;
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))
    }

    pub async fn save_agent(&self, agent: &AgentRecord) -> DomainResult<()> {
        self.deps
            .resources
            .upsert(StoredResource {
                id: agent.id.encode(),
                org_id: Some(agent.org_id.encode()),
                project_id: Some(agent.project_id.encode()),
                parent_id: agent.parent_agent_id.map(|p| p.encode()),
                kind: KIND_AGENT.to_owned(),
                name: Some(agent.name.clone()),
                state: Some(
                    serde_json::to_string(&agent.state)
                        .unwrap_or_default()
                        .trim_matches('"')
                        .to_owned(),
                ),
                payload: serde_json::to_value(agent)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: agent.created_at,
                updated_at: agent.updated_at,
                deleted_at: None,
            })
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_input(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        blocks: Vec<ContentBlock>,
        delivery_mode: AgentInputDeliveryMode,
        idempotency_key: Option<String>,
        execute_synchronously: bool,
    ) -> DomainResult<(AgentInputRecord, Option<TurnRunSummary>)> {
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        let agent = self.get_agent(ctx, org_id, project_id, agent_id).await?;
        if agent.state == AgentState::Archived {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "cannot send input to an archived agent",
            ));
        }
        validate_input_content_blocks(&blocks)?;
        let input = self
            .enqueue_input_internal(
                &agent,
                blocks,
                delivery_mode,
                Some(ctx.principal_id),
                idempotency_key,
                None,
            )
            .await?;
        let summary = if execute_synchronously {
            Some(self.run_agent_turn(agent_id, input.clone()).await?)
        } else {
            let svc = self.clone();
            let inp = input.clone();
            tokio::spawn(async move {
                let _ = svc.run_agent_turn(agent_id, inp).await;
            });
            None
        };
        Ok((input, summary))
    }

    async fn enqueue_input_internal(
        &self,
        agent: &AgentRecord,
        blocks: Vec<ContentBlock>,
        delivery_mode: AgentInputDeliveryMode,
        actor_id: Option<PublicId>,
        idempotency_key: Option<String>,
        scheduled_for: Option<DateTime<Utc>>,
    ) -> DomainResult<AgentInputRecord> {
        let pending = self
            .deps
            .resources
            .list(
                KIND_AGENT_INPUT,
                Some(&agent.org_id.encode()),
                Some(&agent.project_id.encode()),
                Some(&agent.id.encode()),
                false,
            )
            .await?;
        // Enforce Idempotency-Key deduplication for identical requests (conflict on divergent payload)
        if let Some(ref key) = idempotency_key {
            for r in &pending {
                if let Ok(existing) = serde_json::from_value::<AgentInputRecord>(r.payload.clone())
                    && existing.idempotency_key.as_deref() == Some(key.as_str())
                {
                    if existing.content_blocks == blocks && existing.delivery_mode == delivery_mode {
                        return Ok(existing);
                    }
                    return Err(DomainError::new(
                        ErrorCode::IdempotencyKeyConflict,
                        "idempotency key already used with different input payload",
                    ));
                }
            }
        }
        let active_pending = pending
            .iter()
            .filter(|r| r.state.as_deref() == Some("received"))
            .count();
        if active_pending >= MAX_PENDING_AGENT_CONTENT_INPUTS {
            return Err(DomainError::new(
                ErrorCode::AgentBacklogFull,
                "agent input backlog is full (max 50)",
            ));
        }
        let now = self.deps.clock.now();
        let state = if scheduled_for.is_some() {
            AgentInputState::Scheduled
        } else {
            AgentInputState::Received
        };
        let rec = AgentInputRecord {
            id: PublicId::new(IdKind::AgentInput),
            org_id: agent.org_id,
            project_id: agent.project_id,
            agent_id: agent.id,
            input_kind: AgentInputKind::Content,
            delivery_mode,
            state,
            content_blocks: blocks,
            actor_id,
            idempotency_key,
            scheduled_for,
            created_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: rec.id.encode(),
                org_id: Some(agent.org_id.encode()),
                project_id: Some(agent.project_id.encode()),
                parent_id: Some(agent.id.encode()),
                kind: KIND_AGENT_INPUT.to_owned(),
                name: rec.idempotency_key.clone(),
                state: Some(
                    serde_json::to_string(&state)
                        .unwrap_or_default()
                        .trim_matches('"')
                        .to_owned(),
                ),
                payload: serde_json::to_value(&rec)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(rec)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_agent_config_live(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        source: &str,
        source_format: ConfigSourceFormat,
        expected_current_config_id: Option<PublicId>,
    ) -> DomainResult<(AgentConfigRecord, AgentEvent)> {
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        let mut agent = self.get_agent(ctx, org_id, project_id, agent_id).await?;
        if agent.state == AgentState::Archived {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "cannot update config of archived agent",
            ));
        }
        if let Some(exp) = expected_current_config_id
            && agent.current_config_id != exp
        {
            return Err(DomainError::conflict("expected_current_config_id mismatch"));
        }
        let new_cfg = self
            .create_agent_config_internal(org_id, project_id, source, source_format)
            .await?;
        agent.current_config_id = new_cfg.id;
        agent.updated_at = self.deps.clock.now();
        self.save_agent(&agent).await?;

        let seq = self.deps.events.next_sequence(agent.id).await?;
        let turn_id = PublicId::new(IdKind::AgentTurn);
        let ev = AgentEvent {
            id: PublicId::new(IdKind::AgentEvent),
            org_id,
            project_id,
            agent_id,
            agent_profile_id: agent.agent_profile_id,
            parent_agent_id: agent.parent_agent_id,
            root_agent_id: agent.root_agent_id,
            turn_id,
            turn_sequence: agent.turn_counter.max(1),
            is_opening_event: false,
            sequence: seq,
            event_kind: AgentEventKind::AgentInput,
            created_at: self.deps.clock.now(),
            payload: AgentEventPayload::AgentInput {
                agent_input_id: PublicId::new(IdKind::AgentInput),
                input_kind: AgentInputKind::ConfigChange,
                actor_id: Some(ctx.principal_id),
                input_idempotency_key: None,
                control_type: None,
                interaction_id: None,
                agent_config_id: Some(new_cfg.id),
                content_blocks: Vec::new(),
            },
        };
        self.emit_durable_event(&ev).await?;
        Ok((new_cfg, ev))
    }

    pub async fn cancel_agent(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
    ) -> DomainResult<bool> {
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        let mut agent = self.get_agent(ctx, org_id, project_id, agent_id).await?;
        let seq = self.deps.events.next_sequence(agent.id).await?;
        let ev = AgentEvent {
            id: PublicId::new(IdKind::AgentEvent),
            org_id,
            project_id,
            agent_id,
            agent_profile_id: agent.agent_profile_id,
            parent_agent_id: agent.parent_agent_id,
            root_agent_id: agent.root_agent_id,
            turn_id: PublicId::new(IdKind::AgentTurn),
            turn_sequence: agent.turn_counter.max(1),
            is_opening_event: false,
            sequence: seq,
            event_kind: AgentEventKind::AgentInput,
            created_at: self.deps.clock.now(),
            payload: AgentEventPayload::AgentInput {
                agent_input_id: PublicId::new(IdKind::AgentInput),
                input_kind: AgentInputKind::Control,
                actor_id: Some(ctx.principal_id),
                input_idempotency_key: None,
                control_type: Some(AgentControlType::CancelCurrent),
                interaction_id: None,
                agent_config_id: None,
                content_blocks: Vec::new(),
            },
        };
        self.emit_durable_event(&ev).await?;
        let _ = self
            .deps
            .event_bus
            .publish_control(WorkerControlSignal::CancelAgent {
                agent_id,
                runtime_lock_id: None,
            })
            .await;
        agent.activity_state = AgentActivityState::Idle;
        agent.updated_at = self.deps.clock.now();
        self.save_agent(&agent).await?;
        Ok(true)
    }

    pub async fn archive_agent(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
    ) -> DomainResult<AgentRecord> {
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        let mut agent = self.get_agent(ctx, org_id, project_id, agent_id).await?;
        if agent.state == AgentState::Archived {
            return Ok(agent);
        }
        let now = self.deps.clock.now();
        agent.state = AgentState::Archived;
        agent.activity_state = AgentActivityState::Archived;
        agent.archived_at = Some(now);
        agent.updated_at = now;
        self.save_agent(&agent).await?;
        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Agent,
                "agent.archived",
                Some(agent_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({}),
            )
            .await;
        Ok(agent)
    }

    pub async fn resolve_interaction(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        interaction_id: PublicId,
        resolution: InteractionResolution,
    ) -> DomainResult<AgentInteraction> {
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        let agent = self.get_agent(ctx, org_id, project_id, agent_id).await?;
        let rec = self
            .deps
            .resources
            .get(KIND_INTERACTION, &interaction_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("interaction not found"))?;
        if rec.org_id.as_deref() != Some(org_id.encode().as_str()) {
            return Err(DomainError::not_found("interaction not found for agent"));
        }
        let mut interaction: AgentInteraction = serde_json::from_value(rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if interaction.agent_id != agent_id || interaction.project_id != project_id {
            return Err(DomainError::not_found("interaction not found for agent"));
        }
        let norm = interaction.request.normalize_resolution(&resolution)?;
        if interaction.state == AgentInteractionState::Resolved {
            if interaction.resolution.as_ref() == Some(&norm) {
                return Ok(interaction);
            }
            return Err(DomainError::new(
                ErrorCode::IdempotencyKeyConflict,
                "interaction already resolved with different answers",
            ));
        }
        if interaction.state == AgentInteractionState::Canceled {
            return Err(DomainError::new(
                ErrorCode::IdempotencyKeyConflict,
                "interaction was already canceled",
            ));
        }
        let now = self.deps.clock.now();
        interaction.state = AgentInteractionState::Resolved;
        interaction.resolution = Some(norm.clone());
        interaction.resolved_by_actor_id = Some(ctx.principal_id);
        interaction.resolved_at = Some(now);
        self.save_interaction(agent.org_id, &interaction).await?;

        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Interaction,
                "interaction.resolved",
                Some(interaction_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"kind": interaction.interaction_kind, "approved": is_permission_approved(&norm)}),
            )
            .await;

        // If permission interaction was approved, resume tool call execution
        if let Some(tc_rec) = self
            .deps
            .resources
            .get(KIND_TOOL_CALL, &interaction.tool_call_id.encode())
            .await?
            && let Ok(mut tc) = serde_json::from_value::<ToolCallRecord>(tc_rec.payload)
        {
            let approved = interaction.interaction_kind == AgentInteractionKind::Question
                || is_permission_approved(&norm);
            let agent = self.get_agent_internal(agent_id).await?;
            let cfg = self.get_agent_config(agent.current_config_id).await?;
            let (outcome, result_text) = if !approved {
                let deny_reason = norm
                    .answers
                    .first()
                    .and_then(|a| a.text.clone())
                    .unwrap_or_else(|| "Tool call denied by human operator.".to_owned());
                (ToolCallOutcome::Denied, deny_reason)
            } else if interaction.interaction_kind == AgentInteractionKind::Question {
                (
                    ToolCallOutcome::Succeeded,
                    serde_json::to_string(&norm).unwrap_or_else(|_| "{}".to_owned()),
                )
            } else {
                // Execute approved tool call (passing human_approved=true into Dual-Sandbox Contract Broker!)
                match self
                    .execute_single_tool(&agent, &cfg.compiled, &tc, TaintLevel::Trusted, true, 0, 0)
                    .await
                {
                    Ok((out_text, _)) => (ToolCallOutcome::Succeeded, out_text),
                    Err(e) => (ToolCallOutcome::Failed, e.message),
                }
            };
            tc.state = ToolCallState::Completed;
            tc.outcome = Some(outcome);
            tc.output_text = Some(result_text.clone());
            tc.completed_at = Some(self.deps.clock.now());
            self.save_tool_call(&tc).await?;

            let seq = self.deps.events.next_sequence(agent.id).await?;
            let tr_ev = AgentEvent {
                id: PublicId::new(IdKind::AgentEvent),
                org_id,
                project_id,
                agent_id,
                agent_profile_id: agent.agent_profile_id,
                parent_agent_id: agent.parent_agent_id,
                root_agent_id: agent.root_agent_id,
                turn_id: interaction.turn_id,
                turn_sequence: agent.turn_counter.max(1),
                is_opening_event: false,
                sequence: seq,
                event_kind: AgentEventKind::ToolResult,
                created_at: self.deps.clock.now(),
                payload: AgentEventPayload::ToolResult {
                    tool_call_id: tc.id,
                    outcome,
                    content_blocks: vec![ContentBlock::Text {
                        text: result_text,
                        metadata: None,
                    }],
                },
            };
            self.emit_durable_event(&tr_ev).await?;
        }
        Ok(interaction)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn submit_custom_tool_result(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        tool_call_id: PublicId,
        outcome: ToolCallOutcome,
        content_blocks: Vec<ContentBlock>,
    ) -> DomainResult<ToolCallRecord> {
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        if !matches!(outcome, ToolCallOutcome::Succeeded | ToolCallOutcome::Failed) {
            return Err(DomainError::validation(
                "custom tool result submission only accepts succeeded or failed outcome",
            ));
        }
        let rec = self
            .deps
            .resources
            .get(KIND_TOOL_CALL, &tool_call_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("tool call not found"))?;
        let mut tc: ToolCallRecord = serde_json::from_value(rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if tc.org_id != org_id || tc.project_id != project_id || tc.agent_id != agent_id {
            return Err(DomainError::not_found("tool call not found for agent"));
        }
        if tc.state.is_terminal() {
            return Err(DomainError::new(
                ErrorCode::ToolCallAlreadyCompleted,
                "tool call has already completed",
            ));
        }
        let now = self.deps.clock.now();
        tc.state = ToolCallState::Completed;
        tc.outcome = Some(outcome);
        tc.output_text = Some(
            content_blocks
                .iter()
                .filter_map(|b| match b {
                    ContentBlock::Text { text, .. } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n"),
        );
        tc.completed_at = Some(now);
        self.save_tool_call(&tc).await?;

        let agent = self.get_agent_internal(agent_id).await?;
        let seq = self.deps.events.next_sequence(agent.id).await?;
        let ev = AgentEvent {
            id: PublicId::new(IdKind::AgentEvent),
            org_id,
            project_id,
            agent_id,
            agent_profile_id: agent.agent_profile_id,
            parent_agent_id: agent.parent_agent_id,
            root_agent_id: agent.root_agent_id,
            turn_id: tc.turn_id,
            turn_sequence: agent.turn_counter.max(1),
            is_opening_event: false,
            sequence: seq,
            event_kind: AgentEventKind::ToolResult,
            created_at: now,
            payload: AgentEventPayload::ToolResult {
                tool_call_id: tc.id,
                outcome,
                content_blocks,
            },
        };
        self.emit_durable_event(&ev).await?;
        Ok(tc)
    }

    // ==================== DURABLE MULTI-TURN AGENT EXECUTION ENGINE ====================

    pub fn run_agent_turn(
        &self,
        agent_id: PublicId,
        opening_input: AgentInputRecord,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = DomainResult<TurnRunSummary>> + Send + '_>> {
        Box::pin(async move {
            let start = Instant::now();
            let worker_id = format!("worker-{}", self.deps.ids.next_uuid());
            let lock_id = self
                .deps
                .events
                .try_acquire_runtime_lock(agent_id, &worker_id, DEFAULT_LEASE_DURATION_SECONDS)
                .await?
                .ok_or_else(|| {
                    DomainError::conflict("agent is currently locked by another worker")
                })?;

            let res = self
                .run_agent_turn_locked(agent_id, opening_input, start)
                .await;
            let _ = self.deps.events.release_runtime_lock(agent_id, lock_id).await;
            res
        })
    }

    async fn run_agent_turn_locked(
        &self,
        agent_id: PublicId,
        opening_input: AgentInputRecord,
        start: Instant,
    ) -> DomainResult<TurnRunSummary> {
        let mut agent = self.get_agent_internal(agent_id).await?;
        if agent.state == AgentState::Archived {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "cannot run turn on archived agent",
            ));
        }

        // Atomically transition opening input `received -> consumed` AFTER acquiring the runtime lock.
        // Prevents both duplicate execution (API + worker) and silent input loss under lock contention.
        if let Some(mut inp_rec) = self
            .deps
            .resources
            .get(KIND_AGENT_INPUT, &opening_input.id.encode())
            .await?
        {
            if inp_rec.state.as_deref() == Some("consumed") {
                return Err(DomainError::conflict(
                    "agent input has already been consumed",
                ));
            }
            inp_rec.state = Some("consumed".to_owned());
            if let Some(obj) = inp_rec.payload.as_object_mut() {
                obj.insert("state".to_owned(), serde_json::json!("consumed"));
            }
            inp_rec.updated_at = self.deps.clock.now();
            self.deps.resources.upsert(inp_rec).await?;
        }

        agent.turn_counter += 1;
        agent.activity_state = AgentActivityState::Running;
        agent.updated_at = self.deps.clock.now();
        self.save_agent(&agent).await?;

        let turn_id = PublicId::new(IdKind::AgentTurn);
        let turn_seq = agent.turn_counter;

        // 1. Apply Inbound Content Guardrails & Taint Tracking
        let mut current_taint = TaintLevel::Trusted;
        let mut triggered_guardrails = Vec::new();
        let mut sanitized_blocks = Vec::new();
        for blk in &opening_input.content_blocks {
            match blk {
                ContentBlock::Text { text, metadata } => {
                    let gr = evaluate_text_guardrails(
                        &self.deps.config.default_guardrails,
                        text,
                        current_taint,
                    );
                    for v in &gr.violations {
                        triggered_guardrails.push(v.rule_id.clone());
                        let cat = serde_json::to_string(&v.category)
                            .unwrap_or_default()
                            .trim_matches('"')
                            .to_owned();
                        let act = serde_json::to_string(&v.action)
                            .unwrap_or_default()
                            .trim_matches('"')
                            .to_owned();
                        self.deps.metrics.record_guardrail_trigger(&cat, &act);
                    }
                    if !gr.allowed {
                        let _ = self
                            .audit
                            .record(
                                Some(agent.org_id),
                                Some(agent.project_id),
                                opening_input.actor_id,
                                AuditCategory::Agent,
                                "guardrail.input_blocked",
                                Some(agent.id.encode()),
                                AuditOutcome::Denied,
                                Some("contract_broker"),
                                serde_json::json!({"violations": gr.violations}),
                            )
                            .await;
                        agent.activity_state = AgentActivityState::Idle;
                        self.save_agent(&agent).await?;
                        return Err(DomainError::contract_violation(
                            "inbound message blocked by guardrail policy",
                        ));
                    }
                    if gr.resulting_taint > current_taint {
                        current_taint = gr.resulting_taint;
                    }
                    sanitized_blocks.push(ContentBlock::Text {
                        text: gr.sanitized_text.unwrap_or_else(|| text.clone()),
                        metadata: metadata.clone(),
                    });
                }
                other => sanitized_blocks.push(other.clone()),
            }
        }

        // Persist opening AgentInput durable event
        let open_seq = self.deps.events.next_sequence(agent.id).await?;
        let open_ev = AgentEvent {
            id: PublicId::new(IdKind::AgentEvent),
            org_id: agent.org_id,
            project_id: agent.project_id,
            agent_id: agent.id,
            agent_profile_id: agent.agent_profile_id,
            parent_agent_id: agent.parent_agent_id,
            root_agent_id: agent.root_agent_id,
            turn_id,
            turn_sequence: turn_seq,
            is_opening_event: true,
            sequence: open_seq,
            event_kind: AgentEventKind::AgentInput,
            created_at: self.deps.clock.now(),
            payload: AgentEventPayload::AgentInput {
                agent_input_id: opening_input.id,
                input_kind: AgentInputKind::Content,
                actor_id: opening_input.actor_id,
                input_idempotency_key: opening_input.idempotency_key.clone(),
                control_type: None,
                interaction_id: None,
                agent_config_id: None,
                content_blocks: sanitized_blocks,
            },
        };
        self.emit_durable_event(&open_ev).await?;

        let mut invoked_tools = Vec::new();
        let mut total_input_tokens = 0u64;
        let mut total_output_tokens = 0u64;
        let mut contract_violations = 0usize;
        let mut final_response = String::new();
        let mut turn_tool_calls = 0u32;
        let mut consecutive_tool_errors = 0u32;
        let max_steps = 8usize;

        for _step in 0..max_steps {
            let cfg_rec = self.get_agent_config(agent.current_config_id).await?;
            let compiled = &cfg_rec.compiled;
            let (api_format, api_variant, base_url, auth_header) = self
                .resolve_model_endpoint(
                    agent.org_id,
                    &compiled.definition.model.provider_config,
                )
                .await?;

            // Build chat message history from durable agent_events
            let history_events = self.deps.events.list_events(agent.id, 0, 500).await?;
            let messages = build_messages_from_events(&history_events);
            let tool_specs = build_model_tool_specs(compiled);

            let mcc_id = PublicId::new(IdKind::ModelCallContext);
            let call_start = Instant::now();
            let model_req = ModelInvokeRequest {
                api_format,
                api_variant,
                base_url,
                endpoint_path: None,
                model_name: compiled.definition.model.name.clone(),
                auth_header_name: auth_header.as_ref().map(|(k, _)| k.clone()),
                auth_header_value: auth_header.as_ref().map(|(_, v)| v.clone()),
                extra_headers: Vec::new(),
                system_instruction: compiled.definition.instruction.clone(),
                messages,
                tools: tool_specs,
                max_output_tokens: compiled.definition.model.default_max_output_tokens,
                reasoning_effort: compiled
                    .definition
                    .model
                    .reasoning
                    .as_ref()
                    .map(|r| r.effort.clone()),
                stream_deltas: true,
            };

            let model_resp = match self.deps.model_provider.invoke(model_req).await {
                Ok(r) => {
                    self.deps.metrics.record_model_call(
                        &compiled.definition.model.provider_config,
                        &compiled.definition.model.name,
                        r.usage.input_tokens_total,
                        r.usage.output_tokens_total,
                        call_start.elapsed().as_secs_f64(),
                        true,
                    );
                    r
                }
                Err(err) => {
                    self.deps.metrics.record_model_call(
                        &compiled.definition.model.provider_config,
                        &compiled.definition.model.name,
                        0,
                        0,
                        call_start.elapsed().as_secs_f64(),
                        false,
                    );
                    agent.activity_state = AgentActivityState::Idle;
                    self.save_agent(&agent).await?;
                    return Err(err);
                }
            };

            total_input_tokens += model_resp.usage.input_tokens_total;
            total_output_tokens += model_resp.usage.output_tokens_total;
            self.record_usage(&agent, &compiled.definition.model.name, &model_resp.usage)
                .await?;

            // Publish ephemeral ModelOutputDelta events to SSE stream
            for (i, d) in model_resp.deltas.iter().enumerate() {
                let seq_num = (i as u64) + 1;
                let _ = self
                    .deps
                    .event_bus
                    .publish_agent_stream(
                        agent.root_agent_id,
                        SseStreamEvent::ModelOutputDelta(ModelOutputDeltaEvent {
                            turn_id,
                            model_call_context_id: mcc_id,
                            seq: seq_num,
                            source_seq_start: seq_num,
                            source_seq_end: seq_num,
                            coalesced_count: 1,
                            event: d.clone(),
                        }),
                    )
                    .await;
            }

            // Apply outbound text guardrails (secret/PII redaction)
            let out_gr = evaluate_text_guardrails(
                &self.deps.config.default_guardrails,
                &model_resp.text,
                TaintLevel::Trusted,
            );
            for v in &out_gr.violations {
                triggered_guardrails.push(v.rule_id.clone());
            }
            let safe_text = out_gr.sanitized_text.unwrap_or(model_resp.text);
            if !safe_text.is_empty() {
                final_response = safe_text.clone();
            }

            // Build ModelOutput content blocks + create ToolCall records
            let mut out_blocks = Vec::new();
            if let Some(r) = model_resp.reasoning {
                out_blocks.push(ContentBlock::Reasoning {
                    text: r,
                    metadata: None,
                });
            }
            if !safe_text.is_empty() {
                out_blocks.push(ContentBlock::Text {
                    text: safe_text,
                    metadata: None,
                });
            }

            let mut pending_calls = Vec::new();
            for tc_req in &model_resp.tool_calls {
                let tc_type = if tc_req.name.starts_with("mcp__") {
                    ToolCallType::Mcp
                } else if compiled
                    .effective_tools
                    .get(&tc_req.name)
                    .is_some_and(|e| e.tool_type == ConfigToolType::Custom)
                {
                    ToolCallType::Custom
                } else {
                    ToolCallType::BuiltIn
                };
                let tc_id = PublicId::new(IdKind::ToolCall);
                let tc = ToolCallRecord {
                    id: tc_id,
                    org_id: agent.org_id,
                    project_id: agent.project_id,
                    agent_id: agent.id,
                    turn_id,
                    provider_call_id: tc_req.provider_call_id.clone(),
                    caller: ToolCallCaller::Model,
                    tool_type: tc_type,
                    name: tc_req.name.clone(),
                    input: tc_req.arguments.clone(),
                    state: ToolCallState::AwaitingAuthorization,
                    outcome: None,
                    output_text: None,
                    structured_data: None,
                    created_at: self.deps.clock.now(),
                    completed_at: None,
                };
                self.save_tool_call(&tc).await?;
                out_blocks.push(ContentBlock::ToolCall {
                    tool_call_id: tc_id,
                    tool_type: tc_type,
                    name: tc_req.name.clone(),
                    input: tc_req.arguments.clone(),
                    metadata: None,
                });
                pending_calls.push(tc);
            }

            let mo_seq = self.deps.events.next_sequence(agent.id).await?;
            let mo_ev = AgentEvent {
                id: PublicId::new(IdKind::AgentEvent),
                org_id: agent.org_id,
                project_id: agent.project_id,
                agent_id: agent.id,
                agent_profile_id: agent.agent_profile_id,
                parent_agent_id: agent.parent_agent_id,
                root_agent_id: agent.root_agent_id,
                turn_id,
                turn_sequence: turn_seq,
                is_opening_event: false,
                sequence: mo_seq,
                event_kind: AgentEventKind::ModelOutput,
                created_at: self.deps.clock.now(),
                payload: AgentEventPayload::ModelOutput {
                    model_call_context_id: mcc_id,
                    stop_reason: model_resp.stop_reason,
                    content_blocks: out_blocks,
                    usage: Some(model_resp.usage),
                    provider_metadata: model_resp.provider_metadata,
                },
            };
            self.emit_durable_event(&mo_ev).await?;

            // No tool calls -> turn completes cleanly!
            if pending_calls.is_empty() {
                break;
            }

            // Execute tool batch respecting BOTH SandboxIsolationMode (Direct vs DualSandbox) & Permissions.
            // Cluster-wide DualSandbox cannot be downgraded by per-agent override (upgrade-only policy!).
            let effective_sandbox_mode =
                if self.deps.config.sandbox_mode == SandboxIsolationMode::DualSandbox {
                    SandboxIsolationMode::DualSandbox
                } else {
                    agent
                        .sandbox_mode_override
                        .unwrap_or(self.deps.config.sandbox_mode)
                };

            for mut tc in pending_calls {
                invoked_tools.push(tc.name.clone());
                let perm_mode = compiled
                    .effective_tools
                    .get(&tc.name)
                    .and_then(|e| e.permission.as_ref())
                    .map_or(ToolPermissionMode::AlwaysAllow, |p| p.mode);

                // Custom tools pause in `ready` unless denied/asking
                if tc.tool_type == ToolCallType::Custom && perm_mode == ToolPermissionMode::AlwaysAllow {
                    tc.state = ToolCallState::Ready;
                    self.save_tool_call(&tc).await?;
                    self.emit_tool_call_update(&agent, &tc, None).await;
                    agent.activity_state = AgentActivityState::WaitingOnInteraction;
                    self.save_agent(&agent).await?;
                    return Ok(TurnRunSummary {
                        turn_id,
                        final_response,
                        invoked_tools,
                        triggered_guardrails,
                        contract_violations,
                        total_input_tokens,
                        total_output_tokens,
                        latency_ms: start.elapsed().as_millis() as u64,
                        paused_on_interaction: None,
                        paused_on_custom_tool: Some(tc.id),
                    });
                }

                // `ask_question` opens a human Question interaction and pauses
                if tc.name == "ask_question" {
                    let interaction = self.open_question_interaction(&agent, &tc).await?;
                    tc.state = ToolCallState::Waiting;
                    self.save_tool_call(&tc).await?;
                    self.emit_tool_call_update(&agent, &tc, Some(&interaction))
                        .await;
                    agent.activity_state = AgentActivityState::WaitingOnInteraction;
                    self.save_agent(&agent).await?;
                    return Ok(TurnRunSummary {
                        turn_id,
                        final_response,
                        invoked_tools,
                        triggered_guardrails,
                        contract_violations,
                        total_input_tokens,
                        total_output_tokens,
                        latency_ms: start.elapsed().as_millis() as u64,
                        paused_on_interaction: Some(interaction.id),
                        paused_on_custom_tool: None,
                    });
                }

                // Branch cleanly by optional SandboxIsolationMode
                let exec_res = match effective_sandbox_mode {
                    SandboxIsolationMode::DualSandbox => {
                        let contract = self.build_sandbox_contract(&agent, compiled).await;
                        let intent = ExecutionIntent {
                            intent_id: self.deps.ids.next_uuid(),
                            tool_call_id: tc.id,
                            agent_id: agent.id,
                            turn_id,
                            tool_name: tc.name.clone(),
                            capability: capability_for_tool(&tc.name),
                            arguments: tc.input.clone(),
                            target_machine_id: None,
                            target_memory_store: extract_memory_store_name(&tc.input),
                            taint: current_taint,
                            idempotency_key: format!("{}:{}", turn_id.encode(), tc.id.encode()),
                            issued_at: self.deps.clock.now(),
                        };
                        match self
                            .contract_broker
                            .evaluate_and_mint_grant(
                                &contract,
                                &intent,
                                perm_mode,
                                false,
                                turn_tool_calls,
                                consecutive_tool_errors,
                            )
                            .await?
                        {
                            BrokerDecision::Granted(grant) => {
                                // Execution Sandbox verifies PQC Ed25519 + ML-DSA-65 signature before running!
                                self.contract_broker
                                    .verify_grant_in_exec_sandbox(&contract, &intent, &grant)?;
                                let t0 = Instant::now();
                                let raw = self
                                    .dispatch_builtin_or_mcp_tool(&agent, compiled, &tc)
                                    .await;
                                let dur = t0.elapsed().as_millis() as u64;
                                match raw {
                                    Ok((text, structured)) => {
                                        let receipt = self.contract_broker.seal_execution_receipt(
                                            &contract,
                                            &grant,
                                            true,
                                            &text,
                                            structured,
                                            Vec::new(),
                                            dur,
                                        )?;
                                        // Broker verifies Execution Sandbox receipt signature!
                                        use cobordum_ports::sandbox_zone::ContractBrokerPort as _;
                                        self.contract_broker.verify_receipt(&grant, &receipt).await?;
                                        Ok((ToolCallOutcome::Succeeded, receipt.output_text, receipt.structured_data))
                                    }
                                    Err(err) => Ok((ToolCallOutcome::Failed, err.message, None)),
                                }
                            }
                            BrokerDecision::RequireHumanApproval { reason } => {
                                let interaction = self
                                    .open_permission_interaction(&agent, &tc, Some(&reason))
                                    .await?;
                                tc.state = ToolCallState::AwaitingPermission;
                                self.save_tool_call(&tc).await?;
                                self.emit_tool_call_update(&agent, &tc, Some(&interaction))
                                    .await;
                                agent.activity_state = AgentActivityState::WaitingOnInteraction;
                                self.save_agent(&agent).await?;
                                return Ok(TurnRunSummary {
                                    turn_id,
                                    final_response,
                                    invoked_tools,
                                    triggered_guardrails,
                                    contract_violations,
                                    total_input_tokens,
                                    total_output_tokens,
                                    latency_ms: start.elapsed().as_millis() as u64,
                                    paused_on_interaction: Some(interaction.id),
                                    paused_on_custom_tool: None,
                                });
                            }
                            BrokerDecision::Denied { reason } => {
                                contract_violations += 1;
                                Ok((ToolCallOutcome::Denied, reason, None))
                            }
                        }
                    }
                    SandboxIsolationMode::Direct => {
                        // Direct mode: enforce Guardrails + standard Cobordum ToolPermissionMode
                        let gr = evaluate_tool_execution_guardrails(
                            &self.deps.config.default_guardrails,
                            &tc.name,
                            &tc.input,
                            turn_tool_calls,
                            consecutive_tool_errors,
                            current_taint,
                        );
                        for v in &gr.violations {
                            triggered_guardrails.push(v.rule_id.clone());
                        }
                        if !gr.allowed || perm_mode == ToolPermissionMode::AlwaysDeny {
                            let reason = if !gr.allowed {
                                gr.violations
                                    .iter()
                                    .map(|v| v.description.as_str())
                                    .collect::<Vec<_>>()
                                    .join("; ")
                            } else {
                                format!("tool '{}' is denied by always_deny permission", tc.name)
                            };
                            Ok((ToolCallOutcome::Denied, reason, None))
                        } else if gr.require_approval || perm_mode == ToolPermissionMode::AlwaysAsk {
                            let interaction = self
                                .open_permission_interaction(&agent, &tc, None)
                                .await?;
                            tc.state = ToolCallState::AwaitingPermission;
                            self.save_tool_call(&tc).await?;
                            self.emit_tool_call_update(&agent, &tc, Some(&interaction))
                                .await;
                            agent.activity_state = AgentActivityState::WaitingOnInteraction;
                            self.save_agent(&agent).await?;
                            return Ok(TurnRunSummary {
                                turn_id,
                                final_response,
                                invoked_tools,
                                triggered_guardrails,
                                contract_violations,
                                total_input_tokens,
                                total_output_tokens,
                                latency_ms: start.elapsed().as_millis() as u64,
                                paused_on_interaction: Some(interaction.id),
                                paused_on_custom_tool: None,
                            });
                        } else {
                            match self
                                .dispatch_builtin_or_mcp_tool(&agent, compiled, &tc)
                                .await
                            {
                                Ok((text, structured)) => {
                                    let out_gr = evaluate_text_guardrails(
                                        &self.deps.config.default_guardrails,
                                        &text,
                                        current_taint,
                                    );
                                    for v in &out_gr.violations {
                                        triggered_guardrails.push(v.rule_id.clone());
                                    }
                                    if !out_gr.allowed {
                                        Ok((
                                            ToolCallOutcome::Denied,
                                            "tool output blocked by outbound guardrail policy"
                                                .to_owned(),
                                            None,
                                        ))
                                    } else {
                                        Ok((
                                            ToolCallOutcome::Succeeded,
                                            out_gr.sanitized_text.unwrap_or(text),
                                            structured,
                                        ))
                                    }
                                }
                                Err(err) => Ok((ToolCallOutcome::Failed, err.message, None)),
                            }
                        }
                    }
                };

                turn_tool_calls += 1;
                let (outcome, mut output_text, structured) = exec_res?;
                if outcome == ToolCallOutcome::Succeeded {
                    consecutive_tool_errors = 0;
                } else {
                    consecutive_tool_errors += 1;
                }

                // >50 KiB tool output spilling to Artifact store (exact Cobordum rule!)
                if output_text.len() > MAX_TOOL_RESULT_INLINE_BYTES {
                    let art = self
                        .store_artifact(
                            agent.org_id,
                            agent.project_id,
                            agent.id,
                            "text/plain",
                            Some(format!("{}-output.txt", tc.name)),
                            Bytes::from(output_text.clone()),
                        )
                        .await?;
                    let preview: String = output_text.chars().take(TOOL_RESULT_PREVIEW_BYTES).collect();
                    output_text = format!(
                        "{preview}\n\n[Output truncated: full {} bytes saved to /artifacts/{}]",
                        art.size_bytes,
                        art.id.encode()
                    );
                }

                // External data tools elevate taint for subsequent steps in the turn
                if matches!(
                    capability_for_tool(&tc.name),
                    Capability::WebRead | Capability::McpCall | Capability::IntegrationRead
                ) {
                    current_taint = TaintLevel::Untrusted;
                }

                tc.state = ToolCallState::Completed;
                tc.outcome = Some(outcome);
                tc.output_text = Some(output_text.clone());
                tc.structured_data = structured.clone();
                tc.completed_at = Some(self.deps.clock.now());
                self.save_tool_call(&tc).await?;
                self.emit_tool_call_update(&agent, &tc, None).await;
                self.deps.metrics.record_tool_call(
                    &tc.name,
                    &format!("{outcome:?}"),
                    start.elapsed().as_secs_f64(),
                );

                let mut result_blocks = vec![ContentBlock::Text {
                    text: output_text,
                    metadata: None,
                }];
                if let Some(val) = structured {
                    result_blocks.push(ContentBlock::StructuredData {
                        value: val,
                        exclude_from_model_context: false,
                        metadata: None,
                    });
                }

                let tr_seq = self.deps.events.next_sequence(agent.id).await?;
                let tr_ev = AgentEvent {
                    id: PublicId::new(IdKind::AgentEvent),
                    org_id: agent.org_id,
                    project_id: agent.project_id,
                    agent_id: agent.id,
                    agent_profile_id: agent.agent_profile_id,
                    parent_agent_id: agent.parent_agent_id,
                    root_agent_id: agent.root_agent_id,
                    turn_id,
                    turn_sequence: turn_seq,
                    is_opening_event: false,
                    sequence: tr_seq,
                    event_kind: AgentEventKind::ToolResult,
                    created_at: self.deps.clock.now(),
                    payload: AgentEventPayload::ToolResult {
                        tool_call_id: tc.id,
                        outcome,
                        content_blocks: result_blocks,
                    },
                };
                self.emit_durable_event(&tr_ev).await?;
            }
        }

        agent.activity_state = AgentActivityState::Idle;
        agent.updated_at = self.deps.clock.now();
        self.save_agent(&agent).await?;

        Ok(TurnRunSummary {
            turn_id,
            final_response,
            invoked_tools,
            triggered_guardrails,
            contract_violations,
            total_input_tokens,
            total_output_tokens,
            latency_ms: start.elapsed().as_millis() as u64,
            paused_on_interaction: None,
            paused_on_custom_tool: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_single_tool(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
        tc: &ToolCallRecord,
        taint: TaintLevel,
        human_approved: bool,
        turn_tool_calls: u32,
        consecutive_errors: u32,
    ) -> DomainResult<(String, Option<serde_json::Value>)> {
        let mode = if self.deps.config.sandbox_mode == SandboxIsolationMode::DualSandbox {
            SandboxIsolationMode::DualSandbox
        } else {
            agent
                .sandbox_mode_override
                .unwrap_or(self.deps.config.sandbox_mode)
        };
        if mode == SandboxIsolationMode::DualSandbox {
            let contract = self.build_sandbox_contract(agent, compiled).await;
            let intent = ExecutionIntent {
                intent_id: self.deps.ids.next_uuid(),
                tool_call_id: tc.id,
                agent_id: agent.id,
                turn_id: tc.turn_id,
                tool_name: tc.name.clone(),
                capability: capability_for_tool(&tc.name),
                arguments: tc.input.clone(),
                target_machine_id: None,
                target_memory_store: extract_memory_store_name(&tc.input),
                taint,
                idempotency_key: format!("approved:{}", tc.id.encode()),
                issued_at: self.deps.clock.now(),
            };
            match self
                .contract_broker
                .evaluate_and_mint_grant(
                    &contract,
                    &intent,
                    ToolPermissionMode::AlwaysAsk,
                    human_approved,
                    turn_tool_calls,
                    consecutive_errors,
                )
                .await?
            {
                BrokerDecision::Granted(grant) => {
                    self.contract_broker
                        .verify_grant_in_exec_sandbox(&contract, &intent, &grant)?;
                    let (text, structured) =
                        self.dispatch_builtin_or_mcp_tool(agent, compiled, tc).await?;
                    let receipt = self.contract_broker.seal_execution_receipt(
                        &contract,
                        &grant,
                        true,
                        &text,
                        structured,
                        Vec::new(),
                        1,
                    )?;
                    use cobordum_ports::sandbox_zone::ContractBrokerPort as _;
                    self.contract_broker.verify_receipt(&grant, &receipt).await?;
                    Ok((receipt.output_text, receipt.structured_data))
                }
                BrokerDecision::Denied { reason }
                | BrokerDecision::RequireHumanApproval { reason } => {
                    Err(DomainError::contract_violation(reason))
                }
            }
        } else {
            self.dispatch_builtin_or_mcp_tool(agent, compiled, tc).await
        }
    }

    async fn dispatch_builtin_or_mcp_tool(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
        tc: &ToolCallRecord,
    ) -> DomainResult<(String, Option<serde_json::Value>)> {
        // MCP remote tool (`mcp__<server>__<tool>`)
        if let Some(rest) = tc.name.strip_prefix("mcp__")
            && let Some((server_key, remote_tool)) = rest.split_once("__")
        {
            let srv = compiled
                .definition
                .mcp
                .as_ref()
                .and_then(|m| m.get(server_key))
                .ok_or_else(|| DomainError::not_found(format!("MCP server '{server_key}' not configured")))?;
            let res = self
                .deps
                .mcp_client
                .call_tool(&srv.url, None, remote_tool, tc.input.clone())
                .await?;
            let text = serde_json::to_string(&res.content).unwrap_or_else(|_| "[]".to_owned());
            return Ok((text, Some(serde_json::json!(res.content))));
        }

        match tc.name.as_str() {
            "get_current_time" => {
                let now = self.deps.clock.now();
                let val = serde_json::json!({
                    "current_time": now.to_rfc3339(),
                    "unix_seconds": now.timestamp(),
                    "weekday": now.format("%A").to_string(),
                });
                Ok((val.to_string(), Some(val)))
            }
            "storage_list" => {
                let pattern = tc
                    .input
                    .get("pattern")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("/memory");
                let mounted: BTreeSet<&str> = compiled
                    .definition
                    .memory_stores
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .map(|ms| ms.name.as_str())
                    .collect();
                let mut entries = Vec::new();
                if let Some(rest) = pattern.strip_prefix("/memory/") {
                    let store_name = rest.split('/').next().unwrap_or("");
                    if !mounted.contains(store_name) {
                        return Err(DomainError::forbidden(format!(
                            "memory store '{store_name}' is not mounted on this agent"
                        )));
                    }
                    if let Some(store) = self
                        .secret_skill_memory
                        .get_memory_store_by_name(agent.org_id, agent.project_id, store_name)
                        .await?
                    {
                        for f in self.secret_skill_memory.list_memory_files(store.id, None).await? {
                            entries.push(serde_json::json!({
                                "path": format!("/memory/{}/{}", store.name, f.path),
                                "size_bytes": f.size_bytes,
                                "digest": f.digest,
                            }));
                        }
                    }
                } else if let Some(stores) = &compiled.definition.memory_stores {
                    for ms in stores {
                        if let Some(store) = self
                            .secret_skill_memory
                            .get_memory_store_by_name(agent.org_id, agent.project_id, &ms.name)
                            .await?
                        {
                            for f in self.secret_skill_memory.list_memory_files(store.id, None).await? {
                                entries.push(serde_json::json!({
                                    "path": format!("/memory/{}/{}", store.name, f.path),
                                    "size_bytes": f.size_bytes,
                                    "digest": f.digest,
                                }));
                            }
                        }
                    }
                }
                let val = serde_json::json!({"entries": entries});
                Ok((val.to_string(), Some(val)))
            }
            "storage_read" => {
                let path = tc
                    .input
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("storage_read requires 'path'"))?;
                if let Some(rest) = path.strip_prefix("/memory/") {
                    let Some((store_name, rel_path)) = rest.split_once('/') else {
                        return Err(DomainError::validation("invalid /memory/<store>/<file> path"));
                    };
                    let mounted = compiled
                        .definition
                        .memory_stores
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .any(|ms| ms.name == store_name);
                    if !mounted {
                        return Err(DomainError::forbidden(format!(
                            "memory store '{store_name}' is not mounted on this agent"
                        )));
                    }
                    let store = self
                        .secret_skill_memory
                        .get_memory_store_by_name(agent.org_id, agent.project_id, store_name)
                        .await?
                        .ok_or_else(|| DomainError::not_found("memory store not found"))?;
                    let (bytes, digest) = self
                        .secret_skill_memory
                        .read_memory_file(store.id, rel_path)
                        .await?;
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    let val = serde_json::json!({"path": path, "digest": digest, "content": text});
                    Ok((text, Some(val)))
                } else if let Some(art_id_str) = path.strip_prefix("/artifacts/") {
                    let art_id = PublicId::parse(IdKind::Artifact, art_id_str)?;
                    let art_rec = self
                        .deps
                        .resources
                        .get(KIND_ARTIFACT, &art_id.encode())
                        .await?
                        .ok_or_else(|| DomainError::not_found("artifact not found"))?;
                    let art: ArtifactRecord = serde_json::from_value(art_rec.payload)
                        .map_err(|e| DomainError::internal(e.to_string()))?;
                    if art.org_id != agent.org_id || art.project_id != agent.project_id {
                        return Err(DomainError::not_found("artifact not found"));
                    }
                    let (bytes, digest) = self
                        .deps
                        .blobs
                        .get_blob(&format!("artifacts/{}", art_id.encode()))
                        .await?
                        .ok_or_else(|| DomainError::not_found("artifact not found"))?;
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    let val = serde_json::json!({"path": path, "digest": digest, "content": text});
                    Ok((text, Some(val)))
                } else {
                    Err(DomainError::validation(
                        "storage_read path must start with /memory/ or /artifacts/",
                    ))
                }
            }
            "storage_write" => {
                let path = tc
                    .input
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("storage_write requires 'path'"))?;
                let rest = path
                    .strip_prefix("/memory/")
                    .ok_or_else(|| DomainError::validation("storage_write path must start with /memory/"))?;
                let (store_name, rel_path) = rest
                    .split_once('/')
                    .ok_or_else(|| DomainError::validation("expected /memory/<store>/<path>"))?;
                let mount = compiled
                    .definition
                    .memory_stores
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .find(|ms| ms.name == store_name)
                    .ok_or_else(|| {
                        DomainError::forbidden(format!(
                            "memory store '{store_name}' is not mounted on this agent"
                        ))
                    })?;
                if mount.access != MemoryStoreAccess::ReadWrite {
                    return Err(DomainError::new(
                        ErrorCode::FileReadOnly,
                        "memory store mount is read-only for this agent",
                    ));
                }
                let store = self
                    .secret_skill_memory
                    .get_memory_store_by_name(agent.org_id, agent.project_id, store_name)
                    .await?
                    .ok_or_else(|| DomainError::not_found("memory store not found"))?;
                if store.agent_access != MemoryStoreAccess::ReadWrite {
                    return Err(DomainError::new(
                        ErrorCode::FileReadOnly,
                        "memory store is read-only",
                    ));
                }
                let content = tc
                    .input
                    .get("content")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let append = tc
                    .input
                    .get("append")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let final_bytes = if append {
                    let mut existing = self
                        .secret_skill_memory
                        .read_memory_file(store.id, rel_path)
                        .await
                        .map(|(b, _)| b.to_vec())
                        .unwrap_or_default();
                    existing.extend_from_slice(content.as_bytes());
                    Bytes::from(existing)
                } else {
                    Bytes::from(content.as_bytes().to_vec())
                };
                let (saved_path, digest) = self
                    .secret_skill_memory
                    .write_memory_file_cas(store.id, rel_path, final_bytes, None, true)
                    .await?;
                let val = serde_json::json!({
                    "path": format!("/memory/{}/{}", store.name, saved_path),
                    "digest": digest,
                });
                Ok((val.to_string(), Some(val)))
            }
            "storage_search" => {
                let path = tc
                    .input
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("/memory");
                let args = tc
                    .input
                    .get("args")
                    .and_then(serde_json::Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let pattern = args
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .find(|a| !a.starts_with('-'))
                    .unwrap_or(".*");
                let case_i = args.iter().any(|a| a.as_str() == Some("-i"));
                let limit = tc
                    .input
                    .get("limit")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(20) as usize;
                let mounted: BTreeSet<&str> = compiled
                    .definition
                    .memory_stores
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .map(|ms| ms.name.as_str())
                    .collect();
                let mut matches = Vec::new();
                if let Some(rest) = path.strip_prefix("/memory/") {
                    let store_name = rest.split('/').next().unwrap_or("");
                    if !mounted.contains(store_name) {
                        return Err(DomainError::forbidden(format!(
                            "memory store '{store_name}' is not mounted on this agent"
                        )));
                    }
                    if let Some(store) = self
                        .secret_skill_memory
                        .get_memory_store_by_name(agent.org_id, agent.project_id, store_name)
                        .await?
                    {
                        matches = self
                            .secret_skill_memory
                            .search_memory_store(store.id, pattern, case_i, limit)
                            .await?;
                    }
                }
                let val = serde_json::json!({"matches": matches});
                Ok((val.to_string(), Some(val)))
            }
            "web_search" => {
                let q = tc
                    .input
                    .get("query")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("web_search requires 'query'"))?;
                let n = tc
                    .input
                    .get("num_results")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(5) as usize;
                let hits = self.deps.web_access.web_search(q, n, None, &[]).await?;
                let val = serde_json::json!({"results": hits});
                Ok((val.to_string(), Some(val)))
            }
            "web_fetch" => {
                let url = tc
                    .input
                    .get("url")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("web_fetch requires 'url'"))?;
                let fmt = tc
                    .input
                    .get("format")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("markdown");
                let timeout = tc
                    .input
                    .get("timeout_seconds")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(30);
                let res = self.deps.web_access.web_fetch(url, fmt, timeout).await?;
                let val = serde_json::to_value(&res).unwrap_or(serde_json::Value::Null);
                Ok((res.content, Some(val)))
            }
            "tool_search" => {
                let pat = tc
                    .input
                    .get("pattern")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(".*");
                let re = regex::Regex::new(&format!("(?i){pat}"))
                    .map_err(|e| DomainError::validation(format!("invalid tool_search regex: {e}")))?;
                let max_res = tc
                    .input
                    .get("max_results")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(5) as usize;
                let matches: Vec<serde_json::Value> = builtin_tool_catalog()
                    .into_iter()
                    .filter(|t| re.is_match(t.name) || re.is_match(t.description))
                    .take(max_res)
                    .map(|t| {
                        serde_json::json!({
                            "name": t.name,
                            "description": t.description,
                            "input_schema": t.input_schema,
                        })
                    })
                    .collect();
                let val = serde_json::json!({"tools": matches});
                Ok((val.to_string(), Some(val)))
            }
            "spawn_agent" => {
                let key = tc
                    .input
                    .get("agent")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("spawn_agent requires 'agent'"))?;
                let task = tc
                    .input
                    .get("task")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("spawn_agent requires 'task'"))?;
                let sub_def = compiled
                    .definition
                    .subagents
                    .as_ref()
                    .and_then(|s| s.get(key))
                    .ok_or_else(|| DomainError::not_found(format!("subagent '{key}' not defined")))?;
                let child_compiled = derive_subagent_config(compiled, sub_def, agent.depth + 1);
                let child_src = serde_json::to_string(&child_compiled.definition)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                let child_cfg = self
                    .create_agent_config_internal(
                        agent.org_id,
                        agent.project_id,
                        &child_src,
                        ConfigSourceFormat::Json,
                    )
                    .await?;
                let now = self.deps.clock.now();
                let child_id = PublicId::new(IdKind::Agent);
                let child = AgentRecord {
                    id: child_id,
                    org_id: agent.org_id,
                    project_id: agent.project_id,
                    root_agent_id: agent.root_agent_id,
                    parent_agent_id: Some(agent.id),
                    subagent_key: Some(key.to_owned()),
                    agent_profile_id: None,
                    current_config_id: child_cfg.id,
                    state: AgentState::Active,
                    activity_state: AgentActivityState::Idle,
                    name: tc
                        .input
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(key)
                        .to_owned(),
                    depth: agent.depth + 1,
                    turn_counter: 0,
                    sandbox_mode_override: agent.sandbox_mode_override,
                    created_at: now,
                    updated_at: now,
                    archived_at: None,
                };
                self.save_agent(&child).await?;
                let child_input = self
                    .enqueue_input_internal(
                        &child,
                        vec![ContentBlock::Text {
                            text: task.to_owned(),
                            metadata: None,
                        }],
                        AgentInputDeliveryMode::Queued,
                        None,
                        None,
                        None,
                    )
                    .await?;
                let svc = self.clone();
                tokio::spawn(async move {
                    let _ = svc.run_agent_turn(child_id, child_input).await;
                });
                let val = serde_json::json!({"agent_id": child_id.encode(), "state": "active"});
                Ok((val.to_string(), Some(val)))
            }
            "list_agents" => {
                let rows = self
                    .deps
                    .resources
                    .list(
                        KIND_AGENT,
                        Some(&agent.org_id.encode()),
                        Some(&agent.project_id.encode()),
                        None,
                        false,
                    )
                    .await?;
                let agents: Vec<serde_json::Value> = rows
                    .into_iter()
                    .filter_map(|r| serde_json::from_value::<AgentRecord>(r.payload).ok())
                    .filter(|a| a.id != agent.id)
                    .map(|a| {
                        serde_json::json!({
                            "id": a.id.encode(),
                            "name": a.name,
                            "state": a.state,
                            "activity_state": a.activity_state,
                            "parent_agent_id": a.parent_agent_id.map(|p| p.encode()),
                        })
                    })
                    .collect();
                let val = serde_json::json!({"agents": agents});
                Ok((val.to_string(), Some(val)))
            }
            "run_command" => {
                if !self.deps.config.allow_local_host_exec {
                    return Err(DomainError::forbidden(
                        "local host shell execution is disabled; attach an isolated machine sandbox or set COBORDUM_ALLOW_LOCAL_HOST_EXEC=1 for local dev",
                    ));
                }
                let cmd = tc
                    .input
                    .get("command")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("run_command requires 'command'"))?;
                let shell = tc
                    .input
                    .get("shell")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("sh");
                let (exit_code, combined) = self
                    .deps
                    .local_exec
                    .run_command(agent.id, shell, cmd, 30)
                    .await?;
                let val = serde_json::json!({
                    "exit_code": exit_code,
                    "output": combined,
                });
                Ok((combined, Some(val)))
            }
            _ => {
                let val = serde_json::json!({
                    "tool": tc.name,
                    "status": "executed",
                    "input": tc.input,
                });
                Ok((val.to_string(), Some(val)))
            }
        }
    }

    async fn build_sandbox_contract(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
    ) -> SandboxContract {
        let mut allowed_tools: BTreeSet<String> = compiled
            .effective_tools
            .iter()
            .filter(|(_, e)| e.enabled.unwrap_or(true))
            .map(|(k, _)| k.clone())
            .collect();
        // Always include get_current_time if requested explicitly
        let mut allowed_capabilities: BTreeSet<Capability> = allowed_tools
            .iter()
            .map(|t| capability_for_tool(t))
            .collect();
        if let Some(mcp) = &compiled.definition.mcp
            && !mcp.is_empty()
        {
            allowed_capabilities.insert(Capability::McpCall);
        }
        if allowed_tools.is_empty() {
            allowed_tools.insert("get_current_time".to_owned());
            allowed_capabilities.insert(Capability::TimeRead);
        }
        let mut read_stores = BTreeSet::new();
        let mut write_stores = BTreeSet::new();
        if let Some(stores) = &compiled.definition.memory_stores {
            for ms in stores {
                read_stores.insert(ms.name.clone());
                if ms.access == MemoryStoreAccess::ReadWrite {
                    write_stores.insert(ms.name.clone());
                }
            }
        }
        let mut exec_only_secret_redactions = Vec::new();
        if let Some(machines) = &compiled.definition.machine_sources {
            for ms in machines {
                for sec_name in ms.secret_env_overlay.values().flatten() {
                    // Check both project-owned and org-owned secrets!
                    let found_rec = match self
                        .deps
                        .resources
                        .find_by_name(
                            crate::secret_skill_memory_service::KIND_SECRET,
                            Some(&agent.org_id.encode()),
                            Some(&agent.project_id.encode()),
                            sec_name,
                        )
                        .await
                    {
                        Ok(Some(r)) => Some(r),
                        _ => self
                            .deps
                            .resources
                            .find_by_name(
                                crate::secret_skill_memory_service::KIND_SECRET,
                                Some(&agent.org_id.encode()),
                                None,
                                sec_name,
                            )
                            .await
                            .ok()
                            .flatten(),
                    };
                    if let Some(sec_rec) = found_rec
                        && let Ok(sec_id) = PublicId::parse(IdKind::Secret, &sec_rec.id)
                        && let Ok(decrypted) = self
                            .secret_skill_memory
                            .decrypt_secret_internal(agent.org_id, sec_id)
                            .await
                    {
                        for v in decrypted.values() {
                            if !v.is_empty() {
                                exec_only_secret_redactions.push(v.clone());
                            }
                        }
                    }
                }
            }
        }
        SandboxContract {
            contract_id: self.deps.ids.next_uuid(),
            org_id: agent.org_id,
            project_id: agent.project_id,
            agent_id: agent.id,
            config_id: agent.current_config_id,
            allowed_tools,
            allowed_capabilities,
            allowed_machines: BTreeSet::new(),
            allowed_memory_stores_read: read_stores,
            allowed_memory_stores_write: write_stores,
            max_result_bytes: MAX_TOOL_RESULT_INLINE_BYTES,
            grant_ttl_seconds: 120,
            require_human_approval_on_tainted_escalation: true,
            exec_only_secret_redactions,
        }
    }

    async fn resolve_model_endpoint(
        &self,
        org_id: PublicId,
        provider_config_name: &str,
    ) -> DomainResult<(ModelApiFormat, ModelApiVariant, String, Option<(String, String)>)> {
        if let Some(rec) = self
            .deps
            .resources
            .find_by_name(
                KIND_MODEL_PROVIDER,
                Some(&org_id.encode()),
                None,
                provider_config_name,
            )
            .await?
        {
            let fmt: ModelApiFormat = rec
                .payload
                .get("api_format")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or(ModelApiFormat::OpenaiChatCompletions);
            let variant: ModelApiVariant = rec
                .payload
                .get("api_variant")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or(ModelApiVariant::Default);
            let base_url = rec
                .payload
                .get("base_url")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("http://127.0.0.1:11434")
                .to_owned();
            let mut auth_header = None;
            if let Some(sec_id_str) = rec
                .payload
                .get("credential_secret_id")
                .and_then(serde_json::Value::as_str)
                && let Ok(sec_id) = PublicId::parse(IdKind::Secret, sec_id_str)
                && let Ok(decrypted) = self
                    .secret_skill_memory
                    .decrypt_secret_internal(org_id, sec_id)
                    .await
                && let Some(val) = decrypted.get("value")
            {
                let auth_kind = rec
                    .payload
                    .get("auth_kind")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("bearer_token");
                if auth_kind == "api_key_header" {
                    let hname = rec
                        .payload
                        .get("auth_header_name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("x-api-key");
                    auth_header = Some((hname.to_owned(), val.clone()));
                } else {
                    auth_header = Some(("Authorization".to_owned(), format!("Bearer {val}")));
                }
            }
            return Ok((fmt, variant, base_url, auth_header));
        }
        // Convenient built-in local Ollama fallback when provider_config is "local-ollama" / "ollama"
        if provider_config_name.eq_ignore_ascii_case("local-ollama")
            || provider_config_name.eq_ignore_ascii_case("ollama")
        {
            return Ok((
                ModelApiFormat::OllamaNative,
                ModelApiVariant::Default,
                self.deps.config.ollama_base_url.clone(),
                None,
            ));
        }
        Err(DomainError::not_found(format!(
            "model provider config '{provider_config_name}' not found"
        )))
    }

    async fn open_permission_interaction(
        &self,
        agent: &AgentRecord,
        tc: &ToolCallRecord,
        reason: Option<&str>,
    ) -> DomainResult<AgentInteraction> {
        let preview = serde_json::to_string(&tc.input)
            .unwrap_or_else(|_| "{}".to_owned())
            .chars()
            .take(512)
            .collect::<String>();
        let form = InteractionForm::permission_form(&tc.name, &preview, reason);
        let interaction = AgentInteraction {
            id: PublicId::new(IdKind::AgentInteraction),
            project_id: agent.project_id,
            agent_id: agent.id,
            turn_id: tc.turn_id,
            tool_call_id: tc.id,
            interaction_kind: AgentInteractionKind::Permission,
            state: AgentInteractionState::Open,
            request: form,
            resolution: None,
            resolved_by_actor_id: None,
            destination: None,
            created_at: self.deps.clock.now(),
            resolved_at: None,
        };
        self.save_interaction(agent.org_id, &interaction).await?;
        Ok(interaction)
    }

    async fn open_question_interaction(
        &self,
        agent: &AgentRecord,
        tc: &ToolCallRecord,
    ) -> DomainResult<AgentInteraction> {
        let mut questions = Vec::new();
        if let Some(arr) = tc.input.get("questions").and_then(serde_json::Value::as_array) {
            for q in arr {
                let prompt = q
                    .get("prompt")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("Please respond")
                    .to_owned();
                let multiple = q
                    .get("multiple")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let mut options: Vec<InteractionOption> = q
                    .get("options")
                    .and_then(serde_json::Value::as_array)
                    .map(|opts| {
                        opts.iter()
                            .filter_map(|o| o.get("label").and_then(serde_json::Value::as_str))
                            .map(|l| InteractionOption {
                                label: l.to_owned(),
                                allows_text: false,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                // Cobordum automatically appends free-text Other option
                options.push(InteractionOption {
                    label: "Other".to_owned(),
                    allows_text: true,
                });
                questions.push(InteractionQuestion {
                    prompt,
                    multiple,
                    options,
                });
            }
        }
        if questions.is_empty() {
            questions.push(InteractionQuestion {
                prompt: "Agent requires input".to_owned(),
                multiple: false,
                options: vec![InteractionOption {
                    label: "Other".to_owned(),
                    allows_text: true,
                }],
            });
        }
        let form = InteractionForm {
            title: "Agent question".to_owned(),
            context: Vec::new(),
            questions,
        };
        let interaction = AgentInteraction {
            id: PublicId::new(IdKind::AgentInteraction),
            project_id: agent.project_id,
            agent_id: agent.id,
            turn_id: tc.turn_id,
            tool_call_id: tc.id,
            interaction_kind: AgentInteractionKind::Question,
            state: AgentInteractionState::Open,
            request: form,
            resolution: None,
            resolved_by_actor_id: None,
            destination: None,
            created_at: self.deps.clock.now(),
            resolved_at: None,
        };
        self.save_interaction(agent.org_id, &interaction).await?;
        Ok(interaction)
    }

    async fn save_interaction(
        &self,
        org_id: PublicId,
        interaction: &AgentInteraction,
    ) -> DomainResult<()> {
        let now = self.deps.clock.now();
        self.deps
            .resources
            .upsert(StoredResource {
                id: interaction.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: Some(interaction.project_id.encode()),
                parent_id: Some(interaction.agent_id.encode()),
                kind: KIND_INTERACTION.to_owned(),
                name: None,
                state: Some(
                    serde_json::to_string(&interaction.state)
                        .unwrap_or_default()
                        .trim_matches('"')
                        .to_owned(),
                ),
                payload: serde_json::to_value(interaction)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: interaction.created_at,
                updated_at: now,
                deleted_at: None,
            })
            .await
    }

    async fn save_tool_call(&self, tc: &ToolCallRecord) -> DomainResult<()> {
        let now = self.deps.clock.now();
        self.deps
            .resources
            .upsert(StoredResource {
                id: tc.id.encode(),
                org_id: Some(tc.org_id.encode()),
                project_id: Some(tc.project_id.encode()),
                parent_id: Some(tc.agent_id.encode()),
                kind: KIND_TOOL_CALL.to_owned(),
                name: Some(tc.name.clone()),
                state: Some(
                    serde_json::to_string(&tc.state)
                        .unwrap_or_default()
                        .trim_matches('"')
                        .to_owned(),
                ),
                payload: serde_json::to_value(tc)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: tc.created_at,
                updated_at: now,
                deleted_at: None,
            })
            .await
    }

    pub async fn store_artifact(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        content_type: &str,
        filename: Option<String>,
        bytes: Bytes,
    ) -> DomainResult<ArtifactRecord> {
        let id = PublicId::new(IdKind::Artifact);
        let size_bytes = bytes.len();
        let digest = self
            .deps
            .blobs
            .put_blob(&format!("artifacts/{}", id.encode()), bytes)
            .await?;
        let now = self.deps.clock.now();
        let art = ArtifactRecord {
            id,
            org_id,
            project_id,
            agent_id,
            content_type: content_type.to_owned(),
            filename,
            digest,
            size_bytes,
            created_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: id.encode(),
                org_id: Some(org_id.encode()),
                project_id: Some(project_id.encode()),
                parent_id: Some(agent_id.encode()),
                kind: KIND_ARTIFACT.to_owned(),
                name: art.filename.clone(),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&art)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(art)
    }

    async fn emit_durable_event(&self, ev: &AgentEvent) -> DomainResult<()> {
        self.deps.events.append_event(ev).await?;
        let _ = self
            .deps
            .event_bus
            .publish_agent_stream(ev.agent_id, SseStreamEvent::AgentEvent(ev.clone()))
            .await;
        Ok(())
    }

    async fn emit_tool_call_update(
        &self,
        agent: &AgentRecord,
        tc: &ToolCallRecord,
        interaction: Option<&AgentInteraction>,
    ) {
        let update = ToolCallUpdateEvent {
            org_id: agent.org_id,
            project_id: agent.project_id,
            agent_id: agent.id,
            agent_profile_id: agent.agent_profile_id,
            parent_agent_id: agent.parent_agent_id,
            root_agent_id: agent.root_agent_id,
            tool_call_id: tc.id,
            parent_tool_call_id: None,
            state: tc.state,
            name: (tc.tool_type == ToolCallType::Custom && tc.state == ToolCallState::Ready)
                .then(|| tc.name.clone()),
            input: (tc.tool_type == ToolCallType::Custom && tc.state == ToolCallState::Ready)
                .then(|| tc.input.clone()),
            interaction_update: interaction.map(|i| InteractionUpdatePayload {
                id: i.id,
                interaction_kind: i.interaction_kind,
                state: i.state,
            }),
        };
        let _ = self
            .deps
            .event_bus
            .publish_agent_stream(agent.root_agent_id, SseStreamEvent::ToolCallUpdate(update))
            .await;
    }

    async fn record_usage(
        &self,
        agent: &AgentRecord,
        model_name: &str,
        usage: &ModelUsage,
    ) -> DomainResult<()> {
        let now = self.deps.clock.now();
        let rec_id = self.deps.ids.next_uuid().to_string();
        self.deps
            .resources
            .upsert(StoredResource {
                id: rec_id,
                org_id: Some(agent.org_id.encode()),
                project_id: Some(agent.project_id.encode()),
                parent_id: Some(agent.id.encode()),
                kind: KIND_USAGE_RECORD.to_owned(),
                name: Some(model_name.to_owned()),
                state: Some("committed".to_owned()),
                payload: serde_json::json!({
                    "agent_id": agent.id.encode(),
                    "agent_profile_id": agent.agent_profile_id.map(|p| p.encode()),
                    "model_name": model_name,
                    "input_tokens_total": usage.input_tokens_total,
                    "output_tokens_total": usage.output_tokens_total,
                    "timestamp": now.to_rfc3339(),
                }),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await
    }
}

fn build_messages_from_events(events: &[AgentEvent]) -> Vec<ModelChatMessage> {
    let mut msgs = Vec::new();
    let mut tool_names: BTreeMap<PublicId, String> = BTreeMap::new();
    for ev in events {
        match &ev.payload {
            AgentEventPayload::AgentInput {
                input_kind: AgentInputKind::Content,
                content_blocks,
                ..
            } => {
                let text = content_blocks
                    .iter()
                    .filter_map(|b| match b {
                        ContentBlock::Text { text, .. } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                if !text.is_empty() {
                    msgs.push(ModelChatMessage::User { content: text });
                }
            }
            AgentEventPayload::ModelOutput { content_blocks, .. } => {
                let mut text = String::new();
                let mut tcs = Vec::new();
                for b in content_blocks {
                    match b {
                        ContentBlock::Text { text: t, .. } => text.push_str(t),
                        ContentBlock::ToolCall {
                            tool_call_id,
                            name,
                            input,
                            ..
                        } => {
                            tool_names.insert(*tool_call_id, name.clone());
                            tcs.push(cobordum_ports::model_provider::ModelToolCallRequest {
                                provider_call_id: tool_call_id.encode(),
                                name: name.clone(),
                                arguments: input.clone(),
                            });
                        }
                        _ => {}
                    }
                }
                msgs.push(ModelChatMessage::Assistant {
                    content: text,
                    tool_calls: tcs,
                });
            }
            AgentEventPayload::ToolResult {
                tool_call_id,
                content_blocks,
                ..
            } => {
                let text = content_blocks
                    .iter()
                    .filter_map(|b| match b {
                        ContentBlock::Text { text, .. } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                let name = tool_names
                    .get(tool_call_id)
                    .cloned()
                    .unwrap_or_else(|| "tool".to_owned());
                msgs.push(ModelChatMessage::Tool {
                    tool_call_id: tool_call_id.encode(),
                    tool_name: name,
                    content: text,
                });
            }
            AgentEventPayload::ContextCheckpoint { summary, .. } => {
                msgs.push(ModelChatMessage::System {
                    content: format!("Prior conversation summary:\n{summary}"),
                });
            }
            _ => {}
        }
    }
    msgs
}

fn build_model_tool_specs(compiled: &CompiledAgentConfig) -> Vec<ModelToolSpec> {
    let catalog = builtin_tool_catalog();
    let mut specs = Vec::new();
    for (name, entry) in &compiled.effective_tools {
        if !entry.enabled.unwrap_or(true) || entry.deferred {
            continue;
        }
        if entry.tool_type == ConfigToolType::Custom {
            specs.push(ModelToolSpec {
                name: name.clone(),
                description: entry.description.clone().unwrap_or_default(),
                input_schema: entry
                    .input_schema
                    .clone()
                    .unwrap_or_else(|| serde_json::json!({"type": "object"})),
            });
        } else if let Some(cat) = catalog.iter().find(|c| c.name == name) {
            specs.push(ModelToolSpec {
                name: name.clone(),
                description: cat.description.to_owned(),
                input_schema: cat.input_schema.clone(),
            });
        }
    }
    specs
}

fn extract_memory_store_name(args: &serde_json::Value) -> Option<String> {
    args.get("path")
        .or_else(|| args.get("pattern"))
        .and_then(serde_json::Value::as_str)
        .and_then(|p| p.strip_prefix("/memory/"))
        .and_then(|rest| rest.split('/').next())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}
