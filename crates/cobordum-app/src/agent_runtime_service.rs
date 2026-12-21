use crate::audit_service::AuditService;
use crate::context::AppDeps;
use crate::contract_broker::ContractBrokerService;
use crate::secret_skill_memory_service::SecretSkillMemoryService;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use cobordum_domain::agent_config::{
    AgentConfigRecord, CompiledAgentConfig, ConfigSourceFormat, ConfigToolType,
    DEFAULT_SUBAGENT_DEPTH, McpServerConfig, MemoryStoreAccess, compile_agent_config,
    derive_subagent_config,
};
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::budget::{Budget, BudgetScope, ModelPricing, check_budget_enforcement};
use cobordum_domain::compaction::{
    AtomicGroup, CompactionCandidateEvent, estimate_text_tokens, plan_compaction,
    recent_tail_target_tokens, usable_input_tokens,
};
use cobordum_domain::cron::{
    CronTrigger, CronTriggerTarget, next_fire_utc, render_cron_template, validate_cron_schedule,
};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::events::{
    AgentEvent, AgentEventKind, AgentEventPayload, ContentBlock, InteractionUpdatePayload,
    MAX_TOOL_RESULT_INLINE_BYTES, ModelOutputDeltaEvent, ModelUsage, SseStreamEvent,
    TOOL_RESULT_PREVIEW_BYTES, ToolCallUpdateEvent, validate_input_content_blocks,
};
use cobordum_domain::execution::{
    AgentActivityState, AgentControlType, AgentInputDeliveryMode, AgentInputKind, AgentInputState,
    AgentState, DEFAULT_LEASE_DURATION_SECONDS, MAX_PENDING_AGENT_CONTENT_INPUTS,
    MAX_SCHEDULED_AGENT_CONTENT_INPUTS, MAX_SELF_SCHEDULED_CRONS, ToolCallCaller, ToolCallOutcome,
    ToolCallState, ToolCallType, model_retry_backoff,
};
use cobordum_domain::guardrails::{evaluate_text_guardrails, evaluate_tool_execution_guardrails};
use cobordum_domain::integration::{Integration, IntegrationKind};
use cobordum_domain::interaction::{
    AgentInteraction, AgentInteractionKind, AgentInteractionState, InteractionContextItem,
    InteractionForm, InteractionOption, InteractionQuestion, InteractionResolution,
    is_permission_approved,
};
use cobordum_domain::machine::{
    DaemonWsMessage, Machine, MachineKind, MachinePool, MachineStatus, ProcessRecord, ProcessState,
    machine_allocation_name,
};
use cobordum_domain::permission::ToolPermissionMode;
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext};
use cobordum_domain::sandbox_contract::{
    Capability, ExecutionGrant, ExecutionIntent, ExecutionResultReceipt, SandboxContract,
    SandboxIsolationMode, TaintLevel,
};
use cobordum_domain::swarm::{
    AgentIdentityView, AgentRelation, InterAgentAction, MAX_SWARM_AGENTS,
    MAX_SWARM_MESSAGES_PER_AGENT, SpawnQuotaInput, authorize_inter_agent_action, check_spawn_quota,
    classify_agent_relation, collect_descendant_ids, is_descendant_of, merge_sandbox_mode,
};
use cobordum_domain::tool_catalog::{builtin_tool_catalog, capability_for_tool};
use cobordum_domain::webhook::{EventWebhook, OtelExporter, WebhookEventType, WebhookScopeType};
use cobordum_ports::event_bus::WorkerControlSignal;
use cobordum_ports::machine_provider::{DaemonDispatchPort, ProvisionRequest};
use cobordum_ports::mcp::RemoteMcpTool;
use cobordum_ports::model_provider::{
    ModelApiFormat, ModelApiVariant, ModelChatMessage, ModelInvokeRequest, ModelInvokeResponse,
    ModelToolSpec,
};
use cobordum_ports::sandbox_zone::{BrokerDecision, ExecSandboxPort, LlmSandboxPort};
use cobordum_ports::storage::StoredResource;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, watch};
use uuid::Uuid;

fn default_trusted_taint() -> TaintLevel {
    TaintLevel::Trusted
}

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
pub const KIND_PROCESS: &str = "process";
pub const KIND_AGENT_HANDLER_STATE: &str = "agent_interaction_handler";
pub const KIND_EXEC_GRANT: &str = "execution_grant";
pub const KIND_EXEC_RECEIPT: &str = "execution_receipt";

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
    #[serde(default = "default_trusted_taint")]
    pub taint_level: TaintLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_run_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_max_total_agents: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_max_messages_per_agent: Option<u32>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<DateTime<Utc>>,
}

/// Optional swarm-wide runtime limits attached to root swarm agents and inherited by all descendants.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SwarmAgentLimits {
    pub swarm_run_id: Uuid,
    pub max_total_agents: u32,
    pub max_messages_per_agent: u32,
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
    #[serde(default = "default_trusted_taint")]
    pub initial_taint: TaintLevel,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<PublicId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheduled_for: Option<DateTime<Utc>>,
    #[serde(default)]
    pub backlog_order: i64,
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
    #[serde(default = "default_trusted_taint")]
    pub taint: TaintLevel,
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
    /// Per-agent in-flight turn cancellation channels (never held across `.await`).
    cancel_signals: Arc<Mutex<BTreeMap<PublicId, watch::Sender<bool>>>>,
    /// Per-project weak async locks serializing `spawn_agent`, `stop_agent(archive=true)`,
    /// `archive_agent`, `update_agent_config_live`, and `save_agent_preserving_archived`.
    /// Strict lock ordering: `spawn_locks` -> `input_locks` (never reversed).
    spawn_locks: Arc<Mutex<BTreeMap<PublicId, Weak<Mutex<()>>>>>,
    /// Per-agent weak async locks serializing input backlog checks, enqueues, and cancellations.
    input_locks: Arc<Mutex<BTreeMap<PublicId, Weak<Mutex<()>>>>>,
    /// Optional real-time WebSocket daemon dispatch hub (attached by HTTP/CLI runtime when active).
    daemon_dispatch: Arc<tokio::sync::RwLock<Option<Arc<dyn DaemonDispatchPort>>>>,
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
            cancel_signals: Arc::new(Mutex::new(BTreeMap::new())),
            spawn_locks: Arc::new(Mutex::new(BTreeMap::new())),
            input_locks: Arc::new(Mutex::new(BTreeMap::new())),
            daemon_dispatch: Arc::new(tokio::sync::RwLock::new(None)),
        }
    }

    pub async fn attach_daemon_dispatch(&self, dispatch: Arc<dyn DaemonDispatchPort>) {
        let mut guard = self.daemon_dispatch.write().await;
        *guard = Some(dispatch);
    }

    async fn get_daemon_dispatch(&self) -> Option<Arc<dyn DaemonDispatchPort>> {
        self.daemon_dispatch.read().await.clone()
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
        self.create_agent_profile_with_id(
            ctx,
            org_id,
            project_id,
            PublicId::new(IdKind::AgentProfile),
            name,
            description,
            config_id,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_agent_profile_with_id(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        profile_id: PublicId,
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
            id: profile_id,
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
        self.launch_agent_with_swarm_limits(
            ctx,
            org_id,
            project_id,
            config_id,
            profile_id,
            name,
            initial_message,
            sandbox_mode_override,
            None,
            execute_synchronously,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn launch_agent_with_swarm_limits(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        config_id: PublicId,
        profile_id: Option<PublicId>,
        name: Option<String>,
        initial_message: Option<String>,
        sandbox_mode_override: Option<SandboxIsolationMode>,
        swarm_limits: Option<SwarmAgentLimits>,
        execute_synchronously: bool,
    ) -> DomainResult<(AgentRecord, Option<TurnRunSummary>)> {
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        let cfg = self.get_agent_config(config_id).await?;
        if cfg.org_id != org_id || cfg.project_id != project_id {
            return Err(DomainError::not_found("agent config not found in project"));
        }
        // M5: Validate profile ownership & config alignment when profile_id is provided.
        if let Some(pid) = profile_id {
            let prof_rec = self
                .deps
                .resources
                .get(KIND_AGENT_PROFILE, &pid.encode())
                .await?
                .ok_or_else(|| DomainError::not_found("agent profile not found"))?;
            let profile: AgentProfile = serde_json::from_value(prof_rec.payload)
                .map_err(|e| DomainError::internal(e.to_string()))?;
            if profile.org_id != org_id || profile.project_id != project_id {
                return Err(DomainError::not_found("agent profile not found"));
            }
            if profile.current_config_id != config_id
                && !ctx.can_project(org_id, project_id, Action::ProjectManage)
            {
                return Err(DomainError::forbidden(
                    "agent config does not match profile",
                ));
            }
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
            taint_level: TaintLevel::Trusted,
            swarm_run_id: swarm_limits.map(|l| l.swarm_run_id),
            swarm_max_total_agents: swarm_limits.map(|l| l.max_total_agents),
            swarm_max_messages_per_agent: swarm_limits.map(|l| l.max_messages_per_agent),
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
                    TaintLevel::Trusted,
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

    /// Launches a child `AgentRecord` linked to `parent_agent_id`, propagating `root_agent_id`,
    /// monotonic `TaintLevel`, and `SandboxIsolationMode` for Open Factory child stage runs.
    #[allow(clippy::too_many_arguments)]
    pub async fn launch_child_agent(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        parent_agent_id: PublicId,
        config_id: PublicId,
        profile_id: Option<PublicId>,
        name: String,
        subagent_key: Option<String>,
        sandbox_mode_override: Option<SandboxIsolationMode>,
        initial_taint: TaintLevel,
    ) -> DomainResult<AgentRecord> {
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        let parent = self.get_agent_internal(parent_agent_id).await?;
        if parent.org_id != org_id || parent.project_id != project_id {
            return Err(DomainError::not_found("parent agent not found in project"));
        }
        if parent.state != AgentState::Active {
            return Err(DomainError::conflict(
                "cannot launch child agent under inactive or archived parent agent",
            ));
        }
        let cfg = self.get_agent_config(config_id).await?;
        if cfg.org_id != org_id || cfg.project_id != project_id {
            return Err(DomainError::not_found("agent config not found in project"));
        }
        if let Some(pid) = profile_id {
            let prof_rec = self
                .deps
                .resources
                .get(KIND_AGENT_PROFILE, &pid.encode())
                .await?
                .ok_or_else(|| DomainError::not_found("agent profile not found"))?;
            let profile: AgentProfile = serde_json::from_value(prof_rec.payload)
                .map_err(|e| DomainError::internal(e.to_string()))?;
            if profile.org_id != org_id || profile.project_id != project_id {
                return Err(DomainError::not_found("agent profile not found"));
            }
            if profile.current_config_id != config_id
                && !ctx.can_project(org_id, project_id, Action::ProjectManage)
            {
                return Err(DomainError::forbidden(
                    "agent config does not match profile",
                ));
            }
        }
        let effective_sandbox = merge_sandbox_mode(
            merge_sandbox_mode(parent.sandbox_mode_override, sandbox_mode_override),
            Some(self.deps.config.sandbox_mode),
        );
        let now = self.deps.clock.now();
        let agent_id = PublicId::new(IdKind::Agent);
        let effective_taint = parent.taint_level.join(initial_taint);
        let child = AgentRecord {
            id: agent_id,
            org_id,
            project_id,
            root_agent_id: parent.root_agent_id,
            parent_agent_id: Some(parent_agent_id),
            subagent_key,
            agent_profile_id: profile_id,
            current_config_id: config_id,
            state: AgentState::Active,
            activity_state: AgentActivityState::Idle,
            name,
            depth: parent.depth.saturating_add(1),
            turn_counter: 0,
            sandbox_mode_override: effective_sandbox,
            taint_level: effective_taint,
            swarm_run_id: parent.swarm_run_id,
            swarm_max_total_agents: parent.swarm_max_total_agents,
            swarm_max_messages_per_agent: parent.swarm_max_messages_per_agent,
            created_at: now,
            updated_at: now,
            archived_at: None,
        };
        self.save_agent(&child).await?;
        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Agent,
                "agent.child_launched",
                Some(agent_id.encode()),
                AuditOutcome::Succeeded,
                Some("open_factory"),
                serde_json::json!({
                    "parent_agent_id": parent_agent_id.encode(),
                    "config_id": config_id.encode(),
                    "name": child.name,
                    "depth": child.depth,
                    "taint_level": effective_taint,
                    "sandbox_mode": effective_sandbox,
                }),
            )
            .await;
        Ok(child)
    }

    /// Monotonically elevates `agent.taint_level` via `TaintLevel::join` under the project's
    /// `spawn_lock` while refusing to resurrect an already-archived agent record.
    pub async fn elevate_agent_taint_preserving_state(
        &self,
        agent_id: PublicId,
        incoming_taint: TaintLevel,
    ) -> DomainResult<TaintLevel> {
        let initial = self.get_agent_internal(agent_id).await?;
        let spawn_lock = self.get_spawn_lock(initial.project_id).await;
        let _guard = spawn_lock.lock().await;
        let mut latest = self.get_agent_internal(agent_id).await?;
        let joined = latest.taint_level.join(incoming_taint);
        if latest.state == AgentState::Archived || joined == latest.taint_level {
            return Ok(joined);
        }
        latest.taint_level = joined;
        latest.updated_at = self.deps.clock.now();
        self.save_agent(&latest).await?;
        Ok(joined)
    }

    /// Creates and persists a Cobordum `AgentInteraction` (`int_...`) representing a paused
    /// Open Factory blueprint human gate on the driving agent.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_gate_interaction(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        stage_name: &str,
        gate_name: &str,
        prompt: &str,
        outputs: &str,
    ) -> DomainResult<AgentInteraction> {
        let mut options: Vec<InteractionOption> = outputs
            .split('|')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|opt| InteractionOption {
                label: opt.to_owned(),
                allows_text: false,
            })
            .collect();
        if options.is_empty() {
            options.push(InteractionOption {
                label: "Respond".to_owned(),
                allows_text: true,
            });
        } else {
            options.push(InteractionOption {
                label: "Other".to_owned(),
                allows_text: true,
            });
        }
        let form = InteractionForm {
            title: format!("Open Factory Gate: {stage_name}:{gate_name}"),
            context: vec![
                InteractionContextItem {
                    label: "Stage".to_owned(),
                    value: stage_name.to_owned(),
                },
                InteractionContextItem {
                    label: "Gate".to_owned(),
                    value: gate_name.to_owned(),
                },
                InteractionContextItem {
                    label: "Expected Outputs".to_owned(),
                    value: outputs.to_owned(),
                },
            ],
            questions: vec![InteractionQuestion {
                prompt: prompt.to_owned(),
                multiple: false,
                options,
            }],
        };
        let interaction = AgentInteraction {
            id: PublicId::new(IdKind::AgentInteraction),
            project_id,
            agent_id,
            turn_id: PublicId::new(IdKind::AgentTurn),
            tool_call_id: PublicId::new(IdKind::ToolCall),
            interaction_kind: AgentInteractionKind::Question,
            state: AgentInteractionState::Open,
            request: form,
            resolution: None,
            resolved_by_actor_id: None,
            destination: None,
            created_at: self.deps.clock.now(),
            resolved_at: None,
        };
        self.save_interaction(org_id, &interaction).await?;
        Ok(interaction)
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
        let input_lock = self.get_input_lock(agent_id).await;
        let input = {
            let _guard = input_lock.lock().await;
            // L1: Re-fetch inside input_lock so concurrent archive cannot be bypassed.
            let fresh_agent = self.get_agent_internal(agent_id).await?;
            if fresh_agent.state == AgentState::Archived {
                return Err(DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "cannot send input to an archived agent",
                ));
            }
            self.enqueue_input_internal(
                &fresh_agent,
                blocks,
                delivery_mode,
                Some(ctx.principal_id),
                idempotency_key,
                None,
                TaintLevel::Trusted,
            )
            .await?
        };
        let summary = if execute_synchronously {
            Some(self.run_agent_turn(agent_id, input.clone()).await?)
        } else {
            let svc = self.clone();
            let inp = input.clone();
            tokio::spawn(async move {
                svc.dispatch_queued_input_safely(agent_id, inp).await;
            });
            None
        };
        Ok((input, summary))
    }

    /// Internal helper used by `SwarmService` to enqueue a prompt with propagated upstream
    /// `initial_taint` onto a pre-registered swarm agent and execute its turn.
    pub async fn enqueue_and_run_agent_turn(
        &self,
        agent_id: PublicId,
        blocks: Vec<ContentBlock>,
        actor_id: Option<PublicId>,
        initial_taint: TaintLevel,
        execute_synchronously: bool,
    ) -> DomainResult<(AgentInputRecord, Option<TurnRunSummary>)> {
        validate_input_content_blocks(&blocks)?;
        let input_lock = self.get_input_lock(agent_id).await;
        let input = {
            let _guard = input_lock.lock().await;
            let fresh_agent = self.get_agent_internal(agent_id).await?;
            if fresh_agent.state == AgentState::Archived {
                return Err(DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "cannot send input to an archived agent",
                ));
            }
            self.enqueue_input_internal(
                &fresh_agent,
                blocks,
                AgentInputDeliveryMode::Queued,
                actor_id,
                None,
                None,
                initial_taint,
            )
            .await?
        };
        let summary = if execute_synchronously {
            Some(self.run_agent_turn(agent_id, input.clone()).await?)
        } else {
            let svc = self.clone();
            let inp = input.clone();
            tokio::spawn(async move {
                svc.dispatch_queued_input_safely(agent_id, inp).await;
            });
            None
        };
        Ok((input, summary))
    }

    #[allow(clippy::too_many_arguments)]
    async fn enqueue_input_internal(
        &self,
        agent: &AgentRecord,
        blocks: Vec<ContentBlock>,
        delivery_mode: AgentInputDeliveryMode,
        actor_id: Option<PublicId>,
        idempotency_key: Option<String>,
        scheduled_for: Option<DateTime<Utc>>,
        initial_taint: TaintLevel,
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
                    if existing.content_blocks == blocks && existing.delivery_mode == delivery_mode
                    {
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
        let max_order = pending
            .iter()
            .filter_map(|r| {
                r.payload
                    .get("backlog_order")
                    .and_then(serde_json::Value::as_i64)
            })
            .max()
            .unwrap_or(0);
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
            initial_taint,
            actor_id,
            idempotency_key,
            scheduled_for,
            backlog_order: max_order + 1,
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
        let _ = self.get_agent(ctx, org_id, project_id, agent_id).await?;
        let new_cfg = self
            .create_agent_config_internal(org_id, project_id, source, source_format)
            .await?;

        // Serialize live config mutation with archive & runtime field saves under spawn_lock.
        let spawn_lock = self.get_spawn_lock(project_id).await;
        let agent = {
            let _guard = spawn_lock.lock().await;
            let mut latest = self.get_agent(ctx, org_id, project_id, agent_id).await?;
            if latest.state == AgentState::Archived {
                return Err(DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "cannot update config of archived agent",
                ));
            }
            if let Some(exp) = expected_current_config_id
                && latest.current_config_id != exp
            {
                return Err(DomainError::conflict("expected_current_config_id mismatch"));
            }
            latest.current_config_id = new_cfg.id;
            latest.updated_at = self.deps.clock.now();
            self.save_agent(&latest).await?;
            latest
        };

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
        let has_in_flight = self.trigger_cancel_signal(agent_id).await;
        let _ = self.deps.events.request_cancel_runtime_lock(agent_id).await;
        self.cancel_pending_inputs_internal(org_id, project_id, agent_id)
            .await?;
        let _ = self
            .deps
            .event_bus
            .publish_control(WorkerControlSignal::CancelAgent {
                agent_id,
                runtime_lock_id: None,
            })
            .await;
        // M2: Only transition to Idle if no in-flight turn is running (or agent is paused on interaction).
        // An active in-flight turn will set Idle cleanly upon exit so waiters never see premature Idle.
        let latest = self.get_agent_internal(agent_id).await?;
        if !has_in_flight || latest.activity_state == AgentActivityState::WaitingOnInteraction {
            self.save_agent_idle_if_active(&mut agent).await?;
        }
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
        let _ = self.get_agent(ctx, org_id, project_id, agent_id).await?;
        let spawn_lock = self.get_spawn_lock(project_id).await;
        let (archived_root, cascaded_ids) = {
            let _guard = spawn_lock.lock().await;
            let current = self.get_agent(ctx, org_id, project_id, agent_id).await?;
            let now = self.deps.clock.now();
            self.archive_subtree_locked(current, now).await?
        };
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
                serde_json::json!({
                    "cascaded_archived_ids": cascaded_ids.iter().map(|id| id.encode()).collect::<Vec<_>>(),
                }),
            )
            .await;
        Ok(archived_root)
    }

    /// Internal cascade archive used by maintenance jobs (acquires project `spawn_lock` and
    /// atomically archives the agent and all descendants, cancelling pending inputs/interactions).
    pub async fn archive_agent_internal(&self, agent_id: PublicId) -> DomainResult<AgentRecord> {
        let current = self.get_agent_internal(agent_id).await?;
        let spawn_lock = self.get_spawn_lock(current.project_id).await;
        let _guard = spawn_lock.lock().await;
        let fresh = self.get_agent_internal(agent_id).await?;
        let now = self.deps.clock.now();
        let (archived_root, _) = self.archive_subtree_locked(fresh, now).await?;
        Ok(archived_root)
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
        let _ = self.get_agent(ctx, org_id, project_id, agent_id).await?;

        // C3: Serialize interaction resolution & tool-call claim under per-agent `input_lock`
        // to eliminate double-execution and double-resume races while keeping lock ordering
        // strictly `spawn_lock -> input_lock` (release `input_lock` before executing tool).
        let (interaction, norm, claimed_tc) = {
            let input_lock = self.get_input_lock(agent_id).await;
            let _guard = input_lock.lock().await;
            let agent = self.get_agent_internal(agent_id).await?;
            if agent.org_id != org_id || agent.project_id != project_id {
                return Err(DomainError::not_found("agent not found in project"));
            }
            if agent.state == AgentState::Archived {
                return Err(DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "cannot resolve interaction on archived agent",
                ));
            }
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

            // Atomically claim the tool call if not already terminal or running
            let claimed = if let Some(tc_rec) = self
                .deps
                .resources
                .get(KIND_TOOL_CALL, &interaction.tool_call_id.encode())
                .await?
                && let Ok(mut tc) = serde_json::from_value::<ToolCallRecord>(tc_rec.payload)
                && !tc.state.is_terminal()
                && tc.state != ToolCallState::Running
            {
                tc.state = ToolCallState::Running;
                self.save_tool_call(&tc).await?;
                Some(tc)
            } else {
                None
            };
            (interaction, norm, claimed)
        };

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
        if let Some(mut tc) = claimed_tc {
            let approved = interaction.interaction_kind == AgentInteractionKind::Question
                || is_permission_approved(&norm);
            let mut agent = self.get_agent_internal(agent_id).await?;
            if agent.state == AgentState::Archived {
                return Err(DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "cannot resume tool execution on archived agent",
                ));
            }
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
                // C1 & M1: Pass persistent high-water taint joined with tool call taint, respect live-updated
                // permissions/disabled tools/guardrails, and elevate taint on external read capabilities.
                let effective_taint = agent.taint_level.join(tc.taint);
                match self
                    .execute_single_tool(&agent, &cfg.compiled, &tc, effective_taint, true, 0, 0)
                    .await
                {
                    Ok((exec_outcome, out_text, _, observed_taint)) => {
                        let mut next_taint = effective_taint.join(observed_taint);
                        if exec_outcome == ToolCallOutcome::Succeeded
                            && matches!(
                                capability_for_tool(&tc.name),
                                Capability::WebRead
                                    | Capability::McpCall
                                    | Capability::IntegrationRead
                            )
                        {
                            next_taint = next_taint.join(TaintLevel::Untrusted);
                        }
                        if next_taint > agent.taint_level {
                            agent.taint_level = next_taint;
                            agent.updated_at = self.deps.clock.now();
                            let _ = self.save_agent_preserving_archived(&mut agent).await?;
                        }
                        (exec_outcome, out_text)
                    }
                    Err(e) => (ToolCallOutcome::Failed, e.message),
                }
            };
            tc.state = ToolCallState::Completed;
            tc.outcome = Some(outcome);
            tc.output_text = Some(result_text.clone());
            tc.completed_at = Some(self.deps.clock.now());
            self.save_tool_call(&tc).await?;

            // Re-verify agent was not concurrently archived before emitting event / resuming
            let latest = self.get_agent_internal(agent_id).await?;
            if latest.state == AgentState::Active {
                let seq = self.deps.events.next_sequence(latest.id).await?;
                let tr_ev = AgentEvent {
                    id: PublicId::new(IdKind::AgentEvent),
                    org_id,
                    project_id,
                    agent_id,
                    agent_profile_id: latest.agent_profile_id,
                    parent_agent_id: latest.parent_agent_id,
                    root_agent_id: latest.root_agent_id,
                    turn_id: interaction.turn_id,
                    turn_sequence: latest.turn_counter.max(1),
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
                // Auto-resume agent turn if no remaining open interactions or pending custom tools
                self.maybe_resume_agent_after_pause(org_id, project_id, agent_id)
                    .await;
            }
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
        let _ = self.get_agent(ctx, org_id, project_id, agent_id).await?;
        if !matches!(
            outcome,
            ToolCallOutcome::Succeeded | ToolCallOutcome::Failed
        ) {
            return Err(DomainError::validation(
                "custom tool result submission only accepts succeeded or failed outcome",
            ));
        }

        // C3: Serialize state check + transition under `input_lock`, and strictly require
        // `tool_type == Custom && state == Ready` so built-in/MCP/non-ready calls cannot be forged!
        let (tc, ev) = {
            let input_lock = self.get_input_lock(agent_id).await;
            let _guard = input_lock.lock().await;
            let agent = self.get_agent_internal(agent_id).await?;
            if agent.org_id != org_id || agent.project_id != project_id {
                return Err(DomainError::not_found("agent not found in project"));
            }
            if agent.state == AgentState::Archived {
                return Err(DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "cannot submit tool result for archived agent",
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
            if tc.tool_type != ToolCallType::Custom {
                return Err(DomainError::validation(
                    "external tool result submission is only allowed for custom tool calls",
                ));
            }
            if tc.state.is_terminal() {
                return Err(DomainError::new(
                    ErrorCode::ToolCallAlreadyCompleted,
                    "tool call has already completed",
                ));
            }
            if tc.state != ToolCallState::Ready {
                return Err(DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "custom tool call is not in ready state",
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
            (tc, ev)
        };

        self.emit_durable_event(&ev).await?;
        // Auto-resume agent turn if no remaining open interactions or pending custom tools
        self.maybe_resume_agent_after_pause(org_id, project_id, agent_id)
            .await;
        Ok(tc)
    }

    pub(crate) async fn maybe_resume_agent_after_pause(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
    ) {
        let input_lock = self.get_input_lock(agent_id).await;
        let maybe_inp = {
            let _guard = input_lock.lock().await;
            let Ok(agent) = self.get_agent_internal(agent_id).await else {
                return;
            };
            if agent.state != AgentState::Active
                || agent.activity_state != AgentActivityState::WaitingOnInteraction
            {
                return;
            }
            let oid_s = org_id.encode();
            let pid_s = project_id.encode();
            let aid_s = agent_id.encode();
            if let Ok(interactions) = self
                .deps
                .resources
                .list(
                    KIND_INTERACTION,
                    Some(&oid_s),
                    Some(&pid_s),
                    Some(&aid_s),
                    false,
                )
                .await
                && interactions
                    .iter()
                    .any(|r| matches!(r.state.as_deref(), Some("open") | Some("pending")))
            {
                return;
            }
            if let Ok(tcs) = self
                .deps
                .resources
                .list(
                    KIND_TOOL_CALL,
                    Some(&oid_s),
                    Some(&pid_s),
                    Some(&aid_s),
                    false,
                )
                .await
                && tcs.iter().any(|r| {
                    matches!(
                        r.state.as_deref(),
                        Some("ready")
                            | Some("awaiting_authorization")
                            | Some("awaiting_permission")
                            | Some("waiting")
                    )
                })
            {
                return;
            }
            // C3: Deduplicate pending InteractionResponse continuation inputs!
            let existing_inputs = self
                .deps
                .resources
                .list(
                    KIND_AGENT_INPUT,
                    Some(&oid_s),
                    Some(&pid_s),
                    Some(&aid_s),
                    false,
                )
                .await
                .unwrap_or_default();
            if existing_inputs.iter().any(|r| {
                r.state.as_deref() == Some("received")
                    && r.payload
                        .get("input_kind")
                        .and_then(serde_json::Value::as_str)
                        == Some("interaction_response")
            }) {
                return;
            }
            let max_order = existing_inputs
                .iter()
                .filter_map(|r| {
                    r.payload
                        .get("backlog_order")
                        .and_then(serde_json::Value::as_i64)
                })
                .max()
                .unwrap_or(0);
            let now = self.deps.clock.now();
            let resume_inp = AgentInputRecord {
                id: PublicId::new(IdKind::AgentInput),
                org_id,
                project_id,
                agent_id,
                input_kind: AgentInputKind::InteractionResponse,
                delivery_mode: AgentInputDeliveryMode::Immediate,
                state: AgentInputState::Received,
                content_blocks: Vec::new(),
                initial_taint: agent.taint_level,
                actor_id: None,
                idempotency_key: None,
                scheduled_for: None,
                backlog_order: max_order + 1,
                created_at: now,
            };
            if let Ok(payload) = serde_json::to_value(&resume_inp)
                && self
                    .deps
                    .resources
                    .upsert(StoredResource {
                        id: resume_inp.id.encode(),
                        org_id: Some(oid_s),
                        project_id: Some(pid_s),
                        parent_id: Some(aid_s),
                        kind: KIND_AGENT_INPUT.to_owned(),
                        name: None,
                        state: Some("received".to_owned()),
                        payload,
                        created_at: now,
                        updated_at: now,
                        deleted_at: None,
                    })
                    .await
                    .is_ok()
            {
                Some(resume_inp)
            } else {
                None
            }
        };
        if let Some(resume_inp) = maybe_inp {
            let svc = self.clone();
            tokio::spawn(async move {
                svc.dispatch_queued_input_safely(agent_id, resume_inp).await;
            });
        }
    }

    // ==================== DURABLE MULTI-TURN AGENT EXECUTION ENGINE ====================

    pub fn run_agent_turn(
        &self,
        agent_id: PublicId,
        opening_input: AgentInputRecord,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = DomainResult<TurnRunSummary>> + Send + '_>,
    > {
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

            let (cancel_tx, mut cancel_rx) = self.register_cancel_signal(agent_id).await;
            let lease_renew_handle = self.spawn_lease_renewal_task(agent_id, lock_id);
            let res = self
                .run_agent_turn_locked(agent_id, opening_input, start, &mut cancel_rx)
                .await;

            // Round 2 H2 / M1: Always drain remaining queued `received` inputs even if opening turn errored
            // (skip only if cancelled, archived, or paused on interaction/custom tool).
            let paused = matches!(
                res,
                Ok(ref s) if s.paused_on_interaction.is_some() || s.paused_on_custom_tool.is_some()
            );
            if !paused && !*cancel_rx.borrow() {
                self.drain_queued_inputs_under_lock(agent_id, &mut cancel_rx)
                    .await;
            }

            let was_cancelled = *cancel_rx.borrow();
            lease_renew_handle.abort();
            self.unregister_cancel_signal(agent_id, &cancel_tx).await;
            let _ = self
                .deps
                .events
                .release_runtime_lock(agent_id, lock_id)
                .await;

            // Round 2 H2 / M1: Close check-then-unlock lost-wakeup race!
            // If a new input was enqueued right between our last drain check and `release_runtime_lock`,
            // re-acquire the lock and drain it so no message is ever stranded.
            if !paused && !was_cancelled {
                const MAX_POST_UNLOCK_REACQUIRES: usize = 8;
                for _ in 0..MAX_POST_UNLOCK_REACQUIRES {
                    let Ok(latest_agent) = self.get_agent_internal(agent_id).await else {
                        break;
                    };
                    if latest_agent.state != AgentState::Active
                        || latest_agent.activity_state != AgentActivityState::Idle
                    {
                        break;
                    }
                    let Ok(Some(late_inp)) = self
                        .next_received_input_fifo(
                            latest_agent.org_id,
                            latest_agent.project_id,
                            agent_id,
                        )
                        .await
                    else {
                        break;
                    };
                    let Ok(Some(re_lock_id)) = self
                        .deps
                        .events
                        .try_acquire_runtime_lock(
                            agent_id,
                            &worker_id,
                            DEFAULT_LEASE_DURATION_SECONDS,
                        )
                        .await
                    else {
                        // Another worker acquired the lock and will drain it.
                        break;
                    };
                    let (re_tx, mut re_rx) = self.register_cancel_signal(agent_id).await;
                    let re_lease_handle = self.spawn_lease_renewal_task(agent_id, re_lock_id);
                    let re_res = self
                        .run_agent_turn_locked(agent_id, late_inp, Instant::now(), &mut re_rx)
                        .await;
                    let re_paused = matches!(
                        re_res,
                        Ok(ref s) if s.paused_on_interaction.is_some() || s.paused_on_custom_tool.is_some()
                    );
                    if !re_paused && !*re_rx.borrow() {
                        self.drain_queued_inputs_under_lock(agent_id, &mut re_rx)
                            .await;
                    }
                    let re_cancelled = *re_rx.borrow();
                    re_lease_handle.abort();
                    self.unregister_cancel_signal(agent_id, &re_tx).await;
                    let _ = self
                        .deps
                        .events
                        .release_runtime_lock(agent_id, re_lock_id)
                        .await;
                    if re_paused || re_cancelled {
                        break;
                    }
                }
            }

            res
        })
    }

    fn spawn_lease_renewal_task(
        &self,
        agent_id: PublicId,
        lock_id: Uuid,
    ) -> tokio::task::JoinHandle<()> {
        let events = Arc::clone(&self.deps.events);
        let renew_every = Duration::from_secs(((DEFAULT_LEASE_DURATION_SECONDS / 3).max(5)) as u64);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(renew_every);
            interval.tick().await; // skip immediate first tick
            loop {
                interval.tick().await;
                match events
                    .renew_runtime_lock(agent_id, lock_id, DEFAULT_LEASE_DURATION_SECONDS)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        tracing::warn!(agent_id = %agent_id, error = %e, "runtime lock lease renewal failed");
                    }
                }
            }
        })
    }

    async fn drain_queued_inputs_under_lock(
        &self,
        agent_id: PublicId,
        cancel_rx: &mut watch::Receiver<bool>,
    ) {
        loop {
            if *cancel_rx.borrow() {
                break;
            }
            let Ok(latest_agent) = self.get_agent_internal(agent_id).await else {
                break;
            };
            if latest_agent.state != AgentState::Active
                || latest_agent.activity_state == AgentActivityState::WaitingOnInteraction
            {
                break;
            }
            let Ok(Some(next_inp)) = self
                .next_received_input_fifo(latest_agent.org_id, latest_agent.project_id, agent_id)
                .await
            else {
                break;
            };
            match self
                .run_agent_turn_locked(agent_id, next_inp, Instant::now(), cancel_rx)
                .await
            {
                Ok(next_sum) => {
                    if next_sum.paused_on_interaction.is_some()
                        || next_sum.paused_on_custom_tool.is_some()
                    {
                        break;
                    }
                }
                Err(err) => {
                    if *cancel_rx.borrow() || err.code == ErrorCode::StateTransitionConflict {
                        tracing::debug!(agent_id = %agent_id, error = %err, "queued drain stopped");
                        break;
                    }
                    tracing::error!(agent_id = %agent_id, error = %err, "queued follow-up turn failed; continuing drain");
                }
            }
        }
    }

    async fn run_agent_turn_locked(
        &self,
        agent_id: PublicId,
        opening_input: AgentInputRecord,
        start: Instant,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> DomainResult<TurnRunSummary> {
        let mut agent = self.get_agent_internal(agent_id).await?;
        if agent.state == AgentState::Archived {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "cannot run turn on archived agent",
            ));
        }
        if *cancel_rx.borrow() {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "agent turn was canceled",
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
            if inp_rec.state.as_deref() == Some("canceled") {
                return Err(DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "agent input was canceled",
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
        if !self.save_agent_preserving_archived(&mut agent).await? {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "cannot run turn on archived agent",
            ));
        }

        // H2: Guarantee `activity_state = Running` NEVER leaks on any early `?` error
        // (while `save_agent_idle_if_active` preserves `Archived` irreversibility!).
        let body_res = self
            .run_agent_turn_body(&mut agent, opening_input, start, cancel_rx)
            .await;
        if body_res.is_err() {
            let _ = self.save_agent_idle_if_active(&mut agent).await;
        }
        body_res
    }

    async fn run_agent_turn_body(
        &self,
        agent: &mut AgentRecord,
        opening_input: AgentInputRecord,
        start: Instant,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> DomainResult<TurnRunSummary> {
        let turn_id = PublicId::new(IdKind::AgentTurn);
        let turn_seq = agent.turn_counter;

        // 1. Apply Inbound Content Guardrails & Persistent High-Water Monotonic Taint Tracking (Round 2 C1)
        let mut current_taint = agent.taint_level.join(opening_input.initial_taint);
        if current_taint > agent.taint_level {
            agent.taint_level = current_taint;
            agent.updated_at = self.deps.clock.now();
            if !self.save_agent_preserving_archived(agent).await? {
                return Err(DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "cannot run turn on archived agent",
                ));
            }
        }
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
                        self.save_agent_idle_if_active(agent).await?;
                        return Err(DomainError::contract_violation(
                            "inbound message blocked by guardrail policy",
                        ));
                    }
                    current_taint = current_taint.join(gr.resulting_taint);
                    if current_taint > agent.taint_level {
                        agent.taint_level = current_taint;
                        agent.updated_at = self.deps.clock.now();
                        let _ = self.save_agent_preserving_archived(agent).await?;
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
                input_kind: opening_input.input_kind,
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
            // C1: Abort immediately if agent was cancelled or archived before invoking model.
            if self
                .is_turn_cancelled_or_archived(agent.id, cancel_rx)
                .await?
            {
                self.save_agent_idle_if_active(agent).await?;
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
                    paused_on_custom_tool: None,
                });
            }

            let cfg_rec = self.get_agent_config(agent.current_config_id).await?;
            let compiled = &cfg_rec.compiled;
            // Enforce Org > Project > Profile > Agent budgets before invoking LLM
            self.enforce_applicable_budgets(
                agent,
                &compiled.definition.model.provider_config,
                &compiled.definition.model.name,
            )
            .await?;

            let (api_format, api_variant, base_url, auth_header) = self
                .resolve_model_endpoint(agent.org_id, &compiled.definition.model.provider_config)
                .await?;

            // Compact old conversation events into a durable ContextCheckpoint when exceeding context budget
            self.maybe_compact_history(agent, compiled, turn_id, turn_seq, open_seq)
                .await?;

            // Build chat message history from durable agent_events
            let history_events = self.list_all_agent_events(agent.id).await?;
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

            // C1 + transient retry: race model call & deterministic backoff against cancellation.
            let mut model_res_opt = None;
            const MAX_TRANSIENT_RETRIES: u32 = 2;
            for attempt in 1..=(MAX_TRANSIENT_RETRIES + 1) {
                let invoke_outcome = tokio::select! {
                    biased;
                    () = wait_for_cancel_signal(cancel_rx) => None,
                    res = self.deps.model_provider.invoke(model_req.clone()) => Some(res),
                };
                match invoke_outcome {
                    None => {
                        model_res_opt = None;
                        break;
                    }
                    Some(Ok(r)) => {
                        model_res_opt = Some(Ok(r));
                        break;
                    }
                    Some(Err(err))
                        if attempt <= MAX_TRANSIENT_RETRIES
                            && matches!(
                                err.code,
                                ErrorCode::UpstreamUnavailable | ErrorCode::RateLimited
                            ) =>
                    {
                        let backoff = model_retry_backoff(&mcc_id.encode(), attempt, None);
                        let sleep_ms = backoff.num_milliseconds().clamp(50, 30_000) as u64;
                        tracing::warn!(
                            agent_id = %agent.id,
                            attempt,
                            sleep_ms,
                            error = %err,
                            "transient model provider failure; retrying with backoff"
                        );
                        let sleep_done = tokio::select! {
                            biased;
                            () = wait_for_cancel_signal(cancel_rx) => false,
                            () = tokio::time::sleep(Duration::from_millis(sleep_ms)) => true,
                        };
                        if !sleep_done {
                            model_res_opt = None;
                            break;
                        }
                    }
                    Some(Err(err)) => {
                        model_res_opt = Some(Err(err));
                        break;
                    }
                }
            }
            let Some(model_res) = model_res_opt else {
                self.save_agent_idle_if_active(agent).await?;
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
                    paused_on_custom_tool: None,
                });
            };

            let model_resp = match model_res {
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
                    self.save_agent_idle_if_active(agent).await?;
                    return Err(err);
                }
            };

            // C1: Re-check cancelled/archived after LLM returns before emitting output or running tools.
            if self
                .is_turn_cancelled_or_archived(agent.id, cancel_rx)
                .await?
            {
                self.save_agent_idle_if_active(agent).await?;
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
                    paused_on_custom_tool: None,
                });
            }

            total_input_tokens += model_resp.usage.input_tokens_total;
            total_output_tokens += model_resp.usage.output_tokens_total;
            self.record_usage(
                agent,
                &compiled.definition.model.provider_config,
                &compiled.definition.model.name,
                &model_resp.usage,
            )
            .await?;

            // Publish ephemeral ModelOutputDelta events to SSE stream (HTTP M1: dual-publish to root + subagent!)
            for (i, d) in model_resp.deltas.iter().enumerate() {
                let seq_num = (i as u64) + 1;
                let delta_ev = SseStreamEvent::ModelOutputDelta(ModelOutputDeltaEvent {
                    agent_id: Some(agent.id),
                    turn_id,
                    model_call_context_id: mcc_id,
                    seq: seq_num,
                    source_seq_start: seq_num,
                    source_seq_end: seq_num,
                    coalesced_count: 1,
                    event: d.clone(),
                });
                let _ = self
                    .deps
                    .event_bus
                    .publish_agent_stream(agent.root_agent_id, delta_ev.clone())
                    .await;
                if agent.id != agent.root_agent_id {
                    let _ = self
                        .deps
                        .event_bus
                        .publish_agent_stream(agent.id, delta_ev)
                        .await;
                }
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
                    taint: current_taint,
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

            let mut first_paused_interaction: Option<PublicId> = None;
            let mut first_paused_custom_tool: Option<PublicId> = None;

            for mut tc in pending_calls {
                // C1: Re-check cancelled/archived before executing every tool call!
                if self
                    .is_turn_cancelled_or_archived(agent.id, cancel_rx)
                    .await?
                {
                    self.save_agent_idle_if_active(agent).await?;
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
                        paused_on_custom_tool: None,
                    });
                }

                invoked_tools.push(tc.name.clone());
                // C4: Resolve permissions & enabled flag uniformly for BOTH built-in/custom AND MCP tools!
                let (tool_enabled, perm_mode) = if tc.name.starts_with("mcp__") {
                    match resolve_mcp_tool_policy(compiled, &tc.name) {
                        Some((enabled, perm)) => (enabled, perm),
                        None => (false, ToolPermissionMode::AlwaysDeny),
                    }
                } else {
                    match compiled.effective_tools.get(&tc.name) {
                        Some(entry) => (
                            entry.enabled.unwrap_or(true),
                            entry
                                .permission
                                .as_ref()
                                .map_or(ToolPermissionMode::AlwaysAllow, |p| p.mode),
                        ),
                        None => (false, ToolPermissionMode::AlwaysDeny),
                    }
                };

                // Custom tools pause in `ready` unless disabled/denied/asking
                if tc.tool_type == ToolCallType::Custom
                    && tool_enabled
                    && perm_mode == ToolPermissionMode::AlwaysAllow
                {
                    tc.state = ToolCallState::Ready;
                    self.save_tool_call(&tc).await?;
                    self.emit_tool_call_update(agent, &tc, None).await;
                    if first_paused_custom_tool.is_none() {
                        first_paused_custom_tool = Some(tc.id);
                    }
                    continue;
                }

                // `ask_question` opens a human Question interaction and pauses
                if tc.name == "ask_question"
                    && tool_enabled
                    && perm_mode != ToolPermissionMode::AlwaysDeny
                {
                    let interaction = self.open_question_interaction(agent, &tc).await?;
                    tc.state = ToolCallState::Waiting;
                    self.save_tool_call(&tc).await?;
                    self.emit_tool_call_update(agent, &tc, Some(&interaction))
                        .await;
                    if first_paused_interaction.is_none() {
                        first_paused_interaction = Some(interaction.id);
                    }
                    continue;
                }

                // Branch cleanly by optional SandboxIsolationMode
                let exec_res = match effective_sandbox_mode {
                    SandboxIsolationMode::DualSandbox => {
                        if !tool_enabled {
                            contract_violations += 1;
                            Ok((
                                ToolCallOutcome::Denied,
                                format!("tool '{}' is not enabled in agent config", tc.name),
                                None,
                                TaintLevel::Trusted,
                            ))
                        } else {
                            let contract = self.build_sandbox_contract(agent, compiled).await;
                            let target_machine_id = tc
                                .input
                                .get("machine_id")
                                .and_then(serde_json::Value::as_str)
                                .and_then(|s| PublicId::parse(IdKind::Machine, s).ok());
                            let intent = ExecutionIntent {
                                intent_id: self.deps.ids.next_uuid(),
                                tool_call_id: tc.id,
                                agent_id: agent.id,
                                turn_id,
                                tool_name: tc.name.clone(),
                                capability: capability_for_tool(&tc.name),
                                arguments: tc.input.clone(),
                                target_machine_id,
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
                                    // HTTP C1: Support distributed Zone A -> Zone B ExecutionGrant/Receipt handoff
                                    // when `remote_exec_zone_b` is enabled, or in-process verified Zone B execution.
                                    let receipt_outcome: DomainResult<(
                                        ExecutionResultReceipt,
                                        TaintLevel,
                                    )> = if self.deps.config.remote_exec_zone_b {
                                        self.dispatch_and_await_zone_b_receipt(
                                            agent, &contract, &intent, &grant, cancel_rx,
                                        )
                                        .await
                                    } else {
                                        self.contract_broker.verify_grant_in_exec_sandbox(
                                            &contract, &intent, &grant,
                                        )?;
                                        let t0 = Instant::now();
                                        let raw = self
                                            .dispatch_builtin_or_mcp_tool(
                                                agent,
                                                compiled,
                                                &tc,
                                                current_taint,
                                            )
                                            .await;
                                        let dur = t0.elapsed().as_millis() as u64;
                                        match raw {
                                            Ok((text, structured, observed_taint)) => {
                                                let receipt =
                                                    self.contract_broker.seal_execution_receipt(
                                                        &contract,
                                                        &grant,
                                                        true,
                                                        &text,
                                                        structured,
                                                        Vec::new(),
                                                        dur,
                                                    )?;
                                                Ok((receipt, observed_taint))
                                            }
                                            Err(err) => Err(err),
                                        }
                                    };
                                    match receipt_outcome {
                                        Ok((receipt, observed_taint)) => {
                                            use cobordum_ports::sandbox_zone::ContractBrokerPort as _;
                                            self.contract_broker
                                                .verify_receipt(&grant, &receipt)
                                                .await?;
                                            let out_gr = evaluate_text_guardrails(
                                                &self.deps.config.default_guardrails,
                                                &receipt.output_text,
                                                current_taint.join(observed_taint),
                                            );
                                            for v in &out_gr.violations {
                                                triggered_guardrails.push(v.rule_id.clone());
                                            }
                                            let tool_taint =
                                                observed_taint.join(out_gr.resulting_taint);
                                            if !receipt.succeeded {
                                                Ok((
                                                    ToolCallOutcome::Failed,
                                                    out_gr
                                                        .sanitized_text
                                                        .unwrap_or(receipt.output_text),
                                                    receipt.structured_data,
                                                    tool_taint,
                                                ))
                                            } else if !out_gr.allowed {
                                                Ok((
                                                    ToolCallOutcome::Denied,
                                                    "tool result blocked by outbound guardrail"
                                                        .to_owned(),
                                                    None,
                                                    tool_taint,
                                                ))
                                            } else {
                                                Ok((
                                                    ToolCallOutcome::Succeeded,
                                                    out_gr
                                                        .sanitized_text
                                                        .unwrap_or(receipt.output_text),
                                                    receipt.structured_data,
                                                    tool_taint,
                                                ))
                                            }
                                        }
                                        Err(err) => Ok((
                                            ToolCallOutcome::Failed,
                                            err.message,
                                            None,
                                            TaintLevel::Trusted,
                                        )),
                                    }
                                }
                                BrokerDecision::RequireHumanApproval { reason } => {
                                    let interaction = self
                                        .open_permission_interaction(agent, &tc, Some(&reason))
                                        .await?;
                                    tc.state = ToolCallState::AwaitingPermission;
                                    self.save_tool_call(&tc).await?;
                                    self.emit_tool_call_update(agent, &tc, Some(&interaction))
                                        .await;
                                    if first_paused_interaction.is_none() {
                                        first_paused_interaction = Some(interaction.id);
                                    }
                                    continue;
                                }
                                BrokerDecision::Denied { reason } => {
                                    contract_violations += 1;
                                    Ok((ToolCallOutcome::Denied, reason, None, TaintLevel::Trusted))
                                }
                            }
                        }
                    }
                    SandboxIsolationMode::Direct => {
                        // Direct mode: enforce enabled-tool config check (built-in, custom & MCP),
                        // Guardrails, taint containment, and standard Cobordum ToolPermissionMode.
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
                        let tainted_privileged = current_taint == TaintLevel::Untrusted
                            && capability_for_tool(&tc.name).is_privileged_side_effect();
                        if !tool_enabled
                            || !gr.allowed
                            || perm_mode == ToolPermissionMode::AlwaysDeny
                        {
                            let reason = if !tool_enabled {
                                format!("tool '{}' is not enabled in agent config", tc.name)
                            } else if !gr.allowed {
                                gr.violations
                                    .iter()
                                    .map(|v| v.description.as_str())
                                    .collect::<Vec<_>>()
                                    .join("; ")
                            } else {
                                format!("tool '{}' is denied by always_deny permission", tc.name)
                            };
                            Ok((ToolCallOutcome::Denied, reason, None, TaintLevel::Trusted))
                        } else if gr.require_approval
                            || perm_mode == ToolPermissionMode::AlwaysAsk
                            || tainted_privileged
                        {
                            let reason = tainted_privileged.then_some(
                                "tainted context requires human approval for privileged side effect",
                            );
                            let interaction =
                                self.open_permission_interaction(agent, &tc, reason).await?;
                            tc.state = ToolCallState::AwaitingPermission;
                            self.save_tool_call(&tc).await?;
                            self.emit_tool_call_update(agent, &tc, Some(&interaction))
                                .await;
                            if first_paused_interaction.is_none() {
                                first_paused_interaction = Some(interaction.id);
                            }
                            continue;
                        } else {
                            match self
                                .dispatch_builtin_or_mcp_tool(agent, compiled, &tc, current_taint)
                                .await
                            {
                                Ok((text, structured, observed_taint)) => {
                                    let out_gr = evaluate_text_guardrails(
                                        &self.deps.config.default_guardrails,
                                        &text,
                                        current_taint.join(observed_taint),
                                    );
                                    for v in &out_gr.violations {
                                        triggered_guardrails.push(v.rule_id.clone());
                                    }
                                    let tool_taint = observed_taint.join(out_gr.resulting_taint);
                                    if !out_gr.allowed {
                                        Ok((
                                            ToolCallOutcome::Denied,
                                            "tool output blocked by outbound guardrail policy"
                                                .to_owned(),
                                            None,
                                            tool_taint,
                                        ))
                                    } else {
                                        Ok((
                                            ToolCallOutcome::Succeeded,
                                            out_gr.sanitized_text.unwrap_or(text),
                                            structured,
                                            tool_taint,
                                        ))
                                    }
                                }
                                Err(err) => Ok((
                                    ToolCallOutcome::Failed,
                                    err.message,
                                    None,
                                    TaintLevel::Trusted,
                                )),
                            }
                        }
                    }
                };

                turn_tool_calls += 1;
                let (outcome, mut output_text, structured, observed_taint) = exec_res?;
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
                    let preview: String = output_text
                        .chars()
                        .take(TOOL_RESULT_PREVIEW_BYTES)
                        .collect();
                    output_text = format!(
                        "{preview}\n\n[Output truncated: full {} bytes saved to /artifacts/{}]",
                        art.size_bytes,
                        art.id.encode()
                    );
                }

                // Round 2 C1: Monotonically elevate & persist high-water taint from external data tools
                // AND from reading tainted subagents/peers via `read_agent`.
                current_taint = current_taint.join(observed_taint);
                if matches!(
                    capability_for_tool(&tc.name),
                    Capability::WebRead | Capability::McpCall | Capability::IntegrationRead
                ) {
                    current_taint = current_taint.join(TaintLevel::Untrusted);
                }
                if current_taint > agent.taint_level {
                    agent.taint_level = current_taint;
                    agent.updated_at = self.deps.clock.now();
                    let _ = self.save_agent_preserving_archived(agent).await?;
                }

                tc.state = ToolCallState::Completed;
                tc.outcome = Some(outcome);
                tc.output_text = Some(output_text.clone());
                tc.structured_data = structured.clone();
                tc.completed_at = Some(self.deps.clock.now());
                self.save_tool_call(&tc).await?;
                self.emit_tool_call_update(agent, &tc, None).await;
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

            // C3 & App H1: Pause ONLY if open interactions or non-terminal tool calls are STILL pending
            // (prevents deadlock when a human resolves an interaction while sibling tools are still running!).
            if first_paused_interaction.is_some() || first_paused_custom_tool.is_some() {
                let still_pending = {
                    let input_lock = self.get_input_lock(agent.id).await;
                    let _guard = input_lock.lock().await;
                    let oid_s = agent.org_id.encode();
                    let pid_s = agent.project_id.encode();
                    let aid_s = agent.id.encode();
                    let has_open_interactions = self
                        .deps
                        .resources
                        .list(
                            KIND_INTERACTION,
                            Some(&oid_s),
                            Some(&pid_s),
                            Some(&aid_s),
                            false,
                        )
                        .await
                        .unwrap_or_default()
                        .iter()
                        .any(|r| matches!(r.state.as_deref(), Some("open") | Some("pending")));
                    let has_pending_tcs = self
                        .deps
                        .resources
                        .list(
                            KIND_TOOL_CALL,
                            Some(&oid_s),
                            Some(&pid_s),
                            Some(&aid_s),
                            false,
                        )
                        .await
                        .unwrap_or_default()
                        .iter()
                        .any(|r| {
                            matches!(
                                r.state.as_deref(),
                                Some("ready")
                                    | Some("awaiting_permission")
                                    | Some("waiting")
                                    | Some("running")
                            )
                        });
                    has_open_interactions || has_pending_tcs
                };
                if still_pending {
                    agent.activity_state = AgentActivityState::WaitingOnInteraction;
                    agent.updated_at = self.deps.clock.now();
                    let _ = self.save_agent_preserving_archived(agent).await?;
                    // Close the microsecond race if a zero-I/O interaction resolved right
                    // between releasing `input_lock` and persisting `WaitingOnInteraction`.
                    self.maybe_resume_agent_after_pause(agent.org_id, agent.project_id, agent.id)
                        .await;
                    return Ok(TurnRunSummary {
                        turn_id,
                        final_response,
                        invoked_tools,
                        triggered_guardrails,
                        contract_violations,
                        total_input_tokens,
                        total_output_tokens,
                        latency_ms: start.elapsed().as_millis() as u64,
                        paused_on_interaction: first_paused_interaction,
                        paused_on_custom_tool: first_paused_custom_tool,
                    });
                }
            }
        }

        self.save_agent_idle_if_active(agent).await?;
        let latency_ms = start.elapsed().as_millis() as u64;
        self.dispatch_otel_turn_trace(
            agent,
            turn_id,
            total_input_tokens,
            total_output_tokens,
            latency_ms,
        );

        Ok(TurnRunSummary {
            turn_id,
            final_response,
            invoked_tools,
            triggered_guardrails,
            contract_violations,
            total_input_tokens,
            total_output_tokens,
            latency_ms,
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
    ) -> DomainResult<(
        ToolCallOutcome,
        String,
        Option<serde_json::Value>,
        TaintLevel,
    )> {
        // Round 3 M1 & C4: Respect live-updated disabled tools and `AlwaysDeny` permissions for
        // BOTH built-in/custom AND MCP tools even on human-approved interactions!
        let (tool_enabled, perm_mode) = if tc.name.starts_with("mcp__") {
            match resolve_mcp_tool_policy(compiled, &tc.name) {
                Some((enabled, perm)) => (enabled, perm),
                None => (false, ToolPermissionMode::AlwaysDeny),
            }
        } else {
            match compiled.effective_tools.get(&tc.name) {
                Some(entry) => (
                    entry.enabled.unwrap_or(true),
                    entry
                        .permission
                        .as_ref()
                        .map_or(ToolPermissionMode::AlwaysAllow, |p| p.mode),
                ),
                None => (false, ToolPermissionMode::AlwaysDeny),
            }
        };
        if !tool_enabled {
            return Ok((
                ToolCallOutcome::Denied,
                format!("tool '{}' is disabled in current config", tc.name),
                None,
                TaintLevel::Trusted,
            ));
        }

        let mode = if self.deps.config.sandbox_mode == SandboxIsolationMode::DualSandbox {
            SandboxIsolationMode::DualSandbox
        } else {
            agent
                .sandbox_mode_override
                .unwrap_or(self.deps.config.sandbox_mode)
        };
        if mode == SandboxIsolationMode::DualSandbox {
            let contract = self.build_sandbox_contract(agent, compiled).await;
            let target_machine_id = tc
                .input
                .get("machine_id")
                .and_then(serde_json::Value::as_str)
                .and_then(|s| PublicId::parse(IdKind::Machine, s).ok());
            let intent = ExecutionIntent {
                intent_id: self.deps.ids.next_uuid(),
                tool_call_id: tc.id,
                agent_id: agent.id,
                turn_id: tc.turn_id,
                tool_name: tc.name.clone(),
                capability: capability_for_tool(&tc.name),
                arguments: tc.input.clone(),
                target_machine_id,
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
                    perm_mode,
                    human_approved,
                    turn_tool_calls,
                    consecutive_errors,
                )
                .await?
            {
                BrokerDecision::Granted(grant) => {
                    // App C1 / HTTP H1: Respect `remote_exec_zone_b` even after human approval!
                    let (receipt, observed_taint) = if self.deps.config.remote_exec_zone_b {
                        let mut cancel_rx = {
                            let guard = self.cancel_signals.lock().await;
                            guard
                                .get(&agent.id)
                                .map(watch::Sender::subscribe)
                                .unwrap_or_else(|| watch::channel(false).1)
                        };
                        self.dispatch_and_await_zone_b_receipt(
                            agent,
                            &contract,
                            &intent,
                            &grant,
                            &mut cancel_rx,
                        )
                        .await?
                    } else {
                        self.contract_broker
                            .verify_grant_in_exec_sandbox(&contract, &intent, &grant)?;
                        let (text, structured, obs_taint) = self
                            .dispatch_builtin_or_mcp_tool(agent, compiled, tc, taint)
                            .await?;
                        let receipt = self.contract_broker.seal_execution_receipt(
                            &contract,
                            &grant,
                            true,
                            &text,
                            structured,
                            Vec::new(),
                            1,
                        )?;
                        (receipt, obs_taint)
                    };
                    use cobordum_ports::sandbox_zone::ContractBrokerPort as _;
                    self.contract_broker
                        .verify_receipt(&grant, &receipt)
                        .await?;
                    let out_gr = evaluate_text_guardrails(
                        &self.deps.config.default_guardrails,
                        &receipt.output_text,
                        taint.join(observed_taint),
                    );
                    let tool_taint = observed_taint.join(out_gr.resulting_taint);
                    if !receipt.succeeded {
                        Ok((
                            ToolCallOutcome::Failed,
                            out_gr.sanitized_text.unwrap_or(receipt.output_text),
                            receipt.structured_data,
                            tool_taint,
                        ))
                    } else if !out_gr.allowed {
                        Ok((
                            ToolCallOutcome::Denied,
                            "tool result blocked by outbound guardrail".to_owned(),
                            None,
                            tool_taint,
                        ))
                    } else {
                        Ok((
                            ToolCallOutcome::Succeeded,
                            out_gr.sanitized_text.unwrap_or(receipt.output_text),
                            receipt.structured_data,
                            tool_taint,
                        ))
                    }
                }
                BrokerDecision::Denied { reason }
                | BrokerDecision::RequireHumanApproval { reason } => {
                    Ok((ToolCallOutcome::Denied, reason, None, TaintLevel::Trusted))
                }
            }
        } else {
            if perm_mode == ToolPermissionMode::AlwaysDeny {
                return Ok((
                    ToolCallOutcome::Denied,
                    format!("tool '{}' is denied by always_deny permission", tc.name),
                    None,
                    TaintLevel::Trusted,
                ));
            }
            let gr = evaluate_tool_execution_guardrails(
                &self.deps.config.default_guardrails,
                &tc.name,
                &tc.input,
                turn_tool_calls,
                consecutive_errors,
                taint,
            );
            if !gr.allowed {
                let reason = gr
                    .violations
                    .iter()
                    .map(|v| v.description.as_str())
                    .collect::<Vec<_>>()
                    .join("; ");
                return Ok((ToolCallOutcome::Denied, reason, None, TaintLevel::Trusted));
            }
            let (text, structured, observed_taint) = self
                .dispatch_builtin_or_mcp_tool(agent, compiled, tc, taint)
                .await?;
            let out_gr = evaluate_text_guardrails(
                &self.deps.config.default_guardrails,
                &text,
                taint.join(observed_taint),
            );
            let tool_taint = observed_taint.join(out_gr.resulting_taint);
            if !out_gr.allowed {
                Ok((
                    ToolCallOutcome::Denied,
                    "tool result blocked by outbound guardrail".to_owned(),
                    None,
                    tool_taint,
                ))
            } else {
                Ok((
                    ToolCallOutcome::Succeeded,
                    out_gr.sanitized_text.unwrap_or(text),
                    structured,
                    tool_taint,
                ))
            }
        }
    }

    async fn dispatch_builtin_or_mcp_tool(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
        tc: &ToolCallRecord,
        caller_taint: TaintLevel,
    ) -> DomainResult<(String, Option<serde_json::Value>, TaintLevel)> {
        // MCP remote tool (`mcp__<server>__<tool>`)
        if let Some(rest) = tc.name.strip_prefix("mcp__")
            && let Some((server_key, remote_tool)) = rest.split_once("__")
        {
            let srv = compiled
                .definition
                .mcp
                .as_ref()
                .and_then(|m| m.get(server_key))
                .ok_or_else(|| {
                    DomainError::not_found(format!("MCP server '{server_key}' not configured"))
                })?;
            let auth_header = self
                .resolve_mcp_auth_header(agent.org_id, agent.project_id, srv)
                .await?;
            let res = self
                .deps
                .mcp_client
                .call_tool(
                    &srv.url,
                    auth_header.as_deref(),
                    remote_tool,
                    tc.input.clone(),
                )
                .await?;
            let text = serde_json::to_string(&res.content).unwrap_or_else(|_| "[]".to_owned());
            return Ok((
                text,
                Some(serde_json::json!(res.content)),
                TaintLevel::Untrusted,
            ));
        }

        match tc.name.as_str() {
            "get_current_time" => {
                let now = self.deps.clock.now();
                let val = serde_json::json!({
                    "current_time": now.to_rfc3339(),
                    "unix_seconds": now.timestamp(),
                    "weekday": now.format("%A").to_string(),
                });
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "storage_list" => {
                let pattern = tc
                    .input
                    .get("pattern")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("/memory");
                let offset = tc
                    .input
                    .get("offset")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                let limit = tc
                    .input
                    .get("limit")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(100)
                    .clamp(1, 500) as usize;
                let mounted: BTreeSet<&str> = compiled
                    .definition
                    .memory_stores
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .map(|ms| ms.name.as_str())
                    .collect();
                let mut entries = Vec::new();
                if pattern == "/artifacts" || pattern.starts_with("/artifacts/") {
                    let prefix = pattern.strip_prefix("/artifacts/").unwrap_or("");
                    let arts = self
                        .deps
                        .resources
                        .list(
                            KIND_ARTIFACT,
                            Some(&agent.org_id.encode()),
                            Some(&agent.project_id.encode()),
                            None,
                            false,
                        )
                        .await?;
                    for r in arts {
                        if let Ok(art) = serde_json::from_value::<ArtifactRecord>(r.payload) {
                            let full = format!("/artifacts/{}", art.id.encode());
                            if prefix.is_empty()
                                || art.id.encode().starts_with(prefix)
                                || art.filename.as_deref().is_some_and(|f| f.contains(prefix))
                            {
                                entries.push(serde_json::json!({
                                    "path": full,
                                    "filename": art.filename,
                                    "content_type": art.content_type,
                                    "size_bytes": art.size_bytes,
                                    "digest": art.digest,
                                }));
                            }
                        }
                    }
                } else if let Some(rest) = pattern.strip_prefix("/memory/") {
                    let store_name = rest.split('/').next().unwrap_or("");
                    let sub_prefix = rest
                        .split_once('/')
                        .map(|(_, p)| p)
                        .filter(|p| !p.is_empty());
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
                        for f in self
                            .secret_skill_memory
                            .list_memory_files(store.id, sub_prefix)
                            .await?
                        {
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
                            for f in self
                                .secret_skill_memory
                                .list_memory_files(store.id, None)
                                .await?
                            {
                                entries.push(serde_json::json!({
                                    "path": format!("/memory/{}/{}", store.name, f.path),
                                    "size_bytes": f.size_bytes,
                                    "digest": f.digest,
                                }));
                            }
                        }
                    }
                }
                let total = entries.len();
                let paged: Vec<serde_json::Value> =
                    entries.into_iter().skip(offset).take(limit).collect();
                let val = serde_json::json!({
                    "entries": paged,
                    "total": total,
                    "offset": offset,
                    "limit": limit,
                });
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "storage_read" => {
                let path = tc
                    .input
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("storage_read requires 'path'"))?;
                let offset_line = tc
                    .input
                    .get("offset_line")
                    .and_then(serde_json::Value::as_u64)
                    .map(|n| n as usize);
                let limit_lines = tc
                    .input
                    .get("limit_lines")
                    .and_then(serde_json::Value::as_u64)
                    .map(|n| n as usize);
                let offset_char = tc
                    .input
                    .get("offset_char")
                    .and_then(serde_json::Value::as_u64)
                    .map(|n| n as usize);
                let limit_chars = tc
                    .input
                    .get("limit_chars")
                    .and_then(serde_json::Value::as_u64)
                    .map(|n| n as usize);
                let (full_text, digest) = if let Some(rest) = path.strip_prefix("/memory/") {
                    let Some((store_name, rel_path)) = rest.split_once('/') else {
                        return Err(DomainError::validation(
                            "invalid /memory/<store>/<file> path",
                        ));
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
                    (String::from_utf8_lossy(&bytes).into_owned(), digest)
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
                    (String::from_utf8_lossy(&bytes).into_owned(), digest)
                } else {
                    return Err(DomainError::validation(
                        "storage_read path must start with /memory/ or /artifacts/",
                    ));
                };
                let sliced = slice_text_window(
                    &full_text,
                    offset_line,
                    limit_lines,
                    offset_char,
                    limit_chars,
                );
                let val = serde_json::json!({"path": path, "digest": digest, "content": sliced});
                Ok((sliced, Some(val), TaintLevel::Trusted))
            }
            "storage_write" => {
                let path = tc
                    .input
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("storage_write requires 'path'"))?;
                let rest = path.strip_prefix("/memory/").ok_or_else(|| {
                    DomainError::validation("storage_write path must start with /memory/")
                })?;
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
                if tc.input.get("script").is_some() {
                    return Err(DomainError::validation(
                        "storage_write script edits are not supported; supply 'content'",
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
                let force = tc
                    .input
                    .get("force")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let mut expected_digest: Option<String> = tc
                    .input
                    .get("expected_digest")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                let final_bytes = if append {
                    let (mut existing, existing_digest) = match self
                        .secret_skill_memory
                        .read_memory_file(store.id, rel_path)
                        .await
                    {
                        Ok((b, d)) => (b.to_vec(), Some(d)),
                        Err(_) => (Vec::new(), None),
                    };
                    if expected_digest.is_none() {
                        expected_digest = existing_digest;
                    }
                    existing.extend_from_slice(content.as_bytes());
                    Bytes::from(existing)
                } else {
                    Bytes::from(content.as_bytes().to_vec())
                };
                let (saved_path, digest) = self
                    .secret_skill_memory
                    .write_memory_file_cas(
                        store.id,
                        rel_path,
                        final_bytes,
                        expected_digest.as_deref(),
                        force,
                    )
                    .await?;
                let val = serde_json::json!({
                    "path": format!("/memory/{}/{}", store.name, saved_path),
                    "digest": digest,
                });
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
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
                    .unwrap_or(20)
                    .clamp(1, 100) as usize;
                let offset_line = tc
                    .input
                    .get("offset_line")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                let mounted: BTreeSet<&str> = compiled
                    .definition
                    .memory_stores
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .map(|ms| ms.name.as_str())
                    .collect();
                let mut matches = Vec::new();
                if path == "/artifacts" || path.starts_with("/artifacts/") {
                    let re_str = if case_i {
                        format!("(?i){pattern}")
                    } else {
                        pattern.to_owned()
                    };
                    let re = regex::Regex::new(&re_str).map_err(|e| {
                        DomainError::validation(format!("invalid search regex: {e}"))
                    })?;
                    let target_id = path.strip_prefix("/artifacts/").filter(|s| !s.is_empty());
                    let arts = self
                        .deps
                        .resources
                        .list(
                            KIND_ARTIFACT,
                            Some(&agent.org_id.encode()),
                            Some(&agent.project_id.encode()),
                            None,
                            false,
                        )
                        .await?;
                    'art_loop: for r in arts {
                        if let Ok(art) = serde_json::from_value::<ArtifactRecord>(r.payload) {
                            let aid = art.id.encode();
                            if target_id.is_some_and(|t| t != aid) {
                                continue;
                            }
                            if let Some((bytes, _)) = self
                                .deps
                                .blobs
                                .get_blob(&format!("artifacts/{aid}"))
                                .await?
                            {
                                let text = String::from_utf8_lossy(&bytes);
                                for (idx, line) in text.lines().enumerate() {
                                    let line_no = idx + 1;
                                    if line_no < offset_line {
                                        continue;
                                    }
                                    if re.is_match(line) {
                                        matches.push(serde_json::json!({
                                            "path": format!("/artifacts/{aid}"),
                                            "line": line_no,
                                            "snippet": line.chars().take(256).collect::<String>(),
                                        }));
                                        if matches.len() >= limit {
                                            break 'art_loop;
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else if let Some(rest) = path.strip_prefix("/memory/") {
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
                        for mut m in self
                            .secret_skill_memory
                            .search_memory_store(
                                store.id,
                                pattern,
                                case_i,
                                limit.saturating_add(offset_line),
                            )
                            .await?
                        {
                            let line_no = m
                                .get("line")
                                .and_then(serde_json::Value::as_u64)
                                .unwrap_or(0) as usize;
                            if line_no < offset_line {
                                continue;
                            }
                            if let Some(p) = m
                                .get("path")
                                .and_then(serde_json::Value::as_str)
                                .map(str::to_owned)
                                && let Some(obj) = m.as_object_mut()
                            {
                                obj.insert(
                                    "path".to_owned(),
                                    serde_json::json!(format!("/memory/{store_name}/{p}")),
                                );
                            }
                            matches.push(m);
                            if matches.len() >= limit {
                                break;
                            }
                        }
                    }
                } else if path == "/memory" {
                    if let Some(stores) = &compiled.definition.memory_stores {
                        'store_loop: for ms in stores {
                            if let Some(store) = self
                                .secret_skill_memory
                                .get_memory_store_by_name(agent.org_id, agent.project_id, &ms.name)
                                .await?
                            {
                                for mut m in self
                                    .secret_skill_memory
                                    .search_memory_store(
                                        store.id,
                                        pattern,
                                        case_i,
                                        limit.saturating_add(offset_line),
                                    )
                                    .await?
                                {
                                    let line_no = m
                                        .get("line")
                                        .and_then(serde_json::Value::as_u64)
                                        .unwrap_or(0)
                                        as usize;
                                    if line_no < offset_line {
                                        continue;
                                    }
                                    if let Some(p) = m
                                        .get("path")
                                        .and_then(serde_json::Value::as_str)
                                        .map(str::to_owned)
                                        && let Some(obj) = m.as_object_mut()
                                    {
                                        obj.insert(
                                            "path".to_owned(),
                                            serde_json::json!(format!("/memory/{}/{p}", ms.name)),
                                        );
                                    }
                                    matches.push(m);
                                    if matches.len() >= limit {
                                        break 'store_loop;
                                    }
                                }
                            }
                        }
                    }
                } else {
                    return Err(DomainError::validation(
                        "storage_search path must start with /memory or /artifacts",
                    ));
                }
                let val = serde_json::json!({"matches": matches});
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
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
                    .unwrap_or(5)
                    .clamp(1, 20) as usize;
                let recency = tc.input.get("recency").and_then(serde_json::Value::as_str);
                let domains: Vec<String> = tc
                    .input
                    .get("domains")
                    .and_then(serde_json::Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(serde_json::Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let hits = self
                    .deps
                    .web_access
                    .web_search(q, n, recency, &domains)
                    .await?;
                let val = serde_json::json!({"results": hits});
                Ok((val.to_string(), Some(val), TaintLevel::Untrusted))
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
                Ok((res.content, Some(val), TaintLevel::Untrusted))
            }
            "tool_search" => {
                let pat = tc
                    .input
                    .get("pattern")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(".*");
                let re = regex::Regex::new(&format!("(?i){pat}")).map_err(|e| {
                    DomainError::validation(format!("invalid tool_search regex: {e}"))
                })?;
                let max_res = tc
                    .input
                    .get("max_results")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(5)
                    .clamp(1, 50) as usize;
                let catalog = builtin_tool_catalog();
                let mut matches: Vec<serde_json::Value> = Vec::new();
                for (name, entry) in &compiled.effective_tools {
                    if !entry.deferred || !entry.enabled.unwrap_or(true) {
                        continue;
                    }
                    let (desc, schema) = if entry.tool_type == ConfigToolType::Custom {
                        (
                            entry.description.clone().unwrap_or_default(),
                            entry
                                .input_schema
                                .clone()
                                .unwrap_or_else(|| serde_json::json!({"type": "object"})),
                        )
                    } else if let Some(cat) = catalog.iter().find(|c| c.name == name) {
                        (cat.description.to_owned(), cat.input_schema.clone())
                    } else {
                        (String::new(), serde_json::json!({"type": "object"}))
                    };
                    if re.is_match(name) || re.is_match(&desc) {
                        matches.push(serde_json::json!({
                            "name": name,
                            "description": desc,
                            "input_schema": schema,
                        }));
                        if matches.len() >= max_res {
                            break;
                        }
                    }
                }
                if matches.len() < max_res
                    && let Some(mcp_servers) = &compiled.definition.mcp
                {
                    'mcp_loop: for (srv_key, srv) in mcp_servers {
                        if let Ok(remote_tools) = self
                            .discover_mcp_server_tools(agent.org_id, agent.project_id, srv)
                            .await
                        {
                            for rt in remote_tools {
                                let full_name = format!("mcp__{srv_key}__{}", rt.name);
                                let override_cfg = srv.tools.get(&rt.name);
                                let enabled = override_cfg
                                    .and_then(|o| o.enabled)
                                    .or(srv.default_enabled)
                                    .unwrap_or(true);
                                let deferred =
                                    override_cfg.map(|o| o.deferred).unwrap_or(srv.deferred);
                                if !enabled || !deferred {
                                    continue;
                                }
                                let desc = rt.description.unwrap_or_default();
                                if re.is_match(&full_name) || re.is_match(&desc) {
                                    matches.push(serde_json::json!({
                                        "name": full_name,
                                        "description": desc,
                                        "input_schema": rt.input_schema,
                                    }));
                                    if matches.len() >= max_res {
                                        break 'mcp_loop;
                                    }
                                }
                            }
                        }
                    }
                }
                let val = serde_json::json!({"tools": matches});
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "spawn_agent" => {
                let key = tc
                    .input
                    .get("agent")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        DomainError::validation("spawn_agent requires non-empty 'agent'")
                    })?;
                let task = tc
                    .input
                    .get("task")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        DomainError::validation("spawn_agent requires non-empty 'task'")
                    })?;
                let sub_def = compiled
                    .definition
                    .subagents
                    .as_ref()
                    .and_then(|s| s.get(key))
                    .ok_or_else(|| {
                        DomainError::not_found(format!("subagent '{key}' not defined"))
                    })?;

                // C1 & H4: Serialize spawn quota check + child creation with cascade archive per project.
                let spawn_lock = self.get_spawn_lock(agent.project_id).await;
                let (child, child_input, child_profile_id) = {
                    let _spawn_guard = spawn_lock.lock().await;

                    // Re-verify caller itself has not been concurrently archived before spawning.
                    let latest_caller = self.get_agent_internal(agent.id).await?;
                    if latest_caller.state != AgentState::Active {
                        return Err(DomainError::new(
                            ErrorCode::StateTransitionConflict,
                            "cannot spawn subagent from archived agent",
                        ));
                    }

                    let project_agents = self
                        .list_project_agents_internal(agent.org_id, agent.project_id)
                        .await?;
                    let active_children_total = project_agents
                        .iter()
                        .filter(|a| {
                            a.state == AgentState::Active && a.parent_agent_id == Some(agent.id)
                        })
                        .count() as u32;
                    let active_children_for_key = project_agents
                        .iter()
                        .filter(|a| {
                            a.state == AgentState::Active
                                && a.parent_agent_id == Some(agent.id)
                                && a.subagent_key.as_deref() == Some(key)
                        })
                        .count() as u32;
                    // H3: Enforce swarm-wide max_total_agents across all agents sharing swarm_run_id (or root tree).
                    let swarm_total_agents = if let Some(run_id) = agent.swarm_run_id {
                        project_agents
                            .iter()
                            .filter(|a| {
                                a.state == AgentState::Active && a.swarm_run_id == Some(run_id)
                            })
                            .count() as u32
                    } else {
                        project_agents
                            .iter()
                            .filter(|a| {
                                a.state == AgentState::Active
                                    && a.root_agent_id == agent.root_agent_id
                            })
                            .count() as u32
                    };
                    let max_swarm_agents = agent
                        .swarm_max_total_agents
                        .unwrap_or(MAX_SWARM_AGENTS)
                        .min(MAX_SWARM_AGENTS);
                    let effective_max_depth = compiled
                        .definition
                        .max_depth
                        .unwrap_or(DEFAULT_SUBAGENT_DEPTH);

                    check_spawn_quota(&SpawnQuotaInput {
                        caller_depth: agent.depth,
                        effective_max_depth,
                        active_children_total,
                        max_subagents: compiled.definition.max_subagents,
                        active_children_for_key,
                        max_instances_for_key: sub_def.max_instances,
                        swarm_total_agents,
                        max_swarm_agents,
                    })?;

                    // Support both `kind == "self"` and `kind == "profile"`.
                    let (child_compiled, child_profile_id) = match sub_def.kind.as_str() {
                        "profile" => {
                            let profile_ref = sub_def
                                .profile
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| {
                                    DomainError::validation(format!(
                                        "subagent '{key}' of type 'profile' requires a profile reference"
                                    ))
                                })?;
                            let profile_rec = if let Ok(pid) =
                                PublicId::parse(IdKind::AgentProfile, profile_ref)
                            {
                                self.deps
                                    .resources
                                    .get(KIND_AGENT_PROFILE, &pid.encode())
                                    .await?
                            } else {
                                self.deps
                                    .resources
                                    .find_by_name(
                                        KIND_AGENT_PROFILE,
                                        Some(&agent.org_id.encode()),
                                        Some(&agent.project_id.encode()),
                                        profile_ref,
                                    )
                                    .await?
                            }
                            .ok_or_else(|| {
                                DomainError::not_found(format!(
                                    "agent profile '{profile_ref}' not found in project"
                                ))
                            })?;
                            let profile: AgentProfile = serde_json::from_value(profile_rec.payload)
                                .map_err(|e| DomainError::internal(e.to_string()))?;
                            if profile.org_id != agent.org_id
                                || profile.project_id != agent.project_id
                            {
                                return Err(DomainError::not_found(format!(
                                    "agent profile '{profile_ref}' not found in project"
                                )));
                            }
                            let prof_cfg = self.get_agent_config(profile.current_config_id).await?;
                            if prof_cfg.org_id != agent.org_id
                                || prof_cfg.project_id != agent.project_id
                            {
                                return Err(DomainError::not_found(
                                    "profile config not found in project",
                                ));
                            }
                            // Enforce parent's effective_max_depth ceiling so a profile cannot increase depth beyond parent's budget.
                            let mut base_compiled = prof_cfg.compiled;
                            let prof_max = base_compiled
                                .definition
                                .max_depth
                                .unwrap_or(DEFAULT_SUBAGENT_DEPTH);
                            base_compiled.definition.max_depth =
                                Some(prof_max.min(effective_max_depth));
                            (
                                derive_subagent_config(&base_compiled, sub_def, agent.depth + 1),
                                Some(profile.id),
                            )
                        }
                        "self" => (
                            derive_subagent_config(compiled, sub_def, agent.depth + 1),
                            None,
                        ),
                        other => {
                            return Err(DomainError::validation(format!(
                                "unsupported subagent kind '{other}'"
                            )));
                        }
                    };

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
                    let child_name = tc
                        .input
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(key)
                        .to_owned();
                    let child = AgentRecord {
                        id: child_id,
                        org_id: agent.org_id,
                        project_id: agent.project_id,
                        root_agent_id: agent.root_agent_id,
                        parent_agent_id: Some(agent.id),
                        subagent_key: Some(key.to_owned()),
                        agent_profile_id: child_profile_id,
                        current_config_id: child_cfg.id,
                        state: AgentState::Active,
                        activity_state: AgentActivityState::Idle,
                        name: child_name,
                        depth: agent.depth + 1,
                        turn_counter: 0,
                        sandbox_mode_override: agent.sandbox_mode_override,
                        taint_level: latest_caller.taint_level.join(caller_taint),
                        swarm_run_id: agent.swarm_run_id,
                        swarm_max_total_agents: agent.swarm_max_total_agents,
                        swarm_max_messages_per_agent: agent.swarm_max_messages_per_agent,
                        created_at: now,
                        updated_at: now,
                        archived_at: None,
                    };
                    self.save_agent(&child).await?;
                    // C2: Propagate caller's persistent high-water taint into child's initial input.
                    let propagated_taint = latest_caller.taint_level.join(caller_taint);
                    let child_input = self
                        .enqueue_input_internal(
                            &child,
                            vec![ContentBlock::Text {
                                text: task.to_owned(),
                                metadata: Some(serde_json::json!({
                                    "from_agent_id": agent.id.encode(),
                                    "from_agent_name": agent.name,
                                    "subagent_key": key,
                                })),
                            }],
                            AgentInputDeliveryMode::Queued,
                            None,
                            None,
                            None,
                            propagated_taint,
                        )
                        .await?;
                    (child, child_input, child_profile_id)
                };

                let child_id = child.id;
                let svc = self.clone();
                tokio::spawn(async move {
                    if let Err(e) = svc.run_agent_turn(child_id, child_input).await {
                        tracing::debug!(child_id = %child_id, error = %e, "subagent turn ended with error");
                    }
                });
                let _ = self
                    .audit
                    .record(
                        Some(agent.org_id),
                        Some(agent.project_id),
                        None,
                        AuditCategory::Agent,
                        "agent.subagent_spawned",
                        Some(child_id.encode()),
                        AuditOutcome::Allowed,
                        Some("agent_runtime"),
                        serde_json::json!({
                            "parent_agent_id": agent.id.encode(),
                            "root_agent_id": agent.root_agent_id.encode(),
                            "subagent_key": key,
                            "subagent_kind": sub_def.kind,
                            "depth": child.depth,
                            "profile_id": child_profile_id.map(|p| p.encode()),
                            "inherited_taint": caller_taint,
                        }),
                    )
                    .await;
                let val = serde_json::json!({
                    "agent_id": child_id.encode(),
                    "name": child.name,
                    "subagent_key": key,
                    "depth": child.depth,
                    "state": "active",
                });
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "list_agents" => {
                let relation_filter = tc
                    .input
                    .get("relation")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("all");
                if !matches!(relation_filter, "all" | "subagent" | "peer") {
                    return Err(DomainError::validation(format!(
                        "list_agents relation must be 'all', 'subagent', or 'peer' (got '{relation_filter}')"
                    )));
                }
                let limit = tc
                    .input
                    .get("limit")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(50)
                    .clamp(1, 100) as usize;
                let cursor = tc.input.get("cursor").and_then(serde_json::Value::as_str);
                let mut project_agents = self
                    .list_project_agents_internal(agent.org_id, agent.project_id)
                    .await?;
                project_agents.sort_by_key(|a| a.id.encode());
                let parent_map = build_parent_map(&project_agents);
                let caller_view = to_identity_view(agent);

                let mut matched_all = Vec::new();
                for candidate in project_agents {
                    let cid = candidate.id.encode();
                    if let Some(cur) = cursor
                        && cid.as_str() <= cur
                    {
                        continue;
                    }
                    let target_view = to_identity_view(&candidate);
                    let is_desc = is_descendant_of(agent.id, candidate.id, &parent_map);
                    let rel = classify_agent_relation(
                        &caller_view,
                        &target_view,
                        compiled.definition.agents.as_ref(),
                        is_desc,
                    );
                    let matched = match relation_filter {
                        "subagent" => {
                            matches!(rel, AgentRelation::DirectChild | AgentRelation::Descendant)
                        }
                        "peer" => matches!(rel, AgentRelation::AuthorizedPeer),
                        _ => matches!(
                            rel,
                            AgentRelation::DirectChild
                                | AgentRelation::Descendant
                                | AgentRelation::AuthorizedPeer
                        ),
                    };
                    if !matched {
                        continue;
                    }
                    matched_all.push((
                        cid.clone(),
                        serde_json::json!({
                            "id": cid,
                            "name": candidate.name,
                            "relation": rel,
                            "subagent_key": candidate.subagent_key,
                            "depth": candidate.depth,
                            "state": candidate.state,
                            "activity_state": candidate.activity_state,
                            "turn_counter": candidate.turn_counter,
                            "parent_agent_id": candidate.parent_agent_id.map(|p| p.encode()),
                        }),
                    ));
                }
                let has_more = matched_all.len() > limit;
                let page_items: Vec<(String, serde_json::Value)> =
                    matched_all.into_iter().take(limit).collect();
                let next_cursor = if has_more {
                    page_items.last().map(|(id, _)| id.clone())
                } else {
                    None
                };
                let visible: Vec<serde_json::Value> =
                    page_items.into_iter().map(|(_, v)| v).collect();
                let val = serde_json::json!({
                    "agents": visible,
                    "next_cursor": next_cursor,
                });
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "read_agent" => {
                let target_id_str = tc
                    .input
                    .get("agent_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("read_agent requires 'agent_id'"))?;
                let target_id = PublicId::parse(IdKind::Agent, target_id_str)?;
                let turn_id = tc
                    .input
                    .get("turn_id")
                    .and_then(serde_json::Value::as_str)
                    .map(|s| PublicId::parse(IdKind::AgentTurn, s))
                    .transpose()?;
                let limit = tc
                    .input
                    .get("limit")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(20)
                    .clamp(1, 100) as usize;
                let wait_ms = tc
                    .input
                    .get("wait_ms")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0)
                    .clamp(0, 30_000);

                // H7: Uniform cross-tenant / missing / unauthorized response (zero existence oracle!).
                let mut target = self
                    .load_target_agent_same_tenant(
                        agent.org_id,
                        agent.project_id,
                        target_id,
                        InterAgentAction::Read,
                    )
                    .await?;
                let project_agents = self
                    .list_project_agents_internal(agent.org_id, agent.project_id)
                    .await?;
                let parent_map = build_parent_map(&project_agents);
                let is_desc = is_descendant_of(agent.id, target.id, &parent_map);
                authorize_inter_agent_action(
                    &to_identity_view(agent),
                    &to_identity_view(&target),
                    compiled.definition.agents.as_ref(),
                    is_desc,
                    InterAgentAction::Read,
                )?;

                if wait_ms > 0 {
                    let deadline = Instant::now() + Duration::from_millis(wait_ms);
                    while Instant::now() < deadline {
                        if self.is_agent_settled(&target).await? {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        target = self.get_agent_internal(target_id).await?;
                    }
                }

                // M3: Paginate through all events so agents with >500 events never return stale tails.
                let events = if let Some(tid) = turn_id {
                    self.deps.events.list_turn_events(target.id, tid).await?
                } else {
                    self.list_all_agent_events(target.id).await?
                };
                let start_idx = events.len().saturating_sub(limit);
                let slice = &events[start_idx..];
                let messages = extract_assistant_messages(slice);
                let latest_response = messages.last().cloned();

                // Reload target so we capture its latest high-water taint_level after settlement.
                target = self.get_agent_internal(target_id).await?;
                let observed_taint = target.taint_level;

                let val = serde_json::json!({
                    "agent_id": target.id.encode(),
                    "name": target.name,
                    "state": target.state,
                    "activity_state": target.activity_state,
                    "turn_counter": target.turn_counter,
                    "latest_response": latest_response,
                    "messages": messages,
                    "events_count": slice.len(),
                });
                Ok((val.to_string(), Some(val), observed_taint))
            }
            "send_agent_message" => {
                let target_id_str = tc
                    .input
                    .get("agent_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        DomainError::validation("send_agent_message requires 'agent_id'")
                    })?;
                let target_id = PublicId::parse(IdKind::Agent, target_id_str)?;
                let message = tc
                    .input
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        DomainError::validation("send_agent_message requires non-empty 'message'")
                    })?;

                // H7: Uniform cross-tenant / missing / unauthorized response (zero existence oracle!).
                let target = self
                    .load_target_agent_same_tenant(
                        agent.org_id,
                        agent.project_id,
                        target_id,
                        InterAgentAction::SendMessage,
                    )
                    .await?;
                let project_agents = self
                    .list_project_agents_internal(agent.org_id, agent.project_id)
                    .await?;
                let parent_map = build_parent_map(&project_agents);
                let is_desc = is_descendant_of(agent.id, target.id, &parent_map);
                authorize_inter_agent_action(
                    &to_identity_view(agent),
                    &to_identity_view(&target),
                    compiled.definition.agents.as_ref(),
                    is_desc,
                    InterAgentAction::SendMessage,
                )?;

                // H4 & H3: Serialize target message quota check + enqueue under per-agent input lock.
                let input_lock = self.get_input_lock(target.id).await;
                let inp = {
                    let _input_guard = input_lock.lock().await;
                    let fresh_target = self.get_agent_internal(target.id).await?;
                    if fresh_target.state != AgentState::Active {
                        return Err(DomainError::conflict(
                            "cannot send message to an inactive or archived agent",
                        ));
                    }
                    let max_msgs = fresh_target
                        .swarm_max_messages_per_agent
                        .unwrap_or(MAX_SWARM_MESSAGES_PER_AGENT)
                        .min(MAX_SWARM_MESSAGES_PER_AGENT)
                        as usize;
                    let target_inputs = self
                        .deps
                        .resources
                        .list(
                            KIND_AGENT_INPUT,
                            Some(&fresh_target.org_id.encode()),
                            Some(&fresh_target.project_id.encode()),
                            Some(&fresh_target.id.encode()),
                            false,
                        )
                        .await?;
                    // M4: Count only non-canceled inter-agent messages (metadata contains `from_agent_id`)
                    // so initial launch prompts and canceled inputs never consume `max_messages_per_agent`.
                    let inter_agent_msg_count = target_inputs
                        .iter()
                        .filter(|r| r.state.as_deref() != Some("canceled"))
                        .filter(|r| is_inter_agent_input_payload(&r.payload))
                        .count();
                    if inter_agent_msg_count >= max_msgs {
                        return Err(DomainError::new(
                            ErrorCode::AgentBacklogFull,
                            format!("target agent message limit reached (max {max_msgs})"),
                        ));
                    }

                    // C2: Propagate caller's persistent high-water taint into inter-agent message input.
                    let propagated_taint = agent.taint_level.join(caller_taint);
                    self.enqueue_input_internal(
                        &fresh_target,
                        vec![ContentBlock::Text {
                            text: message.to_owned(),
                            metadata: Some(serde_json::json!({
                                "from_agent_id": agent.id.encode(),
                                "from_agent_name": agent.name,
                            })),
                        }],
                        AgentInputDeliveryMode::Queued,
                        None,
                        None,
                        None,
                        propagated_taint,
                    )
                    .await?
                };

                let svc = self.clone();
                let inp_clone = inp.clone();
                tokio::spawn(async move {
                    svc.dispatch_queued_input_safely(target_id, inp_clone).await;
                });

                let _ = self
                    .audit
                    .record(
                        Some(agent.org_id),
                        Some(agent.project_id),
                        None,
                        AuditCategory::Agent,
                        "agent.inter_agent_message_sent",
                        Some(target.id.encode()),
                        AuditOutcome::Allowed,
                        Some("agent_runtime"),
                        serde_json::json!({
                            "from_agent_id": agent.id.encode(),
                            "to_agent_id": target.id.encode(),
                            "input_id": inp.id.encode(),
                            "inherited_taint": agent.taint_level.join(caller_taint),
                        }),
                    )
                    .await;

                let val = serde_json::json!({
                    "agent_id": target.id.encode(),
                    "input_id": inp.id.encode(),
                    "state": "queued",
                });
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "stop_agent" => {
                let target_id_str = tc
                    .input
                    .get("agent_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("stop_agent requires 'agent_id'"))?;
                let target_id = PublicId::parse(IdKind::Agent, target_id_str)?;
                let archive = tc
                    .input
                    .get("archive")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);

                // H7: Uniform cross-tenant / missing / unauthorized response (zero existence oracle!).
                let mut target = self
                    .load_target_agent_same_tenant(
                        agent.org_id,
                        agent.project_id,
                        target_id,
                        InterAgentAction::Stop,
                    )
                    .await?;
                let project_agents = self
                    .list_project_agents_internal(agent.org_id, agent.project_id)
                    .await?;
                let parent_map = build_parent_map(&project_agents);
                let is_desc = is_descendant_of(agent.id, target.id, &parent_map);
                authorize_inter_agent_action(
                    &to_identity_view(agent),
                    &to_identity_view(&target),
                    compiled.definition.agents.as_ref(),
                    is_desc,
                    InterAgentAction::Stop,
                )?;

                let mut cascaded_stopped_ids = Vec::new();
                if archive {
                    // C1, H3 & H4: Shared cascade archive under project spawn_lock cancels open interactions
                    // & pending inputs and archives target + every descendant atomically.
                    let spawn_lock = self.get_spawn_lock(agent.project_id).await;
                    let _spawn_guard = spawn_lock.lock().await;
                    let fresh_target = self.get_agent_internal(target_id).await?;
                    let now = self.deps.clock.now();
                    let (archived_target, desc_ids) =
                        self.archive_subtree_locked(fresh_target, now).await?;
                    target = archived_target;
                    cascaded_stopped_ids = desc_ids.into_iter().map(|id| id.encode()).collect();
                } else {
                    let has_in_flight = self.trigger_cancel_signal(target.id).await;
                    let _ = self
                        .deps
                        .events
                        .request_cancel_runtime_lock(target.id)
                        .await;
                    self.cancel_pending_inputs_internal(
                        target.org_id,
                        target.project_id,
                        target.id,
                    )
                    .await?;
                    let _ = self
                        .deps
                        .event_bus
                        .publish_control(WorkerControlSignal::CancelAgent {
                            agent_id: target.id,
                            runtime_lock_id: None,
                        })
                        .await;
                    // M2: Only force Idle if no in-flight turn is running (or agent is paused on interaction).
                    let latest = self.get_agent_internal(target.id).await?;
                    if !has_in_flight
                        || latest.activity_state == AgentActivityState::WaitingOnInteraction
                    {
                        self.save_agent_idle_if_active(&mut target).await?;
                    } else {
                        target = latest;
                    }
                }

                let _ = self
                    .audit
                    .record(
                        Some(agent.org_id),
                        Some(agent.project_id),
                        None,
                        AuditCategory::Agent,
                        "agent.subagent_stopped",
                        Some(target.id.encode()),
                        AuditOutcome::Allowed,
                        Some("agent_runtime"),
                        serde_json::json!({
                            "caller_agent_id": agent.id.encode(),
                            "target_agent_id": target.id.encode(),
                            "archive": archive,
                            "cascaded_stopped_ids": cascaded_stopped_ids,
                        }),
                    )
                    .await;

                let val = serde_json::json!({
                    "agent_id": target.id.encode(),
                    "state": target.state,
                    "archived": archive,
                    "cascaded_stopped_ids": cascaded_stopped_ids,
                });
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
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
                if !matches!(
                    shell,
                    "default" | "sh" | "bash" | "zsh" | "pwsh" | "powershell" | "cmd"
                ) {
                    return Err(DomainError::validation(format!(
                        "unsupported shell '{shell}' (expected default, sh, bash, zsh, pwsh, powershell, or cmd)"
                    )));
                }
                let effective_shell = if shell == "default" { "sh" } else { shell };
                let cwd = tc
                    .input
                    .get("cwd")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                let machine_id = if let Some(mid_s) = tc
                    .input
                    .get("machine_id")
                    .and_then(serde_json::Value::as_str)
                {
                    let mid = PublicId::parse(IdKind::Machine, mid_s)?;
                    let granted = self.resolve_agent_granted_machines(agent, compiled).await?;
                    if !granted.iter().any(|m| m.id == mid) {
                        return Err(DomainError::forbidden(
                            "target machine is not granted to this agent",
                        ));
                    }
                    mid
                } else {
                    PublicId::new(IdKind::Machine)
                };
                let (exit_code, combined) = self
                    .deps
                    .local_exec
                    .run_command_with_cwd(agent.id, effective_shell, cmd, cwd.as_deref(), 30)
                    .await?;
                let now = self.deps.clock.now();
                let proc_rec = ProcessRecord {
                    id: PublicId::new(IdKind::Process),
                    org_id: agent.org_id,
                    project_id: agent.project_id,
                    agent_id: agent.id,
                    machine_id,
                    state: if exit_code == 0 {
                        ProcessState::Exited
                    } else {
                        ProcessState::Failed
                    },
                    command: cmd.to_owned(),
                    cwd,
                    exit_code: Some(exit_code),
                    output_buffer: combined.clone(),
                    created_at: now,
                    updated_at: now,
                };
                self.deps
                    .resources
                    .upsert(StoredResource {
                        id: proc_rec.id.encode(),
                        org_id: Some(agent.org_id.encode()),
                        project_id: Some(agent.project_id.encode()),
                        parent_id: Some(agent.id.encode()),
                        kind: KIND_PROCESS.to_owned(),
                        name: Some(proc_rec.command.chars().take(64).collect()),
                        state: Some(
                            serde_json::to_string(&proc_rec.state)
                                .unwrap_or_default()
                                .trim_matches('"')
                                .to_owned(),
                        ),
                        payload: serde_json::to_value(&proc_rec)
                            .map_err(|e| DomainError::internal(e.to_string()))?,
                        created_at: now,
                        updated_at: now,
                        deleted_at: None,
                    })
                    .await?;
                let val = serde_json::json!({
                    "process_id": proc_rec.id.encode(),
                    "state": proc_rec.state,
                    "exit_code": exit_code,
                    "output": combined,
                });
                Ok((combined, Some(val), TaintLevel::Trusted))
            }
            "list_processes" => {
                let rows = self
                    .deps
                    .resources
                    .list(
                        KIND_PROCESS,
                        Some(&agent.org_id.encode()),
                        Some(&agent.project_id.encode()),
                        Some(&agent.id.encode()),
                        false,
                    )
                    .await?;
                let procs: Vec<serde_json::Value> = rows
                    .into_iter()
                    .filter_map(|r| serde_json::from_value::<ProcessRecord>(r.payload).ok())
                    .map(|p| {
                        serde_json::json!({
                            "process_id": p.id.encode(),
                            "machine_id": p.machine_id.encode(),
                            "state": p.state,
                            "command": p.command,
                            "cwd": p.cwd,
                            "exit_code": p.exit_code,
                            "output_bytes": p.output_buffer.len(),
                            "created_at": p.created_at,
                        })
                    })
                    .collect();
                let val = serde_json::json!({"processes": procs});
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "read_process" => {
                let pid_s = tc
                    .input
                    .get("process_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("read_process requires 'process_id'"))?;
                let pid = PublicId::parse(IdKind::Process, pid_s)?;
                let proc_rec = self.load_agent_process(agent, pid).await?;
                let offset_byte = tc
                    .input
                    .get("offset_byte")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                let bytes = proc_rec.output_buffer.as_bytes();
                let slice = if offset_byte >= bytes.len() {
                    ""
                } else {
                    std::str::from_utf8(&bytes[offset_byte..]).unwrap_or_else(|_| {
                        let mut idx = offset_byte;
                        while idx < bytes.len() && !proc_rec.output_buffer.is_char_boundary(idx) {
                            idx += 1;
                        }
                        &proc_rec.output_buffer[idx..]
                    })
                };
                let val = serde_json::json!({
                    "process_id": proc_rec.id.encode(),
                    "state": proc_rec.state,
                    "exit_code": proc_rec.exit_code,
                    "offset_byte": offset_byte,
                    "next_offset_byte": bytes.len(),
                    "output": slice,
                });
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "watch_process" => {
                let pid_s = tc
                    .input
                    .get("process_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        DomainError::validation("watch_process requires 'process_id'")
                    })?;
                let pid = PublicId::parse(IdKind::Process, pid_s)?;
                let proc_rec = self.load_agent_process(agent, pid).await?;
                let offset_byte = tc
                    .input
                    .get("offset_byte")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                let tail = if offset_byte >= proc_rec.output_buffer.len() {
                    ""
                } else {
                    let mut idx = offset_byte;
                    while idx < proc_rec.output_buffer.len()
                        && !proc_rec.output_buffer.is_char_boundary(idx)
                    {
                        idx += 1;
                    }
                    &proc_rec.output_buffer[idx..]
                };
                let matched = if let Some(pat) =
                    tc.input.get("pattern").and_then(serde_json::Value::as_str)
                {
                    let re = regex::Regex::new(pat).map_err(|e| {
                        DomainError::validation(format!("invalid watch_process regex: {e}"))
                    })?;
                    re.is_match(tail)
                } else {
                    !tail.is_empty()
                        || matches!(
                            proc_rec.state,
                            ProcessState::Exited | ProcessState::Failed | ProcessState::Killed
                        )
                };
                let val = serde_json::json!({
                    "process_id": proc_rec.id.encode(),
                    "state": proc_rec.state,
                    "exit_code": proc_rec.exit_code,
                    "matched": matched,
                    "next_offset_byte": proc_rec.output_buffer.len(),
                    "output": tail,
                });
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "write_process" => {
                let pid_s = tc
                    .input
                    .get("process_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        DomainError::validation("write_process requires 'process_id'")
                    })?;
                let data = tc
                    .input
                    .get("data")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("write_process requires 'data'"))?;
                let pid = PublicId::parse(IdKind::Process, pid_s)?;
                let proc_rec = self.load_agent_process(agent, pid).await?;
                if proc_rec.state != ProcessState::Running {
                    return Err(DomainError::conflict(format!(
                        "process '{}' is not running (state: {:?})",
                        proc_rec.id.encode(),
                        proc_rec.state
                    )));
                }
                if let Some(dispatch) = self.get_daemon_dispatch().await
                    && dispatch.is_machine_connected(proc_rec.machine_id).await
                {
                    let action_id = PublicId::new(IdKind::ProcessAction);
                    dispatch
                        .dispatch_message(
                            proc_rec.machine_id,
                            DaemonWsMessage::ActionOffer {
                                process_id: proc_rec.id,
                                process_action_id: action_id,
                                action_kind: "write".to_owned(),
                                seq: 1,
                                payload: serde_json::json!({"data": data}),
                            },
                        )
                        .await?;
                    let val = serde_json::json!({
                        "process_id": proc_rec.id.encode(),
                        "action_id": action_id.encode(),
                        "bytes_dispatched": data.len(),
                        "dispatched": true,
                    });
                    return Ok((val.to_string(), Some(val), TaintLevel::Trusted));
                }
                Err(DomainError::new(
                    ErrorCode::ServiceUnavailable,
                    "interactive PTY write requires an active daemon WebSocket session for the target machine",
                ))
            }
            "stop_process" => {
                let pid_s = tc
                    .input
                    .get("process_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("stop_process requires 'process_id'"))?;
                let mode = tc
                    .input
                    .get("mode")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("stop_process requires 'mode'"))?;
                if !matches!(mode, "interrupt" | "terminate") {
                    return Err(DomainError::validation(
                        "stop_process mode must be 'interrupt' or 'terminate'",
                    ));
                }
                let pid = PublicId::parse(IdKind::Process, pid_s)?;
                let mut proc_rec = self.load_agent_process(agent, pid).await?;
                if matches!(
                    proc_rec.state,
                    ProcessState::Queued | ProcessState::Starting | ProcessState::Running
                ) {
                    if let Some(dispatch) = self.get_daemon_dispatch().await
                        && dispatch.is_machine_connected(proc_rec.machine_id).await
                    {
                        let _ = dispatch
                            .dispatch_message(
                                proc_rec.machine_id,
                                DaemonWsMessage::ProcessTerminate {
                                    process_id: proc_rec.id,
                                },
                            )
                            .await;
                    }
                    proc_rec.state = ProcessState::Killed;
                    proc_rec.updated_at = self.deps.clock.now();
                    self.deps
                        .resources
                        .upsert(StoredResource {
                            id: proc_rec.id.encode(),
                            org_id: Some(agent.org_id.encode()),
                            project_id: Some(agent.project_id.encode()),
                            parent_id: Some(agent.id.encode()),
                            kind: KIND_PROCESS.to_owned(),
                            name: Some(proc_rec.command.chars().take(64).collect()),
                            state: Some("killed".to_owned()),
                            payload: serde_json::to_value(&proc_rec)
                                .map_err(|e| DomainError::internal(e.to_string()))?,
                            created_at: proc_rec.created_at,
                            updated_at: proc_rec.updated_at,
                            deleted_at: None,
                        })
                        .await?;
                }
                let val = serde_json::json!({
                    "process_id": proc_rec.id.encode(),
                    "mode": mode,
                    "state": proc_rec.state,
                    "exit_code": proc_rec.exit_code,
                });
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "skill" => {
                let name = tc
                    .input
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DomainError::validation("skill requires non-empty 'name'"))?;
                if let Some(allowed) = &compiled.definition.skills
                    && !allowed.iter().any(|s| s == name)
                {
                    return Err(DomainError::forbidden(format!(
                        "skill '{name}' is not configured on this agent"
                    )));
                }
                let skills = self
                    .secret_skill_memory
                    .list_project_skills_with_grants_internal(agent.org_id, agent.project_id)
                    .await?;
                let skill = skills.into_iter().find(|s| s.name == name).ok_or_else(|| {
                    DomainError::not_found(format!(
                        "skill '{name}' not found or not granted to project"
                    ))
                })?;
                let val = serde_json::json!({
                    "id": skill.id.encode(),
                    "name": skill.name,
                    "description": skill.description,
                    "revision": skill.current_revision_number,
                    "archive_digest": skill.archive_digest,
                    "files": skill.files,
                    "skill_md": skill.skill_md.clone().unwrap_or_default(),
                });
                let text = skill.skill_md.unwrap_or_else(|| val.to_string());
                Ok((text, Some(val), TaintLevel::Trusted))
            }
            "list_scheduled_messages" => {
                let oid_s = agent.org_id.encode();
                let pid_s = agent.project_id.encode();
                let aid_s = agent.id.encode();
                let input_rows = self
                    .deps
                    .resources
                    .list(
                        KIND_AGENT_INPUT,
                        Some(&oid_s),
                        Some(&pid_s),
                        Some(&aid_s),
                        false,
                    )
                    .await?;
                let one_time: Vec<serde_json::Value> = input_rows
                    .into_iter()
                    .filter(|r| r.state.as_deref() == Some("scheduled"))
                    .filter_map(|r| serde_json::from_value::<AgentInputRecord>(r.payload).ok())
                    .map(|inp| {
                        serde_json::json!({
                            "id": inp.id.encode(),
                            "kind": "one_time",
                            "scheduled_for": inp.scheduled_for,
                            "content_blocks": inp.content_blocks,
                            "created_at": inp.created_at,
                        })
                    })
                    .collect();
                let cron_rows = self
                    .deps
                    .resources
                    .list(
                        crate::platform_service::KIND_CRON_TRIGGER,
                        Some(&oid_s),
                        Some(&pid_s),
                        None,
                        false,
                    )
                    .await?;
                let recurring: Vec<serde_json::Value> = cron_rows
                    .into_iter()
                    .filter_map(|r| serde_json::from_value::<CronTrigger>(r.payload).ok())
                    .filter(|c| {
                        matches!(c.target, CronTriggerTarget::Agent { agent_id, .. } if agent_id == agent.id)
                    })
                    .map(|c| {
                        serde_json::json!({
                            "id": c.id.encode(),
                            "kind": "cron",
                            "schedule": c.schedule,
                            "timezone": c.timezone,
                            "message": c.message_template,
                            "next_fire_at": c.next_fire_at,
                            "enabled": c.enabled,
                        })
                    })
                    .collect();
                let val = serde_json::json!({
                    "scheduled_messages": one_time,
                    "cron_schedules": recurring,
                });
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "create_scheduled_message" => {
                let message = tc
                    .input
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        DomainError::validation(
                            "create_scheduled_message requires non-empty 'message'",
                        )
                    })?;
                let now = self.deps.clock.now();
                let oid_s = agent.org_id.encode();
                let pid_s = agent.project_id.encode();
                let aid_s = agent.id.encode();

                if let Some(cron_expr) = tc.input.get("cron").and_then(serde_json::Value::as_str) {
                    let timezone = tc
                        .input
                        .get("timezone")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("UTC");
                    validate_cron_schedule(cron_expr, timezone)?;
                    let next_fire = next_fire_utc(cron_expr, timezone, now)?;
                    // M6: Validate template syntax & length before storing
                    let _ = render_cron_template(message, "self-cron", next_fire, None, timezone)?;
                    let input_lock = self.get_input_lock(agent.id).await;
                    let _guard = input_lock.lock().await;
                    let existing_crons = self
                        .deps
                        .resources
                        .list(
                            crate::platform_service::KIND_CRON_TRIGGER,
                            Some(&oid_s),
                            Some(&pid_s),
                            None,
                            false,
                        )
                        .await?;
                    let agent_cron_count = existing_crons
                        .into_iter()
                        .filter_map(|r| serde_json::from_value::<CronTrigger>(r.payload).ok())
                        .filter(|c| {
                            matches!(c.target, CronTriggerTarget::Agent { agent_id, .. } if agent_id == agent.id)
                        })
                        .count();
                    if agent_cron_count >= MAX_SELF_SCHEDULED_CRONS {
                        return Err(DomainError::conflict(format!(
                            "maximum of {MAX_SELF_SCHEDULED_CRONS} self-scheduled crons reached"
                        )));
                    }
                    let trigger = CronTrigger {
                        id: PublicId::new(IdKind::CronTrigger),
                        org_id: agent.org_id,
                        project_id: agent.project_id,
                        name: format!("agent-{}-cron-{}", agent.id.encode(), agent_cron_count + 1),
                        schedule: cron_expr.trim().to_owned(),
                        timezone: timezone.to_owned(),
                        message_template: message.to_owned(),
                        target: CronTriggerTarget::Agent {
                            agent_id: agent.id,
                            delivery_mode: "queued".to_owned(),
                        },
                        enabled: true,
                        next_fire_at: Some(next_fire),
                        last_fired_at: None,
                        failure_report: None,
                        created_at: now,
                        updated_at: now,
                    };
                    self.deps
                        .resources
                        .upsert(StoredResource {
                            id: trigger.id.encode(),
                            org_id: Some(oid_s),
                            project_id: Some(pid_s),
                            parent_id: Some(agent.project_id.encode()),
                            kind: crate::platform_service::KIND_CRON_TRIGGER.to_owned(),
                            name: Some(trigger.name.clone()),
                            state: Some("enabled".to_owned()),
                            payload: serde_json::to_value(&trigger)
                                .map_err(|e| DomainError::internal(e.to_string()))?,
                            created_at: now,
                            updated_at: now,
                            deleted_at: None,
                        })
                        .await?;
                    let val = serde_json::json!({
                        "id": trigger.id.encode(),
                        "kind": "cron",
                        "schedule": trigger.schedule,
                        "timezone": trigger.timezone,
                        "next_fire_at": trigger.next_fire_at,
                    });
                    Ok((val.to_string(), Some(val), TaintLevel::Trusted))
                } else {
                    let scheduled_for = if let Some(ts) = tc
                        .input
                        .get("timestamp")
                        .and_then(serde_json::Value::as_str)
                    {
                        let parsed = chrono::DateTime::parse_from_rfc3339(ts)
                            .map_err(|e| {
                                DomainError::validation(format!("invalid RFC3339 timestamp: {e}"))
                            })?
                            .with_timezone(&Utc);
                        if parsed <= now {
                            return Err(DomainError::validation(
                                "scheduled message timestamp must be in the future",
                            ));
                        }
                        parsed
                    } else if let Some(delay) = tc
                        .input
                        .get("delay_seconds")
                        .and_then(serde_json::Value::as_i64)
                    {
                        if !(1..=365 * 86_400).contains(&delay) {
                            return Err(DomainError::validation(
                                "delay_seconds must be between 1 and 31536000",
                            ));
                        }
                        now + chrono::Duration::seconds(delay)
                    } else {
                        return Err(DomainError::validation(
                            "create_scheduled_message requires 'timestamp', 'delay_seconds', or 'cron'",
                        ));
                    };
                    let input_lock = self.get_input_lock(agent.id).await;
                    let _guard = input_lock.lock().await;
                    let existing_inputs = self
                        .deps
                        .resources
                        .list(
                            KIND_AGENT_INPUT,
                            Some(&oid_s),
                            Some(&pid_s),
                            Some(&aid_s),
                            false,
                        )
                        .await?;
                    let scheduled_count = existing_inputs
                        .iter()
                        .filter(|r| r.state.as_deref() == Some("scheduled"))
                        .count();
                    if scheduled_count >= MAX_SCHEDULED_AGENT_CONTENT_INPUTS {
                        return Err(DomainError::new(
                            ErrorCode::AgentBacklogFull,
                            format!(
                                "agent already has {MAX_SCHEDULED_AGENT_CONTENT_INPUTS} scheduled inputs"
                            ),
                        ));
                    }
                    let max_order = existing_inputs
                        .iter()
                        .filter_map(|r| {
                            r.payload
                                .get("backlog_order")
                                .and_then(serde_json::Value::as_i64)
                        })
                        .max()
                        .unwrap_or(0);
                    let inp = AgentInputRecord {
                        id: PublicId::new(IdKind::AgentInput),
                        org_id: agent.org_id,
                        project_id: agent.project_id,
                        agent_id: agent.id,
                        input_kind: AgentInputKind::Content,
                        delivery_mode: AgentInputDeliveryMode::Queued,
                        state: AgentInputState::Scheduled,
                        content_blocks: vec![ContentBlock::Text {
                            text: message.to_owned(),
                            metadata: Some(serde_json::json!({"scheduled_by_agent": true})),
                        }],
                        initial_taint: agent.taint_level.join(caller_taint),
                        actor_id: None,
                        idempotency_key: None,
                        scheduled_for: Some(scheduled_for),
                        backlog_order: max_order + 1,
                        created_at: now,
                    };
                    self.deps
                        .resources
                        .upsert(StoredResource {
                            id: inp.id.encode(),
                            org_id: Some(oid_s),
                            project_id: Some(pid_s),
                            parent_id: Some(aid_s),
                            kind: KIND_AGENT_INPUT.to_owned(),
                            name: None,
                            state: Some("scheduled".to_owned()),
                            payload: serde_json::to_value(&inp)
                                .map_err(|e| DomainError::internal(e.to_string()))?,
                            created_at: now,
                            updated_at: now,
                            deleted_at: None,
                        })
                        .await?;
                    let val = serde_json::json!({
                        "id": inp.id.encode(),
                        "kind": "one_time",
                        "scheduled_for": scheduled_for,
                        "state": "scheduled",
                    });
                    Ok((val.to_string(), Some(val), TaintLevel::Trusted))
                }
            }
            "delete_scheduled_message" => {
                let id_s = tc
                    .input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        DomainError::validation("delete_scheduled_message requires 'id'")
                    })?;
                let parsed = PublicId::parse_any(id_s)?;
                match parsed.kind() {
                    IdKind::CronTrigger => {
                        let rec = self
                            .deps
                            .resources
                            .get(crate::platform_service::KIND_CRON_TRIGGER, &parsed.encode())
                            .await?
                            .ok_or_else(|| DomainError::not_found("scheduled cron not found"))?;
                        let trigger: CronTrigger = serde_json::from_value(rec.payload)
                            .map_err(|e| DomainError::internal(e.to_string()))?;
                        if trigger.org_id != agent.org_id
                            || trigger.project_id != agent.project_id
                            || !matches!(trigger.target, CronTriggerTarget::Agent { agent_id, .. } if agent_id == agent.id)
                        {
                            return Err(DomainError::not_found("scheduled cron not found"));
                        }
                        self.deps
                            .resources
                            .soft_delete(
                                crate::platform_service::KIND_CRON_TRIGGER,
                                &parsed.encode(),
                            )
                            .await?;
                    }
                    IdKind::AgentInput => {
                        let mut rec = self
                            .deps
                            .resources
                            .get(KIND_AGENT_INPUT, &parsed.encode())
                            .await?
                            .ok_or_else(|| DomainError::not_found("scheduled message not found"))?;
                        if rec.org_id.as_deref() != Some(agent.org_id.encode().as_str())
                            || rec.project_id.as_deref() != Some(agent.project_id.encode().as_str())
                            || rec.parent_id.as_deref() != Some(agent.id.encode().as_str())
                            || rec.state.as_deref() != Some("scheduled")
                        {
                            return Err(DomainError::not_found("scheduled message not found"));
                        }
                        rec.state = Some("canceled".to_owned());
                        if let Some(obj) = rec.payload.as_object_mut() {
                            obj.insert("state".to_owned(), serde_json::json!("canceled"));
                        }
                        rec.updated_at = self.deps.clock.now();
                        self.deps.resources.upsert(rec).await?;
                    }
                    _ => {
                        return Err(DomainError::not_found("scheduled message not found"));
                    }
                }
                let val = serde_json::json!({"id": parsed.encode(), "deleted": true});
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "list_machines" => {
                let offset = tc
                    .input
                    .get("offset")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                let limit = tc
                    .input
                    .get("limit")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(50)
                    .clamp(1, 100) as usize;
                let machines = self.resolve_agent_granted_machines(agent, compiled).await?;
                let total = machines.len();
                let page: Vec<Machine> = machines.into_iter().skip(offset).take(limit).collect();
                let val = serde_json::json!({
                    "machines": page,
                    "total": total,
                    "offset": offset,
                    "limit": limit,
                });
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "inspect_machine" => {
                let machines = self.resolve_agent_granted_machines(agent, compiled).await?;
                let target = if let Some(mid_s) = tc
                    .input
                    .get("machine_id")
                    .and_then(serde_json::Value::as_str)
                {
                    let mid = PublicId::parse(IdKind::Machine, mid_s)?;
                    machines.into_iter().find(|m| m.id == mid).ok_or_else(|| {
                        DomainError::not_found("machine not found or not granted to agent")
                    })?
                } else {
                    machines.into_iter().next().ok_or_else(|| {
                        DomainError::not_found("no machines attached to this agent")
                    })?
                };
                let val = serde_json::to_value(&target)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "create_machine" => {
                let pool = self
                    .resolve_agent_granted_pool(
                        agent,
                        compiled,
                        tc.input
                            .get("machine_pool_id")
                            .and_then(serde_json::Value::as_str),
                    )
                    .await?;
                let cpu = tc
                    .input
                    .get("cpu")
                    .and_then(serde_json::Value::as_u64)
                    .map(|v| v as u32)
                    .or(pool.default_cpu)
                    .unwrap_or(2);
                let memory_mb = tc
                    .input
                    .get("memory_mb")
                    .and_then(serde_json::Value::as_u64)
                    .map(|v| v as u32)
                    .or(pool.default_memory_mb)
                    .unwrap_or(2048);
                if let Some(max_cpu) = pool.max_cpu
                    && cpu > max_cpu
                {
                    return Err(DomainError::validation(format!(
                        "requested cpu {cpu} exceeds pool max_cpu {max_cpu}"
                    )));
                }
                if let Some(max_mem) = pool.max_memory_mb
                    && memory_mb > max_mem
                {
                    return Err(DomainError::validation(format!(
                        "requested memory_mb {memory_mb} exceeds pool max_memory_mb {max_mem}"
                    )));
                }
                if let Some(ep) = pool
                    .provider_config
                    .get("base_url")
                    .or_else(|| pool.provider_config.get("endpoint_url"))
                    .and_then(serde_json::Value::as_str)
                {
                    self.deps
                        .config
                        .ssrf_policy
                        .validate_endpoint_url(ep, "machine_pool")?;
                }
                let creds = if let Some(sec_id) = pool.provider_auth_secret_id {
                    let decrypted = self
                        .secret_skill_memory
                        .decrypt_secret_internal(agent.org_id, sec_id)
                        .await?;
                    Some(serde_json::to_value(&decrypted).unwrap_or(serde_json::Value::Null))
                } else {
                    None
                };

                // M2: Resolve env_overlay & project-accessible secret_env_overlay from matching machine_source
                let matching_source =
                    compiled
                        .definition
                        .machine_sources
                        .as_ref()
                        .and_then(|srcs| {
                            srcs.iter().find(|s| {
                                s.machine_pool_name.as_deref() == Some(pool.name.as_str())
                            })
                        });
                let mut env_pairs: Vec<(String, String)> = Vec::new();
                if let Some(src) = matching_source {
                    for (k, v_opt) in &src.env_overlay {
                        if let Some(v) = v_opt {
                            env_pairs.push((k.clone(), v.clone()));
                        }
                    }
                    for (env_key, sec_name_opt) in &src.secret_env_overlay {
                        if let Some(sec_name) = sec_name_opt
                            && let Some(meta) = self
                                .secret_skill_memory
                                .find_project_accessible_secret_by_name(
                                    agent.org_id,
                                    agent.project_id,
                                    sec_name,
                                )
                                .await?
                        {
                            let decrypted = self
                                .secret_skill_memory
                                .decrypt_project_accessible_secret(
                                    agent.org_id,
                                    agent.project_id,
                                    meta.id,
                                )
                                .await?;
                            if let Some(val) =
                                decrypted.get("value").or_else(|| decrypted.values().next())
                            {
                                env_pairs.push((env_key.clone(), val.clone()));
                            }
                        }
                    }
                }

                // M2: Serialize active pool machine quota check + provisioning under project `spawn_lock`
                let spawn_lock = self.get_spawn_lock(agent.project_id).await;
                let machine = {
                    let _guard = spawn_lock.lock().await;
                    let oid_s = agent.org_id.encode();
                    let pid_s = agent.project_id.encode();
                    let grant_max = self
                        .deps
                        .resources
                        .list(
                            crate::platform_service::KIND_POOL_GRANT,
                            Some(&oid_s),
                            Some(&pid_s),
                            Some(&pool.id.encode()),
                            false,
                        )
                        .await?
                        .into_iter()
                        .filter_map(|g| {
                            g.payload
                                .get("max_machines")
                                .and_then(serde_json::Value::as_u64)
                                .map(|v| v as u32)
                        })
                        .min();
                    let cfg_max = matching_source.and_then(|s| s.max_machines);
                    let effective_max = match (cfg_max, grant_max) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                    if let Some(max_m) = effective_max {
                        let active_pool_machines = self
                            .deps
                            .resources
                            .list(
                                crate::platform_service::KIND_MACHINE,
                                Some(&oid_s),
                                Some(&pid_s),
                                Some(&pool.id.encode()),
                                false,
                            )
                            .await?
                            .into_iter()
                            .filter_map(|r| serde_json::from_value::<Machine>(r.payload).ok())
                            .filter(|m| {
                                !matches!(
                                    m.status,
                                    MachineStatus::Deleted | MachineStatus::Deleting
                                )
                            })
                            .count() as u32;
                        if active_pool_machines >= max_m {
                            return Err(DomainError::conflict(format!(
                                "machine pool '{}' active machine limit reached (max {max_m})",
                                pool.name
                            )));
                        }
                    }

                    let machine_id = PublicId::new(IdKind::Machine);
                    let installation_id = Uuid::nil();
                    let alloc_name = machine_allocation_name(installation_id, machine_id.uuid());
                    let entropy = self.deps.ids.random_bytes(96);
                    let secret =
                        cobordum_domain::bearer_token::encode_unbiased_secret_from_entropy(
                            &entropy,
                        )?;
                    let daemon_token = cobordum_domain::bearer_token::format_bearer_token(
                        cobordum_domain::bearer_token::BearerTokenKind::Daemon,
                        &secret,
                    )?;
                    let outcome = self
                        .deps
                        .machine_provider
                        .provision(ProvisionRequest {
                            installation_id,
                            machine_id: machine_id.uuid(),
                            allocation_name: alloc_name.clone(),
                            provider: pool.provider,
                            provider_config: pool.provider_config.clone(),
                            credentials: creds,
                            cpu,
                            memory_mb,
                            daemon_token: daemon_token.clone(),
                            control_plane_url: self.deps.config.public_api_url.clone(),
                            env: env_pairs,
                        })
                        .await?;
                    let now = self.deps.clock.now();
                    let machine = Machine {
                        id: machine_id,
                        org_id: agent.org_id,
                        name: alloc_name,
                        kind: MachineKind::Pool,
                        machine_pool_id: Some(pool.id),
                        status: MachineStatus::Online,
                        provider_resource_id: Some(outcome.provider_resource_id),
                        sandbox_url: outcome.sandbox_url,
                        observed_platform: None,
                        created_at: now,
                        updated_at: now,
                    };
                    self.deps
                        .resources
                        .upsert(StoredResource {
                            id: machine.id.encode(),
                            org_id: Some(oid_s.clone()),
                            project_id: Some(pid_s.clone()),
                            parent_id: Some(pool.id.encode()),
                            kind: crate::platform_service::KIND_MACHINE.to_owned(),
                            name: Some(machine.name.clone()),
                            state: Some("online".to_owned()),
                            payload: serde_json::to_value(&machine)
                                .map_err(|e| DomainError::internal(e.to_string()))?,
                            created_at: now,
                            updated_at: now,
                            deleted_at: None,
                        })
                        .await?;
                    // Store daemon token hash so provisioned sandbox daemon can authenticate
                    let tok_hash = cobordum_domain::bearer_token::hash_token_sha256(&daemon_token);
                    self.deps
                        .resources
                        .upsert(StoredResource {
                            id: self.deps.ids.next_uuid().to_string(),
                            org_id: Some(oid_s.clone()),
                            project_id: None,
                            parent_id: Some(machine.id.encode()),
                            kind: crate::auth_org_service::KIND_DAEMON_TOKEN.to_owned(),
                            name: Some(tok_hash),
                            state: Some("active".to_owned()),
                            payload: serde_json::json!({"machine_id": machine.id.encode()}),
                            created_at: now,
                            updated_at: now,
                            deleted_at: None,
                        })
                        .await?;
                    // Grant provisioned machine to this project
                    self.deps
                        .resources
                        .upsert(StoredResource {
                            id: self.deps.ids.next_uuid().to_string(),
                            org_id: Some(oid_s),
                            project_id: Some(pid_s),
                            parent_id: Some(machine.id.encode()),
                            kind: crate::platform_service::KIND_MACHINE_GRANT.to_owned(),
                            name: Some(machine.name.clone()),
                            state: Some("active".to_owned()),
                            payload: serde_json::json!({
                                "machine_id": machine.id.encode(),
                                "project_id": agent.project_id.encode(),
                            }),
                            created_at: now,
                            updated_at: now,
                            deleted_at: None,
                        })
                        .await?;
                    machine
                };
                let _ = self
                    .audit
                    .record(
                        Some(agent.org_id),
                        Some(agent.project_id),
                        None,
                        AuditCategory::MachineDaemon,
                        "machine.provisioned_by_agent",
                        Some(machine.id.encode()),
                        AuditOutcome::Succeeded,
                        Some("agent_runtime"),
                        serde_json::json!({
                            "agent_id": agent.id.encode(),
                            "pool_id": pool.id.encode(),
                            "provider": pool.provider,
                        }),
                    )
                    .await;
                let val = serde_json::to_value(&machine)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "delete_machine" => {
                let mid_s = tc
                    .input
                    .get("machine_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        DomainError::validation("delete_machine requires 'machine_id'")
                    })?;
                let mid = PublicId::parse(IdKind::Machine, mid_s)?;
                let machines = self.resolve_agent_granted_machines(agent, compiled).await?;
                let target = machines.into_iter().find(|m| m.id == mid).ok_or_else(|| {
                    DomainError::not_found("machine not found or not granted to agent")
                })?;
                if target.kind != MachineKind::Pool {
                    return Err(DomainError::forbidden(
                        "agents may only delete pool-provisioned machines",
                    ));
                }
                if let Some(pool_id) = target.machine_pool_id
                    && let Some(pool_rec) = self
                        .deps
                        .resources
                        .get(
                            crate::platform_service::KIND_MACHINE_POOL,
                            &pool_id.encode(),
                        )
                        .await?
                    && let Ok(pool) = serde_json::from_value::<MachinePool>(pool_rec.payload)
                    && let Some(res_id) = target.provider_resource_id.as_deref()
                {
                    let creds = if let Some(sec_id) = pool.provider_auth_secret_id {
                        let dec = self
                            .secret_skill_memory
                            .decrypt_secret_internal(agent.org_id, sec_id)
                            .await?;
                        Some(serde_json::to_value(&dec).unwrap_or(serde_json::Value::Null))
                    } else {
                        None
                    };
                    self.deps
                        .machine_provider
                        .delete(pool.provider, &pool.provider_config, creds.as_ref(), res_id)
                        .await?;
                }
                self.deps
                    .resources
                    .soft_delete(crate::platform_service::KIND_MACHINE, &mid.encode())
                    .await?;
                // H2: Revoke all daemon tokens belonging to the deleted machine immediately!
                for dt in self
                    .deps
                    .resources
                    .list(
                        crate::auth_org_service::KIND_DAEMON_TOKEN,
                        None,
                        None,
                        Some(&mid.encode()),
                        false,
                    )
                    .await?
                {
                    let _ = self
                        .deps
                        .resources
                        .soft_delete(crate::auth_org_service::KIND_DAEMON_TOKEN, &dt.id)
                        .await;
                }
                let _ = self
                    .audit
                    .record(
                        Some(agent.org_id),
                        Some(agent.project_id),
                        None,
                        AuditCategory::MachineDaemon,
                        "machine.deleted_by_agent",
                        Some(mid.encode()),
                        AuditOutcome::Succeeded,
                        Some("agent_runtime"),
                        serde_json::json!({"agent_id": agent.id.encode()}),
                    )
                    .await;
                let val = serde_json::json!({"machine_id": mid.encode(), "deleted": true});
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "storage_upload" => {
                let path = tc
                    .input
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("storage_upload requires 'path'"))?;
                let source = tc
                    .input
                    .get("source")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("storage_upload requires 'source'"))?;
                if !path.starts_with("/memory/") && !path.starts_with("/artifacts/") {
                    return Err(DomainError::validation(
                        "storage_upload path must start with /memory/ or /artifacts/",
                    ));
                }
                let machines = self.resolve_agent_granted_machines(agent, compiled).await?;
                let target = if let Some(mid_s) = tc
                    .input
                    .get("machine_id")
                    .and_then(serde_json::Value::as_str)
                {
                    let mid = PublicId::parse(IdKind::Machine, mid_s)?;
                    machines.into_iter().find(|m| m.id == mid).ok_or_else(|| {
                        DomainError::forbidden("machine not found or not granted to agent")
                    })?
                } else {
                    machines.into_iter().next().ok_or_else(|| {
                        DomainError::not_found("no machine attached to agent for storage_upload")
                    })?
                };
                if target.status != MachineStatus::Online {
                    return Err(DomainError::conflict(format!(
                        "machine '{}' is not online (status: {:?})",
                        target.id.encode(),
                        target.status
                    )));
                }
                if let Some(dispatch) = self.get_daemon_dispatch().await
                    && dispatch.is_machine_connected(target.id).await
                {
                    let proc_id = PublicId::new(IdKind::Process);
                    let action_id = PublicId::new(IdKind::ProcessAction);
                    dispatch
                        .dispatch_message(
                            target.id,
                            DaemonWsMessage::ActionOffer {
                                process_id: proc_id,
                                process_action_id: action_id,
                                action_kind: "storage_upload".to_owned(),
                                seq: 1,
                                payload: serde_json::json!({
                                    "path": path,
                                    "source": source,
                                    "force": tc.input.get("force").and_then(serde_json::Value::as_bool).unwrap_or(false),
                                }),
                            },
                        )
                        .await?;
                    let val = serde_json::json!({
                        "machine_id": target.id.encode(),
                        "action_id": action_id.encode(),
                        "path": path,
                        "source": source,
                        "dispatched": true,
                    });
                    return Ok((val.to_string(), Some(val), TaintLevel::Trusted));
                }
                Err(DomainError::new(
                    ErrorCode::ServiceUnavailable,
                    format!(
                        "machine '{}' has no active daemon file-transfer stream connected",
                        target.id.encode()
                    ),
                ))
            }
            "storage_download" => {
                let path = tc
                    .input
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::validation("storage_download requires 'path'"))?;
                let destination = tc
                    .input
                    .get("destination")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        DomainError::validation("storage_download requires 'destination'")
                    })?;
                if !path.starts_with("/memory/") && !path.starts_with("/artifacts/") {
                    return Err(DomainError::validation(
                        "storage_download path must start with /memory/ or /artifacts/",
                    ));
                }
                let machines = self.resolve_agent_granted_machines(agent, compiled).await?;
                let target = if let Some(mid_s) = tc
                    .input
                    .get("machine_id")
                    .and_then(serde_json::Value::as_str)
                {
                    let mid = PublicId::parse(IdKind::Machine, mid_s)?;
                    machines.into_iter().find(|m| m.id == mid).ok_or_else(|| {
                        DomainError::forbidden("machine not found or not granted to agent")
                    })?
                } else {
                    machines.into_iter().next().ok_or_else(|| {
                        DomainError::not_found("no machine attached to agent for storage_download")
                    })?
                };
                if target.status != MachineStatus::Online {
                    return Err(DomainError::conflict(format!(
                        "machine '{}' is not online (status: {:?})",
                        target.id.encode(),
                        target.status
                    )));
                }
                if let Some(dispatch) = self.get_daemon_dispatch().await
                    && dispatch.is_machine_connected(target.id).await
                {
                    let proc_id = PublicId::new(IdKind::Process);
                    let action_id = PublicId::new(IdKind::ProcessAction);
                    dispatch
                        .dispatch_message(
                            target.id,
                            DaemonWsMessage::ActionOffer {
                                process_id: proc_id,
                                process_action_id: action_id,
                                action_kind: "storage_download".to_owned(),
                                seq: 1,
                                payload: serde_json::json!({
                                    "path": path,
                                    "destination": destination,
                                }),
                            },
                        )
                        .await?;
                    let val = serde_json::json!({
                        "machine_id": target.id.encode(),
                        "action_id": action_id.encode(),
                        "path": path,
                        "destination": destination,
                        "dispatched": true,
                    });
                    return Ok((val.to_string(), Some(val), TaintLevel::Trusted));
                }
                Err(DomainError::new(
                    ErrorCode::ServiceUnavailable,
                    format!(
                        "machine '{}' has no active daemon file-transfer stream connected",
                        target.id.encode()
                    ),
                ))
            }
            "list_github_repositories" => {
                let offset = tc
                    .input
                    .get("offset")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                let limit = tc
                    .input
                    .get("limit")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(50)
                    .clamp(1, 100) as usize;
                let ints = self
                    .deps
                    .resources
                    .list(
                        crate::platform_service::KIND_INTEGRATION,
                        Some(&agent.org_id.encode()),
                        Some(&agent.project_id.encode()),
                        None,
                        false,
                    )
                    .await?;
                let wanted_name = compiled
                    .definition
                    .git_credentials
                    .as_ref()
                    .map(|g| g.integration.as_str());
                let gh = ints
                    .into_iter()
                    .filter_map(|r| serde_json::from_value::<Integration>(r.payload).ok())
                    .find(|i| {
                        i.kind == IntegrationKind::GithubPr
                            && i.enabled
                            && i.connected
                            && wanted_name.is_none_or(|n| i.name == n)
                    })
                    .ok_or_else(|| {
                        DomainError::not_found("no connected GitHub integration granted to agent")
                    })?;
                let allowed_repo_ids: Option<BTreeSet<i64>> = compiled
                    .definition
                    .git_credentials
                    .as_ref()
                    .filter(|g| !g.repository_ids.is_empty())
                    .map(|g| g.repository_ids.iter().copied().collect());
                let repos: Vec<serde_json::Value> = gh
                    .settings
                    .get("repositories")
                    .and_then(serde_json::Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|r| {
                        allowed_repo_ids.as_ref().is_none_or(|set| {
                            r.get("id")
                                .and_then(serde_json::Value::as_i64)
                                .is_some_and(|id| set.contains(&id))
                        })
                    })
                    .collect();
                let total = repos.len();
                let page: Vec<serde_json::Value> =
                    repos.into_iter().skip(offset).take(limit).collect();
                let val = serde_json::json!({
                    "integration": gh.name,
                    "repositories": page,
                    "total": total,
                    "offset": offset,
                    "limit": limit,
                });
                Ok((val.to_string(), Some(val), TaintLevel::Untrusted))
            }
            "list_interaction_handlers" => {
                let offset = tc
                    .input
                    .get("offset")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                let limit = tc
                    .input
                    .get("limit")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(50)
                    .clamp(1, 100) as usize;
                let mut handlers = Vec::new();
                if let Some(cfg_handlers) = &compiled.definition.interaction_handlers {
                    for (name, cfg) in cfg_handlers {
                        handlers.push(serde_json::json!({
                            "name": name,
                            "source": "agent_config",
                            "config": cfg,
                        }));
                    }
                }
                let ints = self
                    .deps
                    .resources
                    .list(
                        crate::platform_service::KIND_INTEGRATION,
                        Some(&agent.org_id.encode()),
                        Some(&agent.project_id.encode()),
                        None,
                        false,
                    )
                    .await?;
                for r in ints {
                    if let Ok(i) = serde_json::from_value::<Integration>(r.payload)
                        && i.enabled
                        && i.connected
                        && i.kind.supports_interaction_handler()
                    {
                        handlers.push(serde_json::json!({
                            "name": i.name,
                            "source": "integration",
                            "provider": i.kind.provider_name(),
                            "integration_id": i.id.encode(),
                        }));
                    }
                }
                let active = self
                    .deps
                    .resources
                    .get(KIND_AGENT_HANDLER_STATE, &agent.id.encode())
                    .await?
                    .map(|r| r.payload);
                let total = handlers.len();
                let page: Vec<serde_json::Value> =
                    handlers.into_iter().skip(offset).take(limit).collect();
                let val = serde_json::json!({
                    "handlers": page,
                    "active_handler": active,
                    "total": total,
                });
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            "set_interaction_handler" => {
                let handler_name = tc
                    .input
                    .get("handler")
                    .and_then(|v| if v.is_null() { None } else { v.as_str() });
                let args = tc
                    .input
                    .get("args")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({}));
                let auto_select = tc
                    .input
                    .get("auto_select")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                if let Some(name) = handler_name {
                    let in_config = compiled
                        .definition
                        .interaction_handlers
                        .as_ref()
                        .is_some_and(|m| m.contains_key(name));
                    let in_integrations = if !in_config {
                        let ints = self
                            .deps
                            .resources
                            .list(
                                crate::platform_service::KIND_INTEGRATION,
                                Some(&agent.org_id.encode()),
                                Some(&agent.project_id.encode()),
                                None,
                                false,
                            )
                            .await?;
                        ints.into_iter()
                            .filter_map(|r| serde_json::from_value::<Integration>(r.payload).ok())
                            .any(|i| {
                                i.name == name
                                    && i.enabled
                                    && i.connected
                                    && i.kind.supports_interaction_handler()
                            })
                    } else {
                        false
                    };
                    if !in_config && !in_integrations {
                        return Err(DomainError::not_found(format!(
                            "interaction handler '{name}' is not configured or connected"
                        )));
                    }
                }
                let now = self.deps.clock.now();
                let state_payload = serde_json::json!({
                    "handler": handler_name,
                    "args": args,
                    "auto_select": auto_select,
                    "updated_at": now.to_rfc3339(),
                });
                self.deps
                    .resources
                    .upsert(StoredResource {
                        id: agent.id.encode(),
                        org_id: Some(agent.org_id.encode()),
                        project_id: Some(agent.project_id.encode()),
                        parent_id: Some(agent.id.encode()),
                        kind: KIND_AGENT_HANDLER_STATE.to_owned(),
                        name: handler_name.map(str::to_owned),
                        state: Some("active".to_owned()),
                        payload: state_payload.clone(),
                        created_at: now,
                        updated_at: now,
                        deleted_at: None,
                    })
                    .await?;
                Ok((
                    state_payload.to_string(),
                    Some(state_payload),
                    TaintLevel::Trusted,
                ))
            }
            _ => Err(DomainError::validation(format!(
                "tool '{}' is not supported",
                tc.name
            ))),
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
            // C4: Populate allowed_tools for configured MCP servers & explicit enabled tools
            for (srv_key, srv) in mcp {
                if srv.default_enabled != Some(false) {
                    allowed_tools.insert(format!("mcp__{srv_key}__*"));
                }
                for (tool_name, ov) in &srv.tools {
                    if ov.enabled == Some(true)
                        || (ov.enabled.is_none() && srv.default_enabled != Some(false))
                    {
                        allowed_tools.insert(format!("mcp__{srv_key}__{tool_name}"));
                    }
                }
            }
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
        let exec_only_secret_redactions = self
            .collect_exec_only_secret_redactions(agent, compiled)
            .await;
        let allowed_machines: BTreeSet<PublicId> = self
            .resolve_agent_granted_machines(agent, compiled)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|m| m.id)
            .collect();
        SandboxContract {
            contract_id: self.deps.ids.next_uuid(),
            org_id: agent.org_id,
            project_id: agent.project_id,
            agent_id: agent.id,
            config_id: agent.current_config_id,
            allowed_tools,
            allowed_capabilities,
            allowed_machines,
            allowed_memory_stores_read: read_stores,
            allowed_memory_stores_write: write_stores,
            max_result_bytes: MAX_TOOL_RESULT_INLINE_BYTES,
            grant_ttl_seconds: 120,
            require_human_approval_on_tainted_escalation: true,
            exec_only_secret_redactions,
        }
    }

    async fn collect_exec_only_secret_redactions(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
    ) -> Vec<String> {
        let mut exec_only_secret_redactions = Vec::new();
        if let Some(machines) = &compiled.definition.machine_sources {
            for ms in machines {
                for sec_name in ms.secret_env_overlay.values().flatten() {
                    // C2: ONLY project-owned or project-granted org secrets (never cross-project or user secrets!)
                    if let Ok(Some(meta)) = self
                        .secret_skill_memory
                        .find_project_accessible_secret_by_name(
                            agent.org_id,
                            agent.project_id,
                            sec_name,
                        )
                        .await
                        && let Ok(decrypted) = self
                            .secret_skill_memory
                            .decrypt_project_accessible_secret(
                                agent.org_id,
                                agent.project_id,
                                meta.id,
                            )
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
        exec_only_secret_redactions
    }

    pub async fn resolve_model_endpoint(
        &self,
        org_id: PublicId,
        provider_config_name: &str,
    ) -> DomainResult<(
        ModelApiFormat,
        ModelApiVariant,
        String,
        Option<(String, String)>,
    )> {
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
            let auth_kind = rec
                .payload
                .get("auth_kind")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("bearer_token");
            // M6: Never attach an auth header when auth_kind == "none".
            if auth_kind != "none"
                && let Some(sec_id_str) = rec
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
        if let Some(arr) = tc
            .input
            .get("questions")
            .and_then(serde_json::Value::as_array)
        {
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

    pub(crate) async fn emit_durable_event(&self, ev: &AgentEvent) -> DomainResult<()> {
        self.deps.events.append_event(ev).await?;
        // HTTP H1: Publish to root_agent_id (so root SSE streams see subagent events)
        // AND to ev.agent_id when distinct (so direct subagent SSE streams see them too).
        let _ = self
            .deps
            .event_bus
            .publish_agent_stream(ev.root_agent_id, SseStreamEvent::AgentEvent(ev.clone()))
            .await;
        if ev.agent_id != ev.root_agent_id {
            let _ = self
                .deps
                .event_bus
                .publish_agent_stream(ev.agent_id, SseStreamEvent::AgentEvent(ev.clone()))
                .await;
        }
        self.dispatch_event_webhooks(ev.clone());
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
            .publish_agent_stream(
                agent.root_agent_id,
                SseStreamEvent::ToolCallUpdate(update.clone()),
            )
            .await;
        if agent.id != agent.root_agent_id {
            let _ = self
                .deps
                .event_bus
                .publish_agent_stream(agent.id, SseStreamEvent::ToolCallUpdate(update.clone()))
                .await;
        }
        // M5: Deliver matching WebhookEventType::ToolCallUpdate webhooks
        self.dispatch_tool_call_update_webhooks(update);
    }

    pub async fn wait_for_tree_idle(
        &self,
        root_agent_id: PublicId,
        org_id: PublicId,
        project_id: PublicId,
        timeout: Duration,
    ) -> DomainResult<Vec<AgentRecord>> {
        let deadline = Instant::now() + timeout;
        loop {
            let tree_agents: Vec<AgentRecord> = self
                .list_project_agents_internal(org_id, project_id)
                .await?
                .into_iter()
                .filter(|a| a.root_agent_id == root_agent_id)
                .collect();

            let mut all_settled = true;
            for agent in &tree_agents {
                if !self.is_agent_settled(agent).await? {
                    all_settled = false;
                    break;
                }
            }

            if all_settled || Instant::now() >= deadline {
                return Ok(tree_agents);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// H5: Fixed-point settlement across an entire multi-root swarm (or set of root agent trees).
    /// Treats `Archived` and `WaitingOnInteraction` as settled so human-paused agents never spin-hang.
    /// If `timeout` expires before all agents settle, cancels all still-running agents and returns
    /// `ServiceUnavailable` instead of silently returning incomplete results.
    pub async fn wait_for_agents_settled(
        &self,
        root_ids: &[PublicId],
        swarm_run_id: Option<Uuid>,
        org_id: PublicId,
        project_id: PublicId,
        timeout: Duration,
    ) -> DomainResult<Vec<AgentRecord>> {
        let root_set: BTreeSet<PublicId> = root_ids.iter().copied().collect();
        let deadline = Instant::now() + timeout;
        loop {
            let swarm_agents: Vec<AgentRecord> = self
                .list_project_agents_internal(org_id, project_id)
                .await?
                .into_iter()
                .filter(|a| {
                    if let Some(sid) = swarm_run_id {
                        a.swarm_run_id == Some(sid) || root_set.contains(&a.root_agent_id)
                    } else {
                        root_set.contains(&a.root_agent_id)
                    }
                })
                .collect();

            let mut all_settled = true;
            for agent in &swarm_agents {
                if !self.is_agent_settled(agent).await? {
                    all_settled = false;
                    break;
                }
            }

            if all_settled {
                return Ok(swarm_agents);
            }

            if Instant::now() >= deadline {
                self.cancel_swarm_agents(root_ids, swarm_run_id, org_id, project_id)
                    .await;
                return Err(DomainError::new(
                    ErrorCode::ServiceUnavailable,
                    "swarm execution timed out waiting for agents to settle",
                ));
            }

            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Cancels all active running agents & descendants belonging to a swarm run (used on timeout).
    pub async fn cancel_swarm_agents(
        &self,
        root_ids: &[PublicId],
        swarm_run_id: Option<Uuid>,
        org_id: PublicId,
        project_id: PublicId,
    ) {
        let root_set: BTreeSet<PublicId> = root_ids.iter().copied().collect();
        let Ok(all_agents) = self.list_project_agents_internal(org_id, project_id).await else {
            return;
        };
        for mut agent in all_agents {
            let belongs = if let Some(sid) = swarm_run_id {
                agent.swarm_run_id == Some(sid) || root_set.contains(&agent.root_agent_id)
            } else {
                root_set.contains(&agent.root_agent_id)
            };
            if !belongs || agent.state != AgentState::Active {
                continue;
            }
            let has_in_flight = self.trigger_cancel_signal(agent.id).await;
            let _ = self
                .cancel_pending_inputs_internal(org_id, project_id, agent.id)
                .await;
            let _ = self
                .deps
                .event_bus
                .publish_control(WorkerControlSignal::CancelAgent {
                    agent_id: agent.id,
                    runtime_lock_id: None,
                })
                .await;
            if !has_in_flight {
                let _ = self.save_agent_idle_if_active(&mut agent).await;
            }
        }
    }

    /// M2: Worker-side handler for `WorkerControlSignal::CancelAgent` events arriving via EventBus.
    pub async fn handle_cancel_signal(&self, agent_id: PublicId) {
        let _ = self.trigger_cancel_signal(agent_id).await;
    }

    /// Round 2 H3 / M1 / M2: Shared cascading archive implementation (MUST be called while holding `spawn_lock`).
    /// Atomically persists `Archived` on `root_target` and every descendant FIRST, then cancels in-flight turns,
    /// pending `"received"` inputs, and open interactions, propagating all storage errors.
    async fn archive_subtree_locked(
        &self,
        mut root_target: AgentRecord,
        now: DateTime<Utc>,
    ) -> DomainResult<(AgentRecord, Vec<PublicId>)> {
        let fresh_project_agents = self
            .list_project_agents_internal(root_target.org_id, root_target.project_id)
            .await?;
        let lineage: Vec<(PublicId, Option<PublicId>)> = fresh_project_agents
            .iter()
            .map(|a| (a.id, a.parent_agent_id))
            .collect();
        let descendant_ids = collect_descendant_ids(root_target.id, &lineage);

        // Persist Archived state on root + every descendant BEFORE signalling in-flight cancellation
        // so woken turns always observe Archived under spawn_lock.
        if root_target.state != AgentState::Archived {
            root_target.state = AgentState::Archived;
            root_target.activity_state = AgentActivityState::Archived;
            root_target.archived_at = Some(now);
            root_target.updated_at = now;
            self.save_agent(&root_target).await?;
        }

        let mut archived_descendants = Vec::with_capacity(descendant_ids.len());
        let mut cascaded_ids = Vec::with_capacity(descendant_ids.len());
        for desc_id in descendant_ids {
            let mut desc = self.get_agent_internal(desc_id).await?;
            if desc.state != AgentState::Archived {
                desc.state = AgentState::Archived;
                desc.activity_state = AgentActivityState::Archived;
                desc.archived_at = Some(now);
                desc.updated_at = now;
                self.save_agent(&desc).await?;
            }
            cascaded_ids.push(desc.id);
            archived_descendants.push(desc);
        }

        // Trigger in-flight cancel, cancel pending inputs, cancel open interactions, and notify EventBus.
        let _ = self.trigger_cancel_signal(root_target.id).await;
        let _ = self
            .deps
            .events
            .request_cancel_runtime_lock(root_target.id)
            .await;
        self.cancel_pending_inputs_internal(
            root_target.org_id,
            root_target.project_id,
            root_target.id,
        )
        .await?;
        self.cancel_open_interactions_internal(
            root_target.org_id,
            root_target.project_id,
            root_target.id,
            now,
        )
        .await?;
        let _ = self
            .deps
            .event_bus
            .publish_control(WorkerControlSignal::CancelAgent {
                agent_id: root_target.id,
                runtime_lock_id: None,
            })
            .await;

        for desc in archived_descendants {
            let _ = self.trigger_cancel_signal(desc.id).await;
            let _ = self.deps.events.request_cancel_runtime_lock(desc.id).await;
            self.cancel_pending_inputs_internal(desc.org_id, desc.project_id, desc.id)
                .await?;
            self.cancel_open_interactions_internal(desc.org_id, desc.project_id, desc.id, now)
                .await?;
            let _ = self
                .deps
                .event_bus
                .publish_control(WorkerControlSignal::CancelAgent {
                    agent_id: desc.id,
                    runtime_lock_id: None,
                })
                .await;
        }

        Ok((root_target, cascaded_ids))
    }

    async fn cancel_open_interactions_internal(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        now: DateTime<Utc>,
    ) -> DomainResult<usize> {
        let rows = self
            .deps
            .resources
            .list(
                KIND_INTERACTION,
                Some(&org_id.encode()),
                Some(&project_id.encode()),
                Some(&agent_id.encode()),
                false,
            )
            .await?;
        let mut canceled = 0usize;
        for mut rec in rows {
            if matches!(rec.state.as_deref(), Some("open") | Some("pending")) {
                rec.state = Some("canceled".to_owned());
                if let Some(obj) = rec.payload.as_object_mut() {
                    obj.insert("state".to_owned(), serde_json::json!("canceled"));
                }
                rec.updated_at = now;
                self.deps.resources.upsert(rec).await?;
                canceled += 1;
            }
        }
        Ok(canceled)
    }

    async fn is_agent_settled(&self, agent: &AgentRecord) -> DomainResult<bool> {
        if agent.state != AgentState::Active {
            return Ok(true);
        }
        if matches!(
            agent.activity_state,
            AgentActivityState::Archived | AgentActivityState::WaitingOnInteraction
        ) {
            return Ok(true);
        }
        if agent.activity_state != AgentActivityState::Idle {
            return Ok(false);
        }
        Ok(!self
            .has_pending_received_inputs(agent.org_id, agent.project_id, agent.id)
            .await?)
    }

    pub async fn list_project_agents_internal(
        &self,
        org_id: PublicId,
        project_id: PublicId,
    ) -> DomainResult<Vec<AgentRecord>> {
        let rows = self
            .deps
            .resources
            .list(
                KIND_AGENT,
                Some(&org_id.encode()),
                Some(&project_id.encode()),
                None,
                false,
            )
            .await?;
        Ok(rows
            .into_iter()
            .filter_map(|r| serde_json::from_value::<AgentRecord>(r.payload).ok())
            .collect())
    }

    async fn list_all_agent_events(&self, agent_id: PublicId) -> DomainResult<Vec<AgentEvent>> {
        const PAGE_SIZE: usize = 500;
        let mut all = Vec::new();
        let mut after_seq = 0i64;
        loop {
            let page = self
                .deps
                .events
                .list_events(agent_id, after_seq, PAGE_SIZE)
                .await?;
            if page.is_empty() {
                break;
            }
            let Some(last) = page.last() else {
                break;
            };
            if last.sequence <= after_seq {
                break;
            }
            after_seq = last.sequence;
            let len = page.len();
            all.extend(page);
            if len < PAGE_SIZE {
                break;
            }
        }
        Ok(all)
    }

    pub async fn get_agent_latest_response(
        &self,
        agent_id: PublicId,
    ) -> DomainResult<Option<String>> {
        let events = self.list_all_agent_events(agent_id).await?;
        let messages = extract_assistant_messages(&events);
        Ok(messages.into_iter().last())
    }

    /// Loads a target agent while preventing cross-tenant & nonexistent existence oracles (H7):
    /// missing IDs, cross-org/cross-project IDs, and unauthorized same-project IDs all produce
    /// the exact same canonical `Forbidden` error for the requested `InterAgentAction`.
    async fn load_target_agent_same_tenant(
        &self,
        caller_org_id: PublicId,
        caller_project_id: PublicId,
        target_id: PublicId,
        action: InterAgentAction,
    ) -> DomainResult<AgentRecord> {
        let unauthorized_err = || {
            let msg = match action {
                InterAgentAction::Stop => "caller is not authorized to stop target agent",
                InterAgentAction::SendMessage => "caller is not authorized to message target agent",
                InterAgentAction::Read | InterAgentAction::List => {
                    "caller is not authorized to access target agent"
                }
            };
            DomainError::forbidden(msg)
        };
        let target = match self.get_agent_internal(target_id).await {
            Ok(a) => a,
            Err(e) if e.code == ErrorCode::NotFound => return Err(unauthorized_err()),
            Err(e) => return Err(e),
        };
        if target.org_id != caller_org_id || target.project_id != caller_project_id {
            return Err(unauthorized_err());
        }
        Ok(target)
    }

    /// L4: Stores `Weak<Mutex<()>>` and prunes dead entries on insert so lock maps never leak memory.
    async fn get_spawn_lock(&self, project_id: PublicId) -> Arc<Mutex<()>> {
        let mut guard = self.spawn_locks.lock().await;
        if let Some(arc) = guard.get(&project_id).and_then(Weak::upgrade) {
            return arc;
        }
        guard.retain(|_, w| w.strong_count() > 0);
        let arc = Arc::new(Mutex::new(()));
        guard.insert(project_id, Arc::downgrade(&arc));
        arc
    }

    /// L4: Stores `Weak<Mutex<()>>` and prunes dead entries on insert so lock maps never leak memory.
    async fn get_input_lock(&self, agent_id: PublicId) -> Arc<Mutex<()>> {
        let mut guard = self.input_locks.lock().await;
        if let Some(arc) = guard.get(&agent_id).and_then(Weak::upgrade) {
            return arc;
        }
        guard.retain(|_, w| w.strong_count() > 0);
        let arc = Arc::new(Mutex::new(()));
        guard.insert(agent_id, Arc::downgrade(&arc));
        arc
    }

    async fn register_cancel_signal(
        &self,
        agent_id: PublicId,
    ) -> (watch::Sender<bool>, watch::Receiver<bool>) {
        let (tx, rx) = watch::channel(false);
        let mut guard = self.cancel_signals.lock().await;
        guard.insert(agent_id, tx.clone());
        (tx, rx)
    }

    /// Triggers the in-flight cancel channel for `agent_id` if one is currently registered.
    /// Returns `true` if an in-flight turn was actively registered.
    async fn trigger_cancel_signal(&self, agent_id: PublicId) -> bool {
        let guard = self.cancel_signals.lock().await;
        if let Some(tx) = guard.get(&agent_id) {
            let _ = tx.send(true);
            true
        } else {
            false
        }
    }

    async fn unregister_cancel_signal(&self, agent_id: PublicId, tx: &watch::Sender<bool>) {
        let mut guard = self.cancel_signals.lock().await;
        if guard
            .get(&agent_id)
            .is_some_and(|existing| existing.same_channel(tx))
        {
            guard.remove(&agent_id);
        }
    }

    async fn is_turn_cancelled_or_archived(
        &self,
        agent_id: PublicId,
        cancel_rx: &watch::Receiver<bool>,
    ) -> DomainResult<bool> {
        if *cancel_rx.borrow() {
            return Ok(true);
        }
        let latest = self.get_agent_internal(agent_id).await?;
        Ok(latest.state == AgentState::Archived)
    }

    /// Round 2 C1 / L2: Atomically merges ONLY runtime fields (`activity_state`, `turn_counter`,
    /// `taint_level`, `updated_at`) onto `latest` under `spawn_lock`, preserving both `Archived`
    /// irreversibility and concurrent `update_agent_config_live` changes to `current_config_id`!
    async fn save_agent_preserving_archived(&self, agent: &mut AgentRecord) -> DomainResult<bool> {
        let spawn_lock = self.get_spawn_lock(agent.project_id).await;
        let _guard = spawn_lock.lock().await;
        let mut latest = self.get_agent_internal(agent.id).await?;
        if latest.state == AgentState::Archived {
            *agent = latest;
            return Ok(false);
        }
        latest.activity_state = agent.activity_state;
        latest.turn_counter = latest.turn_counter.max(agent.turn_counter);
        latest.taint_level = latest.taint_level.join(agent.taint_level);
        latest.updated_at = agent.updated_at;
        self.save_agent(&latest).await?;
        *agent = latest;
        Ok(true)
    }

    async fn save_agent_idle_if_active(&self, agent: &mut AgentRecord) -> DomainResult<()> {
        agent.activity_state = AgentActivityState::Idle;
        agent.updated_at = self.deps.clock.now();
        let _ = self.save_agent_preserving_archived(agent).await?;
        Ok(())
    }

    async fn next_received_input_fifo(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
    ) -> DomainResult<Option<AgentInputRecord>> {
        let rows = self
            .deps
            .resources
            .list(
                KIND_AGENT_INPUT,
                Some(&org_id.encode()),
                Some(&project_id.encode()),
                Some(&agent_id.encode()),
                false,
            )
            .await?;
        let mut received: Vec<AgentInputRecord> = rows
            .into_iter()
            .filter(|r| r.state.as_deref() == Some("received"))
            .filter_map(|r| serde_json::from_value::<AgentInputRecord>(r.payload).ok())
            .collect();
        // HTTP M1: Steering inputs preempt queued inputs; tie-break by explicit backlog_order then created_at.
        received.sort_by_key(|i| {
            (
                i.delivery_mode != AgentInputDeliveryMode::Steering,
                i.backlog_order,
                i.created_at,
            )
        });
        Ok(received.into_iter().next())
    }

    async fn has_pending_received_inputs(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
    ) -> DomainResult<bool> {
        let rows = self
            .deps
            .resources
            .list(
                KIND_AGENT_INPUT,
                Some(&org_id.encode()),
                Some(&project_id.encode()),
                Some(&agent_id.encode()),
                false,
            )
            .await?;
        Ok(rows.iter().any(|r| r.state.as_deref() == Some("received")))
    }

    async fn cancel_pending_inputs_internal(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
    ) -> DomainResult<usize> {
        let input_lock = self.get_input_lock(agent_id).await;
        let _guard = input_lock.lock().await;
        let rows = self
            .deps
            .resources
            .list(
                KIND_AGENT_INPUT,
                Some(&org_id.encode()),
                Some(&project_id.encode()),
                Some(&agent_id.encode()),
                false,
            )
            .await?;
        let now = self.deps.clock.now();
        let mut canceled = 0usize;
        for mut rec in rows {
            if rec.state.as_deref() == Some("received") {
                rec.state = Some("canceled".to_owned());
                if let Some(obj) = rec.payload.as_object_mut() {
                    obj.insert("state".to_owned(), serde_json::json!("canceled"));
                }
                rec.updated_at = now;
                self.deps.resources.upsert(rec).await?;
                canceled += 1;
            }
        }
        Ok(canceled)
    }

    /// Triggers execution for a newly-enqueued inter-agent input.
    /// If the target agent already holds the runtime lock, its active turn's FIFO drain loop will
    /// automatically consume the queued input before releasing the lock. To close the narrow race
    /// where the lock was released between our enqueue and our lock attempt, we re-check briefly once.
    pub(crate) async fn dispatch_queued_input_safely(
        &self,
        agent_id: PublicId,
        inp: AgentInputRecord,
    ) {
        match self.run_agent_turn(agent_id, inp.clone()).await {
            Ok(_) => {}
            Err(err) if err.code == ErrorCode::Conflict => {
                // Target is running a turn whose drain loop will pick up `inp` before unlocking.
                // Re-check briefly in case the lock released right before our enqueue completed.
                tokio::time::sleep(Duration::from_millis(50)).await;
                let still_received = self
                    .deps
                    .resources
                    .get(KIND_AGENT_INPUT, &inp.id.encode())
                    .await
                    .ok()
                    .flatten()
                    .is_some_and(|r| r.state.as_deref() == Some("received"));
                if still_received
                    && let Ok(a) = self.get_agent_internal(agent_id).await
                    && a.state == AgentState::Active
                    && a.activity_state == AgentActivityState::Idle
                    && let Err(e) = self.run_agent_turn(agent_id, inp).await
                    && e.code != ErrorCode::Conflict
                {
                    tracing::error!(agent_id = %agent_id, error = %e, "follow-up queued inter-agent turn failed");
                }
            }
            Err(err) => {
                tracing::error!(agent_id = %agent_id, error = %err, "queued inter-agent turn failed");
            }
        }
    }

    async fn record_usage(
        &self,
        agent: &AgentRecord,
        provider_config_name: &str,
        model_name: &str,
        usage: &ModelUsage,
    ) -> DomainResult<()> {
        let now = self.deps.clock.now();
        let rec_id = self.deps.ids.next_uuid().to_string();
        let norm = usage.clone().normalize();
        let pricing = self
            .resolve_model_pricing(agent.org_id, provider_config_name, model_name)
            .await?;
        let effective_usd = pricing.as_ref().map(|p| p.calculate_usd(&norm));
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
                    "provider_config": provider_config_name,
                    "model_name": model_name,
                    "input_tokens_total": norm.input_tokens_total,
                    "uncached_input_tokens": norm.uncached_input_tokens,
                    "output_tokens_total": norm.output_tokens_total,
                    "cache_read_input_tokens": norm.cache_read_input_tokens,
                    "cache_write_input_tokens": norm.cache_write_input_tokens,
                    "effective_usd": effective_usd.map(|d| d.to_string()),
                    "timestamp": now.to_rfc3339(),
                }),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await
    }

    async fn resolve_model_pricing(
        &self,
        org_id: PublicId,
        provider_config_name: &str,
        model_name: &str,
    ) -> DomainResult<Option<ModelPricing>> {
        let oid_s = org_id.encode();
        // H3: Scope pricing lookup strictly to the matching provider config + model name/slug!
        let provider_id_s = self
            .deps
            .resources
            .find_by_name(
                KIND_MODEL_PROVIDER,
                Some(&oid_s),
                None,
                provider_config_name,
            )
            .await?
            .map(|p| p.id);
        let rows = self
            .deps
            .resources
            .list(
                KIND_CONFIGURED_MODEL,
                Some(&oid_s),
                None,
                provider_id_s.as_deref(),
                false,
            )
            .await?;
        for r in rows {
            if let Some(ref pid) = provider_id_s
                && r.parent_id.as_deref() != Some(pid.as_str())
            {
                continue;
            }
            let matches_name = r.name.as_deref() == Some(model_name)
                || r.payload
                    .get("provider_model_slug")
                    .and_then(serde_json::Value::as_str)
                    == Some(model_name)
                || r.payload.get("name").and_then(serde_json::Value::as_str) == Some(model_name);
            if matches_name
                && let Some(pricing_v) = r.payload.get("pricing")
                && !pricing_v.is_null()
                && let Ok(pricing) = serde_json::from_value::<ModelPricing>(pricing_v.clone())
            {
                return Ok(Some(pricing));
            }
        }
        // Built-in local Ollama providers are zero-priced by default
        if provider_config_name.eq_ignore_ascii_case("local-ollama")
            || provider_config_name.eq_ignore_ascii_case("ollama")
        {
            return Ok(Some(ModelPricing {
                input_mtok: Decimal::ZERO,
                output_mtok: Decimal::ZERO,
                cache_read_mtok: None,
                cache_write_mtok: None,
            }));
        }
        Ok(None)
    }

    async fn enforce_applicable_budgets(
        &self,
        agent: &AgentRecord,
        provider_config_name: &str,
        model_name: &str,
    ) -> DomainResult<()> {
        let oid_s = agent.org_id.encode();
        let budget_rows = self
            .deps
            .resources
            .list(
                crate::platform_service::KIND_BUDGET,
                Some(&oid_s),
                None,
                None,
                false,
            )
            .await?;
        let matching_budgets: Vec<Budget> = budget_rows
            .into_iter()
            .filter_map(|r| serde_json::from_value::<Budget>(r.payload).ok())
            .filter(|b| match b.scope {
                BudgetScope::Org => true,
                BudgetScope::Project => b.project_id == Some(agent.project_id),
                BudgetScope::Profile => {
                    b.project_id.is_none_or(|p| p == agent.project_id)
                        && b.agent_profile_id.is_some()
                        && b.agent_profile_id == agent.agent_profile_id
                }
                BudgetScope::Agent => b.agent_id == Some(agent.id),
            })
            .collect();
        if matching_budgets.is_empty() {
            return Ok(());
        }
        let usage_rows = self
            .deps
            .resources
            .list(KIND_USAGE_RECORD, Some(&oid_s), None, None, false)
            .await?;
        let now = self.deps.clock.now();
        let mut applicable: Vec<(Budget, Decimal)> = Vec::with_capacity(matching_budgets.len());
        for budget in matching_budgets {
            let win_start = budget.interval.window_start_utc(now);
            let mut spent = Decimal::ZERO;
            for ur in &usage_rows {
                if let Some(ws) = win_start
                    && ur.created_at < ws
                {
                    continue;
                }
                let in_scope = match budget.scope {
                    BudgetScope::Org => true,
                    BudgetScope::Project => {
                        ur.project_id.as_deref() == budget.project_id.map(|p| p.encode()).as_deref()
                    }
                    BudgetScope::Profile => {
                        ur.payload
                            .get("agent_profile_id")
                            .and_then(serde_json::Value::as_str)
                            == budget.agent_profile_id.map(|p| p.encode()).as_deref()
                    }
                    BudgetScope::Agent => {
                        ur.parent_id.as_deref() == budget.agent_id.map(|a| a.encode()).as_deref()
                    }
                };
                if in_scope
                    && let Some(usd_s) = ur
                        .payload
                        .get("effective_usd")
                        .and_then(serde_json::Value::as_str)
                    && let Ok(usd) = Decimal::from_str(usd_s)
                {
                    spent += usd;
                }
            }
            applicable.push((budget, spent));
        }
        let pricing = self
            .resolve_model_pricing(agent.org_id, provider_config_name, model_name)
            .await?;
        let is_priceable = pricing.is_some();
        let is_zero_priced = pricing.as_ref().is_some_and(ModelPricing::is_zero);
        check_budget_enforcement(&applicable, is_zero_priced, is_priceable)
    }

    async fn maybe_compact_history(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
        turn_id: PublicId,
        turn_seq: i64,
        opening_seq: i64,
    ) -> DomainResult<()> {
        let Some(ctx_win) = compiled.definition.model.context_window_tokens else {
            return Ok(());
        };
        let reserve = u64::from(
            compiled
                .definition
                .model
                .default_max_output_tokens
                .unwrap_or(1024),
        );
        let usable = usable_input_tokens(u64::from(ctx_win), reserve);
        if usable == 0 {
            return Ok(());
        }
        let events = self.list_all_agent_events(agent.id).await?;
        let prior_cp = events
            .iter()
            .filter_map(|e| match &e.payload {
                AgentEventPayload::ContextCheckpoint {
                    summarized_through_event_sequence,
                    summary,
                    ..
                } => Some((
                    e.sequence,
                    *summarized_through_event_sequence,
                    summary.as_str(),
                )),
                _ => None,
            })
            .max_by_key(|(seq, _, _)| *seq);
        let prior_through = prior_cp.map_or(0, |(_, through, _)| through);
        let prior_summary = prior_cp.map(|(_, _, s)| s);

        let mut candidates = Vec::new();
        let mut atomic_groups = Vec::new();
        let mut pending_call_seq: BTreeMap<PublicId, i64> = BTreeMap::new();
        let mut total_tokens = estimate_text_tokens(&compiled.definition.instruction)
            + prior_summary.map_or(0, estimate_text_tokens);

        for ev in &events {
            if ev.sequence <= prior_through {
                continue;
            }
            let est = estimate_event_tokens(ev);
            total_tokens += est;
            if let AgentEventPayload::ModelOutput { content_blocks, .. } = &ev.payload {
                for b in content_blocks {
                    if let ContentBlock::ToolCall { tool_call_id, .. } = b {
                        pending_call_seq.insert(*tool_call_id, ev.sequence);
                    }
                }
            } else if let AgentEventPayload::ToolResult { tool_call_id, .. } = &ev.payload
                && let Some(start_seq) = pending_call_seq.remove(tool_call_id)
            {
                atomic_groups.push(AtomicGroup {
                    start_seq,
                    end_seq: ev.sequence,
                });
            }
            candidates.push(CompactionCandidateEvent {
                sequence: ev.sequence,
                estimated_tokens: est,
                is_safe_boundary: !matches!(ev.event_kind, AgentEventKind::ContextCheckpoint),
            });
        }
        // M4: Protect any unmatched/open tool calls from ever being split across a compaction boundary!
        for (_, start_seq) in pending_call_seq {
            atomic_groups.push(AtomicGroup {
                start_seq,
                end_seq: i64::MAX,
            });
        }
        if total_tokens <= usable {
            return Ok(());
        }
        let retain = recent_tail_target_tokens(usable);
        let Ok(plan) = plan_compaction(
            prior_through,
            opening_seq,
            true,
            &candidates,
            &atomic_groups,
            retain,
        ) else {
            return Ok(());
        };
        let mut summary_parts = Vec::new();
        if let Some(prev) = prior_summary
            && !prev.trim().is_empty()
        {
            summary_parts.push(prev.to_owned());
        }
        for ev in events.iter().filter(|e| {
            e.sequence >= plan.event_sequence_start && e.sequence <= plan.event_sequence_end
        }) {
            if let Some(line) = summarize_event_brief(ev) {
                summary_parts.push(line);
            }
        }
        let summary = summary_parts.join("\n");
        let bounded_summary: String = summary.chars().take(4096).collect();
        let cp_seq = self.deps.events.next_sequence(agent.id).await?;
        let cp_ev = AgentEvent {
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
            sequence: cp_seq,
            event_kind: AgentEventKind::ContextCheckpoint,
            created_at: self.deps.clock.now(),
            payload: AgentEventPayload::ContextCheckpoint {
                context_checkpoint_id: PublicId::new(IdKind::ContextCheckpoint),
                summarized_through_event_sequence: plan.event_sequence_end,
                summary: bounded_summary,
            },
        };
        self.emit_durable_event(&cp_ev).await?;
        Ok(())
    }

    pub async fn discover_mcp_server_tools(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        srv: &McpServerConfig,
    ) -> DomainResult<Vec<RemoteMcpTool>> {
        let auth = self
            .resolve_mcp_auth_header(org_id, project_id, srv)
            .await?;
        self.deps
            .mcp_client
            .discover_tools(&srv.url, auth.as_deref())
            .await
    }

    async fn resolve_mcp_auth_header(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        srv: &McpServerConfig,
    ) -> DomainResult<Option<String>> {
        self.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(&srv.url, "mcp_server")?;
        let Some(auth) = &srv.auth else {
            return Ok(None);
        };
        // C2: Restrict MCP auth secrets strictly to project-owned or project-granted org secrets!
        let sec_id = if let Ok(id) = PublicId::parse(IdKind::Secret, &auth.secret_id) {
            let _ = self
                .secret_skill_memory
                .verify_project_secret_access(org_id, project_id, id)
                .await?;
            id
        } else if let Some(meta) = self
            .secret_skill_memory
            .find_project_accessible_secret_by_name(org_id, project_id, &auth.secret_id)
            .await?
        {
            meta.id
        } else {
            return Err(DomainError::not_found(format!(
                "MCP auth secret '{}' not found or not accessible to project",
                auth.secret_id
            )));
        };
        let decrypted = self
            .secret_skill_memory
            .decrypt_project_accessible_secret(org_id, project_id, sec_id)
            .await?;
        let token = decrypted
            .get("value")
            .or_else(|| decrypted.get("access_token"))
            .or_else(|| decrypted.get("token"))
            .or_else(|| decrypted.values().next())
            .ok_or_else(|| DomainError::internal("MCP auth secret has empty payload"))?;
        match auth.auth_type.as_str() {
            "bearer" | "oauth" => Ok(Some(format!("Bearer {token}"))),
            _ => Ok(Some(token.clone())),
        }
    }

    /// HTTP C1: Persists a PQC-signed `ExecutionGrant` into the durable Zone B queue and waits for
    /// `cobordum exec-worker` to post the PQC-signed `ExecutionResultReceipt` (bounded by 60s & cancel).
    async fn dispatch_and_await_zone_b_receipt(
        &self,
        agent: &AgentRecord,
        contract: &SandboxContract,
        intent: &ExecutionIntent,
        grant: &ExecutionGrant,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> DomainResult<(ExecutionResultReceipt, TaintLevel)> {
        let now = self.deps.clock.now();
        let grant_id_s = grant.grant_id.to_string();
        self.deps
            .resources
            .upsert(StoredResource {
                id: grant_id_s.clone(),
                org_id: Some(agent.org_id.encode()),
                project_id: Some(agent.project_id.encode()),
                parent_id: Some(agent.id.encode()),
                kind: KIND_EXEC_GRANT.to_owned(),
                name: Some(grant.tool_name.clone()),
                state: Some("pending".to_owned()),
                payload: serde_json::json!({
                    "grant": grant,
                    "contract": contract,
                    "intent": intent,
                    "org_id": agent.org_id.encode(),
                    "project_id": agent.project_id.encode(),
                    "agent_id": agent.id.encode(),
                    "turn_id": intent.turn_id.encode(),
                    "tool_call_id": intent.tool_call_id.encode(),
                }),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        let _ = self
            .deps
            .event_bus
            .publish_control(WorkerControlSignal::WakeAgent { agent_id: agent.id })
            .await;

        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(rec) = self
                .deps
                .resources
                .get(KIND_EXEC_RECEIPT, &grant_id_s)
                .await?
            {
                let receipt: ExecutionResultReceipt =
                    if let Some(r_val) = rec.payload.get("receipt") {
                        serde_json::from_value(r_val.clone())
                            .map_err(|e| DomainError::internal(e.to_string()))?
                    } else {
                        serde_json::from_value(rec.payload.clone())
                            .map_err(|e| DomainError::internal(e.to_string()))?
                    };
                let observed_taint: TaintLevel = rec
                    .payload
                    .get("observed_taint")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or(TaintLevel::Trusted);
                return Ok((receipt, observed_taint));
            }
            if Instant::now() >= deadline {
                // App C1: Atomically cancel pending grant so Zone B never executes after timeout!
                let _ = self
                    .deps
                    .resources
                    .transition_state(
                        KIND_EXEC_GRANT,
                        &grant_id_s,
                        "pending",
                        "canceled",
                        self.deps.clock.now(),
                    )
                    .await;
                return Err(DomainError::new(
                    ErrorCode::ServiceUnavailable,
                    "timed out waiting for Zone B execution receipt",
                ));
            }
            let woke_cancel = tokio::select! {
                biased;
                () = wait_for_cancel_signal(cancel_rx) => true,
                () = tokio::time::sleep(Duration::from_millis(50)) => false,
            };
            if woke_cancel {
                // App C1: Atomically cancel pending grant so Zone B never executes after cancel!
                let _ = self
                    .deps
                    .resources
                    .transition_state(
                        KIND_EXEC_GRANT,
                        &grant_id_s,
                        "pending",
                        "canceled",
                        self.deps.clock.now(),
                    )
                    .await;
                return Err(DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "agent turn was canceled while awaiting Zone B receipt",
                ));
            }
        }
    }

    async fn execute_with_grant_internal(
        &self,
        contract: &SandboxContract,
        intent: &ExecutionIntent,
        grant: &ExecutionGrant,
    ) -> DomainResult<(ExecutionResultReceipt, TaintLevel)> {
        // Zone B verifies PQC Ed25519 + ML-DSA-65 signature & bounds BEFORE executing!
        self.contract_broker
            .verify_grant_in_exec_sandbox(contract, intent, grant)?;

        let agent = self.get_agent_internal(intent.agent_id).await?;
        if agent.state != AgentState::Active {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "cannot execute grant on archived agent",
            ));
        }
        // App C1: Always load the exact config_id attested in the contract (NOT mutable current_config_id!)
        let cfg = self.get_agent_config(contract.config_id).await?;

        // App C1: Re-populate exec_only secret redactions locally in Zone B before sealing receipt!
        let mut local_contract = contract.clone();
        local_contract.exec_only_secret_redactions = self
            .collect_exec_only_secret_redactions(&agent, &cfg.compiled)
            .await;

        let tc = ToolCallRecord {
            id: intent.tool_call_id,
            org_id: agent.org_id,
            project_id: agent.project_id,
            agent_id: agent.id,
            turn_id: intent.turn_id,
            provider_call_id: intent.tool_call_id.encode(),
            caller: ToolCallCaller::Model,
            tool_type: if intent.tool_name.starts_with("mcp__") {
                ToolCallType::Mcp
            } else {
                ToolCallType::BuiltIn
            },
            name: intent.tool_name.clone(),
            input: intent.arguments.clone(),
            taint: intent.taint,
            state: ToolCallState::Running,
            outcome: None,
            output_text: None,
            structured_data: None,
            created_at: self.deps.clock.now(),
            completed_at: None,
        };
        let t0 = Instant::now();
        let raw = self
            .dispatch_builtin_or_mcp_tool(&agent, &cfg.compiled, &tc, intent.taint)
            .await;
        let dur = t0.elapsed().as_millis() as u64;
        let (receipt, observed_taint) = match raw {
            Ok((text, structured, obs_taint)) => (
                self.contract_broker.seal_execution_receipt(
                    &local_contract,
                    grant,
                    true,
                    &text,
                    structured,
                    Vec::new(),
                    dur,
                )?,
                obs_taint,
            ),
            Err(err) => (
                self.contract_broker.seal_execution_receipt(
                    &local_contract,
                    grant,
                    false,
                    &err.message,
                    None,
                    Vec::new(),
                    dur,
                )?,
                TaintLevel::Trusted,
            ),
        };
        Ok((receipt, observed_taint))
    }

    /// HTTP C1 & App C1: Atomically claims a pending PQC-signed `ExecutionGrant`, verifies it via
    /// `ExecSandboxPort` logic, seals a Zone B redacted `ExecutionResultReceipt`, and stores it durably.
    pub async fn execute_pending_zone_b_grant(
        &self,
        grant_record_id: &str,
    ) -> DomainResult<ExecutionResultReceipt> {
        let now = self.deps.clock.now();
        // App C1: Atomic CAS claim `pending -> running` eliminates duplicate execution across exec-workers!
        let claimed = self
            .deps
            .resources
            .transition_state(KIND_EXEC_GRANT, grant_record_id, "pending", "running", now)
            .await?;
        if !claimed {
            return Err(DomainError::new(
                ErrorCode::Conflict,
                "execution grant already claimed",
            ));
        }
        let rec = self
            .deps
            .resources
            .get(KIND_EXEC_GRANT, grant_record_id)
            .await?
            .ok_or_else(|| DomainError::not_found("claimed execution grant disappeared"))?;

        let exec_outcome: DomainResult<(
            ExecutionGrant,
            SandboxContract,
            ExecutionResultReceipt,
            TaintLevel,
        )> = async {
            let grant: ExecutionGrant = serde_json::from_value(
                rec.payload
                    .get("grant")
                    .cloned()
                    .ok_or_else(|| DomainError::internal("corrupt grant record"))?,
            )
            .map_err(|e| DomainError::internal(e.to_string()))?;
            let contract: SandboxContract = serde_json::from_value(
                rec.payload
                    .get("contract")
                    .cloned()
                    .ok_or_else(|| DomainError::internal("corrupt grant contract"))?,
            )
            .map_err(|e| DomainError::internal(e.to_string()))?;
            let intent: ExecutionIntent = serde_json::from_value(
                rec.payload
                    .get("intent")
                    .cloned()
                    .ok_or_else(|| DomainError::internal("corrupt grant intent"))?,
            )
            .map_err(|e| DomainError::internal(e.to_string()))?;
            let (receipt, observed_taint) = self
                .execute_with_grant_internal(&contract, &intent, &grant)
                .await?;
            Ok((grant, contract, receipt, observed_taint))
        }
        .await;

        let (grant, contract, receipt, observed_taint) = match exec_outcome {
            Ok(tuple) => tuple,
            Err(err) => {
                let _ = self
                    .deps
                    .resources
                    .transition_state(
                        KIND_EXEC_GRANT,
                        grant_record_id,
                        "running",
                        "rejected",
                        self.deps.clock.now(),
                    )
                    .await;
                return Err(err);
            }
        };

        let done_at = self.deps.clock.now();
        self.deps
            .resources
            .upsert(StoredResource {
                id: grant.grant_id.to_string(),
                org_id: Some(contract.org_id.encode()),
                project_id: Some(contract.project_id.encode()),
                parent_id: Some(contract.agent_id.encode()),
                kind: KIND_EXEC_RECEIPT.to_owned(),
                name: Some(grant.tool_name.clone()),
                state: Some("completed".to_owned()),
                payload: serde_json::json!({
                    "receipt": receipt,
                    "observed_taint": observed_taint,
                }),
                created_at: done_at,
                updated_at: done_at,
                deleted_at: None,
            })
            .await?;
        let _ = self
            .deps
            .resources
            .transition_state(
                KIND_EXEC_GRANT,
                grant_record_id,
                "running",
                "completed",
                done_at,
            )
            .await;
        Ok(receipt)
    }

    async fn load_agent_process(
        &self,
        agent: &AgentRecord,
        process_id: PublicId,
    ) -> DomainResult<ProcessRecord> {
        let rec = self
            .deps
            .resources
            .get(KIND_PROCESS, &process_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("process not found"))?;
        let proc_rec: ProcessRecord = serde_json::from_value(rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if proc_rec.org_id != agent.org_id
            || proc_rec.project_id != agent.project_id
            || proc_rec.agent_id != agent.id
        {
            return Err(DomainError::not_found("process not found for agent"));
        }
        Ok(proc_rec)
    }

    async fn resolve_agent_granted_machines(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
    ) -> DomainResult<Vec<Machine>> {
        let oid_s = agent.org_id.encode();
        let pid_s = agent.project_id.encode();
        let grants = self
            .deps
            .resources
            .list(
                crate::platform_service::KIND_MACHINE_GRANT,
                Some(&oid_s),
                Some(&pid_s),
                None,
                false,
            )
            .await?;
        let granted_ids: BTreeSet<String> = grants
            .into_iter()
            .filter_map(|g| {
                g.parent_id.or_else(|| {
                    g.payload
                        .get("machine_id")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
            })
            .collect();
        let pool_grants = self
            .deps
            .resources
            .list(
                crate::platform_service::KIND_POOL_GRANT,
                Some(&oid_s),
                Some(&pid_s),
                None,
                false,
            )
            .await?;
        let granted_pools: BTreeSet<String> = pool_grants
            .into_iter()
            .filter_map(|g| {
                g.parent_id.or_else(|| {
                    g.payload
                        .get("machine_pool_id")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
            })
            .collect();
        let configured_names: Option<BTreeSet<&str>> = compiled
            .definition
            .machine_sources
            .as_ref()
            .map(|srcs| {
                srcs.iter()
                    .filter_map(|s| s.machine_name.as_deref())
                    .collect()
            })
            .filter(|set: &BTreeSet<&str>| !set.is_empty());

        let all = self
            .deps
            .resources
            .list(
                crate::platform_service::KIND_MACHINE,
                Some(&oid_s),
                None,
                None,
                false,
            )
            .await?;
        let mut out = Vec::new();
        for r in all {
            if let Ok(m) = serde_json::from_value::<Machine>(r.payload) {
                let is_granted = granted_ids.contains(&m.id.encode())
                    || m.machine_pool_id
                        .is_some_and(|pid| granted_pools.contains(&pid.encode()));
                if !is_granted {
                    continue;
                }
                if let Some(ref names) = configured_names
                    && m.kind == MachineKind::Byo
                    && !names.contains(m.name.as_str())
                {
                    continue;
                }
                out.push(m);
            }
        }
        Ok(out)
    }

    async fn resolve_agent_granted_pool(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
        requested_pool_id: Option<&str>,
    ) -> DomainResult<MachinePool> {
        let oid_s = agent.org_id.encode();
        let pid_s = agent.project_id.encode();
        let grants = self
            .deps
            .resources
            .list(
                crate::platform_service::KIND_POOL_GRANT,
                Some(&oid_s),
                Some(&pid_s),
                None,
                false,
            )
            .await?;
        let granted_pool_ids: BTreeSet<String> = grants
            .into_iter()
            .filter_map(|g| {
                g.parent_id.or_else(|| {
                    g.payload
                        .get("machine_pool_id")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
            })
            .collect();
        let pools = self
            .deps
            .resources
            .list(
                crate::platform_service::KIND_MACHINE_POOL,
                Some(&oid_s),
                None,
                None,
                false,
            )
            .await?;
        let granted_pools: Vec<MachinePool> = pools
            .into_iter()
            .filter_map(|r| serde_json::from_value::<MachinePool>(r.payload).ok())
            .filter(|p| granted_pool_ids.contains(&p.id.encode()))
            .collect();
        if let Some(req_id) = requested_pool_id {
            let pid = PublicId::parse(IdKind::MachinePool, req_id)?;
            return granted_pools
                .into_iter()
                .find(|p| p.id == pid)
                .ok_or_else(|| {
                    DomainError::not_found("machine pool not found or not granted to project")
                });
        }
        if let Some(srcs) = &compiled.definition.machine_sources {
            for s in srcs {
                if let Some(pool_name) = &s.machine_pool_name
                    && let Some(found) = granted_pools.iter().find(|p| &p.name == pool_name)
                {
                    return Ok(found.clone());
                }
            }
        }
        granted_pools.into_iter().next().ok_or_else(|| {
            DomainError::not_found("no machine pool granted to this agent's project")
        })
    }

    fn dispatch_event_webhooks(&self, ev: AgentEvent) {
        let svc = self.clone();
        tokio::spawn(async move {
            let wh_event_type = match ev.event_kind {
                AgentEventKind::AgentInput => WebhookEventType::AgentInput,
                AgentEventKind::ModelOutput => WebhookEventType::ModelOutput,
                AgentEventKind::ToolResult => WebhookEventType::ToolResult,
                AgentEventKind::ContextCheckpoint => WebhookEventType::ContextCheckpoint,
            };
            let Ok(rows) = svc
                .deps
                .resources
                .list(
                    crate::platform_service::KIND_EVENT_WEBHOOK,
                    Some(&ev.org_id.encode()),
                    Some(&ev.project_id.encode()),
                    None,
                    false,
                )
                .await
            else {
                return;
            };
            let Ok(body) = serde_json::to_vec(&ev) else {
                return;
            };
            let ts = svc.deps.clock.now().timestamp();
            for rec in rows {
                let Ok(wh) = serde_json::from_value::<EventWebhook>(rec.payload) else {
                    continue;
                };
                if !wh.enabled || !wh.event_types.contains(&wh_event_type) {
                    continue;
                }
                let scope_matches = match wh.scope_type {
                    WebhookScopeType::Project => true,
                    WebhookScopeType::Profile => {
                        wh.agent_profile_id.is_some() && wh.agent_profile_id == ev.agent_profile_id
                    }
                    WebhookScopeType::Agent => wh.agent_id == Some(ev.agent_id),
                };
                if !scope_matches {
                    continue;
                }
                if svc
                    .deps
                    .config
                    .ssrf_policy
                    .validate_endpoint_url(&wh.url, "event_webhook")
                    .is_err()
                {
                    continue;
                }
                let signing_secret = if let Some(sec_id) = wh.signing_secret_id {
                    svc.secret_skill_memory
                        .decrypt_project_accessible_secret(ev.org_id, ev.project_id, sec_id)
                        .await
                        .ok()
                        .and_then(|m| m.get("value").cloned())
                        .map(String::into_bytes)
                } else {
                    None
                };
                let delivery_id = format!("whd_{}", svc.deps.ids.next_uuid());
                if let Err(err) = svc
                    .deps
                    .webhook_delivery
                    .send_webhook(&wh.url, &delivery_id, ts, signing_secret.as_deref(), &body)
                    .await
                {
                    tracing::warn!(
                        webhook_id = %wh.id,
                        error = %err,
                        "async event webhook delivery failed"
                    );
                }
            }
        });
    }

    fn dispatch_tool_call_update_webhooks(&self, update: ToolCallUpdateEvent) {
        let svc = self.clone();
        tokio::spawn(async move {
            let Ok(rows) = svc
                .deps
                .resources
                .list(
                    crate::platform_service::KIND_EVENT_WEBHOOK,
                    Some(&update.org_id.encode()),
                    Some(&update.project_id.encode()),
                    None,
                    false,
                )
                .await
            else {
                return;
            };
            let Ok(body) = serde_json::to_vec(&update) else {
                return;
            };
            let ts = svc.deps.clock.now().timestamp();
            for rec in rows {
                let Ok(wh) = serde_json::from_value::<EventWebhook>(rec.payload) else {
                    continue;
                };
                if !wh.enabled || !wh.event_types.contains(&WebhookEventType::ToolCallUpdate) {
                    continue;
                }
                let scope_matches = match wh.scope_type {
                    WebhookScopeType::Project => true,
                    WebhookScopeType::Profile => {
                        wh.agent_profile_id.is_some()
                            && wh.agent_profile_id == update.agent_profile_id
                    }
                    WebhookScopeType::Agent => wh.agent_id == Some(update.agent_id),
                };
                if !scope_matches {
                    continue;
                }
                if svc
                    .deps
                    .config
                    .ssrf_policy
                    .validate_endpoint_url(&wh.url, "event_webhook")
                    .is_err()
                {
                    continue;
                }
                let signing_secret = if let Some(sec_id) = wh.signing_secret_id {
                    svc.secret_skill_memory
                        .decrypt_project_accessible_secret(update.org_id, update.project_id, sec_id)
                        .await
                        .ok()
                        .and_then(|m| m.get("value").cloned())
                        .map(String::into_bytes)
                } else {
                    None
                };
                let delivery_id = format!("whd_{}", svc.deps.ids.next_uuid());
                if let Err(err) = svc
                    .deps
                    .webhook_delivery
                    .send_webhook(&wh.url, &delivery_id, ts, signing_secret.as_deref(), &body)
                    .await
                {
                    tracing::warn!(
                        webhook_id = %wh.id,
                        error = %err,
                        "async tool_call_update webhook delivery failed"
                    );
                }
            }
        });
    }

    fn dispatch_otel_turn_trace(
        &self,
        agent: &AgentRecord,
        turn_id: PublicId,
        input_tokens: u64,
        output_tokens: u64,
        latency_ms: u64,
    ) {
        let svc = self.clone();
        let org_id = agent.org_id;
        let project_id = agent.project_id;
        let agent_id = agent.id;
        let agent_name = agent.name.clone();
        let completed_at = self.deps.clock.now().to_rfc3339();
        tokio::spawn(async move {
            let Ok(rows) = svc
                .deps
                .resources
                .list(
                    crate::platform_service::KIND_OTEL_EXPORTER,
                    Some(&org_id.encode()),
                    Some(&project_id.encode()),
                    None,
                    false,
                )
                .await
            else {
                return;
            };
            if rows.is_empty() {
                return;
            }
            let payload = serde_json::json!({
                "resourceSpans": [{
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": "cobordum-agent-runtime"}},
                            {"key": "cobordum.org_id", "value": {"stringValue": org_id.encode()}},
                            {"key": "cobordum.project_id", "value": {"stringValue": project_id.encode()}},
                            {"key": "cobordum.agent_id", "value": {"stringValue": agent_id.encode()}},
                            {"key": "cobordum.agent_name", "value": {"stringValue": agent_name}},
                        ]
                    },
                    "scopeSpans": [{
                        "spans": [{
                            "name": "agent.turn",
                            "turnId": turn_id.encode(),
                            "completedAt": completed_at,
                            "attributes": [
                                {"key": "gen_ai.usage.input_tokens", "value": {"intValue": input_tokens}},
                                {"key": "gen_ai.usage.output_tokens", "value": {"intValue": output_tokens}},
                                {"key": "cobordum.turn.latency_ms", "value": {"intValue": latency_ms}},
                            ]
                        }]
                    }]
                }]
            });
            // M5: Deterministic sampling bucket [0, 10_000) based on turn_id hash
            let sample_bucket = {
                let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                for &b in turn_id.encode().as_bytes() {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x0000_0100_0000_01b3);
                }
                h % 10_000
            };
            for rec in rows {
                let Ok(exp) = serde_json::from_value::<OtelExporter>(rec.payload) else {
                    continue;
                };
                if !exp.enabled || exp.sample_percent <= 0.0 {
                    continue;
                }
                let threshold = (exp.sample_percent.clamp(0.0, 100.0) * 100.0).round() as u64;
                if sample_bucket >= threshold {
                    continue;
                }
                if svc
                    .deps
                    .config
                    .ssrf_policy
                    .validate_endpoint_url(&exp.endpoint_url, "otel_exporter")
                    .is_err()
                {
                    continue;
                }
                let auth_secret = if let Some(sec_id) = exp.credential_secret_id {
                    svc.secret_skill_memory
                        .decrypt_project_accessible_secret(org_id, project_id, sec_id)
                        .await
                        .ok()
                        .and_then(|m| m.get("value").cloned())
                } else {
                    None
                };
                if let Err(err) = svc
                    .deps
                    .otel_delivery
                    .send_otlp_trace(&exp, auth_secret.as_deref(), &payload)
                    .await
                {
                    tracing::warn!(
                        exporter_id = %exp.id,
                        error = %err,
                        "async OTLP trace export failed"
                    );
                }
            }
        });
    }
}

fn slice_text_window(
    text: &str,
    offset_line: Option<usize>,
    limit_lines: Option<usize>,
    offset_char: Option<usize>,
    limit_chars: Option<usize>,
) -> String {
    let line_sliced = if offset_line.is_some() || limit_lines.is_some() {
        let start_idx = offset_line.unwrap_or(1).saturating_sub(1);
        let iter = text.lines().skip(start_idx);
        let lines: Vec<&str> = match limit_lines {
            Some(lim) => iter.take(lim).collect(),
            None => iter.collect(),
        };
        lines.join("\n")
    } else {
        text.to_owned()
    };
    if offset_char.is_some() || limit_chars.is_some() {
        let start = offset_char.unwrap_or(0);
        let iter = line_sliced.chars().skip(start);
        match limit_chars {
            Some(lim) => iter.take(lim).collect(),
            None => iter.collect(),
        }
    } else {
        line_sliced
    }
}

fn estimate_event_tokens(ev: &AgentEvent) -> u64 {
    match &ev.payload {
        AgentEventPayload::AgentInput { content_blocks, .. }
        | AgentEventPayload::ModelOutput { content_blocks, .. }
        | AgentEventPayload::ToolResult { content_blocks, .. } => content_blocks
            .iter()
            .map(|b| match b {
                ContentBlock::Text { text, .. }
                | ContentBlock::Reasoning { text, .. }
                | ContentBlock::Error { text, .. } => estimate_text_tokens(text),
                ContentBlock::ToolCall { name, input, .. } => {
                    estimate_text_tokens(name) + estimate_text_tokens(&input.to_string())
                }
                ContentBlock::StructuredData { value, .. } => {
                    estimate_text_tokens(&value.to_string())
                }
                ContentBlock::Media { .. } | ContentBlock::MediaRef { .. } => 512,
            })
            .sum::<u64>()
            .max(1),
        AgentEventPayload::ContextCheckpoint { summary, .. } => {
            estimate_text_tokens(summary).max(1)
        }
    }
}

fn summarize_event_brief(ev: &AgentEvent) -> Option<String> {
    match &ev.payload {
        AgentEventPayload::AgentInput {
            input_kind: AgentInputKind::Content,
            content_blocks,
            ..
        } => {
            let txt = content_blocks
                .iter()
                .filter_map(|b| match b {
                    ContentBlock::Text { text, .. } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join(" ");
            (!txt.is_empty())
                .then(|| format!("User: {}", txt.chars().take(240).collect::<String>()))
        }
        AgentEventPayload::ModelOutput { content_blocks, .. } => {
            let txt = content_blocks
                .iter()
                .filter_map(|b| match b {
                    ContentBlock::Text { text, .. } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join(" ");
            (!txt.is_empty())
                .then(|| format!("Assistant: {}", txt.chars().take(240).collect::<String>()))
        }
        AgentEventPayload::ToolResult {
            tool_call_id,
            outcome,
            ..
        } => Some(format!("Tool({}): {:?}", tool_call_id.encode(), outcome)),
        _ => None,
    }
}

fn build_messages_from_events(events: &[AgentEvent]) -> Vec<ModelChatMessage> {
    let mut msgs = Vec::new();
    let mut tool_names: BTreeMap<PublicId, String> = BTreeMap::new();
    // Respect latest durable ContextCheckpoint by skipping already-summarized prefix events
    let latest_cp = events
        .iter()
        .filter_map(|ev| match &ev.payload {
            AgentEventPayload::ContextCheckpoint {
                summarized_through_event_sequence,
                summary,
                ..
            } => Some((
                ev.sequence,
                *summarized_through_event_sequence,
                summary.as_str(),
            )),
            _ => None,
        })
        .max_by_key(|(seq, _, _)| *seq);
    let skip_through = latest_cp.map_or(0, |(_, through, _)| through);
    if let Some((_, _, summary)) = latest_cp {
        msgs.push(ModelChatMessage::System {
            content: format!("Prior conversation summary:\n{summary}"),
        });
    }
    for ev in events {
        if ev.sequence <= skip_through {
            continue;
        }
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
            AgentEventPayload::ContextCheckpoint { .. } => {}
            _ => {}
        }
    }
    msgs
}

fn resolve_mcp_tool_policy(
    compiled: &CompiledAgentConfig,
    tool_name: &str,
) -> Option<(bool, ToolPermissionMode)> {
    let rest = tool_name.strip_prefix("mcp__")?;
    let (server_key, remote_tool) = rest.split_once("__")?;
    let srv = compiled.definition.mcp.as_ref()?.get(server_key)?;
    let override_cfg = srv.tools.get(remote_tool);
    let enabled = override_cfg
        .and_then(|o| o.enabled)
        .or(srv.default_enabled)
        .unwrap_or(true);
    let perm = override_cfg
        .and_then(|o| o.permission.as_ref())
        .or(srv.permission.as_ref())
        .map_or(ToolPermissionMode::AlwaysAllow, |p| p.mode);
    Some((enabled, perm))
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
    // C4 & M3: Include non-deferred explicitly configured MCP tools (aligned with tool_search override semantics!)
    if let Some(mcp_servers) = &compiled.definition.mcp {
        for (srv_key, srv) in mcp_servers {
            for (tool_name, ov) in &srv.tools {
                let enabled = ov.enabled.or(srv.default_enabled).unwrap_or(true);
                let deferred = ov.deferred;
                if !enabled || deferred {
                    continue;
                }
                specs.push(ModelToolSpec {
                    name: format!("mcp__{srv_key}__{tool_name}"),
                    description: format!("Remote MCP tool '{tool_name}' on server '{srv_key}'"),
                    input_schema: serde_json::json!({"type": "object"}),
                });
            }
        }
    }
    specs
}

#[async_trait::async_trait]
impl LlmSandboxPort for AgentRuntimeService {
    async fn reason(&self, req: ModelInvokeRequest) -> DomainResult<ModelInvokeResponse> {
        self.deps.model_provider.invoke(req).await
    }
}

#[async_trait::async_trait]
impl ExecSandboxPort for AgentRuntimeService {
    async fn execute_with_grant(
        &self,
        contract: &SandboxContract,
        intent: &ExecutionIntent,
        grant: &ExecutionGrant,
    ) -> DomainResult<ExecutionResultReceipt> {
        let (receipt, _) = self
            .execute_with_grant_internal(contract, intent, grant)
            .await?;
        Ok(receipt)
    }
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

fn to_identity_view(agent: &AgentRecord) -> AgentIdentityView {
    AgentIdentityView {
        id: agent.id,
        org_id: agent.org_id,
        project_id: agent.project_id,
        root_agent_id: agent.root_agent_id,
        parent_agent_id: agent.parent_agent_id,
        agent_profile_id: agent.agent_profile_id,
        depth: agent.depth,
        is_active: agent.state == AgentState::Active,
    }
}

fn build_parent_map(agents: &[AgentRecord]) -> BTreeMap<PublicId, Option<PublicId>> {
    agents.iter().map(|a| (a.id, a.parent_agent_id)).collect()
}

fn extract_assistant_messages(events: &[AgentEvent]) -> Vec<String> {
    let mut messages = Vec::new();
    for ev in events {
        if let AgentEventPayload::ModelOutput { content_blocks, .. } = &ev.payload {
            let text = content_blocks
                .iter()
                .filter_map(|b| match b {
                    ContentBlock::Text { text, .. } if !text.trim().is_empty() => {
                        Some(text.as_str())
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            if !text.is_empty() {
                messages.push(text);
            }
        }
    }
    messages
}

async fn wait_for_cancel_signal(cancel_rx: &mut watch::Receiver<bool>) {
    loop {
        if *cancel_rx.borrow_and_update() {
            return;
        }
        if cancel_rx.changed().await.is_err() {
            // Sender dropped without cancelling: pend forever so `select!` lets the model call finish.
            std::future::pending::<()>().await;
        }
    }
}

/// M4: Returns `true` iff an `AgentInputRecord` payload originated from `send_agent_message` / `spawn_agent`
/// (carries `metadata.from_agent_id` on at least one content block).
fn is_inter_agent_input_payload(payload: &serde_json::Value) -> bool {
    payload
        .get("content_blocks")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|blocks| {
            blocks.iter().any(|b| {
                b.get("metadata")
                    .and_then(|m| m.get("from_agent_id"))
                    .and_then(serde_json::Value::as_str)
                    .is_some()
            })
        })
}
