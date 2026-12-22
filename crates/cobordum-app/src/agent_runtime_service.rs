mod batch;
pub use batch::EditBatch;
mod lifecycle;
pub use lifecycle::{CancelResult, LiveConfigResult};
mod launch;
pub use launch::{KIND_ASSISTANT, LaunchResult, LaunchSubmission};
mod configuration;
mod continuation;
mod profiles;
pub use configuration::ConfigSource;
pub(crate) use configuration::Replay;
pub use profiles::{ProfileDraft, ProfilePatch};
mod agent_tree;
mod execution_grants;
mod external_tools;
mod history;
mod inbound_delivery;
mod input_queue;
mod outbound_delivery;
mod schedules;
pub use input_queue::InputSubmission;
pub(crate) use input_queue::TurnExpectation;
mod interactions;
mod tool_outputs;
pub use interactions::ToolResult;
use tool_outputs::ToolOutput;
mod model_accounting;
mod model_connection;
pub(crate) use model_connection::FactoryProviderTarget;
mod artifacts;
pub use artifacts::{ArtifactRecord, KIND_DAEMON_PROCESS_ARTIFACT};
mod initial_machines;
mod machine_environment;
mod machine_provisioning;
mod processes;

pub mod daemon_relay;
pub(crate) use initial_machines::KIND_INITIAL_MACHINES;
mod turn_lease;
mod turn_receipts;
mod turn_trace;
pub(crate) use turn_receipts::TurnReceipt;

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
use cobordum_domain::compaction::estimate_text_tokens;
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::events::{
    AgentEvent, AgentEventKind, AgentEventPayload, ContentBlock, InteractionUpdatePayload,
    MAX_TOOL_RESULT_INLINE_BYTES, ModelDeltaKind, ModelOutputDeltaEvent, ModelOutputStopReason,
    SseStreamEvent, TOOL_RESULT_PREVIEW_BYTES, ToolCallUpdateEvent, validate_input_content_blocks,
};
use cobordum_domain::execution::{
    AgentActivityState, AgentControlType, AgentInputDeliveryMode, AgentInputKind, AgentInputState,
    AgentState, DEFAULT_LEASE_DURATION_SECONDS, MAX_MODEL_CALL_RETRIES_PER_OPERATION,
    MAX_PENDING_AGENT_CONTENT_INPUTS, MAX_SCHEDULED_AGENT_CONTENT_INPUTS, MAX_SELF_SCHEDULED_CRONS,
    ToolCallCaller, ToolCallOutcome, ToolCallState, ToolCallType, model_retry_delay,
};
use cobordum_domain::guardrails::{evaluate_text_guardrails, evaluate_tool_execution_guardrails};
use cobordum_domain::integration::{Integration, IntegrationKind};
use cobordum_domain::interaction::{
    AgentInteraction, AgentInteractionKind, AgentInteractionState, InteractionContextItem,
    InteractionForm, InteractionQuestion, InteractionResolution, is_permission_approved,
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
    AgentIdentityView, AgentRelation, InterAgentAction, MAX_SWARM_AGENTS, SpawnQuotaInput,
    authorize_inter_agent_action, check_spawn_quota, classify_agent_relation,
    collect_descendant_ids, is_descendant_of, merge_sandbox_mode,
};
use cobordum_domain::tool_catalog::{builtin_tool, capability_for_tool, tool_metric_label};
use cobordum_ports::event_bus::WorkerControlSignal;
use cobordum_ports::machine_provider::{DaemonDispatchPort, ProvisionRequest};
use cobordum_ports::mcp::RemoteMcpTool;
use cobordum_ports::model_provider::{
    ModelChatMessage, ModelInvokeRequest, ModelInvokeResponse, ModelToolSpec,
};
use cobordum_ports::sandbox_zone::{BrokerDecision, ExecSandboxPort, LlmSandboxPort};
use cobordum_ports::storage::{PendingInputs, RuntimeLeaseStatus, StoredResource};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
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
pub const KIND_PROCESS_ACTION: &str = "process_action";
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
    /// Digest of the original Open Factory provider destination. Keep it on
    /// the worker itself so queued turns and live config edits retain it.
    #[serde(default, skip_serializing)]
    pub(crate) factory_provider_target: Option<Box<FactoryProviderTarget>>,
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
    /// Why the latest turn failed, until another one starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_turn_failure: Option<TurnFailure>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnFailure {
    pub turn_sequence: i64,
    pub code: ErrorCode,
    pub message: String,
    pub failed_at: DateTime<Utc>,
}

impl TurnFailure {
    fn new(turn_sequence: i64, error: &DomainError, failed_at: DateTime<Utc>) -> Self {
        Self {
            turn_sequence,
            code: error.code,
            message: Self::message(error).to_owned(),
            failed_at,
        }
    }

    /// An internal error can name tables or files. The log has the details.
    fn message(error: &DomainError) -> &str {
        const MAX_BYTES: usize = 500;
        if error.code == ErrorCode::InternalError {
            return "internal error";
        }
        &error.message[..error.message.floor_char_boundary(MAX_BYTES)]
    }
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
    /// Final model outcome. Absent for an interrupted or paused execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<ModelOutputStopReason>,
}

#[derive(Clone)]
pub struct AgentRuntimeService {
    deps: Arc<AppDeps>,
    audit: AuditService,
    contract_broker: ContractBrokerService,
    secret_skill_memory: SecretSkillMemoryService,
    /// Per-agent in-flight turn cancellation channels (never held across `.await`).
    cancel_signals: Arc<Mutex<BTreeMap<PublicId, turn_lease::Cancellation>>>,
    /// Per-project weak async locks serializing `spawn_agent`, `stop_agent(archive=true)`,
    /// `archive_agent`, and `update_agent_config_live`.
    /// Strict lock ordering: `spawn_locks` -> `input_locks` (never reversed).
    spawn_locks: Arc<Mutex<BTreeMap<PublicId, Weak<Mutex<()>>>>>,
    /// Per-agent weak async locks serializing input backlog checks, enqueues, and cancellations.
    input_locks: Arc<Mutex<BTreeMap<PublicId, Weak<Mutex<()>>>>>,
    /// Work that must finish without its caller holds a receiver. Shutdown
    /// waits for the last one to drop.
    detached: Arc<watch::Sender<()>>,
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
            detached: Arc::new(watch::channel(()).0),
            daemon_dispatch: Arc::new(tokio::sync::RwLock::new(None)),
        }
    }

    pub async fn attach_daemon_dispatch(&self, dispatch: Arc<dyn DaemonDispatchPort>) {
        let mut guard = self.daemon_dispatch.write().await;
        *guard = Some(dispatch);
    }

    /// Finish work accepted from callers that may have disconnected. Stop
    /// accepting requests first and bound the wait.
    pub async fn wait_for_detached(&self) {
        self.detached.closed().await;
    }

    async fn get_daemon_dispatch(&self) -> Option<Arc<dyn DaemonDispatchPort>> {
        self.daemon_dispatch.read().await.clone()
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
        let name = cobordum_domain::identity::agent_name(&name)?;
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
        self.select_for_agent(org_id, project_id, &cfg.compiled, cfg.configured_model_id)
            .await?;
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
        let mut child = AgentRecord {
            id: agent_id,
            org_id,
            project_id,
            root_agent_id: parent.root_agent_id,
            parent_agent_id: Some(parent_agent_id),
            subagent_key,
            agent_profile_id: profile_id,
            factory_provider_target: parent.factory_provider_target.clone(),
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
            last_turn_failure: None,
            created_at: now,
            updated_at: now,
            archived_at: None,
        };
        self.register_agent(&mut child, None, None).await?;
        let effective_taint = child.taint_level;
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
        let latest = self
            .update_agent_record(agent_id, |latest| {
                let joined = latest.taint_level.join(incoming_taint);
                if latest.state == AgentState::Active && joined != latest.taint_level {
                    latest.taint_level = joined;
                    latest.updated_at = self.deps.clock.now();
                }
                Ok(())
            })
            .await?;
        Ok(latest.taint_level)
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
        let interaction = self
            .build_gate_interaction(project_id, agent_id, stage_name, gate_name, prompt, outputs)?;
        self.save_interaction(org_id, &interaction).await?;
        Ok(interaction)
    }

    /// Build a gate without publishing it so the factory can atomically
    /// persist the interaction and its resume checkpoint together.
    pub(crate) fn build_gate_interaction(
        &self,
        project_id: PublicId,
        agent_id: PublicId,
        stage_name: &str,
        gate_name: &str,
        prompt: &str,
        outputs: &str,
    ) -> DomainResult<AgentInteraction> {
        let options = cobordum_domain::open_factory::GateOutputs::parse(outputs)?.options();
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
        form.validate()?;
        Ok(AgentInteraction {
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
        })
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

    /// Single source of tenant and turn checks for HTTP and MCP event reads.
    pub async fn event_page(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        agent: PublicId,
        turn: Option<PublicId>,
        window: cobordum_domain::events::EventWindow,
    ) -> DomainResult<cobordum_domain::events::EventPage> {
        self.get_agent(ctx, org, project, agent).await?;
        let page = self.deps.events.page_events(agent, turn, window).await?;
        if page.data.iter().any(|entry| {
            (entry.org_id, entry.project_id, entry.agent_id) != (org, project, agent)
                || turn.is_some_and(|id| entry.turn_id != id)
        }) {
            return Err(DomainError::internal("inconsistent agent event scope"));
        }
        Ok(page)
    }

    pub async fn get_agent_internal(&self, agent_id: PublicId) -> DomainResult<AgentRecord> {
        let rec = self
            .deps
            .resources
            .get(KIND_AGENT, &agent_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("agent not found"))?;
        let agent: AgentRecord = configuration::decode(&rec)?;
        if agent.id != agent_id || !configuration::in_project(&rec, agent.org_id, agent.project_id)
        {
            return Err(DomainError::not_found("agent not found"));
        }
        Ok(agent)
    }

    pub(crate) async fn agent_snapshot(
        &self,
        agent_id: PublicId,
    ) -> DomainResult<(StoredResource, AgentRecord)> {
        let row = self
            .deps
            .resources
            .get(KIND_AGENT, &agent_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("agent not found"))?;
        let agent = serde_json::from_value(row.payload.clone())
            .map_err(|e| DomainError::internal(e.to_string()))?;
        Ok((row, agent))
    }

    pub(crate) fn agent_resource(agent: &AgentRecord) -> DomainResult<StoredResource> {
        let mut payload =
            serde_json::to_value(agent).map_err(|e| DomainError::internal(e.to_string()))?;
        // Only the durable agent row carries the provider binding. The same
        // record is also serialized by HTTP, CLI and MCP response projections.
        if let Some(target) = &agent.factory_provider_target {
            payload["factory_provider_target"] = configuration::encode(target)?;
        }
        Ok(StoredResource {
            id: agent.id.encode(),
            org_id: Some(agent.org_id.encode()),
            project_id: Some(agent.project_id.encode()),
            parent_id: agent.parent_agent_id.map(|p| p.encode()),
            kind: KIND_AGENT.to_owned(),
            name: Some(agent.name.clone()),
            state: payload["state"].as_str().map(str::to_owned),
            payload,
            created_at: agent.created_at,
            updated_at: agent.updated_at,
            deleted_at: None,
        })
    }

    /// The project mutex serializes local writers. A competing pod can still
    /// replace the row, so retry each merge against the exact durable snapshot.
    async fn update_agent_record(
        &self,
        id: PublicId,
        change: impl Fn(&mut AgentRecord) -> DomainResult<()>,
    ) -> DomainResult<AgentRecord> {
        for _ in 0..8 {
            let (prior, mut latest) = self.agent_snapshot(id).await?;
            change(&mut latest)?;
            let mut next = Self::agent_resource(&latest)?;
            next.created_at = prior.created_at;
            if self
                .deps
                .resources
                .compare_and_write(vec![(Some(prior), next)])
                .await?
            {
                return Ok(latest);
            }
        }
        Err(DomainError::conflict("agent was updated concurrently"))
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
            self.archive_subtree_locked(current, now, Some(ctx)).await?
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
        let (archived_root, _) = self.archive_subtree_locked(fresh, now, None).await?;
        Ok(archived_root)
    }

    // ==================== DURABLE MULTI-TURN AGENT EXECUTION ENGINE ====================

    /// Keep a private executable payload on the work record. Historical
    /// model messages and approval previews need only the policy-safe copy.
    pub fn visible_tool_arguments(
        &self,
        arguments: &serde_json::Value,
        taint: TaintLevel,
    ) -> serde_json::Value {
        let policy = &self.deps.config.default_guardrails;
        if !policy.enabled {
            return arguments.clone();
        }
        let check = evaluate_text_guardrails(policy, &arguments.to_string(), taint);
        if !check.allowed {
            return serde_json::json!({"redacted": true});
        }
        match check.sanitized_text {
            Some(safe) => {
                serde_json::from_str(&safe).unwrap_or_else(|_| serde_json::json!({"redacted":true}))
            }
            None => arguments.clone(),
        }
    }

    /// Providers return both whole blocks and deltas. Apply policy before
    /// either representation is visible, including matches split across chunks.
    fn filter_model_output(
        &self,
        response: &mut ModelInvokeResponse,
        triggered: &mut Vec<String>,
    ) -> DomainResult<()> {
        let policy = &self.deps.config.default_guardrails;
        if !policy.enabled {
            return Ok(());
        }
        let mut redact = false;
        for text in std::iter::once(&mut response.text).chain(response.reasoning.iter_mut()) {
            let check = evaluate_text_guardrails(policy, text, TaintLevel::Trusted);
            triggered.extend(check.violations.into_iter().map(|v| v.rule_id));
            if !check.allowed {
                return Err(DomainError::contract_violation(
                    "model output blocked by guardrail policy",
                ));
            }
            if let Some(safe) = check.sanitized_text {
                *text = safe;
                redact = true;
            }
        }
        let unsafe_content = |text: &str| {
            let check = evaluate_text_guardrails(policy, text, TaintLevel::Trusted);
            !check.allowed || check.sanitized_text.is_some()
        };
        if response
            .provider_metadata
            .as_ref()
            .is_some_and(|m| unsafe_content(&m.to_string()))
        {
            response.provider_metadata = None;
        }
        let mut blocks: BTreeMap<usize, String> = BTreeMap::new();
        for event in &response.deltas {
            match event {
                ModelDeltaKind::TextDelta { block_index, delta }
                | ModelDeltaKind::ThinkingDelta { block_index, delta }
                | ModelDeltaKind::ToolArgumentsDelta { block_index, delta } => {
                    blocks.entry(*block_index).or_default().push_str(delta);
                }
                ModelDeltaKind::Error { error } => redact |= unsafe_content(&error.message),
                _ => {}
            }
        }
        if !response.deltas.is_empty()
            && (redact || blocks.values().any(|text| unsafe_content(text)))
        {
            response.deltas.clear();
            if !response.text.is_empty() {
                response.deltas.push(ModelDeltaKind::TextDelta {
                    block_index: 0,
                    delta: response.text.clone(),
                });
            }
        }
        Ok(())
    }

    /// A pause closes an execution lease but does not reset the model or tool
    /// limits for the user's request. Steering within that turn is not a reset.
    async fn continued_turn_counts(
        &self,
        agent_id: PublicId,
    ) -> DomainResult<(usize, u32, u32, u64)> {
        let mut steps = 0usize;
        let mut prior_usage_tokens = 0u64;
        let mut calls = 0u32;
        let mut failures = 0u32;
        let mut found_success = false;
        self.reverse_event_search(agent_id, |event| {
            match event.payload {
                AgentEventPayload::AgentInput {
                    input_kind: AgentInputKind::Content,
                    ..
                } if event.is_opening_event => return Some(()),
                AgentEventPayload::ModelOutput {
                    content_blocks,
                    usage,
                    ..
                } => {
                    steps += 1;
                    if let Some(usage) = usage {
                        prior_usage_tokens = prior_usage_tokens
                            .saturating_add(usage.input_tokens_total)
                            .saturating_add(usage.output_tokens_total);
                    }
                    for block in content_blocks {
                        if matches!(block, ContentBlock::ToolCall { .. }) {
                            calls = calls.saturating_add(1);
                        }
                    }
                }
                AgentEventPayload::ToolResult { outcome, .. } if !found_success => {
                    found_success = outcome == ToolCallOutcome::Succeeded;
                    if !found_success {
                        failures = failures.saturating_add(1);
                    }
                }
                _ => {}
            }
            None
        })
        .await?;
        Ok((steps, calls, failures, prior_usage_tokens))
    }

    async fn run_agent_turn_body(
        &self,
        agent: &mut AgentRecord,
        opening_input: turn_lease::TurnInput,
        start: Instant,
        lock_id: Uuid,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> DomainResult<TurnRunSummary> {
        let turn_id = PublicId::new(IdKind::AgentTurn);
        let owner = turn_lease::TurnOwner { turn_id, lock_id };
        let starting_config_id = agent.current_config_id;
        let turn_seq = agent.turn_counter;

        let mut triggered_guardrails = Vec::new();
        let (opening_input, open_seq) = self
            .admit_input(agent, opening_input, owner, true, &mut triggered_guardrails)
            .await?
            .ok_or_else(|| {
                DomainError::contract_violation("inbound message blocked by guardrail policy")
            })?;
        let mut current_taint = agent.taint_level;

        let mut invoked_tools = Vec::new();
        let mut total_input_tokens = 0u64;
        let mut total_output_tokens = 0u64;
        let mut contract_violations = 0usize;
        let mut final_response = String::new();
        let (prior_steps, mut turn_tool_calls, mut consecutive_tool_errors, prior_usage_tokens) =
            if opening_input.input_kind == AgentInputKind::InteractionResponse {
                self.continued_turn_counts(agent.id).await?
            } else {
                (0, 0, 0, 0)
            };
        let mut advertised_tools = Vec::new();
        let mut tool_config_id = None;
        let mut continuing_text = false;
        let mut stop_reason = None;
        use cobordum_domain::execution::MAX_TURN_STEPS;

        for step in prior_steps..MAX_TURN_STEPS {
            // C1: Abort immediately if agent was cancelled or archived before invoking model.
            if self
                .is_turn_cancelled_or_archived(agent.id, cancel_rx)
                .await?
            {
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
                    stop_reason,
                });
            }

            self.admit_steering(agent, owner, &mut triggered_guardrails, cancel_rx)
                .await?;
            // A live update takes effect at the next model boundary, even
            // when no steering input was admitted during the current turn.
            let current = self.get_agent_internal(agent.id).await?;
            if current.state != AgentState::Active || current.turn_counter != agent.turn_counter {
                return Err(DomainError::conflict("turn is no longer active"));
            }
            agent.current_config_id = current.current_config_id;
            current_taint = current_taint
                .join(agent.taint_level)
                .join(current.taint_level);
            let cfg_rec = self.get_agent_config(agent.current_config_id).await?;
            let compiled = &cfg_rec.compiled;
            let selected = self
                .select_for_agent(
                    agent.org_id,
                    agent.project_id,
                    compiled,
                    cfg_rec.configured_model_id,
                )
                .await?;
            // Every tool batch needs another model step to consume its results,
            // including across a pause. Reserve the last step for an answer.
            let allow_tools = step + 1 < MAX_TURN_STEPS;
            let refresh_tools = allow_tools && tool_config_id != Some(cfg_rec.id);
            // Keep admission ahead of remote tool discovery, which may
            // itself send an authenticated request.
            let discover_remote = refresh_tools && compiled.definition.mcp.is_some();
            if discover_remote {
                self.admit_model(agent, &selected).await?;
            } else if let Some(target) = &agent.factory_provider_target {
                self.check_selected_target(target, &selected)?;
            }
            let model = &compiled.definition.model;
            let spent = total_input_tokens
                .saturating_add(total_output_tokens)
                .saturating_add(prior_usage_tokens);
            // Validate the provider before contacting external tool servers.
            let connection = self
                .selected_connection(&selected, &model.provider_config)
                .await?;
            if refresh_tools {
                let (tools, observed) = tokio::select! {
                    biased;
                    () = wait_for_cancel_signal(cancel_rx) => (Vec::new(), TaintLevel::Trusted),
                    result = self.model_tool_specs(agent, compiled) => result,
                };
                if observed > agent.taint_level {
                    agent.taint_level = self
                        .elevate_agent_taint_preserving_state(agent.id, observed)
                        .await?;
                    current_taint = current_taint.join(agent.taint_level);
                }
                advertised_tools = tools;
                tool_config_id = Some(cfg_rec.id);
            }
            let mcc_id = PublicId::new(IdKind::ModelCallContext);
            let call_start = Instant::now();
            let mut model_req = connection.request(
                selected.provider_slug.clone(),
                compiled.definition.instruction.clone(),
            );
            selected.apply_options(
                &mut model_req,
                agent.id,
                model.cache_retention,
                model.context_window_tokens,
            );
            if allow_tools {
                model_req.tools = advertised_tools.clone();
            }
            model_req.max_output_tokens = model.default_max_output_tokens;
            model_req.reasoning_effort = model
                .reasoning
                .as_ref()
                .map(|r| r.effort.clone())
                .or_else(|| selected.limits.options.default_reasoning_effort.clone());
            model_req.stream_deltas = true;

            let budget = selected.request_budget(&model_req, spent)?;
            // Compaction can publish a durable checkpoint and notifications.
            if !discover_remote && budget.input_target().is_some() {
                self.admit_model(agent, &selected).await?;
            }

            // A retry is still the same step. Keep the original budget and
            // immediate tool set, but rebuild history if steering supersedes
            // the failed prompt. Never rediscover or execute a tool here.
            let immediate_tools = model_req.tools.len();
            let mut model_res_opt = None;
            'attempts: for attempt in 1..=(MAX_MODEL_CALL_RETRIES_PER_OPERATION + 1) {
                let mut rebuild_history = attempt == 1;
                let root_profile = loop {
                    if rebuild_history {
                        model_req.tools.truncate(immediate_tools);
                        self.prepare_model_history(
                            agent,
                            compiled,
                            owner,
                            open_seq,
                            budget,
                            &mut model_req,
                        )
                        .await?;
                        model_req.max_output_tokens =
                            budget.fit(model_accounting::estimate_request_tokens(&model_req)?)?;
                    }
                    let root_profile = self
                        .authorize_model_dispatch(
                            agent,
                            &selected,
                            &model.provider_config,
                            &model.name,
                            cfg_rec.configured_model_id,
                            &mut model_req,
                        )
                        .await?;
                    let latest = self.get_agent_internal(agent.id).await?;
                    if latest.state == AgentState::Archived || *cancel_rx.borrow() {
                        break 'attempts;
                    }
                    if latest.state != AgentState::Active
                        || latest.activity_state != AgentActivityState::Running
                        || latest.turn_counter != turn_seq
                        || latest.current_config_id != cfg_rec.id
                    {
                        return Err(DomainError::conflict(
                            "turn or agent configuration changed before model dispatch",
                        ));
                    }
                    // Recheck the live grant, credentials, turn and budget
                    // after any rebuild. A steady stream of new inputs cannot
                    // indefinitely postpone the next provider attempt.
                    if rebuild_history
                        || !self
                            .admit_steering(agent, owner, &mut triggered_guardrails, cancel_rx)
                            .await?
                    {
                        break root_profile;
                    }
                    current_taint = current_taint.join(agent.taint_level);
                    rebuild_history = true;
                };
                // Only an attempt with reported usage records spend. Retries can
                // straddle the UTC day, week or month boundary.
                let dispatch = self
                    .begin_dispatch(agent, &selected, root_profile, &model_req)
                    .await?;
                let lease = self
                    .deps
                    .events
                    .runtime_lease_status(agent.id, Some(lock_id))
                    .await;
                if !matches!(lease, Ok(RuntimeLeaseStatus::Active)) {
                    self.release_dispatch(dispatch).await;
                    lease?;
                    return Err(DomainError::new(
                        ErrorCode::StateTransitionConflict,
                        "runtime lease lost before model dispatch",
                    ));
                }
                let invoke_outcome = tokio::select! {
                    biased;
                    () = wait_for_cancel_signal(cancel_rx) => None,
                    res = self.deps.model_provider.invoke(model_req.clone()) => Some(res),
                };
                match invoke_outcome {
                    None => {
                        self.release_dispatch(dispatch).await;
                        model_res_opt = None;
                        break;
                    }
                    Some(Ok(r)) => {
                        model_res_opt = Some((Ok(r), dispatch));
                        break;
                    }
                    Some(Err(err)) => {
                        let Some(backoff) = model_retry_delay(&mcc_id.encode(), attempt, &err)
                        else {
                            model_res_opt = Some((Err(err), dispatch));
                            break;
                        };
                        self.release_dispatch(dispatch).await;
                        let sleep_ms = backoff.num_milliseconds() as u64;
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
                }
            }
            let Some((model_res, dispatch)) = model_res_opt else {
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
                    stop_reason,
                });
            };

            // Charge a completed provider call even if its answer is invalid
            // or cancellation arrives before delivery.
            let billed = match &model_res {
                Ok(response) => Some(&response.usage),
                Err(error) => error.billed_usage.as_deref(),
            };
            let (input_tokens, output_tokens) =
                billed.map_or((0, 0), |u| (u.input_tokens_total, u.output_tokens_total));
            self.deps.metrics.record_model_call(
                &compiled.definition.model.provider_config,
                &compiled.definition.model.name,
                input_tokens,
                output_tokens,
                call_start.elapsed().as_secs_f64(),
                model_res.is_ok(),
            );
            total_input_tokens = total_input_tokens.saturating_add(input_tokens);
            total_output_tokens = total_output_tokens.saturating_add(output_tokens);
            if let Some(usage) = billed {
                self.record_usage(
                    agent,
                    &model.provider_config,
                    &model.name,
                    usage,
                    &selected,
                    dispatch,
                )
                .await?;
            } else {
                self.release_dispatch(dispatch).await;
            }
            let mut model_resp = model_res?;

            // C1: Re-check cancelled/archived after LLM returns before emitting output or running tools.
            if self
                .is_turn_cancelled_or_archived(agent.id, cancel_rx)
                .await?
            {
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
                    stop_reason,
                });
            }

            self.filter_model_output(&mut model_resp, &mut triggered_guardrails)?;
            // Partial, refused or otherwise inconsistent batches cannot
            // authorize execution, even when the adapter parsed tool blocks.
            if !model_resp.tool_calls.is_empty()
                && model_resp.stop_reason != ModelOutputStopReason::ToolUse
            {
                return Err(DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    "provider supplied tool calls without a tool-use stop reason",
                ));
            }
            // Usage was recorded above. Never publish an unfinishable
            // control or execute a tool if a provider ignores the final request.
            if !allow_tools && !model_resp.tool_calls.is_empty() {
                break;
            }
            let limits = &self.deps.config.default_guardrails;
            if limits.enabled
                && model_resp.tool_calls.len()
                    > limits
                        .max_tool_calls_per_turn
                        .saturating_sub(turn_tool_calls) as usize
            {
                return Err(DomainError::contract_violation(
                    "tool batch exceeds max_tool_calls_per_turn",
                ));
            }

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

            let safe_text = model_resp.text;
            let answered = !safe_text.trim().is_empty();
            if continuing_text {
                final_response.push_str(&safe_text);
            } else {
                final_response = safe_text.clone();
            }
            continuing_text = model_resp.stop_reason == ModelOutputStopReason::MaxTokens;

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
                out_blocks.push(ContentBlock::ToolCall {
                    tool_call_id: tc_id,
                    tool_type: tc_type,
                    name: tc_req.name.clone(),
                    input: self.visible_tool_arguments(&tc_req.arguments, current_taint),
                    metadata: (!tc_req.provider_call_id.trim().is_empty())
                        .then(|| serde_json::json!({"provider_call_id": tc_req.provider_call_id})),
                });
                pending_calls.push(tc);
            }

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
                sequence: 0,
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
            self.persist_model_output(mo_ev, &pending_calls, &cfg_rec, lock_id)
                .await?;

            if pending_calls.is_empty() {
                match model_resp.stop_reason {
                    // Without any text, the same request would only be cut off again.
                    ModelOutputStopReason::MaxTokens if !answered => {
                        return Err(DomainError::new(
                            ErrorCode::UpstreamUnavailable,
                            "the model used its whole output limit without answering; raise default_max_output_tokens or lower the reasoning effort",
                        ));
                    }
                    ModelOutputStopReason::MaxTokens => continue,
                    ModelOutputStopReason::ToolUse | ModelOutputStopReason::Error => {
                        return Err(DomainError::new(
                            ErrorCode::UpstreamUnavailable,
                            "provider ended without a complete response",
                        ));
                    }
                    _ => {
                        stop_reason = Some(model_resp.stop_reason);
                        break;
                    }
                }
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
                let current = self.get_agent_internal(agent.id).await?;
                if *cancel_rx.borrow() || current.state == AgentState::Archived {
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
                        stop_reason,
                    });
                }

                let prior_calls = turn_tool_calls;
                turn_tool_calls = turn_tool_calls.saturating_add(1);
                invoked_tools.push(tc.name.clone());
                current_taint = current_taint.join(current.taint_level);
                tc.taint = tc.taint.join(current_taint);
                // A provider or an earlier tool may have been in flight during
                // a live edit. Never reinterpret its arguments under another
                // definition. Return a result so the next step can replan.
                if current.current_config_id != cfg_rec.id {
                    contract_violations += 1;
                    consecutive_tool_errors += 1;
                    self.finish_tool(
                        agent,
                        &mut tc,
                        None,
                        ToolCallOutcome::Denied,
                        vec![ContentBlock::Text {
                            text: "tool configuration changed after the request".to_owned(),
                            metadata: None,
                        }],
                        None,
                    )
                    .await?;
                    continue;
                }
                // C4: Resolve permissions & enabled flag uniformly for BOTH built-in/custom AND MCP tools!
                let (tool_enabled, perm_mode) = interactions::tool_policy(compiled, &tc.name);
                // Publishing a ready custom call hands work to an external
                // executor in either mode. Apply the same escalation policy
                // as a privileged built-in before making that work visible.
                let tainted_privileged = current_taint == TaintLevel::Untrusted
                    && capability_for_tool(&tc.name).is_privileged_side_effect();
                let approval_reason = tainted_privileged.then_some(
                    "tainted context requires human approval for privileged side effect",
                );

                if tc.tool_type == ToolCallType::Custom || tc.name == "ask_question" {
                    let check = evaluate_tool_execution_guardrails(
                        &self.deps.config.default_guardrails,
                        &tc.name,
                        &tc.input,
                        prior_calls,
                        consecutive_tool_errors,
                        current_taint,
                    );
                    triggered_guardrails.extend(check.violations.iter().map(|v| v.rule_id.clone()));
                    let authorization = perm_mode.initial_state(
                        tc.caller,
                        tool_enabled && check.allowed,
                        check.require_approval || tainted_privileged,
                    );
                    if authorization == ToolCallState::Completed {
                        contract_violations += 1;
                        consecutive_tool_errors += 1;
                        self.finish_tool(
                            agent,
                            &mut tc,
                            None,
                            ToolCallOutcome::Denied,
                            vec![ContentBlock::Text {
                                text: "tool denied by current policy".to_owned(),
                                metadata: None,
                            }],
                            None,
                        )
                        .await?;
                    } else if tc.tool_type != ToolCallType::Custom {
                        match InteractionForm::question_form(&tc.input) {
                            Ok(form) => {
                                let interaction = self
                                    .open_question_interaction(agent, &mut tc, form, lock_id)
                                    .await?;
                                first_paused_interaction.get_or_insert(interaction.id);
                            }
                            Err(error) => {
                                consecutive_tool_errors += 1;
                                self.finish_tool(
                                    agent,
                                    &mut tc,
                                    None,
                                    ToolCallOutcome::Failed,
                                    vec![ContentBlock::Text {
                                        text: error.message,
                                        metadata: None,
                                    }],
                                    None,
                                )
                                .await?;
                            }
                        }
                    } else if authorization == ToolCallState::AwaitingPermission {
                        let interaction = self
                            .open_permission_interaction(agent, &mut tc, approval_reason, lock_id)
                            .await?;
                        first_paused_interaction.get_or_insert(interaction.id);
                    } else {
                        let timeout = compiled
                            .effective_tools
                            .get(&tc.name)
                            .and_then(|tool| tool.timeout_seconds);
                        if self
                            .make_custom_ready(agent, &mut tc, timeout, lock_id)
                            .await?
                        {
                            first_paused_custom_tool.get_or_insert(tc.id);
                        } else if tc.outcome == Some(ToolCallOutcome::Failed) {
                            consecutive_tool_errors += 1;
                        }
                    }
                    continue;
                }

                // Branch cleanly by optional SandboxIsolationMode
                let tool_start = Instant::now();
                let mut output = match effective_sandbox_mode {
                    SandboxIsolationMode::DualSandbox => {
                        if !tool_enabled {
                            ToolOutput::denied(format!(
                                "tool '{}' is not enabled in agent config",
                                tc.name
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
                                .evaluate_and_report_grant(
                                    &contract,
                                    &intent,
                                    perm_mode,
                                    false,
                                    prior_calls,
                                    consecutive_tool_errors,
                                    &mut triggered_guardrails,
                                )
                                .await?
                            {
                                BrokerDecision::Granted(grant) => {
                                    self.begin_tool_execution(agent, &mut tc, lock_id).await?;
                                    self.run_granted_tool(
                                        agent, compiled, &tc, &contract, &intent, &grant, cancel_rx,
                                    )
                                    .await?
                                }
                                BrokerDecision::RequireHumanApproval { reason } => {
                                    let interaction = self
                                        .open_permission_interaction(
                                            agent,
                                            &mut tc,
                                            Some(&reason),
                                            lock_id,
                                        )
                                        .await?;
                                    if first_paused_interaction.is_none() {
                                        first_paused_interaction = Some(interaction.id);
                                    }
                                    continue;
                                }
                                BrokerDecision::Denied { reason } => ToolOutput::denied(reason),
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
                            prior_calls,
                            consecutive_tool_errors,
                            current_taint,
                        );
                        for v in &gr.violations {
                            triggered_guardrails.push(v.rule_id.clone());
                        }
                        let authorization = perm_mode.initial_state(
                            tc.caller,
                            tool_enabled && gr.allowed,
                            gr.require_approval || tainted_privileged,
                        );
                        if authorization == ToolCallState::Completed {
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
                            ToolOutput::denied(reason)
                        } else if authorization == ToolCallState::AwaitingPermission {
                            let interaction = self
                                .open_permission_interaction(
                                    agent,
                                    &mut tc,
                                    approval_reason,
                                    lock_id,
                                )
                                .await?;
                            if first_paused_interaction.is_none() {
                                first_paused_interaction = Some(interaction.id);
                            }
                            continue;
                        } else {
                            self.begin_tool_execution(agent, &mut tc, lock_id).await?;
                            let raw = self
                                .dispatch_builtin_or_mcp_tool(
                                    agent,
                                    compiled,
                                    &tc,
                                    current_taint,
                                    None,
                                )
                                .await;
                            self.direct_output(raw, current_taint)
                        }
                    }
                };
                triggered_guardrails.append(&mut output.triggered);
                let outcome = output.outcome;
                // Count a denied call once in either sandbox, including
                // outbound policy denials. Ordinary tool failures are distinct.
                if outcome == ToolCallOutcome::Denied {
                    contract_violations += 1;
                }
                if outcome == ToolCallOutcome::Succeeded {
                    consecutive_tool_errors = 0;
                } else {
                    consecutive_tool_errors += 1;
                }

                // Persist taint in the same commit as the result, including
                // the worker's observation of an untrusted external failure.
                current_taint = current_taint.join(output.taint);
                current_taint = current_taint.join(artifacts::source_taint(&tc.name));
                agent.taint_level = agent.taint_level.join(current_taint);

                self.deps.metrics.record_tool_call(
                    tool_metric_label(&tc.name),
                    &format!("{outcome:?}"),
                    tool_start.elapsed().as_secs_f64(),
                );

                tc.taint = tc.taint.join(current_taint);
                self.finish_tool(agent, &mut tc, None, outcome, output.into_blocks(), None)
                    .await?;
            }

            // C3 & App H1: Pause ONLY if open interactions or non-terminal tool calls are STILL pending
            // (prevents deadlock when a human resolves an interaction while sibling tools are still running!).
            if first_paused_interaction.is_some() || first_paused_custom_tool.is_some() {
                let still_pending = self.has_pending_controls(agent).await?;
                if still_pending {
                    let summary = TurnRunSummary {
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
                        stop_reason,
                    };
                    self.save_turn_outcome(
                        agent,
                        &opening_input,
                        starting_config_id,
                        &summary,
                        lock_id,
                    )
                    .await?;
                    return Ok(summary);
                }
            }
        }

        if stop_reason.is_none() {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "turn reached the model step limit without a complete response",
            ));
        }
        let latency_ms = start.elapsed().as_millis() as u64;
        let summary = TurnRunSummary {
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
            stop_reason,
        };
        self.save_turn_outcome(agent, &opening_input, starting_config_id, &summary, lock_id)
            .await?;
        Ok(summary)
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
    ) -> DomainResult<ToolOutput> {
        // Round 3 M1 & C4: Respect live-updated disabled tools and `AlwaysDeny` permissions for
        // BOTH built-in/custom AND MCP tools even on human-approved interactions!
        let (tool_enabled, perm_mode) = interactions::tool_policy(compiled, &tc.name);
        if !tool_enabled {
            return Ok(ToolOutput::denied(format!(
                "tool '{}' is disabled in current config",
                tc.name
            )));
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
                    let mut cancel_rx = {
                        let guard = self.cancel_signals.lock().await;
                        guard
                            .get(&agent.id)
                            .map(|entry| entry.tx.subscribe())
                            .unwrap_or_else(|| watch::channel(false).1)
                    };
                    self.run_granted_tool(
                        agent,
                        compiled,
                        tc,
                        &contract,
                        &intent,
                        &grant,
                        &mut cancel_rx,
                    )
                    .await
                }
                BrokerDecision::Denied { reason }
                | BrokerDecision::RequireHumanApproval { reason } => Ok(ToolOutput::denied(reason)),
            }
        } else {
            if perm_mode == ToolPermissionMode::AlwaysDeny {
                return Ok(ToolOutput::denied(format!(
                    "tool '{}' is denied by always_deny permission",
                    tc.name
                )));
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
                return Ok(ToolOutput::denied(reason));
            }
            let raw = self
                .dispatch_builtin_or_mcp_tool(agent, compiled, tc, taint, None)
                .await;
            Ok(self.direct_output(raw, taint))
        }
    }

    async fn dispatch_builtin_or_mcp_tool(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
        tc: &ToolCallRecord,
        caller_taint: TaintLevel,
        verified_grant: Option<(&ExecutionIntent, &ExecutionGrant)>,
    ) -> DomainResult<(String, Option<serde_json::Value>, TaintLevel)> {
        if tc.name.starts_with("mcp__") {
            return self
                .external_call(agent.id, tc.id, self.dispatch_mcp(agent, compiled, tc))
                .await;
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
                        if let Ok(art) =
                            artifacts::metadata(&r, agent.org_id, agent.project_id, None)
                        {
                            let full = format!("/artifacts/{}", art.id.encode());
                            if prefix.is_empty()
                                || art.id.encode().starts_with(prefix)
                                || art.filename.as_deref().is_some_and(|f| f.contains(prefix))
                            {
                                let entry = serde_json::json!({
                                    "path": full,
                                    "filename": art.filename,
                                    "content_type": art.content_type,
                                    "size_bytes": art.size_bytes,
                                    "digest": art.digest,
                                });
                                entries.push((entry, art.taint));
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
                            entries.push((
                                serde_json::json!({
                                    "path": format!("/memory/{}/{}", store.name, f.path),
                                    "size_bytes": f.size_bytes,
                                    "digest": f.digest,
                                }),
                                TaintLevel::Trusted,
                            ));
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
                                entries.push((
                                    serde_json::json!({
                                        "path": format!("/memory/{}/{}", store.name, f.path),
                                        "size_bytes": f.size_bytes,
                                        "digest": f.digest,
                                    }),
                                    TaintLevel::Trusted,
                                ));
                            }
                        }
                    }
                }
                let total = entries.len();
                // A process on a machine chooses the names of the files it uploads.
                let mut taint = TaintLevel::Trusted;
                let paged: Vec<serde_json::Value> = entries
                    .into_iter()
                    .skip(offset)
                    .take(limit)
                    .map(|(entry, level)| {
                        taint = taint.join(level);
                        entry
                    })
                    .collect();
                let val = serde_json::json!({
                    "entries": paged,
                    "total": total,
                    "offset": offset,
                    "limit": limit,
                });
                Ok((val.to_string(), Some(val), taint))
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
                let (full_text, digest, taint) = if let Some(rest) = path.strip_prefix("/memory/") {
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
                    // A tainted agent needs human approval to write memory.
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    (text, digest, TaintLevel::Trusted)
                } else if let Some(art_id_str) = path.strip_prefix("/artifacts/") {
                    let art_id = PublicId::parse(IdKind::Artifact, art_id_str)?;
                    let art = self
                        .project_artifact(agent.org_id, agent.project_id, None, art_id)
                        .await?;
                    let bytes = self.artifact_content(&art).await?;
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    (text, art.digest, art.taint)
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
                Ok((sliced, Some(val), taint))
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
                let write = cobordum_ports::storage::MemoryFileWrite {
                    content: Bytes::copy_from_slice(content.as_bytes()),
                    expected_digest: tc
                        .input
                        .get("expected_digest")
                        .and_then(serde_json::Value::as_str),
                    force,
                    append,
                    agent_mount: Some(store_name),
                };
                let (saved_path, digest) = self
                    .secret_skill_memory
                    .write_file(store.id, rel_path, write)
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
                let mut taint = TaintLevel::Trusted;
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
                        if let Ok(art) =
                            artifacts::metadata(&r, agent.org_id, agent.project_id, None)
                        {
                            let aid = art.id.encode();
                            if target_id.is_some_and(|t| t != aid) {
                                continue;
                            }
                            let bytes = self.artifact_content(&art).await?;
                            let text = String::from_utf8_lossy(&bytes);
                            for (idx, line) in text.lines().enumerate() {
                                let line_no = idx + 1;
                                if line_no < offset_line {
                                    continue;
                                }
                                if re.is_match(line) {
                                    taint = taint.join(art.taint);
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
                } else if let Some(rest) = path.strip_prefix("/memory/") {
                    let (store_name, within) = rest.split_once('/').unwrap_or((rest, ""));
                    if !mounted.contains(store_name) {
                        return Err(DomainError::forbidden(format!(
                            "memory store '{store_name}' is not mounted on this agent"
                        )));
                    }
                    let within = match within.trim_end_matches('/') {
                        "" => None,
                        path => Some(cobordum_domain::memory::validate_memory_path(path)?),
                    };
                    if let Some(store) = self
                        .secret_skill_memory
                        .get_memory_store_by_name(agent.org_id, agent.project_id, store_name)
                        .await?
                    {
                        for mut m in self
                            .secret_skill_memory
                            .search_memory_store(
                                store.id,
                                within.as_deref(),
                                pattern,
                                case_i,
                                offset_line,
                                limit,
                            )
                            .await?
                        {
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
                                        None,
                                        pattern,
                                        case_i,
                                        offset_line,
                                        limit,
                                    )
                                    .await?
                                {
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
                Ok((val.to_string(), Some(val), taint))
            }
            "web_search" | "web_fetch" => {
                self.external_call(agent.id, tc.id, self.dispatch_web(tc))
                    .await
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
                    } else if let Some(cat) = builtin_tool(name) {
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
                let mut observed = TaintLevel::Trusted;
                if matches.len() < max_res
                    && let Some(mcp_servers) = &compiled.definition.mcp
                {
                    'mcp_loop: for (key, server) in mcp_servers {
                        let (tools, _) = self
                            .external_call(agent.id, tc.id, async {
                                Ok(self.mcp_specs(agent, key, server, true).await)
                            })
                            .await?;
                        for tool in tools {
                            if re.is_match(&tool.name) || re.is_match(&tool.description) {
                                matches.push(serde_json::json!(tool));
                                observed = TaintLevel::Untrusted;
                                if matches.len() >= max_res {
                                    break 'mcp_loop;
                                }
                            }
                        }
                    }
                }
                let val = serde_json::json!({"tools": matches});
                Ok((val.to_string(), Some(val), observed))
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

                    let effective_max_depth = compiled
                        .definition
                        .max_depth
                        .unwrap_or(DEFAULT_SUBAGENT_DEPTH);

                    // Support both `kind == "self"` and `kind == "profile"`.
                    let (base, child_profile_id) = match sub_def.kind.as_str() {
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
                            let mut prof_cfg =
                                self.get_agent_config(profile.current_config_id).await?;
                            if prof_cfg.org_id != agent.org_id
                                || prof_cfg.project_id != agent.project_id
                            {
                                return Err(DomainError::not_found(
                                    "profile config not found in project",
                                ));
                            }
                            // Enforce parent's effective_max_depth ceiling so a profile cannot increase depth beyond parent's budget.
                            let prof_max = prof_cfg
                                .compiled
                                .definition
                                .max_depth
                                .unwrap_or(DEFAULT_SUBAGENT_DEPTH);
                            prof_cfg.compiled.definition.max_depth =
                                Some(prof_max.min(effective_max_depth));
                            (prof_cfg, Some(profile.id))
                        }
                        "self" => {
                            let cfg = self.get_agent_config(agent.current_config_id).await?;
                            if &cfg.compiled != compiled {
                                return Err(DomainError::conflict(
                                    "parent configuration changed before spawn",
                                ));
                            }
                            (cfg, None)
                        }
                        other => {
                            return Err(DomainError::validation(format!(
                                "unsupported subagent kind '{other}'"
                            )));
                        }
                    };

                    let child_compiled =
                        derive_subagent_config(&base.compiled, sub_def, agent.depth + 1);
                    // A catalog rename or reuse of the old name must not
                    // retarget children that inherit the original model.
                    let inherited = &base.compiled.definition.model;
                    let requested = &child_compiled.definition.model;
                    let binding = base.configured_model_id.filter(|_| {
                        inherited.provider_config == requested.provider_config
                            && inherited.name == requested.name
                    });
                    let child_src = serde_json::to_string(&child_compiled.definition)
                        .map_err(|e| DomainError::internal(e.to_string()))?;
                    let child_cfg = self
                        .bind_agent_config(
                            agent.org_id,
                            agent.project_id,
                            &child_src,
                            ConfigSourceFormat::Json,
                            binding,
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
                        .unwrap_or(key);
                    let mut child = AgentRecord {
                        id: child_id,
                        org_id: agent.org_id,
                        project_id: agent.project_id,
                        root_agent_id: agent.root_agent_id,
                        parent_agent_id: Some(agent.id),
                        subagent_key: Some(key.to_owned()),
                        agent_profile_id: child_profile_id,
                        factory_provider_target: agent.factory_provider_target.clone(),
                        current_config_id: child_cfg.id,
                        state: AgentState::Active,
                        activity_state: AgentActivityState::Idle,
                        name: cobordum_domain::identity::generated_resource_name(
                            child_name, child_id,
                        ),
                        depth: agent.depth + 1,
                        turn_counter: 0,
                        sandbox_mode_override: agent.sandbox_mode_override,
                        taint_level: latest_caller.taint_level.join(caller_taint),
                        swarm_run_id: agent.swarm_run_id,
                        swarm_max_total_agents: agent.swarm_max_total_agents,
                        swarm_max_messages_per_agent: agent.swarm_max_messages_per_agent,
                        last_turn_failure: None,
                        created_at: now,
                        updated_at: now,
                        archived_at: None,
                    };
                    // C2: Propagate caller's persistent high-water taint into child's initial input.
                    let propagated_taint = latest_caller.taint_level.join(caller_taint);
                    let mut child_input = self.content_input(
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
                    )?;
                    self.register_agent(
                        &mut child,
                        Some((agent, compiled)),
                        Some(&mut child_input),
                    )
                    .await?;
                    (child, child_input, child_profile_id)
                };

                let child_id = child.id;
                self.dispatch_async(child_input).await;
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
                    target = self
                        .external_call(agent.id, tc.id, async {
                            while Instant::now() < deadline
                                && !self.is_agent_settled(&target).await?
                            {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                target = self.get_agent_internal(target_id).await?;
                            }
                            Ok(target)
                        })
                        .await?;
                }

                // Read backwards. Only the tail and the latest turn affect the result.
                let events = if let Some(tid) = turn_id {
                    self.deps.events.list_turn_events(target.id, tid).await?
                } else {
                    self.recent_events(target.id, limit).await?
                };
                let start_idx = events.len().saturating_sub(limit);
                let slice = &events[start_idx..];
                let messages = extract_assistant_messages(slice);

                // Reload target so we capture its latest high-water taint_level after settlement.
                target = self.get_agent_internal(target_id).await?;
                let sequence = if turn_id.is_some() {
                    events.last().map(|event| event.turn_sequence)
                } else {
                    Some(target.turn_counter)
                };
                let latest_response = sequence
                    .map(|seq| turn_output(&events, seq).0)
                    .filter(|text| !text.is_empty());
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

                // The store checks the live quota and inserts the message under one target row lock.
                let input_lock = self.get_input_lock(target.id).await;
                let inp = {
                    let _input_guard = input_lock.lock().await;
                    let fresh_target = self.get_agent_internal(target.id).await?;
                    if fresh_target.state != AgentState::Active {
                        return Err(DomainError::conflict(
                            "cannot send message to an inactive or archived agent",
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

                self.dispatch_async(inp.clone()).await;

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
                        self.archive_subtree_locked(fresh_target, now, None).await?;
                    target = archived_target;
                    cascaded_stopped_ids = desc_ids.into_iter().map(|id| id.encode()).collect();
                } else {
                    self.stop_turn(&mut target).await?;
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
            "run_command" => self.run_process(agent, compiled, tc, verified_grant).await,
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
            "read_process" | "watch_process" => {
                self.external_call(agent.id, tc.id, self.read_process(agent, tc))
                    .await
            }
            "write_process" | "stop_process" => self.control_process(agent, compiled, tc).await,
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
                    "files": skill.file_paths(),
                    "skill_md": skill.skill_md.clone().unwrap_or_default(),
                });
                let text = skill.skill_md.unwrap_or_else(|| val.to_string());
                Ok((text, Some(val), TaintLevel::Trusted))
            }
            "list_scheduled_messages" | "create_scheduled_message" | "delete_scheduled_message" => {
                self.schedule_tool(agent, tc, caller_taint).await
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
                let machine = self.provision_machine(agent, compiled, &tc.input).await?;
                let val = serde_json::json!(machine);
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
                let mut tx = self.deps.resources.begin_resource_write().await?;
                processes::lock_project(&mut *tx, agent).await?;
                let mut entry = self.audit.succeeded(
                    Some(agent.org_id),
                    Some(agent.project_id),
                    None,
                    AuditCategory::MachineDaemon,
                    "machine.deleted_by_agent",
                    Some(mid.encode()),
                    serde_json::json!({"agent_id": agent.id.encode()}),
                );
                entry.sandbox_zone = Some("agent_runtime".to_owned());
                crate::platform_service::request_machine_deletion(
                    &self.audit,
                    &self.secret_skill_memory,
                    tx,
                    agent.org_id,
                    Some(agent.project_id),
                    mid,
                    entry,
                )
                .await?;
                let val = serde_json::json!({"machine_id": mid.encode(), "deleted": true});
                Ok((val.to_string(), Some(val), TaintLevel::Trusted))
            }
            // The HTTP process artifact endpoints are not a protocol for
            // arbitrary machine filesystem access. Do not invent a process ID
            // and claim success on an action the daemon cannot perform.
            "storage_upload" | "storage_download" => Err(DomainError::new(
                ErrorCode::ServiceUnavailable,
                "machine file transfer is unavailable on this daemon protocol",
            )),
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
                for tool_name in srv.tools.keys() {
                    if srv.tool_enabled(tool_name) {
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
                    if let Ok(decrypted) = self.machine_secret(agent, sec_name).await {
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

    /// The caller has already committed the resource(s) and this exact sequence.
    async fn publish_committed_event(&self, ev: &AgentEvent) {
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
    }

    /// Describe a transition for SSE and webhooks before it commits.
    fn tool_call_update(
        &self,
        agent: &AgentRecord,
        tc: &ToolCallRecord,
        interaction: Option<&AgentInteraction>,
    ) -> ToolCallUpdateEvent {
        let ready = tc.tool_type == ToolCallType::Custom && tc.state == ToolCallState::Ready;
        // This payload is shared by SSE and webhooks. Never distribute an
        // executable copy of arguments that require redaction, or a truncated
        // copy that an external executor could mistake for the whole call.
        let input = (ready
            && tc.input.is_object()
            && tc.input.to_string().len() <= 64 * 1024
            && self.visible_tool_arguments(&tc.input, tc.taint) == tc.input)
            .then(|| tc.input.clone());
        ToolCallUpdateEvent {
            org_id: agent.org_id,
            project_id: agent.project_id,
            agent_id: agent.id,
            agent_profile_id: agent.agent_profile_id,
            parent_agent_id: agent.parent_agent_id,
            root_agent_id: agent.root_agent_id,
            tool_call_id: tc.id,
            parent_tool_call_id: None,
            state: tc.state,
            name: ready.then(|| tc.name.clone()),
            input,
            interaction_update: interaction.map(|i| InteractionUpdatePayload {
                id: i.id,
                interaction_kind: i.interaction_kind,
                state: i.state,
            }),
        }
    }

    async fn publish_tool_call_update(&self, update: &ToolCallUpdateEvent) {
        let _ = self
            .deps
            .event_bus
            .publish_agent_stream(
                update.root_agent_id,
                SseStreamEvent::ToolCallUpdate(update.clone()),
            )
            .await;
        if update.agent_id != update.root_agent_id {
            let _ = self
                .deps
                .event_bus
                .publish_agent_stream(
                    update.agent_id,
                    SseStreamEvent::ToolCallUpdate(update.clone()),
                )
                .await;
        }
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
            if let Err(error) = self.stop_turn(&mut agent).await {
                tracing::warn!(agent_id = %agent.id, %error, "could not cancel swarm agent");
            }
        }
    }

    async fn is_agent_settled(&self, agent: &AgentRecord) -> DomainResult<bool> {
        if agent.state != AgentState::Active {
            return Ok(true);
        }
        match agent.activity_state {
            AgentActivityState::Archived => return Ok(true),
            AgentActivityState::Running => return Ok(false),
            AgentActivityState::Idle => {
                if self
                    .has_pending_received_inputs(agent.org_id, agent.project_id, agent.id)
                    .await?
                {
                    return Ok(false);
                }
            }
            AgentActivityState::WaitingOnInteraction => {
                // A genuine pause is settled, but a continuation may already
                // have been queued by the final tool completion.
                if self.next_runnable_input(agent.id).await?.is_some() {
                    return Ok(false);
                }
            }
        }
        // The worker consumes its input and starts a turn atomically. An idle
        // snapshot taken before that claim and an empty queue read after it
        // do not describe the same state. Retry even if the worker has
        // already finished, so callers see its new response and descendants.
        let current = self.get_agent_internal(agent.id).await?;
        Ok(current.turn_counter == agent.turn_counter
            && current.activity_state == agent.activity_state
            && current.state == agent.state)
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

    /// Walk the append-only tail in descending order. The first page fixes
    /// the upper bound. Older pages are exclusive and cannot see later
    /// appends. Keep scanning past checkpoints until the caller's boundary.
    async fn reverse_event_search<T>(
        &self,
        agent: PublicId,
        mut visit: impl FnMut(AgentEvent) -> Option<T>,
    ) -> DomainResult<Option<T>> {
        let mut before = 0;
        loop {
            let window = cobordum_domain::events::EventWindow::new(None, Some(before), Some(16))?;
            let page = self.deps.events.page_events(agent, None, window).await?;
            if let Some(value) = page.data.into_iter().rev().find_map(&mut visit) {
                return Ok(Some(value));
            }
            let Some(next) = page.next_before_sequence else {
                return Ok(None);
            };
            before = next;
        }
    }

    async fn list_agent_events_after(
        &self,
        agent_id: PublicId,
        mut after_seq: i64,
    ) -> DomainResult<Vec<AgentEvent>> {
        const PAGE_SIZE: usize = 500;
        let mut all = Vec::new();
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
        let agent = self.get_agent_internal(agent_id).await?;
        let (response, _) = self.latest_turn_output(&agent).await?;
        Ok((!response.is_empty()).then_some(response))
    }

    /// The turn counter advances before input admission. A blocked input
    /// can leave no opening event, so the latest recorded turn alone cannot
    /// identify this attempt.
    pub async fn latest_turn_output(
        &self,
        agent: &AgentRecord,
    ) -> DomainResult<(String, Option<ModelOutputStopReason>)> {
        let events = self.recent_events(agent.id, 0).await?;
        Ok(turn_output(&events, agent.turn_counter))
    }

    /// At least this many of the newest events, in order, reaching back to the
    /// last opening event. Nothing before it affects the latest turn's output.
    async fn recent_events(
        &self,
        agent: PublicId,
        at_least: usize,
    ) -> DomainResult<Vec<AgentEvent>> {
        let mut events = Vec::new();
        let mut opened = false;
        self.reverse_event_search(agent, |event| {
            opened |= event.is_opening_event;
            events.push(event);
            (opened && events.len() >= at_least).then_some(())
        })
        .await?;
        events.reverse();
        Ok(events)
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

    async fn next_received_input_fifo(
        &self,
        agent: &AgentRecord,
    ) -> DomainResult<Option<AgentInputRecord>> {
        let waiting = agent.activity_state == AgentActivityState::WaitingOnInteraction;
        let selection = if waiting {
            PendingInputs::Response(agent.turn_counter)
        } else {
            PendingInputs::Received
        };
        let mut received: Vec<AgentInputRecord> = self
            .deps
            .resources
            .pending_inputs(agent.org_id, agent.project_id, agent.id, selection)
            .await?
            .into_iter()
            .filter_map(|r| serde_json::from_value::<AgentInputRecord>(r.payload).ok())
            .filter(|input| (input.input_kind == AgentInputKind::InteractionResponse) == waiting)
            .collect();
        // HTTP M1: Steering inputs preempt queued inputs; tie-break by explicit backlog_order then created_at.
        received.sort_by_key(|i| {
            (
                i.delivery_mode != AgentInputDeliveryMode::Steering,
                i.backlog_order,
                i.created_at,
                i.id.encode(),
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
        Ok(!self
            .deps
            .resources
            .pending_inputs(org_id, project_id, agent_id, PendingInputs::Received)
            .await?
            .is_empty())
    }

    /// Local dispatch after the role check in dispatch_async. Each active
    /// worker rechecks the queue after releasing its current lease.
    async fn dispatch_queued_input_safely(&self, agent_id: PublicId, inp: AgentInputRecord) {
        match self.run_agent_turn(agent_id, inp.clone()).await {
            Ok(_) => {}
            Err(err) if err.code == ErrorCode::Conflict => {
                // Retry once if the worker releases its lease without draining.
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
            .filter(|g| g.state.as_deref() == Some("active") && g.payload["enabled"] != false)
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
            .filter(|g| g.state.as_deref() == Some("active") && g.payload["enabled"] != false)
            .filter_map(|g| {
                g.parent_id.or_else(|| {
                    g.payload
                        .get("machine_pool_id")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
            })
            .collect();
        let sources = compiled
            .definition
            .machine_sources
            .as_deref()
            .unwrap_or_default();
        let scoped_pools: BTreeSet<_> = self
            .deps
            .resources
            .list(
                crate::platform_service::KIND_MACHINE_POOL,
                Some(&oid_s),
                None,
                None,
                false,
            )
            .await?
            .into_iter()
            .filter(|row| {
                row.payload["id"] == row.id
                    && row.payload["org_id"] == oid_s
                    && (sources.is_empty()
                        || sources.iter().any(|source| {
                            source.machine_pool_name.as_deref().is_some_and(|name| {
                                row.name.as_deref() == Some(name) && row.payload["name"] == name
                            })
                        }))
            })
            .map(|row| row.id)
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
            .filter(|_| !sources.is_empty());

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
                if m.org_id != agent.org_id
                    || r.id != m.id.encode()
                    || m.owner_agent_id.is_some_and(|id| id != agent.id)
                    || r.project_id
                        .as_ref()
                        .is_some_and(|project| project != &pid_s)
                    || matches!(
                        m.status,
                        MachineStatus::Provisioning
                            | MachineStatus::Deleting
                            | MachineStatus::Deleted
                    )
                    || (m.kind == MachineKind::Pool && r.project_id.as_ref() != Some(&pid_s))
                    || (m.kind == MachineKind::Pool
                        && !m.machine_pool_id.is_some_and(|id| {
                            scoped_pools.contains(&id.encode())
                                && granted_pools.contains(&id.encode())
                        }))
                {
                    continue;
                }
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
            .filter(|g| g.state.as_deref() == Some("active") && g.payload["enabled"] != false)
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
            .filter(|r| r.payload["id"] == r.id && r.payload["name"].as_str() == r.name.as_deref())
            .filter_map(|r| serde_json::from_value::<MachinePool>(r.payload).ok())
            .filter(|p| {
                p.org_id == agent.org_id
                    && granted_pool_ids.contains(&p.id.encode())
                    && compiled
                        .definition
                        .machine_sources
                        .as_ref()
                        .is_none_or(|sources| {
                            sources.is_empty()
                                || sources.iter().any(|source| {
                                    source.machine_pool_name.as_ref() == Some(&p.name)
                                })
                        })
            })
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

const CONTINUE_CUT_OFF_ANSWER: &str = "Your answer was cut off at the output limit. Continue exactly where it stopped, without repeating or explaining anything.";

fn build_messages_from_events(events: &[AgentEvent]) -> Vec<ModelChatMessage> {
    let mut msgs = Vec::new();
    let mut tool_calls = BTreeMap::new();
    let last_edit = events
        .iter()
        .rev()
        .find(|ev| {
            matches!(
                ev.payload,
                AgentEventPayload::AgentInput {
                    input_kind: AgentInputKind::ConfigChange,
                    ..
                }
            )
        })
        .map_or(0, |ev| ev.sequence);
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
    let mut cut_off = false;
    if let Some((_, _, summary)) = latest_cp {
        // Summaries may quote user and tool content. Keep them out of the system
        // instruction, and preserve them on transports without a system role.
        msgs.push(history::summary_message(summary));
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
                if !text.trim().is_empty() {
                    msgs.push(ModelChatMessage::User { content: text });
                    cut_off = false;
                }
            }
            AgentEventPayload::ModelOutput {
                content_blocks,
                stop_reason,
                ..
            } => {
                let mut text = String::new();
                let mut tcs = Vec::new();
                for b in content_blocks {
                    match b {
                        ContentBlock::Text { text: t, .. } => text.push_str(t),
                        ContentBlock::ToolCall {
                            tool_call_id,
                            name,
                            input,
                            metadata,
                            ..
                        } => {
                            // Provider protocols correlate both halves by the
                            // original call ID. Older logs only have our ID.
                            let provider_call_id = metadata
                                .as_ref()
                                .and_then(|meta| meta["provider_call_id"].as_str())
                                .filter(|id| !id.trim().is_empty())
                                .map(str::to_owned)
                                .unwrap_or_else(|| tool_call_id.encode());
                            tool_calls.insert(
                                *tool_call_id,
                                (name.clone(), provider_call_id.clone(), ev.sequence),
                            );
                            tcs.push(cobordum_ports::model_provider::ModelToolCallRequest {
                                provider_call_id,
                                name: name.clone(),
                                arguments: input.clone(),
                            });
                        }
                        _ => {}
                    }
                }
                // A refusal or an answer cut off while thinking has neither.
                // Providers reject an empty message on every later turn.
                if !text.trim().is_empty() || !tcs.is_empty() {
                    cut_off = *stop_reason == ModelOutputStopReason::MaxTokens;
                    msgs.push(ModelChatMessage::Assistant {
                        content: text,
                        tool_calls: tcs,
                    });
                }
            }
            AgentEventPayload::ToolResult {
                tool_call_id,
                content_blocks,
                ..
            } => {
                let (name, provider_call_id, issued) = tool_calls
                    .remove(tool_call_id)
                    .unwrap_or_else(|| ("tool".to_owned(), tool_call_id.encode(), 0));
                // Search results carry whole schemas, including those from MCP.
                // A live edit can reuse the same name for a different endpoint
                // or schema. Ask the model to discover tools again in that case.
                let text = if name == "tool_search" && issued <= last_edit {
                    "Tool configuration changed. Run tool_search again.".to_owned()
                } else {
                    interactions::model_result_text(content_blocks)
                };
                msgs.push(ModelChatMessage::Tool {
                    tool_call_id: provider_call_id,
                    tool_name: name,
                    content: text,
                });
            }
            AgentEventPayload::ContextCheckpoint { .. } => {}
            _ => {}
        }
    }
    // Current Claude models reject a request that ends with their own message.
    if cut_off {
        msgs.push(ModelChatMessage::User {
            content: CONTINUE_CUT_OFF_ANSWER.to_owned(),
        });
    }
    msgs
}

fn resolve_mcp_tool_policy(
    compiled: &CompiledAgentConfig,
    tool_name: &str,
) -> Option<(bool, ToolPermissionMode)> {
    let rest = tool_name.strip_prefix("mcp__")?;
    let (server_key, remote_tool) = rest.split_once("__")?;
    if server_key.is_empty()
        || remote_tool.is_empty()
        || remote_tool.contains('*')
        || remote_tool
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let srv = compiled.definition.mcp.as_ref()?.get(server_key)?;
    let perm = srv
        .tools
        .get(remote_tool)
        .and_then(|tool| tool.permission.as_ref())
        .or(srv.permission.as_ref())
        .map_or(ToolPermissionMode::MCP_DEFAULT, |p| p.mode);
    Some((srv.tool_enabled(remote_tool), perm))
}

/// Keep search results available while the corresponding tool result is in
/// context, including a new lease after a pause. Revalidate each entry against
/// the current configuration before restoring it.
fn load_deferred_tools(compiled: &CompiledAgentConfig, request: &mut ModelInvokeRequest) {
    let mut names: BTreeSet<String> = request.tools.iter().map(|spec| spec.name.clone()).collect();
    // Discovery is available only when this specific request permits tools.
    // In particular, history cannot re-enable tools on the final model step.
    if !names.contains("tool_search") {
        return;
    }
    for message in request.messages.iter().rev() {
        let ModelChatMessage::Tool {
            tool_name, content, ..
        } = message
        else {
            continue;
        };
        if tool_name != "tool_search" {
            continue;
        }
        #[derive(Deserialize)]
        struct SearchResult {
            tools: Vec<ModelToolSpec>,
        }
        let Ok(found) = serde_json::from_str::<SearchResult>(content) else {
            continue;
        };
        for tool in found.tools {
            let enabled = if let Some((server, name)) = tool
                .name
                .strip_prefix("mcp__")
                .and_then(|n| n.split_once("__"))
            {
                compiled
                    .definition
                    .mcp
                    .as_ref()
                    .and_then(|servers| servers.get(server))
                    .is_some_and(|srv| srv.tool_enabled(name) && srv.tool_deferred(name))
            } else {
                compiled
                    .effective_tools
                    .get(&tool.name)
                    .is_some_and(|entry| entry.deferred && entry.enabled.unwrap_or(true))
            };
            if enabled && names.insert(tool.name.clone()) {
                request.tools.push(tool);
            }
        }
    }
}

fn build_model_tool_specs(compiled: &CompiledAgentConfig) -> Vec<ModelToolSpec> {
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
        } else if let Some(cat) = builtin_tool(name) {
            specs.push(ModelToolSpec {
                name: name.clone(),
                description: cat.description.to_owned(),
                input_schema: cat.input_schema.clone(),
            });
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
        let result = self
            .execute_with_grant_internal(contract, intent, grant)
            .await?;
        self.publish_standalone_receipt(contract, grant, result)
            .await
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

/// Reconstruct the terminal output of this attempt, preserving only
/// preceding MaxTokens fragments. In particular, a tool preamble is not the
/// final answer to an empty EndTurn, a pause, or a failed follow-up call.
pub fn turn_output(
    events: &[AgentEvent],
    sequence: i64,
) -> (String, Option<ModelOutputStopReason>) {
    let Some(opening) = events.iter().rposition(|event| event.is_opening_event) else {
        return (String::new(), None);
    };
    if events[opening].turn_sequence != sequence {
        return (String::new(), None);
    }
    let mut response = String::new();
    let mut reason = None;
    for event in &events[opening..] {
        match &event.payload {
            AgentEventPayload::AgentInput {
                control_type: Some(AgentControlType::CancelCurrent),
                ..
            } => return (String::new(), None),
            AgentEventPayload::ModelOutput {
                content_blocks,
                stop_reason,
                ..
            } => {
                if reason != Some(ModelOutputStopReason::MaxTokens) {
                    response.clear();
                }
                for block in content_blocks {
                    if let ContentBlock::Text { text, .. } = block {
                        response.push_str(text);
                    }
                }
                reason = Some(*stop_reason);
            }
            _ => {}
        }
    }
    if matches!(
        reason,
        Some(
            ModelOutputStopReason::ToolUse
                | ModelOutputStopReason::MaxTokens
                | ModelOutputStopReason::Error
        )
    ) {
        response.clear();
    }
    (response, reason)
}

/// Extract nonblank assistant messages in ascending event sequence for one
/// agent. Max-token continuations of a turn join across page boundaries.
fn extract_assistant_messages(events: &[AgentEvent]) -> Vec<String> {
    let mut messages: Vec<String> = Vec::new();
    let mut continuing = None;
    for event in events {
        if let AgentEventPayload::ModelOutput {
            content_blocks,
            stop_reason,
            ..
        } = &event.payload
        {
            let text = content_blocks
                .iter()
                .filter_map(|block| match block {
                    ContentBlock::Text { text, .. } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            if continuing == Some(event.turn_id)
                && let Some(partial) = messages.last_mut()
            {
                partial.push_str(&text);
            } else if !text.trim().is_empty() {
                messages.push(text);
            } else {
                continuing = None;
                continue;
            }
            continuing =
                (*stop_reason == ModelOutputStopReason::MaxTokens).then_some(event.turn_id);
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
