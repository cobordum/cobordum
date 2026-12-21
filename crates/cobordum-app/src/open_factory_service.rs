//! Open Factory Spec (OFS v0.2.0) Execution, Scoring, Benchmarking & Automation Service.
//!
//! Strict Hexagonal Purity: contains ZERO `std::env` or `std::fs` calls.
//! All directory trees, imported shared sources, and local ephemeral secrets are loaded by
//! driving adapters (CLI or HTTP) via `FactoryTreeLoaderPort` before invoking this service.

use crate::agent_runtime_service::AgentRuntimeService;
use crate::audit_service::AuditService;
use crate::context::AppDeps;
use crate::platform_service::PlatformService;
use crate::secret_skill_memory_service::SecretSkillMemoryService;
use bytes::Bytes;
use cobordum_domain::agent_config::{
    AgentConfigDefinition, AgentModelConfig, ConfigSourceFormat, MemoryStoreAccess,
    MemoryStoreAttachment, ModelReasoningConfig,
};
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::events::ContentBlock;
use cobordum_domain::open_factory::{
    AutomationTarget, BenchmarkConfiguration, BenchmarkTarget, CompiledAutomation,
    CompiledBlueprintEdge, CompiledHarness, CompiledOpenFactory, CompiledScope, CompiledScorer,
    CompiledStage, CompiledStageBody, CompiledWorker, ExecutionSelection, GateEvaluationStatus,
    HookRuntimeOutcome, HookSource, OpenFactoryBundle, PromptParamValue, ScorerTarget,
    ScorerVerdict, WebhookAuthMode, canonical_worker_key, check_blueprint_transition_budget,
    evaluate_blueprint_gate_pause, evaluate_effective_hooks, evaluate_scorer_classification,
    match_automation_triggers, resolve_compiled_worker, validate_hook_runtime_capabilities,
};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext};
use cobordum_domain::sandbox_contract::{SandboxIsolationMode, TaintLevel};
use cobordum_domain::secret::SecretOwnerKind;
use cobordum_domain::swarm::merge_sandbox_mode;
use cobordum_ports::model_provider::{ModelChatMessage, ModelInvokeRequest};
use hmac::{Hmac, KeyInit as _, Mac};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;
use subtle::ConstantTimeEq as _;

type HmacSha256 = Hmac<Sha256>;

/// Hard fan-out cap on matched automations executed per single trigger event.
pub const MAX_TRIGGERED_AUTOMATIONS_PER_EVENT: usize = 16;

/// Hard fan-out cap on total `(configurations * tasks)` executions in a single benchmark run.
pub const MAX_BENCHMARK_TOTAL_RUNS: usize = 64;

/// Maximum compiled regex memory & DFA budget for hook pattern evaluation (64 KiB).
const HOOK_REGEX_SIZE_LIMIT: usize = 64 * 1024;

// =============================================================================
// Public DTOs (every public type implements Debug)
// =============================================================================

/// Request to execute an Open Factory Spec (OFS v0.2.0) run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OpenFactoryRunRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<String>,
    /// Human gate answers keyed by `"<stage>:<gate>"` or `"<gate>"`.
    #[serde(default)]
    pub gate_answers: BTreeMap<String, String>,
    #[serde(default)]
    pub run_scorers: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_transitions: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_config: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_mode: Option<SandboxIsolationMode>,
    /// Optional explicit actions/commands to evaluate against OFS hook policies pre-execution.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hook_context_commands: Vec<String>,
    /// Optional initial taint level (defaults to `Trusted`; external triggers force `Untrusted`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_taint: Option<TaintLevel>,
}

/// Terminal or paused status of a factory run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenFactoryRunStatus {
    Completed,
    PausedOnGate,
    PausedOnToolApproval,
}

/// Metadata returned when a blueprint pauses on an unanswered human gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingHumanGate {
    pub stage: String,
    pub gate: String,
    pub prompt: String,
    pub outputs: String,
    pub interaction_id: PublicId,
}

/// Execution telemetry for a single stage or direct worker invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageExecutionRecord {
    pub stage: String,
    pub worker: String,
    pub execution_mode: String,
    pub agent_id: PublicId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_agent_id: Option<PublicId>,
    pub output: String,
    pub taint_level: TaintLevel,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invoked_tools: Vec<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub latency_ms: u64,
}

/// Result of running one LLM-as-a-judge OFS scorer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScorerRunResult {
    pub scorer_slug: String,
    pub scorer_name: String,
    pub target: ScorerTarget,
    pub verdict: ScorerVerdict,
    pub rationale: String,
    pub model: String,
}

/// Complete report for an Open Factory execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenFactoryRunReport {
    pub factory_name: String,
    pub effective_hash: String,
    pub status: OpenFactoryRunStatus,
    pub sandbox_mode: SandboxIsolationMode,
    pub entry_point: String,
    pub stages: Vec<StageExecutionRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_gate: Option<PendingHumanGate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_tool_interaction: Option<PublicId>,
    pub final_output: String,
    pub transitions_taken: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scorers: Vec<ScorerRunResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hook_diagnostics: Vec<String>,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_latency_ms: u64,
}

/// Request to execute an OFS benchmark suite across its declared configurations.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BenchmarkRunRequest {
    pub suite: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_config: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_mode: Option<SandboxIsolationMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_transitions: Option<u32>,
    #[serde(default)]
    pub gate_answers: BTreeMap<String, String>,
}

/// Result of replaying a single benchmark task under one configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkTaskRunResult {
    pub task_slug: String,
    pub task_title: String,
    pub passed: bool,
    pub score: f64,
    pub run_status: OpenFactoryRunStatus,
    pub final_output: String,
    pub correctness_rationale: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scorers: Vec<ScorerRunResult>,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub latency_ms: u64,
}

/// Aggregated results for one named benchmark configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkConfigResult {
    pub configuration_name: String,
    pub tasks: Vec<BenchmarkTaskRunResult>,
    pub passed_tasks: usize,
    pub total_tasks: usize,
    pub pass_rate: f64,
    pub mean_score: f64,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_latency_ms: u64,
}

/// Complete comparative report for an OFS benchmark suite run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkRunReport {
    pub factory_name: String,
    pub effective_hash: String,
    pub suite_slug: String,
    pub suite_name: String,
    pub configurations: Vec<BenchmarkConfigResult>,
    pub total_latency_ms: u64,
}

/// Request to trigger matching OFS automations (with optional webhook authentication).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct AutomationTriggerRequest {
    pub provider: String,
    pub event: String,
    #[serde(default)]
    pub payload: serde_json::Map<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_body: Option<String>,
    /// Optional secret override strictly for local ephemeral CLI testing (NEVER set by HTTP routes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_secret_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_config: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_mode: Option<SandboxIsolationMode>,
    #[serde(default)]
    pub run_scorers: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_transitions: Option<u32>,
    #[serde(default)]
    pub gate_answers: BTreeMap<String, String>,
}

impl std::fmt::Debug for AutomationTriggerRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutomationTriggerRequest")
            .field("provider", &self.provider)
            .field("event", &self.event)
            .field("payload", &self.payload)
            .field("webhook_name", &self.webhook_name)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("signature_header", &self.signature_header)
            .field("raw_body_len", &self.raw_body.as_ref().map(String::len))
            .field(
                "webhook_secret_override",
                &self.webhook_secret_override.as_ref().map(|_| "[REDACTED]"),
            )
            .field("provider_config", &self.provider_config)
            .field("sandbox_mode", &self.sandbox_mode)
            .field("run_scorers", &self.run_scorers)
            .field("max_transitions", &self.max_transitions)
            .field("gate_answers", &self.gate_answers)
            .finish()
    }
}

/// Execution result of a single matched automation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchedAutomationRun {
    pub automation_name: String,
    pub report: OpenFactoryRunReport,
}

/// Complete report for an automation trigger evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutomationTriggerReport {
    pub factory_name: String,
    pub provider: String,
    pub event: String,
    pub webhook_verified: bool,
    pub matched_automations: Vec<String>,
    pub runs: Vec<MatchedAutomationRun>,
}

// =============================================================================
// Internal Execution State
// =============================================================================

#[derive(Debug, Clone)]
struct ProvisionedWorker {
    config_id: PublicId,
    profile_id: PublicId,
    model_name: String,
}

#[derive(Debug)]
struct FactoryExecState<'a> {
    ctx: &'a AuthContext,
    org_id: PublicId,
    project_id: PublicId,
    compiled: &'a CompiledOpenFactory,
    bundle: &'a OpenFactoryBundle,
    req: &'a OpenFactoryRunRequest,
    effective_sandbox: SandboxIsolationMode,
    provider_config: String,
    provisioned_workers: BTreeMap<String, ProvisionedWorker>,
    stages: Vec<StageExecutionRecord>,
    recorded_gates: BTreeMap<String, String>,
    hook_diagnostics: Vec<String>,
    transitions_taken: u32,
    pending_gate: Option<PendingHumanGate>,
    paused_tool_interaction: Option<PublicId>,
    last_output: String,
    initial_prompt_consumed: bool,
    initial_prompt: String,
    extra_input_tokens: u64,
    extra_output_tokens: u64,
}

#[derive(Debug, Deserialize)]
struct HookPolicyRule {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    decision: Option<String>,
    #[serde(default)]
    deny_patterns: Vec<String>,
    #[serde(default)]
    ask_patterns: Vec<String>,
    #[serde(default)]
    match_workers: Vec<String>,
}

// =============================================================================
// Service Implementation
// =============================================================================

#[derive(Clone)]
pub struct OpenFactoryService {
    deps: Arc<AppDeps>,
    audit: AuditService,
    agent_runtime: AgentRuntimeService,
    secret_skill_memory: SecretSkillMemoryService,
    #[allow(dead_code)]
    platform: PlatformService,
}

impl std::fmt::Debug for OpenFactoryService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenFactoryService").finish()
    }
}

impl OpenFactoryService {
    pub fn new(
        deps: Arc<AppDeps>,
        audit: AuditService,
        agent_runtime: AgentRuntimeService,
        secret_skill_memory: SecretSkillMemoryService,
        platform: PlatformService,
    ) -> Self {
        Self {
            deps,
            audit,
            agent_runtime,
            secret_skill_memory,
            platform,
        }
    }

    /// Executes an Open Factory Spec (OFS v0.2.0) run (blueprint, stage, automation, or worker).
    pub async fn run_factory(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        compiled: &CompiledOpenFactory,
        bundle: &OpenFactoryBundle,
        req: OpenFactoryRunRequest,
    ) -> DomainResult<OpenFactoryRunReport> {
        self.run_factory_internal(ctx, org_id, project_id, compiled, bundle, req, None)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_factory_internal(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        compiled: &CompiledOpenFactory,
        bundle: &OpenFactoryBundle,
        req: OpenFactoryRunRequest,
        reused_workers: Option<&BTreeMap<String, ProvisionedWorker>>,
    ) -> DomainResult<OpenFactoryRunReport> {
        let started = Instant::now();

        // 1. Authorization checks upfront
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;

        // 2. Upgrade-only SandboxIsolationMode merge (`x-cobordum.sandboxMode` + req + config)
        let manifest_sandbox = parse_x_cobordum_sandbox_mode(compiled)?;
        let merged_req_manifest = merge_sandbox_mode(req.sandbox_mode, manifest_sandbox);
        let effective_sandbox =
            merge_sandbox_mode(merged_req_manifest, Some(self.deps.config.sandbox_mode))
                .unwrap_or(self.deps.config.sandbox_mode);

        // 3. Resolve provider config name (`req.provider_config` > `x-cobordum.defaultProvider` > `"local-ollama"`)
        let provider_config = resolve_provider_config(compiled, req.provider_config.as_deref());

        // 4. Resolve optional automation overrides (if `req.automation` is specified)
        let mut effective_compiled_owned: Option<CompiledOpenFactory> = None;
        let mut automation_target: Option<&CompiledAutomation> = None;
        if let Some(auto_name) = req.automation.as_deref() {
            let automation = compiled.automations.get(auto_name).ok_or_else(|| {
                DomainError::not_found(format!("automation '{auto_name}' not found in factory"))
            })?;
            if !automation.enabled {
                return Err(DomainError::validation(format!(
                    "automation '{auto_name}' is disabled"
                )));
            }
            automation_target = Some(automation);
            if let AutomationTarget::Worker { worker } = &automation.target {
                let mut cloned = compiled.clone();
                let canon_key = canonical_worker_key(&cloned, worker);
                if let Some(w) = cloned.workers.get_mut(&canon_key) {
                    if let Some(exec) = &automation.execution {
                        w.execution = Some(exec.clone());
                    }
                    if let Some(runner) = &automation.runner {
                        w.runner = Some(runner.clone());
                    }
                    // Respect explicit empty `secrets: []` / `mcpServers: {}` overrides!
                    if let Some(secs) = &automation.secrets_override {
                        w.secrets = secs.clone();
                    }
                    if let Some(mcps) = &automation.mcp_servers_override {
                        w.mcp_servers = mcps.clone();
                    }
                    if !automation.effective_required_repos.is_empty() {
                        w.required_repos = automation.effective_required_repos.clone();
                    }
                }
                effective_compiled_owned = Some(cloned);
            }
        }
        let active_compiled = effective_compiled_owned.as_ref().unwrap_or(compiled);

        // 5. Scope pre-flight OFS Hook Capability Validation strictly to affected workers for this run
        //    (OFS SPEC §4: fails closed on unsupported hook format even when `strict == false`).
        let affected_workers = collect_affected_workers(active_compiled, automation_target, &req)?;
        for worker_key in &affected_workers {
            let worker = resolve_compiled_worker(active_compiled, worker_key).ok_or_else(|| {
                DomainError::not_found(format!("worker '{worker_key}' not found in factory"))
            })?;
            validate_hook_runtime_capabilities(
                &worker.worker_hooks,
                &active_compiled.effective_factory_hooks,
            )?;
        }

        // Compose initial prompt (applying automation prompt if specified)
        let initial_prompt = match (automation_target, req.message.as_deref()) {
            (Some(auto), Some(msg)) if !msg.trim().is_empty() => {
                format!("{}\n\n[Trigger Input]\n{}", auto.prompt.trim(), msg.trim())
            }
            (Some(auto), _) => auto.prompt.trim().to_owned(),
            (None, Some(msg)) => msg.trim().to_owned(),
            (None, None) => format!(
                "Execute factory '{}' according to your instructions.",
                active_compiled.manifest.name
            ),
        };

        // 6. Provision or reuse workspace memory store (`factory-<slug>-workspace`),
        //    skills (worker overrides factory), and worker profiles/configs.
        let workspace_store_name = format!(
            "factory-{}-workspace",
            to_kebab_slug(&active_compiled.manifest.name)
        );
        if self
            .secret_skill_memory
            .get_memory_store_by_name(org_id, project_id, &workspace_store_name)
            .await?
            .is_none()
        {
            self.secret_skill_memory
                .create_memory_store(
                    ctx,
                    org_id,
                    project_id,
                    &workspace_store_name,
                    &format!(
                        "Open Factory '{}' workspace memory",
                        active_compiled.manifest.name
                    ),
                    MemoryStoreAccess::ReadWrite,
                )
                .await?;
        }

        // Only reuse pre-provisioned workers when no automation per-run worker overrides modified `compiled`.
        let provisioned_workers = match (reused_workers, effective_compiled_owned.is_some()) {
            (Some(existing), false) => existing.clone(),
            _ => {
                let run_short = &self.deps.ids.next_uuid().to_string()[..8];
                self.provision_factory_workers(
                    ctx,
                    org_id,
                    project_id,
                    active_compiled,
                    &workspace_store_name,
                    &provider_config,
                    run_short,
                )
                .await?
            }
        };

        let initial_taint = req.initial_taint.unwrap_or(TaintLevel::Trusted);

        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Agent,
                "open_factory.run_started",
                Some(active_compiled.effective_hash.clone()),
                AuditOutcome::Allowed,
                Some("open_factory_service"),
                serde_json::json!({
                    "factory_name": active_compiled.manifest.name,
                    "sandbox_mode": effective_sandbox,
                    "initial_taint": initial_taint,
                    "stage": req.stage,
                    "automation": req.automation,
                    "worker": req.worker,
                    "run_scorers": req.run_scorers,
                }),
            )
            .await;

        let mut state = FactoryExecState {
            ctx,
            org_id,
            project_id,
            compiled: active_compiled,
            bundle,
            req: &req,
            effective_sandbox,
            provider_config: provider_config.clone(),
            provisioned_workers,
            stages: Vec::new(),
            // Strictly start empty; gates are recorded ONLY when opened and satisfied!
            recorded_gates: BTreeMap::new(),
            hook_diagnostics: Vec::new(),
            transitions_taken: 0,
            pending_gate: None,
            paused_tool_interaction: None,
            last_output: String::new(),
            initial_prompt_consumed: false,
            initial_prompt,
            extra_input_tokens: 0,
            extra_output_tokens: 0,
        };

        // 7. Determine entry mode & execute; record `open_factory.run_failed` if execution errors.
        let exec_res: DomainResult<String> = async {
            if let Some(auto) = automation_target {
                match &auto.target {
                    AutomationTarget::Worker { worker } => {
                        let canon = canonical_worker_key(active_compiled, worker);
                        self.execute_direct_worker(
                            &mut state,
                            &canon,
                            &format!("automation:{}", auto.name),
                            initial_taint,
                        )
                        .await?;
                        Ok(format!("automation:{}:worker:{canon}", auto.name))
                    }
                    AutomationTarget::Stage { stage } => {
                        self.execute_from_stage(&mut state, stage, initial_taint)
                            .await?;
                        Ok(format!("automation:{}:stage:{stage}", auto.name))
                    }
                }
            } else if let Some(stage_name) = req.stage.as_deref() {
                self.execute_from_stage(&mut state, stage_name, initial_taint)
                    .await?;
                Ok(format!("stage:{stage_name}"))
            } else if let Some(worker_name) = req.worker.as_deref() {
                let canon = canonical_worker_key(active_compiled, worker_name);
                self.execute_direct_worker(&mut state, &canon, &canon, initial_taint)
                    .await?;
                Ok(format!("worker:{canon}"))
            } else if let Some(blueprint) = &active_compiled.blueprint {
                let canon_root_worker =
                    canonical_worker_key(active_compiled, &blueprint.root.worker);
                self.execute_scope(&mut state, &blueprint.root, None, None, initial_taint)
                    .await?;
                Ok(format!("blueprint:{canon_root_worker}"))
            } else {
                let foreman =
                    canonical_worker_key(active_compiled, &active_compiled.foreman_worker);
                self.execute_direct_worker(&mut state, &foreman, &foreman, initial_taint)
                    .await?;
                Ok(format!("foreman:{foreman}"))
            }
        }
        .await;

        let entry_point = match exec_res {
            Ok(ep) => ep,
            Err(err) => {
                let _ = self
                    .audit
                    .record(
                        Some(org_id),
                        Some(project_id),
                        Some(ctx.principal_id),
                        AuditCategory::Agent,
                        "open_factory.run_failed",
                        Some(active_compiled.effective_hash.clone()),
                        AuditOutcome::Failed,
                        Some("open_factory_service"),
                        serde_json::json!({
                            "factory_name": active_compiled.manifest.name,
                            "error_code": format!("{:?}", err.code),
                            "error": err.message,
                            "stages_executed": state.stages.len(),
                            "transitions_taken": state.transitions_taken,
                        }),
                    )
                    .await;
                return Err(err);
            }
        };

        let status = if state.pending_gate.is_some() {
            OpenFactoryRunStatus::PausedOnGate
        } else if state.paused_tool_interaction.is_some() {
            OpenFactoryRunStatus::PausedOnToolApproval
        } else {
            OpenFactoryRunStatus::Completed
        };

        // 8. Run LLM-as-a-judge scorers when completed and `req.run_scorers` is true
        let mut scorer_results = Vec::new();
        if req.run_scorers && status == OpenFactoryRunStatus::Completed {
            match self
                .run_matching_scorers(
                    ctx,
                    org_id,
                    project_id,
                    active_compiled,
                    &provider_config,
                    &state.stages,
                )
                .await
            {
                Ok((results, in_tok, out_tok)) => {
                    scorer_results = results;
                    state.extra_input_tokens = state.extra_input_tokens.saturating_add(in_tok);
                    state.extra_output_tokens = state.extra_output_tokens.saturating_add(out_tok);
                }
                Err(err) => {
                    let _ = self
                        .audit
                        .record(
                            Some(org_id),
                            Some(project_id),
                            Some(ctx.principal_id),
                            AuditCategory::Agent,
                            "open_factory.run_failed",
                            Some(active_compiled.effective_hash.clone()),
                            AuditOutcome::Failed,
                            Some("open_factory_scorer"),
                            serde_json::json!({
                                "factory_name": active_compiled.manifest.name,
                                "error_code": format!("{:?}", err.code),
                                "error": err.message,
                            }),
                        )
                        .await;
                    return Err(err);
                }
            }
        }

        let total_input_tokens = state
            .stages
            .iter()
            .map(|s| s.input_tokens)
            .sum::<u64>()
            .saturating_add(state.extra_input_tokens);
        let total_output_tokens = state
            .stages
            .iter()
            .map(|s| s.output_tokens)
            .sum::<u64>()
            .saturating_add(state.extra_output_tokens);
        let total_latency_ms = started.elapsed().as_millis() as u64;

        let report = OpenFactoryRunReport {
            factory_name: active_compiled.manifest.name.clone(),
            effective_hash: active_compiled.effective_hash.clone(),
            status,
            sandbox_mode: effective_sandbox,
            entry_point,
            stages: state.stages,
            pending_gate: state.pending_gate,
            paused_tool_interaction: state.paused_tool_interaction,
            final_output: state.last_output,
            transitions_taken: state.transitions_taken,
            scorers: scorer_results,
            hook_diagnostics: state.hook_diagnostics,
            total_input_tokens,
            total_output_tokens,
            total_latency_ms,
        };

        let (audit_action, audit_outcome) = match report.status {
            OpenFactoryRunStatus::Completed => {
                ("open_factory.run_completed", AuditOutcome::Succeeded)
            }
            OpenFactoryRunStatus::PausedOnGate => (
                "open_factory.run_paused_on_gate",
                AuditOutcome::PendingApproval,
            ),
            OpenFactoryRunStatus::PausedOnToolApproval => (
                "open_factory.run_paused_on_tool_approval",
                AuditOutcome::PendingApproval,
            ),
        };
        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Agent,
                audit_action,
                Some(active_compiled.effective_hash.clone()),
                audit_outcome,
                Some("open_factory_service"),
                serde_json::json!({
                    "factory_name": report.factory_name,
                    "status": report.status,
                    "sandbox_mode": report.sandbox_mode,
                    "stages_executed": report.stages.len(),
                    "transitions_taken": report.transitions_taken,
                    "scorers_executed": report.scorers.len(),
                    "total_input_tokens": report.total_input_tokens,
                    "total_output_tokens": report.total_output_tokens,
                    "total_latency_ms": report.total_latency_ms,
                }),
            )
            .await;

        Ok(report)
    }

    /// Executes an OFS benchmark suite across all its named configurations.
    pub async fn run_benchmark(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        compiled: &CompiledOpenFactory,
        bundle: &OpenFactoryBundle,
        req: BenchmarkRunRequest,
    ) -> DomainResult<BenchmarkRunReport> {
        let bench_start = Instant::now();
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;

        let suite = compiled
            .benchmarks
            .values()
            .find(|s| s.slug == req.suite || s.name == req.suite)
            .ok_or_else(|| {
                DomainError::not_found(format!(
                    "benchmark suite '{}' not found in factory '{}'",
                    req.suite, compiled.manifest.name
                ))
            })?;

        let provider_config = resolve_provider_config(compiled, req.provider_config.as_deref());
        let default_configs = vec![BenchmarkConfiguration {
            name: "default".to_owned(),
            workers: Vec::new(),
            extensions: BTreeMap::new(),
        }];
        let configs: &[BenchmarkConfiguration] = if suite.configurations.is_empty() {
            &default_configs
        } else {
            &suite.configurations
        };

        let total_planned_runs = configs.len().saturating_mul(suite.task_order.len());
        if total_planned_runs > MAX_BENCHMARK_TOTAL_RUNS {
            return Err(DomainError::validation(format!(
                "benchmark suite '{}' plans {} runs ({} configs x {} tasks), exceeding MAX_BENCHMARK_TOTAL_RUNS ({MAX_BENCHMARK_TOTAL_RUNS})",
                suite.slug,
                total_planned_runs,
                configs.len(),
                suite.task_order.len()
            )));
        }

        // Pre-populate default gate answers for unattended benchmark replay (caller overrides win).
        let mut benchmark_gate_answers = BTreeMap::new();
        if let Some(bp) = &compiled.blueprint {
            collect_default_gate_answers(&bp.root, &mut benchmark_gate_answers);
        }
        for (k, v) in &req.gate_answers {
            benchmark_gate_answers.insert(k.clone(), v.clone());
        }

        // Ensure workspace memory store once before provisioning per-configuration worker profiles.
        let workspace_store_name = format!(
            "factory-{}-workspace",
            to_kebab_slug(&compiled.manifest.name)
        );
        if self
            .secret_skill_memory
            .get_memory_store_by_name(org_id, project_id, &workspace_store_name)
            .await?
            .is_none()
        {
            self.secret_skill_memory
                .create_memory_store(
                    ctx,
                    org_id,
                    project_id,
                    &workspace_store_name,
                    &format!("Open Factory '{}' workspace memory", compiled.manifest.name),
                    MemoryStoreAccess::ReadWrite,
                )
                .await?;
        }

        let mut config_results = Vec::with_capacity(configs.len());
        for cfg in configs {
            let cfg_start = Instant::now();
            let variant_compiled = apply_benchmark_configuration(compiled, cfg)?;

            // Provision worker configs/profiles ONCE per configuration and reuse across all tasks!
            let cfg_short = &self.deps.ids.next_uuid().to_string()[..8];
            let cfg_workers = self
                .provision_factory_workers(
                    ctx,
                    org_id,
                    project_id,
                    &variant_compiled,
                    &workspace_store_name,
                    &provider_config,
                    cfg_short,
                )
                .await?;

            let mut task_results = Vec::with_capacity(suite.task_order.len());
            for task_slug in &suite.task_order {
                let task = suite.tasks.get(task_slug).ok_or_else(|| {
                    DomainError::internal(format!("benchmark task '{task_slug}' missing"))
                })?;

                let mut run_req = OpenFactoryRunRequest {
                    message: Some(task.prompt.clone()),
                    stage: None,
                    automation: None,
                    worker: None,
                    gate_answers: benchmark_gate_answers.clone(),
                    run_scorers: true,
                    max_transitions: req.max_transitions,
                    provider_config: Some(provider_config.clone()),
                    sandbox_mode: req.sandbox_mode,
                    hook_context_commands: Vec::new(),
                    initial_taint: None,
                };
                match &suite.target {
                    BenchmarkTarget::Task => {}
                    BenchmarkTarget::Worker { worker } => {
                        run_req.worker = Some(canonical_worker_key(&variant_compiled, worker));
                    }
                    BenchmarkTarget::Stage { stage } => run_req.stage = Some(stage.clone()),
                }

                let run_report = self
                    .run_factory_internal(
                        ctx,
                        org_id,
                        project_id,
                        &variant_compiled,
                        bundle,
                        run_req,
                        Some(&cfg_workers),
                    )
                    .await?;

                let (passed, score, correctness_rationale, grader_in_tok, grader_out_tok) = self
                    .grade_benchmark_task(
                        org_id,
                        &variant_compiled,
                        &provider_config,
                        suite
                            .correctness_scorer
                            .as_ref()
                            .and_then(|c| c.model.as_deref()),
                        &task.prompt,
                        &task.success_criteria,
                        &run_report,
                    )
                    .await?;

                task_results.push(BenchmarkTaskRunResult {
                    task_slug: task.slug.clone(),
                    task_title: task.title.clone(),
                    passed,
                    score,
                    run_status: run_report.status,
                    final_output: run_report.final_output,
                    correctness_rationale,
                    scorers: run_report.scorers,
                    total_input_tokens: run_report.total_input_tokens.saturating_add(grader_in_tok),
                    total_output_tokens: run_report
                        .total_output_tokens
                        .saturating_add(grader_out_tok),
                    latency_ms: run_report.total_latency_ms,
                });
            }

            let total_tasks = task_results.len();
            let passed_tasks = task_results.iter().filter(|t| t.passed).count();
            let pass_rate = if total_tasks == 0 {
                1.0
            } else {
                passed_tasks as f64 / total_tasks as f64
            };
            let mean_score = if total_tasks == 0 {
                1.0
            } else {
                task_results.iter().map(|t| t.score).sum::<f64>() / total_tasks as f64
            };
            let total_input_tokens = task_results.iter().map(|t| t.total_input_tokens).sum();
            let total_output_tokens = task_results.iter().map(|t| t.total_output_tokens).sum();

            config_results.push(BenchmarkConfigResult {
                configuration_name: cfg.name.clone(),
                tasks: task_results,
                passed_tasks,
                total_tasks,
                pass_rate,
                mean_score,
                total_input_tokens,
                total_output_tokens,
                total_latency_ms: cfg_start.elapsed().as_millis() as u64,
            });
        }

        let report = BenchmarkRunReport {
            factory_name: compiled.manifest.name.clone(),
            effective_hash: compiled.effective_hash.clone(),
            suite_slug: suite.slug.clone(),
            suite_name: suite.name.clone(),
            configurations: config_results,
            total_latency_ms: bench_start.elapsed().as_millis() as u64,
        };

        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Agent,
                "open_factory.benchmark_completed",
                Some(compiled.effective_hash.clone()),
                AuditOutcome::Succeeded,
                Some("open_factory_service"),
                serde_json::json!({
                    "factory_name": report.factory_name,
                    "suite_slug": report.suite_slug,
                    "configurations": report.configurations.len(),
                    "total_latency_ms": report.total_latency_ms,
                }),
            )
            .await;

        Ok(report)
    }

    /// Evaluates webhook authentication (if specified), matches enabled automations,
    /// and executes each matched automation via `run_factory` with `TaintLevel::Untrusted`.
    pub async fn trigger_automations(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        compiled: &CompiledOpenFactory,
        bundle: &OpenFactoryBundle,
        req: AutomationTriggerRequest,
    ) -> DomainResult<AutomationTriggerReport> {
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;

        let mut webhook_verified = false;
        let mut effective_payload = req.payload.clone();
        if let Some(wh_name) = req.webhook_name.as_deref() {
            if let Some(verified_payload) = self
                .verify_webhook_auth(ctx, org_id, project_id, compiled, wh_name, &req)
                .await?
            {
                effective_payload = verified_payload;
            }
            webhook_verified = true;
        }

        let matched_list: Vec<&String> = compiled
            .automations
            .iter()
            .filter(|(_, automation)| {
                match_automation_triggers(automation, &req.provider, &req.event, &effective_payload)
            })
            .map(|(name, _)| name)
            .collect();

        if matched_list.len() > MAX_TRIGGERED_AUTOMATIONS_PER_EVENT {
            return Err(DomainError::validation(format!(
                "event {}/{} matched {} automations, exceeding MAX_TRIGGERED_AUTOMATIONS_PER_EVENT ({MAX_TRIGGERED_AUTOMATIONS_PER_EVENT})",
                req.provider,
                req.event,
                matched_list.len()
            )));
        }

        let mut matched_names = Vec::with_capacity(matched_list.len());
        let mut runs = Vec::with_capacity(matched_list.len());
        let payload_str =
            serde_json::to_string_pretty(&effective_payload).unwrap_or_else(|_| "{}".to_owned());

        for name in matched_list {
            matched_names.push(name.clone());
            let run_req = OpenFactoryRunRequest {
                message: Some(format!(
                    "Event {}/{}\nPayload:\n{}",
                    req.provider, req.event, payload_str
                )),
                stage: None,
                automation: Some(name.clone()),
                worker: None,
                gate_answers: req.gate_answers.clone(),
                run_scorers: req.run_scorers,
                max_transitions: req.max_transitions,
                provider_config: req.provider_config.clone(),
                sandbox_mode: req.sandbox_mode,
                hook_context_commands: Vec::new(),
                // External webhook/trigger inputs are ALWAYS untrusted to prevent Dual-Sandbox taint bypass!
                initial_taint: Some(TaintLevel::Untrusted),
            };
            let report = self
                .run_factory(ctx, org_id, project_id, compiled, bundle, run_req)
                .await?;
            runs.push(MatchedAutomationRun {
                automation_name: name.clone(),
                report,
            });
        }

        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Agent,
                "open_factory.automations_triggered",
                Some(compiled.effective_hash.clone()),
                AuditOutcome::Succeeded,
                Some("open_factory_service"),
                serde_json::json!({
                    "factory_name": compiled.manifest.name,
                    "provider": req.provider,
                    "event": req.event,
                    "webhook_verified": webhook_verified,
                    "matched_automations": matched_names,
                }),
            )
            .await;

        Ok(AutomationTriggerReport {
            factory_name: compiled.manifest.name.clone(),
            provider: req.provider,
            event: req.event,
            webhook_verified,
            matched_automations: matched_names,
            runs,
        })
    }

    // =========================================================================
    // Provisioning Helpers
    // =========================================================================

    #[allow(clippy::too_many_arguments)]
    async fn provision_factory_workers(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        compiled: &CompiledOpenFactory,
        workspace_store_name: &str,
        provider_config: &str,
        run_short: &str,
    ) -> DomainResult<BTreeMap<String, ProvisionedWorker>> {
        // Provision factory-wide skills into the project's skill store.
        let mut provisioned_skill_slugs: BTreeSet<String> = BTreeSet::new();
        for skill in compiled.skills.values() {
            let slug = to_kebab_slug(&skill.name);
            let skill_md = build_cobordum_skill_md(
                &slug,
                skill.description.as_deref().unwrap_or(&skill.name),
                &skill.body,
            );
            let _ = self
                .secret_skill_memory
                .create_or_update_skill(
                    ctx,
                    org_id,
                    SecretOwnerKind::Project,
                    Some(project_id),
                    &skill_md,
                    Bytes::from(skill_md.clone().into_bytes()),
                )
                .await?;
            provisioned_skill_slugs.insert(slug);
        }

        let mut provisioned = BTreeMap::new();
        for (worker_name, worker) in &compiled.workers {
            let mut worker_skill_slugs = Vec::new();
            let mut skill_sections = Vec::new();

            for skill in worker.effective_skills.values() {
                // Worker-scoped skills override factory skills on name collision; namespace in skill
                // store when worker-scoped so sibling workers still keep the factory-wide version.
                let slug = if skill.worker_scoped {
                    let s = to_kebab_slug(&format!("{worker_name}-{}", skill.name));
                    let skill_md = build_cobordum_skill_md(
                        &s,
                        skill.description.as_deref().unwrap_or(&skill.name),
                        &skill.body,
                    );
                    let _ = self
                        .secret_skill_memory
                        .create_or_update_skill(
                            ctx,
                            org_id,
                            SecretOwnerKind::Project,
                            Some(project_id),
                            &skill_md,
                            Bytes::from(skill_md.clone().into_bytes()),
                        )
                        .await?;
                    s
                } else {
                    let s = to_kebab_slug(&skill.name);
                    if !provisioned_skill_slugs.contains(&s) {
                        let skill_md = build_cobordum_skill_md(
                            &s,
                            skill.description.as_deref().unwrap_or(&skill.name),
                            &skill.body,
                        );
                        let _ = self
                            .secret_skill_memory
                            .create_or_update_skill(
                                ctx,
                                org_id,
                                SecretOwnerKind::Project,
                                Some(project_id),
                                &skill_md,
                                Bytes::from(skill_md.clone().into_bytes()),
                            )
                            .await?;
                        provisioned_skill_slugs.insert(s.clone());
                    }
                    s
                };
                if !worker_skill_slugs.contains(&slug) {
                    worker_skill_slugs.push(slug);
                }
                skill_sections.push(format!(
                    "### Skill: {} ({})\n{}",
                    skill.name,
                    if skill.worker_scoped {
                        "worker-scoped"
                    } else {
                        "factory-wide"
                    },
                    skill.body.trim()
                ));
            }

            let (model_name, reasoning) = resolve_worker_model(compiled, worker);
            let mut instruction_parts = vec![worker.prompt.trim().to_owned()];

            // Render worker `params` (especially `additional_instructions` and custom prompt params).
            if let Some(params_block) = format_prompt_params(&worker.params) {
                instruction_parts.push(params_block);
            }

            if !worker.required_repos.is_empty() {
                let repos = worker
                    .required_repos
                    .iter()
                    .map(|r| format!("{}/{}", r.owner, r.name))
                    .collect::<Vec<_>>()
                    .join(", ");
                instruction_parts.push(format!("Required repositories: {repos}"));
            }
            if !skill_sections.is_empty() {
                instruction_parts.push(format!("Active Skills:\n{}", skill_sections.join("\n\n")));
            }
            let instruction = instruction_parts
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("\n\n");
            let instruction = if instruction.is_empty() {
                format!("You are Open Factory worker '{worker_name}'.")
            } else {
                instruction
            };

            let def = AgentConfigDefinition {
                version: Some("v1".to_owned()),
                instruction,
                model: AgentModelConfig {
                    provider_config: provider_config.to_owned(),
                    name: model_name.clone(),
                    context_window_tokens: None,
                    default_max_output_tokens: Some(2048),
                    cache_retention: None,
                    reasoning,
                },
                machine_sources: None,
                tools: None,
                mcp: None,
                memory_stores: Some(vec![MemoryStoreAttachment {
                    name: workspace_store_name.to_owned(),
                    access: MemoryStoreAccess::ReadWrite,
                }]),
                skills: (!worker_skill_slugs.is_empty()).then_some(worker_skill_slugs),
                subagents: None,
                max_subagents: None,
                max_depth: None,
                agents: None,
                interaction_handlers: None,
                git_credentials: None,
                code_mode: None,
            };

            let cfg_src =
                serde_json::to_string(&def).map_err(|e| DomainError::internal(e.to_string()))?;
            let cfg_rec = self
                .agent_runtime
                .create_agent_config_internal(
                    org_id,
                    project_id,
                    &cfg_src,
                    ConfigSourceFormat::Json,
                )
                .await?;
            let profile_id = PublicId::new(IdKind::AgentProfile);
            let profile_name = format!(
                "ofs:{}:{}:{}",
                to_kebab_slug(&compiled.manifest.name),
                to_kebab_slug(worker_name),
                run_short
            );
            self.agent_runtime
                .create_agent_profile_with_id(
                    ctx,
                    org_id,
                    project_id,
                    profile_id,
                    &profile_name,
                    worker.description.as_deref().unwrap_or(""),
                    cfg_rec.id,
                )
                .await?;

            provisioned.insert(
                worker_name.clone(),
                ProvisionedWorker {
                    config_id: cfg_rec.id,
                    profile_id,
                    model_name,
                },
            );
        }

        Ok(provisioned)
    }

    // =========================================================================
    // Hook Enforcement
    // =========================================================================

    /// Evaluates effective OFS hooks (`[worker_hooks..., factory_hooks...]`).
    ///
    /// Returns:
    /// - `Ok(None)` when execution is allowed.
    /// - `Ok(Some(denial_reason))` when an unanswered `ask` under `onAsk: deny` denies the action
    ///   without failing the overall run (caller MUST skip invoking the blocked worker/LLM!).
    /// - `Err(ContractViolation)` on unsupported format, explicit `Deny`, strict `LoadError`/
    ///   `ExecError`, or unanswered `ask` with `onAsk: fail_run`.
    async fn enforce_worker_hooks(
        &self,
        state: &mut FactoryExecState<'_>,
        worker_name: &str,
        candidate_texts: &[&str],
    ) -> DomainResult<Option<String>> {
        let canon_worker = canonical_worker_key(state.compiled, worker_name);
        let worker = resolve_compiled_worker(state.compiled, &canon_worker).ok_or_else(|| {
            DomainError::not_found(format!("worker '{worker_name}' not found in factory"))
        })?;

        // Always validate runtime hook formats first (fails closed even if strict == false).
        validate_hook_runtime_capabilities(
            &worker.worker_hooks,
            &state.compiled.effective_factory_hooks,
        )?;

        let effective_hooks: Vec<&HookSource> = worker
            .worker_hooks
            .iter()
            .chain(state.compiled.effective_factory_hooks.iter())
            .collect();
        if effective_hooks.is_empty() {
            return Ok(None);
        }

        let mut all_texts: Vec<&str> = candidate_texts.to_vec();
        for cmd in &state.req.hook_context_commands {
            all_texts.push(cmd.as_str());
        }

        let mut outcomes = Vec::with_capacity(effective_hooks.len());
        for hook in &effective_hooks {
            let outcome = evaluate_single_hook_policy(
                hook,
                state.compiled,
                state.bundle,
                &canon_worker,
                &all_texts,
            );
            outcomes.push(outcome);
        }

        let decision = evaluate_effective_hooks(
            &worker.worker_hooks,
            &state.compiled.effective_factory_hooks,
            &outcomes,
        )?;

        state.hook_diagnostics.extend(decision.diagnostics.clone());

        if !decision.allowed || decision.fail_run {
            let has_hard_deny = outcomes.iter().enumerate().any(|(idx, o)| {
                matches!(o, HookRuntimeOutcome::Deny)
                    || (matches!(o, HookRuntimeOutcome::ExecError) && effective_hooks[idx].strict)
            });

            let _ = self
                .audit
                .record(
                    Some(state.org_id),
                    Some(state.project_id),
                    Some(state.ctx.principal_id),
                    AuditCategory::Agent,
                    "open_factory.hook_denied",
                    Some(state.compiled.effective_hash.clone()),
                    AuditOutcome::Denied,
                    Some("open_factory_hooks"),
                    serde_json::json!({
                        "factory_name": state.compiled.manifest.name,
                        "worker": canon_worker,
                        "fail_run": decision.fail_run,
                        "hard_deny": has_hard_deny,
                        "denied_by_index": decision.denied_by_index,
                        "diagnostics": decision.diagnostics,
                    }),
                )
                .await;

            // SPEC.md §4 (`onAsk: deny` vs `onAsk: fail_run`):
            // - `decision.fail_run == true` (strict LoadError or `onAsk: fail_run`) MUST fail the run.
            // - Explicit `Deny` or strict `ExecError` fails the run.
            // - Unanswered `Ask` with `onAsk: deny` (`!decision.fail_run && !has_hard_deny`) MUST
            //   still deny the action (skip worker invocation!), while letting the run continue.
            if decision.fail_run || has_hard_deny {
                return Err(DomainError::contract_violation(format!(
                    "OFS hook policy denied execution for worker '{canon_worker}': {}",
                    decision.diagnostics.join("; ")
                )));
            }
            return Ok(Some(format!(
                "[HOOK DENIED] action blocked for worker '{canon_worker}': {}",
                decision.diagnostics.join("; ")
            )));
        }

        Ok(None)
    }

    // =========================================================================
    // Blueprint & Worker Execution Engine
    // =========================================================================

    async fn execute_direct_worker(
        &self,
        state: &mut FactoryExecState<'_>,
        worker_name: &str,
        stage_label: &str,
        incoming_taint: TaintLevel,
    ) -> DomainResult<()> {
        let canon_worker = canonical_worker_key(state.compiled, worker_name);
        let prompt = state.initial_prompt.clone();
        if let Some(denial_msg) = self
            .enforce_worker_hooks(state, &canon_worker, &[&prompt])
            .await?
        {
            state.last_output = denial_msg.clone();
            state.stages.push(StageExecutionRecord {
                stage: stage_label.to_owned(),
                worker: canon_worker,
                execution_mode: "hook_denied".to_owned(),
                agent_id: PublicId::from_uuid(IdKind::Agent, self.deps.ids.next_uuid())?,
                parent_agent_id: None,
                output: denial_msg,
                taint_level: incoming_taint,
                invoked_tools: Vec::new(),
                input_tokens: 0,
                output_tokens: 0,
                latency_ms: 0,
            });
            return Ok(());
        }

        let prov = state
            .provisioned_workers
            .get(&canon_worker)
            .cloned()
            .ok_or_else(|| {
                DomainError::not_found(format!("worker '{worker_name}' not found in factory"))
            })?;

        let agent_name = format!("{}:{}", state.compiled.manifest.name, canon_worker);
        let (agent, _) = self
            .agent_runtime
            .launch_agent_with_swarm_limits(
                state.ctx,
                state.org_id,
                state.project_id,
                prov.config_id,
                Some(prov.profile_id),
                Some(agent_name),
                None,
                Some(state.effective_sandbox),
                None,
                false,
            )
            .await?;

        let _ = self
            .agent_runtime
            .elevate_agent_taint_preserving_state(agent.id, incoming_taint)
            .await?;

        let (_, summary_opt) = self
            .agent_runtime
            .enqueue_and_run_agent_turn(
                agent.id,
                vec![ContentBlock::Text {
                    text: prompt,
                    metadata: None,
                }],
                Some(state.ctx.principal_id),
                incoming_taint,
                true,
            )
            .await?;

        let refreshed = self.agent_runtime.get_agent_internal(agent.id).await?;
        let summary = summary_opt.ok_or_else(|| {
            DomainError::internal(format!("worker '{canon_worker}' produced no turn summary"))
        })?;
        state.last_output = summary.final_response.clone();
        if let Some(inter_id) = summary
            .paused_on_interaction
            .or(summary.paused_on_custom_tool)
        {
            state.paused_tool_interaction = Some(inter_id);
        }
        state.stages.push(StageExecutionRecord {
            stage: stage_label.to_owned(),
            worker: canon_worker,
            execution_mode: "direct_worker".to_owned(),
            agent_id: refreshed.id,
            parent_agent_id: None,
            output: summary.final_response,
            taint_level: refreshed.taint_level.join(incoming_taint),
            invoked_tools: summary.invoked_tools,
            input_tokens: summary.total_input_tokens,
            output_tokens: summary.total_output_tokens,
            latency_ms: summary.latency_ms,
        });
        Ok(())
    }

    async fn execute_from_stage(
        &self,
        state: &mut FactoryExecState<'_>,
        stage_name: &str,
        incoming_taint: TaintLevel,
    ) -> DomainResult<()> {
        let bp = state.compiled.blueprint.as_ref().ok_or_else(|| {
            DomainError::validation(format!(
                "factory '{}' has no blueprint; cannot start at stage '{stage_name}'",
                state.compiled.manifest.name
            ))
        })?;
        let target_scope = find_scope_containing_stage(&bp.root, stage_name).ok_or_else(|| {
            DomainError::not_found(format!(
                "stage '{stage_name}' not found in blueprint of factory '{}'",
                state.compiled.manifest.name
            ))
        })?;
        self.execute_scope(state, target_scope, Some(stage_name), None, incoming_taint)
            .await?;
        Ok(())
    }

    fn execute_scope<'a, 'b>(
        &'a self,
        state: &'a mut FactoryExecState<'b>,
        scope: &'a CompiledScope,
        explicit_start_stage: Option<&'a str>,
        parent_scope_agent: Option<(PublicId, String)>,
        incoming_taint: TaintLevel,
    ) -> Pin<Box<dyn Future<Output = DomainResult<TaintLevel>> + Send + 'a>> {
        Box::pin(async move {
            let canon_scope_worker = canonical_worker_key(state.compiled, &scope.worker);

            // Establish or reuse the scope's driving worker AgentRecord so inline stages share
            // conversation continuity!
            let scope_agent_id = match parent_scope_agent {
                Some((parent_id, ref parent_worker)) if parent_worker == &canon_scope_worker => {
                    parent_id
                }
                Some((parent_id, _)) => {
                    let prov = state
                        .provisioned_workers
                        .get(&canon_scope_worker)
                        .cloned()
                        .ok_or_else(|| {
                            DomainError::not_found(format!(
                                "scope worker '{}' not found",
                                scope.worker
                            ))
                        })?;
                    let child = self
                        .agent_runtime
                        .launch_child_agent(
                            state.ctx,
                            state.org_id,
                            state.project_id,
                            parent_id,
                            prov.config_id,
                            Some(prov.profile_id),
                            format!(
                                "{}:scope:{canon_scope_worker}",
                                state.compiled.manifest.name
                            ),
                            Some(canon_scope_worker.clone()),
                            Some(state.effective_sandbox),
                            incoming_taint,
                        )
                        .await?;
                    child.id
                }
                None => {
                    let prov = state
                        .provisioned_workers
                        .get(&canon_scope_worker)
                        .cloned()
                        .ok_or_else(|| {
                            DomainError::not_found(format!(
                                "scope worker '{}' not found",
                                scope.worker
                            ))
                        })?;
                    let (root_agent, _) = self
                        .agent_runtime
                        .launch_agent_with_swarm_limits(
                            state.ctx,
                            state.org_id,
                            state.project_id,
                            prov.config_id,
                            Some(prov.profile_id),
                            Some(format!(
                                "{}:{canon_scope_worker}",
                                state.compiled.manifest.name
                            )),
                            None,
                            Some(state.effective_sandbox),
                            None,
                            false,
                        )
                        .await?;
                    let _ = self
                        .agent_runtime
                        .elevate_agent_taint_preserving_state(root_agent.id, incoming_taint)
                        .await?;
                    root_agent.id
                }
            };

            let mut current_taint = incoming_taint;
            let mut current_stage_name = if let Some(s) = explicit_start_stage {
                s.to_owned()
            } else {
                let initial_prompt = state.initial_prompt.clone();
                self.select_blueprint_edge(
                    state,
                    &canon_scope_worker,
                    &scope.start_to,
                    &initial_prompt,
                    "start",
                )
                .await?
            };

            while current_stage_name != "end" {
                let stage = scope.stages.get(&current_stage_name).ok_or_else(|| {
                    DomainError::internal(format!(
                        "blueprint stage '{current_stage_name}' missing in scope"
                    ))
                })?;
                let canon_stage_worker = canonical_worker_key(state.compiled, &stage.worker);

                // Execute stage body (leaf or nested scope)
                let stage_output = match &stage.body {
                    CompiledStageBody::Leaf { prompt, params, .. } => {
                        let composed = compose_stage_prompt(
                            stage,
                            prompt,
                            params,
                            if !state.initial_prompt_consumed {
                                Some(state.initial_prompt.as_str())
                            } else {
                                None
                            },
                            &state.stages,
                            &state.recorded_gates,
                        );
                        state.initial_prompt_consumed = true;

                        // Enforce OFS hook policy BEFORE worker execution!
                        if let Some(denial_msg) = self
                            .enforce_worker_hooks(state, &canon_stage_worker, &[&composed, prompt])
                            .await?
                        {
                            state.last_output = denial_msg.clone();
                            state.stages.push(StageExecutionRecord {
                                stage: stage.name.clone(),
                                worker: canon_stage_worker.clone(),
                                execution_mode: "hook_denied".to_owned(),
                                agent_id: scope_agent_id,
                                parent_agent_id: None,
                                output: denial_msg.clone(),
                                taint_level: current_taint,
                                invoked_tools: Vec::new(),
                                input_tokens: 0,
                                output_tokens: 0,
                                latency_ms: 0,
                            });
                            denial_msg
                        } else if canon_stage_worker == canon_scope_worker {
                            // INLINE execution in enclosing scope worker's existing AgentRecord!
                            let (_, summary_opt) = self
                                .agent_runtime
                                .enqueue_and_run_agent_turn(
                                    scope_agent_id,
                                    vec![ContentBlock::Text {
                                        text: composed,
                                        metadata: None,
                                    }],
                                    Some(state.ctx.principal_id),
                                    current_taint,
                                    true,
                                )
                                .await?;
                            let refreshed = self
                                .agent_runtime
                                .get_agent_internal(scope_agent_id)
                                .await?;
                            current_taint = current_taint.join(refreshed.taint_level);
                            let summary = summary_opt.ok_or_else(|| {
                                DomainError::internal(format!(
                                    "inline stage '{}' produced no turn summary",
                                    stage.name
                                ))
                            })?;
                            state.last_output = summary.final_response.clone();
                            state.stages.push(StageExecutionRecord {
                                stage: stage.name.clone(),
                                worker: canon_stage_worker.clone(),
                                execution_mode: "inline".to_owned(),
                                agent_id: refreshed.id,
                                parent_agent_id: refreshed.parent_agent_id,
                                output: summary.final_response.clone(),
                                taint_level: current_taint,
                                invoked_tools: summary.invoked_tools,
                                input_tokens: summary.total_input_tokens,
                                output_tokens: summary.total_output_tokens,
                                latency_ms: summary.latency_ms,
                            });
                            if let Some(inter_id) = summary
                                .paused_on_interaction
                                .or(summary.paused_on_custom_tool)
                            {
                                state.paused_tool_interaction = Some(inter_id);
                                return Ok(current_taint);
                            }
                            summary.final_response
                        } else {
                            // CHILD RUN: dispatch a child AgentRecord with parent_agent_id
                            let prov = state
                                .provisioned_workers
                                .get(&canon_stage_worker)
                                .cloned()
                                .ok_or_else(|| {
                                    DomainError::not_found(format!(
                                        "stage worker '{}' not found",
                                        stage.worker
                                    ))
                                })?;
                            let child = self
                                .agent_runtime
                                .launch_child_agent(
                                    state.ctx,
                                    state.org_id,
                                    state.project_id,
                                    scope_agent_id,
                                    prov.config_id,
                                    Some(prov.profile_id),
                                    format!(
                                        "{}:{}:{canon_stage_worker}",
                                        state.compiled.manifest.name, stage.name
                                    ),
                                    Some(stage.name.clone()),
                                    Some(state.effective_sandbox),
                                    current_taint,
                                )
                                .await?;
                            let (_, summary_opt) = self
                                .agent_runtime
                                .enqueue_and_run_agent_turn(
                                    child.id,
                                    vec![ContentBlock::Text {
                                        text: composed,
                                        metadata: None,
                                    }],
                                    Some(state.ctx.principal_id),
                                    current_taint,
                                    true,
                                )
                                .await?;
                            let refreshed_child =
                                self.agent_runtime.get_agent_internal(child.id).await?;
                            // Monotonic taint propagation back to enclosing scope (archive-preserving)!
                            current_taint = current_taint.join(refreshed_child.taint_level);
                            let _ = self
                                .agent_runtime
                                .elevate_agent_taint_preserving_state(scope_agent_id, current_taint)
                                .await?;

                            let summary = summary_opt.ok_or_else(|| {
                                DomainError::internal(format!(
                                    "child stage '{}' produced no turn summary",
                                    stage.name
                                ))
                            })?;
                            state.last_output = summary.final_response.clone();
                            state.stages.push(StageExecutionRecord {
                                stage: stage.name.clone(),
                                worker: canon_stage_worker.clone(),
                                execution_mode: "child_run".to_owned(),
                                agent_id: refreshed_child.id,
                                parent_agent_id: refreshed_child.parent_agent_id,
                                output: summary.final_response.clone(),
                                taint_level: current_taint,
                                invoked_tools: summary.invoked_tools,
                                input_tokens: summary.total_input_tokens,
                                output_tokens: summary.total_output_tokens,
                                latency_ms: summary.latency_ms,
                            });
                            if let Some(inter_id) = summary
                                .paused_on_interaction
                                .or(summary.paused_on_custom_tool)
                            {
                                state.paused_tool_interaction = Some(inter_id);
                                return Ok(current_taint);
                            }
                            summary.final_response
                        }
                    }
                    CompiledStageBody::Scope(nested_scope) => {
                        // Recursively execute nested scope start -> ... -> end!
                        let nested_taint = self
                            .execute_scope(
                                state,
                                nested_scope,
                                None,
                                Some((scope_agent_id, canon_scope_worker.clone())),
                                current_taint,
                            )
                            .await?;
                        // Persist monotonic nested-scope taint back onto enclosing scope agent!
                        current_taint = current_taint.join(nested_taint);
                        let _ = self
                            .agent_runtime
                            .elevate_agent_taint_preserving_state(scope_agent_id, current_taint)
                            .await?;
                        if state.pending_gate.is_some() || state.paused_tool_interaction.is_some() {
                            return Ok(current_taint);
                        }
                        state.last_output.clone()
                    }
                };

                // Evaluate ordered human gates on this stage
                for gate in &stage.gates {
                    let condition_holds = match gate.when.as_deref() {
                        None => true,
                        Some(when_expr) => {
                            evaluate_condition_text(when_expr, &state.recorded_gates, &stage_output)
                        }
                    };
                    let scoped_key = format!("{}:{}", stage.name, gate.name);
                    let human_answer = state
                        .req
                        .gate_answers
                        .get(&scoped_key)
                        .or_else(|| state.req.gate_answers.get(&gate.name))
                        .map(String::as_str);

                    match evaluate_blueprint_gate_pause(gate, condition_holds, human_answer) {
                        GateEvaluationStatus::Skipped => {}
                        GateEvaluationStatus::Satisfied => {
                            if let Some(ans) = human_answer {
                                state
                                    .recorded_gates
                                    .insert(scoped_key.clone(), ans.trim().to_owned());
                                state
                                    .recorded_gates
                                    .insert(gate.name.clone(), ans.trim().to_owned());
                            }
                        }
                        GateEvaluationStatus::PausedAwaitingHuman => {
                            let interaction = self
                                .agent_runtime
                                .create_gate_interaction(
                                    state.org_id,
                                    state.project_id,
                                    scope_agent_id,
                                    &stage.name,
                                    &gate.name,
                                    &gate.prompt,
                                    &gate.outputs,
                                )
                                .await?;
                            let _ = self
                                .audit
                                .record(
                                    Some(state.org_id),
                                    Some(state.project_id),
                                    Some(state.ctx.principal_id),
                                    AuditCategory::Agent,
                                    "open_factory.gate_paused",
                                    Some(interaction.id.encode()),
                                    AuditOutcome::PendingApproval,
                                    Some("open_factory_blueprint"),
                                    serde_json::json!({
                                        "factory_name": state.compiled.manifest.name,
                                        "stage": stage.name,
                                        "gate": gate.name,
                                        "interaction_id": interaction.id.encode(),
                                        "outputs": gate.outputs,
                                    }),
                                )
                                .await;
                            state.pending_gate = Some(PendingHumanGate {
                                stage: stage.name.clone(),
                                gate: gate.name.clone(),
                                prompt: gate.prompt.clone(),
                                outputs: gate.outputs.clone(),
                                interaction_id: interaction.id,
                            });
                            return Ok(current_taint);
                        }
                    }
                }

                // Always enforce transition budget before taking an outgoing edge!
                state.transitions_taken = check_blueprint_transition_budget(
                    state.transitions_taken,
                    state.req.max_transitions,
                )?;

                current_stage_name = self
                    .select_blueprint_edge(
                        state,
                        &canon_scope_worker,
                        &stage.to,
                        &stage_output,
                        &stage.name,
                    )
                    .await?;
            }

            Ok(current_taint)
        })
    }

    async fn select_blueprint_edge(
        &self,
        state: &mut FactoryExecState<'_>,
        canon_scope_worker: &str,
        edges: &[CompiledBlueprintEdge],
        stage_output: &str,
        stage_name: &str,
    ) -> DomainResult<String> {
        if edges.is_empty() {
            return Ok("end".to_owned());
        }
        if edges.len() == 1 && edges[0].when.is_none() {
            return Ok(edges[0].target_stage.clone());
        }

        // 1. Exact gate equality checks first in declared edge order (`<gate> == '<value>'`).
        //    Unrecorded gates evaluate to `Some(false)` so unapproved gate branches can NEVER fire!
        for edge in edges {
            if let Some(when_expr) = edge.when.as_deref()
                && eval_gate_equality_expr(when_expr, &state.recorded_gates) == Some(true)
            {
                return Ok(edge.target_stage.clone());
            }
        }

        // Collect all edges eligible after gate equality checks (exclude `Some(false)` gate edges).
        let eligible_edges: Vec<&CompiledBlueprintEdge> = edges
            .iter()
            .filter(|e| {
                e.when
                    .as_deref()
                    .and_then(|w| eval_gate_equality_expr(w, &state.recorded_gates))
                    != Some(false)
            })
            .collect();

        if eligible_edges.is_empty() {
            return Err(DomainError::contract_violation(format!(
                "stage '{stage_name}': no outgoing transition satisfied recorded gate values"
            )));
        }
        if eligible_edges.len() == 1 && eligible_edges[0].when.is_none() {
            return Ok(eligible_edges[0].target_stage.clone());
        }

        // 2. Explicit structured directive (`NEXT_STAGE: <target>`, last occurrence wins)
        if let Some(explicit_target) = extract_last_directive_value(stage_output, "next_stage:")
            && let Some(edge) = eligible_edges
                .iter()
                .find(|e| e.target_stage.eq_ignore_ascii_case(&explicit_target))
        {
            return Ok(edge.target_stage.clone());
        }

        // 3. Explicit `VERDICT: <token>` line (case-insensitive, LAST `VERDICT:` line wins so
        //    rubric prose earlier in the message never causes false branch matches!).
        if let Some(verdict_token) = extract_last_directive_value(stage_output, "verdict:") {
            let lower_verdict = verdict_token.to_ascii_lowercase();
            let verdict_matches: Vec<&CompiledBlueprintEdge> = eligible_edges
                .iter()
                .copied()
                .filter(|e| match e.when.as_deref() {
                    None => false,
                    Some(w) => deterministic_verdict_matches(w, &e.target_stage, &lower_verdict),
                })
                .collect();
            if verdict_matches.len() == 1 {
                return Ok(verdict_matches[0].target_stage.clone());
            }
            if !verdict_matches.is_empty() {
                return Ok(verdict_matches[0].target_stage.clone());
            }
        }

        // 4. Deterministic keyword match in exact declared edge order
        let lower_out = stage_output.to_ascii_lowercase();
        let mut keyword_matches: Vec<&CompiledBlueprintEdge> = Vec::new();
        for edge in &eligible_edges {
            match edge.when.as_deref() {
                None => return Ok(edge.target_stage.clone()),
                Some(when_expr) => {
                    if deterministic_when_matches(when_expr, &edge.target_stage, &lower_out) {
                        keyword_matches.push(edge);
                    }
                }
            }
        }
        if keyword_matches.len() == 1 {
            return Ok(keyword_matches[0].target_stage.clone());
        }

        // 5. Ambiguous multiple conditional edges: ask the scope's driving worker LLM cleanly
        //    using `{"edge_index": N}`, falling back deterministically to the first candidate.
        let candidates: Vec<&CompiledBlueprintEdge> = if !keyword_matches.is_empty() {
            keyword_matches
        } else {
            eligible_edges
        };
        if candidates.len() == 1 {
            return Ok(candidates[0].target_stage.clone());
        }

        self.ask_worker_to_choose_edge(
            state,
            canon_scope_worker,
            &candidates,
            stage_output,
            stage_name,
        )
        .await
    }

    async fn ask_worker_to_choose_edge(
        &self,
        state: &mut FactoryExecState<'_>,
        canon_scope_worker: &str,
        candidates: &[&CompiledBlueprintEdge],
        stage_output: &str,
        stage_name: &str,
    ) -> DomainResult<String> {
        let fallback = candidates[0].target_stage.clone();
        let Some(prov) = state.provisioned_workers.get(canon_scope_worker) else {
            return Ok(fallback);
        };
        let Ok((api_format, api_variant, base_url, auth_header)) = self
            .agent_runtime
            .resolve_model_endpoint(state.org_id, &state.provider_config)
            .await
        else {
            return Ok(fallback);
        };

        let edge_list = candidates
            .iter()
            .enumerate()
            .map(|(idx, e)| {
                format!(
                    "{idx}: target='{}' when='{}'",
                    e.target_stage,
                    e.when.as_deref().unwrap_or("unconditional")
                )
            })
            .collect::<Vec<_>>()
            .join("\n");

        let req = ModelInvokeRequest {
            api_format,
            api_variant,
            base_url,
            endpoint_path: None,
            model_name: prov.model_name.clone(),
            auth_header_name: auth_header.as_ref().map(|(k, _)| k.clone()),
            auth_header_value: auth_header.as_ref().map(|(_, v)| v.clone()),
            extra_headers: Vec::new(),
            system_instruction: "You are a blueprint router. Choose the single matching transition edge. Respond ONLY with JSON: {\"edge_index\": <integer>}."
                .to_owned(),
            messages: vec![ModelChatMessage::User {
                content: format!(
                    "Stage '{stage_name}' produced:\n{stage_output}\n\nCandidate outgoing edges (in priority order):\n{edge_list}\n\nReturn JSON with the chosen edge_index."
                ),
            }],
            tools: Vec::new(),
            max_output_tokens: Some(2048),
            reasoning_effort: None,
            stream_deltas: false,
        };

        if let Ok(resp) = self.deps.model_provider.invoke(req).await {
            state.extra_input_tokens = state
                .extra_input_tokens
                .saturating_add(resp.usage.input_tokens_total);
            state.extra_output_tokens = state
                .extra_output_tokens
                .saturating_add(resp.usage.output_tokens_total);
            let effective_text = if resp.text.trim().is_empty() {
                resp.reasoning.as_deref().unwrap_or("")
            } else {
                resp.text.as_str()
            };
            if let Some(obj) = extract_json_object(effective_text) {
                if let Some(idx) = obj.get("edge_index").and_then(serde_json::Value::as_u64)
                    && let Some(edge) = candidates.get(idx as usize)
                {
                    return Ok(edge.target_stage.clone());
                }
                if let Some(target) = obj.get("target_stage").and_then(serde_json::Value::as_str)
                    && candidates.iter().any(|e| e.target_stage == target)
                {
                    return Ok(target.to_owned());
                }
            }
            let lower = effective_text.to_ascii_lowercase();
            for edge in candidates {
                if lower.contains(&edge.target_stage.to_ascii_lowercase()) {
                    return Ok(edge.target_stage.clone());
                }
            }
        }
        Ok(fallback)
    }

    // =========================================================================
    // Scorer Execution
    // =========================================================================

    async fn run_matching_scorers(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        compiled: &CompiledOpenFactory,
        provider_config: &str,
        executed_stages: &[StageExecutionRecord],
    ) -> DomainResult<(Vec<ScorerRunResult>, u64, u64)> {
        let mut results = Vec::new();
        let mut scorer_in_tokens = 0u64;
        let mut scorer_out_tokens = 0u64;
        if compiled.scorers.is_empty() {
            return Ok((results, 0, 0));
        }

        let (api_format, api_variant, base_url, auth_header) = self
            .agent_runtime
            .resolve_model_endpoint(org_id, provider_config)
            .await?;

        let executed_worker_set: BTreeSet<String> = executed_stages
            .iter()
            .map(|s| canonical_worker_key(compiled, &s.worker))
            .collect();
        let executed_stage_set: BTreeSet<&str> =
            executed_stages.iter().map(|s| s.stage.as_str()).collect();

        for (slug, scorer) in &compiled.scorers {
            if scorer.sampling_rate <= 0.0 {
                continue;
            }
            let relevant_stages: Vec<&StageExecutionRecord> = match &scorer.target {
                ScorerTarget::Task => executed_stages.iter().collect(),
                ScorerTarget::Workers { workers } => {
                    let canon_targets: BTreeSet<String> = workers
                        .iter()
                        .map(|w| canonical_worker_key(compiled, w))
                        .collect();
                    if !canon_targets
                        .iter()
                        .any(|w| executed_worker_set.contains(w))
                    {
                        continue;
                    }
                    executed_stages
                        .iter()
                        .filter(|s| {
                            canon_targets.contains(&canonical_worker_key(compiled, &s.worker))
                        })
                        .collect()
                }
                ScorerTarget::Stages { stages } => {
                    if !stages
                        .iter()
                        .any(|st| executed_stage_set.contains(st.as_str()))
                    {
                        continue;
                    }
                    executed_stages
                        .iter()
                        .filter(|s| stages.iter().any(|st| st == &s.stage))
                        .collect()
                }
            };

            // Strictly use `scorer.model` (inherited ONLY from `scorerDefaults.model`, NEVER `workerDefaults.model`!).
            let model_name = scorer.model.clone().ok_or_else(|| {
                DomainError::validation(format!(
                    "scorer '{}' has no model configured in scorer.md or scorerDefaults.model",
                    scorer.name
                ))
            })?;

            let transcript = relevant_stages
                .iter()
                .map(|s| {
                    format!(
                        "[stage={} worker={}]\n{}",
                        s.stage,
                        s.worker,
                        s.output.trim()
                    )
                })
                .collect::<Vec<_>>()
                .join("\n\n---\n\n");

            let labels_desc = scorer
                .labels
                .iter()
                .map(|l| {
                    format!(
                        "- \"{}\" (score={}): {}",
                        l.value,
                        l.score,
                        l.description.as_deref().unwrap_or("")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");

            let req = ModelInvokeRequest {
                api_format,
                api_variant,
                base_url: base_url.clone(),
                endpoint_path: None,
                model_name: model_name.clone(),
                auth_header_name: auth_header.as_ref().map(|(k, _)| k.clone()),
                auth_header_value: auth_header.as_ref().map(|(_, v)| v.clone()),
                extra_headers: Vec::new(),
                system_instruction: format!(
                    "You are an impartial Open Factory LLM-as-a-judge scorer named '{}'. \
                     Classify the transcript using ONLY one of the valid labels. \
                     Respond ONLY with JSON: {{\"label\": \"<one_of_valid_labels>\", \"rationale\": \"<short reason>\"}}.",
                    scorer.name
                ),
                messages: vec![ModelChatMessage::User {
                    content: format!(
                        "## Rubric\n{}\n\n## Valid Labels\n{}\n\n## Transcript\n{}",
                        scorer.rubric.trim(),
                        labels_desc,
                        transcript
                    ),
                }],
                tools: Vec::new(),
                max_output_tokens: Some(2048),
                reasoning_effort: None,
                stream_deltas: false,
            };

            let resp = self.deps.model_provider.invoke(req).await?;
            scorer_in_tokens = scorer_in_tokens.saturating_add(resp.usage.input_tokens_total);
            scorer_out_tokens = scorer_out_tokens.saturating_add(resp.usage.output_tokens_total);

            let effective_text = if resp.text.trim().is_empty() {
                resp.reasoning.as_deref().unwrap_or("")
            } else {
                resp.text.as_str()
            };
            let (chosen_label, rationale) = extract_scorer_label(scorer, effective_text)?;
            let verdict = evaluate_scorer_classification(scorer, &chosen_label)?;

            let _ = self
                .audit
                .record(
                    Some(org_id),
                    Some(project_id),
                    Some(ctx.principal_id),
                    AuditCategory::Agent,
                    "open_factory.scorer_evaluated",
                    Some(slug.clone()),
                    if verdict.passed {
                        AuditOutcome::Succeeded
                    } else {
                        AuditOutcome::Failed
                    },
                    Some("open_factory_scorer"),
                    serde_json::json!({
                        "factory_name": compiled.manifest.name,
                        "scorer_slug": slug,
                        "scorer_name": scorer.name,
                        "model": model_name,
                        "label": verdict.label,
                        "score": verdict.score,
                        "passing_score": verdict.passing_score,
                        "passed": verdict.passed,
                    }),
                )
                .await;

            results.push(ScorerRunResult {
                scorer_slug: slug.clone(),
                scorer_name: scorer.name.clone(),
                target: scorer.target.clone(),
                verdict,
                rationale,
                model: model_name,
            });
        }

        Ok((results, scorer_in_tokens, scorer_out_tokens))
    }

    // =========================================================================
    // Benchmark Grading Helper
    // =========================================================================

    #[allow(clippy::too_many_arguments)]
    async fn grade_benchmark_task(
        &self,
        org_id: PublicId,
        compiled: &CompiledOpenFactory,
        provider_config: &str,
        correctness_model: Option<&str>,
        task_prompt: &str,
        success_criteria: &str,
        run_report: &OpenFactoryRunReport,
    ) -> DomainResult<(bool, f64, String, u64, u64)> {
        if run_report.status != OpenFactoryRunStatus::Completed {
            return Ok((
                false,
                0.0,
                "task run did not reach Completed status".to_owned(),
                0,
                0,
            ));
        }

        let judge_model = correctness_model
            .map(ToOwned::to_owned)
            .or_else(|| compiled.effective_scorer_defaults.model.clone());

        let mut grader_in = 0u64;
        let mut grader_out = 0u64;

        if let Some(model_name) = judge_model
            && let Ok((api_format, api_variant, base_url, auth_header)) = self
                .agent_runtime
                .resolve_model_endpoint(org_id, provider_config)
                .await
        {
            let req = ModelInvokeRequest {
                api_format,
                api_variant,
                base_url,
                endpoint_path: None,
                model_name,
                auth_header_name: auth_header.as_ref().map(|(k, _)| k.clone()),
                auth_header_value: auth_header.as_ref().map(|(_, v)| v.clone()),
                extra_headers: Vec::new(),
                system_instruction: "You are a benchmark correctness judge. Grade whether the factory output satisfies the task's success criteria. Respond ONLY with JSON: {\"passed\": true|false, \"score\": 0.0..1.0, \"rationale\": \"...\"}."
                    .to_owned(),
                messages: vec![ModelChatMessage::User {
                    content: format!(
                        "Task Prompt:\n{task_prompt}\n\nSuccess Criteria:\n{success_criteria}\n\nFactory Final Output:\n{}",
                        run_report.final_output
                    ),
                }],
                tools: Vec::new(),
                max_output_tokens: Some(2048),
                reasoning_effort: None,
                stream_deltas: false,
            };

            if let Ok(resp) = self.deps.model_provider.invoke(req).await {
                grader_in = resp.usage.input_tokens_total;
                grader_out = resp.usage.output_tokens_total;
                let effective_text = if resp.text.trim().is_empty() {
                    resp.reasoning.as_deref().unwrap_or("")
                } else {
                    resp.text.as_str()
                };
                if let Some(obj) = extract_json_object(effective_text) {
                    let score = obj
                        .get("score")
                        .and_then(serde_json::Value::as_f64)
                        .map(|s| s.clamp(0.0, 1.0));
                    let passed = obj
                        .get("passed")
                        .and_then(serde_json::Value::as_bool)
                        .or_else(|| score.map(|s| s >= 0.7));
                    let rationale = obj
                        .get("rationale")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("graded by correctness scorer")
                        .to_owned();
                    if let (Some(p), Some(s)) = (passed, score) {
                        return Ok((p, s, rationale, grader_in, grader_out));
                    }
                    if let Some(p) = passed {
                        return Ok((
                            p,
                            if p { 1.0 } else { 0.0 },
                            rationale,
                            grader_in,
                            grader_out,
                        ));
                    }
                }
            }
        }

        // Fallback to aggregated task scorer verdicts if correctness LLM did not emit JSON
        if !run_report.scorers.is_empty() {
            let mean = run_report
                .scorers
                .iter()
                .map(|s| s.verdict.score)
                .sum::<f64>()
                / run_report.scorers.len() as f64;
            let all_passed = run_report.scorers.iter().all(|s| s.verdict.passed);
            return Ok((
                all_passed,
                mean,
                "derived from matching factory scorer verdicts".to_owned(),
                grader_in,
                grader_out,
            ));
        }

        let ok = !run_report.final_output.trim().is_empty();
        Ok((
            ok,
            if ok { 1.0 } else { 0.0 },
            if ok {
                "completed with non-empty output".to_owned()
            } else {
                "completed with empty output".to_owned()
            },
            grader_in,
            grader_out,
        ))
    }

    // =========================================================================
    // Webhook Authentication (Constant-Time Token & Bound HMAC-SHA256 Signature)
    // =========================================================================

    async fn audit_webhook_rejected(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        factory_name: &str,
        webhook_name: &str,
        reason: &str,
    ) {
        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Agent,
                "open_factory.webhook_rejected",
                Some(webhook_name.to_owned()),
                AuditOutcome::Denied,
                Some("open_factory_webhook"),
                serde_json::json!({
                    "factory_name": factory_name,
                    "webhook": webhook_name,
                    "reason": reason,
                }),
            )
            .await;
    }

    /// Verifies webhook authentication. For `WebhookAuthMode::Signature`, returns the
    /// HMAC-verified JSON object payload parsed from `raw_body` and strictly rejects any
    /// mismatch between `req.payload` and the signed `raw_body`.
    async fn verify_webhook_auth(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        compiled: &CompiledOpenFactory,
        webhook_name: &str,
        req: &AutomationTriggerRequest,
    ) -> DomainResult<Option<serde_json::Map<String, serde_json::Value>>> {
        let Some(webhook) = compiled.webhooks.get(webhook_name) else {
            self.audit_webhook_rejected(
                ctx,
                org_id,
                project_id,
                &compiled.manifest.name,
                webhook_name,
                "webhook_not_found",
            )
            .await;
            return Err(DomainError::not_found(format!(
                "webhook '{webhook_name}' not found in factory '{}'",
                compiled.manifest.name
            )));
        };
        if !webhook.enabled {
            self.audit_webhook_rejected(
                ctx,
                org_id,
                project_id,
                &compiled.manifest.name,
                webhook_name,
                "webhook_disabled",
            )
            .await;
            return Err(DomainError::validation(format!(
                "webhook '{webhook_name}' is disabled"
            )));
        }

        // Resolve secret from Cobordum's encrypted SecretStore first; fallback to local ephemeral
        // override ONLY when explicitly supplied (HTTP routes always pass `None`).
        let secret_val = if let Some(meta) = self
            .secret_skill_memory
            .find_project_accessible_secret_by_name(org_id, project_id, &webhook.secret_name)
            .await?
        {
            let decrypted = self
                .secret_skill_memory
                .decrypt_project_accessible_secret(org_id, project_id, meta.id)
                .await?;
            match decrypted
                .get("value")
                .or_else(|| decrypted.values().next())
                .cloned()
                .filter(|s| !s.is_empty())
            {
                Some(v) => v,
                None => {
                    self.audit_webhook_rejected(
                        ctx,
                        org_id,
                        project_id,
                        &compiled.manifest.name,
                        webhook_name,
                        "empty_secret",
                    )
                    .await;
                    return Err(DomainError::new(
                        ErrorCode::Unauthorized,
                        format!("webhook secret '{}' is empty", webhook.secret_name),
                    ));
                }
            }
        } else if let Some(local_secret) = req
            .webhook_secret_override
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            local_secret.to_owned()
        } else {
            self.audit_webhook_rejected(
                ctx,
                org_id,
                project_id,
                &compiled.manifest.name,
                webhook_name,
                "missing_secret",
            )
            .await;
            return Err(DomainError::new(
                ErrorCode::Unauthorized,
                format!(
                    "webhook secret '{}' is not provisioned in project secret store",
                    webhook.secret_name
                ),
            ));
        };

        let verified_payload: Option<serde_json::Map<String, serde_json::Value>> = match webhook
            .auth_mode
        {
            WebhookAuthMode::Token | WebhookAuthMode::UrlToken => {
                let Some(provided) = req.auth_token.as_deref() else {
                    self.audit_webhook_rejected(
                        ctx,
                        org_id,
                        project_id,
                        &compiled.manifest.name,
                        webhook_name,
                        "missing_auth_token",
                    )
                    .await;
                    return Err(DomainError::new(
                        ErrorCode::Unauthorized,
                        format!("webhook '{webhook_name}' requires auth_token"),
                    ));
                };
                if !constant_time_str_eq(provided, &secret_val) {
                    self.audit_webhook_rejected(
                        ctx,
                        org_id,
                        project_id,
                        &compiled.manifest.name,
                        webhook_name,
                        "token_mismatch",
                    )
                    .await;
                    return Err(DomainError::new(
                        ErrorCode::Unauthorized,
                        format!("webhook '{webhook_name}' authentication failed"),
                    ));
                }
                None
            }
            WebhookAuthMode::Signature => {
                // Fail closed on ANY unsupported `signature_scheme`!
                let scheme_str = webhook
                    .signature_scheme
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let require_sha256_prefix = match scheme_str.as_str() {
                    "github" | "github-sha256" => true,
                    "hmac-sha256" | "sentry" => false,
                    other => {
                        self.audit_webhook_rejected(
                            ctx,
                            org_id,
                            project_id,
                            &compiled.manifest.name,
                            webhook_name,
                            "unsupported_signature_scheme",
                        )
                        .await;
                        return Err(DomainError::contract_violation(format!(
                            "webhook '{webhook_name}': unsupported signatureScheme '{other}'"
                        )));
                    }
                };

                let Some(sig_header) = req.signature_header.as_deref() else {
                    self.audit_webhook_rejected(
                        ctx,
                        org_id,
                        project_id,
                        &compiled.manifest.name,
                        webhook_name,
                        "missing_signature_header",
                    )
                    .await;
                    return Err(DomainError::new(
                        ErrorCode::Unauthorized,
                        format!("webhook '{webhook_name}' requires signature_header"),
                    ));
                };
                let Some(raw_body) = req.raw_body.as_deref() else {
                    self.audit_webhook_rejected(
                        ctx,
                        org_id,
                        project_id,
                        &compiled.manifest.name,
                        webhook_name,
                        "missing_raw_body",
                    )
                    .await;
                    return Err(DomainError::new(
                        ErrorCode::Unauthorized,
                        format!("webhook '{webhook_name}' requires raw_body for HMAC verification"),
                    ));
                };
                if !verify_hmac_sha256_signature(
                    &secret_val,
                    raw_body.as_bytes(),
                    sig_header,
                    require_sha256_prefix,
                ) {
                    self.audit_webhook_rejected(
                        ctx,
                        org_id,
                        project_id,
                        &compiled.manifest.name,
                        webhook_name,
                        "signature_mismatch",
                    )
                    .await;
                    return Err(DomainError::new(
                        ErrorCode::Unauthorized,
                        format!("webhook '{webhook_name}' signature verification failed"),
                    ));
                }

                // CRITICAL: Bind HMAC-verified `raw_body` directly to `payload` so a caller
                // cannot sign benign bytes and supply a different `payload` JSON object!
                let Ok(parsed_raw) = serde_json::from_str::<serde_json::Value>(raw_body) else {
                    self.audit_webhook_rejected(
                        ctx,
                        org_id,
                        project_id,
                        &compiled.manifest.name,
                        webhook_name,
                        "invalid_json_raw_body",
                    )
                    .await;
                    return Err(DomainError::new(
                        ErrorCode::Unauthorized,
                        "signed webhook raw_body must be a valid JSON object",
                    ));
                };
                let Some(signed_map) = parsed_raw.as_object().cloned() else {
                    self.audit_webhook_rejected(
                        ctx,
                        org_id,
                        project_id,
                        &compiled.manifest.name,
                        webhook_name,
                        "raw_body_not_json_object",
                    )
                    .await;
                    return Err(DomainError::new(
                        ErrorCode::Unauthorized,
                        "signed webhook raw_body must be a JSON object",
                    ));
                };
                if !req.payload.is_empty() && req.payload != signed_map {
                    self.audit_webhook_rejected(
                        ctx,
                        org_id,
                        project_id,
                        &compiled.manifest.name,
                        webhook_name,
                        "payload_raw_body_mismatch",
                    )
                    .await;
                    return Err(DomainError::new(
                        ErrorCode::Unauthorized,
                        "webhook payload does not match signed raw_body",
                    ));
                }
                Some(signed_map)
            }
        };

        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Agent,
                "open_factory.webhook_verified",
                Some(webhook_name.to_owned()),
                AuditOutcome::Allowed,
                Some("open_factory_webhook"),
                serde_json::json!({
                    "factory_name": compiled.manifest.name,
                    "webhook": webhook_name,
                    "auth_mode": webhook.auth_mode,
                }),
            )
            .await;

        Ok(verified_payload)
    }
}

// =============================================================================
// Pure Helper Functions
// =============================================================================

fn collect_affected_workers(
    compiled: &CompiledOpenFactory,
    automation_target: Option<&CompiledAutomation>,
    req: &OpenFactoryRunRequest,
) -> DomainResult<BTreeSet<String>> {
    let mut workers = BTreeSet::new();
    if let Some(auto) = automation_target {
        match &auto.target {
            AutomationTarget::Worker { worker } => {
                workers.insert(canonical_worker_key(compiled, worker));
            }
            AutomationTarget::Stage { stage } => {
                if let Some(bp) = &compiled.blueprint
                    && let Some(scope) = find_scope_containing_stage(&bp.root, stage)
                {
                    collect_scope_workers(compiled, scope, &mut workers);
                }
            }
        }
        return Ok(workers);
    }
    if let Some(stage_name) = req.stage.as_deref() {
        if let Some(bp) = &compiled.blueprint
            && let Some(scope) = find_scope_containing_stage(&bp.root, stage_name)
        {
            collect_scope_workers(compiled, scope, &mut workers);
        }
        return Ok(workers);
    }
    if let Some(worker_name) = req.worker.as_deref() {
        workers.insert(canonical_worker_key(compiled, worker_name));
        return Ok(workers);
    }
    if let Some(bp) = &compiled.blueprint {
        collect_scope_workers(compiled, &bp.root, &mut workers);
    } else {
        workers.insert(canonical_worker_key(compiled, &compiled.foreman_worker));
    }
    Ok(workers)
}

fn collect_scope_workers(
    compiled: &CompiledOpenFactory,
    scope: &CompiledScope,
    out: &mut BTreeSet<String>,
) {
    out.insert(canonical_worker_key(compiled, &scope.worker));
    for stage in scope.stages.values() {
        out.insert(canonical_worker_key(compiled, &stage.worker));
        if let CompiledStageBody::Scope(nested) = &stage.body {
            collect_scope_workers(compiled, nested, out);
        }
    }
}

fn parse_x_cobordum_sandbox_mode(
    compiled: &CompiledOpenFactory,
) -> DomainResult<Option<SandboxIsolationMode>> {
    let Some(ext) = compiled.manifest.extensions.get("x-cobordum") else {
        return Ok(None);
    };
    let Some(mode_str) = ext.get("sandboxMode").and_then(serde_json::Value::as_str) else {
        return Ok(None);
    };
    match mode_str.trim() {
        "dual_sandbox" | "dual" => Ok(Some(SandboxIsolationMode::DualSandbox)),
        "direct" => Ok(Some(SandboxIsolationMode::Direct)),
        other => Err(DomainError::validation(format!(
            "x-cobordum.sandboxMode: unsupported value '{other}' (expected 'direct' or 'dual_sandbox')"
        ))),
    }
}

fn resolve_provider_config(compiled: &CompiledOpenFactory, req_override: Option<&str>) -> String {
    if let Some(p) = req_override.map(str::trim).filter(|s| !s.is_empty()) {
        return p.to_owned();
    }
    if let Some(p) = compiled
        .manifest
        .extensions
        .get("x-cobordum")
        .and_then(|v| v.get("defaultProvider"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return p.to_owned();
    }
    "local-ollama".to_owned()
}

fn resolve_worker_model(
    compiled: &CompiledOpenFactory,
    worker: &CompiledWorker,
) -> (String, Option<ModelReasoningConfig>) {
    match &worker.execution {
        Some(ExecutionSelection::Model { model }) => (model.clone(), None),
        Some(ExecutionSelection::Harness(h)) => (
            h.model.clone(),
            h.reasoning_level
                .as_ref()
                .map(|effort| ModelReasoningConfig {
                    effort: effort.clone(),
                }),
        ),
        None => {
            let fallback = compiled
                .effective_worker_defaults
                .model
                .clone()
                .or_else(|| {
                    compiled
                        .effective_worker_defaults
                        .harness
                        .as_ref()
                        .map(|h| h.model.clone())
                })
                .unwrap_or_else(|| "inkling-2-mini:latest".to_owned());
            (fallback, None)
        }
    }
}

fn format_prompt_params(params: &BTreeMap<String, PromptParamValue>) -> Option<String> {
    if params.is_empty() {
        return None;
    }
    let mut lines = Vec::new();
    // Place `additional_instructions` first when present for prominence.
    if let Some(val) = params.get("additional_instructions") {
        let text = prompt_param_text(val);
        if !text.trim().is_empty() {
            lines.push(format!("Additional Instructions:\n{}", text.trim()));
        }
    }
    for (k, val) in params {
        if k == "additional_instructions" {
            continue;
        }
        let text = prompt_param_text(val);
        if !text.trim().is_empty() {
            lines.push(format!("- {k}: {}", text.trim()));
        }
    }
    (!lines.is_empty()).then(|| lines.join("\n"))
}

fn prompt_param_text(val: &PromptParamValue) -> &str {
    match val {
        PromptParamValue::Scalar { value } => value,
        PromptParamValue::Text { text } => text,
    }
}

fn to_kebab_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "factory".to_owned()
    } else {
        out
    }
}

fn build_cobordum_skill_md(slug: &str, description: &str, body: &str) -> String {
    let clean_desc: String = description
        .replace(['\r', '\n'], " ")
        .chars()
        .take(512)
        .collect();
    let desc_yaml = serde_json::to_string(clean_desc.trim()).unwrap_or_else(|_| "\"\"".to_owned());
    format!(
        "---\nname: {slug}\ndescription: {desc_yaml}\n---\n\n{}",
        body.trim()
    )
}

fn parse_hook_policy_rules(raw_json: &str) -> Option<Vec<HookPolicyRule>> {
    let val: serde_json::Value = serde_json::from_str(raw_json).ok()?;
    let obj = val.as_object()?;
    let hooks_val = obj.get("hooks")?;
    // Format 1 (`cobordum`): `{ "hooks": [ { ... } ] }`
    if let Some(arr) = hooks_val.as_array() {
        let mut rules = Vec::with_capacity(arr.len());
        for item in arr {
            rules.push(serde_json::from_value::<HookPolicyRule>(item.clone()).ok()?);
        }
        return Some(rules);
    }
    // Format 2 (`cursor`): `{ "version": 1, "hooks": { "<event>": [ { "command": "...", ... } ] } }`
    if let Some(event_map) = hooks_val.as_object() {
        let mut rules = Vec::new();
        for event_entries in event_map.values() {
            let arr = event_entries.as_array()?;
            for item in arr {
                rules.push(serde_json::from_value::<HookPolicyRule>(item.clone()).ok()?);
            }
        }
        return Some(rules);
    }
    None
}

fn repo_matches_with_forge(
    compiled: &CompiledOpenFactory,
    repo: &cobordum_domain::open_factory::RepositorySpec,
    repo_ref: &cobordum_domain::open_factory::RepositoryRef,
) -> bool {
    if repo.owner != repo_ref.owner || repo.name != repo_ref.name {
        return false;
    }
    let Some(ref_forge) = repo_ref.code_forge.as_deref() else {
        // Compile-time validation (`validate_repo_ref_in_factory`) already rejected any
        // ambiguous `(owner, name)` across multiple forges when `codeForge` is omitted.
        return true;
    };
    let single_forge = (compiled.manifest.code_forges.len() == 1)
        .then(|| compiled.manifest.code_forges[0].as_str());
    let eff_repo_forge = repo.code_forge.as_deref().or(single_forge);
    eff_repo_forge == Some(ref_forge)
}

fn evaluate_single_hook_policy(
    hook: &HookSource,
    compiled: &CompiledOpenFactory,
    bundle: &OpenFactoryBundle,
    canon_worker_name: &str,
    candidate_texts: &[&str],
) -> HookRuntimeOutcome {
    // Only repository-relative hooks resolve inside `bundle.files`; never strip leading `/` from
    // non-repository absolute runner paths!
    let policy_raw = if hook.repository.is_some() {
        let trimmed = hook.path.trim_end_matches('/');
        bundle
            .files
            .get(&hook.path)
            .or_else(|| bundle.files.get(&format!("{trimmed}/hooks.json")))
    } else {
        bundle.files.get(&hook.path)
    };

    let Some(raw_json) = policy_raw else {
        // If hook explicitly permits deferred repository loading and the matching repo (including
        // `codeForge` disambiguation) is deferred, allow until repo checkout.
        if hook.allow_deferred
            && let Some(repo_ref) = &hook.repository
            && compiled
                .manifest
                .repositories
                .iter()
                .any(|r| r.deferred && repo_matches_with_forge(compiled, r, repo_ref))
        {
            return HookRuntimeOutcome::Allow;
        }
        return HookRuntimeOutcome::LoadError;
    };

    let Some(rules) = parse_hook_policy_rules(raw_json) else {
        return HookRuntimeOutcome::LoadError;
    };

    let mut saw_ask = false;
    for rule in &rules {
        let _ = (&rule.name, &rule.command);
        if !rule.match_workers.is_empty()
            && !rule
                .match_workers
                .iter()
                .any(|w| w == "*" || canonical_worker_key(compiled, w) == canon_worker_name)
        {
            continue;
        }
        if let Some(dec) = rule.decision.as_deref() {
            match dec.trim().to_ascii_lowercase().as_str() {
                "deny" => return HookRuntimeOutcome::Deny,
                "ask" => saw_ask = true,
                _ => {}
            }
        }
        for pat in &rule.deny_patterns {
            match RegexBuilder::new(pat)
                .size_limit(HOOK_REGEX_SIZE_LIMIT)
                .dfa_size_limit(HOOK_REGEX_SIZE_LIMIT)
                .build()
            {
                Ok(re) => {
                    if candidate_texts.iter().any(|txt| re.is_match(txt)) {
                        return HookRuntimeOutcome::Deny;
                    }
                }
                Err(_) => return HookRuntimeOutcome::ExecError,
            }
        }
        for pat in &rule.ask_patterns {
            match RegexBuilder::new(pat)
                .size_limit(HOOK_REGEX_SIZE_LIMIT)
                .dfa_size_limit(HOOK_REGEX_SIZE_LIMIT)
                .build()
            {
                Ok(re) => {
                    if candidate_texts.iter().any(|txt| re.is_match(txt)) {
                        saw_ask = true;
                    }
                }
                Err(_) => return HookRuntimeOutcome::ExecError,
            }
        }
    }

    if saw_ask {
        HookRuntimeOutcome::AskUnanswered
    } else {
        HookRuntimeOutcome::Allow
    }
}

fn find_scope_containing_stage<'a>(
    scope: &'a CompiledScope,
    stage_name: &str,
) -> Option<&'a CompiledScope> {
    if scope.stages.contains_key(stage_name) {
        return Some(scope);
    }
    for st in scope.stages.values() {
        if let CompiledStageBody::Scope(nested) = &st.body
            && let Some(found) = find_scope_containing_stage(nested, stage_name)
        {
            return Some(found);
        }
    }
    None
}

fn compose_stage_prompt(
    stage: &CompiledStage,
    stage_prompt: &str,
    stage_params: &BTreeMap<String, PromptParamValue>,
    initial_user_message: Option<&str>,
    prior_stages: &[StageExecutionRecord],
    recorded_gates: &BTreeMap<String, String>,
) -> String {
    let mut parts = Vec::new();
    let title = stage.display_name.as_deref().unwrap_or(&stage.name);
    parts.push(format!("[Blueprint Stage: {} ({})]", stage.name, title));
    if let Some(msg) = initial_user_message
        && !msg.trim().is_empty()
    {
        parts.push(format!("[Task Input]\n{}", msg.trim()));
    }
    let scoped_gates: Vec<String> = recorded_gates
        .iter()
        .filter(|(k, _)| k.contains(':'))
        .map(|(k, v)| format!("- {k} = {v}"))
        .collect();
    if !scoped_gates.is_empty() {
        parts.push(format!(
            "[Satisfied Human Gates]\n{}",
            scoped_gates.join("\n")
        ));
    }
    if !prior_stages.is_empty() {
        let context = prior_stages
            .iter()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(|s| {
                let snippet: String = s.output.trim().chars().take(8000).collect();
                format!("- stage '{}' ({}): {snippet}", s.stage, s.worker)
            })
            .collect::<Vec<_>>()
            .join("\n");
        parts.push(format!("[Upstream Stage Outputs]\n{context}"));
    }
    if let Some(inputs) = &stage.inputs {
        parts.push(format!("[Expected Inputs]\n{}", inputs.trim()));
    }
    if !stage_prompt.trim().is_empty() {
        parts.push(format!("[Stage Instructions]\n{}", stage_prompt.trim()));
    }
    if let Some(params_block) = format_prompt_params(stage_params) {
        parts.push(format!("[Stage Parameters]\n{params_block}"));
    }
    if let Some(outputs) = &stage.outputs {
        parts.push(format!("[Expected Outputs]\n{}", outputs.trim()));
    }
    parts.join("\n\n")
}

/// Evaluates `<gate> == '<value>'`, `<gate> == "<value>"`, or `!=` against recorded gate answers.
/// Returns `Some(true)` on match, `Some(false)` on mismatch OR when `<gate>` has NOT been recorded
/// (preventing unapproved gate branches from ever being taken via fallback!), and `None` if
/// `when_expr` is not a gate equality/inequality predicate.
fn eval_gate_equality_expr(
    when_expr: &str,
    recorded_gates: &BTreeMap<String, String>,
) -> Option<bool> {
    let trimmed = when_expr.trim();
    let (lhs, rhs, is_eq) = if let Some((l, r)) = trimmed.split_once("==") {
        (l.trim(), r.trim(), true)
    } else if let Some((l, r)) = trimmed.split_once("!=") {
        (l.trim(), r.trim(), false)
    } else {
        return None;
    };
    if lhs.is_empty() || lhs.contains(char::is_whitespace) {
        return None;
    }
    let expected = rhs
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| rhs.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .unwrap_or(rhs)
        .trim();
    let Some(actual) = recorded_gates.get(lhs) else {
        return Some(false);
    };
    let eq = actual.trim().eq_ignore_ascii_case(expected);
    Some(if is_eq { eq } else { !eq })
}

fn evaluate_condition_text(
    when_expr: &str,
    recorded_gates: &BTreeMap<String, String>,
    stage_output: &str,
) -> bool {
    if let Some(matched) = eval_gate_equality_expr(when_expr, recorded_gates) {
        return matched;
    }
    deterministic_when_matches(when_expr, "", &stage_output.to_ascii_lowercase())
}

/// Extracts the token value from the LAST line containing `prefix` (case-insensitive, e.g., `verdict:`),
/// tolerating optional Markdown emphasis such as `**VERDICT**: pass` or `**VERDICT:** \`pass\``.
fn extract_last_directive_value(text: &str, prefix_lower: &str) -> Option<String> {
    let prefix_key = prefix_lower.trim_end_matches(':');
    let needle = format!("{prefix_key}:");
    let mut found: Option<String> = None;
    for line in text.lines() {
        let stripped_md = line.replace("**", "").replace("__", "").replace('`', "");
        let lower_line = stripped_md.to_ascii_lowercase();
        if let Some(pos) = lower_line.find(&needle) {
            let after = stripped_md[pos + needle.len()..].trim();
            let cleaned = after
                .trim_matches(|c: char| matches!(c, '*' | '\'' | '"' | '.' | ',' | ';' | ':'))
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| matches!(c, '*' | '\'' | '"' | '.' | ',' | ';' | ':'));
            if !cleaned.is_empty() {
                found = Some(cleaned.to_owned());
            }
        }
    }
    found
}

fn deterministic_verdict_matches(when_expr: &str, target_stage: &str, lower_verdict: &str) -> bool {
    let lower_when = when_expr.to_ascii_lowercase();
    if lower_verdict == "changes_requested" {
        return lower_when.contains("changes_requested")
            || lower_when.contains("changes requested");
    }
    if lower_verdict == "pass" {
        return !lower_when.contains("changes_requested")
            && (lower_when.contains("verdict is pass") || contains_word(&lower_when, "pass"));
    }
    if lower_verdict == "needs_spec" {
        return lower_when.contains("needs_spec")
            || lower_when.contains("specification")
            || target_stage.eq_ignore_ascii_case("spec");
    }
    if lower_verdict == "direct_fix" {
        return lower_when.contains("direct_fix") || lower_when.contains("direct fix");
    }
    if lower_verdict == "out_of_scope" {
        return lower_when.contains("out_of_scope") || lower_when.contains("out of scope");
    }
    contains_word(&lower_when, lower_verdict)
        || (!target_stage.is_empty() && target_stage.eq_ignore_ascii_case(lower_verdict))
}

fn deterministic_when_matches(when_expr: &str, target_stage: &str, lower_out: &str) -> bool {
    let lower_when = when_expr.to_ascii_lowercase();

    // Strong review/triage verdict discrimination (mutually exclusive tokens first!)
    if lower_when.contains("changes_requested") || lower_when.contains("changes requested") {
        return lower_out.contains("changes_requested") || lower_out.contains("changes requested");
    }
    if lower_when.contains("verdict is pass")
        || lower_when.contains("== 'pass'")
        || lower_when.contains("== \"pass\"")
    {
        return !lower_out.contains("changes_requested")
            && !lower_out.contains("changes requested")
            && contains_word(lower_out, "pass");
    }
    if lower_when.contains("out of scope") || lower_when.contains("out_of_scope") {
        return lower_out.contains("out_of_scope") || lower_out.contains("out of scope");
    }
    if lower_when.contains("direct fix") || lower_when.contains("direct_fix") {
        return lower_out.contains("direct_fix") || lower_out.contains("direct fix");
    }
    if lower_when.contains("specification") || lower_when.contains("needs_spec") {
        return lower_out.contains("needs_spec")
            || (!lower_out.contains("direct_fix")
                && !lower_out.contains("out_of_scope")
                && lower_out.contains("specification"));
    }

    // Generic snake_case token match (any identifier with `_` mentioned in both `when` and output)
    for token in lower_when
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| t.contains('_') && t.len() >= 3)
    {
        if lower_out.contains(token) {
            return true;
        }
    }

    // Target stage name explicitly cited as verdict
    !target_stage.is_empty()
        && target_stage != "end"
        && contains_word(lower_out, &target_stage.to_ascii_lowercase())
}

fn contains_word(haystack: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    haystack
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok == word)
}

fn extract_scorer_label(scorer: &CompiledScorer, raw_text: &str) -> DomainResult<(String, String)> {
    if let Some(obj) = extract_json_object(raw_text)
        && let Some(lbl) = obj.get("label").and_then(serde_json::Value::as_str)
    {
        let rationale = obj
            .get("rationale")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        if let Some(matched) = scorer
            .labels
            .iter()
            .find(|l| l.value.eq_ignore_ascii_case(lbl.trim()))
        {
            return Ok((matched.value.clone(), rationale));
        }
    }

    // Word-level scan against declared labels
    let lower = raw_text.to_ascii_lowercase();
    for lbl in &scorer.labels {
        if contains_word(&lower, &lbl.value.to_ascii_lowercase()) {
            return Ok((lbl.value.clone(), raw_text.trim().to_owned()));
        }
    }

    Err(DomainError::validation(format!(
        "scorer '{}' response did not contain any valid classification label: '{}'",
        scorer.name,
        raw_text.chars().take(200).collect::<String>()
    )))
}

fn extract_json_object(raw: &str) -> Option<serde_json::Value> {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw.trim())
        && v.is_object()
    {
        return Some(v);
    }
    let start = raw.find('{')?;
    let end = raw.rfind('}')?;
    (end > start)
        .then(|| serde_json::from_str::<serde_json::Value>(&raw[start..=end]).ok())
        .flatten()
}

fn apply_benchmark_configuration(
    base: &CompiledOpenFactory,
    cfg: &BenchmarkConfiguration,
) -> DomainResult<CompiledOpenFactory> {
    let mut cloned = base.clone();
    for ov in &cfg.workers {
        let canon = canonical_worker_key(&cloned, &ov.worker);
        let worker = cloned.workers.get_mut(&canon).ok_or_else(|| {
            DomainError::validation(format!(
                "benchmark configuration '{}' references unknown worker '{}'",
                cfg.name, ov.worker
            ))
        })?;
        if let Some(model) = &ov.model {
            worker.execution = Some(ExecutionSelection::Model {
                model: model.clone(),
            });
        } else if let Some(h) = &ov.harness {
            worker.execution = Some(ExecutionSelection::Harness(CompiledHarness {
                harness_type: h.harness_type.clone(),
                model: h.model.clone(),
                reasoning_level: None,
                auth: h.auth.clone(),
                extensions: h.extensions.clone(),
            }));
        }
    }
    Ok(cloned)
}

fn collect_default_gate_answers(scope: &CompiledScope, out: &mut BTreeMap<String, String>) {
    for (stage_name, stage) in &scope.stages {
        for gate in &stage.gates {
            if let Some(first_opt) = gate
                .outputs
                .split('|')
                .map(str::trim)
                .find(|s| !s.is_empty())
            {
                out.insert(format!("{stage_name}:{}", gate.name), first_opt.to_owned());
            }
        }
        if let CompiledStageBody::Scope(nested) = &stage.body {
            collect_default_gate_answers(nested, out);
        }
    }
}

/// Constant-time, length-hiding string comparison over fixed 32-byte SHA-256 digests.
fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let da = Sha256::digest(a.as_bytes());
    let db = Sha256::digest(b.as_bytes());
    bool::from(da.as_slice().ct_eq(db.as_slice()))
}

fn verify_hmac_sha256_signature(
    secret: &str,
    body: &[u8],
    signature_header: &str,
    require_sha256_prefix: bool,
) -> bool {
    let trimmed = signature_header.trim();
    let hex_sig = if require_sha256_prefix {
        let Some(stripped) = trimmed
            .strip_prefix("sha256=")
            .or_else(|| trimmed.strip_prefix("SHA256="))
        else {
            return false;
        };
        stripped
    } else {
        trimmed
            .strip_prefix("sha256=")
            .or_else(|| trimmed.strip_prefix("SHA256="))
            .unwrap_or(trimmed)
    };
    let Ok(expected_bytes) = hex::decode(hex_sig) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(body);
    let computed = mac.finalize().into_bytes();
    if computed.len() != expected_bytes.len() {
        return false;
    }
    bool::from(computed.as_slice().ct_eq(expected_bytes.as_slice()))
}
