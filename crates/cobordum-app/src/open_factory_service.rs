//! Open Factory Spec (OFS v0.2.0) Execution, Scoring, Benchmarking & Automation Service.
//!
//! Strict Hexagonal Purity: contains ZERO `std::env` or `std::fs` calls.
//! All directory trees, imported shared sources, and local ephemeral secrets are loaded by
//! driving adapters (CLI or HTTP) via `FactoryTreeLoaderPort` before invoking this service.

use crate::agent_runtime_service::{
    AgentRuntimeService, FactoryProviderTarget, LaunchSubmission, TurnExpectation, TurnRunSummary,
};
use crate::audit_service::AuditService;
use crate::context::AppDeps;
use crate::secret_skill_memory_service::SecretSkillMemoryService;
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::events::{ContentBlock, ModelOutputStopReason};
use cobordum_domain::factory_checkpoint::{StageEntry, WorkerWait};
use cobordum_domain::interaction::AgentInteraction;
use cobordum_domain::open_factory::{
    AutomationTarget, CompiledAutomation, CompiledBlueprintEdge, CompiledOpenFactory,
    CompiledScope, CompiledScorer, CompiledStage, CompiledStageBody, CompiledWorker,
    ExecutionSelection, GateEvaluationStatus, GateOutputs, HookRuntimeOutcome, HookSource,
    OpenFactoryBundle, PromptParamValue, ScorerTarget, ScorerVerdict, WebhookAuthMode,
    canonical_worker_key, check_blueprint_transition_budget, evaluate_blueprint_gate_pause,
    evaluate_effective_hooks, evaluate_gate_predicate, evaluate_scorer_classification,
    match_automation_triggers, resolve_compiled_worker, validate_hook_runtime_capabilities,
};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext};
use cobordum_domain::sandbox_contract::{SandboxIsolationMode, TaintLevel};
use cobordum_domain::swarm::merge_sandbox_mode;
use hmac::{Hmac, KeyInit as _, Mac};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;
use subtle::ConstantTimeEq as _;

mod benchmark;
mod blueprint;
mod checkpoint;
mod grading;
mod listing;
use checkpoint::ScopeFrame;
pub(crate) use checkpoint::cancel_worker_pauses;
pub use checkpoint::{FactoryProgress, FactoryResumeRequest, FactoryRunView, KIND_FACTORY_RUN};
pub use checkpoint::{FactoryWorkerAction, FactoryWorkerView, WorkerControl, WorkerState};
pub use listing::{FactoryRunPage, FactoryRunQuery};
mod prompts;
mod provisioning;
use grading::is_gradable;
use prompts::compose_stage_prompt;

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
    /// Single-use human answers keyed by `"<stage>:<gate>"` or `"<gate>"`.
    /// A scoped key takes priority and leaves the bare key for another stage.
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

impl StageExecutionRecord {
    fn denied(&self) -> bool {
        self.execution_mode == "hook_denied"
    }
}

/// Each completed visit clears or replaces its gate answers before a
/// successor can run. An in-progress body has no span yet. Never look
/// past a denied visit to find a previously approved output.
fn decided_leaf(
    stages: &[StageExecutionRecord],
    spans: &[std::ops::Range<usize>],
) -> Option<usize> {
    let span = spans.last()?;
    let visit = stages.get(span.clone())?;
    (!visit.is_empty() && !visit.iter().any(StageExecutionRecord::denied)).then(|| span.end - 1)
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
    pub run_id: PublicId,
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

/// A benchmark may also observe a terminal failure without a run report.
/// Keep that case out of the three valid checkpoint report shapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchmarkTaskStatus {
    Completed,
    PausedOnGate,
    PausedOnToolApproval,
    Failed,
}

impl From<OpenFactoryRunStatus> for BenchmarkTaskStatus {
    fn from(value: OpenFactoryRunStatus) -> Self {
        match value {
            OpenFactoryRunStatus::Completed => Self::Completed,
            OpenFactoryRunStatus::PausedOnGate => Self::PausedOnGate,
            OpenFactoryRunStatus::PausedOnToolApproval => Self::PausedOnToolApproval,
        }
    }
}

/// Result of replaying a single benchmark task under one configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkTaskRunResult {
    pub run_id: PublicId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_gate: Option<PendingHumanGate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_tool_interaction: Option<PublicId>,
    pub task_slug: String,
    pub task_title: String,
    pub passed: bool,
    pub score: f64,
    pub run_status: BenchmarkTaskStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ErrorCode>,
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

/// A matched automation that ended without a report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailedAutomationRun {
    pub automation_name: String,
    pub error_code: ErrorCode,
    pub message: String,
}

/// Complete report for an automation trigger evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutomationTriggerReport {
    pub factory_name: String,
    pub provider: String,
    pub event: String,
    pub webhook_verified: bool,
    /// Every match. One that is in neither `runs` nor `failures` was not started.
    pub matched_automations: Vec<String>,
    pub runs: Vec<MatchedAutomationRun>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<FailedAutomationRun>,
}

// =============================================================================
// Internal Execution State
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProvisionedWorker {
    config_id: PublicId,
    profile_id: PublicId,
    model_name: String,
}

impl ProvisionedWorker {
    // The full stage and worker keys remain in the execution record. They
    // need not be valid display names, including on a post-gate launch.
    fn agent_name(&self, label: &str) -> String {
        cobordum_domain::identity::generated_resource_name(label, self.profile_id)
    }

    fn launch(&self, name: String, sandbox_mode: SandboxIsolationMode) -> LaunchSubmission {
        LaunchSubmission {
            config: Some(self.config_id),
            profile: Some(self.profile_id),
            name: Some(self.agent_name(&name)),
            sandbox_mode: Some(sandbox_mode),
            ..Default::default()
        }
    }
}

// Only the edge counter can produce TransitionLimit. A provider, scorer or
// store may return the same error code and must still abort the benchmark.
enum ExecutionFailure {
    TransitionLimit(DomainError),
    Other(DomainError),
}

impl From<DomainError> for ExecutionFailure {
    fn from(error: DomainError) -> Self {
        Self::Other(error)
    }
}

// An outcome is returned only after the owner has committed its checkpoint.
enum RunAttempt {
    Report(Box<OpenFactoryRunReport>),
    TransitionLimit {
        run_id: PublicId,
        error: DomainError,
        input_tokens: u64,
        output_tokens: u64,
    },
}

impl RunAttempt {
    fn into_report(self) -> DomainResult<OpenFactoryRunReport> {
        match self {
            Self::Report(report) => Ok(*report),
            Self::TransitionLimit { error, .. } => Err(error),
        }
    }
}

#[derive(Debug)]
struct FactoryExecState<'a> {
    run_id: PublicId,
    // Innermost frame first. Unwinding a pause pushes each parent once.
    frames: Vec<ScopeFrame>,
    // Expected positions advance only after this run executes a turn.
    worker_turns: BTreeMap<PublicId, i64>,
    ctx: &'a AuthContext,
    org_id: PublicId,
    project_id: PublicId,
    compiled: &'a CompiledOpenFactory,
    req: &'a OpenFactoryRunRequest,
    effective_sandbox: SandboxIsolationMode,
    provider_target: FactoryProviderTarget,
    provisioned_workers: BTreeMap<String, ProvisionedWorker>,
    stages: Vec<StageExecutionRecord>,
    // Each completed invocation covers a contiguous range of leaf records.
    // Includes nested scopes and repeated visits to the same stage.
    stage_spans: BTreeMap<String, Vec<std::ops::Range<usize>>>,
    recorded_gates: BTreeMap<String, String>,
    consumed_gate_answers: BTreeSet<String>,
    hook_diagnostics: Vec<String>,
    transitions_taken: u32,
    pending_gate: Option<(PendingHumanGate, AgentInteraction)>,
    worker_wait: Option<WorkerWait>,
    initial_prompt: String,
    extra_input_tokens: u64,
    extra_output_tokens: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HookPolicyRule {
    #[serde(default, rename = "name")]
    _name: Option<String>,
    #[serde(default, rename = "event")]
    _event: Option<String>,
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
    ) -> Self {
        Self {
            deps,
            audit,
            agent_runtime,
            secret_skill_memory,
        }
    }

    /// Executes an Open Factory Spec (OFS v0.2.0) run (blueprint, stage, automation, or worker).
    pub async fn run_factory(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        compiled: &CompiledOpenFactory,
        _bundle: &OpenFactoryBundle,
        req: OpenFactoryRunRequest,
    ) -> DomainResult<OpenFactoryRunReport> {
        self.run_factory_internal(ctx, org_id, project_id, compiled, req, None)
            .await?
            .into_report()
    }

    async fn run_factory_internal(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        compiled: &CompiledOpenFactory,
        req: OpenFactoryRunRequest,
        benchmark_provider: Option<&FactoryProviderTarget>,
    ) -> DomainResult<RunAttempt> {
        let started = Instant::now();

        // 1. Authorization checks upfront
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;

        if [
            req.worker.is_some(),
            req.stage.is_some(),
            req.automation.is_some(),
        ]
        .into_iter()
        .filter(|v| *v)
        .count()
            > 1
        {
            return Err(DomainError::validation(
                "choose at most one worker, stage or automation",
            ));
        }
        check_blueprint_transition_budget(0, req.max_transitions)?;
        if let Some(bp) = &compiled.blueprint {
            bp.validate_gate_predicates()?;
        }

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
                cloned.refresh_effective_hash()?;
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

        // 6. Benchmark tasks each receive their own workspace and profiles.
        let provider_target = if let Some(target) = benchmark_provider {
            self.agent_runtime
                .check_factory_provider(org_id, target)
                .await?;
            target.clone()
        } else {
            self.agent_runtime
                .factory_provider_target(org_id, &provider_config)
                .await?
        };
        let provisioned_workers = self
            .provision_factory_workers(
                ctx,
                org_id,
                project_id,
                active_compiled,
                &affected_workers,
                benchmark_provider.is_some(),
                &provider_config,
            )
            .await?;

        let initial_taint = req.initial_taint.unwrap_or(TaintLevel::Trusted);
        let run_id = PublicId::new(IdKind::OpenFactoryRun);
        let running = self
            .start_checkpoint(org_id, project_id, run_id, &active_compiled.manifest.name)
            .await?;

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
                    "run_id": run_id,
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
            run_id,
            frames: Vec::new(),
            worker_turns: BTreeMap::new(),
            ctx,
            org_id,
            project_id,
            compiled: active_compiled,
            req: &req,
            effective_sandbox,
            provider_target,
            provisioned_workers,
            stages: Vec::new(),
            stage_spans: BTreeMap::new(),
            // Strictly start empty; gates are recorded ONLY when opened and satisfied!
            recorded_gates: BTreeMap::new(),
            consumed_gate_answers: BTreeSet::new(),
            hook_diagnostics: Vec::new(),
            transitions_taken: 0,
            pending_gate: None,
            worker_wait: None,
            initial_prompt,
            extra_input_tokens: 0,
            extra_output_tokens: 0,
        };

        // 7. Determine entry mode & execute; record `open_factory.run_failed` if execution errors.
        let exec_res: Result<String, ExecutionFailure> = async {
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
                self.execute_scope(&mut state, &blueprint.root, None, initial_taint)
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

        self.finish_execution(running, state, exec_res, started, 0)
            .await
    }

    /// Evaluates webhook authentication (if specified), matches enabled automations,
    /// and executes each matched automation via `run_factory` with `TaintLevel::Untrusted`.
    /// A failure leaves the other automations running and their reports intact. The call
    /// returns an error only if none of them produced a report.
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

        check_blueprint_transition_budget(0, req.max_transitions)?;
        parse_x_cobordum_sandbox_mode(compiled)?;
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

        let matched_names: Vec<String> = compiled
            .automations
            .iter()
            .filter(|(_, automation)| {
                match_automation_triggers(automation, &req.provider, &req.event, &effective_payload)
            })
            .map(|(name, _)| name.clone())
            .collect();

        if matched_names.len() > MAX_TRIGGERED_AUTOMATIONS_PER_EVENT {
            return Err(DomainError::validation(format!(
                "event {}/{} matched {} automations, exceeding MAX_TRIGGERED_AUTOMATIONS_PER_EVENT ({MAX_TRIGGERED_AUTOMATIONS_PER_EVENT})",
                req.provider,
                req.event,
                matched_names.len()
            )));
        }

        let mut runs = Vec::with_capacity(matched_names.len());
        let mut failures = Vec::new();
        let mut first_error = None;
        let payload_str =
            serde_json::to_string_pretty(&effective_payload).unwrap_or_else(|_| "{}".to_owned());

        for name in &matched_names {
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
            match self
                .run_factory(ctx, org_id, project_id, compiled, bundle, run_req)
                .await
            {
                Ok(report) => runs.push(MatchedAutomationRun {
                    automation_name: name.clone(),
                    report,
                }),
                Err(error) => {
                    failures.push(FailedAutomationRun {
                        automation_name: name.clone(),
                        error_code: error.code,
                        message: error.message.clone(),
                    });
                    // The runtime is going away. Do not start more work on it.
                    let stopping = error.code == ErrorCode::ServiceUnavailable;
                    first_error.get_or_insert(error);
                    if stopping {
                        break;
                    }
                }
            }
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
                if failures.is_empty() {
                    AuditOutcome::Succeeded
                } else {
                    AuditOutcome::Failed
                },
                Some("open_factory_service"),
                serde_json::json!({
                    "factory_name": compiled.manifest.name,
                    "provider": req.provider,
                    "event": req.event,
                    "webhook_verified": webhook_verified,
                    "matched_automations": matched_names,
                    "failed_automations": failures
                        .iter()
                        .map(|f| serde_json::json!({
                            "automation_name": f.automation_name,
                            "error_code": f.error_code,
                        }))
                        .collect::<Vec<_>>(),
                }),
            )
            .await;

        // A sender must not read an event that did no work as delivered.
        if runs.is_empty()
            && let Some(mut error) = first_error
        {
            if matched_names.len() > 1 {
                error.message = format!(
                    "none of the {} matched automations completed, starting with '{}': {}",
                    matched_names.len(),
                    failures[0].automation_name,
                    error.message
                );
            }
            return Err(error);
        }

        Ok(AutomationTriggerReport {
            factory_name: compiled.manifest.name.clone(),
            provider: req.provider,
            event: req.event,
            webhook_verified,
            matched_automations: matched_names,
            runs,
            failures,
        })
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
            let outcome =
                evaluate_single_hook_policy(hook, state.compiled, &canon_worker, &all_texts);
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

    async fn execute_worker_turn(
        &self,
        state: &mut FactoryExecState<'_>,
        worker: &str,
        agent_id: PublicId,
        prompt: String,
        taint: TaintLevel,
    ) -> DomainResult<TurnRunSummary> {
        let config = state.provisioned_workers.get(worker).ok_or_else(|| {
            DomainError::internal(format!("missing provisioned worker '{worker}'"))
        })?;
        let position = state.worker_turns.entry(agent_id).or_default();
        let expected = TurnExpectation {
            org_id: state.org_id,
            project_id: state.project_id,
            config_id: config.config_id,
            profile_id: config.profile_id,
            provider_target: &state.provider_target,
            sandbox_mode: state.effective_sandbox,
            turn_counter: *position,
        };
        let (_, summary) = self
            .agent_runtime
            .run_prompt_turn(
                agent_id,
                vec![ContentBlock::Text {
                    text: prompt,
                    metadata: None,
                }],
                Some(state.ctx.principal_id),
                taint,
                Some(expected),
            )
            .await?;
        *position = position
            .checked_add(1)
            .ok_or_else(|| DomainError::internal("worker turn sequence exhausted"))?;
        if let Some(control_id) = summary
            .paused_on_interaction
            .or(summary.paused_on_custom_tool)
        {
            state.worker_wait = Some(WorkerWait {
                agent_id,
                config_id: config.config_id,
                turn_id: summary.turn_id,
                control_id,
                sequence: *position,
            });
        }
        Ok(summary)
    }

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
        let agent = self
            .agent_runtime
            .launch_factory_root(
                state.ctx,
                state.org_id,
                state.project_id,
                prov.launch(agent_name, state.effective_sandbox),
                &state.provider_target,
            )
            .await?;

        let _ = self
            .agent_runtime
            .elevate_agent_taint_preserving_state(agent.id, incoming_taint)
            .await?;

        let summary = self
            .execute_worker_turn(state, &canon_worker, agent.id, prompt, incoming_taint)
            .await?;

        let refreshed = self.agent_runtime.get_agent_internal(agent.id).await?;
        validate_turn_outcome(&summary, stage_label)?;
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
    ) -> Result<(), ExecutionFailure> {
        let target_scope = scope_for_stage(state.compiled, stage_name)?;
        self.execute_scope(state, target_scope, Some(stage_name), incoming_taint)
            .await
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
    let mut bare_matches = BTreeMap::new();
    let (selected_stage, selected_worker) = match automation_target.map(|a| &a.target) {
        Some(AutomationTarget::Stage { stage }) => (Some(stage.as_str()), None),
        Some(AutomationTarget::Worker { worker }) => (None, Some(worker.as_str())),
        None => (req.stage.as_deref(), req.worker.as_deref()),
    };
    if let Some(stage) = selected_stage {
        collect_scope_workers(
            compiled,
            scope_for_stage(compiled, stage)?,
            Some(stage),
            &req.gate_answers,
            &mut bare_matches,
            &mut workers,
        )?;
    } else if let Some(worker) = selected_worker {
        workers.insert(canonical_worker_key(compiled, worker));
    } else if let Some(bp) = &compiled.blueprint {
        collect_scope_workers(
            compiled,
            &bp.root,
            None,
            &req.gate_answers,
            &mut bare_matches,
            &mut workers,
        )?;
    } else {
        workers.insert(canonical_worker_key(compiled, &compiled.foreman_worker));
    }
    if let Some((gate, _)) = bare_matches.into_iter().find(|(_, matched)| !matched) {
        return Err(DomainError::validation(format!(
            "choose one of the declared gate outputs for '{gate}'"
        )));
    }
    Ok(workers)
}

fn scope_for_stage<'a>(
    compiled: &'a CompiledOpenFactory,
    stage: &str,
) -> DomainResult<&'a CompiledScope> {
    let bp = compiled.blueprint.as_ref().ok_or_else(|| {
        DomainError::validation(format!(
            "factory '{}' has no blueprint for stage '{stage}'",
            compiled.manifest.name
        ))
    })?;
    find_scope_containing_stage(&bp.root, stage).ok_or_else(|| {
        DomainError::not_found(format!(
            "stage '{stage}' not found in blueprint of factory '{}'",
            compiled.manifest.name
        ))
    })
}

fn collect_scope_workers<'a>(
    compiled: &CompiledOpenFactory,
    scope: &CompiledScope,
    explicit_start: Option<&str>,
    answers: &'a BTreeMap<String, String>,
    bare_matches: &mut BTreeMap<&'a str, bool>,
    out: &mut BTreeSet<String>,
) -> DomainResult<()> {
    out.insert(canonical_worker_key(compiled, &scope.worker));
    // Include all structurally reachable branches. An unrelated or disconnected
    // worker should neither be provisioned nor prevent this entry from running.
    let mut pending = match explicit_start {
        Some(stage) => vec![stage],
        None => scope
            .start_to
            .iter()
            .map(|edge| edge.target_stage.as_str())
            .collect(),
    };
    let mut visited = BTreeSet::new();
    while let Some(name) = pending.pop() {
        if !visited.insert(name) {
            continue;
        }
        let Some(stage) = scope.stages.get(name) else {
            continue; // validated terminal edge
        };
        out.insert(canonical_worker_key(compiled, &stage.worker));
        for gate in &stage.gates {
            if let Some((key, answer)) = answers
                .get_key_value(&format!("{name}:{}", gate.name))
                .or_else(|| answers.get_key_value(&gate.name))
                .filter(|(_, value)| !value.trim().is_empty())
            {
                let choice = canonical_gate_answer(&gate.outputs, answer);
                if key == &gate.name {
                    // Routing and earlier decisions determine which gate
                    // actually opens. Reject only if none can accept the key.
                    *bare_matches.entry(key).or_default() |= choice.is_ok();
                } else {
                    choice?;
                }
            }
        }
        if let CompiledStageBody::Scope(nested) = &stage.body {
            collect_scope_workers(compiled, nested, None, answers, bare_matches, out)?;
        }
        pending.extend(stage.to.iter().map(|edge| edge.target_stage.as_str()));
    }
    Ok(())
}

/// Record the declared label in downstream prompts, whether the answer was
/// supplied at launch or given later through the interaction.
fn canonical_gate_answer<'a>(outputs: &'a str, answer: &'a str) -> DomainResult<&'a str> {
    Ok(GateOutputs::parse(outputs)?.select(answer)?.value)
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

/// Select the requested provider, the factory default, or local Ollama.
pub fn resolve_provider_config(
    compiled: &CompiledOpenFactory,
    req_override: Option<&str>,
) -> String {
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

/// Returns `None` for a pattern that does not compile within the budget.
fn hook_pattern_matches(pattern: &str, texts: &[&str]) -> Option<bool> {
    let re = RegexBuilder::new(pattern)
        .size_limit(HOOK_REGEX_SIZE_LIMIT)
        .dfa_size_limit(HOOK_REGEX_SIZE_LIMIT)
        .build()
        .ok()?;
    Some(texts.iter().any(|text| re.is_match(text)))
}

fn evaluate_single_hook_policy(
    hook: &HookSource,
    compiled: &CompiledOpenFactory,
    canon_worker_name: &str,
    candidate_texts: &[&str],
) -> HookRuntimeOutcome {
    let Some((_, raw_json)) = hook.policy_file(&compiled.hook_files) else {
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
    let mut unsupported = false;
    let mut invalid_pattern = false;
    for rule in &rules {
        if !rule.match_workers.is_empty()
            && !rule
                .match_workers
                .iter()
                .any(|w| w == "*" || canonical_worker_key(compiled, w) == canon_worker_name)
        {
            continue;
        }
        // This runtime can evaluate declarative rules. A command requires
        // a runner and must never turn a strict hook into an implicit allow.
        unsupported |= rule.command.is_some();
        if let Some(dec) = rule.decision.as_deref() {
            match dec.trim().to_ascii_lowercase().as_str() {
                "deny" => return HookRuntimeOutcome::Deny,
                "ask" => saw_ask = true,
                "allow" => {}
                _ => unsupported = true,
            }
        }
        for pat in &rule.deny_patterns {
            match hook_pattern_matches(pat, candidate_texts) {
                Some(true) => return HookRuntimeOutcome::Deny,
                Some(false) => {}
                None => invalid_pattern = true,
            }
        }
        for pat in &rule.ask_patterns {
            match hook_pattern_matches(pat, candidate_texts) {
                Some(matched) => saw_ask |= matched,
                None => invalid_pattern = true,
            }
        }
    }

    // A broken pattern never hides the rules around it. It fails a strict
    // hook before an ask that `onAsk` could let the run continue past.
    if invalid_pattern && hook.strict {
        HookRuntimeOutcome::ExecError
    } else if saw_ask {
        HookRuntimeOutcome::AskUnanswered
    } else if unsupported || invalid_pattern {
        HookRuntimeOutcome::ExecError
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

/// A directive may be wrapped in Markdown. Strip the emphasis around the
/// heading only. Removing every marker would rewrite names such as qa__final.
fn last_directive<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines().rev().find_map(|line| {
        let lower = line.to_ascii_lowercase();
        lower.rmatch_indices(name).find_map(|(pos, _)| {
            let prefix = &line[..pos];
            let mark = ["**", "__", "`"]
                .into_iter()
                .find(|m| prefix.ends_with(m))
                .unwrap_or("");
            if prefix[..pos - mark.len()].ends_with(|c: char| c.is_alphanumeric() || c == '_') {
                return None;
            }
            let rest = &line[pos + name.len()..];
            let raw = if let Some(value) = rest.strip_prefix(':') {
                value
                    .strip_prefix(mark)
                    .or_else(|| value.trim_end().strip_suffix(mark))
                    .unwrap_or(value)
            } else {
                rest.strip_prefix(mark)?.strip_prefix(':')?
            };
            let value = raw.trim();
            (!value.is_empty()).then_some(value)
        })
    })
}

fn directive_label(value: &str) -> &str {
    let mut label = value.trim_end_matches(['.', ',', ';', ':']);
    while let Some(inner) = ["**", "__", "`", "'", "\"", "*"]
        .into_iter()
        .find_map(|mark| label.strip_prefix(mark)?.strip_suffix(mark))
    {
        label = inner.trim();
    }
    label
}

/// One lowercase word. Models also write the known verdicts of several words
/// with spaces or hyphens. With spaces, nothing but punctuation may follow,
/// unlike in "changes requested earlier are resolved".
fn last_verdict(text: &str) -> Option<String> {
    let value = last_verdict_value(text)?;
    // Emphasis may stand alone or leave one marker at the word.
    let token = value
        .split_whitespace()
        .map(|word| {
            word.trim_matches(['.', ',', ';', ':', '*', '`', '\'', '"'])
                .trim_start_matches("__")
                .trim_end_matches("__")
        })
        .find(|word| !word.is_empty())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let line = value.to_ascii_lowercase();
    let line = line.trim_start_matches(|c: char| !c.is_alphanumeric());
    for known in [
        "changes_requested",
        "needs_spec",
        "direct_fix",
        "out_of_scope",
    ] {
        let spoken = line
            .strip_prefix(&known.replace('_', " "))
            .is_some_and(|rest| !rest.trim_start().starts_with(char::is_alphanumeric));
        if spoken || token.replace('-', "_") == known {
            return Some(known.to_owned());
        }
    }
    Some(token)
}

/// The last verdict, on the line of its heading or below it. Empty if no
/// heading has a clear one: then the text around it must not decide either.
fn last_verdict_value(text: &str) -> Option<&str> {
    let readable = |text: &&str| text.contains(char::is_alphanumeric);
    let mut below = "";
    let mut unclear = None;
    // Skips code fences and rules too.
    for line in text.lines().rev().filter(readable) {
        if let Some(value) = last_directive(line, "verdict").filter(readable) {
            return Some(value);
        }
        let label = line.trim_end_matches(|c: char| !c.is_alphanumeric());
        if line[label.len()..].contains(':') {
            let mut words = label
                .rsplit(|c: char| !c.is_alphanumeric() && c != '_')
                .map(|word| word.trim_matches('_'))
                .filter(|word| !word.is_empty());
            if words
                .next()
                .is_some_and(|word| word.eq_ignore_ascii_case("verdict"))
            {
                // "Final Verdict:" counts, "Reasons for this verdict:" does not.
                if words.next().is_none() || is_verdict(below) {
                    return Some(below);
                }
                unclear = Some("");
            }
        }
        below = line;
    }
    unclear
}

/// Whether a line is a verdict and not a sentence, a label or a list item.
fn is_verdict(line: &str) -> bool {
    let line = line.trim_start();
    let item = line
        .strip_prefix(['-', '*', '+', '\u{2022}', '\u{2013}', '\u{2014}'])
        .or_else(|| {
            line.trim_start_matches(|c: char| c.is_ascii_digit())
                .strip_prefix(['.', ')'])
        });
    if item.is_some_and(|rest| rest.starts_with(char::is_whitespace)) {
        return false;
    }
    let line = line
        .trim_start_matches(|c: char| !c.is_alphanumeric())
        .to_ascii_lowercase();
    let known = [
        "changes requested",
        "needs spec",
        "direct fix",
        "out of scope",
    ];
    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');
    let rest = known
        .iter()
        .find_map(|known| line.strip_prefix(known))
        .unwrap_or_else(|| line.trim_start_matches(word));
    let rest = rest.trim_start_matches(|c: char| c.is_whitespace() || "*`_'\"".contains(c));
    !line.is_empty() && !rest.starts_with(|c: char| c.is_alphanumeric() || c == ':')
}

/// Match the entire stage name before tolerating Markdown and case changes.
/// Repeated edges to one target are unambiguous. Different case variants of
/// a name need an exact decision, regardless of the declaration order.
fn next_stage_directive<'a>(
    text: &str,
    edges: &[&'a CompiledBlueprintEdge],
) -> DomainResult<Option<&'a str>> {
    let Some(raw) = last_directive(text, "next_stage") else {
        return Ok(None);
    };
    let names = [raw, directive_label(raw)];
    for name in names {
        if let Some(edge) = edges.iter().find(|e| e.target_stage == name) {
            return Ok(Some(&edge.target_stage));
        }
    }
    for name in names {
        let mut matches = edges
            .iter()
            .map(|edge| edge.target_stage.as_str())
            .filter(|target| target.eq_ignore_ascii_case(name));
        if let Some(target) = matches.next() {
            if matches.any(|other| other != target) {
                return Err(DomainError::contract_violation(
                    "ambiguous NEXT_STAGE directive, use the exact stage name",
                ));
            }
            return Ok(Some(target));
        }
    }
    Ok(None)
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

fn validate_turn_outcome(summary: &TurnRunSummary, stage: &str) -> DomainResult<()> {
    if summary.paused_on_interaction.is_some() || summary.paused_on_custom_tool.is_some() {
        return Ok(());
    }
    if summary.stop_reason != Some(ModelOutputStopReason::EndTurn)
        || summary.final_response.trim().is_empty()
    {
        return Err(DomainError::new(
            ErrorCode::UpstreamUnavailable,
            format!("stage '{stage}' ended without a complete worker response"),
        ));
    }
    Ok(())
}

fn denied_successor(stage: &CompiledStage) -> DomainResult<String> {
    // An explicit exit is always safe. Continuing to another stage requires
    // an unconditional route without any intervening human approval.
    if stage.to.iter().any(|edge| edge.target_stage == "end") {
        return Ok("end".to_owned());
    }
    if stage.gates.is_empty()
        && let Some(edge) = stage.to.iter().find(|edge| edge.when.is_none())
    {
        return Ok(edge.target_stage.clone());
    }
    Err(DomainError::contract_violation(format!(
        "denied stage '{}' has no unconditional exit",
        stage.name
    )))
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

#[cfg(test)]
mod hook_tests {
    use super::*;
    use cobordum_domain::open_factory::compile_open_factory;

    fn outcome(rule: &str, strict: bool) -> DomainResult<HookRuntimeOutcome> {
        let bundle = OpenFactoryBundle::new()
            .with_file(
                "factory.yaml",
                format!(
                    r#"schemaVersion: "0.2.0"
name: sample
repositories: [{{owner: acme, name: demo}}]
workerDefaults: {{model: sample}}
hooks:
  - format: cobordum
    path: policy.json
    repository: {{owner: acme, name: demo}}
    strict: {strict}
"#
                ),
            )
            .with_file(
                "workers/foreman/worker.md",
                "---\nworkerRole: foreman\n---\nLead.",
            )
            .with_file("policy.json", format!(r#"{{"hooks":[{{{rule}}}]}}"#));
        let compiled = compile_open_factory(&bundle)?;
        Ok(evaluate_single_hook_policy(
            &compiled.effective_factory_hooks[0],
            &compiled,
            "foreman",
            &["please rm -rf /"],
        ))
    }

    #[test]
    fn an_invalid_pattern_never_hides_another_rule() -> DomainResult<()> {
        use HookRuntimeOutcome::{Allow, AskUnanswered, Deny, ExecError};
        // A command is unsupported too, but has always yielded to a matching ask.
        for (rule, lenient, strict) in [
            (r#""deny_patterns":["(","rm -rf"]"#, Deny, Deny),
            (r#""deny_patterns":["rm -rf","("]"#, Deny, Deny),
            (r#""ask_patterns":["("]},{"decision":"deny""#, Deny, Deny),
            (r#""ask_patterns":["rm -rf","("]"#, AskUnanswered, ExecError),
            (r#""ask_patterns":["(","rm -rf"]"#, AskUnanswered, ExecError),
            (
                r#""command":"check","ask_patterns":["rm -rf"]"#,
                AskUnanswered,
                AskUnanswered,
            ),
            (r#""deny_patterns":["("]"#, ExecError, ExecError),
            (r#""deny_patterns":["a{9999}{9999}"]"#, ExecError, ExecError),
            (r#""deny_patterns":["harmless"]"#, Allow, Allow),
        ] {
            assert_eq!(outcome(rule, false)?, lenient, "{rule}");
            assert_eq!(outcome(rule, true)?, strict, "{rule}");
        }
        Ok(())
    }
}
