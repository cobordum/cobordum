//! A gate and its complete paused stack become visible in one transaction.
//! Only the process winning the matching gate-and-run claim may dispatch
//! further work. An interrupted running owner is never implicitly retried.

mod controls;
mod worker;
use super::*;
use crate::agent_runtime_service::KIND_INTERACTION;
use cobordum_domain::execution::{AgentActivityState, AgentState};
use cobordum_domain::factory_checkpoint::FactoryRunPhase;
use cobordum_domain::interaction::{
    AgentInteractionState, InteractionAnswer, InteractionResolution,
};
use cobordum_domain::rbac::PrincipalKind;
use cobordum_domain::secret::{EncryptedSecretEnvelope, SecretEnvelopeAad, SecretKind};
use cobordum_ports::storage::StoredResource;
pub use controls::{FactoryWorkerAction, FactoryWorkerView, WorkerControl, WorkerState};
use serde_json::json;
pub(crate) use worker::cancel_worker_pauses;

pub const KIND_FACTORY_RUN: &str = "open_factory_run";
/// A decision for one blueprint gate, or the handle of a worker pause
/// whose agent-side work has already finished. Never accept both.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum FactoryResumeRequest {
    Gate {
        interaction_id: PublicId,
        answer: String,
    },
    Worker {
        after_tool: PublicId,
    },
}

impl FactoryResumeRequest {
    pub fn validate(&self) -> DomainResult<()> {
        match self {
            Self::Gate {
                interaction_id,
                answer,
            } if interaction_id.kind() == IdKind::AgentInteraction && !answer.trim().is_empty() => {
                Ok(())
            }
            Self::Worker { after_tool }
                if matches!(
                    after_tool.kind(),
                    IdKind::AgentInteraction | IdKind::ToolCall
                ) =>
            {
                Ok(())
            }
            _ => Err(DomainError::validation(
                "provide one gate interaction and answer or the original after_tool ID",
            )),
        }
    }
}

/// Read-only status projection. Running and failed runs have no current
/// report. A previous report can contain an already-consumed interaction,
/// so never surface it or the owner's credentials as a new decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FactoryRunView {
    Report(Box<OpenFactoryRunReport>),
    Progress {
        run_id: PublicId,
        revision: u64,
        updated_at: chrono::DateTime<chrono::Utc>,
        #[serde(flatten)]
        state: FactoryProgress,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FactoryProgress {
    Running,
    Failed { error_code: ErrorCode },
}

impl FactoryRunView {
    pub fn run_id(&self) -> PublicId {
        match self {
            Self::Report(report) => report.run_id,
            Self::Progress { run_id, .. } => *run_id,
        }
    }
}

const VERSION: u32 = 1;
const SNAPSHOT: &str = "open_factory_continuation";

/// The innermost frame waits on a gate or worker. Each outer frame waits
/// for the next inner scope to finish before starting its own gates.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct ScopeFrame {
    pub stage: String,
    pub agent_id: PublicId,
    pub taint: TaintLevel,
    pub first_record: usize,
    gate_index: Option<usize>,
    turn_counter: i64,
}

impl ScopeFrame {
    pub(super) fn entry(&self, stage: &CompiledStage, inner: usize) -> DomainResult<StageEntry> {
        StageEntry::from_frame(
            inner,
            matches!(stage.body, CompiledStageBody::Leaf { .. }),
            self.gate_index,
            stage.gates.len(),
        )
        .ok_or_else(invalid_checkpoint)
    }

    pub(super) fn new(
        stage: &str,
        agent_id: PublicId,
        taint: TaintLevel,
        first_record: usize,
        gate_index: Option<usize>,
    ) -> Self {
        Self {
            stage: stage.to_owned(),
            agent_id,
            taint,
            first_record,
            gate_index,
            turn_counter: 0,
        }
    }
}

/// Keep the serialized continuation and the exact database preconditions
/// used to capture it together until the pause commits.
struct PauseSnapshot {
    envelope: EncryptedSecretEnvelope,
    agents: Vec<StoredResource>,
}

/// Execution-only inputs. Neither webhook authentication nor provider
/// credentials are copied from the invoking transport. Protect the compiled
/// configuration, unconsumed answers and original prompt with the existing
/// project service's envelope provider.
#[derive(Serialize, Deserialize)]
struct Continuation {
    #[serde(default)]
    worker_wait: Option<WorkerWait>,
    compiled: CompiledOpenFactory,
    provider_target: FactoryProviderTarget,
    provisioned_workers: BTreeMap<String, ProvisionedWorker>,
    frames: Vec<ScopeFrame>,
    stage_spans: BTreeMap<String, Vec<std::ops::Range<usize>>>,
    recorded_gates: BTreeMap<String, String>,
    consumed_gate_answers: BTreeSet<String>,
    gate_answers: BTreeMap<String, String>,
    max_transitions: Option<u32>,
    run_scorers: bool,
    hook_context_commands: Vec<String>,
    initial_prompt: String,
    extra_input_tokens: u64,
    extra_output_tokens: u64,
}

impl Continuation {
    /// Older snapshots could retain approval after a hook skipped a
    /// revision. Check the latest visit and the source of every alias
    /// before the claim. A stale answer cannot be repaired by guessing.
    fn validate_decisions(&self, stages: &[StageExecutionRecord]) -> DomainResult<()> {
        let mut decisions = BTreeSet::new();
        for (key, answer) in &self.recorded_gates {
            if let Some((stage, gate)) = key.split_once(':') {
                let spans = self.stage_spans.get(stage).ok_or_else(invalid_checkpoint)?;
                decided_leaf(stages, spans).ok_or_else(invalid_checkpoint)?;
                decisions.insert((gate, answer));
            }
        }
        for (key, answer) in &self.recorded_gates {
            if !key.contains(':') && !decisions.contains(&(key.as_str(), answer)) {
                return Err(invalid_checkpoint());
            }
        }
        Ok(())
    }
}

type ScopeAgents = BTreeMap<PublicId, (StoredResource, crate::agent_runtime_service::AgentRecord)>;

struct ResumePlan {
    prior: StoredResource,
    report: OpenFactoryRunReport,
    saved: Continuation,
    scope_agents: Vec<StoredResource>,
    decision: Option<GateDecision>,
    started: Instant,
}

struct GateDecision {
    prior: StoredResource,
    resolved: AgentInteraction,
    answer: String,
}

impl FactoryExecState<'_> {
    fn token_totals(&self) -> (u64, u64) {
        self.stages.iter().fold(
            (self.extra_input_tokens, self.extra_output_tokens),
            |(input, output), stage| {
                (
                    input.saturating_add(stage.input_tokens),
                    output.saturating_add(stage.output_tokens),
                )
            },
        )
    }

    pub(super) fn record_answer(&mut self, key: String, gate: &str, answer: &str) {
        self.consumed_gate_answers.insert(key.clone());
        self.recorded_gates.insert(key, answer.trim().to_owned());
        self.recorded_gates
            .insert(gate.to_owned(), answer.trim().to_owned());
    }
}

fn invalid_checkpoint() -> DomainError {
    DomainError::contract_violation("invalid or incompatible Open Factory checkpoint")
}

fn conflict(message: &str) -> DomainError {
    DomainError::new(ErrorCode::StateTransitionConflict, message)
}

fn phase(status: OpenFactoryRunStatus) -> &'static str {
    match status {
        OpenFactoryRunStatus::Completed => FactoryRunPhase::Completed,
        OpenFactoryRunStatus::PausedOnGate => FactoryRunPhase::PausedOnGate,
        OpenFactoryRunStatus::PausedOnToolApproval => FactoryRunPhase::PausedOnToolApproval,
    }
    .as_str()
}

fn read_report(row: &StoredResource) -> DomainResult<OpenFactoryRunReport> {
    match row.state.as_deref() {
        Some("running") => return Err(conflict("factory run already claimed or in progress")),
        Some("failed") => return Err(conflict("factory run failed and cannot be replayed")),
        _ => {}
    }
    let report: OpenFactoryRunReport =
        serde_json::from_value(row.payload["report"].clone()).map_err(|_| invalid_checkpoint())?;
    if row.state.as_deref() != Some(phase(report.status))
        || row.id != report.run_id.encode()
        || report.stages.last().map(|stage| &stage.output) != Some(&report.final_output)
        || (report.status == OpenFactoryRunStatus::PausedOnGate) != report.pending_gate.is_some()
        || (report.status == OpenFactoryRunStatus::PausedOnToolApproval)
            != report.paused_tool_interaction.is_some()
    {
        return Err(invalid_checkpoint());
    }
    Ok(report)
}

fn snapshot_aad(
    org: PublicId,
    project: PublicId,
    run: PublicId,
    gate: PublicId,
) -> SecretEnvelopeAad {
    SecretEnvelopeAad {
        schema_version: VERSION,
        org_id: org.encode(),
        secret_id: format!("{SNAPSHOT}/{}/{}", project.encode(), run.encode()),
        version_id: gate.encode(),
        version_number: 1,
        kind: SecretKind::Generic,
        payload_keys: vec![SNAPSHOT.to_owned()],
    }
}

fn normalize_answer(
    gate: &AgentInteraction,
    answer: &str,
) -> DomainResult<(String, InteractionResolution)> {
    let [question] = gate.request.questions.as_slice() else {
        return Err(invalid_checkpoint());
    };
    let choice = GateOutputs::from_question(question)
        .map_err(|_| invalid_checkpoint())?
        .select(answer)?;
    let resolution = gate.request.normalize_resolution(&InteractionResolution {
        answers: vec![InteractionAnswer {
            option_indices: vec![choice.option_index],
            text: choice.free_text.then(|| choice.value.to_owned()),
        }],
    })?;
    Ok((choice.value.to_owned(), resolution))
}

impl OpenFactoryService {
    pub(super) async fn start_checkpoint(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        run_id: PublicId,
        factory_name: &str,
    ) -> DomainResult<StoredResource> {
        let now = self.deps.clock.now();
        let row = StoredResource {
            id: run_id.encode(),
            kind: KIND_FACTORY_RUN.to_owned(),
            org_id: Some(org_id.encode()),
            project_id: Some(project_id.encode()),
            parent_id: None,
            // Optional display metadata must fit the shared name index.
            // The complete manifest name remains in the run report.
            name: (factory_name.chars().count() <= 200 && !factory_name.contains('\0'))
                .then(|| factory_name.to_owned()),
            state: Some(FactoryRunPhase::Running.as_str().to_owned()),
            payload: json!({"version": VERSION, "revision": 0, "owner": self.deps.ids.next_uuid().to_string()}),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        if !self
            .deps
            .resources
            .transition_factory_run(None, row.clone(), None)
            .await?
        {
            return Err(conflict("factory run ID already in use"));
        }
        Ok(row)
    }

    fn next_checkpoint(
        &self,
        prior: &StoredResource,
        status: &str,
    ) -> DomainResult<StoredResource> {
        let revision = prior.payload["revision"]
            .as_u64()
            .and_then(|v| v.checked_add(1))
            .ok_or_else(invalid_checkpoint)?;
        let owner = (status == "running").then(|| self.deps.ids.next_uuid().to_string());
        Ok(StoredResource {
            state: Some(status.to_owned()),
            updated_at: self.deps.clock.now(),
            payload: json!({"version": VERSION, "revision": revision, "owner": owner,
             "worker_claims": prior.payload["worker_claims"]}),
            ..prior.clone()
        })
    }

    async fn lookup_run(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        run: PublicId,
    ) -> DomainResult<StoredResource> {
        ctx.require_project(org, project, Action::AgentOperate)?;
        ctx.require_project(org, project, Action::ProjectManage)?;
        let row = self
            .deps
            .resources
            .get(KIND_FACTORY_RUN, &run.encode())
            .await?
            .filter(|r| {
                r.org_id.as_deref() == Some(&org.encode())
                    && r.project_id.as_deref() == Some(&project.encode())
                    && r.deleted_at.is_none()
            })
            .ok_or_else(|| DomainError::not_found("factory run not found in project"))?;
        if run.kind() != IdKind::OpenFactoryRun || row.payload["version"] != VERSION {
            return Err(invalid_checkpoint());
        }
        Ok(row)
    }

    /// Inspect without taking ownership, even if a claimant has stopped
    /// responding or no safe continuation is available.
    pub async fn inspect_factory_run(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        run_id: PublicId,
    ) -> DomainResult<FactoryRunView> {
        let row = self.lookup_run(ctx, org_id, project_id, run_id).await?;
        let state = match row.state.as_deref() {
            Some("running") => FactoryProgress::Running,
            Some("failed") => FactoryProgress::Failed {
                error_code: serde_json::from_value(row.payload["error_code"].clone())
                    .map_err(|_| invalid_checkpoint())?,
            },
            _ => return Ok(FactoryRunView::Report(Box::new(read_report(&row)?))),
        };
        Ok(FactoryRunView::Progress {
            run_id,
            revision: row.payload["revision"]
                .as_u64()
                .ok_or_else(invalid_checkpoint)?,
            updated_at: row.updated_at,
            state,
        })
    }

    /// Recover a saved paused or completed report after a restart or a lost response.
    pub async fn get_factory_run(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        run_id: PublicId,
    ) -> DomainResult<OpenFactoryRunReport> {
        read_report(&self.lookup_run(ctx, org_id, project_id, run_id).await?)
    }

    async fn capture_continuation(
        &self,
        state: &mut FactoryExecState<'_>,
        gate: PublicId,
    ) -> DomainResult<PauseSnapshot> {
        let mut agents = BTreeMap::new();
        if let Some(wait) = state.worker_wait {
            let (row, worker) = self.agent_runtime.agent_snapshot(wait.agent_id).await?;
            if !wait.valid()
                || worker.id != wait.agent_id
                || worker.org_id != state.org_id
                || worker.project_id != state.project_id
                || worker.state != AgentState::Active
                || worker.turn_counter < wait.sequence
                || worker.current_config_id != wait.config_id
                || worker.factory_provider_target.as_deref() != Some(&state.provider_target)
            {
                return Err(conflict("the paused worker is no longer available"));
            }
            agents.insert(worker.id, (row, worker));
        }
        for frame in &mut state.frames {
            let (_, agent) = match agents.entry(frame.agent_id) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(self.agent_runtime.agent_snapshot(frame.agent_id).await?)
                }
                std::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
            };
            let scope = scope_for_stage(state.compiled, &frame.stage)?;
            let worker = canonical_worker_key(state.compiled, &scope.worker);
            let config = state
                .provisioned_workers
                .get(&worker)
                .ok_or_else(invalid_checkpoint)?;
            let position = state
                .worker_turns
                .get(&agent.id)
                .copied()
                .unwrap_or_default();
            let pending = state.worker_wait.is_some_and(|w| w.agent_id == agent.id);
            if agent.id != frame.agent_id
                || agent.org_id != state.org_id
                || agent.project_id != state.project_id
                || agent.state != AgentState::Active
                || (!pending
                    && (agent.activity_state != AgentActivityState::Idle
                        || agent.turn_counter != position))
                || agent.current_config_id != config.config_id
                || agent.agent_profile_id != Some(config.profile_id)
                || agent.factory_provider_target.as_deref() != Some(&state.provider_target)
            {
                return Err(conflict(
                    "a factory scope agent is no longer available for a pause",
                ));
            }
            frame.turn_counter = position;
            frame.taint = frame.taint.join(agent.taint_level);
        }
        let continuation = Continuation {
            worker_wait: state.worker_wait,
            compiled: state.compiled.clone(),
            provider_target: state.provider_target.clone(),
            provisioned_workers: std::mem::take(&mut state.provisioned_workers),
            frames: std::mem::take(&mut state.frames),
            stage_spans: std::mem::take(&mut state.stage_spans),
            recorded_gates: std::mem::take(&mut state.recorded_gates),
            consumed_gate_answers: std::mem::take(&mut state.consumed_gate_answers),
            hook_context_commands: state.req.hook_context_commands.clone(),
            gate_answers: state.req.gate_answers.clone(),
            max_transitions: state.req.max_transitions,
            run_scorers: state.req.run_scorers,
            initial_prompt: std::mem::take(&mut state.initial_prompt),
            extra_input_tokens: state.extra_input_tokens,
            extra_output_tokens: state.extra_output_tokens,
        };
        let serialized = serde_json::to_string(&continuation).map_err(|_| invalid_checkpoint())?;
        let envelope = self.deps.secret_crypto.encrypt_payload(
            &snapshot_aad(state.org_id, state.project_id, state.run_id, gate),
            &BTreeMap::from([(SNAPSHOT.to_owned(), serialized)]),
        )?;
        Ok(PauseSnapshot {
            envelope,
            agents: agents.into_values().map(|(row, _)| row).collect(),
        })
    }

    fn decode_continuation(
        &self,
        row: &StoredResource,
        org: PublicId,
        project: PublicId,
        report: &OpenFactoryRunReport,
        gate: Option<&AgentInteraction>,
    ) -> DomainResult<Continuation> {
        let handle = gate
            .map(|g| g.id)
            .or(report.paused_tool_interaction)
            .ok_or_else(invalid_checkpoint)?;
        let envelope = serde_json::from_value(row.payload["continuation"].clone())
            .map_err(|_| invalid_checkpoint())?;
        let payload = self.deps.secret_crypto.decrypt_payload(
            &snapshot_aad(org, project, report.run_id, handle),
            &envelope,
        )?;
        let mut saved: Continuation =
            serde_json::from_str(payload.get(SNAPSHOT).ok_or_else(invalid_checkpoint)?)
                .map_err(|_| invalid_checkpoint())?;
        if let Some(bp) = &saved.compiled.blueprint {
            bp.validate_gate_predicates()
                .map_err(|_| invalid_checkpoint())?;
        }
        saved.validate_decisions(&report.stages)?;
        saved.compiled.refresh_effective_hash()?;
        if saved.compiled.effective_hash != report.effective_hash
            || gate.is_some() == saved.worker_wait.is_some()
            || (gate.is_some() && saved.frames.is_empty())
            || saved.frames.len() > cobordum_domain::open_factory::MAX_BLUEPRINT_SCOPE_DEPTH + 1
        {
            return Err(invalid_checkpoint());
        }
        Ok(saved)
    }

    async fn restore_continuation(
        &self,
        row: &StoredResource,
        org: PublicId,
        project: PublicId,
        report: &mut OpenFactoryRunReport,
        gate: Option<&AgentInteraction>,
    ) -> DomainResult<(Continuation, Vec<StoredResource>)> {
        let mut saved = self.decode_continuation(row, org, project, report, gate)?;
        self.agent_runtime
            .check_factory_provider(org, &saved.provider_target)
            .await?;
        // Verify the exact nested path, live scope agents and original configs
        // before consuming the answer. Reject a changed conversation.
        let mut agents = BTreeMap::new();
        if let Some(wait) = saved.worker_wait {
            let worker = self
                .apply_worker_result(row, &mut saved, report, wait)
                .await?;
            agents.insert(wait.agent_id, worker);
        }
        for index in 0..saved.frames.len() {
            let frame = &saved.frames[index];
            let scope = scope_for_stage(&saved.compiled, &frame.stage)?;
            let stage = scope
                .stages
                .get(&frame.stage)
                .ok_or_else(invalid_checkpoint)?;
            if frame.first_record >= report.stages.len() {
                return Err(invalid_checkpoint());
            }
            match (frame.entry(stage, index)?, gate) {
                (StageEntry::GateResolved { .. }, Some(gate)) => {
                    let pending = report
                        .pending_gate
                        .as_ref()
                        .ok_or_else(invalid_checkpoint)?;
                    let gate_index = frame.gate_index.ok_or_else(invalid_checkpoint)?;
                    let expected = stage.gates.get(gate_index).ok_or_else(invalid_checkpoint)?;
                    let [question] = gate.request.questions.as_slice() else {
                        return Err(invalid_checkpoint());
                    };
                    if frame.agent_id != gate.agent_id
                        || question.prompt != expected.prompt
                        || GateOutputs::from_question(question)?
                            != GateOutputs::parse(&expected.outputs)?
                        || stage.name != pending.stage
                        || expected.name != pending.gate
                        || expected.prompt != pending.prompt
                        || expected.outputs != pending.outputs
                    {
                        return Err(invalid_checkpoint());
                    }
                }
                (StageEntry::WorkerCompleted, None) => {
                    let last = report.stages.last().ok_or_else(invalid_checkpoint)?;
                    if last.worker != canonical_worker_key(&saved.compiled, &stage.worker)
                        || !(last.agent_id == frame.agent_id
                            || last.parent_agent_id == Some(frame.agent_id))
                    {
                        return Err(invalid_checkpoint());
                    }
                }
                (StageEntry::ResumeChild, _) => {
                    let inner = &saved.frames[index - 1];
                    if frame.first_record > inner.first_record
                        || !matches!(&stage.body, CompiledStageBody::Scope(s) if s.stages.contains_key(&inner.stage))
                    {
                        return Err(invalid_checkpoint());
                    }
                }
                _ => return Err(invalid_checkpoint()),
            }
            let level = self
                .checked_scope_taint(org, project, &saved, frame, scope, &mut agents)
                .await?;
            saved.frames[index].taint = frame.taint.join(level);
        }
        Ok((saved, agents.into_values().map(|(row, _)| row).collect()))
    }

    /// Reuse the same enclosing conversation checks when displaying a worker
    /// control and when preparing the atomic claim. The claim additionally
    /// rechecks all snapshots while holding the agent locks.
    async fn checked_scope_taint(
        &self,
        org: PublicId,
        project: PublicId,
        saved: &Continuation,
        frame: &ScopeFrame,
        scope: &CompiledScope,
        agents: &mut ScopeAgents,
    ) -> DomainResult<TaintLevel> {
        let worker = canonical_worker_key(&saved.compiled, &scope.worker);
        let config = saved
            .provisioned_workers
            .get(&worker)
            .ok_or_else(invalid_checkpoint)?;
        // An inline worker and its enclosing scope share an agent snapshot.
        let (_, agent) = match agents.entry(frame.agent_id) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(self.agent_runtime.agent_snapshot(frame.agent_id).await?)
            }
            std::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
        };
        if agent.id != frame.agent_id
            || agent.org_id != org
            || agent.project_id != project
            || agent.state != AgentState::Active
            || agent.activity_state != AgentActivityState::Idle
            || agent.turn_counter != frame.turn_counter
            || agent.current_config_id != config.config_id
            || agent.agent_profile_id != Some(config.profile_id)
            || agent.factory_provider_target.as_deref() != Some(&saved.provider_target)
        {
            return Err(conflict(
                "a factory scope agent changed while the gate was paused",
            ));
        }
        Ok(agent.taint_level)
    }

    pub async fn resume_saved_run(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        run: PublicId,
        request: FactoryResumeRequest,
    ) -> DomainResult<OpenFactoryRunReport> {
        request.validate()?;
        match request {
            FactoryResumeRequest::Gate {
                interaction_id,
                answer,
            } => {
                self.resume_factory(ctx, org, project, run, interaction_id, &answer)
                    .await
            }
            FactoryResumeRequest::Worker { after_tool } => {
                self.resume_factory_after_tool(ctx, org, project, run, after_tool)
                    .await
            }
        }
    }

    /// Continue the existing scope stack from exactly the gate that paused it.
    /// A matching retry can read the latest report but cannot dispatch more work.
    pub async fn resume_factory(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        run_id: PublicId,
        interaction_id: PublicId,
        answer: &str,
    ) -> DomainResult<OpenFactoryRunReport> {
        let started = Instant::now();
        let prior = self.lookup_run(ctx, org_id, project_id, run_id).await?;
        let prior_gate = self
            .deps
            .resources
            .get(KIND_INTERACTION, &interaction_id.encode())
            .await?
            .filter(|r| {
                r.org_id == prior.org_id
                    && r.project_id == prior.project_id
                    && r.payload
                        .pointer("/destination/open_factory_run_id")
                        .and_then(|v| v.as_str())
                        == Some(&prior.id)
            })
            .ok_or_else(|| conflict("interaction does not belong to this factory run"))?;
        let mut gate: AgentInteraction =
            serde_json::from_value(prior_gate.payload.clone()).map_err(|_| invalid_checkpoint())?;
        if gate.project_id != project_id
            || gate.id != interaction_id
            || prior_gate.parent_id.as_deref() != Some(&gate.agent_id.encode())
        {
            return Err(invalid_checkpoint());
        }
        let (answer, resolution) = normalize_answer(&gate, answer)?;
        if gate.state == AgentInteractionState::Resolved
            && gate.resolution.as_ref() == Some(&resolution)
        {
            // Reload the row in case the interaction committed between our reads.
            return self.get_factory_run(ctx, org_id, project_id, run_id).await;
        }
        let mut report = read_report(&prior)?;
        report
            .pending_gate
            .as_ref()
            .filter(|p| {
                p.interaction_id == interaction_id && gate.state == AgentInteractionState::Open
            })
            .ok_or_else(|| conflict("factory gate already resolved or no longer active"))?;
        let (saved, scope_agents) = self
            .restore_continuation(&prior, org_id, project_id, &mut report, Some(&gate))
            .await?;
        gate.state = AgentInteractionState::Resolved;
        gate.resolution = Some(resolution);
        self.claim_and_advance(
            ctx,
            org_id,
            project_id,
            ResumePlan {
                prior,
                report,
                saved,
                scope_agents,
                started,
                decision: Some(GateDecision {
                    prior: prior_gate,
                    resolved: gate,
                    answer,
                }),
            },
        )
        .await
    }

    async fn claim_and_advance(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        plan: ResumePlan,
    ) -> DomainResult<OpenFactoryRunReport> {
        let ResumePlan {
            prior,
            report,
            saved,
            scope_agents,
            started,
            decision,
        } = plan;
        let run_id = report.run_id;
        let scope = saved
            .frames
            .last()
            .map(|frame| {
                scope_for_stage(&saved.compiled, &frame.stage).map(|scope| (scope, frame.taint))
            })
            .transpose()?;
        let req = OpenFactoryRunRequest {
            gate_answers: saved.gate_answers,
            run_scorers: saved.run_scorers,
            max_transitions: saved.max_transitions,
            hook_context_commands: saved.hook_context_commands,
            ..Default::default()
        };
        let sandbox = merge_sandbox_mode(
            Some(report.sandbox_mode),
            Some(self.deps.config.sandbox_mode),
        )
        .unwrap_or(report.sandbox_mode);
        let mut state = FactoryExecState {
            ctx,
            org_id,
            project_id,
            run_id,
            compiled: &saved.compiled,
            req: &req,
            worker_turns: saved
                .frames
                .iter()
                .map(|frame| (frame.agent_id, frame.turn_counter))
                .collect(),
            frames: saved.frames,
            effective_sandbox: sandbox,
            provider_target: saved.provider_target,
            provisioned_workers: saved.provisioned_workers,
            stages: report.stages,
            stage_spans: saved.stage_spans,
            recorded_gates: saved.recorded_gates,
            consumed_gate_answers: saved.consumed_gate_answers,
            hook_diagnostics: report.hook_diagnostics,
            transitions_taken: report.transitions_taken,
            pending_gate: None,
            worker_wait: None,
            initial_prompt: saved.initial_prompt,
            extra_input_tokens: saved.extra_input_tokens,
            extra_output_tokens: saved.extra_output_tokens,
        };
        let mut running = self.next_checkpoint(&prior, "running")?;
        running.payload["report"] = prior.payload["report"].clone();
        running.payload["continuation"] = prior.payload["continuation"].clone();
        let mut tx = self
            .agent_runtime
            .project_write(ctx, org_id, project_id, Action::ProjectManage)
            .await?;
        self.agent_runtime
            .check_locked_factory_provider(&mut *tx, org_id, &state.provider_target)
            .await?;
        let (gate_change, action, handle, details) =
            match (decision, report.pending_gate, saved.worker_wait) {
                (Some(mut decision), Some(pending), None) => {
                    // Attribute a user through the project's actor namespace,
                    // as for ordinary interaction resolution. A lost claim
                    // rolls back a newly created actor along with the gate.
                    let now = self.deps.clock.now();
                    decision.resolved.resolved_by_actor_id =
                        AgentRuntimeService::stage_attribution(
                            &mut *tx,
                            now,
                            org_id,
                            project_id,
                            (ctx.principal_kind == PrincipalKind::User).then_some(ctx.principal_id),
                            None,
                        )
                        .await?;
                    decision.resolved.resolved_at = Some(now);
                    let resolved = self
                        .agent_runtime
                        .interaction_resource(org_id, &decision.resolved)?;
                    state.record_answer(
                        format!("{}:{}", pending.stage, pending.gate),
                        &pending.gate,
                        &decision.answer,
                    );
                    (
                        Some((Some(decision.prior), resolved)),
                        "open_factory.gate_resolved",
                        pending.interaction_id,
                        json!({"run_id":run_id,"stage":pending.stage,"gate":pending.gate}),
                    )
                }
                (None, None, Some(wait)) => {
                    let mut claimed: Vec<PublicId> = if prior.payload["worker_claims"].is_null() {
                        Vec::new()
                    } else {
                        serde_json::from_value(prior.payload["worker_claims"].clone())
                            .map_err(|_| invalid_checkpoint())?
                    };
                    claimed.push(wait.control_id);
                    running.payload["worker_claims"] = json!(claimed);
                    (
                        None,
                        "open_factory.worker_resumed",
                        wait.control_id,
                        json!({"run_id":run_id,"agent_id":wait.agent_id,"turn_id":wait.turn_id}),
                    )
                }
                _ => return Err(invalid_checkpoint()),
            };
        if !tx
            .stage_factory_run(Some(prior), running.clone(), gate_change, &scope_agents)
            .await?
        {
            return Err(conflict(
                "factory gate or worker is no longer available for this claim",
            ));
        }
        // A decision may authorize external work. Its audit entry, actor,
        // resolution and exclusive ownership become visible together. An
        // append error leaves the previous checkpoint available for retry.
        let entry = cobordum_domain::audit::AuditRecordInput {
            org_id: Some(org_id),
            project_id: Some(project_id),
            actor_id: Some(ctx.principal_id),
            category: AuditCategory::Agent,
            action: action.to_owned(),
            resource_id: Some(handle.encode()),
            outcome: AuditOutcome::Succeeded,
            trace_id: None,
            sandbox_zone: Some("open_factory_service".into()),
            details,
            occurred_at: self.deps.clock.now(),
        };
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        let execution = if let Some((scope, initial_taint)) = scope {
            self.execute_scope(&mut state, scope, None, initial_taint)
                .await
                .map(|_| report.entry_point)
        } else {
            // A direct worker has no enclosing scope. Only scoring and
            // publication remain after its final response.
            Ok(report.entry_point)
        };
        self.finish_execution(running, state, execution, started, report.total_latency_ms)
            .await?
            .into_report()
    }

    /// Called by both the initial run and a successful gate claimant.
    /// No report escapes before the matching revision is committed.
    pub(super) async fn finish_execution(
        &self,
        running: StoredResource,
        mut state: FactoryExecState<'_>,
        execution: Result<String, ExecutionFailure>,
        started: Instant,
        previous_ms: u64,
    ) -> DomainResult<RunAttempt> {
        let org = state.org_id;
        let project = state.project_id;
        let actor = state.ctx.principal_id;
        let run_id = state.run_id;
        let outcome = match execution {
            Ok(entry) => self
                .prepare_report(&mut state, entry, started, previous_ms)
                .await
                .map_err(ExecutionFailure::Other),
            Err(error) => Err(error),
        };
        let (report, continuation) = match outcome {
            Ok(outcome) => outcome,
            Err(failure) => {
                let error = match &failure {
                    ExecutionFailure::TransitionLimit(error) | ExecutionFailure::Other(error) => {
                        error
                    }
                };
                let mut failed = self.next_checkpoint(&running, "failed")?;
                failed.payload["error_code"] = json!(error.code);
                if !self
                    .deps
                    .resources
                    .transition_factory_run(Some(running), failed, None)
                    .await?
                {
                    return Err(conflict("lost ownership of failed factory run"));
                }
                let _ = self
                    .audit
                    .record(
                        Some(org),
                        Some(project),
                        Some(actor),
                        AuditCategory::Agent,
                        "open_factory.run_failed",
                        Some(run_id.encode()),
                        AuditOutcome::Failed,
                        Some("open_factory_service"),
                        json!({"factory_name": state.compiled.manifest.name,
                        "effective_hash": state.compiled.effective_hash,
                        "error_code": error.code, "stages_executed": state.stages.len(),
                        "transitions_taken": state.transitions_taken}),
                    )
                    .await;
                return match failure {
                    ExecutionFailure::Other(error) => Err(error),
                    ExecutionFailure::TransitionLimit(error) => {
                        let (input_tokens, output_tokens) = state.token_totals();
                        Ok(RunAttempt::TransitionLimit {
                            run_id,
                            error,
                            input_tokens,
                            output_tokens,
                        })
                    }
                };
            }
        };
        let mut next = self.next_checkpoint(&running, phase(report.status))?;
        next.payload["report"] = serde_json::to_value(&report).map_err(|_| invalid_checkpoint())?;
        let (gate_change, guards) = if let Some((interaction, snapshot)) = continuation {
            next.payload["continuation"] =
                serde_json::to_value(snapshot.envelope).map_err(|_| invalid_checkpoint())?;
            if let Some(wait) = state.worker_wait {
                next.payload["worker_wait"] = json!(wait);
            }
            let change = interaction
                .map(|form| self.agent_runtime.interaction_resource(org, &form))
                .transpose()?
                .map(|created| (None, created));
            (change, snapshot.agents)
        } else {
            (None, Vec::new())
        };
        if !self
            .deps
            .resources
            .transition_factory_run_guarded(Some(running.clone()), next, gate_change, &guards)
            .await?
        {
            // If archive won during capture, a current owner can still close
            // this failed attempt. Never publish a stale gate or replace a new owner.
            if !guards.is_empty() {
                let mut failed = self.next_checkpoint(&running, "failed")?;
                failed.payload["error_code"] = json!(ErrorCode::StateTransitionConflict);
                if self
                    .deps
                    .resources
                    .transition_factory_run(Some(running), failed, None)
                    .await?
                {
                    return Err(conflict(
                        "factory scope changed before the gate could be saved",
                    ));
                }
            }
            return Err(conflict("lost ownership of factory run"));
        }

        let (action, outcome) = match report.status {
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
        let _ = self.audit.record(
            Some(org), Some(project), Some(actor), AuditCategory::Agent,
            action, Some(run_id.encode()), outcome, Some("open_factory_service"),
            json!({
                "factory_name": report.factory_name,
                "effective_hash": report.effective_hash,
                "status": report.status, "sandbox_mode": report.sandbox_mode,
                "stages_executed": report.stages.len(), "transitions_taken": report.transitions_taken,
                "scorers_executed": report.scorers.len(),
                "total_input_tokens": report.total_input_tokens,
                "total_output_tokens": report.total_output_tokens,
                "total_latency_ms": report.total_latency_ms,
            }),
        ).await;
        if let Some(gate) = &report.pending_gate {
            let _ = self
                .audit
                .record(
                    Some(org),
                    Some(project),
                    Some(actor),
                    AuditCategory::Agent,
                    "open_factory.gate_paused",
                    Some(gate.interaction_id.encode()),
                    AuditOutcome::PendingApproval,
                    Some("open_factory_service"),
                    json!({"run_id": run_id, "stage": gate.stage, "gate": gate.gate}),
                )
                .await;
        }
        Ok(RunAttempt::Report(Box::new(report)))
    }

    async fn prepare_report(
        &self,
        state: &mut FactoryExecState<'_>,
        entry_point: String,
        started: Instant,
        previous_ms: u64,
    ) -> DomainResult<(
        OpenFactoryRunReport,
        Option<(Option<AgentInteraction>, PauseSnapshot)>,
    )> {
        let status = if state.pending_gate.is_some() {
            OpenFactoryRunStatus::PausedOnGate
        } else if state.worker_wait.is_some() {
            OpenFactoryRunStatus::PausedOnToolApproval
        } else {
            OpenFactoryRunStatus::Completed
        };
        let mut scorers = Vec::new();
        if state.req.run_scorers
            && status == OpenFactoryRunStatus::Completed
            && is_gradable(&state.stages)
        {
            let (results, input, output) = self.run_matching_scorers(state).await?;
            scorers = results;
            state.extra_input_tokens = state.extra_input_tokens.saturating_add(input);
            state.extra_output_tokens = state.extra_output_tokens.saturating_add(output);
        }

        let (pending_gate, continuation) =
            if let Some((pending, interaction)) = state.pending_gate.take() {
                let snapshot = self.capture_continuation(state, interaction.id).await?;
                (Some(pending), Some((Some(interaction), snapshot)))
            } else if let Some(wait) = state.worker_wait {
                let snapshot = self.capture_continuation(state, wait.control_id).await?;
                (None, Some((None, snapshot)))
            } else {
                (None, None)
            };
        let (total_input_tokens, total_output_tokens) = state.token_totals();
        let report = OpenFactoryRunReport {
            run_id: state.run_id,
            factory_name: state.compiled.manifest.name.clone(),
            effective_hash: state.compiled.effective_hash.clone(),
            status,
            sandbox_mode: state.effective_sandbox,
            entry_point,
            final_output: state
                .stages
                .last()
                .ok_or_else(|| DomainError::internal("factory produced no leaf result"))?
                .output
                .clone(),
            stages: std::mem::take(&mut state.stages),
            pending_gate,
            paused_tool_interaction: state.worker_wait.map(|w| w.control_id),

            transitions_taken: state.transitions_taken,
            scorers,
            hook_diagnostics: std::mem::take(&mut state.hook_diagnostics),
            total_input_tokens,
            total_output_tokens,
            total_latency_ms: previous_ms.saturating_add(started.elapsed().as_millis() as u64),
        };
        Ok((report, continuation))
    }
}
