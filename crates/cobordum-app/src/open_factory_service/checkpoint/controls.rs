//! Local one-shot clients have no authenticated agent API session. Project
//! only the controls of this saved worker turn, and use the same runtime
//! claims as the agent API. Answering a worker never advances the blueprint.
use super::*;
use crate::agent_runtime_service::{AgentRecord, KIND_TOOL_CALL, ToolCallRecord};
use chrono::{DateTime, Utc};
use cobordum_domain::events::AgentEventPayload;
use cobordum_domain::execution::{
    AgentInputKind, ToolCallCaller, ToolCallOutcome, ToolCallState, ToolCallType,
};
use cobordum_domain::interaction::{AgentInteractionKind, InteractionForm};
use cobordum_ports::storage::PendingInputs;

#[derive(Debug, Serialize)]
pub struct FactoryWorkerView {
    pub run_id: PublicId,
    pub agent_id: PublicId,
    pub turn_id: PublicId,
    /// The original control remains the resume handle across follow-up questions.
    pub after_tool: PublicId,
    #[serde(flatten)]
    pub state: WorkerState,
}

#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum WorkerState {
    Pending { controls: Vec<WorkerControl> },
    Queued { input_id: PublicId },
    Finished,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkerControl {
    Interaction {
        interaction_id: PublicId,
        interaction_kind: AgentInteractionKind,
        request: InteractionForm,
    },
    CustomTool {
        tool_call_id: PublicId,
        name: String,
        input: serde_json::Value,
        #[serde(skip_serializing_if = "Option::is_none")]
        timeout_at: Option<DateTime<Utc>>,
    },
    ExpiredCustomTool {
        tool_call_id: PublicId,
        name: String,
        timeout_at: DateTime<Utc>,
    },
}

#[derive(Debug)]
pub enum FactoryWorkerAction {
    Answer {
        interaction_id: PublicId,
        kind: AgentInteractionKind,
        resolution: InteractionResolution,
    },
    Result {
        tool_call_id: PublicId,
        outcome: ToolCallOutcome,
        content_blocks: Vec<ContentBlock>,
    },
    ExpireTool {
        tool_call_id: PublicId,
    },
    Continue {
        input_id: PublicId,
    },
}

fn changed() -> DomainError {
    conflict("the saved worker turn changed or is still busy")
}

fn wrong_control() -> DomainError {
    conflict("the requested control is not pending on this factory worker")
}

impl OpenFactoryService {
    pub async fn inspect_factory_worker(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        run: PublicId,
    ) -> DomainResult<FactoryWorkerView> {
        self.worker_view(ctx, org, project, run, false).await
    }

    async fn worker_view(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        run: PublicId,
        answering: bool,
    ) -> DomainResult<FactoryWorkerView> {
        let row = self.lookup_run(ctx, org, project, run).await?;
        let report = read_report(&row)?;
        let after_tool = report
            .paused_tool_interaction
            .ok_or_else(|| conflict("factory is not paused on a worker"))?;
        let saved = self.decode_continuation(&row, org, project, &report, None)?;
        if answering {
            self.agent_runtime
                .check_factory_provider(org, &saved.provider_target)
                .await?;
        }
        let wait = saved.worker_wait.ok_or_else(invalid_checkpoint)?;
        let stage = report.stages.last().ok_or_else(invalid_checkpoint)?;
        let config = saved
            .provisioned_workers
            .get(&stage.worker)
            .ok_or_else(invalid_checkpoint)?;
        if !wait.valid()
            || wait.control_id != after_tool
            || wait.agent_id != stage.agent_id
            || wait.config_id != config.config_id
            || row.payload["worker_wait"] != json!(wait)
        {
            return Err(invalid_checkpoint());
        }
        let agent_id = wait.agent_id;
        // A parent may have advanced while this child was waiting. Avoid
        // asking for work that the enclosing scope can no longer consume.
        // Frames sharing the paused worker use its response history below.
        let mut parents = ScopeAgents::new();
        for frame in saved.frames.iter().filter(|f| f.agent_id != agent_id) {
            let scope = scope_for_stage(&saved.compiled, &frame.stage)?;
            self.checked_scope_taint(org, project, &saved, frame, scope, &mut parents)
                .await?;
        }
        let agent = self
            .agent_runtime
            .get_agent(ctx, org, project, agent_id)
            .await?;
        if agent.state != AgentState::Active
            || agent.current_config_id != wait.config_id
            || agent.agent_profile_id != Some(config.profile_id)
            || agent.factory_provider_target.as_deref() != Some(&saved.provider_target)
            || !matches!(
                agent.activity_state,
                AgentActivityState::Idle | AgentActivityState::WaitingOnInteraction
            )
        {
            return Err(changed());
        }
        let finished = agent.activity_state == AgentActivityState::Idle;
        let turn_id = self
            .check_worker_history(&row, wait, agent.turn_counter, finished, &stage.stage)
            .await?;
        let inputs = self
            .deps
            .resources
            .pending_inputs(org, project, agent_id, PendingInputs::Received)
            .await?;
        let response_key = cobordum_ports::storage::response_input_key(agent.turn_counter);
        let mut queued = None;
        for input in &inputs {
            if finished
                || queued.is_some()
                || input.name.as_ref() != Some(&response_key)
                || input.payload["input_kind"] != "interaction_response"
                || input.payload["agent_id"] != agent_id.encode()
                || input.payload["id"] != input.id
            {
                return Err(changed());
            }
            queued = Some(PublicId::parse(IdKind::AgentInput, &input.id)?);
        }
        let state = if finished {
            WorkerState::Finished
        } else if let Some(input_id) = queued {
            WorkerState::Queued { input_id }
        } else {
            let controls = self.worker_controls(&row, wait, turn_id, &agent).await?;
            WorkerState::Pending { controls }
        };
        Ok(FactoryWorkerView {
            run_id: run,
            agent_id,
            turn_id,
            after_tool,
            state,
        })
    }

    /// Reject a later ordinary turn, intervening steering, or cancellation
    /// before exposing any of the later turn's controls to this caller.
    async fn check_worker_history(
        &self,
        row: &StoredResource,
        wait: WorkerWait,
        last: i64,
        finished: bool,
        stage: &str,
    ) -> DomainResult<PublicId> {
        if (last != wait.sequence && wait.continuation_range(last).is_none())
            || (last == wait.sequence && finished)
        {
            return Err(changed());
        }
        let mut turn = wait.turn_id;
        for seq in wait.sequence..=last {
            let input = if seq == wait.sequence {
                None
            } else {
                let receipt = self.worker_receipt(row, wait, seq).await?;
                let summary = receipt.summary;
                let paused = summary.paused_on_interaction.is_some()
                    || summary.paused_on_custom_tool.is_some();
                if paused != (seq != last || !finished) {
                    return Err(changed());
                }
                // Only advertise a response that resume can actually consume.
                validate_turn_outcome(&summary, stage)?;
                turn = summary.turn_id;
                Some(receipt.input_id)
            };
            let events = self
                .deps
                .events
                .list_turn_events(wait.agent_id, turn)
                .await?;
            let (opening, rest) = events.split_first().ok_or_else(changed)?;
            if !wait.matches_opening(seq, turn, input, opening)
                || rest.iter().any(|e| {
                    matches!(
                        e.payload,
                        AgentEventPayload::AgentInput { .. }
                            | AgentEventPayload::ToolResult {
                                outcome: ToolCallOutcome::Canceled,
                                ..
                            }
                    )
                })
            {
                return Err(changed());
            }
        }
        Ok(turn)
    }

    async fn worker_controls(
        &self,
        row: &StoredResource,
        wait: WorkerWait,
        turn: PublicId,
        agent: &AgentRecord,
    ) -> DomainResult<Vec<WorkerControl>> {
        let (tools, forms) = self.agent_runtime.pending_controls(agent).await?;
        let mut controls = Vec::new();
        for call in tools {
            if call.payload["caller"] == "program" {
                continue;
            }
            if call.payload["issued_config_id"] != wait.config_id.encode()
                || call.payload["issued_turn_sequence"] != agent.turn_counter
            {
                return Err(changed());
            }
            let tool =
                ToolCallRecord::deserialize(&call.payload).map_err(|_| invalid_checkpoint())?;
            if tool.id.encode() != call.id
                || tool.turn_id != turn
                || tool.agent_id != wait.agent_id
                || tool.caller != ToolCallCaller::Model
                || call.state.as_deref() != Some(tool.state.as_str())
                || Some(tool.org_id.encode()) != row.org_id
                || Some(tool.project_id.encode()) != row.project_id
            {
                return Err(changed());
            }
            let kind = match tool.state {
                ToolCallState::Ready if tool.tool_type == ToolCallType::Custom => {
                    let timeout_at = call
                        .payload
                        .get("timeout_at")
                        .map(DateTime::<Utc>::deserialize)
                        .transpose()
                        .map_err(|_| invalid_checkpoint())?;
                    // This is a read-only inspection. Never present an expired
                    // call's arguments as work that still needs to be done.
                    controls.push(match timeout_at {
                        Some(deadline) if deadline <= self.deps.clock.now() => {
                            WorkerControl::ExpiredCustomTool {
                                tool_call_id: tool.id,
                                name: tool.name,
                                timeout_at: deadline,
                            }
                        }
                        _ => WorkerControl::CustomTool {
                            tool_call_id: tool.id,
                            name: tool.name,
                            input: tool.input,
                            timeout_at,
                        },
                    });
                    continue;
                }
                ToolCallState::Waiting => AgentInteractionKind::Question,
                ToolCallState::AwaitingPermission => AgentInteractionKind::Permission,
                _ => return Err(changed()),
            };
            let form = forms
                .iter()
                .find(|f| {
                    f.state.as_deref() == Some("open")
                        && f.payload["tool_call_id"] == call.id
                        && f.payload["destination"]
                            .get("open_factory_run_id")
                            .is_none()
                })
                .ok_or_else(changed)?;
            let interaction: AgentInteraction =
                serde_json::from_value(form.payload.clone()).map_err(|_| invalid_checkpoint())?;
            if interaction.id.encode() != form.id
                || interaction.agent_id != wait.agent_id
                || interaction.project_id != tool.project_id
                || interaction.turn_id != turn
                || interaction.interaction_kind != kind
                || interaction.state != AgentInteractionState::Open
            {
                return Err(changed());
            }
            controls.push(WorkerControl::Interaction {
                interaction_id: interaction.id,
                interaction_kind: kind,
                request: interaction.request,
            });
        }
        if controls.is_empty() {
            return Err(changed());
        }
        Ok(controls)
    }

    /// Run one response inline so a process exit cannot drop a detached
    /// continuation. On contention the named queue row remains recoverable.
    pub async fn answer_factory_worker(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        run: PublicId,
        action: FactoryWorkerAction,
    ) -> DomainResult<FactoryWorkerView> {
        if !self.deps.config.queue_only_async {
            return Err(conflict("worker answers require queued response dispatch"));
        }
        let before = self.worker_view(ctx, org, project, run, true).await?;
        let agent = before.agent_id;
        let controls = match &before.state {
            WorkerState::Pending { controls } => controls.as_slice(),
            _ => &[],
        };
        match action {
            FactoryWorkerAction::Answer {
                interaction_id,
                kind,
                resolution,
            } => {
                if !controls.iter().any(|control| {
                    matches!(
                        control,
                        WorkerControl::Interaction { interaction_id: id, interaction_kind: k, .. }
                            if *id == interaction_id && *k == kind
                    )
                }) {
                    return Err(wrong_control());
                }
                self.agent_runtime
                    .resolve_interaction(ctx, org, project, agent, interaction_id, resolution)
                    .await?;
            }
            FactoryWorkerAction::Result {
                tool_call_id,
                outcome,
                content_blocks,
            } => {
                if controls.iter().any(|control| {
                    matches!(control, WorkerControl::ExpiredCustomTool { tool_call_id: id, .. } if *id == tool_call_id)
                }) {
                    return Err(conflict("the custom tool timed out. Use --expire-tool to record the timeout."));
                }
                if !controls.iter().any(|control| {
                    matches!(control, WorkerControl::CustomTool { tool_call_id: id, .. } if *id == tool_call_id)
                }) {
                    return Err(wrong_control());
                }
                self.agent_runtime
                    .submit_custom_tool_result(
                        ctx,
                        org,
                        project,
                        agent,
                        tool_call_id,
                        outcome,
                        content_blocks,
                    )
                    .await?;
            }
            FactoryWorkerAction::ExpireTool { tool_call_id } => {
                if !controls.iter().any(|control| {
                    matches!(control, WorkerControl::ExpiredCustomTool { tool_call_id: id, .. } if *id == tool_call_id)
                }) {
                    return Err(wrong_control());
                }
                let call = self
                    .deps
                    .resources
                    .get(KIND_TOOL_CALL, &tool_call_id.encode())
                    .await?
                    .filter(|row| {
                        row.org_id.as_deref() == Some(&org.encode())
                            && row.project_id.as_deref() == Some(&project.encode())
                            && row.parent_id.as_deref() == Some(&agent.encode())
                            && row.payload["turn_id"] == before.turn_id.encode()
                    })
                    .ok_or_else(wrong_control)?;
                // Use the maintenance path's deadline check and conditional
                // write so racing clients cannot publish two results.
                if !self
                    .agent_runtime
                    .expire_custom_tool_if_due(call, self.deps.clock.now())
                    .await?
                {
                    return Err(changed());
                }
            }
            FactoryWorkerAction::Continue { input_id } => {
                if !matches!(before.state, WorkerState::Queued { input_id: id } if id == input_id) {
                    return Err(wrong_control());
                }
            }
        }
        let now = self.inspect_factory_worker(ctx, org, project, run).await?;
        let WorkerState::Queued { input_id } = now.state else {
            if matches!(before.state, WorkerState::Queued { .. }) {
                // Another claimant already consumed the requested response.
                return Err(changed());
            }
            return Ok(now);
        };
        if now.turn_id != before.turn_id
            || now.agent_id != agent
            || now.after_tool != before.after_tool
            || matches!(before.state, WorkerState::Queued { input_id: id } if id != input_id)
        {
            return Err(changed());
        }
        let input = self
            .agent_runtime
            .next_runnable_input(agent)
            .await?
            .filter(|input| {
                input.id == input_id && input.input_kind == AgentInputKind::InteractionResponse
            })
            .ok_or_else(changed)?;
        self.agent_runtime
            .run_inline_turn(agent, input)
            .await
            .map_err(|e| {
                DomainError::new(
                    e.code,
                    format!(
                        "worker response {input_id} could not finish ({e}). Inspect the worker before retrying."
                    ),
                )
            })?;
        self.inspect_factory_worker(ctx, org, project, run).await
    }
}
