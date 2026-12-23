//! Tool lifecycle transitions shared by model execution, approvals, human
//! questions, external completions, steering, cancellation and maintenance.
use super::tool_outputs::{PendingArtifact, TerminalBlocks};
use super::*;
use cobordum_domain::identity::ExternalActorParams;
use cobordum_domain::rbac::PrincipalKind;
use cobordum_ports::storage::ResourceWritePort;

/// The blocks and outcome that passed policy and were committed. Program
/// results stay on the private call record and have no agent event.
#[derive(Debug, Clone, Serialize)]
pub struct ToolResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<PublicId>,
    pub agent_id: PublicId,
    pub tool_call_id: PublicId,
    pub outcome: ToolCallOutcome,
    pub content_blocks: Vec<ContentBlock>,
    pub created_at: DateTime<Utc>,
}

fn copy_tool_context(prior: &StoredResource, next: &mut StoredResource) {
    for key in [
        "issued_config_id",
        "issued_turn_sequence",
        "response_actor_id",
        "parent_tool_call_id",
        "timeout_seconds",
    ] {
        if let Some(value) = prior.payload.get(key) {
            next.payload[key] = value.clone();
        }
    }
}

fn scoped_control(row: &StoredResource, agent: &AgentRecord) -> bool {
    row.org_id.as_deref() == Some(&agent.org_id.encode())
        && row.project_id.as_deref() == Some(&agent.project_id.encode())
        && (row.payload["org_id"] == agent.org_id.encode()
            || (row.kind == KIND_INTERACTION && row.payload.get("org_id").is_none()))
        && row.parent_id.as_deref() == Some(&agent.id.encode())
        && row.payload["id"] == row.id
        && row.payload["agent_id"] == agent.id.encode()
        && row.payload["project_id"] == agent.project_id.encode()
        && row.payload["state"].as_str() == row.state.as_deref()
}

fn custom_deadline(row: &StoredResource) -> DomainResult<Option<DateTime<Utc>>> {
    row.payload
        .get("timeout_at")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| DomainError::internal(e.to_string()))
}

fn state_conflict(message: &str) -> DomainError {
    DomainError::new(ErrorCode::StateTransitionConflict, message)
}

pub(super) fn factory_gate(row: &StoredResource) -> bool {
    row.payload["destination"]
        .get("open_factory_run_id")
        .is_some()
}

fn decode<T: serde::de::DeserializeOwned>(row: StoredResource) -> DomainResult<T> {
    serde_json::from_value(row.payload).map_err(|e| DomainError::internal(e.to_string()))
}

pub(super) fn model_result_text(blocks: &[ContentBlock]) -> String {
    let mut parts = Vec::new();
    for block in blocks {
        match block {
            ContentBlock::Text { text, .. } | ContentBlock::Error { text, .. } => {
                parts.push(text.clone())
            }
            ContentBlock::StructuredData {
                value,
                exclude_from_model_context: false,
                ..
            } => {
                let serialized = value.to_string();
                if !parts.contains(&serialized) {
                    parts.push(serialized);
                }
            }
            _ => {}
        }
    }
    parts.join("\n")
}

const CUSTOM_TIMEOUT: &str = "Custom tool call timed out waiting for a result.";

#[derive(Clone, Copy)]
enum CancellationScope<'a> {
    FailedTurn(Uuid, Option<&'a DomainError>),
    Current(&'a AuthContext, Option<&'a ExternalActorParams>),
    /// `paused` if the agent waited for an answer until it was archived.
    All {
        paused: bool,
    },
}

enum ResolvedAction {
    PublishResult(Box<AgentEvent>, Option<PendingArtifact>),
    AwaitResult,
    Execute(PublicId),
}

fn advance(tc: &mut ToolCallRecord, next: ToolCallState) -> DomainResult<()> {
    if !tc.state.can_transition_to(next) {
        return Err(state_conflict("tool no longer allows this transition"));
    }
    tc.state = next;
    Ok(())
}

/// Ready is an internal step for platform-managed calls. Persist the
/// resulting Running claim in one write before invoking the executor.
fn authorize_execution(tc: &mut ToolCallRecord) -> DomainResult<()> {
    advance(tc, ToolCallState::Ready)?;
    advance(tc, ToolCallState::Running)
}

pub(super) fn tool_policy(
    compiled: &CompiledAgentConfig,
    name: &str,
) -> (bool, ToolPermissionMode) {
    if name.starts_with("mcp__") {
        return resolve_mcp_tool_policy(compiled, name)
            .unwrap_or((false, ToolPermissionMode::AlwaysDeny));
    }
    match compiled.effective_tools.get(name) {
        Some(entry) => (
            entry.enabled.unwrap_or(true),
            entry
                .permission
                .as_ref()
                .map_or(ToolPermissionMode::DEFAULT, |p| p.mode),
        ),
        None => (false, ToolPermissionMode::AlwaysDeny),
    }
}

impl AgentRuntimeService {
    pub(crate) async fn pending_controls(
        &self,
        agent: &AgentRecord,
    ) -> DomainResult<(Vec<StoredResource>, Vec<StoredResource>)> {
        Ok(self
            .deps
            .resources
            .pending_controls(agent.org_id, agent.project_id, agent.id, true)
            .await?
            .into_iter()
            .partition(|row| row.kind == KIND_TOOL_CALL))
    }

    pub(super) async fn has_pending_controls(&self, agent: &AgentRecord) -> DomainResult<bool> {
        // Every turn-bound form is opened with its owning tool. Standalone
        // approvals and factory gates must not block an unrelated continuation.
        let tools = self
            .deps
            .resources
            .pending_controls(agent.org_id, agent.project_id, agent.id, false)
            .await?;
        if tools.iter().any(|row| row.payload["caller"] != "program") {
            return Ok(true);
        }
        // Keep the result barrier for historical batches. Only results after
        // the latest model output and within this opening can satisfy it.
        let mut results = BTreeSet::new();
        let pending = self
            .reverse_event_search(agent.id, |event| {
                if event.is_opening_event {
                    return Some(false);
                }
                match event.payload {
                    AgentEventPayload::ToolResult { tool_call_id, .. } => {
                        results.insert(tool_call_id);
                        None
                    }
                    AgentEventPayload::ModelOutput { content_blocks, .. } => {
                        Some(content_blocks.iter().any(|block| {
                            matches!(block, ContentBlock::ToolCall { tool_call_id, .. }
                            if !results.contains(tool_call_id))
                        }))
                    }
                    _ => None,
                }
            })
            .await?;
        Ok(pending.unwrap_or(false))
    }

    pub(super) fn mark_superseded(
        changes: &mut [(StoredResource, StoredResource)],
        input: PublicId,
    ) {
        for (_, row) in changes {
            if row.kind == KIND_INTERACTION && row.state.as_deref() == Some("canceled") {
                row.payload["resolved_by_input_id"] = serde_json::json!(input);
            }
        }
    }

    pub(super) async fn pending_cancellations(
        &self,
        agent: &AgentRecord,
        only_interaction_tools: bool,
    ) -> DomainResult<Vec<(StoredResource, StoredResource)>> {
        let mut pending = Vec::new();
        let mut linked = BTreeSet::new();
        let now = self.deps.clock.now();
        // The SQL read takes one snapshot of both control kinds. The
        // write transaction still checks that each row is unchanged.
        let (tools, forms) = self.pending_controls(agent).await?;
        for mut row in forms {
            if factory_gate(&row) {
                continue;
            }
            if let Some(id) = row.payload["tool_call_id"].as_str() {
                linked.insert(id.to_owned());
            }
            let previous = row.clone();
            row.state = Some("canceled".to_owned());
            row.payload["state"] = serde_json::json!("canceled");
            row.updated_at = now;
            pending.push((previous, row));
        }
        let mut affected = BTreeSet::new();
        for row in tools {
            if only_interaction_tools && !linked.contains(&row.id) {
                continue;
            }
            let mut tc: ToolCallRecord = decode(row.clone())?;
            advance(&mut tc, ToolCallState::Completed)?;
            tc.outcome = Some(ToolCallOutcome::Canceled);
            tc.output_text = Some("Tool call canceled.".to_owned());
            tc.structured_data = None;
            tc.completed_at = Some(now);
            affected.insert(tc.id.encode());
            let mut canceled = self.tool_resource(&tc)?;
            canceled.created_at = row.created_at;
            copy_tool_context(&row, &mut canceled);
            pending.push((row, canceled));
        }
        // Factory gates are handled in the agent archive transaction. Other
        // standalone forms are unrelated to the active turn until archive.
        if only_interaction_tools || agent.state != AgentState::Archived {
            pending.retain(|(_, row)| {
                row.kind == KIND_TOOL_CALL
                    || row.payload["tool_call_id"]
                        .as_str()
                        .is_some_and(|id| affected.contains(id))
            });
        }
        Ok(pending)
    }

    pub(super) fn cancellation_events(
        &self,
        agent: &AgentRecord,
        rows: &[(StoredResource, StoredResource)],
    ) -> DomainResult<Vec<AgentEvent>> {
        rows.iter()
            .filter(|(_, row)| row.kind == KIND_TOOL_CALL)
            .map(|(_, row)| {
                let tc: ToolCallRecord = decode(row.clone())?;
                self.terminal_tool_event(
                    agent,
                    &tc,
                    vec![ContentBlock::Text {
                        text: tc.output_text.clone().unwrap_or_default(),
                        metadata: None,
                    }],
                )
            })
            .collect()
    }

    pub(super) fn cancellation_updates(
        &self,
        agent: &AgentRecord,
        rows: &[(StoredResource, StoredResource)],
    ) -> DomainResult<Vec<ToolCallUpdateEvent>> {
        let mut interactions = BTreeMap::new();
        let mut tools = Vec::new();
        for (_, row) in rows {
            if row.kind == KIND_INTERACTION {
                let interaction: AgentInteraction = decode(row.clone())?;
                interactions.insert(interaction.tool_call_id, interaction);
            } else {
                tools.push(decode::<ToolCallRecord>(row.clone())?);
            }
        }
        Ok(tools
            .iter()
            .map(|tc| self.tool_call_update(agent, tc, interactions.get(&tc.id)))
            .collect())
    }

    async fn commit_cancellations(
        &self,
        agent: &AgentRecord,
        scope: CancellationScope<'_>,
        mut changes: Vec<(StoredResource, StoredResource)>,
        (mut events, updates): (Vec<AgentEvent>, Vec<ToolCallUpdateEvent>),
        running_commands: &BTreeSet<String>,
    ) -> DomainResult<Option<Option<AgentEvent>>> {
        changes.sort_unstable_by(|(a, _), (b, _)| (&a.kind, &a.id).cmp(&(&b.kind, &b.id)));
        let paused = matches!(scope, CancellationScope::All { paused: true })
            || changes.iter().any(|(prior, _)| {
                prior.kind == KIND_AGENT
                    && prior.payload["activity_state"] == "waiting_on_interaction"
            });
        let mut tx = match scope {
            CancellationScope::Current(ctx, _) => {
                self.project_write(ctx, agent.org_id, agent.project_id, Action::AgentOperate)
                    .await?
            }
            _ => self.deps.resources.begin_resource_write().await?,
        };
        for (prior, _) in &changes {
            if tx.lock(&prior.kind, &prior.id).await?.as_ref() != Some(prior) {
                return Ok(None);
            }
        }
        // The agent row can still say Running for the old sequence between
        // lease takeover and input admission. Never clean up the new owner.
        if let CancellationScope::FailedTurn(lock_id, _) = scope
            && tx.lock_runtime_lease(agent.id, lock_id).await? == RuntimeLeaseStatus::Lost
        {
            return Err(state_conflict(
                "runtime lease expired or changed during cleanup",
            ));
        }
        let mut stops = Vec::new();
        let mut control = None;
        if let CancellationScope::Current(ctx, actor) = scope {
            let (input, event) = self
                .stage_control(&mut *tx, ctx, agent, None, actor.cloned())
                .await?;
            Self::mark_superseded(&mut changes, input.id);
            control = Some(event);
            if !running_commands.is_empty() {
                stops = lifecycle::terminations(&mut *tx, agent, |r| {
                    r.payload
                        .get("source_turn_sequence")
                        .is_none_or(|n| *n == agent.turn_counter)
                        && r.payload["source_tool_call_id"]
                            .as_str()
                            .is_some_and(|id| running_commands.contains(id))
                })
                .await?;
            }
        }
        for (prior, next) in changes {
            if prior != next {
                tx.replace(&prior, &next).await?;
            }
        }
        for event in &mut events {
            tx.append_sequenced_event(event).await?;
        }
        // Nothing resumes a pause that is canceled here, so its turn ends now.
        let ended_pause = events.first().filter(|_| paused).map(|e| e.turn_id);
        if let Some(event) = &control {
            // The control was sequenced before the cancellation results.
            events.insert(0, event.clone());
        }
        self.commit_tool_changes(tx, &events, &updates).await?;
        self.stop_processes(stops).await;
        if let Some(turn) = ended_pause {
            self.export_ended_turn(agent.org_id, agent.project_id, agent.id, turn)
                .await;
        }
        Ok(Some(control))
    }

    /// Cancel a snapshot of the current turn. Updating controls, steering
    /// inputs and the pause state together prevents a competing approver
    /// from claiming one of the canceled calls on another runtime.
    async fn cancel_batch(
        &self,
        agent: &AgentRecord,
        scope: CancellationScope<'_>,
    ) -> DomainResult<(Option<AgentRecord>, CancelResult)> {
        let input_lock = self.get_input_lock(agent.id).await;
        let _guard = input_lock.lock().await;
        // Hold the admission lock through signaling and committing the
        // cancellation so a local drain cannot pick up discarded steering.
        let discard_all = matches!(scope, CancellationScope::All { .. });
        let explicit = !matches!(scope, CancellationScope::FailedTurn(..));
        let mut running_commands = BTreeSet::new();
        if let CancellationScope::Current(ctx, _) = scope {
            // Validate live membership before signaling a remote turn owner.
            // Remember only calls that were still running at cancellation,
            // never background processes left behind by a completed call.
            let mut tx = self
                .project_write(ctx, agent.org_id, agent.project_id, Action::AgentOperate)
                .await?;
            let active = tx
                .lock(KIND_AGENT, &agent.id.encode())
                .await?
                .is_some_and(|row| {
                    row.state.as_deref() == Some("active")
                        && row.payload["turn_counter"] == agent.turn_counter
                        && row.payload["activity_state"] != "idle"
                });
            if !active {
                return Ok((None, CancelResult::default()));
            }
            for row in tx
                .list(
                    KIND_TOOL_CALL,
                    cobordum_ports::storage::ResourceFilter {
                        org_id: Some(&agent.org_id.encode()),
                        project_id: Some(&agent.project_id.encode()),
                        parent_id: Some(&agent.id.encode()),
                        ..Default::default()
                    },
                )
                .await?
            {
                if row.state.as_deref() == Some("running") && row.payload["name"] == "run_command" {
                    running_commands.insert(row.id);
                }
            }
            tx.commit().await?;
        }
        let runtime_cancel_requested =
            explicit && self.request_turn_cancel(agent, discard_all).await?;
        let reset_idle = explicit && !runtime_cancel_requested;
        for _ in 0..8 {
            let (prior, mut latest) = self.agent_snapshot(agent.id).await?;
            if !discard_all
                && (latest.turn_counter != agent.turn_counter
                    || (explicit
                        && (latest.state != AgentState::Active
                            || (reset_idle && latest.activity_state == AgentActivityState::Idle))))
            {
                // A late cancellation cannot touch a successor. A failed
                // opening can also have advanced only its in-memory counter.
                // Keep the previous pause and its unconsumed response intact.
                return Ok((
                    None,
                    CancelResult {
                        event: None,
                        runtime_cancel_requested,
                    },
                ));
            }
            let pending = self.pending_cancellations(&latest, false).await?;
            let mut changes = Vec::new();
            if explicit {
                for input in self
                    .deps
                    .resources
                    .pending_inputs(
                        latest.org_id,
                        latest.project_id,
                        latest.id,
                        PendingInputs::ReceivedAndScheduled,
                    )
                    .await?
                {
                    if !discard_all
                        && (input.state.as_deref() == Some("scheduled")
                            || (input.payload["delivery_mode"] != "steering"
                                && input.payload["input_kind"] != "interaction_response"))
                    {
                        continue;
                    }
                    let mut canceled = input.clone();
                    canceled.state = Some("canceled".to_owned());
                    canceled.payload["state"] = serde_json::json!("canceled");
                    canceled.updated_at = self.deps.clock.now();
                    changes.push((input, canceled));
                }
            }
            let mut next = prior.clone();
            if latest.state == AgentState::Active
                && (!explicit
                    || reset_idle
                    || latest.activity_state == AgentActivityState::WaitingOnInteraction)
            {
                latest.activity_state = AgentActivityState::Idle;
                if !explicit {
                    latest.taint_level = latest.taint_level.join(agent.taint_level);
                }
                latest.updated_at = latest.updated_at.max(self.deps.clock.now());
                if let CancellationScope::FailedTurn(_, Some(error)) = scope {
                    latest.last_turn_failure = Some(TurnFailure::new(
                        latest.turn_counter,
                        error,
                        latest.updated_at,
                    ));
                }
                next.payload = Self::agent_resource(&latest)?.payload;
                next.updated_at = latest.updated_at;
            }
            changes.push((prior, next));
            changes.extend(pending.iter().cloned());
            let results = (
                self.cancellation_events(&latest, &pending)?,
                self.cancellation_updates(&latest, &pending)?,
            );
            for (row, _) in &pending {
                if row.kind == KIND_TOOL_CALL
                    && row.state.as_deref() == Some("running")
                    && row.payload["name"] == "run_command"
                {
                    running_commands.insert(row.id.clone());
                }
            }
            if let Some(event) = self
                .commit_cancellations(&latest, scope, changes, results, &running_commands)
                .await?
            {
                return Ok((
                    Some(latest),
                    CancelResult {
                        event,
                        runtime_cancel_requested,
                    },
                ));
            }
        }
        Err(state_conflict(
            "pending controls changed during cancellation",
        ))
    }

    /// Close controls and release Running together under the owner's lease.
    /// There is no `error` if the turn was canceled.
    pub(super) async fn close_failed_turn(
        &self,
        agent: &AgentRecord,
        lock_id: Uuid,
        error: Option<&DomainError>,
    ) -> DomainResult<()> {
        self.cancel_batch(agent, CancellationScope::FailedTurn(lock_id, error))
            .await?;
        self.export_unfinished_turn(agent).await;
        Ok(())
    }

    pub(super) async fn stop_turn(&self, agent: &mut AgentRecord) -> DomainResult<()> {
        self.stop_turn_of(agent, false).await
    }

    /// Clean up after the archive commit, which hides that the agent `paused`.
    pub(super) async fn stop_archived_turn(
        &self,
        agent: &mut AgentRecord,
        paused: bool,
    ) -> DomainResult<()> {
        self.stop_turn_of(agent, paused).await
    }

    async fn stop_turn_of(&self, agent: &mut AgentRecord, paused: bool) -> DomainResult<()> {
        let scope = CancellationScope::All { paused };
        if let Some(latest) = self.cancel_batch(agent, scope).await?.0 {
            *agent = latest;
        }
        Ok(())
    }

    pub(super) async fn cancel_current(
        &self,
        agent: &AgentRecord,
        ctx: &AuthContext,
        actor: Option<&ExternalActorParams>,
    ) -> DomainResult<CancelResult> {
        let (latest, result) = self
            .cancel_batch(agent, CancellationScope::Current(ctx, actor))
            .await?;
        if latest.is_some_and(|a| a.activity_state == AgentActivityState::Idle)
            && let Some(input) = self.next_runnable_input(agent.id).await?
        {
            self.dispatch_async(input).await;
        }
        Ok(result)
    }

    /// Called by maintenance after verifying that the worker lease is absent.
    /// A late result or another maintenance leader can win the transition.
    pub(crate) async fn interrupt_running_tool(&self, row: StoredResource) -> DomainResult<bool> {
        if row.kind != KIND_TOOL_CALL || row.state.as_deref() != Some("running") {
            return Ok(false);
        }
        let mut tc: ToolCallRecord = decode(row.clone())?;
        // An approved tool runs without a lease and may still be waiting.
        let limit =
            chrono::Duration::from_std(execution_grants::declared_time(&tc.name, &tc.input))
                .map_err(|e| DomainError::internal(e.to_string()))?;
        if self.deps.clock.now() - row.updated_at <= limit {
            return Ok(false);
        }
        let agent = self.get_agent_internal(tc.agent_id).await?;
        self.finish_tool(
            &agent,
            &mut tc,
            Some(row),
            ToolCallOutcome::Failed,
            vec![ContentBlock::Text {
                text: cobordum_domain::execution::INTERRUPTED_TOOL_MESSAGE.to_owned(),
                metadata: None,
            }],
            None,
        )
        .await
    }

    fn terminal_tool_event(
        &self,
        agent: &AgentRecord,
        tc: &ToolCallRecord,
        content_blocks: Vec<ContentBlock>,
    ) -> DomainResult<AgentEvent> {
        let event = AgentEvent {
            id: PublicId::new(IdKind::AgentEvent),
            org_id: agent.org_id,
            project_id: agent.project_id,
            agent_id: agent.id,
            agent_profile_id: agent.agent_profile_id,
            parent_agent_id: agent.parent_agent_id,
            root_agent_id: agent.root_agent_id,
            turn_id: tc.turn_id,
            turn_sequence: agent.turn_counter.max(1),
            is_opening_event: false,
            sequence: 0,
            event_kind: AgentEventKind::ToolResult,
            created_at: self.deps.clock.now(),
            payload: AgentEventPayload::ToolResult {
                tool_call_id: tc.id,
                outcome: tc
                    .outcome
                    .ok_or_else(|| DomainError::internal("completed tool call missing outcome"))?,
                content_blocks,
            },
        };
        Ok(event)
    }

    /// A model batch should be visible in full, with its originating event.
    /// No worker can observe a prefix of calls from a failed transaction.
    pub(super) async fn persist_model_output(
        &self,
        mut event: AgentEvent,
        tools: &[ToolCallRecord],
        issued_config: &AgentConfigRecord,
        lock_id: Uuid,
    ) -> DomainResult<()> {
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let current = tx
            .lock(KIND_AGENT, &event.agent_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("agent not found"))?;
        if current.state.as_deref() != Some("active")
            || current.payload["turn_counter"] != event.turn_sequence
            || current.payload["activity_state"] != "running"
            || tx.lock_runtime_lease(event.agent_id, lock_id).await? != RuntimeLeaseStatus::Active
        {
            return Err(state_conflict(
                "turn changed before publishing model output",
            ));
        }
        for tc in tools {
            let mut row = self.tool_resource(tc)?;
            row.payload["issued_config_id"] = serde_json::json!(issued_config.id);
            row.payload["issued_turn_sequence"] = serde_json::json!(event.turn_sequence);
            if tc.tool_type == ToolCallType::Custom
                && let Some(seconds) = issued_config
                    .compiled
                    .effective_tools
                    .get(&tc.name)
                    .and_then(|tool| tool.timeout_seconds)
            {
                row.payload["timeout_seconds"] = seconds.into();
            }
            tx.insert(&row).await?;
        }
        tx.append_sequenced_event(&mut event).await?;
        self.commit_events(tx, &[event]).await
    }

    /// Check every representation before saving the record or publishing the
    /// event. A raw structured copy must not undo text redaction.
    fn checked_result_blocks(
        &self,
        tc: &mut ToolCallRecord,
        blocks: Vec<ContentBlock>,
    ) -> DomainResult<Vec<ContentBlock>> {
        let mut checked = Vec::with_capacity(blocks.len());
        for block in blocks {
            let (raw, structured) = match block {
                ContentBlock::Text { text, .. } | ContentBlock::Error { text, .. } => (text, None),
                ContentBlock::StructuredData {
                    value,
                    exclude_from_model_context,
                    ..
                } => (value.to_string(), Some(exclude_from_model_context)),
                ContentBlock::Media { .. } | ContentBlock::MediaRef { .. } => {
                    return Err(DomainError::new(
                        ErrorCode::UnsupportedMediaType,
                        "tool result media is not supported by the model interface",
                    ));
                }
                _ => {
                    return Err(DomainError::validation(
                        "unexpected tool result content block",
                    ));
                }
            };
            let gr = evaluate_text_guardrails(&self.deps.config.default_guardrails, &raw, tc.taint);
            tc.taint = tc.taint.join(gr.resulting_taint);
            if !gr.allowed || gr.require_approval {
                return Err(DomainError::contract_violation(
                    "tool result blocked by outbound guardrail",
                ));
            }
            let safe = gr.sanitized_text.unwrap_or(raw);
            checked.push(match structured {
                Some(exclude_from_model_context) => ContentBlock::StructuredData {
                    value: serde_json::from_str(&safe).unwrap_or(serde_json::Value::String(safe)),
                    exclude_from_model_context,
                    metadata: None,
                },
                None => ContentBlock::Text {
                    text: safe,
                    metadata: None,
                },
            });
        }
        Ok(checked)
    }

    /// Only the owner of the proposing turn can authorize its fresh calls.
    /// Serialize authorization with takeover, cancellation, taint and config edits.
    async fn transition_authorized_tool(
        &self,
        agent: &AgentRecord,
        tc: &ToolCallRecord,
        mut next: StoredResource,
        lock_id: Uuid,
        interaction: Option<&AgentInteraction>,
    ) -> DomainResult<bool> {
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let current = tx
            .lock(KIND_AGENT, &agent.id.encode())
            .await?
            .filter(|row| configuration::in_project(row, agent.org_id, agent.project_id))
            .ok_or_else(|| DomainError::not_found("agent not found"))?;
        let live: AgentRecord = configuration::decode(&current)?;
        if live.state != AgentState::Active
            || live.activity_state != AgentActivityState::Running
            || live.turn_counter != agent.turn_counter
            || live.current_config_id != agent.current_config_id
            || live.taint_level > tc.taint.join(agent.taint_level)
        {
            return Err(state_conflict("turn changed before tool authorization"));
        }
        let Some(prior) = tx.lock(KIND_TOOL_CALL, &tc.id.encode()).await? else {
            return Ok(false);
        };
        if prior.state.as_deref() != Some(ToolCallState::AwaitingAuthorization.as_str()) {
            return Ok(false);
        }
        if prior.parent_id != Some(current.id)
            || prior.payload["turn_id"] != tc.turn_id.encode()
            || prior.payload["issued_turn_sequence"] != live.turn_counter
            || prior.payload["issued_config_id"] != live.current_config_id.encode()
        {
            return Err(state_conflict(
                "tool no longer matches the active configuration",
            ));
        }
        if tx.lock_runtime_lease(agent.id, lock_id).await? != RuntimeLeaseStatus::Active {
            return Err(state_conflict(
                "runtime lease changed before tool authorization",
            ));
        }
        copy_tool_context(&prior, &mut next);
        next.created_at = prior.created_at;
        tx.replace(&prior, &next).await?;
        if let Some(form) = interaction {
            tx.insert(&self.interaction_resource(agent.org_id, form)?)
                .await?;
        }
        let update = self.tool_call_update(agent, tc, interaction);
        self.commit_tool_changes(tx, &[], &[update]).await?;
        Ok(true)
    }

    pub(super) async fn begin_tool_execution(
        &self,
        agent: &AgentRecord,
        tc: &mut ToolCallRecord,
        lock_id: Uuid,
    ) -> DomainResult<()> {
        authorize_execution(tc)?;
        if !self
            .transition_authorized_tool(agent, tc, self.tool_resource(tc)?, lock_id, None)
            .await?
        {
            return Err(state_conflict("tool was canceled before it could run"));
        }
        Ok(())
    }

    fn prepare_terminal_tool(
        &self,
        tc: &mut ToolCallRecord,
        outcome: ToolCallOutcome,
        mut result: TerminalBlocks,
    ) -> DomainResult<TerminalBlocks> {
        let (outcome, blocks) = match self.checked_result_blocks(tc, result.blocks) {
            Ok(blocks) => (outcome, blocks),
            Err(err) if err.code == ErrorCode::ContractViolation => {
                result.spill = None;
                (
                    ToolCallOutcome::Denied,
                    vec![ContentBlock::Text {
                        text: err.message,
                        metadata: None,
                    }],
                )
            }
            Err(err) => return Err(err),
        };
        result.blocks = blocks;
        result.bound_visible(tc.taint)?;
        let blocks = &result.blocks;
        advance(tc, ToolCallState::Completed)?;
        tc.outcome = Some(outcome);
        tc.output_text = Some(
            blocks
                .iter()
                .filter_map(|block| match block {
                    ContentBlock::Text { text, .. } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n"),
        );
        tc.structured_data = blocks.iter().find_map(|block| match block {
            ContentBlock::StructuredData { value, .. } => Some(value.clone()),
            _ => None,
        });
        tc.completed_at = Some(self.deps.clock.now());
        Ok(result)
    }

    pub(super) async fn finish_tool(
        &self,
        agent: &AgentRecord,
        tc: &mut ToolCallRecord,
        snapshot: Option<StoredResource>,
        outcome: ToolCallOutcome,
        blocks: impl Into<TerminalBlocks>,
        interaction: Option<&AgentInteraction>,
    ) -> DomainResult<bool> {
        Ok(self
            .commit_tool_result(
                agent,
                tc,
                snapshot,
                (outcome, blocks.into()),
                interaction,
                None,
            )
            .await?
            .is_some())
    }

    /// The agent lock comes before its controls, matching cancellation and
    /// form resolution. A stored result must never become visible before its
    /// taint, even to another worker resuming immediately after the commit.
    async fn stage_result_taint(
        &self,
        tx: &mut dyn ResourceWritePort,
        prior: &StoredResource,
        level: TaintLevel,
    ) -> DomainResult<AgentRecord> {
        let mut agent: AgentRecord = configuration::decode(prior)?;
        if level > agent.taint_level {
            let mut next = prior.clone();
            next.updated_at = self.deps.clock.now();
            next.payload["updated_at"] = serde_json::json!(next.updated_at);
            next.payload["taint_level"] = serde_json::json!(level);
            tx.replace(prior, &next).await?;
            agent.taint_level = level;
            agent.updated_at = next.updated_at;
        }
        Ok(agent)
    }

    async fn commit_tool_result(
        &self,
        agent: &AgentRecord,
        tc: &mut ToolCallRecord,
        snapshot: Option<StoredResource>,
        result: (ToolCallOutcome, TerminalBlocks),
        interaction: Option<&AgentInteraction>,
        external: Option<&AuthContext>,
    ) -> DomainResult<Option<(StoredResource, ToolResult, bool)>> {
        let previous = tc.state;
        if previous.is_terminal() {
            return Ok(None);
        }
        let (outcome, blocks) = result;
        let mut prepared = self.prepare_terminal_tool(tc, outcome, blocks)?;
        let mut tx = match external {
            Some(ctx) => {
                self.project_write(ctx, agent.org_id, agent.project_id, Action::AgentOperate)
                    .await?
            }
            None => self.deps.resources.begin_resource_write().await?,
        };
        let current = tx
            .lock(KIND_AGENT, &agent.id.encode())
            .await?
            .filter(|r| configuration::in_project(r, agent.org_id, agent.project_id))
            .ok_or_else(|| DomainError::not_found("agent not found"))?;
        if external.is_some() && current.state.as_deref() != Some("active") {
            return Err(state_conflict(
                "cannot submit tool result for archived agent",
            ));
        }
        let Some(prior) = tx.lock(KIND_TOOL_CALL, &tc.id.encode()).await? else {
            return Ok(None);
        };
        if !scoped_control(&prior, agent)
            || prior.state.as_deref() != Some(previous.as_str())
            || snapshot.as_ref().is_some_and(|expected| expected != &prior)
        {
            return Ok(None);
        }
        if external.is_some()
            && let Some(target) = &agent.factory_provider_target
        {
            self.check_locked_factory_provider(&mut *tx, agent.org_id, target)
                .await?;
        }
        // Recheck at the serialization point, after the wait for every lock.
        // Expiration owns the terminal result if the deadline has passed.
        let expired = external.is_some()
            && custom_deadline(&prior)?.is_some_and(|deadline| deadline <= self.deps.clock.now());
        if expired {
            *tc = configuration::decode(&prior)?;
            prepared = self.prepare_terminal_tool(
                tc,
                ToolCallOutcome::Failed,
                vec![ContentBlock::Text {
                    text: CUSTOM_TIMEOUT.to_owned(),
                    metadata: None,
                }]
                .into(),
            )?;
        }
        if let Some(spill) = prepared.spill {
            spill.stage(self, &mut *tx, agent, &tc.name).await?;
        }
        let mut next = self.tool_resource(tc)?;
        next.created_at = prior.created_at;
        copy_tool_context(&prior, &mut next);
        let mut result = ToolResult {
            event_id: None,
            agent_id: agent.id,
            tool_call_id: tc.id,
            outcome: tc
                .outcome
                .ok_or_else(|| DomainError::internal("missing terminal outcome"))?,
            content_blocks: prepared.blocks,
            created_at: tc
                .completed_at
                .ok_or_else(|| DomainError::internal("missing completion time"))?,
        };
        if tc.caller == ToolCallCaller::Model {
            let live = self
                .stage_result_taint(&mut *tx, &current, tc.taint)
                .await?;
            let mut event = self.terminal_tool_event(&live, tc, result.content_blocks.clone())?;
            tx.replace(&prior, &next).await?;
            tx.append_sequenced_event(&mut event).await?;
            result.event_id = Some(event.id);
            result.created_at = event.created_at;
            let response = self
                .stage_continuation(&mut *tx, &live, tc.turn_id, Some(tc.id))
                .await?;
            let update = self.tool_call_update(agent, tc, interaction);
            self.commit_tool_changes(tx, &[event], &[update]).await?;
            if let Some(response) = response {
                self.resume(response).await;
            }
        } else {
            next.payload["result_content_blocks"] = configuration::encode(&result.content_blocks)?;
            tx.replace(&prior, &next).await?;
            tx.commit().await?;
        }
        Ok(Some((next, result, expired)))
    }

    async fn fail_custom_timeout(
        &self,
        agent: &AgentRecord,
        tc: &mut ToolCallRecord,
        snapshot: Option<StoredResource>,
    ) -> DomainResult<bool> {
        self.finish_tool(
            agent,
            tc,
            snapshot,
            ToolCallOutcome::Failed,
            vec![ContentBlock::Text {
                text: CUSTOM_TIMEOUT.to_owned(),
                metadata: None,
            }],
            None,
        )
        .await
    }

    fn custom_ready_resource(
        &self,
        tc: &mut ToolCallRecord,
        timeout_seconds: Option<u32>,
    ) -> DomainResult<StoredResource> {
        advance(tc, ToolCallState::Ready)?;
        let mut row = self.tool_resource(tc)?;
        if let Some(seconds) = timeout_seconds {
            row.payload["timeout_seconds"] = seconds.into();
            row.payload["timeout_at"] =
                serde_json::json!(row.updated_at + chrono::Duration::seconds(i64::from(seconds)));
        }
        Ok(row)
    }

    pub(super) async fn make_custom_ready(
        &self,
        agent: &AgentRecord,
        tc: &mut ToolCallRecord,
        timeout_seconds: Option<u32>,
        lock_id: Uuid,
    ) -> DomainResult<bool> {
        if timeout_seconds == Some(0) {
            self.fail_custom_timeout(agent, tc, None).await?;
            return Ok(false);
        }
        let row = self.custom_ready_resource(tc, timeout_seconds)?;
        self.transition_authorized_tool(agent, tc, row, lock_id, None)
            .await
    }

    pub(crate) async fn expire_custom_tool_if_due(
        &self,
        row: StoredResource,
        now: DateTime<Utc>,
    ) -> DomainResult<bool> {
        if row.kind != KIND_TOOL_CALL || row.state.as_deref() != Some("ready") {
            return Ok(false);
        }
        let Some(deadline) = custom_deadline(&row)? else {
            // Omitted timeouts, including older records, wait indefinitely.
            return Ok(false);
        };
        if deadline > now {
            return Ok(false);
        }
        let mut tc: ToolCallRecord = decode(row.clone())?;
        if tc.tool_type != ToolCallType::Custom
            || tc.caller != ToolCallCaller::Model
            || tc.state != ToolCallState::Ready
        {
            return Ok(false);
        }
        let agent = self.get_agent_internal(tc.agent_id).await?;
        self.fail_custom_timeout(&agent, &mut tc, Some(row)).await
    }

    async fn lookup_interaction(
        &self,
        agent: &AgentRecord,
        interaction_id: PublicId,
    ) -> DomainResult<(StoredResource, AgentInteraction)> {
        let row = self
            .deps
            .resources
            .get(KIND_INTERACTION, &interaction_id.encode())
            .await?
            .filter(|r| scoped_control(r, agent))
            .ok_or_else(|| DomainError::not_found("interaction not found"))?;
        let interaction: AgentInteraction = configuration::decode(&row)?;
        if interaction.tool_call_id.kind() != IdKind::ToolCall
            || interaction.turn_id.kind() != IdKind::AgentTurn
        {
            return Err(DomainError::not_found("invalid interaction references"));
        }
        Ok((row, interaction))
    }

    fn replay_resolution(
        interaction: AgentInteraction,
        resolution: &InteractionResolution,
    ) -> DomainResult<AgentInteraction> {
        match interaction.state {
            AgentInteractionState::Resolved
                if interaction.resolution.as_ref() == Some(resolution) =>
            {
                Ok(interaction)
            }
            AgentInteractionState::Resolved => Err(DomainError::new(
                ErrorCode::IdempotencyKeyConflict,
                "interaction already resolved with different answers",
            )),
            AgentInteractionState::Canceled => Err(DomainError::new(
                ErrorCode::IdempotencyKeyConflict,
                "interaction was already canceled",
            )),
            AgentInteractionState::Open => {
                Err(state_conflict("tool no longer awaits a resolution"))
            }
        }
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
        self.resolve_interaction_as(
            ctx,
            org_id,
            project_id,
            agent_id,
            interaction_id,
            resolution,
            None,
        )
        .await
    }

    /// An accepted answer is durable and may already have started a tool, so
    /// it must outlive an HTTP client, webhook sender or MCP caller that gives
    /// up. Connected callers still receive the outcome.
    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_interaction_as(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        interaction_id: PublicId,
        resolution: InteractionResolution,
        external: Option<ExternalActorParams>,
    ) -> DomainResult<AgentInteraction> {
        let (service, ctx) = (self.clone(), ctx.clone());
        let ticket = self.detached.subscribe();
        tokio::spawn(async move {
            let _ticket = ticket;
            service
                .resolve_owned_interaction(
                    &ctx,
                    org_id,
                    project_id,
                    agent_id,
                    interaction_id,
                    resolution,
                    external,
                )
                .await
        })
        .await
        .map_err(|_| DomainError::internal("interaction task stopped unexpectedly"))?
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_owned_interaction(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        interaction_id: PublicId,
        resolution: InteractionResolution,
        external: Option<ExternalActorParams>,
    ) -> DomainResult<AgentInteraction> {
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        if let Some(params) = &external {
            if ctx.principal_kind != PrincipalKind::OrgApiKey {
                return Err(DomainError::validation(
                    "only an organization key may supply an external actor",
                ));
            }
            params.validate()?;
        }
        let (interaction, norm, claimed) = {
            let input_lock = self.get_input_lock(agent_id).await;
            let _guard = input_lock.lock().await;
            let agent = self.get_agent(ctx, org_id, project_id, agent_id).await?;
            if agent.state != AgentState::Active {
                return Err(state_conflict(
                    "cannot resolve interaction on archived agent",
                ));
            }
            let (prior, mut interaction) = self.lookup_interaction(&agent, interaction_id).await?;
            if factory_gate(&prior) {
                return Err(state_conflict(
                    "resolve this gate through the Open Factory run resume endpoint",
                ));
            }
            let norm = interaction.request.normalize_resolution(&resolution)?;
            if interaction.state != AgentInteractionState::Open {
                return Self::replay_resolution(interaction, &norm);
            }

            // Do policy and configuration reads outside the write transaction.
            // Revalidate the exact form and call and the agent's decision inputs
            // under locks before accepting the prepared transition.
            let tool_id = interaction.tool_call_id.encode();
            let original = self.deps.resources.get(KIND_TOOL_CALL, &tool_id).await?;
            let mut level = if external.is_some() {
                TaintLevel::Untrusted
            } else {
                agent.taint_level
            };
            let mut claimed = if let Some(tool) = &original {
                if !scoped_control(tool, &agent)
                    || tool.payload["turn_id"] != interaction.turn_id.encode()
                {
                    return Err(DomainError::not_found(
                        "tool call not found for interaction",
                    ));
                }
                let mut tc: ToolCallRecord = configuration::decode(tool)?;
                let expected = match interaction.interaction_kind {
                    AgentInteractionKind::Question => ToolCallState::Waiting,
                    AgentInteractionKind::Permission => ToolCallState::AwaitingPermission,
                };
                if tc.state != expected {
                    return Self::replay_resolution(
                        self.lookup_interaction(&agent, interaction_id).await?.1,
                        &norm,
                    );
                }
                // Older permissions predate immutable config pinning. Recheck
                // current tool policy as before, but never retarget a pinned call.
                let config_matches = tool
                    .payload
                    .get("issued_config_id")
                    .is_none_or(|id| *id == agent.current_config_id.encode());
                tc.taint = tc.taint.join(level);
                let (mut claim, action) = self
                    .prepare_resolved_tool(&agent, &interaction, &norm, &mut tc, config_matches)
                    .await?;
                copy_tool_context(tool, &mut claim);
                level = level.join(tc.taint);
                Some((tc, claim, action))
            } else {
                // Older standalone forms have no executable call.
                None
            };

            let mut tx = self
                .project_write(ctx, org_id, project_id, Action::AgentOperate)
                .await?;
            let current = tx
                .lock(KIND_AGENT, &agent_id.encode())
                .await?
                .filter(|r| configuration::in_project(r, org_id, project_id))
                .ok_or_else(|| DomainError::not_found("agent not found"))?;
            let locked = tx
                .lock(KIND_INTERACTION, &prior.id)
                .await?
                .filter(|r| scoped_control(r, &agent))
                .ok_or_else(|| DomainError::not_found("interaction not found"))?;
            if locked != prior {
                return Self::replay_resolution(decode(locked)?, &norm);
            }
            let live: AgentRecord = configuration::decode(&current)?;
            if live.state != AgentState::Active
                || live.turn_counter != agent.turn_counter
                || live.current_config_id != agent.current_config_id
                || live.taint_level != agent.taint_level
                || tx.lock(KIND_TOOL_CALL, &tool_id).await? != original
            {
                return Err(state_conflict(
                    "agent or tool changed while resolving the interaction",
                ));
            }
            if let Some(target) = &live.factory_provider_target {
                self.check_locked_factory_provider(&mut *tx, org_id, target)
                    .await?;
            }
            let now = self.deps.clock.now();
            interaction.state = AgentInteractionState::Resolved;
            interaction.resolution = Some(norm.clone());
            interaction.resolved_by_actor_id = Self::stage_attribution(
                &mut *tx,
                now,
                org_id,
                project_id,
                (ctx.principal_kind == PrincipalKind::User).then_some(ctx.principal_id),
                external,
            )
            .await?;
            interaction.resolved_at = Some(now);
            let mut updated = prior.clone();
            updated.state = Some("resolved".to_owned());
            updated.updated_at = now;
            updated.payload["state"] = "resolved".into();
            updated.payload["resolution"] = configuration::encode(&norm)?;
            updated.payload["resolved_at"] = serde_json::json!(now);
            if let Some(actor) = interaction.resolved_by_actor_id {
                updated.payload["resolved_by_actor_id"] = serde_json::json!(actor);
            }
            let live = self.stage_result_taint(&mut *tx, &current, level).await?;
            let claimed = if let Some((tc, mut claim, mut action)) = claimed.take() {
                if let Some(actor) = interaction.resolved_by_actor_id {
                    claim.payload["response_actor_id"] = serde_json::json!(actor);
                }
                let results = match &mut action {
                    ResolvedAction::PublishResult(event, spill) => {
                        if let Some(artifact) = spill.take() {
                            artifact.stage(self, &mut *tx, &live, &tc.name).await?;
                        }
                        std::slice::from_mut(event.as_mut())
                    }
                    _ => &mut [],
                };
                if !tx.stage_resolution(updated, Some(claim), results).await? {
                    return Err(state_conflict("tool no longer awaits a resolution"));
                }
                let response = if tc.caller == ToolCallCaller::Model && tc.state.is_terminal() {
                    self.stage_continuation(&mut *tx, &live, tc.turn_id, Some(tc.id))
                        .await?
                } else {
                    None
                };
                let update = self.tool_call_update(&live, &tc, Some(&interaction));
                self.commit_tool_changes(tx, results, &[update]).await?;
                Some((tc, action, response))
            } else {
                tx.replace(&prior, &updated).await?;
                tx.commit().await?;
                None
            };
            (interaction, norm, claimed)
        };

        let _ = self.audit.record(
            Some(org_id), Some(project_id), Some(ctx.principal_id),
            AuditCategory::Interaction, "interaction.resolved", Some(interaction_id.encode()),
            AuditOutcome::Succeeded, Some("api"),
            serde_json::json!({"kind": interaction.interaction_kind, "approved": is_permission_approved(&norm)}),
        ).await;

        if let Some((mut tc, action, response)) = claimed {
            if let ResolvedAction::Execute(config_id) = action {
                let agent = self.get_agent_internal(agent_id).await?;
                if agent.state != AgentState::Active {
                    return Err(state_conflict(
                        "cannot resume tool execution on archived agent",
                    ));
                }
                self.dispatch_claimed_tool(&agent, &interaction, &mut tc, config_id)
                    .await?;
            }
            if let Some(response) = response {
                self.resume(response).await;
            }
        }
        Ok(interaction)
    }

    /// Compute the actual next state before the atomic form+tool claim.
    /// A denial or question answer never opens an execution window. Custom
    /// approvals become Ready with their deadline already attached.
    async fn prepare_resolved_tool(
        &self,
        agent: &AgentRecord,
        interaction: &AgentInteraction,
        resolution: &InteractionResolution,
        tc: &mut ToolCallRecord,
        config_matches: bool,
    ) -> DomainResult<(StoredResource, ResolvedAction)> {
        let (outcome, text) = if interaction.interaction_kind == AgentInteractionKind::Question {
            (
                ToolCallOutcome::Succeeded,
                serde_json::to_string(resolution)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
            )
        } else if !is_permission_approved(resolution) {
            (
                ToolCallOutcome::Denied,
                resolution
                    .answers
                    .first()
                    .and_then(|a| a.text.clone())
                    .unwrap_or_else(|| "Tool call denied by human operator.".to_owned()),
            )
        } else {
            let cfg = self.get_agent_config(agent.current_config_id).await?;
            let (enabled, permission) = tool_policy(&cfg.compiled, &tc.name);
            let custom = cfg
                .compiled
                .effective_tools
                .get(&tc.name)
                .filter(|tool| tool.tool_type == ConfigToolType::Custom);
            let allowed = config_matches
                && enabled
                && permission != ToolPermissionMode::AlwaysDeny
                && evaluate_tool_execution_guardrails(
                    &self.deps.config.default_guardrails,
                    &tc.name,
                    &tc.input,
                    0,
                    0,
                    agent.taint_level.join(tc.taint),
                )
                .allowed;
            if !allowed || custom.is_some() != (tc.tool_type == ToolCallType::Custom) {
                (
                    ToolCallOutcome::Denied,
                    "tool denied by current configuration".to_owned(),
                )
            } else if let Some(tool) = custom {
                if tool.timeout_seconds != Some(0) {
                    let row = self.custom_ready_resource(tc, tool.timeout_seconds)?;
                    return Ok((row, ResolvedAction::AwaitResult));
                }
                (ToolCallOutcome::Failed, CUSTOM_TIMEOUT.to_owned())
            } else {
                authorize_execution(tc)?;
                return Ok((
                    self.tool_resource(tc)?,
                    ResolvedAction::Execute(agent.current_config_id),
                ));
            }
        };
        let prepared = self.prepare_terminal_tool(
            tc,
            outcome,
            vec![ContentBlock::Text {
                text,
                metadata: None,
            }]
            .into(),
        )?;
        Ok((
            self.tool_resource(tc)?,
            ResolvedAction::PublishResult(
                Box::new(self.terminal_tool_event(agent, tc, prepared.blocks)?),
                prepared.spill,
            ),
        ))
    }

    async fn dispatch_claimed_tool(
        &self,
        agent: &AgentRecord,
        interaction: &AgentInteraction,
        tc: &mut ToolCallRecord,
        config_id: PublicId,
    ) -> DomainResult<()> {
        let cfg = self.get_agent_config(config_id).await?;
        let effective_taint = agent.taint_level.join(tc.taint);
        let live = self
            .deps
            .resources
            .get(KIND_TOOL_CALL, &tc.id.encode())
            .await?;
        if !live.is_some_and(|row| row.state.as_deref() == Some("running")) {
            return Err(state_conflict("tool call was canceled before execution"));
        }
        let start = Instant::now();
        let output = if agent.current_config_id != config_id
            || cfg
                .compiled
                .effective_tools
                .get(&tc.name)
                .is_some_and(|tool| tool.tool_type == ConfigToolType::Custom)
        {
            ToolOutput::denied("tool configuration changed after the request".to_owned())
        } else {
            self.execute_single_tool(agent, &cfg.compiled, tc, effective_taint, true, 0, 0)
                .await
                .unwrap_or_else(|error| self.direct_output(Err(error), effective_taint))
        };
        // Include remote failures, which can carry untrusted text too.
        tc.taint = effective_taint.join(output.taint);
        if matches!(
            capability_for_tool(&tc.name),
            Capability::WebRead | Capability::McpCall | Capability::IntegrationRead
        ) {
            tc.taint = tc.taint.join(TaintLevel::Untrusted);
        }
        let outcome = output.outcome;
        self.deps.metrics.record_tool_call(
            tool_metric_label(&tc.name),
            &format!("{outcome:?}"),
            start.elapsed().as_secs_f64(),
        );
        let blocks = output.into_blocks();
        self.finish_tool(agent, tc, None, outcome, blocks, Some(interaction))
            .await?;
        Ok(())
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
        let (row, _) = self
            .submit_custom_tool_result_with_event(
                ctx,
                org_id,
                project_id,
                agent_id,
                tool_call_id,
                outcome,
                content_blocks,
            )
            .await?;
        decode(row)
    }

    /// Return the exact committed call and result. Reconstructing the latter
    /// from output_text would lose structure, filtering, and event identity.
    #[allow(clippy::too_many_arguments)]
    pub async fn submit_custom_tool_result_with_event(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        tool_call_id: PublicId,
        outcome: ToolCallOutcome,
        content_blocks: Vec<ContentBlock>,
    ) -> DomainResult<(StoredResource, ToolResult)> {
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        let agent = self.get_agent(ctx, org_id, project_id, agent_id).await?;
        if agent.state != AgentState::Active {
            return Err(state_conflict(
                "cannot submit tool result for archived agent",
            ));
        }
        if !matches!(
            outcome,
            ToolCallOutcome::Succeeded | ToolCallOutcome::Failed
        ) {
            return Err(DomainError::validation(
                "custom tool result submission only accepts succeeded or failed outcome",
            ));
        }
        let row = self
            .deps
            .resources
            .get(KIND_TOOL_CALL, &tool_call_id.encode())
            .await?
            .filter(|r| scoped_control(r, &agent))
            .ok_or_else(|| DomainError::not_found("tool call not found"))?;
        let mut tc: ToolCallRecord = configuration::decode(&row)?;
        if tc.tool_type != ToolCallType::Custom {
            return Err(state_conflict(
                "only custom tool calls accept external results",
            ));
        }
        let terminal = || {
            DomainError::new(
                ErrorCode::ToolCallAlreadyCompleted,
                "tool call has already completed",
            )
        };
        if tc.state.is_terminal() {
            return Err(terminal());
        }
        if tc.state != ToolCallState::Ready {
            return Err(state_conflict("custom tool call is not in ready state"));
        }
        let mut bytes = 0usize;
        for block in &content_blocks {
            bytes = bytes.saturating_add(match block {
                ContentBlock::Text { text, .. } => text.len(),
                ContentBlock::StructuredData { value, .. } => value.to_string().len(),
                ContentBlock::Media { .. } | ContentBlock::MediaRef { .. } => {
                    return Err(DomainError::new(
                        ErrorCode::UnsupportedMediaType,
                        "tool result media is not supported",
                    ));
                }
                _ => {
                    return Err(DomainError::validation(
                        "unexpected tool result content block",
                    ));
                }
            });
        }
        if bytes > cobordum_domain::events::MAX_NON_MEDIA_BLOCKS_BYTES {
            return Err(DomainError::new(
                ErrorCode::RequestTooLarge,
                "tool result content exceeds 1 MiB",
            ));
        }
        let (committed, result, expired) = self
            .commit_tool_result(
                &agent,
                &mut tc,
                Some(row),
                (outcome, content_blocks.into()),
                None,
                Some(ctx),
            )
            .await?
            .ok_or_else(terminal)?;
        if expired {
            return Err(terminal());
        }
        Ok((committed, result))
    }

    async fn persist_open_interaction(
        &self,
        agent: &AgentRecord,
        tc: &mut ToolCallRecord,
        interaction: &AgentInteraction,
        lock_id: Uuid,
    ) -> DomainResult<()> {
        let input_lock = self.get_input_lock(agent.id).await;
        let _guard = input_lock.lock().await;
        match interaction.interaction_kind {
            AgentInteractionKind::Question => {
                authorize_execution(tc)?;
                advance(tc, ToolCallState::Waiting)?;
            }
            AgentInteractionKind::Permission => advance(tc, ToolCallState::AwaitingPermission)?,
        }
        if !self
            .transition_authorized_tool(
                agent,
                tc,
                self.tool_resource(tc)?,
                lock_id,
                Some(interaction),
            )
            .await?
        {
            return Err(state_conflict("tool call no longer awaits authorization"));
        }
        Ok(())
    }

    pub(super) async fn open_permission_interaction(
        &self,
        agent: &AgentRecord,
        tc: &mut ToolCallRecord,
        reason: Option<&str>,
        lock_id: Uuid,
    ) -> DomainResult<AgentInteraction> {
        let safe = self.visible_tool_arguments(&tc.input, tc.taint);
        let preview = safe.to_string().chars().take(512).collect::<String>();
        let preview = if safe != tc.input {
            format!("[sensitive arguments hidden] {preview}")
        } else {
            preview
        };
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
        self.persist_open_interaction(agent, tc, &interaction, lock_id)
            .await?;
        Ok(interaction)
    }

    pub(super) async fn open_question_interaction(
        &self,
        agent: &AgentRecord,
        tc: &mut ToolCallRecord,
        form: InteractionForm,
        lock_id: Uuid,
    ) -> DomainResult<AgentInteraction> {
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
        self.persist_open_interaction(agent, tc, &interaction, lock_id)
            .await?;
        Ok(interaction)
    }

    pub(crate) fn interaction_resource(
        &self,
        org_id: PublicId,
        interaction: &AgentInteraction,
    ) -> DomainResult<StoredResource> {
        let now = self.deps.clock.now();
        Ok(StoredResource {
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
    }

    fn tool_resource(&self, tc: &ToolCallRecord) -> DomainResult<StoredResource> {
        let now = self.deps.clock.now();
        Ok(StoredResource {
            id: tc.id.encode(),
            org_id: Some(tc.org_id.encode()),
            project_id: Some(tc.project_id.encode()),
            parent_id: Some(tc.agent_id.encode()),
            kind: KIND_TOOL_CALL.to_owned(),
            name: Some(tc.name.clone()),
            state: Some(tc.state.as_str().to_owned()),
            payload: serde_json::to_value(tc).map_err(|e| DomainError::internal(e.to_string()))?,
            created_at: tc.created_at,
            updated_at: now,
            deleted_at: None,
        })
    }

    pub(super) async fn save_interaction(
        &self,
        org_id: PublicId,
        interaction: &AgentInteraction,
    ) -> DomainResult<()> {
        self.deps
            .resources
            .upsert(self.interaction_resource(org_id, interaction)?)
            .await
    }
}
