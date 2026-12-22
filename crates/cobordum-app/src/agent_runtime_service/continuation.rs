//! A turn can finish publishing its pause before or after a human completes
//! the last tool. Whichever transition happens second, that transaction
//! must also publish the one response input a worker can consume.

use super::*;
use cobordum_ports::storage::ResourceWritePort;

/// The end of a pause: the input that resumes the agent, and the paused turn,
/// whose trace is complete now that its tools have results.
pub(super) struct Continuation {
    input: AgentInputRecord,
    paused_turn: PublicId,
}

impl AgentRuntimeService {
    /// Call this once the transaction that staged the continuation commits.
    pub(super) async fn resume(&self, continuation: Continuation) {
        let Continuation { input, paused_turn } = continuation;
        let (org, project, agent) = (input.org_id, input.project_id, input.agent_id);
        self.dispatch_async(input).await;
        self.export_ended_turn(org, project, agent, paused_turn)
            .await;
    }

    /// An export is optional. It has its own transaction, so that its failure
    /// cannot undo an answer or a cancellation.
    pub(super) async fn export_ended_turn(
        &self,
        org: PublicId,
        project: PublicId,
        agent: PublicId,
        turn: PublicId,
    ) {
        let staged = async {
            let mut tx = self.deps.resources.begin_resource_write().await?;
            let jobs = self
                .stage_trace_exports(&mut *tx, org, project, agent, turn)
                .await?;
            tx.commit().await?;
            DomainResult::Ok(jobs)
        };
        match staged.await {
            Ok(jobs) => {
                for job in jobs {
                    self.try_start_delivery(job);
                }
            }
            Err(_) => tracing::warn!(turn_id = %turn, "could not stage trace export"),
        }
    }

    /// A turn that failed, was canceled or lost its worker has no outcome to
    /// publish, but its model calls and tools belong in the telemetry too.
    pub(super) async fn export_unfinished_turn(&self, agent: &AgentRecord) {
        // An input that was never admitted left no event of this sequence.
        let opening = self
            .reverse_event_search(agent.id, |event| {
                (event.is_opening_event || event.turn_sequence < agent.turn_counter)
                    .then_some((event.turn_sequence, event.turn_id))
            })
            .await;
        match opening {
            Ok(Some((sequence, turn))) if sequence == agent.turn_counter => {
                self.export_ended_turn(agent.org_id, agent.project_id, agent.id, turn)
                    .await;
            }
            Ok(_) => {}
            Err(_) => tracing::warn!(agent_id = %agent.id, "could not find the failed turn"),
        }
    }

    /// A steering submission or promotion can close the final pending
    /// control. Pin the response to that exact cancellation, even if the
    /// agent finished publishing its pause after we read the queue.
    pub(super) async fn stage_canceled_continuation(
        &self,
        tx: &mut dyn ResourceWritePort,
        events: &[AgentEvent],
    ) -> DomainResult<Option<Continuation>> {
        let Some(last) = events.last() else {
            return Ok(None);
        };
        let AgentEventPayload::ToolResult { tool_call_id, .. } = &last.payload else {
            return Err(DomainError::internal("expected a cancellation result"));
        };
        let current = tx
            .lock(KIND_AGENT, &last.agent_id.encode())
            .await?
            .filter(|r| configuration::in_project(r, last.org_id, last.project_id))
            .ok_or_else(|| DomainError::not_found("agent not found"))?;
        let live: AgentRecord = configuration::decode(&current)?;
        if live.turn_counter != last.turn_sequence {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "agent changed turns during cancellation",
            ));
        }
        self.stage_continuation(tx, &live, last.turn_id, Some(*tool_call_id))
            .await
    }

    /// The caller holds the agent lock and has staged the new agent and
    /// tool states. The response is private until those writes also commit.
    pub(super) async fn stage_continuation(
        &self,
        tx: &mut dyn ResourceWritePort,
        agent: &AgentRecord,
        turn_id: PublicId,
        completing_tool: Option<PublicId>,
    ) -> DomainResult<Option<Continuation>> {
        if agent.state != AgentState::Active
            || agent.activity_state != AgentActivityState::WaitingOnInteraction
        {
            return Ok(None);
        }
        let calls = tx
            .continuation_calls(agent.org_id, agent.project_id, agent.id, turn_id)
            .await?;
        let turn = turn_id.encode();
        let model_calls = calls
            .iter()
            .filter(|row| row.payload["caller"] != "program");
        if model_calls
            .clone()
            .any(|row| row.state.as_deref() != Some("completed"))
        {
            return Ok(None);
        }
        let completing_tool = completing_tool.map(|id| id.encode());
        let mut matching = model_calls.filter(|row| {
            row.payload["turn_id"] == turn
                && completing_tool.as_ref().is_none_or(|id| id == &row.id)
        });
        let Some(last) = matching.next() else {
            return Ok(None);
        };
        // Older calls lack the issuing position. New controls can never
        // create a response for a later pause of the same agent.
        if last
            .payload
            .get("issued_turn_sequence")
            .is_some_and(|seq| *seq != agent.turn_counter)
        {
            return Ok(None);
        }
        // A direct completion knows exactly who triggered it. If the pause
        // committed last and different people answered, preserve each form's
        // attribution without guessing an author from wall clock ordering.
        let actor_id = if matching
            .all(|call| call.payload["response_actor_id"] == last.payload["response_actor_id"])
        {
            last.payload["response_actor_id"]
                .as_str()
                .map(|id| PublicId::parse(IdKind::Actor, id))
                .transpose()?
        } else {
            None
        };
        let input = AgentInputRecord {
            id: PublicId::new(IdKind::AgentInput),
            org_id: agent.org_id,
            project_id: agent.project_id,
            agent_id: agent.id,
            input_kind: AgentInputKind::InteractionResponse,
            delivery_mode: AgentInputDeliveryMode::Immediate,
            state: AgentInputState::Received,
            content_blocks: Vec::new(),
            initial_taint: agent.taint_level,
            actor_id,
            idempotency_key: None,
            scheduled_for: None,
            backlog_order: 0,
            created_at: self.deps.clock.now(),
        };
        // The store checks this key under the same agent lock, including
        // already consumed inputs. Public content cannot exhaust this slot.
        let key = cobordum_ports::storage::response_input_key(agent.turn_counter);
        let row = Self::input_resource(&input, Some(key), false)?;
        let saved = tx.stage_input(row, usize::MAX, Vec::new(), &mut []).await?;
        if saved.id != input.id.encode() {
            return Ok(None);
        }
        Ok(Some(Continuation {
            input: configuration::decode(&saved)?,
            paused_turn: turn_id,
        }))
    }
}
