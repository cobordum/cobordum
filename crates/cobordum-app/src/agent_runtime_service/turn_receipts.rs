//! Only a continuation created by the runtime after resolving controls can
//! certify completion of an earlier pause. Ordinary messages, cancellations
//! and provider failures never produce these receipts.
use super::*;

#[derive(Serialize, Deserialize)]
pub(crate) struct TurnReceipt {
    pub agent_id: PublicId,
    pub turn_sequence: i64,
    pub starting_config_id: PublicId,
    pub ending_config_id: PublicId,
    pub input_id: PublicId,
    pub summary: TurnRunSummary,
}

impl AgentRuntimeService {
    pub(super) async fn save_turn_outcome(
        &self,
        agent: &mut AgentRecord,
        input: &AgentInputRecord,
        starting_config_id: PublicId,
        summary: &TurnRunSummary,
        lock_id: Uuid,
    ) -> DomainResult<()> {
        let paused =
            summary.paused_on_interaction.is_some() || summary.paused_on_custom_tool.is_some();
        let activity = if paused {
            AgentActivityState::WaitingOnInteraction
        } else {
            AgentActivityState::Idle
        };
        let now = self.deps.clock.now();
        let conflict = || {
            DomainError::new(
                ErrorCode::StateTransitionConflict,
                "turn was no longer active at publication",
            )
        };
        // The export of a paused turn waits for the results of its tools.
        let mut with_export = !paused;
        let (mut tx, prior, mut current, exports) = loop {
            let mut tx = self.deps.resources.begin_resource_write().await?;
            let prior = tx
                .lock(KIND_AGENT, &agent.id.encode())
                .await?
                .ok_or_else(conflict)?;
            let current: AgentRecord = serde_json::from_value(prior.payload.clone())
                .map_err(|e| DomainError::internal(e.to_string()))?;
            if current.id != agent.id
                || current.org_id != agent.org_id
                || current.project_id != agent.project_id
                || current.state != AgentState::Active
                || current.activity_state != AgentActivityState::Running
                || current.turn_counter != agent.turn_counter
            {
                return Err(conflict());
            }
            let exports = if with_export {
                match self
                    .stage_trace_exports(
                        &mut *tx,
                        current.org_id,
                        current.project_id,
                        current.id,
                        summary.turn_id,
                    )
                    .await
                {
                    Ok(jobs) => jobs,
                    Err(_) => {
                        // Only the optional export failed before commit. Discard
                        // the whole write and recheck ownership once in a new
                        // transaction. Never retry a commit or model request.
                        tracing::warn!(turn_id=%summary.turn_id, "could not stage trace export");
                        with_export = false;
                        continue;
                    }
                }
            } else {
                Vec::new()
            };
            break (tx, prior, current, exports);
        };
        current.activity_state = activity;
        current.taint_level = current.taint_level.join(agent.taint_level);
        current.updated_at = current.updated_at.max(now);
        if input.input_kind == AgentInputKind::InteractionResponse {
            let receipt = TurnReceipt {
                agent_id: agent.id,
                turn_sequence: agent.turn_counter,
                starting_config_id,
                ending_config_id: agent.current_config_id,
                input_id: input.id,
                summary: summary.clone(),
            };
            // One immutable record per continuation. Publishing the idle state
            // separately would let another client read a result that is absent
            // or belongs to a later ordinary turn.
            let row = StoredResource {
                kind: KIND_AGENT_TURN.into(),
                id: format!("{}:{}", agent.id, agent.turn_counter),
                org_id: prior.org_id.clone(),
                project_id: prior.project_id.clone(),
                parent_id: Some(prior.id.clone()),
                name: Some(summary.turn_id.encode()),
                state: Some(if paused { "paused" } else { "finished" }.to_owned()),
                payload: serde_json::to_value(receipt)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            };
            tx.insert(&row).await?;
        }
        let mut next = Self::agent_resource(&current)?;
        next.created_at = prior.created_at;
        tx.replace(&prior, &next).await?;
        // The last tool can finish after the pending check but before
        // WaitingOnInteraction becomes visible. Recheck under the lock.
        let response = if paused {
            self.stage_continuation(&mut *tx, &current, summary.turn_id, None)
                .await?
        } else {
            None
        };
        // Recheck the exact generation in the committing transaction, even
        // after dropping an earlier attempt with an optional trace export.
        if tx.lock_runtime_lease(agent.id, lock_id).await? != RuntimeLeaseStatus::Active {
            return Err(conflict());
        }
        tx.commit().await?;
        *agent = current;
        for job in exports {
            self.try_start_delivery(job);
        }
        if let Some(response) = response {
            self.resume(response).await;
        }
        Ok(())
    }
}
