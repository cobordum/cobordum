//! Fold the results of a completed worker continuation into the original
//! partial leaf. This module never executes or approves an agent tool.
use super::*;
use crate::agent_runtime_service::{AgentRecord, KIND_AGENT_TURN, TurnReceipt};
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};

impl OpenFactoryService {
    /// Consume the exact pause originally reported by the factory. A worker
    /// may have needed more than one agent-side interaction to finish.
    pub async fn resume_factory_after_tool(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        run: PublicId,
        control: PublicId,
    ) -> DomainResult<OpenFactoryRunReport> {
        let started = Instant::now();
        if !matches!(control.kind(), IdKind::AgentInteraction | IdKind::ToolCall) {
            return Err(DomainError::validation(
                "after_tool must be an interaction or tool call ID",
            ));
        }
        let prior = self.lookup_run(ctx, org, project, run).await?;
        let mut report = read_report(&prior)?;
        if prior.payload["worker_claims"]
            .as_array()
            .is_some_and(|ids| ids.contains(&json!(control)))
        {
            return Ok(report);
        }
        if report.paused_tool_interaction != Some(control) || prior.payload["worker_wait"].is_null()
        {
            return Err(conflict(
                "the run has no saved continuation for that worker control",
            ));
        }
        let (saved, scope_agents) = self
            .restore_continuation(&prior, org, project, &mut report, None)
            .await?;
        self.claim_and_advance(
            ctx,
            org,
            project,
            ResumePlan {
                prior,
                report,
                saved,
                scope_agents,
                decision: None,
                started,
            },
        )
        .await
    }

    pub(super) async fn worker_receipt(
        &self,
        row: &StoredResource,
        wait: WorkerWait,
        sequence: i64,
    ) -> DomainResult<TurnReceipt> {
        let incomplete = || conflict("worker has no complete response chain for this pause");
        let id = format!("{}:{sequence}", wait.agent_id);
        let result = self
            .deps
            .resources
            .get(KIND_AGENT_TURN, &id)
            .await?
            .filter(|r| {
                r.org_id == row.org_id
                    && r.project_id == row.project_id
                    && r.parent_id.as_ref() == Some(&wait.agent_id.encode())
            })
            .ok_or_else(incomplete)?;
        let receipt: TurnReceipt =
            serde_json::from_value(result.payload).map_err(|_| invalid_checkpoint())?;
        if receipt.agent_id != wait.agent_id
            || receipt.turn_sequence != sequence
            || receipt.starting_config_id != wait.config_id
            || receipt.ending_config_id != wait.config_id
            || receipt.summary.turn_id.kind() != IdKind::AgentTurn
            || receipt.input_id.kind() != IdKind::AgentInput
        {
            return Err(incomplete());
        }
        Ok(receipt)
    }

    pub(super) async fn apply_worker_result(
        &self,
        row: &StoredResource,
        saved: &mut Continuation,
        report: &mut OpenFactoryRunReport,
        wait: WorkerWait,
    ) -> DomainResult<(StoredResource, AgentRecord)> {
        if row.payload["worker_wait"] != json!(wait)
            || !wait.valid()
            || report.paused_tool_interaction != Some(wait.control_id)
        {
            return Err(invalid_checkpoint());
        }
        let stage = report.stages.last_mut().ok_or_else(invalid_checkpoint)?;
        let config = saved
            .provisioned_workers
            .get(&stage.worker)
            .ok_or_else(invalid_checkpoint)?;
        if stage.agent_id != wait.agent_id
            || config.config_id != wait.config_id
            || (stage.execution_mode == "direct_worker") != saved.frames.is_empty()
        {
            return Err(invalid_checkpoint());
        }
        let (worker, agent) = self.agent_runtime.agent_snapshot(wait.agent_id).await?;
        if worker.org_id != row.org_id
            || worker.project_id != row.project_id
            || agent.id != wait.agent_id
            || agent.current_config_id != wait.config_id
            || agent.agent_profile_id != Some(config.profile_id)
            || agent.factory_provider_target.as_deref() != Some(&saved.provider_target)
            || agent.state != AgentState::Active
            || agent.activity_state != AgentActivityState::Idle
        {
            return Err(conflict("the paused worker is still busy or has changed"));
        }
        let incomplete = || conflict("worker has no complete response chain for this pause");
        let range = wait
            .continuation_range(agent.turn_counter)
            .ok_or_else(incomplete)?;
        for sequence in range {
            let receipt = self.worker_receipt(row, wait, sequence).await?;
            let summary = receipt.summary;
            let still_paused =
                summary.paused_on_interaction.is_some() || summary.paused_on_custom_tool.is_some();
            if still_paused != (sequence != agent.turn_counter) {
                return Err(incomplete());
            }
            validate_turn_outcome(&summary, &stage.stage)?;
            stage.output = summary.final_response;
            stage.input_tokens = stage
                .input_tokens
                .saturating_add(summary.total_input_tokens);
            stage.output_tokens = stage
                .output_tokens
                .saturating_add(summary.total_output_tokens);
            stage.invoked_tools.extend(summary.invoked_tools);
            stage.latency_ms = stage.latency_ms.saturating_add(summary.latency_ms);
            report.total_latency_ms = report.total_latency_ms.saturating_add(summary.latency_ms);
        }
        stage.taint_level = stage.taint_level.join(agent.taint_level);
        report.final_output.clone_from(&stage.output);
        for frame in &mut saved.frames {
            if frame.agent_id == agent.id {
                if frame.turn_counter != wait.sequence {
                    return Err(invalid_checkpoint());
                }
                frame.turn_counter = agent.turn_counter;
            }
        }
        if let Some(frame) = saved.frames.first_mut() {
            if frame.stage != stage.stage
                || frame.first_record.checked_add(1) != Some(report.stages.len())
            {
                return Err(invalid_checkpoint());
            }
            frame.taint = frame.taint.join(agent.taint_level);
        }
        Ok((worker, agent))
    }
}

/// The archival transaction already holds all the affected agent locks.
/// Claim and pause first take those same locks. A successfully claimed
/// checkpoint can never be taken over or overwritten by this cleanup.
pub(crate) async fn cancel_worker_pauses(
    tx: &mut dyn ResourceWritePort,
    target: &AgentRecord,
    archived: &BTreeMap<PublicId, AgentRecord>,
    now: chrono::DateTime<chrono::Utc>,
) -> DomainResult<()> {
    for prior in tx
        .list(
            KIND_FACTORY_RUN,
            ResourceFilter {
                org_id: Some(&target.org_id.encode()),
                project_id: Some(&target.project_id.encode()),
                state: Some(FactoryRunPhase::PausedOnToolApproval.as_str()),
                ..Default::default()
            },
        )
        .await?
    {
        if prior.payload["worker_wait"].is_null() {
            continue;
        }
        let wait: WorkerWait = serde_json::from_value(prior.payload["worker_wait"].clone())
            .map_err(|_| invalid_checkpoint())?;
        if !archived.contains_key(&wait.agent_id) {
            continue;
        }
        let revision = prior.payload["revision"]
            .as_u64()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(invalid_checkpoint)?;
        let mut failed = prior.clone();
        failed.state = Some("failed".into());
        failed.updated_at = now.max(prior.updated_at);
        failed.payload = json!({"version":VERSION,"revision":revision,"owner":null,"error_code":ErrorCode::StateTransitionConflict});
        tx.replace(&prior, &failed).await?;
    }
    Ok(())
}
