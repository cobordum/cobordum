//! A tool pause does not own the tool. A separate agent API transaction
//! resolves it. The factory can only consume a contiguous chain of published
//! interaction-response turns ending in the current idle worker.
use super::*;
use cobordum_domain::events::AgentEvent;
use cobordum_domain::execution::MAX_TURN_STEPS;
use cobordum_domain::factory_checkpoint::WorkerWait;

pub(super) fn wait(row: &StoredResource) -> DomainResult<Option<WorkerWait>> {
    if row.state.as_deref() != Some("paused_on_tool_approval") {
        return Ok(None);
    }
    let pending: WorkerWait =
        serde_json::from_value(row.payload["worker_wait"].clone()).map_err(|_| invalid())?;
    let report = &row.payload["report"];
    let last = report["stages"]
        .as_array()
        .and_then(|stages| stages.last())
        .ok_or_else(invalid)?;
    if !pending.valid()
        || !row.payload["continuation"].is_object()
        || report["run_id"] != row.id
        || report["status"] != "paused_on_tool_approval"
        || report["paused_tool_interaction"] != pending.control_id.encode()
        || !report["pending_gate"].is_null()
        || last["agent_id"] != pending.agent_id.encode()
    {
        return Err(invalid());
    }
    Ok(Some(pending))
}

fn belongs_to(row: &StoredResource, agent: &StoredResource) -> bool {
    row.org_id == agent.org_id
        && row.project_id == agent.project_id
        && row.parent_id.as_ref() == Some(&agent.id)
        && row.deleted_at.is_none()
        && row.payload["agent_id"] == agent.id
}

/// Read from the opening of the paused turn, including sibling tool
/// cancellations and non-opening input events. Neither steering nor a
/// cancellation needs to change the agent's turn counter. One extra row
/// suffices to reject any overlong history.
async fn turn_history(tx: &mut WriteTx, pending: WorkerWait) -> DomainResult<Vec<AgentEvent>> {
    macro_rules! history {
        ($outcome:expr) => {
            concat!(
                "SELECT payload FROM agent_events WHERE agent_id = $1 AND sequence >=
                    (SELECT MIN(sequence) FROM agent_events WHERE agent_id = $1 AND turn_id = $2)
                    AND (event_kind = 'agent_input' OR (event_kind = 'tool_result' AND ",
                $outcome,
                " = 'canceled')) ORDER BY sequence LIMIT $3"
            )
        };
    }
    let query = match tx {
        WriteTx::Sqlite(_) => history!("json_extract(payload, '$.outcome')"),
        WriteTx::Postgres(_) => history!(pg_json!("->>'outcome'")),
    };
    let rows: Vec<String> = on_connection!(tx, |conn| sqlx::query_scalar(query)
        .bind(pending.agent_id.encode())
        .bind(pending.turn_id.encode())
        .bind(MAX_TURN_STEPS as i64 + 1)
        .fetch_all(conn)
        .await
        .map_err(db_error)?);
    rows.iter()
        .map(|payload| serde_json::from_str(payload).map_err(|_| invalid()))
        .collect()
}

fn id(value: &serde_json::Value, kind: IdKind) -> Option<PublicId> {
    PublicId::parse(kind, value.as_str()?).ok()
}

/// A resolved permission can still have an outstanding custom tool. Check
/// its terminal result as well as the form, including on subsequent pauses.
async fn completed_control(
    tx: &mut WriteTx,
    agent: &StoredResource,
    turn: PublicId,
    control: PublicId,
) -> DomainResult<bool> {
    let tool = match control.kind() {
        IdKind::AgentInteraction => {
            let Some(form) = tx
                .get_for_update("agent_interaction", &control.encode())
                .await?
            else {
                return Ok(false);
            };
            if !belongs_to(&form, agent)
                || form.state.as_deref() != Some("resolved")
                || form.payload["state"] != "resolved"
                || form.payload["turn_id"] != turn.encode()
                || form.payload["id"] != control.encode()
                || !form.payload["resolution"].is_object()
            {
                return Ok(false);
            }
            let Some(tool) = id(&form.payload["tool_call_id"], IdKind::ToolCall) else {
                return Ok(false);
            };
            tool
        }
        IdKind::ToolCall => control,
        _ => return Ok(false),
    };
    let Some(row) = tx.get_for_update("tool_call", &tool.encode()).await? else {
        return Ok(false);
    };
    Ok(belongs_to(&row, agent)
        && row.state.as_deref() == Some("completed")
        && row.payload["state"] == "completed"
        && row.payload["id"] == tool.encode()
        && row.payload["turn_id"] == turn.encode()
        && matches!(
            row.payload["outcome"].as_str(),
            Some("succeeded" | "denied" | "failed")
        ))
}

pub(super) async fn check_claim(
    tx: &mut WriteTx,
    agent: &StoredResource,
    pending: WorkerWait,
) -> DomainResult<bool> {
    if agent.payload["current_config_id"] != pending.config_id.encode()
        || agent.payload["activity_state"] != "idle"
        || !completed_control(tx, agent, pending.turn_id, pending.control_id).await?
    {
        return Ok(false);
    }
    let last = agent.payload["turn_counter"].as_i64().ok_or_else(invalid)?;
    let Some(range) = pending.continuation_range(last) else {
        return Ok(false);
    };
    let history = turn_history(tx, pending).await?;
    let Some((initial, responses)) = history.split_first() else {
        return Ok(false);
    };
    if !pending.matches_opening(pending.sequence, pending.turn_id, None, initial)
        || responses.len() != range.clone().count()
    {
        return Ok(false);
    }
    for (n, event) in range.zip(responses) {
        let key = format!("{}:{n}", agent.id);
        let Some(receipt) = tx.get_for_update("agent_turn", &key).await? else {
            return Ok(false);
        };
        let summary = &receipt.payload["summary"];
        let Some(turn) = id(&summary["turn_id"], IdKind::AgentTurn) else {
            return Ok(false);
        };
        let Some(input) = id(&receipt.payload["input_id"], IdKind::AgentInput) else {
            return Ok(false);
        };
        let paused = !summary["paused_on_interaction"].is_null()
            || !summary["paused_on_custom_tool"].is_null();
        let phase = if n == last { "finished" } else { "paused" };
        if !belongs_to(&receipt, agent)
            || receipt.name.as_deref() != Some(&turn.encode())
            || !pending.matches_opening(n, turn, Some(input), event)
            || receipt.payload["turn_sequence"] != n
            || receipt.payload["starting_config_id"] != pending.config_id.encode()
            || receipt.payload["ending_config_id"] != pending.config_id.encode()
            || receipt.state.as_deref() != Some(phase)
            || paused != (n != last)
            || (n == last && summary["stop_reason"] != "end_turn")
        {
            return Ok(false);
        }
        for (field, kind) in [
            ("paused_on_interaction", IdKind::AgentInteraction),
            ("paused_on_custom_tool", IdKind::ToolCall),
        ] {
            if !summary[field].is_null() {
                let Some(control) = id(&summary[field], kind) else {
                    return Ok(false);
                };
                if !completed_control(tx, agent, turn, control).await? {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}
