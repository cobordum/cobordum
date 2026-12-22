//! Stage a checkpoint and its gate in one write transaction. The exact
//! snapshot includes the running owner, scope stack, and monotone revision.
//! Only the claimant committing a successful transition may continue.
mod worker;
use super::transactions::{db_error, on_connection};
use super::{SqlBackend, WriteTx, fmt_ts, parse_dt_strict};
use chrono::{DateTime, Utc};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::factory_checkpoint::{
    FactoryRunPhase, FactoryRunSummary, GateChange, valid_run_transition,
};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_ports::storage::StoredResource;
use serde_json::json;
use uuid::Uuid;

/// Reading the list must not fetch large reports or sealed snapshots.
pub(super) async fn page(
    backend: &SqlBackend,
    org: PublicId,
    project: PublicId,
    status: Option<FactoryRunPhase>,
    before: Option<(DateTime<Utc>, PublicId)>,
    limit: u8,
) -> DomainResult<Vec<FactoryRunSummary>> {
    macro_rules! select {
        ($cursor:literal, $limit:literal) => {
            concat!(
                "SELECT id, name, state, created_at, updated_at FROM resources
                 WHERE kind='open_factory_run' AND deleted_at IS NULL
                   AND org_id=$1 AND project_id=$2
                   AND (CAST($3 AS TEXT) IS NULL OR state=$3)",
                $cursor,
                " ORDER BY created_at DESC,id DESC LIMIT ",
                $limit
            )
        };
    }
    let sql = if before.is_some() {
        select!(" AND (created_at,id) < ($4,$5)", "$6")
    } else {
        select!("", "$4")
    };
    type Metadata = (String, Option<String>, String, String, String);
    macro_rules! read {
        ($pool:expr) => {{
            let mut query = sqlx::query_as::<_, Metadata>(sql)
                .bind(org.encode())
                .bind(project.encode())
                .bind(status.map(FactoryRunPhase::as_str));
            if let Some((at, id)) = before {
                query = query.bind(fmt_ts(at)).bind(id.encode());
            }
            query
                .bind(i64::from(limit))
                .fetch_all($pool)
                .await
                .map_err(db_error)?
        }};
    }
    let rows = match backend {
        SqlBackend::Sqlite(pool) => read!(pool),
        SqlBackend::Postgres(pool) => read!(pool),
    };
    rows.into_iter()
        .map(|(id, factory_name, status, created, updated)| {
            Ok(FactoryRunSummary {
                run_id: PublicId::parse(IdKind::OpenFactoryRun, &id)
                    .map_err(|_| DomainError::internal("invalid saved factory ID"))?,
                factory_name,
                status: status
                    .parse()
                    .map_err(|_| DomainError::internal("invalid saved factory phase"))?,
                created_at: parse_dt_strict(&created, "factory created_at")?,
                updated_at: parse_dt_strict(&updated, "factory updated_at")?,
            })
        })
        .collect()
}

fn invalid() -> DomainError {
    DomainError::validation("invalid factory checkpoint transition")
}

fn phase(row: &StoredResource) -> DomainResult<(&str, u64)> {
    let state = row.state.as_deref().ok_or_else(invalid)?;
    let owner = &row.payload["owner"];
    let valid_owner = if state == "running" {
        owner
            .as_str()
            .and_then(|s| Uuid::parse_str(s).ok())
            .is_some_and(|id| !id.is_nil())
    } else {
        owner.is_null()
    };
    if row.kind != "open_factory_run"
        || row.deleted_at.is_some()
        || row.org_id.is_none()
        || row.project_id.is_none()
        || row.payload["version"] != 1
        || !valid_owner
    {
        return Err(invalid());
    }
    Ok((state, row.payload["revision"].as_u64().ok_or_else(invalid)?))
}

fn validate_gate(run: &StoredResource, gate: &StoredResource, state: &str) -> DomainResult<()> {
    if gate.kind != "agent_interaction"
        || gate.state.as_deref() != Some(state)
        || gate.payload["state"] != state
        || gate.payload["id"] != gate.id
        || gate.parent_id.is_none()
        || gate.payload["agent_id"].as_str() != gate.parent_id.as_deref()
        || gate.payload["project_id"].as_str() != run.project_id.as_deref()
        || gate.org_id != run.org_id
        || gate.project_id != run.project_id
        || gate.deleted_at.is_some()
        || gate
            .payload
            .pointer("/destination/open_factory_run_id")
            .and_then(|id| id.as_str())
            != Some(&run.id)
        || run
            .payload
            .pointer("/report/pending_gate/interaction_id")
            .and_then(|id| id.as_str())
            != Some(&gate.id)
    {
        return Err(invalid());
    }
    PublicId::parse(IdKind::AgentInteraction, &gate.id)?;
    Ok(())
}

pub(super) async fn transition(
    tx: &mut WriteTx,
    expected: Option<StoredResource>,
    updated: StoredResource,
    gate: Option<(Option<StoredResource>, StoredResource)>,
    scope_agents: &[StoredResource],
) -> DomainResult<bool> {
    PublicId::parse(IdKind::OpenFactoryRun, &updated.id)?;
    let pausing = worker::wait(&updated)?;
    let resuming = expected.as_ref().map(worker::wait).transpose()?.flatten();
    if let Some(wait) = pausing.or(resuming)
        && (gate.is_some() || !scope_agents.iter().any(|a| a.id == wait.agent_id.encode()))
    {
        return Err(invalid());
    }
    let change = match &gate {
        None if resuming.is_some() => GateChange::ResumeWorker,
        None => GateChange::Unchanged,
        Some((None, opened)) => {
            validate_gate(&updated, opened, "open")?;
            if !scope_agents
                .iter()
                .any(|a| opened.parent_id.as_ref() == Some(&a.id))
                || !updated.payload["continuation"].is_object()
            {
                return Err(invalid());
            }
            GateChange::Open
        }
        Some((Some(opened), resolved)) => {
            let paused = expected.as_ref().ok_or_else(invalid)?;
            validate_gate(paused, opened, "open")?;
            validate_gate(paused, resolved, "resolved")?;
            if !scope_agents
                .iter()
                .any(|a| opened.parent_id.as_ref() == Some(&a.id))
                || opened.payload["destination"] != resolved.payload["destination"]
                || opened.payload["request"] != resolved.payload["request"]
                || !resolved.payload["resolution"].is_object()
            {
                return Err(invalid());
            }
            GateChange::Resolve
        }
    };
    if expected
        .as_ref()
        .is_some_and(|prior| prior.name != updated.name || prior.created_at != updated.created_at)
        || !valid_run_transition(
            expected.as_ref().map(phase).transpose()?,
            phase(&updated)?,
            change,
        )
    {
        return Err(invalid());
    }
    // Lock in stable order before the interaction to avoid a deadlock with
    // other agent mutations. Scope agents can be shared by nested frames.
    let mut guards = scope_agents.iter().collect::<Vec<_>>();
    guards.sort_unstable_by_key(|agent| &agent.id);
    for agent in guards {
        if agent.kind != "agent"
            || agent.org_id != updated.org_id
            || agent.project_id != updated.project_id
            || agent.state.as_deref() != Some("active")
        {
            return Err(invalid());
        }
        let current = tx.get_for_update(&agent.kind, &agent.id).await?;
        if let Some(wait) = pausing.filter(|w| w.agent_id.encode() == agent.id) {
            // Resolution may have won the race with publication of the
            // pause. Save the original cursor, never the later position.
            // Claim validates the complete response chain under this lock.
            let Some(live) = current else {
                return Ok(false);
            };
            if live.state.as_deref() != Some("active")
                || live.org_id != agent.org_id
                || live.project_id != agent.project_id
                || live.payload["current_config_id"] != wait.config_id.encode()
                || live.payload["turn_counter"]
                    .as_i64()
                    .is_none_or(|n| n < wait.sequence)
            {
                return Ok(false);
            }
            continue;
        }
        if current.as_ref() != Some(agent) {
            return Ok(false);
        }
        // A newly admitted input can leave the agent row unchanged. Admission
        // locks the agent, so check the queue here before consuming the gate.
        // The executing process must still acquire its own lease for each turn.
        let busy: bool = on_connection!(tx, |conn| sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM resources WHERE kind = 'agent_input'
                AND parent_id = $1 AND state = 'received' AND deleted_at IS NULL)
             OR EXISTS(SELECT 1 FROM agent_runtime_locks
                WHERE agent_id = $1 AND lease_expires_at >= $2)"
        )
        .bind(&agent.id)
        .bind(fmt_ts(Utc::now()))
        .fetch_one(conn)
        .await
        .map_err(db_error)?);
        if busy {
            return Ok(false);
        }
    }
    if let Some(wait) = resuming {
        let worker = scope_agents
            .iter()
            .find(|row| row.id == wait.agent_id.encode())
            .ok_or_else(invalid)?;
        if !worker::check_claim(tx, worker, wait).await? {
            return Ok(false);
        }
    }
    if !tx.replace_if_unchanged(expected.as_ref(), &updated).await? {
        return Ok(false);
    }
    if let Some((prior, next)) = gate
        && !tx.replace_if_unchanged(prior.as_ref(), &next).await?
    {
        // The run update is rolled back on transaction drop, including when
        // another service instance closed the interaction just before us.
        return Ok(false);
    }
    Ok(true)
}

/// Archive, run failure, and gate cancellation share the owner's lock and
/// commit. A concurrently successful claim would have closed the gate before
/// the archive obtained the lock. Never overwrite an already claimed run.
pub(super) async fn cancel_archived_gate(
    tx: &mut WriteTx,
    gate: &StoredResource,
    now: DateTime<Utc>,
) -> DomainResult<()> {
    let owner = gate.parent_id.as_deref().ok_or_else(invalid)?;
    let agent = tx
        .get_for_update("agent", owner)
        .await?
        .ok_or_else(invalid)?;
    if agent.state.as_deref() != Some("archived")
        || agent.org_id != gate.org_id
        || agent.project_id != gate.project_id
    {
        return Err(invalid());
    }
    let id = gate
        .payload
        .pointer("/destination/open_factory_run_id")
        .and_then(|v| v.as_str())
        .ok_or_else(invalid)?;
    PublicId::parse(IdKind::OpenFactoryRun, id)?;
    let prior = tx
        .get_for_update("open_factory_run", id)
        .await?
        .ok_or_else(invalid)?;
    validate_gate(&prior, gate, "open")?;
    let previous = phase(&prior)?;
    let revision = previous.1.checked_add(1).ok_or_else(invalid)?;
    if !valid_run_transition(Some(previous), ("failed", revision), GateChange::Cancel) {
        return Err(invalid());
    }
    let mut failed = prior.clone();
    failed.state = Some("failed".into());
    failed.updated_at = prior.updated_at.max(now);
    failed.payload = json!({"version":1,"revision":revision,"owner":null,"error_code":ErrorCode::StateTransitionConflict});
    let mut closed = gate.clone();
    closed.state = Some("canceled".into());
    closed.updated_at = gate.updated_at.max(now);
    closed.payload["state"] = json!("canceled");
    if !tx.replace_if_unchanged(Some(&prior), &failed).await?
        || !tx.replace_if_unchanged(Some(gate), &closed).await?
    {
        return Err(DomainError::conflict("factory gate changed during archive"));
    }
    Ok(())
}
