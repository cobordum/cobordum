//! All backlog edits acquire the same agent lock as admission and claim.
//! Re-rank one bounded delivery group so adjacent ranks never collide.
use super::transactions::{WriteTx, db_error, on_connection};
use super::{SqlBackend, row_to_resource};
use chrono::{DateTime, Utc};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::public_id::PublicId;
use cobordum_ports::storage::{
    BacklogEdit, PendingInputs, ResourceWritePort, StoredResource, response_input_key,
};

fn conflict(message: &str) -> DomainError {
    DomainError::new(ErrorCode::StateTransitionConflict, message)
}

fn rank(rec: &StoredResource) -> i64 {
    rec.payload["backlog_order"].as_i64().unwrap_or_default()
}

fn is_peer_message(input: &StoredResource) -> bool {
    input.payload["input_kind"] == "content"
        && input.payload["actor_id"].is_null()
        && input.payload["content_blocks"][0]["metadata"]["from_agent_id"].is_string()
}

/// Keep only a scoped lookup digest when retiring a named input. The kind
/// distinguishes an internal response from a user choosing the same key.
pub(super) fn retired_input_key(input: &StoredResource, key: &str) -> DomainResult<String> {
    scoped_key(
        input.org_id.as_deref(),
        input.project_id.as_deref(),
        input.parent_id.as_deref(),
        &input.payload["input_kind"],
        key,
    )
}

fn scoped_key(
    org: Option<&str>,
    project: Option<&str>,
    parent: Option<&str>,
    kind: &serde_json::Value,
    key: &str,
) -> DomainResult<String> {
    use sha2::{Digest, Sha256};
    let identity = serde_json::to_vec(&(org, project, parent, kind, key))
        .map_err(|e| DomainError::internal(e.to_string()))?;
    Ok(hex::encode(Sha256::digest(identity)))
}

// Use the same absence check at selection and claim, including the
// retirement receipt. A content key with the same spelling does not count.
macro_rules! never_issued {
    ($kind:expr) => {
        concat!(
            "NOT EXISTS (SELECT 1 FROM resources WHERE org_id=$1 AND project_id=$2
             AND parent_id=$3 AND deleted_at IS NULL AND
             ((kind='agent_input' AND name=$4 AND ",
            $kind,
            "='interaction_response')
              OR (kind='agent_input_receipt' AND name=$5)))"
        )
    };
}

pub(super) async fn pending_inputs(
    backend: &SqlBackend,
    org: PublicId,
    project: PublicId,
    agent: PublicId,
    selection: PendingInputs,
) -> DomainResult<Vec<StoredResource>> {
    let (org, project, agent) = (org.encode(), project.encode(), agent.encode());
    let (key, retired) = if let PendingInputs::Response(seq) = selection {
        let key = response_input_key(seq);
        let retired = scoped_key(
            Some(&org),
            Some(&project),
            Some(&agent),
            &serde_json::json!("interaction_response"),
            &key,
        )?;
        (Some(key), Some(retired))
    } else {
        (None, None)
    };
    macro_rules! read {
        ($pool:expr, $kind:expr) => {
            sqlx::query(concat!(
                "SELECT * FROM resources WHERE kind='agent_input'
                 AND state IN ('received','scheduled') AND deleted_at IS NULL
                 AND org_id=$1 AND project_id=$2 AND parent_id=$3
                 AND (CAST($4 AS TEXT) IS NULL OR (",
                $kind,
                "='interaction_response'
                    AND (name=$4 OR (name IS NULL AND ",
                never_issued!($kind),
                "))))
                 AND (state='received' OR $6) ORDER BY created_at,id"
            ))
            .bind(org)
            .bind(project)
            .bind(agent)
            .bind(key)
            .bind(retired)
            .bind(selection == PendingInputs::ReceivedAndScheduled)
            .fetch_all($pool)
            .await
            .map_err(db_error)?
            .iter()
            .map(row_to_resource)
            .collect()
        };
    }
    match backend {
        SqlBackend::Sqlite(pool) => read!(pool, "json_extract(payload,'$.input_kind')"),
        SqlBackend::Postgres(pool) => read!(pool, pg_json!("->>'input_kind'")),
    }
}

impl WriteTx {
    pub(super) async fn retire_input(
        &mut self,
        row: &StoredResource,
        now: DateTime<Utc>,
    ) -> DomainResult<bool> {
        if row.kind != "agent_input"
            || !matches!(
                row.state.as_deref(),
                Some("resolved" | "consumed" | "canceled")
            )
        {
            return Err(DomainError::validation(
                "only terminal inputs may be retired",
            ));
        }
        if let Some(agent) = &row.parent_id {
            self.get_for_update("agent", agent).await?;
        }
        if self.get_for_update("agent_input", &row.id).await?.as_ref() != Some(row) {
            return Ok(false);
        }
        let peer = row.state.as_deref() != Some("canceled") && is_peer_message(row);
        let digest = row
            .name
            .as_deref()
            .map(|key| retired_input_key(row, key))
            .transpose()?;
        if digest.is_some() || peer {
            let receipt = StoredResource {
                kind: "agent_input_receipt".into(),
                state: Some(if peer { "peer" } else { "retired" }.into()),
                name: digest,
                payload: serde_json::json!({}),
                updated_at: now,
                ..row.clone()
            };
            self.insert(&receipt).await?;
        }
        let affected = on_connection!(self, |conn| sqlx::query(
            "DELETE FROM resources WHERE kind='agent_input' AND id=$1"
        )
        .bind(&row.id)
        .execute(conn)
        .await
        .map_err(db_error)?
        .rows_affected());
        Ok(affected == 1)
    }

    /// Called only after locking the target in enqueue(). Both spawn_agent
    /// and send_agent_message put their sender on the first text block.
    /// Human prompts, canceled rows and deleted rows are not deliveries.
    pub(super) async fn check_peer_message_quota(
        &mut self,
        agent: &StoredResource,
        input: &StoredResource,
    ) -> DomainResult<()> {
        use cobordum_domain::swarm::MAX_SWARM_MESSAGES_PER_AGENT;
        if !is_peer_message(input) {
            return Ok(());
        }
        let ceiling = u64::from(MAX_SWARM_MESSAGES_PER_AGENT);
        let limit = agent.payload["swarm_max_messages_per_agent"]
            .as_u64()
            .unwrap_or(ceiling)
            .min(ceiling);
        // Test for an Nth row instead of materializing a recipient's
        // conversation history. A resolved message still consumes a slot.
        let sql = match self {
            Self::Sqlite(_) =>
                "SELECT EXISTS(SELECT 1 FROM resources
                 WHERE parent_id=$1 AND org_id=$2 AND project_id=$3 AND deleted_at IS NULL
                 AND ((kind='agent_input_receipt' AND state='peer') OR
                 (kind='agent_input' AND state <> 'canceled' AND json_extract(payload,'$.input_kind')='content'
                 AND json_extract(payload,'$.actor_id') IS NULL
                 AND json_type(payload,'$.content_blocks[0].metadata.from_agent_id')='text'))
                 LIMIT 1 OFFSET $4)",
            Self::Postgres(_) => concat!(
                "SELECT EXISTS(SELECT 1 FROM resources
                 WHERE parent_id=$1 AND org_id=$2 AND project_id=$3 AND deleted_at IS NULL
                 AND ((kind='agent_input_receipt' AND state='peer') OR
                 (kind='agent_input' AND state <> 'canceled' AND ", pg_json!("->>'input_kind'"), "='content'
                 AND ", pg_json!("->>'actor_id'"), " IS NULL
                 AND json_typeof(", pg_json!("#>'{content_blocks,0,metadata,from_agent_id}'"), ")='string'))
                 LIMIT 1 OFFSET $4)"),
        };
        let full: bool = limit == 0
            || super::transactions::on_connection!(self, |conn| {
                sqlx::query_scalar(sql)
                    .bind(&agent.id)
                    .bind(&agent.org_id)
                    .bind(&agent.project_id)
                    .bind(limit as i64 - 1)
                    .fetch_one(conn)
                    .await
                    .map_err(db_error)?
            });
        if full {
            return Err(DomainError::new(
                ErrorCode::AgentBacklogFull,
                format!("target agent message limit reached (max {limit})"),
            ));
        }
        Ok(())
    }

    /// Selection can predate a cancellation and another pause. Recheck
    /// the response key under the same lock as the transition to Running.
    pub(super) async fn matches_pause(
        &mut self,
        agent: &StoredResource,
        input: &StoredResource,
    ) -> DomainResult<bool> {
        if input.payload["input_kind"] != "interaction_response" {
            return Ok(true);
        }
        let Some(sequence) = agent.payload["turn_counter"].as_i64() else {
            return Ok(false);
        };
        if agent.payload["activity_state"] != "waiting_on_interaction" {
            return Ok(false);
        }
        let key = response_input_key(sequence);
        if let Some(name) = &input.name {
            return Ok(name == &key);
        }
        // Legacy unnamed responses are eligible only in the absence of
        // a per-turn response, even if the latter has already been consumed.
        let sql = match self {
            Self::Sqlite(_) => concat!(
                "SELECT ",
                never_issued!("json_extract(payload,'$.input_kind')")
            ),
            Self::Postgres(_) => concat!("SELECT ", never_issued!(pg_json!("->>'input_kind'"))),
        };
        let retired = retired_input_key(input, &key)?;
        on_connection!(self, |conn| sqlx::query_scalar(sql)
            .bind(&agent.org_id)
            .bind(&agent.project_id)
            .bind(&agent.id)
            .bind(key)
            .bind(retired)
            .fetch_one(conn)
            .await
            .map_err(db_error))
    }

    pub(super) async fn apply_cancellations(
        &mut self,
        input: &StoredResource,
        cancellations: Vec<(StoredResource, StoredResource)>,
    ) -> DomainResult<()> {
        for (prior, row) in cancellations {
            if !matches!(row.kind.as_str(), "agent_interaction" | "tool_call")
                || row.org_id != input.org_id
                || row.project_id != input.project_id
                || row.parent_id != input.parent_id
            {
                return Err(DomainError::validation(
                    "cancellation does not belong to this agent",
                ));
            }
            if !self.replace_if_unchanged(Some(&prior), &row).await? {
                return Err(conflict(
                    "an interaction or tool changed while updating the backlog",
                ));
            }
        }
        Ok(())
    }

    /// A worker may have selected an input before another worker edited
    /// the queue. Re-check the head while still holding the admission lock.
    pub(super) async fn has_earlier_input(&mut self, input: &StoredResource) -> DomainResult<bool> {
        if input.payload["input_kind"] != "content" {
            return Ok(false);
        }
        let priority = i32::from(input.payload["delivery_mode"] != "steering");
        let timestamp = super::fmt_ts(input.created_at);
        macro_rules! earlier {
            ($tx:expr, $sql:expr) => {
                sqlx::query_scalar($sql)
                    .bind(&input.parent_id)
                    .bind(&input.org_id)
                    .bind(&input.project_id)
                    .bind(priority)
                    .bind(rank(input))
                    .bind(&timestamp)
                    .bind(&input.id)
                    .fetch_one(&mut **$tx)
                    .await
                    .map_err(db_error)
            };
        }
        match self {
            Self::Sqlite(tx) => earlier!(tx,
                "SELECT EXISTS(SELECT 1 FROM resources WHERE kind = 'agent_input' AND state = 'received'
                 AND parent_id = $1 AND org_id = $2 AND project_id = $3 AND deleted_at IS NULL
                 AND json_extract(payload, '$.input_kind') = 'content'
                 AND (CASE WHEN json_extract(payload, '$.delivery_mode') = 'steering' THEN 0 ELSE 1 END,
                      COALESCE(CAST(json_extract(payload, '$.backlog_order') AS INTEGER), 0), created_at, id)
                     < ($4, $5, $6, $7))"),
            Self::Postgres(tx) => earlier!(tx, concat!(
                "SELECT EXISTS(SELECT 1 FROM resources WHERE kind = 'agent_input' AND state = 'received'
                 AND parent_id = $1 AND org_id = $2 AND project_id = $3 AND deleted_at IS NULL
                 AND ", pg_json!("->>'input_kind'"), " = 'content'
                 AND (CASE WHEN ", pg_json!("->>'delivery_mode'"), " = 'steering' THEN 0 ELSE 1 END,
                      COALESCE((", pg_json!("->>'backlog_order'"), ")::bigint, 0), created_at, id COLLATE \"C\")
                     < ($4, $5, $6, $7))")),
        }
    }

    async fn waiting_group(
        &mut self,
        input: &StoredResource,
        mode: &str,
    ) -> DomainResult<Vec<StoredResource>> {
        macro_rules! select {
            () => {
                "SELECT * FROM resources WHERE kind = 'agent_input' AND state = 'received'
                 AND parent_id = $1 AND org_id = $2 AND project_id = $3
                 AND id <> $4 AND deleted_at IS NULL ORDER BY id"
            };
        }
        macro_rules! load {
            ($tx:expr, $sql:expr) => {
                sqlx::query($sql)
                    .bind(&input.parent_id)
                    .bind(&input.org_id)
                    .bind(&input.project_id)
                    .bind(&input.id)
                    .fetch_all(&mut **$tx)
                    .await
                    .map_err(db_error)?
                    .iter()
                    .map(row_to_resource)
                    .collect::<DomainResult<Vec<_>>>()?
            };
        }
        let mut rows = match self {
            Self::Sqlite(tx) => load!(tx, select!()),
            Self::Postgres(tx) => load!(tx, concat!(select!(), " FOR UPDATE")),
        };
        rows.retain(|row| {
            row.payload["input_kind"] == "content" && row.payload["delivery_mode"] == mode
        });
        rows.sort_by(|a, b| (rank(a), a.created_at, &a.id).cmp(&(rank(b), b.created_at, &b.id)));
        Ok(rows)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn edit_waiting_input(
        &mut self,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        input_id: PublicId,
        edit: BacklogEdit,
        cancellations: Vec<(StoredResource, StoredResource)>,
        now: DateTime<Utc>,
    ) -> DomainResult<StoredResource> {
        let owner = agent_id.encode();
        let org = org_id.encode();
        let project = project_id.encode();
        let agent = self
            .get_for_update("agent", &owner)
            .await?
            .filter(|a| a.org_id.as_ref() == Some(&org) && a.project_id.as_ref() == Some(&project))
            .ok_or_else(|| DomainError::not_found("agent not found"))?;
        if agent.state.as_deref() != Some("active") {
            return Err(conflict("input agent is not active"));
        }
        let mut input = self
            .get_for_update("agent_input", &input_id.encode())
            .await?
            .filter(|row| {
                row.parent_id.as_ref() == Some(&owner)
                    && row.org_id == agent.org_id
                    && row.project_id == agent.project_id
            })
            .ok_or_else(|| DomainError::not_found("agent input not found"))?;
        if input.state.as_deref() != Some("received") || input.payload["input_kind"] != "content" {
            return Err(conflict("only received content inputs can be edited"));
        }
        let mode = input.payload["delivery_mode"].as_str().unwrap_or_default();
        let new_mode = match (edit, mode) {
            (BacklogEdit::Promote, "queued") => "steering",
            (BacklogEdit::Demote, "steering") => "queued",
            (BacklogEdit::Promote | BacklogEdit::Demote, _) => {
                return Err(conflict("input is not in the expected delivery group"));
            }
            (_, "queued") => "queued",
            (_, "steering") => "steering",
            _ => return Err(conflict("unsupported input delivery group")),
        };
        if !cancellations.is_empty() && edit != BacklogEdit::Promote {
            return Err(DomainError::validation(
                "only promotion can cancel interactions",
            ));
        }
        if new_mode != mode {
            let original = input.payload["delivery_mode"].clone();
            if input.payload.get("original_delivery_mode").is_none() {
                input.payload["original_delivery_mode"] = original;
            }
            input.payload["delivery_mode"] = new_mode.into();
        }
        let mut queue = self.waiting_group(&input, new_mode).await?;
        let index = match edit {
            BacklogEdit::Front => 0,
            BacklogEdit::Back | BacklogEdit::Promote | BacklogEdit::Demote => queue.len(),
            BacklogEdit::Rank(order) => queue.partition_point(|r| rank(r) < order),
            BacklogEdit::Before(anchor) | BacklogEdit::After(anchor) => {
                if anchor == input_id {
                    return Err(DomainError::validation("input cannot anchor itself"));
                }
                let id = anchor.encode();
                let anchor_index = queue.iter().position(|row| row.id == id).ok_or_else(|| {
                    DomainError::not_found("anchor is not waiting in this delivery group")
                })?;
                anchor_index + usize::from(matches!(edit, BacklogEdit::After(_)))
            }
        };
        queue.insert(index, input);
        for (i, row) in queue.iter_mut().enumerate() {
            let order = i as i64 + 1;
            if i != index && rank(row) == order {
                continue;
            }
            row.updated_at = now;
            row.payload["backlog_order"] = order.into();
            if !self.update_if_state(row, "received").await? {
                return Err(conflict("input left the backlog during the edit"));
            }
        }
        let input = queue.swap_remove(index);
        self.apply_cancellations(&input, cancellations).await?;
        Ok(input)
    }
}
