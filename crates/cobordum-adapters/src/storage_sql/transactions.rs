//! Conditional writes shared by SQLite and PostgreSQL. SQLite takes the
//! writer lock before inspecting data. PostgreSQL locks the relevant row
//! (or the root stream key when no row exists yet). SQLx rolls back on drop.

use super::{SqlBackend, fmt_ts, row_to_resource};
use chrono::{DateTime, Utc};
use cobordum_domain::audit::{AuditEntry, AuditRecordInput};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::events::{AgentEvent, MAX_AGENT_SEQUENCE, next_agent_sequence};
use cobordum_ports::storage::StoredResource;
use sqlx::{Postgres, Sqlite, Transaction};

pub(super) enum WriteTx {
    Sqlite(Transaction<'static, Sqlite>),
    Postgres(Transaction<'static, Postgres>),
}

pub(super) fn db_error(e: sqlx::Error) -> DomainError {
    // PostgreSQL cannot store NUL in a text column and SQLite can. Report it
    // as the caller's input wherever a value was not already rejected.
    if let sqlx::Error::Database(db) = &e
        && db.code().as_deref() == Some("22021")
    {
        return DomainError::validation("text contains characters the database cannot store");
    }
    DomainError::internal(e.to_string())
}

// Both drivers support $1-style binding. Keep common statements identical
// while type-checking each against its concrete SQLx connection.
macro_rules! on_connection {
    ($tx:expr, |$conn:ident| $query:expr) => {
        match $tx {
            WriteTx::Sqlite(tx) => {
                let $conn = &mut **tx;
                $query
            }
            WriteTx::Postgres(tx) => {
                let $conn = &mut **tx;
                $query
            }
        }
    };
}

pub(super) use on_connection;

fn same_identity(a: &StoredResource, b: &StoredResource) -> bool {
    a.kind == b.kind
        && a.id == b.id
        && a.org_id == b.org_id
        && a.project_id == b.project_id
        && a.parent_id == b.parent_id
        && a.created_at == b.created_at
        && a.deleted_at.is_none()
        && b.deleted_at.is_none()
}

impl WriteTx {
    /// Never reuse an ID, even when the previous row is soft-deleted.
    pub(super) async fn insert_once(&mut self, row: &StoredResource) -> DomainResult<bool> {
        let affected = on_connection!(self, |conn| sqlx::query(
            "INSERT INTO resources
                (kind,id,org_id,project_id,parent_id,name,state,payload,created_at,updated_at)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT(kind,id) DO NOTHING"
        )
        .bind(&row.kind)
        .bind(&row.id)
        .bind(&row.org_id)
        .bind(&row.project_id)
        .bind(&row.parent_id)
        .bind(&row.name)
        .bind(&row.state)
        .bind(row.payload.to_string())
        .bind(fmt_ts(row.created_at))
        .bind(fmt_ts(row.updated_at))
        .execute(conn)
        .await
        .map_err(db_error)?
        .rows_affected());
        Ok(affected == 1)
    }

    /// Startup handles a wholly unindexed legacy log without scanning a
    /// populated one. Explicit migration also finds mixed-version writes.
    pub(super) async fn backfill_event_stream(&mut self, check_all: bool) -> DomainResult<()> {
        if !check_all {
            let ready: bool = on_connection!(self, |conn| {
                sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM agent_event_stream)
                         OR NOT EXISTS(SELECT 1 FROM agent_events)",
                )
                .fetch_one(conn)
                .await
                .map_err(db_error)?
            });
            if ready {
                return Ok(());
            }
        }
        // SQLite already owns the writer lock. Exclude PostgreSQL writers
        // (including older binaries) from the check through the final insert.
        if let Self::Postgres(tx) = self {
            sqlx::query("LOCK TABLE agent_events, agent_event_stream IN SHARE ROW EXCLUSIVE MODE")
                .execute(&mut **tx)
                .await
                .map_err(db_error)?;
        }

        // Reconnecting readers can only receive positions beyond the old
        // tip. An earlier gap would invert that owner's sequence order.
        // A legacy suffix must satisfy the same turn bounds and immutable
        // root as append_event. Look up only the indexed tip of each affected
        // owner. Materialize missing keys before reading payloads so a
        // repeated migration only scans the two sequence indexes.
        macro_rules! inspect {
            ($root:expr, $turn:expr) => {
                concat!(
                    "WITH pending AS MATERIALIZED (
                         SELECT agent_id, sequence FROM agent_events e WHERE NOT EXISTS (
                             SELECT 1 FROM agent_event_stream s
                             WHERE s.agent_id = e.agent_id AND s.sequence = e.sequence)
                     ), missing AS MATERIALIZED (
                         SELECT agent_id, sequence, ", $root, " AS root, ", $turn, " AS turn_sequence
                         FROM pending JOIN agent_events USING (agent_id, sequence)
                     ), owners AS (
                         SELECT agent_id, MIN(root) AS lo, MAX(root) AS hi
                         FROM missing GROUP BY agent_id
                     )
                     SELECT COUNT(*), COUNT(*) FILTER (WHERE EXISTS (
                         SELECT 1 FROM agent_event_stream s
                         WHERE s.agent_id = e.agent_id AND s.sequence > e.sequence)),
                         COUNT(*) FILTER (WHERE e.sequence NOT BETWEEN 1 AND $1
                             OR COALESCE(e.turn_sequence, 0) NOT BETWEEN 1 AND $1),
                         EXISTS (SELECT 1 FROM owners o WHERE o.lo <> o.hi OR o.lo <> (
                             SELECT s.root_agent_id FROM agent_event_stream s
                             WHERE s.agent_id = o.agent_id ORDER BY s.sequence DESC LIMIT 1))
                     FROM missing e"
                )
            };
        }
        let sql = match self {
            Self::Sqlite(_) => inspect!(
                "json_extract(payload, '$.root_agent_id')",
                "json_extract(payload, '$.turn_sequence')"
            ),
            Self::Postgres(_) => inspect!(
                pg_json!("->>'root_agent_id'"),
                concat!("(", pg_json!("->>'turn_sequence'"), ")::bigint")
            ),
        };
        let (missing, gaps, invalid, changed_root): (i64, i64, i64, bool) =
            on_connection!(self, |conn| sqlx::query_as(sql)
                .bind(MAX_AGENT_SEQUENCE)
                .fetch_one(conn)
                .await
                .map_err(db_error)?);
        if missing == 0 {
            return Ok(());
        }
        if gaps != 0 {
            return Err(DomainError::conflict(
                "interior gap in agent event stream cannot be repaired without changing issued cursors",
            ));
        }
        if invalid != 0 {
            return Err(DomainError::conflict(
                "legacy event or turn sequence outside supported range",
            ));
        }
        if changed_root {
            return Err(DomainError::conflict("legacy event owner changed root"));
        }

        // Compute clock high watermarks over the entire owner history, then
        // rank only missing rows. Existing positions are never rewritten.
        macro_rules! restore {
            ($root:expr) => {
                concat!(
                    "WITH missing AS (
                         SELECT ", $root, " AS root, agent_id, sequence
                         FROM agent_events e WHERE NOT EXISTS (
                             SELECT 1 FROM agent_event_stream s
                             WHERE s.agent_id = e.agent_id AND s.sequence = e.sequence)
                     ), history AS (
                         SELECT agent_id, sequence,
                                MAX(created_at) OVER (PARTITION BY agent_id ORDER BY sequence) AS ts
                         FROM agent_events WHERE agent_id IN (SELECT agent_id FROM missing)
                     ), ranked AS (
                         SELECT root, agent_id, sequence,
                                ROW_NUMBER() OVER (PARTITION BY root ORDER BY ts, agent_id, sequence) AS n
                         FROM missing JOIN history USING (agent_id, sequence)
                     ), tips AS (
                         SELECT root_agent_id, MAX(tree_position) AS tip
                         FROM agent_event_stream WHERE root_agent_id IN (SELECT root FROM missing)
                         GROUP BY root_agent_id
                     )
                     INSERT INTO agent_event_stream (root_agent_id, tree_position, agent_id, sequence)
                     SELECT root, COALESCE(tip, 0) + n, agent_id, sequence
                     FROM ranked LEFT JOIN tips ON root_agent_id = root
                     WHERE COALESCE(tip, 0) BETWEEN 0 AND $1 - n"
                )
            };
        }
        let sql = match self {
            Self::Sqlite(_) => restore!("json_extract(payload, '$.root_agent_id')"),
            Self::Postgres(_) => restore!(pg_json!("->>'root_agent_id'")),
        };
        let inserted = on_connection!(self, |conn| sqlx::query(sql)
            .bind(MAX_AGENT_SEQUENCE)
            .execute(conn)
            .await
            .map_err(db_error)?
            .rows_affected());
        if inserted != missing as u64 {
            // Dropping the transaction rolls back every root together.
            return Err(DomainError::conflict("tree event sequence exhausted"));
        }
        Ok(())
    }

    pub(super) async fn begin(backend: &SqlBackend) -> DomainResult<Self> {
        match backend {
            SqlBackend::Sqlite(pool) => pool
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map(Self::Sqlite)
                .map_err(db_error),
            SqlBackend::Postgres(pool) => pool.begin().await.map(Self::Postgres).map_err(db_error),
        }
    }

    pub(super) async fn commit(self) -> DomainResult<()> {
        match self {
            Self::Sqlite(tx) => tx.commit().await,
            Self::Postgres(tx) => tx.commit().await,
        }
        .map_err(db_error)
    }

    pub(super) async fn get_for_update(
        &mut self,
        kind: &str,
        id: &str,
    ) -> DomainResult<Option<StoredResource>> {
        match self {
            Self::Sqlite(tx) => sqlx::query(
                "SELECT * FROM resources WHERE kind = $1 AND id = $2 AND deleted_at IS NULL",
            )
            .bind(kind)
            .bind(id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_error)?
            .as_ref()
            .map(row_to_resource)
            .transpose(),
            Self::Postgres(tx) => sqlx::query(
                "SELECT * FROM resources WHERE kind = $1 AND id = $2 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(kind)
            .bind(id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_error)?
            .as_ref()
            .map(row_to_resource)
            .transpose(),
        }
    }

    pub(super) async fn replace_if_unchanged(
        &mut self,
        prior: Option<&StoredResource>,
        next: &StoredResource,
    ) -> DomainResult<bool> {
        if next.deleted_at.is_some() {
            return Err(DomainError::validation(
                "replacement must be a live resource",
            ));
        }
        let Some(prior) = prior else {
            return self.insert_once(next).await;
        };
        if !same_identity(prior, next) {
            return Err(DomainError::validation(
                "replacement changes resource identity or scope",
            ));
        }
        if self.get_for_update(&prior.kind, &prior.id).await?.as_ref() != Some(prior) {
            return Ok(false);
        }
        if prior == next {
            return Ok(true);
        }
        self.update_matching_state(next, prior.state.as_deref())
            .await
    }

    pub(super) async fn update_if_state(
        &mut self,
        rec: &StoredResource,
        expected: &str,
    ) -> DomainResult<bool> {
        self.update_matching_state(rec, Some(expected)).await
    }

    async fn update_matching_state(
        &mut self,
        rec: &StoredResource,
        expected: Option<&str>,
    ) -> DomainResult<bool> {
        let payload = rec.payload.to_string();
        let updated = fmt_ts(rec.updated_at);
        let affected = on_connection!(self, |conn| sqlx::query(
            "UPDATE resources SET state = $1, name = $2, payload = $3, updated_at = $4
             WHERE kind = $5 AND id = $6 AND state IS NOT DISTINCT FROM $7 AND deleted_at IS NULL
               AND org_id IS NOT DISTINCT FROM $8 AND project_id IS NOT DISTINCT FROM $9
               AND parent_id IS NOT DISTINCT FROM $10",
        )
        .bind(&rec.state)
        .bind(&rec.name)
        .bind(&payload)
        .bind(&updated)
        .bind(&rec.kind)
        .bind(&rec.id)
        .bind(expected)
        .bind(&rec.org_id)
        .bind(&rec.project_id)
        .bind(&rec.parent_id)
        .execute(conn)
        .await
        .map_err(db_error)?
        .rows_affected());
        Ok(affected == 1)
    }

    pub(super) async fn mark_deleted(
        &mut self,
        record: &StoredResource,
        now: DateTime<Utc>,
    ) -> DomainResult<bool> {
        let affected = on_connection!(self, |conn| sqlx::query(
            "UPDATE resources SET deleted_at = $1, updated_at = $1
             WHERE kind = $2 AND id = $3 AND deleted_at IS NULL",
        )
        .bind(fmt_ts(now))
        .bind(&record.kind)
        .bind(&record.id)
        .execute(conn)
        .await
        .map_err(db_error)?
        .rows_affected());
        Ok(affected == 1)
    }

    pub(super) async fn change_state(
        &mut self,
        record: &StoredResource,
        from: &str,
        to: &str,
        now: DateTime<Utc>,
    ) -> DomainResult<bool> {
        if record.state.as_deref() != Some(from) {
            return Ok(false);
        }
        let mut next = record.clone();
        next.state = Some(to.to_owned());
        next.updated_at = now;
        if let Some(state) = next.payload.get_mut("state") {
            *state = to.into();
        }
        self.update_if_state(&next, from).await
    }

    // Call only while holding the agent lock. Internal continuation records
    // have an order, but do not consume the public content backlog quota.
    pub(super) async fn next_input_order(
        &mut self,
        aid: &str,
        state: &str,
        limit: usize,
    ) -> DomainResult<i64> {
        // A combined COUNT/MAX aggregate would load every retained body.
        // Count only pending content and seek the highest live rank through
        // the expression index, including already resolved input rows.
        macro_rules! counts {
            ($kind:expr, $rank:expr) => {
                concat!(
                    "SELECT (SELECT COUNT(*) FROM resources WHERE kind='agent_input'
                          AND parent_id=$1 AND deleted_at IS NULL
                          AND state IN ('received','scheduled') AND state=$2 AND ", $kind, "='content'),
                        (SELECT COALESCE(MAX(", $rank, "), 0) FROM resources
                          WHERE kind='agent_input' AND parent_id=$1 AND deleted_at IS NULL)"
                )
            };
        }
        let sql = match self {
            Self::Sqlite(_) => counts!(
                "json_extract(payload, '$.input_kind')",
                "CAST(json_extract(payload, '$.backlog_order') AS INTEGER)"
            ),
            Self::Postgres(_) => counts!(
                pg_json!("->>'input_kind'"),
                concat!("(", pg_json!("->>'backlog_order'"), ")::bigint")
            ),
        };
        let (pending, max_order): (i64, i64) = on_connection!(self, |conn| sqlx::query_as(sql)
            .bind(aid)
            .bind(state)
            .fetch_one(conn)
            .await
            .map_err(db_error)?);
        if pending as usize >= limit {
            return Err(DomainError::new(
                ErrorCode::AgentBacklogFull,
                format!("agent input backlog is full (max {limit})"),
            ));
        }
        max_order
            .checked_add(1)
            .ok_or_else(|| DomainError::conflict("input order exhausted"))
    }

    pub(super) async fn lock_input_admission(
        &mut self,
        rec: &StoredResource,
    ) -> DomainResult<(StoredResource, Option<StoredResource>)> {
        if rec.kind != "agent_input" {
            return Err(DomainError::validation("expected an agent input"));
        }
        let aid = rec
            .parent_id
            .as_deref()
            .ok_or_else(|| DomainError::validation("input needs an agent"))?;
        // The agent row is the common serialization point even when the
        // queue is empty. The duplicate lookup must precede the limit test.
        let agent = self
            .get_for_update("agent", aid)
            .await?
            .filter(|a| a.org_id == rec.org_id && a.project_id == rec.project_id)
            .ok_or_else(|| DomainError::not_found("input agent not found"))?;
        if agent.state.as_deref() != Some("active") {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "input agent is not active",
            ));
        }
        if let Some(key) = &rec.name {
            let input_kind = rec.payload["input_kind"]
                .as_str()
                .ok_or_else(|| DomainError::validation("input kind is missing"))?;
            let sql = match self {
                Self::Sqlite(_) => {
                    "SELECT id, kind FROM resources
                    WHERE parent_id = $1
                      AND org_id = $3 AND project_id = $4 AND deleted_at IS NULL
                      AND ((kind='agent_input' AND name=$2 AND json_extract(payload,'$.input_kind')=$5)
                        OR (kind='agent_input_receipt' AND name=$6))
                    ORDER BY created_at, id LIMIT 1"
                }
                Self::Postgres(_) => concat!(
                    "SELECT id, kind FROM resources
                    WHERE parent_id = $1
                      AND org_id = $3 AND project_id = $4 AND deleted_at IS NULL
                      AND ((kind='agent_input' AND name=$2 AND ", pg_json!("->>'input_kind'"), "=$5)
                        OR (kind='agent_input_receipt' AND name=$6))
                    ORDER BY created_at, id LIMIT 1"
                ),
            };
            let retired = super::backlog::retired_input_key(rec, key)?;
            let existing: Option<(String, String)> =
                on_connection!(self, |conn| sqlx::query_as(sql)
                    .bind(aid)
                    .bind(key)
                    .bind(&rec.org_id)
                    .bind(&rec.project_id)
                    .bind(input_kind)
                    .bind(&retired)
                    .fetch_optional(conn)
                    .await
                    .map_err(db_error)?);
            if let Some((id, kind)) = existing {
                if kind == "agent_input_receipt" {
                    return Err(DomainError::new(
                        ErrorCode::IdempotencyKeyConflict,
                        "input was already processed and its replay response has expired",
                    ));
                }
                let input = self
                    .get_for_update("agent_input", &id)
                    .await?
                    .ok_or_else(|| DomainError::conflict("input changed during replay"))?;
                return Ok((agent, Some(input)));
            }
        }
        Ok((agent, None))
    }

    pub(super) async fn enqueue(
        &mut self,
        mut rec: StoredResource,
        limit: usize,
    ) -> DomainResult<(StoredResource, bool)> {
        let (agent, existing) = self.lock_input_admission(&rec).await?;
        if let Some(input) = existing {
            return Ok((input, false));
        }
        let aid = &agent.id;
        // A replay of an existing key costs no slot. Check new peer
        // messages while holding the same target lock as the insertion.
        self.check_peer_message_quota(&agent, &rec).await?;
        let order = self
            .next_input_order(aid, rec.state.as_deref().unwrap_or_default(), limit)
            .await?;
        let fields = rec
            .payload
            .as_object_mut()
            .ok_or_else(|| DomainError::validation("input payload must be an object"))?;
        fields.insert("backlog_order".to_owned(), order.into());
        let payload = rec.payload.to_string();
        on_connection!(self, |conn| {
            sqlx::query(
            "INSERT INTO resources (kind, id, org_id, project_id, parent_id, name, state, payload, created_at, updated_at)
             VALUES ('agent_input', $1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&rec.id)
        .bind(&rec.org_id)
        .bind(&rec.project_id)
        .bind(aid)
        .bind(&rec.name)
        .bind(&rec.state)
        .bind(&payload)
        .bind(fmt_ts(rec.created_at))
        .bind(fmt_ts(rec.updated_at))
        .execute(conn)
        .await
        .map_err(db_error)?.rows_affected()
        });
        Ok((rec, true))
    }

    pub(super) async fn cancel_runtime_lock(
        &mut self,
        agent_id: &str,
    ) -> DomainResult<Option<uuid::Uuid>> {
        let now = fmt_ts(Utc::now());
        let lid: Option<String> = on_connection!(self, |conn| sqlx::query_scalar(
            "UPDATE agent_runtime_locks SET cancel_requested_at = $1
             WHERE agent_id = $2 AND lease_expires_at >= $1 RETURNING lock_id",
        )
        .bind(&now)
        .bind(agent_id)
        .fetch_optional(conn)
        .await
        .map_err(db_error)?);
        lid.map(|id| {
            uuid::Uuid::parse_str(&id)
                .map_err(|e| DomainError::internal(format!("invalid runtime lock ID: {e}")))
        })
        .transpose()
    }

    /// SQLite already holds the writer lock. Serialize appenders across
    /// PostgreSQL instances until both reading and inserting are complete.
    pub(super) async fn append_audit(
        &mut self,
        input: AuditRecordInput,
    ) -> DomainResult<AuditEntry> {
        if let Self::Postgres(tx) = self {
            sqlx::query("SELECT pg_advisory_xact_lock(739182645)")
                .execute(&mut **tx)
                .await
                .map_err(db_error)?;
        }
        let raw: Option<(i64, String)> =
            on_connection!(self, |conn| sqlx::query_as(super::AUDIT_TIP_SQL)
                .fetch_optional(conn)
                .await
                .map_err(db_error)?);
        let (previous, previous_hash) = super::audit_tip(raw)?;
        let sequence = super::audit::stored_sequence(previous + 1)
            .map_err(|_| DomainError::internal("audit sequence exhausted"))?;
        let entry = AuditEntry::chain_next(sequence as u64, previous_hash, input);
        let category = serde_json::to_string(&entry.category)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let outcome = serde_json::to_string(&entry.outcome)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let details = serde_json::to_string(&entry.details)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        const INSERT: &str = "INSERT INTO audit_entries
                (sequence, org_id, project_id, actor_id, category, action, resource_id,
                 outcome, trace_id, sandbox_zone, details, occurred_at, prev_hash, entry_hash)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)";
        on_connection!(self, |conn| sqlx::query(INSERT)
            .bind(sequence)
            .bind(entry.org_id.map(|id| id.encode()))
            .bind(entry.project_id.map(|id| id.encode()))
            .bind(entry.actor_id.map(|id| id.encode()))
            .bind(&category)
            .bind(&entry.action)
            .bind(&entry.resource_id)
            .bind(&outcome)
            .bind(&entry.trace_id)
            .bind(&entry.sandbox_zone)
            .bind(&details)
            .bind(fmt_ts(entry.occurred_at))
            .bind(&entry.prev_hash)
            .bind(&entry.entry_hash)
            .execute(conn)
            .await
            .map_err(db_error)?
            .rows_affected());
        Ok(entry)
    }

    pub(super) async fn append_event(
        &mut self,
        event: &mut AgentEvent,
        allocate: bool,
    ) -> DomainResult<i64> {
        let aid = event.agent_id.encode();
        let root = event.root_agent_id.encode();
        if let Self::Postgres(tx) = self {
            // Serialize positions per tree and owner tips even for competing
            // first imports that disagree about the owner's root.
            sqlx::query(
                "SELECT pg_advisory_xact_lock(739182646, hashtext($1)),
                        pg_advisory_xact_lock(739182649, hashtext($2))",
            )
            .bind(&root)
            .bind(&aid)
            .execute(&mut **tx)
            .await
            .map_err(db_error)?;
        }
        let previous: Option<(i64, Option<String>)> = on_connection!(self, |conn| {
            sqlx::query_as(
                "SELECT e.sequence, s.root_agent_id FROM agent_events e
                 LEFT JOIN agent_event_stream s ON s.agent_id = e.agent_id AND s.sequence = e.sequence
                 WHERE e.agent_id = $1 ORDER BY e.sequence DESC LIMIT 1",
            )
            .bind(&aid)
            .fetch_optional(conn)
            .await
            .map_err(db_error)?
        });
        let tip = match previous {
            None => 0,
            Some((_, None)) => {
                return Err(DomainError::conflict(
                    "agent event tip has no tree cursor, run cobordum migrate before appending",
                ));
            }
            Some((_, Some(previous_root))) if previous_root != root => {
                return Err(DomainError::conflict("event owner changed root"));
            }
            Some((tip, _)) => tip,
        };
        if allocate {
            event.sequence = next_agent_sequence(tip)?;
        }
        let allowed = 1..=MAX_AGENT_SEQUENCE;
        if !allowed.contains(&event.sequence) || !allowed.contains(&event.turn_sequence) {
            return Err(DomainError::validation(
                "event or turn sequence outside supported range",
            ));
        }
        if event.sequence <= tip {
            return Err(DomainError::conflict(
                "event sequence must advance the owner tip",
            ));
        }
        let kind = serde_json::to_value(event.event_kind)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let payload =
            serde_json::to_string(event).map_err(|e| DomainError::internal(e.to_string()))?;
        on_connection!(self, |conn| {
            sqlx::query(
            "INSERT INTO agent_events (agent_id, sequence, turn_id, event_kind, payload, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&aid)
        .bind(event.sequence)
        .bind(event.turn_id.encode())
        .bind(kind.as_str())
        .bind(&payload)
        .bind(fmt_ts(event.created_at))
        .execute(conn)
        .await
        .map_err(db_error)?.rows_affected()
        });
        let appended = on_connection!(self, |conn| sqlx::query(
            "INSERT INTO agent_event_stream (root_agent_id, tree_position, agent_id, sequence)
             SELECT $1, tip + 1, $2, $3 FROM (
                SELECT COALESCE(MAX(tree_position), 0) AS tip
                  FROM agent_event_stream WHERE root_agent_id = $1
             ) AS current_tip WHERE tip < $4",
        )
        .bind(&root)
        .bind(&aid)
        .bind(event.sequence)
        .bind(MAX_AGENT_SEQUENCE)
        .execute(conn)
        .await
        .map_err(db_error)?
        .rows_affected());
        if appended != 1 {
            return Err(DomainError::conflict("tree event sequence exhausted"));
        }
        Ok(event.sequence)
    }
}
