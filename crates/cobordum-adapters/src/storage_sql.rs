//! Unified SQLx Storage Adapter supporting BOTH SQLite (zero-dependency local dev/testing)
//! AND PostgreSQL (production Kubernetes deployment — the ONLY stateful dependency required!).
//!
//! Eliminates Redis, S3/RustFS (default DB-backed blobs), and shared RWX NFS/EFS volumes
//! (DB-backed virtual memory stores).

// PostgreSQL's JSON selectors decode unrelated fields and reject escaped
// U+0000. Only use this expression to project system metadata (IDs, labels,
// counts and types) that never relies on arbitrary string contents. The
// transformed JSON is local to the selector. Always return the original
// payload, including literal backslash-u0000 sequences, to callers.
macro_rules! pg_json {
    ($selector:literal) => {
        concat!(
            "replace(payload, chr(92)||'u0000', chr(92)||'ufffd')::json",
            $selector
        )
    };
}

// Neither an effective price nor a provider quote, both of which are stored
// as strings, including an explicit zero. The query and its partial index
// must use the same expression for the planner to match them. The index has
// the constant columns (kind, deleted_at) as its key: SQLite would otherwise
// consider the general index on usage time equally good.
macro_rules! unpriced_usage {
    (sqlite) => {
        "kind='model_usage_record' AND deleted_at IS NULL
         AND json_type(payload,'$.effective_usd') IS NOT 'text'
         AND json_type(payload,'$.provider_reported_usd') IS NOT 'text'"
    };
    (postgres) => {
        concat!(
            "kind='model_usage_record' AND deleted_at IS NULL AND json_typeof(",
            pg_json!("->'effective_usd'"),
            ") IS DISTINCT FROM 'string' AND json_typeof(",
            pg_json!("->'provider_reported_usd'"),
            ") IS DISTINCT FROM 'string'"
        )
    };
}

// Two subqueries can each use their own partial index and still read one
// snapshot. A single aggregate would parse every record.
macro_rules! usage_counts {
    ($dialect:ident) => {
        concat!(
            "SELECT (SELECT COUNT(*) FROM resources
                WHERE kind='model_usage_record' AND deleted_at IS NULL AND created_at >= $1),
             (SELECT COUNT(*) FROM resources WHERE ",
            unpriced_usage!($dialect),
            ")"
        )
    };
}

// Matches idx_actor_external. Unary plus keeps SQLite from preferring an index
// on the whole project or on the sort order. The PostgreSQL value must first go through
// `projected_text`, and equality here never proves that two IDs are equal.
macro_rules! actor_lookup {
    (sqlite) => {
        "SELECT * FROM resources WHERE kind='actor' AND deleted_at IS NULL
         AND +org_id=$1 AND project_id=$2 AND json_extract(payload, '$.external_id')=$3
         ORDER BY +id"
    };
    (postgres) => {
        concat!(
            "SELECT * FROM resources WHERE kind='actor' AND deleted_at IS NULL
             AND org_id=$1 AND project_id=$2 AND left(",
            pg_json!("->>'external_id'"),
            ", 128)=left($3, 128) ORDER BY id"
        )
    };
}

// Unary plus keeps SQLite on idx_resources_live_name instead of an index over
// every row in that state.
macro_rules! list_by_name {
    (sqlite) => {
        "SELECT * FROM resources WHERE kind=$1 AND name=$2 AND +state=$3
         AND deleted_at IS NULL ORDER BY created_at, id"
    };
    (postgres) => {
        "SELECT * FROM resources WHERE kind=$1 AND name=$2 AND state=$3
         AND deleted_at IS NULL ORDER BY created_at, id"
    };
}

mod access;
mod audit;
mod backlog;
mod budgets;
mod catalog;
mod factory_runs;
mod memory;
mod owned;
mod retention;
mod selection;
mod timeline;
mod transactions;

use self::audit::{AUDIT_TIP_SQL, audit_tip};
use self::transactions::{WriteTx, db_error};
use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::events::{AgentEvent, EventPage, EventWindow, TurnPage, TurnWindow};
use cobordum_domain::factory_checkpoint::{FactoryRunPhase, FactoryRunSummary};
use cobordum_domain::memory::content_digest;
use cobordum_domain::public_id::PublicId;
use cobordum_ports::storage::{
    AgentEventStorePort, BlobStorePort, ClusterHealthPort, ModelUsageCounts, PendingInputs,
    ResourceCursor, ResourceFilter, ResourceStorePort, ResourceWritePort, RuntimeLeaseStatus,
    StoredResource,
};
use sqlx::postgres::PgPoolOptions;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{AssertSqlSafe, PgPool, Row, SqlitePool};
use std::str::FromStr;
use std::time::Duration as StdDuration;
use tokio::sync::Mutex;
use uuid::Uuid;

// Every stored timestamp has the same width and sorts after ''.
const USAGE_SINCE: &str = "SELECT * FROM resources
    WHERE kind='model_usage_record' AND org_id=$1 AND deleted_at IS NULL
      AND created_at >= $2 ORDER BY created_at, id";

#[derive(Debug, Clone)]
pub enum SqlBackend {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

#[derive(Debug)]
pub struct UnifiedSqlStore {
    backend: SqlBackend,
    audit_append_lock: Mutex<()>,
    instance_id: String,
}

/// Inspectors must not create an empty store or upgrade the database under
/// review. Continuations also need an existing store, but can append to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DatabaseAccess {
    #[default]
    Initialize,
    Existing,
    ReadOnly,
}

/// Normalizes Windows-style `sqlite://C:\path\db.sqlite?...` and `sqlite:///C:/path/db.sqlite?...`
/// URLs to sqlx-compatible `sqlite://C:/path/db.sqlite?...` (2 slashes, forward slashes) while
/// leaving POSIX absolute paths (`sqlite:///tmp/db.sqlite`) and `:memory:` URLs untouched.
fn normalize_sqlite_url(database_url: &str) -> String {
    let Some(rest) = database_url.strip_prefix("sqlite://") else {
        return database_url.to_owned();
    };
    let (path_part, query_part) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };
    let without_leading_slash = path_part.strip_prefix('/').unwrap_or(path_part);
    let bytes = without_leading_slash.as_bytes();
    let is_windows_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if is_windows_drive {
        let normalized_path = without_leading_slash.replace('\\', "/");
        match query_part {
            Some(q) => format!("sqlite://{normalized_path}?{q}"),
            None => format!("sqlite://{normalized_path}"),
        }
    } else if path_part.contains('\\') {
        let normalized_path = path_part.replace('\\', "/");
        match query_part {
            Some(q) => format!("sqlite://{normalized_path}?{q}"),
            None => format!("sqlite://{normalized_path}"),
        }
    } else {
        database_url.to_owned()
    }
}

/// The name in a `CREATE ... IF NOT EXISTS name` statement of the schema.
fn created_object(sql: &str) -> DomainResult<&str> {
    sql.split_once(" IF NOT EXISTS ")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .ok_or_else(|| DomainError::internal("schema statement without a name"))
}

impl UnifiedSqlStore {
    /// Connects to either `sqlite://...` (or `:memory:`) or `postgres://...` and runs embedded migrations.
    pub async fn connect(database_url: &str) -> DomainResult<Self> {
        Self::connect_with_access(database_url, DatabaseAccess::Initialize).await
    }

    pub async fn connect_with_access(
        database_url: &str,
        access: DatabaseAccess,
    ) -> DomainResult<Self> {
        let store = Self::open(database_url, access).await?;
        if access == DatabaseAccess::Initialize {
            store.migrate_schema(false).await?;
        }
        Ok(store)
    }

    /// Initialize or upgrade a database and reconcile legacy event writers
    /// in a single transaction, including when the stream is partly indexed.
    pub async fn migrate_database(database_url: &str) -> DomainResult<()> {
        Self::open(database_url, DatabaseAccess::Initialize)
            .await?
            .migrate()
            .await
    }

    async fn open(database_url: &str, access: DatabaseAccess) -> DomainResult<Self> {
        let instance_id = Uuid::new_v4().to_string();
        let initialize = access == DatabaseAccess::Initialize;
        let read_only = access == DatabaseAccess::ReadOnly;
        let backend = if database_url.starts_with("postgres://")
            || database_url.starts_with("postgresql://")
        {
            let mut opts = PgPoolOptions::new().max_connections(32);
            if read_only {
                opts = opts.after_connect(|conn, _| {
                    Box::pin(async move {
                        sqlx::query("SET default_transaction_read_only = on")
                            .execute(conn)
                            .await?;
                        Ok(())
                    })
                });
            }
            let pool = opts
                .connect(database_url)
                .await
                .map_err(|e| DomainError::internal(format!("postgres connect failed: {e}")))?;
            SqlBackend::Postgres(pool)
        } else {
            let normalized = normalize_sqlite_url(database_url);
            let mut opts = SqliteConnectOptions::from_str(&normalized)
                .map_err(|e| DomainError::internal(format!("invalid sqlite url: {e}")))?
                .create_if_missing(initialize)
                .foreign_keys(true)
                .busy_timeout(StdDuration::from_secs(5));
            if initialize {
                opts = opts.journal_mode(SqliteJournalMode::Wal);
            } else if read_only {
                opts = opts.read_only(true);
            }
            let pool = SqlitePoolOptions::new()
                .max_connections(if database_url.contains(":memory:") {
                    1
                } else {
                    16
                })
                .connect_with(opts)
                .await
                .map_err(|e| DomainError::internal(format!("sqlite connect failed: {e}")))?;
            SqlBackend::Sqlite(pool)
        };
        Ok(Self {
            backend,
            audit_append_lock: Mutex::new(()),
            instance_id,
        })
    }

    pub fn pg_pool(&self) -> Option<&PgPool> {
        match &self.backend {
            SqlBackend::Postgres(p) => Some(p),
            SqlBackend::Sqlite(_) => None,
        }
    }

    async fn read_selection(
        &self,
        kind: &str,
        filter: ResourceFilter<'_>,
        include_deleted: bool,
        order: &'static str,
    ) -> DomainResult<Vec<StoredResource>> {
        let dialect = (&self.backend).into();
        let (sql, values) = selection::select(dialect, kind, filter, include_deleted, order);
        macro_rules! read {
            ($pool:expr) => {{
                let mut query = sqlx::query(AssertSqlSafe(sql));
                for value in values {
                    query = query.bind(value);
                }
                query
                    .fetch_all($pool)
                    .await
                    .map_err(db_error)?
                    .iter()
                    .map(row_to_resource)
                    .collect()
            }};
        }
        match &self.backend {
            SqlBackend::Sqlite(p) => read!(p),
            SqlBackend::Postgres(p) => read!(p),
        }
    }

    /// Explicit upgrades check every event for missing stream positions.
    pub async fn migrate(&self) -> DomainResult<()> {
        self.migrate_schema(true).await
    }

    async fn migrate_schema(&self, check_event_stream: bool) -> DomainResult<()> {
        let stmts: &[&str] = match &self.backend {
            SqlBackend::Sqlite(_) => &[
                "CREATE TABLE IF NOT EXISTS resources (
                    kind TEXT NOT NULL,
                    id TEXT NOT NULL,
                    org_id TEXT,
                    project_id TEXT,
                    parent_id TEXT,
                    name TEXT,
                    state TEXT,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    deleted_at TEXT,
                    PRIMARY KEY (kind, id)
                )",
                "CREATE INDEX IF NOT EXISTS idx_resources_org ON resources(kind, org_id)",
                "CREATE INDEX IF NOT EXISTS idx_resources_proj ON resources(kind, org_id, project_id)",
                "CREATE INDEX IF NOT EXISTS idx_resources_parent ON resources(kind, parent_id)",
                "CREATE INDEX IF NOT EXISTS idx_resources_kind_state ON resources(kind, state)",
                "CREATE INDEX IF NOT EXISTS idx_agent_tool_turn
                    ON resources(parent_id, json_extract(payload, '$.turn_id'))
                    WHERE kind='tool_call' AND state='completed' AND deleted_at IS NULL",
                "CREATE INDEX IF NOT EXISTS idx_agent_input_order
                    ON resources(parent_id, CAST(json_extract(payload, '$.backlog_order') AS INTEGER))
                    WHERE kind='agent_input' AND deleted_at IS NULL",
                "CREATE INDEX IF NOT EXISTS idx_actor_external
                    ON resources(project_id, json_extract(payload, '$.external_id'))
                    WHERE kind='actor' AND deleted_at IS NULL",
                concat!("CREATE INDEX IF NOT EXISTS idx_usage_unpriced
                    ON resources(kind, deleted_at) WHERE ", unpriced_usage!(sqlite)),
                "CREATE INDEX IF NOT EXISTS idx_resources_name ON resources(kind, org_id, project_id, name)",
                "CREATE TABLE IF NOT EXISTS agent_events (
                    agent_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    turn_id TEXT NOT NULL,
                    event_kind TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (agent_id, sequence)
                )",
                "CREATE INDEX IF NOT EXISTS idx_agent_events_turn ON agent_events(agent_id, turn_id)",
                "CREATE TABLE IF NOT EXISTS agent_runtime_locks (
                    agent_id TEXT PRIMARY KEY,
                    lock_id TEXT NOT NULL,
                    worker_id TEXT NOT NULL,
                    lease_expires_at TEXT NOT NULL,
                    cancel_requested_at TEXT
                )",
                "CREATE TABLE IF NOT EXISTS blobs (
                    key TEXT PRIMARY KEY,
                    digest TEXT NOT NULL,
                    content BLOB NOT NULL,
                    created_at TEXT NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS memory_files (
                    store_id TEXT NOT NULL,
                    path TEXT NOT NULL,
                    content BLOB NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    digest TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (store_id, path)
                )",
                "CREATE TABLE IF NOT EXISTS audit_entries (
                    sequence INTEGER PRIMARY KEY,
                    org_id TEXT,
                    project_id TEXT,
                    actor_id TEXT,
                    category TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource_id TEXT,
                    outcome TEXT NOT NULL,
                    trace_id TEXT,
                    sandbox_zone TEXT,
                    details TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )",
                "CREATE INDEX IF NOT EXISTS idx_audit_org ON audit_entries(org_id, sequence)",
                "CREATE TABLE IF NOT EXISTS audit_checkpoints (
                    sequence INTEGER PRIMARY KEY,
                    tip_hash TEXT NOT NULL,
                    signed_at TEXT NOT NULL,
                    signer_key_id TEXT NOT NULL,
                    hybrid_signature_b64 TEXT NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS maintenance_leases (
                    lease_key TEXT PRIMARY KEY,
                    holder_id TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                )",
            ],
            SqlBackend::Postgres(_) => &[
                "CREATE TABLE IF NOT EXISTS resources (
                    kind TEXT NOT NULL,
                    id TEXT NOT NULL,
                    org_id TEXT,
                    project_id TEXT,
                    parent_id TEXT,
                    name TEXT,
                    state TEXT,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    deleted_at TEXT,
                    PRIMARY KEY (kind, id)
                )",
                "CREATE INDEX IF NOT EXISTS idx_resources_org ON resources(kind, org_id)",
                "CREATE INDEX IF NOT EXISTS idx_resources_proj ON resources(kind, org_id, project_id)",
                "CREATE INDEX IF NOT EXISTS idx_resources_parent ON resources(kind, parent_id)",
                "CREATE INDEX IF NOT EXISTS idx_resources_kind_state ON resources(kind, state)",
                concat!("CREATE INDEX IF NOT EXISTS idx_agent_tool_turn
                    ON resources(parent_id, (", pg_json!("->>'turn_id'"), "))
                    WHERE kind='tool_call' AND state='completed' AND deleted_at IS NULL"),
                concat!("CREATE INDEX IF NOT EXISTS idx_agent_input_order
                    ON resources(parent_id, ((", pg_json!("->>'backlog_order'"), ")::bigint))
                    WHERE kind='agent_input' AND deleted_at IS NULL"),
                // A btree entry has a size limit. New IDs are shorter than
                // the prefix, but a legacy one must not block the upgrade.
                concat!("CREATE INDEX IF NOT EXISTS idx_actor_external
                    ON resources(project_id, left(", pg_json!("->>'external_id'"), ", 128))
                    WHERE kind='actor' AND deleted_at IS NULL"),
                concat!("CREATE INDEX IF NOT EXISTS idx_usage_unpriced
                    ON resources(kind, deleted_at) WHERE ", unpriced_usage!(postgres)),
                "CREATE INDEX IF NOT EXISTS idx_resources_name ON resources(kind, org_id, project_id, name)",
                "CREATE TABLE IF NOT EXISTS agent_events (
                    agent_id TEXT NOT NULL,
                    sequence BIGINT NOT NULL,
                    turn_id TEXT NOT NULL,
                    event_kind TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (agent_id, sequence)
                )",
                "CREATE INDEX IF NOT EXISTS idx_agent_events_turn ON agent_events(agent_id, turn_id)",
                "CREATE TABLE IF NOT EXISTS agent_runtime_locks (
                    agent_id TEXT PRIMARY KEY,
                    lock_id TEXT NOT NULL,
                    worker_id TEXT NOT NULL,
                    lease_expires_at TEXT NOT NULL,
                    cancel_requested_at TEXT
                )",
                "CREATE TABLE IF NOT EXISTS blobs (
                    key TEXT PRIMARY KEY,
                    digest TEXT NOT NULL,
                    content BYTEA NOT NULL,
                    created_at TEXT NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS memory_files (
                    store_id TEXT NOT NULL,
                    path TEXT NOT NULL,
                    content BYTEA NOT NULL,
                    size_bytes BIGINT NOT NULL,
                    digest TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (store_id, path)
                )",
                "CREATE TABLE IF NOT EXISTS audit_entries (
                    sequence BIGINT PRIMARY KEY,
                    org_id TEXT,
                    project_id TEXT,
                    actor_id TEXT,
                    category TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource_id TEXT,
                    outcome TEXT NOT NULL,
                    trace_id TEXT,
                    sandbox_zone TEXT,
                    details TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )",
                "CREATE INDEX IF NOT EXISTS idx_audit_org ON audit_entries(org_id, sequence)",
                "CREATE TABLE IF NOT EXISTS audit_checkpoints (
                    sequence BIGINT PRIMARY KEY,
                    tip_hash TEXT NOT NULL,
                    signed_at TEXT NOT NULL,
                    signer_key_id TEXT NOT NULL,
                    hybrid_signature_b64 TEXT NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS maintenance_leases (
                    lease_key TEXT PRIMARY KEY,
                    holder_id TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                )",
            ],
        };

        // A single transaction serializes concurrent process startup and
        // prevents exposing a partially populated stream index.
        const STATE_PAGE_INDEX: &str = "CREATE INDEX IF NOT EXISTS idx_resources_state_page
            ON resources(kind, state, created_at, id) WHERE deleted_at IS NULL";
        const PENDING_TOOLS_INDEX: &str = "CREATE INDEX IF NOT EXISTS idx_agent_pending_tools
            ON resources(parent_id) WHERE kind='tool_call'
            AND COALESCE(state,'')<>'completed' AND deleted_at IS NULL";
        const PENDING_FORMS_INDEX: &str = "CREATE INDEX IF NOT EXISTS idx_agent_pending_forms
            ON resources(parent_id) WHERE kind='agent_interaction'
            AND state IN ('open','pending') AND deleted_at IS NULL";
        const PENDING_INPUT_INDEX: &str = "CREATE INDEX IF NOT EXISTS idx_agent_pending_inputs
            ON resources(parent_id, org_id, project_id) WHERE kind='agent_input'
            AND state IN ('received','scheduled') AND deleted_at IS NULL";
        const EXPIRED_INPUT_INDEX: &str = "CREATE INDEX IF NOT EXISTS idx_agent_expired_inputs
            ON resources(updated_at, id) WHERE kind='agent_input'
            AND state IN ('resolved','consumed','canceled') AND deleted_at IS NULL";
        const FACTORY_PAGE_INDEX: &str = "CREATE INDEX IF NOT EXISTS idx_factory_run_page
            ON resources(org_id, project_id, created_at, id)
            WHERE kind = 'open_factory_run' AND deleted_at IS NULL";
        const LIVE_NAME_INDEX: &str = "CREATE INDEX IF NOT EXISTS idx_resources_live_name
            ON resources(kind, name) WHERE deleted_at IS NULL";
        const USAGE_ORG_INDEX: &str = "CREATE INDEX IF NOT EXISTS idx_usage_org_time
            ON resources(org_id, created_at, id)
            WHERE kind='model_usage_record' AND deleted_at IS NULL";
        // SQLite only considers the installation-wide range with kind first.
        const USAGE_TIME_INDEX: &str = "CREATE INDEX IF NOT EXISTS idx_usage_time
            ON resources(kind, created_at)
            WHERE kind='model_usage_record' AND deleted_at IS NULL";
        const CHECKPOINT_INDEX: &str = "CREATE INDEX IF NOT EXISTS idx_agent_context_checkpoint
            ON agent_events(agent_id, sequence) WHERE event_kind='context_checkpoint'";
        const STREAM_TABLE: &str = "CREATE TABLE IF NOT EXISTS agent_event_stream (
            root_agent_id TEXT NOT NULL,
            tree_position BIGINT NOT NULL,
            agent_id TEXT NOT NULL,
            sequence BIGINT NOT NULL,
            PRIMARY KEY (root_agent_id, tree_position),
            UNIQUE (agent_id, sequence)
        )";
        let mut tx = WriteTx::begin(&self.backend).await?;
        if let WriteTx::Postgres(pg) = &mut tx {
            sqlx::query("SELECT pg_advisory_xact_lock(739182647)")
                .execute(&mut **pg)
                .await
                .map_err(db_error)?;
        }
        for sql in stmts.iter().copied().chain([
            STATE_PAGE_INDEX,
            PENDING_TOOLS_INDEX,
            PENDING_FORMS_INDEX,
            PENDING_INPUT_INDEX,
            EXPIRED_INPUT_INDEX,
            FACTORY_PAGE_INDEX,
            LIVE_NAME_INDEX,
            USAGE_ORG_INDEX,
            USAGE_TIME_INDEX,
            CHECKPOINT_INDEX,
            STREAM_TABLE,
        ]) {
            match &mut tx {
                WriteTx::Sqlite(t) => {
                    sqlx::query(sql).execute(&mut **t).await.map_err(db_error)?;
                }
                WriteTx::Postgres(t) => {
                    // Even for an existing index, IF NOT EXISTS locks out all
                    // writers of the table. A starting replica could then
                    // deadlock with a running turn.
                    let exists: bool = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM pg_class c
                            JOIN pg_namespace n ON n.oid = c.relnamespace
                            WHERE c.relname = $1 AND n.nspname = current_schema())",
                    )
                    .bind(created_object(sql)?)
                    .fetch_one(&mut **t)
                    .await
                    .map_err(db_error)?;
                    if !exists {
                        sqlx::query(sql).execute(&mut **t).await.map_err(db_error)?;
                    }
                }
            }
        }
        tx.backfill_budget_projects().await?;
        tx.backfill_event_stream(check_event_stream).await?;
        tx.commit().await?;
        Ok(())
    }
}

/// Formats UTC timestamps to fixed-width RFC3339 nanoseconds (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`)
/// so lexicographical `TEXT <` comparisons in SQLite and PostgreSQL are strictly monotonic.
fn fmt_ts(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

fn parse_dt_strict(s: &str, field: &str) -> DomainResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| DomainError::internal(format!("corrupt {field} timestamp '{s}': {e}")))
}

/// The string `pg_json!` yields for a stored value. The replacement also hits
/// an ordinary backslash followed by `u0000`, so apply it to the encoded form.
fn projected_text(value: &str) -> DomainResult<String> {
    serde_json::to_string(value)
        .and_then(|json| serde_json::from_str(&json.replace("\\u0000", "\\ufffd")))
        .map_err(|e| DomainError::internal(e.to_string()))
}

/// A malformed timestamp is not a new update. Substituting wall time
/// makes reads of one row disagree and can shift cursors across pages.
fn row_to_resource<'r, R: Row>(row: &'r R) -> DomainResult<StoredResource>
where
    &'static str: sqlx::ColumnIndex<R>,
    String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    Option<String>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let payload: String = row.try_get("payload").map_err(db_error)?;
    let created: String = row.try_get("created_at").map_err(db_error)?;
    let updated: String = row.try_get("updated_at").map_err(db_error)?;
    let deleted: Option<String> = row.try_get("deleted_at").map_err(db_error)?;
    Ok(StoredResource {
        id: row.try_get("id").map_err(db_error)?,
        org_id: row.try_get("org_id").map_err(db_error)?,
        project_id: row.try_get("project_id").map_err(db_error)?,
        parent_id: row.try_get("parent_id").map_err(db_error)?,
        kind: row.try_get("kind").map_err(db_error)?,
        name: row.try_get("name").map_err(db_error)?,
        state: row.try_get("state").map_err(db_error)?,
        payload: serde_json::from_str(&payload)
            .map_err(|e| DomainError::internal(format!("invalid resource payload: {e}")))?,
        created_at: parse_dt_strict(&created, "resources.created_at")?,
        updated_at: parse_dt_strict(&updated, "resources.updated_at")?,
        deleted_at: deleted
            .as_deref()
            .map(|ts| parse_dt_strict(ts, "resources.deleted_at"))
            .transpose()?,
    })
}

/// A terminal tool must become durable with its matching result. Validate
/// the entire ordered batch before publishing any entry to an agent stream.
fn validate_tool_results<'a>(
    rows: impl Iterator<Item = &'a StoredResource>,
    results: &[AgentEvent],
) -> DomainResult<()> {
    use cobordum_domain::events::{AgentEventKind, AgentEventPayload};
    let invalid = || DomainError::validation("tool result does not match the terminal claim");
    let mut pending =
        rows.filter(|row| row.kind == "tool_call" && row.state.as_deref() == Some("completed"));
    for event in results {
        let row = pending.next().ok_or_else(invalid)?;
        let AgentEventPayload::ToolResult {
            tool_call_id,
            outcome,
            ..
        } = &event.payload
        else {
            return Err(invalid());
        };
        if event.event_kind != AgentEventKind::ToolResult
            || row.id != tool_call_id.encode()
            || row.org_id.as_deref() != Some(&event.org_id.encode())
            || row.project_id.as_deref() != Some(&event.project_id.encode())
            || row.parent_id.as_deref() != Some(&event.agent_id.encode())
            || row.payload["turn_id"] != event.turn_id.encode()
            || row.payload["outcome"] != serde_json::json!(outcome)
        {
            return Err(invalid());
        }
    }
    if pending.next().is_some() {
        return Err(invalid());
    }
    Ok(())
}

#[async_trait]
impl ResourceStorePort for UnifiedSqlStore {
    async fn begin_resource_write(&self) -> DomainResult<Box<dyn ResourceWritePort>> {
        Ok(Box::new(WriteTx::begin(&self.backend).await?))
    }

    async fn upsert(&self, rec: StoredResource) -> DomainResult<()> {
        let payload_str = serde_json::to_string(&rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let created = fmt_ts(rec.created_at);
        let updated = fmt_ts(rec.updated_at);
        let deleted = rec.deleted_at.map(fmt_ts);

        match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query(
                    "INSERT INTO resources (kind, id, org_id, project_id, parent_id, name, state, payload, created_at, updated_at, deleted_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                     ON CONFLICT(kind, id) DO UPDATE SET
                        org_id = excluded.org_id,
                        project_id = excluded.project_id,
                        parent_id = excluded.parent_id,
                        name = excluded.name,
                        state = excluded.state,
                        payload = excluded.payload,
                        updated_at = excluded.updated_at,
                        deleted_at = excluded.deleted_at",
                )
                .bind(&rec.kind)
                .bind(&rec.id)
                .bind(&rec.org_id)
                .bind(&rec.project_id)
                .bind(&rec.parent_id)
                .bind(&rec.name)
                .bind(&rec.state)
                .bind(&payload_str)
                .bind(&created)
                .bind(&updated)
                .bind(&deleted)
                .execute(p)
                .await
                .map_err(db_error)?;
            }
            SqlBackend::Postgres(p) => {
                sqlx::query(
                    "INSERT INTO resources (kind, id, org_id, project_id, parent_id, name, state, payload, created_at, updated_at, deleted_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                     ON CONFLICT(kind, id) DO UPDATE SET
                        org_id = excluded.org_id,
                        project_id = excluded.project_id,
                        parent_id = excluded.parent_id,
                        name = excluded.name,
                        state = excluded.state,
                        payload = excluded.payload,
                        updated_at = excluded.updated_at,
                        deleted_at = excluded.deleted_at",
                )
                .bind(&rec.kind)
                .bind(&rec.id)
                .bind(&rec.org_id)
                .bind(&rec.project_id)
                .bind(&rec.parent_id)
                .bind(&rec.name)
                .bind(&rec.state)
                .bind(&payload_str)
                .bind(&created)
                .bind(&updated)
                .bind(&deleted)
                .execute(p)
                .await
                .map_err(db_error)?;
            }
        }
        Ok(())
    }

    async fn compare_and_write(
        &self,
        mut changes: Vec<(Option<StoredResource>, StoredResource)>,
    ) -> DomainResult<bool> {
        // Acquire locks in one order regardless of caller order. Factory
        // transitions lock their checkpoint before its interaction.
        let key = |row: &StoredResource| row.kind != "open_factory_run";
        changes.sort_unstable_by(|(_, a), (_, b)| {
            (key(a), &a.kind, &a.id).cmp(&(key(b), &b.kind, &b.id))
        });
        if changes.windows(2).any(|pair| {
            let (a, b) = (&pair[0].1, &pair[1].1);
            a.kind == b.kind && a.id == b.id
        }) {
            return Err(DomainError::validation(
                "resource appears twice in one transaction",
            ));
        }
        let mut tx = WriteTx::begin(&self.backend).await?;
        for (prior, next) in &changes {
            if !tx.replace_if_unchanged(prior.as_ref(), next).await? {
                return Ok(false);
            }
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn save_catalog_entry(
        &self,
        parent: &StoredResource,
        siblings: &[StoredResource],
        entry: &StoredResource,
        snapshot: Option<&StoredResource>,
    ) -> DomainResult<()> {
        catalog::save(&self.backend, parent, siblings, entry, snapshot).await
    }

    async fn update_if_state(&self, rec: StoredResource, expected: &str) -> DomainResult<bool> {
        let mut tx = WriteTx::begin(&self.backend).await?;
        let updated = tx.update_if_state(&rec, expected).await?;
        tx.commit().await?;
        Ok(updated)
    }

    async fn release_scheduled_input(
        &self,
        id: &str,
        agent_id: &str,
        now: DateTime<Utc>,
        limit: usize,
    ) -> DomainResult<Option<StoredResource>> {
        let mut tx = WriteTx::begin(&self.backend).await?;
        let agent = tx.get_for_update("agent", agent_id).await?;
        let Some(mut input) = tx.get_for_update("agent_input", id).await? else {
            return Ok(None);
        };
        if input.parent_id.as_deref() != Some(agent_id)
            || input.state.as_deref() != Some("scheduled")
            || input.payload["scheduled_for"]
                .as_str()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .is_none_or(|due| due > now)
        {
            return Ok(None);
        }
        if !agent.is_some_and(|agent| {
            agent.org_id == input.org_id
                && agent.project_id == input.project_id
                && agent.state.as_deref() == Some("active")
        }) {
            tx.change_state(&input, "scheduled", "canceled", now)
                .await?;
            tx.commit().await?;
            return Ok(None);
        }
        let order = match tx.next_input_order(agent_id, "received", limit).await {
            Ok(order) => order,
            Err(err) if err.code == ErrorCode::AgentBacklogFull => return Ok(None),
            Err(err) => return Err(err),
        };
        input.payload["backlog_order"] = order.into();
        input.payload["state"] = "received".into();
        input.state = Some("received".to_owned());
        input.updated_at = now;
        if !tx.update_if_state(&input, "scheduled").await? {
            return Ok(None);
        }
        tx.commit().await?;
        Ok(Some(input))
    }

    async fn get(&self, kind: &str, id: &str) -> DomainResult<Option<StoredResource>> {
        match &self.backend {
            SqlBackend::Sqlite(p) => {
                let row = sqlx::query(
                    "SELECT kind, id, org_id, project_id, parent_id, name, state, payload, created_at, updated_at, deleted_at
                     FROM resources WHERE kind = ?1 AND id = ?2 AND deleted_at IS NULL",
                )
                .bind(kind)
                .bind(id)
                .fetch_optional(p)
                .await
                .map_err(db_error)?;
                row.as_ref().map(row_to_resource).transpose()
            }
            SqlBackend::Postgres(p) => {
                let row = sqlx::query(
                    "SELECT kind, id, org_id, project_id, parent_id, name, state, payload, created_at, updated_at, deleted_at
                     FROM resources WHERE kind = $1 AND id = $2 AND deleted_at IS NULL",
                )
                .bind(kind)
                .bind(id)
                .fetch_optional(p)
                .await
                .map_err(db_error)?;
                row.as_ref().map(row_to_resource).transpose()
            }
        }
    }

    async fn count_live(&self, kind: &str, state: Option<&str>) -> DomainResult<u64> {
        const QUERY: &str = "SELECT COUNT(*) FROM resources
            WHERE kind=$1 AND deleted_at IS NULL AND (CAST($2 AS TEXT) IS NULL OR state=$2)";
        let count: i64 = match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query_scalar(QUERY)
                    .bind(kind)
                    .bind(state)
                    .fetch_one(p)
                    .await
            }
            SqlBackend::Postgres(p) => {
                sqlx::query_scalar(QUERY)
                    .bind(kind)
                    .bind(state)
                    .fetch_one(p)
                    .await
            }
        }
        .map_err(db_error)?;
        Ok(count.cast_unsigned())
    }

    async fn model_usage_counts(&self, since: DateTime<Utc>) -> DomainResult<ModelUsageCounts> {
        let since = fmt_ts(since);
        let (recent, unpriced): (i64, i64) = match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query_as(usage_counts!(sqlite))
                    .bind(since)
                    .fetch_one(p)
                    .await
            }
            SqlBackend::Postgres(p) => {
                sqlx::query_as(usage_counts!(postgres))
                    .bind(since)
                    .fetch_one(p)
                    .await
            }
        }
        .map_err(db_error)?;
        Ok(ModelUsageCounts {
            recent: recent.cast_unsigned(),
            unpriced: unpriced.cast_unsigned(),
        })
    }

    async fn list(
        &self,
        kind: &str,
        org_id: Option<&str>,
        project_id: Option<&str>,
        parent_id: Option<&str>,
        include_deleted: bool,
    ) -> DomainResult<Vec<StoredResource>> {
        let filter = ResourceFilter {
            org_id,
            project_id,
            parent_id,
            ..Default::default()
        };
        self.read_selection(kind, filter, include_deleted, "created_at")
            .await
    }

    async fn usage_since(
        &self,
        org: PublicId,
        since: Option<DateTime<Utc>>,
    ) -> DomainResult<Vec<StoredResource>> {
        macro_rules! read {
            ($pool:expr) => {
                sqlx::query(USAGE_SINCE)
                    .bind(org.encode())
                    .bind(since.map(fmt_ts).unwrap_or_default())
                    .fetch_all($pool)
                    .await
                    .map_err(db_error)?
                    .iter()
                    .map(row_to_resource)
                    .collect()
            };
        }
        match &self.backend {
            SqlBackend::Sqlite(p) => read!(p),
            SqlBackend::Postgres(p) => read!(p),
        }
    }

    async fn purge_execution_handoffs(
        &self,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> DomainResult<u64> {
        retention::execution_handoffs(&self.backend, cutoff, limit).await
    }

    async fn purge_process_reports(&self, cutoff: DateTime<Utc>, limit: u32) -> DomainResult<u64> {
        retention::process_reports(&self.backend, cutoff, limit).await
    }

    async fn pending_controls(
        &self,
        org: PublicId,
        project: PublicId,
        agent: PublicId,
        include_forms: bool,
    ) -> DomainResult<Vec<StoredResource>> {
        const SQL: &str = "SELECT * FROM resources WHERE kind='tool_call'
            AND COALESCE(state,'')<>'completed' AND deleted_at IS NULL
            AND org_id=$1 AND project_id=$2 AND parent_id=$3
            UNION ALL
            SELECT * FROM resources WHERE kind='agent_interaction'
            AND state IN ('open','pending') AND deleted_at IS NULL
            AND org_id=$1 AND project_id=$2 AND parent_id=$3 AND $4
            ORDER BY created_at,id";
        macro_rules! read {
            ($pool:expr) => {
                sqlx::query(SQL)
                    .bind(org.encode())
                    .bind(project.encode())
                    .bind(agent.encode())
                    .bind(include_forms)
                    .fetch_all($pool)
                    .await
                    .map_err(db_error)?
                    .iter()
                    .map(row_to_resource)
                    .collect()
            };
        }
        match &self.backend {
            SqlBackend::Sqlite(p) => read!(p),
            SqlBackend::Postgres(p) => read!(p),
        }
    }

    async fn pending_inputs(
        &self,
        org: PublicId,
        project: PublicId,
        agent: PublicId,
        selection: PendingInputs,
    ) -> DomainResult<Vec<StoredResource>> {
        backlog::pending_inputs(&self.backend, org, project, agent, selection).await
    }

    async fn expired_inputs(
        &self,
        cutoff: DateTime<Utc>,
        after: Option<ResourceCursor>,
        limit: u16,
    ) -> DomainResult<Vec<StoredResource>> {
        let (updated, id) = after.map(|(at, id)| (fmt_ts(at), id)).unwrap_or_default();
        const SQL: &str = "SELECT * FROM resources WHERE kind='agent_input'
            AND state IN ('resolved','consumed','canceled') AND deleted_at IS NULL
            AND updated_at < $1 AND (updated_at,id) > ($2,$3)
            ORDER BY updated_at,id LIMIT $4";
        macro_rules! read {
            ($pool:expr) => {
                sqlx::query(SQL)
                    .bind(fmt_ts(cutoff))
                    .bind(updated)
                    .bind(id)
                    .bind(i64::from(limit))
                    .fetch_all($pool)
                    .await
                    .map_err(db_error)?
                    .iter()
                    .map(row_to_resource)
                    .collect()
            };
        }
        match &self.backend {
            SqlBackend::Sqlite(p) => read!(p),
            SqlBackend::Postgres(p) => read!(p),
        }
    }

    async fn retire_input(
        &self,
        expected: &StoredResource,
        now: DateTime<Utc>,
    ) -> DomainResult<bool> {
        let mut tx = WriteTx::begin(&self.backend).await?;
        if !tx.retire_input(expected, now).await? {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn soft_delete(&self, kind: &str, id: &str) -> DomainResult<bool> {
        let now = fmt_ts(Utc::now());
        let affected = match &self.backend {
            SqlBackend::Sqlite(p) => sqlx::query(
                "UPDATE resources SET deleted_at = ?1, updated_at = ?1 WHERE kind = ?2 AND id = ?3 AND deleted_at IS NULL",
            )
            .bind(&now)
            .bind(kind)
            .bind(id)
            .execute(p)
            .await
            .map_err(db_error)?
            .rows_affected(),
            SqlBackend::Postgres(p) => sqlx::query(
                "UPDATE resources SET deleted_at = $1, updated_at = $1 WHERE kind = $2 AND id = $3 AND deleted_at IS NULL",
            )
            .bind(&now)
            .bind(kind)
            .bind(id)
            .execute(p)
            .await
            .map_err(db_error)?
            .rows_affected(),
        };
        Ok(affected > 0)
    }

    async fn soft_delete_if_unchanged(
        &self,
        expected: &StoredResource,
        now: DateTime<Utc>,
    ) -> DomainResult<bool> {
        let mut tx = WriteTx::begin(&self.backend).await?;
        if !tx.replace_if_unchanged(Some(expected), expected).await? {
            return Ok(false);
        }
        let deleted = tx.mark_deleted(expected, now).await?;
        tx.commit().await?;
        Ok(deleted)
    }

    async fn hard_delete(&self, kind: &str, id: &str) -> DomainResult<bool> {
        let affected = match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query("DELETE FROM resources WHERE kind = ?1 AND id = ?2")
                    .bind(kind)
                    .bind(id)
                    .execute(p)
                    .await
                    .map_err(db_error)?
                    .rows_affected()
            }
            SqlBackend::Postgres(p) => {
                sqlx::query("DELETE FROM resources WHERE kind = $1 AND id = $2")
                    .bind(kind)
                    .bind(id)
                    .execute(p)
                    .await
                    .map_err(db_error)?
                    .rows_affected()
            }
        };
        Ok(affected > 0)
    }

    async fn find_by_name(
        &self,
        kind: &str,
        org_id: Option<&str>,
        project_id: Option<&str>,
        name: &str,
    ) -> DomainResult<Option<StoredResource>> {
        let filter = ResourceFilter {
            org_id,
            project_id,
            name: Some(name),
            ..Default::default()
        };
        let rows = self
            .read_selection(kind, filter, false, "created_at LIMIT 1")
            .await?;
        Ok(rows.into_iter().next())
    }

    async fn list_by_name(
        &self,
        kind: &str,
        name: &str,
        state: &str,
    ) -> DomainResult<Vec<StoredResource>> {
        macro_rules! read {
            ($pool:expr, $sql:expr) => {
                sqlx::query($sql)
                    .bind(kind)
                    .bind(name)
                    .bind(state)
                    .fetch_all($pool)
                    .await
                    .map_err(db_error)?
                    .iter()
                    .map(row_to_resource)
                    .collect()
            };
        }
        match &self.backend {
            SqlBackend::Sqlite(p) => read!(p, list_by_name!(sqlite)),
            SqlBackend::Postgres(p) => read!(p, list_by_name!(postgres)),
        }
    }

    async fn page_factory_runs(
        &self,
        org: PublicId,
        project: PublicId,
        status: Option<FactoryRunPhase>,
        before: Option<(DateTime<Utc>, PublicId)>,
        limit: u8,
    ) -> DomainResult<Vec<FactoryRunSummary>> {
        factory_runs::page(&self.backend, org, project, status, before, limit).await
    }

    async fn list_by_state_after(
        &self,
        kind: &str,
        state: &str,
        after: Option<ResourceCursor>,
        limit: usize,
    ) -> DomainResult<Vec<StoredResource>> {
        if limit == 0 {
            return Ok(vec![]);
        }
        let (created, id) = after.map(|(at, id)| (fmt_ts(at), id)).unwrap_or_default();
        let lim = limit.min(5000) as i64;
        const SQL: &str = "SELECT * FROM resources
            WHERE kind = $1 AND state = $2 AND deleted_at IS NULL
              AND (created_at, id) > ($3, $4)
            ORDER BY created_at, id LIMIT $5";
        match &self.backend {
            SqlBackend::Sqlite(p) => sqlx::query(SQL)
                .bind(kind)
                .bind(state)
                .bind(&created)
                .bind(&id)
                .bind(lim)
                .fetch_all(p)
                .await
                .map_err(db_error)?
                .iter()
                .map(row_to_resource)
                .collect(),
            SqlBackend::Postgres(p) => sqlx::query(SQL)
                .bind(kind)
                .bind(state)
                .bind(&created)
                .bind(&id)
                .bind(lim)
                .fetch_all(p)
                .await
                .map_err(db_error)?
                .iter()
                .map(row_to_resource)
                .collect(),
        }
    }

    async fn transition_state(
        &self,
        kind: &str,
        id: &str,
        from_state: &str,
        to_state: &str,
        updated_at: DateTime<Utc>,
    ) -> DomainResult<bool> {
        let mut tx = WriteTx::begin(&self.backend).await?;
        let Some(record) = tx.get_for_update(kind, id).await? else {
            return Ok(false);
        };
        let updated = tx
            .change_state(&record, from_state, to_state, updated_at)
            .await?;
        tx.commit().await?;
        Ok(updated)
    }
}

#[async_trait]
impl AgentEventStorePort for UnifiedSqlStore {
    async fn append_event(&self, event: &AgentEvent) -> DomainResult<i64> {
        let mut tx = WriteTx::begin(&self.backend).await?;
        let sequence = tx.append_event(&mut event.clone(), false).await?;
        tx.commit().await?;
        Ok(sequence)
    }

    async fn append_sequenced_event(&self, event: &mut AgentEvent) -> DomainResult<i64> {
        let mut tx = WriteTx::begin(&self.backend).await?;
        let sequence = tx.append_event(event, true).await?;
        tx.commit().await?;
        Ok(sequence)
    }

    async fn list_tree_events(
        &self,
        root_agent_id: PublicId,
        after_cursor: i64,
        limit: usize,
    ) -> DomainResult<Vec<(i64, AgentEvent)>> {
        const SQL: &str = "SELECT s.tree_position, e.payload
            FROM agent_event_stream s
            JOIN agent_events e ON e.agent_id = s.agent_id AND e.sequence = s.sequence
            WHERE s.root_agent_id = $1 AND s.tree_position > $2
            ORDER BY s.tree_position LIMIT $3";
        let root = root_agent_id.encode();
        let limit = limit.min(500) as i64;
        let rows: Vec<(i64, String)> = match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query_as(SQL)
                    .bind(&root)
                    .bind(after_cursor)
                    .bind(limit)
                    .fetch_all(p)
                    .await
            }
            SqlBackend::Postgres(p) => {
                sqlx::query_as(SQL)
                    .bind(&root)
                    .bind(after_cursor)
                    .bind(limit)
                    .fetch_all(p)
                    .await
            }
        }
        .map_err(db_error)?;
        rows.into_iter()
            .map(|(cursor, payload)| {
                let event = serde_json::from_str(&payload)
                    .map_err(|e| DomainError::internal(format!("event deserialize error: {e}")))?;
                Ok((cursor, event))
            })
            .collect()
    }

    async fn tree_cursor(
        &self,
        root_agent_id: PublicId,
        agent_id: PublicId,
        sequence: i64,
    ) -> DomainResult<Option<i64>> {
        const SQL: &str = "SELECT tree_position FROM agent_event_stream
            WHERE root_agent_id = $1 AND agent_id = $2 AND sequence = $3";
        let root = root_agent_id.encode();
        let aid = agent_id.encode();
        match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query_scalar(SQL)
                    .bind(&root)
                    .bind(&aid)
                    .bind(sequence)
                    .fetch_optional(p)
                    .await
            }
            SqlBackend::Postgres(p) => {
                sqlx::query_scalar(SQL)
                    .bind(&root)
                    .bind(&aid)
                    .bind(sequence)
                    .fetch_optional(p)
                    .await
            }
        }
        .map_err(db_error)
    }

    async fn page_events(
        &self,
        agent: PublicId,
        turn: Option<PublicId>,
        window: EventWindow,
    ) -> DomainResult<EventPage> {
        timeline::events(&self.backend, agent, turn, window).await
    }

    async fn latest_context_checkpoint(&self, agent: PublicId) -> DomainResult<Option<AgentEvent>> {
        timeline::latest_checkpoint(&self.backend, agent).await
    }

    async fn page_turns(&self, agent: PublicId, window: TurnWindow) -> DomainResult<TurnPage> {
        timeline::turns(&self.backend, agent, window).await
    }

    async fn list_turn_events(
        &self,
        agent_id: PublicId,
        turn_id: PublicId,
    ) -> DomainResult<Vec<AgentEvent>> {
        let aid = agent_id.encode();
        let tid = turn_id.encode();
        let payloads: Vec<String> = match &self.backend {
            SqlBackend::Sqlite(p) => {
                let rows = sqlx::query(
                    "SELECT payload FROM agent_events WHERE agent_id = ?1 AND turn_id = ?2 ORDER BY sequence ASC",
                )
                .bind(&aid)
                .bind(&tid)
                .fetch_all(p)
                .await
                .map_err(db_error)?;
                rows.into_iter().map(|r| r.get("payload")).collect()
            }
            SqlBackend::Postgres(p) => {
                let rows = sqlx::query(
                    "SELECT payload FROM agent_events WHERE agent_id = $1 AND turn_id = $2 ORDER BY sequence ASC",
                )
                .bind(&aid)
                .bind(&tid)
                .fetch_all(p)
                .await
                .map_err(db_error)?;
                rows.into_iter().map(|r| r.get("payload")).collect()
            }
        };
        payloads
            .into_iter()
            .map(|s| {
                serde_json::from_str(&s)
                    .map_err(|e| DomainError::internal(format!("event deserialize error: {e}")))
            })
            .collect()
    }

    async fn next_sequence(&self, agent_id: PublicId) -> DomainResult<i64> {
        let aid = agent_id.encode();
        let max_seq: Option<i64> = match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query_scalar("SELECT MAX(sequence) FROM agent_events WHERE agent_id = ?1")
                    .bind(&aid)
                    .fetch_one(p)
                    .await
                    .map_err(db_error)?
            }
            SqlBackend::Postgres(p) => {
                sqlx::query_scalar("SELECT MAX(sequence) FROM agent_events WHERE agent_id = $1")
                    .bind(&aid)
                    .fetch_one(p)
                    .await
                    .map_err(db_error)?
            }
        };
        cobordum_domain::events::next_agent_sequence(max_seq.unwrap_or(0))
    }

    async fn try_acquire_runtime_lock(
        &self,
        agent_id: PublicId,
        worker_id: &str,
        lease_seconds: i64,
    ) -> DomainResult<Option<Uuid>> {
        let lock_id = Uuid::now_v7();
        let aid = agent_id.encode();
        let lid = lock_id.to_string();
        let now = Utc::now();
        let now_s = fmt_ts(now);
        let exp = fmt_ts(now + Duration::seconds(lease_seconds));
        let affected = match &self.backend {
            SqlBackend::Sqlite(p) => sqlx::query(
                "INSERT INTO agent_runtime_locks (agent_id, lock_id, worker_id, lease_expires_at, cancel_requested_at)
                 VALUES (?1, ?2, ?3, ?4, NULL)
                 ON CONFLICT(agent_id) DO UPDATE SET
                    lock_id = excluded.lock_id,
                    worker_id = excluded.worker_id,
                    lease_expires_at = excluded.lease_expires_at,
                    cancel_requested_at = NULL
                 WHERE agent_runtime_locks.lease_expires_at < ?5",
            )
            .bind(&aid)
            .bind(&lid)
            .bind(worker_id)
            .bind(&exp)
            .bind(&now_s)
            .execute(p)
            .await
            .map_err(db_error)?
            .rows_affected(),
            SqlBackend::Postgres(p) => sqlx::query(
                "INSERT INTO agent_runtime_locks (agent_id, lock_id, worker_id, lease_expires_at, cancel_requested_at)
                 VALUES ($1, $2, $3, $4, NULL)
                 ON CONFLICT(agent_id) DO UPDATE SET
                    lock_id = EXCLUDED.lock_id,
                    worker_id = EXCLUDED.worker_id,
                    lease_expires_at = EXCLUDED.lease_expires_at,
                    cancel_requested_at = NULL
                 WHERE agent_runtime_locks.lease_expires_at < $5",
            )
            .bind(&aid)
            .bind(&lid)
            .bind(worker_id)
            .bind(&exp)
            .bind(&now_s)
            .execute(p)
            .await
            .map_err(db_error)?
            .rows_affected(),
        };
        Ok((affected > 0).then_some(lock_id))
    }

    async fn renew_runtime_lock(
        &self,
        agent_id: PublicId,
        lock_id: Uuid,
        lease_seconds: i64,
    ) -> DomainResult<bool> {
        let aid = agent_id.encode();
        let lid = lock_id.to_string();
        let now = Utc::now();
        let exp = fmt_ts(now + Duration::seconds(lease_seconds));
        let now_s = fmt_ts(now);
        let affected = match &self.backend {
            SqlBackend::Sqlite(p) => sqlx::query(
                "UPDATE agent_runtime_locks SET lease_expires_at = ?1 WHERE agent_id = ?2 AND lock_id = ?3 AND cancel_requested_at IS NULL AND lease_expires_at >= ?4",
            )
            .bind(&exp)
            .bind(&aid)
            .bind(&lid)
            .bind(&now_s)
            .execute(p)
            .await
            .map_err(db_error)?
            .rows_affected(),
            SqlBackend::Postgres(p) => sqlx::query(
                "UPDATE agent_runtime_locks SET lease_expires_at = $1 WHERE agent_id = $2 AND lock_id = $3 AND cancel_requested_at IS NULL AND lease_expires_at >= $4",
            )
            .bind(&exp)
            .bind(&aid)
            .bind(&lid)
            .bind(&now_s)
            .execute(p)
            .await
            .map_err(db_error)?
            .rows_affected(),
        };
        Ok(affected > 0)
    }

    async fn release_runtime_lock(&self, agent_id: PublicId, lock_id: Uuid) -> DomainResult<()> {
        let aid = agent_id.encode();
        let lid = lock_id.to_string();
        match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query("DELETE FROM agent_runtime_locks WHERE agent_id = ?1 AND lock_id = ?2")
                    .bind(&aid)
                    .bind(&lid)
                    .execute(p)
                    .await
                    .map_err(db_error)?;
            }
            SqlBackend::Postgres(p) => {
                sqlx::query("DELETE FROM agent_runtime_locks WHERE agent_id = $1 AND lock_id = $2")
                    .bind(&aid)
                    .bind(&lid)
                    .execute(p)
                    .await
                    .map_err(db_error)?;
            }
        }
        Ok(())
    }

    async fn reap_expired_runtime_locks(&self) -> DomainResult<usize> {
        let now = fmt_ts(Utc::now());
        let affected = match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query("DELETE FROM agent_runtime_locks WHERE lease_expires_at < ?1")
                    .bind(&now)
                    .execute(p)
                    .await
                    .map_err(db_error)?
                    .rows_affected()
            }
            SqlBackend::Postgres(p) => {
                sqlx::query("DELETE FROM agent_runtime_locks WHERE lease_expires_at < $1")
                    .bind(&now)
                    .execute(p)
                    .await
                    .map_err(db_error)?
                    .rows_affected()
            }
        };
        Ok(affected as usize)
    }

    async fn request_cancel_runtime_lock(&self, agent_id: PublicId) -> DomainResult<Option<Uuid>> {
        self.cancel_runtime_lock(agent_id, None).await
    }

    async fn request_cancel_runtime_lock_if_turn(
        &self,
        agent_id: PublicId,
        target_turn_counter: i64,
    ) -> DomainResult<Option<Uuid>> {
        self.cancel_runtime_lock(agent_id, Some(target_turn_counter))
            .await
    }

    async fn runtime_lease_status(
        &self,
        agent_id: PublicId,
        lock_id: Option<Uuid>,
    ) -> DomainResult<RuntimeLeaseStatus> {
        let aid = agent_id.encode();
        let lid = lock_id.map(|id| id.to_string());
        const SQL: &str = "SELECT lease_expires_at, cancel_requested_at FROM agent_runtime_locks
            WHERE agent_id = $1 AND (lock_id = $2 OR $2 IS NULL)";
        let row = match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query_as(SQL)
                    .bind(&aid)
                    .bind(&lid)
                    .fetch_optional(p)
                    .await
            }
            SqlBackend::Postgres(p) => {
                sqlx::query_as(SQL)
                    .bind(&aid)
                    .bind(&lid)
                    .fetch_optional(p)
                    .await
            }
        }
        .map_err(db_error)?;
        lease_status(row)
    }
}

fn lease_status(row: Option<(String, Option<String>)>) -> DomainResult<RuntimeLeaseStatus> {
    let Some((expires, canceled)) = row else {
        return Ok(RuntimeLeaseStatus::Lost);
    };
    if parse_dt_strict(&expires, "lease expiry")? < Utc::now() {
        return Ok(RuntimeLeaseStatus::Lost);
    }
    Ok(if canceled.is_some() {
        RuntimeLeaseStatus::CancelRequested
    } else {
        RuntimeLeaseStatus::Active
    })
}

impl UnifiedSqlStore {
    async fn cancel_runtime_lock(
        &self,
        agent_id: PublicId,
        expected: Option<i64>,
    ) -> DomainResult<Option<Uuid>> {
        let aid = agent_id.encode();
        let mut tx = WriteTx::begin(&self.backend).await?;
        if let Some(expected) = expected {
            let agent = tx.get_for_update("agent", &aid).await?;
            if !agent.is_some_and(|row| {
                row.payload["turn_counter"].as_i64() == Some(expected)
                    && matches!(
                        row.payload["activity_state"].as_str(),
                        Some("running" | "waiting_on_interaction")
                    )
            }) {
                return Ok(None);
            }
        }
        let generation = tx.cancel_runtime_lock(&aid).await?;
        tx.commit().await?;
        Ok(generation)
    }
}

#[async_trait]
impl BlobStorePort for UnifiedSqlStore {
    async fn put_blob(&self, key: &str, content: Bytes) -> DomainResult<String> {
        let digest = content_digest(&content);
        let now = fmt_ts(Utc::now());
        let raw = content.to_vec();
        match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query(
                    "INSERT INTO blobs (key, digest, content, created_at) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(key) DO UPDATE SET digest = excluded.digest, content = excluded.content",
                )
                .bind(key)
                .bind(&digest)
                .bind(&raw)
                .bind(&now)
                .execute(p)
                .await
                .map_err(db_error)?;
            }
            SqlBackend::Postgres(p) => {
                sqlx::query(
                    "INSERT INTO blobs (key, digest, content, created_at) VALUES ($1, $2, $3, $4)
                     ON CONFLICT(key) DO UPDATE SET digest = excluded.digest, content = excluded.content",
                )
                .bind(key)
                .bind(&digest)
                .bind(&raw)
                .bind(&now)
                .execute(p)
                .await
                .map_err(db_error)?;
            }
        }
        Ok(digest)
    }

    async fn get_blob(&self, key: &str) -> DomainResult<Option<(Bytes, String)>> {
        match &self.backend {
            SqlBackend::Sqlite(p) => {
                let row = sqlx::query("SELECT content, digest FROM blobs WHERE key = ?1")
                    .bind(key)
                    .fetch_optional(p)
                    .await
                    .map_err(db_error)?;
                Ok(row.map(|r| {
                    let bytes: Vec<u8> = r.get("content");
                    let digest: String = r.get("digest");
                    (Bytes::from(bytes), digest)
                }))
            }
            SqlBackend::Postgres(p) => {
                let row = sqlx::query("SELECT content, digest FROM blobs WHERE key = $1")
                    .bind(key)
                    .fetch_optional(p)
                    .await
                    .map_err(db_error)?;
                Ok(row.map(|r| {
                    let bytes: Vec<u8> = r.get("content");
                    let digest: String = r.get("digest");
                    (Bytes::from(bytes), digest)
                }))
            }
        }
    }

    async fn delete_blob(&self, key: &str) -> DomainResult<()> {
        match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query("DELETE FROM blobs WHERE key = ?1")
                    .bind(key)
                    .execute(p)
                    .await
                    .map_err(db_error)?;
            }
            SqlBackend::Postgres(p) => {
                sqlx::query("DELETE FROM blobs WHERE key = $1")
                    .bind(key)
                    .execute(p)
                    .await
                    .map_err(db_error)?;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl ClusterHealthPort for UnifiedSqlStore {
    async fn ping(&self) -> DomainResult<()> {
        match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query("SELECT 1")
                    .execute(p)
                    .await
                    .map_err(|e| DomainError::internal(format!("sqlite ping failed: {e}")))?;
            }
            SqlBackend::Postgres(p) => {
                sqlx::query("SELECT 1")
                    .execute(p)
                    .await
                    .map_err(|e| DomainError::internal(format!("postgres ping failed: {e}")))?;
            }
        }
        Ok(())
    }

    async fn try_advisory_leader_lock(&self, lock_name: &str) -> DomainResult<bool> {
        let now = Utc::now();
        let now_s = fmt_ts(now);
        let exp_s = fmt_ts(now + Duration::seconds(30));
        match &self.backend {
            SqlBackend::Sqlite(p) => {
                let res = sqlx::query(
                    "INSERT INTO maintenance_leases (lease_key, holder_id, expires_at)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(lease_key) DO UPDATE
                     SET holder_id = excluded.holder_id, expires_at = excluded.expires_at
                     WHERE maintenance_leases.expires_at < ?4 OR maintenance_leases.holder_id = ?2",
                )
                .bind(lock_name)
                .bind(&self.instance_id)
                .bind(&exp_s)
                .bind(&now_s)
                .execute(p)
                .await
                .map_err(db_error)?;
                Ok(res.rows_affected() > 0)
            }
            SqlBackend::Postgres(p) => {
                let res = sqlx::query(
                    "INSERT INTO maintenance_leases (lease_key, holder_id, expires_at)
                     VALUES ($1, $2, $3)
                     ON CONFLICT(lease_key) DO UPDATE
                     SET holder_id = EXCLUDED.holder_id, expires_at = EXCLUDED.expires_at
                     WHERE maintenance_leases.expires_at < $4 OR maintenance_leases.holder_id = $2",
                )
                .bind(lock_name)
                .bind(&self.instance_id)
                .bind(&exp_s)
                .bind(&now_s)
                .execute(p)
                .await
                .map_err(db_error)?;
                Ok(res.rows_affected() > 0)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::audit::parse_audit_entry;
    use super::*;
    use cobordum_domain::audit::{
        AuditCategory, AuditCheckpoint, AuditOutcome, AuditRecordInput, verify_audit_chain,
    };
    use cobordum_domain::public_id::IdKind;
    use cobordum_ports::storage::AuditLogPort;

    #[tokio::test]
    async fn sqlite_storage_blobs_and_audit_chain() {
        let store = UnifiedSqlStore::connect("sqlite::memory:").await.unwrap();
        store.ping().await.unwrap();

        // Blobs
        let dg = store
            .put_blob("art_1", Bytes::from_static(b"hello world"))
            .await
            .unwrap();
        let (data, dg2) = store.get_blob("art_1").await.unwrap().unwrap();
        assert_eq!(data.as_ref(), b"hello world");
        assert_eq!(dg, dg2);

        // Tamper-evident audit chain + immutable checkpoints
        for i in 0..3 {
            store
                .append(AuditRecordInput {
                    org_id: None,
                    project_id: None,
                    actor_id: None,
                    category: AuditCategory::Agent,
                    action: format!("event_{i}"),
                    resource_id: None,
                    outcome: AuditOutcome::Succeeded,
                    trace_id: None,
                    sandbox_zone: Some("contract_broker".to_owned()),
                    details: serde_json::json!({"i": i}),
                    occurred_at: Utc::now(),
                })
                .await
                .unwrap();
        }
        let entries = AuditLogPort::list(&store, None, 0, 100).await.unwrap();
        assert_eq!(entries.len(), 3);
        assert!(verify_audit_chain(&entries).valid);

        let cp = AuditCheckpoint {
            sequence: 3,
            tip_hash: entries[2].entry_hash.clone(),
            signed_at: Utc::now(),
            signer_key_id: "k1".to_owned(),
            hybrid_signature_b64: "sig".to_owned(),
        };
        store.save_checkpoint(cp.clone()).await.unwrap();
        assert!(store.save_checkpoint(cp).await.is_err());
    }

    #[tokio::test]
    async fn sqlite_wal_mode_list_by_state_find_by_name_and_runtime_locks() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("cobordum-wal.sqlite");
        let url = format!("sqlite://{}", db_path.display());
        let store = UnifiedSqlStore::connect(&url).await.unwrap();

        if let SqlBackend::Sqlite(ref pool) = store.backend {
            let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
                .fetch_one(pool)
                .await
                .unwrap();
            assert_eq!(mode.to_ascii_lowercase(), "wal");
        }

        let now = Utc::now();
        for (id, name, state) in [
            ("r1", "alpha", "running"),
            ("r2", "beta", "idle"),
            ("r3", "gamma", "running"),
        ] {
            store
                .upsert(StoredResource {
                    id: id.to_owned(),
                    org_id: Some("org_1".to_owned()),
                    project_id: Some("proj_1".to_owned()),
                    parent_id: None,
                    kind: "agent".to_owned(),
                    name: Some(name.to_owned()),
                    state: Some(state.to_owned()),
                    payload: serde_json::json!({"id": id}),
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                })
                .await
                .unwrap();
        }

        let running = store.list_by_state("agent", "running", 10).await.unwrap();
        assert_eq!(running.len(), 2);
        let beta = store
            .find_by_name("agent", Some("org_1"), Some("proj_1"), "beta")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(beta.id, "r2");

        // Atomic runtime lock + cancel request
        let aid = PublicId::new(IdKind::Agent);
        let lock_id = store
            .try_acquire_runtime_lock(aid, "w1", 60)
            .await
            .unwrap()
            .unwrap();
        assert!(
            store
                .try_acquire_runtime_lock(aid, "w2", 60)
                .await
                .unwrap()
                .is_none()
        );
        assert!(store.renew_runtime_lock(aid, lock_id, 60).await.unwrap());
        store.request_cancel_runtime_lock(aid).await.unwrap();
        // Once cancel_requested_at is set, renew must return false!
        assert!(!store.renew_runtime_lock(aid, lock_id, 60).await.unwrap());

        // Atomic transition_state (exactly one winner out of concurrent/sequential transitions)
        store
            .upsert(StoredResource {
                id: "grant_1".to_owned(),
                org_id: Some("org_1".to_owned()),
                project_id: Some("proj_1".to_owned()),
                parent_id: None,
                kind: "execution_grant".to_owned(),
                name: None,
                state: Some("pending".to_owned()),
                payload: serde_json::json!({"id": "grant_1"}),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await
            .unwrap();
        let (t1, t2) = tokio::join!(
            store.transition_state(
                "execution_grant",
                "grant_1",
                "pending",
                "running",
                Utc::now()
            ),
            store.transition_state(
                "execution_grant",
                "grant_1",
                "pending",
                "running",
                Utc::now()
            ),
        );
        let r1 = t1.unwrap();
        let r2 = t2.unwrap();
        assert_ne!(r1, r2, "exactly one transition_state call must succeed");
        assert!(r1 || r2);
        // Subsequent transition from stale state returns false
        assert!(
            !store
                .transition_state(
                    "execution_grant",
                    "grant_1",
                    "pending",
                    "running",
                    Utc::now()
                )
                .await
                .unwrap()
        );
    }

    #[test]
    fn parse_audit_entry_rejects_corrupt_fields() {
        let err = parse_audit_entry(
            1,
            None,
            None,
            None,
            "\"not_a_real_category\"".to_owned(),
            "act".to_owned(),
            None,
            "\"succeeded\"".to_owned(),
            None,
            None,
            "{}".to_owned(),
            fmt_ts(Utc::now()),
            "prev".to_owned(),
            "hash".to_owned(),
        )
        .unwrap_err();
        assert!(err.message.contains("corrupt audit_entries category"));
    }

    #[test]
    fn normalize_sqlite_url_handles_windows_and_posix_paths() {
        assert_eq!(
            normalize_sqlite_url(r"sqlite://C:\Users\ci\Temp\smoke.db?mode=rwc"),
            "sqlite://C:/Users/ci/Temp/smoke.db?mode=rwc"
        );
        assert_eq!(
            normalize_sqlite_url("sqlite:///C:/Users/ci/smoke.db"),
            "sqlite://C:/Users/ci/smoke.db"
        );
        assert_eq!(
            normalize_sqlite_url("sqlite:///tmp/cobordum.db?mode=rwc"),
            "sqlite:///tmp/cobordum.db?mode=rwc"
        );
        assert_eq!(
            normalize_sqlite_url(r"sqlite:///tmp/sub\cobordum.db?mode=rwc"),
            "sqlite:///tmp/sub/cobordum.db?mode=rwc"
        );
        assert_eq!(normalize_sqlite_url("sqlite::memory:"), "sqlite::memory:");
    }

    /// Both planners must reach the new indexes with the statements in use.
    async fn assert_plans(store: &UnifiedSqlStore) {
        let filter = |org_id, project_id, parent_id, name| ResourceFilter {
            org_id,
            project_id,
            parent_id,
            name,
            ..Default::default()
        };
        let sqlite = matches!(store.backend, SqlBackend::Sqlite(_));
        let dialect = (&store.backend).into();
        let (org, project, some) = (Some("org_1"), Some("proj_1"), Some("x7"));
        let selected = |filter, order| {
            let (sql, values) = selection::select(dialect, "actor", filter, false, order);
            (sql, values.into_iter().map(str::to_owned).collect())
        };
        let owned = |values: &[&str]| values.iter().map(|v| (*v).to_owned()).collect();
        let (counts, actors, named) = if sqlite {
            (
                usage_counts!(sqlite),
                actor_lookup!(sqlite),
                list_by_name!(sqlite),
            )
        } else {
            (
                usage_counts!(postgres),
                actor_lookup!(postgres),
                list_by_name!(postgres),
            )
        };
        let late = "2099-01-01T00:00:00.000000000Z";
        type Case = ((String, Vec<String>), &'static [&'static str]);
        let cases: [Case; 10] = [
            (
                selected(filter(None, None, some, None), "created_at"),
                &["idx_resources_parent (kind=? AND parent_id=?)"],
            ),
            (
                selected(filter(org, project, some, None), "created_at"),
                &["idx_resources_parent (kind=? AND parent_id=?)"],
            ),
            (
                selected(filter(org, project, some, None), "id"),
                &["idx_resources_parent (kind=? AND parent_id=?)"],
            ),
            (
                selected(filter(None, None, None, some), "id"),
                &["idx_resources_live_name (kind=? AND name=?)"],
            ),
            (
                selected(filter(None, None, None, some), "created_at LIMIT 1"),
                &["idx_resources_live_name (kind=? AND name=?)"],
            ),
            (
                (named.to_owned(), owned(&["actor", "x7", "active"])),
                &["idx_resources_live_name (kind=? AND name=?)"],
            ),
            (
                (USAGE_SINCE.to_owned(), owned(&["org_1", late])),
                &["idx_usage_org_time (org_id=? AND created_at>?)"],
            ),
            (
                (counts.to_owned(), owned(&[late])),
                &[
                    "idx_usage_time (kind=? AND created_at>?)",
                    "idx_usage_unpriced (kind=? AND deleted_at=?)",
                ],
            ),
            (
                (actors.to_owned(), owned(&["org_1", "proj_1", "x7"])),
                &["idx_actor_external (project_id=? AND <expr>=?)"],
            ),
            (
                (timeline::LATEST_CHECKPOINT.to_owned(), owned(&["agent"])),
                &["idx_agent_context_checkpoint (agent_id=?)"],
            ),
        ];
        for ((sql, values), expected) in cases {
            let plan: Vec<String> = match &store.backend {
                SqlBackend::Sqlite(p) => {
                    let explain = format!("EXPLAIN QUERY PLAN {sql}");
                    let mut query = sqlx::query(AssertSqlSafe(explain));
                    for value in values {
                        query = query.bind(value);
                    }
                    let rows = query.fetch_all(p).await.unwrap();
                    rows.iter().map(|row| row.get("detail")).collect()
                }
                SqlBackend::Postgres(p) => {
                    let mut tx = p.begin().await.unwrap();
                    sqlx::query("SET LOCAL enable_seqscan = off")
                        .execute(&mut *tx)
                        .await
                        .unwrap();
                    let mut query = sqlx::query_scalar(AssertSqlSafe(format!("EXPLAIN {sql}")));
                    for value in values {
                        query = query.bind(value);
                    }
                    query.fetch_all(&mut *tx).await.unwrap()
                }
            };
            let plan = plan.join("\n");
            for index in expected {
                // PostgreSQL does not print the matched columns after the name.
                let index = if sqlite {
                    index
                } else {
                    index.split(' ').next().unwrap()
                };
                assert!(plan.contains(index), "{index} not used by {sql}\n{plan}");
            }
        }
    }

    #[tokio::test]
    async fn scoped_reads_use_their_indexes() {
        let store = UnifiedSqlStore::connect("sqlite::memory:").await.unwrap();
        assert_plans(&store).await;
    }

    #[tokio::test]
    #[ignore = "requires COBORDUM_TEST_POSTGRES_URL"]
    async fn postgres_scoped_reads_use_their_indexes_across_pools() {
        let base = std::env::var("COBORDUM_TEST_POSTGRES_URL").unwrap();
        let admin = PgPool::connect(&base).await.unwrap();
        let schema = format!("plan_test_{}", Uuid::new_v4().simple());
        sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .unwrap();
        let mut url = url::Url::parse(&base).unwrap();
        url.query_pairs_mut()
            .append_pair("options[search_path]", &schema);
        let store = UnifiedSqlStore::connect(url.as_str()).await.unwrap();
        let pool = store.pg_pool().unwrap();
        // Enough rows for the planner to prefer the most selective index.
        for sql in [
            "INSERT INTO resources (kind,id,org_id,project_id,parent_id,name,state,payload,created_at,updated_at)
             SELECT k, k||n, 'org_'||n%5, 'proj_'||n%5, 'x'||n, 'x'||n, 'active',
                '{\"external_id\":\"x'||n||'\",\"effective_usd\":\"0\"}',
                '2026-01-01T00:00:00.'||lpad(n::text,9,'0')||'Z', '2026-01-01T00:00:00.000000000Z'
             FROM generate_series(1,5000) n, unnest(ARRAY['actor','model_usage_record']) k",
            "INSERT INTO agent_events SELECT 'agent', n, 'turn', 'model_output', '{}', '' FROM generate_series(1,5000) n",
            "ANALYZE resources",
            "ANALYZE agent_events",
        ] {
            sqlx::query(sql).execute(pool).await.unwrap();
        }
        assert_plans(&store).await;
        // A replica that starts must not wait for a running write, or both
        // could block each other.
        let mut writer = pool.begin().await.unwrap();
        for sql in [
            "UPDATE resources SET name = name WHERE id = 'actor1'",
            "INSERT INTO agent_events VALUES ('agent', 5001, 'turn', 'model_output', '{}', '')",
        ] {
            sqlx::query(sql).execute(&mut *writer).await.unwrap();
        }
        // An event without a stream position makes only `migrate` lock writers out.
        sqlx::query("INSERT INTO agent_event_stream VALUES ('agent', 1, 'agent', 1)")
            .execute(pool)
            .await
            .unwrap();
        tokio::time::timeout(
            StdDuration::from_secs(5),
            UnifiedSqlStore::connect(url.as_str()),
        )
        .await
        .expect("start waits for a writer")
        .unwrap();
        writer.rollback().await.unwrap();
        // Tables of another schema in the search path belong to someone else.
        let second = format!("\"{schema}.Second\"");
        sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA {second}")))
            .execute(&admin)
            .await
            .unwrap();
        let mut url = url::Url::parse(&base).unwrap();
        url.query_pairs_mut()
            .append_pair("options[search_path]", &format!("{second},{schema}"));
        let store = UnifiedSqlStore::connect(url.as_str()).await.unwrap();
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM resources")
            .fetch_one(store.pg_pool().unwrap())
            .await
            .unwrap();
        assert_eq!(rows, 0);
        sqlx::query(AssertSqlSafe(format!(
            "DROP SCHEMA {second}, {schema} CASCADE"
        )))
        .execute(&admin)
        .await
        .unwrap();
    }
}
