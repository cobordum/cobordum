//! Unified SQLx Storage Adapter supporting BOTH SQLite (zero-dependency local dev/testing)
//! AND PostgreSQL (production Kubernetes deployment — the ONLY stateful dependency required!).
//!
//! Eliminates Redis, S3/RustFS (default DB-backed blobs), and shared RWX NFS/EFS volumes
//! (DB-backed virtual memory stores).

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use cobordum_domain::audit::{
    AuditCategory, AuditCheckpoint, AuditEntry, AuditOutcome, AuditRecordInput, GENESIS_AUDIT_HASH,
};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::events::AgentEvent;
use cobordum_domain::memory::content_digest;
use cobordum_domain::public_id::PublicId;
use cobordum_ports::storage::{
    AgentEventStorePort, AuditLogPort, BlobStorePort, ClusterHealthPort, MemoryFileStorePort,
    ResourceStorePort, StoredResource,
};
use sqlx::postgres::PgPoolOptions;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{PgPool, Row, SqlitePool};
use std::str::FromStr;
use tokio::sync::Mutex;
use uuid::Uuid;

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

impl UnifiedSqlStore {
    /// Connects to either `sqlite://...` (or `:memory:`) or `postgres://...` and runs embedded migrations.
    pub async fn connect(database_url: &str) -> DomainResult<Self> {
        let instance_id = Uuid::new_v4().to_string();
        if database_url.starts_with("postgres://") || database_url.starts_with("postgresql://") {
            let pool = PgPoolOptions::new()
                .max_connections(32)
                .connect(database_url)
                .await
                .map_err(|e| DomainError::internal(format!("postgres connect failed: {e}")))?;
            let store = Self {
                backend: SqlBackend::Postgres(pool),
                audit_append_lock: Mutex::new(()),
                instance_id,
            };
            store.migrate().await?;
            Ok(store)
        } else {
            let opts = SqliteConnectOptions::from_str(database_url)
                .map_err(|e| DomainError::internal(format!("invalid sqlite url: {e}")))?
                .create_if_missing(true)
                .foreign_keys(true);
            let pool = SqlitePoolOptions::new()
                .max_connections(if database_url.contains(":memory:") { 1 } else { 16 })
                .connect_with(opts)
                .await
                .map_err(|e| DomainError::internal(format!("sqlite connect failed: {e}")))?;
            let store = Self {
                backend: SqlBackend::Sqlite(pool),
                audit_append_lock: Mutex::new(()),
                instance_id,
            };
            store.migrate().await?;
            Ok(store)
        }
    }

    pub fn pg_pool(&self) -> Option<&PgPool> {
        match &self.backend {
            SqlBackend::Postgres(p) => Some(p),
            SqlBackend::Sqlite(_) => None,
        }
    }

    /// Idempotent schema migration supporting both SQLite and PostgreSQL cleanly.
    pub async fn migrate(&self) -> DomainResult<()> {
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

        for sql in stmts {
            match &self.backend {
                SqlBackend::Sqlite(p) => {
                    sqlx::query(sql)
                        .execute(p)
                        .await
                        .map_err(|e| DomainError::internal(format!("sqlite migration error: {e}")))?;
                }
                SqlBackend::Postgres(p) => {
                    sqlx::query(sql)
                        .execute(p)
                        .await
                        .map_err(|e| DomainError::internal(format!("postgres migration error: {e}")))?;
                }
            }
        }
        Ok(())
    }
}

fn parse_dt(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn row_to_resource_sqlite(row: &sqlx::sqlite::SqliteRow) -> DomainResult<StoredResource> {
    let payload_str: String = row.get("payload");
    let payload: serde_json::Value = serde_json::from_str(&payload_str)
        .map_err(|e| DomainError::internal(format!("invalid json payload: {e}")))?;
    let created_str: String = row.get("created_at");
    let updated_str: String = row.get("updated_at");
    let deleted_str: Option<String> = row.get("deleted_at");
    Ok(StoredResource {
        id: row.get("id"),
        org_id: row.get("org_id"),
        project_id: row.get("project_id"),
        parent_id: row.get("parent_id"),
        kind: row.get("kind"),
        name: row.get("name"),
        state: row.get("state"),
        payload,
        created_at: parse_dt(&created_str),
        updated_at: parse_dt(&updated_str),
        deleted_at: deleted_str.as_deref().map(parse_dt),
    })
}

fn row_to_resource_pg(row: &sqlx::postgres::PgRow) -> DomainResult<StoredResource> {
    let payload_str: String = row.get("payload");
    let payload: serde_json::Value = serde_json::from_str(&payload_str)
        .map_err(|e| DomainError::internal(format!("invalid json payload: {e}")))?;
    let created_str: String = row.get("created_at");
    let updated_str: String = row.get("updated_at");
    let deleted_str: Option<String> = row.get("deleted_at");
    Ok(StoredResource {
        id: row.get("id"),
        org_id: row.get("org_id"),
        project_id: row.get("project_id"),
        parent_id: row.get("parent_id"),
        kind: row.get("kind"),
        name: row.get("name"),
        state: row.get("state"),
        payload,
        created_at: parse_dt(&created_str),
        updated_at: parse_dt(&updated_str),
        deleted_at: deleted_str.as_deref().map(parse_dt),
    })
}

#[async_trait]
impl ResourceStorePort for UnifiedSqlStore {
    async fn upsert(&self, rec: StoredResource) -> DomainResult<()> {
        let payload_str = serde_json::to_string(&rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let created = rec.created_at.to_rfc3339();
        let updated = rec.updated_at.to_rfc3339();
        let deleted = rec.deleted_at.map(|d| d.to_rfc3339());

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
                .map_err(|e| DomainError::internal(e.to_string()))?;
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
                .map_err(|e| DomainError::internal(e.to_string()))?;
            }
        }
        Ok(())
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
                .map_err(|e| DomainError::internal(e.to_string()))?;
                row.as_ref().map(row_to_resource_sqlite).transpose()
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
                .map_err(|e| DomainError::internal(e.to_string()))?;
                row.as_ref().map(row_to_resource_pg).transpose()
            }
        }
    }

    async fn list(
        &self,
        kind: &str,
        org_id: Option<&str>,
        project_id: Option<&str>,
        parent_id: Option<&str>,
        include_deleted: bool,
    ) -> DomainResult<Vec<StoredResource>> {
        // Push all tenant/scope filters directly into SQL WHERE clauses (zero cross-tenant full table scans!)
        match &self.backend {
            SqlBackend::Sqlite(p) => {
                let rows = sqlx::query(
                    "SELECT kind, id, org_id, project_id, parent_id, name, state, payload, created_at, updated_at, deleted_at
                     FROM resources
                     WHERE kind = ?1
                       AND (?2 IS NULL OR org_id = ?2)
                       AND (?3 IS NULL OR project_id = ?3)
                       AND (?4 IS NULL OR parent_id = ?4)
                       AND (?5 = 1 OR deleted_at IS NULL)
                     ORDER BY created_at ASC",
                )
                .bind(kind)
                .bind(org_id)
                .bind(project_id)
                .bind(parent_id)
                .bind(i32::from(include_deleted))
                .fetch_all(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
                rows.iter().map(row_to_resource_sqlite).collect()
            }
            SqlBackend::Postgres(p) => {
                let rows = sqlx::query(
                    "SELECT kind, id, org_id, project_id, parent_id, name, state, payload, created_at, updated_at, deleted_at
                     FROM resources
                     WHERE kind = $1
                       AND ($2::TEXT IS NULL OR org_id = $2)
                       AND ($3::TEXT IS NULL OR project_id = $3)
                       AND ($4::TEXT IS NULL OR parent_id = $4)
                       AND ($5 OR deleted_at IS NULL)
                     ORDER BY created_at ASC",
                )
                .bind(kind)
                .bind(org_id)
                .bind(project_id)
                .bind(parent_id)
                .bind(include_deleted)
                .fetch_all(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
                rows.iter().map(row_to_resource_pg).collect()
            }
        }
    }

    async fn soft_delete(&self, kind: &str, id: &str) -> DomainResult<bool> {
        let now = Utc::now().to_rfc3339();
        let affected = match &self.backend {
            SqlBackend::Sqlite(p) => sqlx::query(
                "UPDATE resources SET deleted_at = ?1, updated_at = ?1 WHERE kind = ?2 AND id = ?3 AND deleted_at IS NULL",
            )
            .bind(&now)
            .bind(kind)
            .bind(id)
            .execute(p)
            .await
            .map_err(|e| DomainError::internal(e.to_string()))?
            .rows_affected(),
            SqlBackend::Postgres(p) => sqlx::query(
                "UPDATE resources SET deleted_at = $1, updated_at = $1 WHERE kind = $2 AND id = $3 AND deleted_at IS NULL",
            )
            .bind(&now)
            .bind(kind)
            .bind(id)
            .execute(p)
            .await
            .map_err(|e| DomainError::internal(e.to_string()))?
            .rows_affected(),
        };
        Ok(affected > 0)
    }

    async fn hard_delete(&self, kind: &str, id: &str) -> DomainResult<bool> {
        let affected = match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query("DELETE FROM resources WHERE kind = ?1 AND id = ?2")
                    .bind(kind)
                    .bind(id)
                    .execute(p)
                    .await
                    .map_err(|e| DomainError::internal(e.to_string()))?
                    .rows_affected()
            }
            SqlBackend::Postgres(p) => {
                sqlx::query("DELETE FROM resources WHERE kind = $1 AND id = $2")
                    .bind(kind)
                    .bind(id)
                    .execute(p)
                    .await
                    .map_err(|e| DomainError::internal(e.to_string()))?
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
        let items = ResourceStorePort::list(self, kind, org_id, project_id, None, false).await?;
        Ok(items.into_iter().find(|r| r.name.as_deref() == Some(name)))
    }
}

#[async_trait]
impl AgentEventStorePort for UnifiedSqlStore {
    async fn append_event(&self, event: &AgentEvent) -> DomainResult<i64> {
        let agent_id = event.agent_id.encode();
        let turn_id = event.turn_id.encode();
        let kind = serde_json::to_string(&event.event_kind)
            .unwrap_or_default()
            .trim_matches('"')
            .to_owned();
        let payload = serde_json::to_string(event)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let created = event.created_at.to_rfc3339();

        match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query(
                    "INSERT INTO agent_events (agent_id, sequence, turn_id, event_kind, payload, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .bind(&agent_id)
                .bind(event.sequence)
                .bind(&turn_id)
                .bind(&kind)
                .bind(&payload)
                .bind(&created)
                .execute(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
            }
            SqlBackend::Postgres(p) => {
                sqlx::query(
                    "INSERT INTO agent_events (agent_id, sequence, turn_id, event_kind, payload, created_at)
                     VALUES ($1, $2, $3, $4, $5, $6)",
                )
                .bind(&agent_id)
                .bind(event.sequence)
                .bind(&turn_id)
                .bind(&kind)
                .bind(&payload)
                .bind(&created)
                .execute(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
            }
        }
        Ok(event.sequence)
    }

    async fn list_events(
        &self,
        agent_id: PublicId,
        after_sequence: i64,
        limit: usize,
    ) -> DomainResult<Vec<AgentEvent>> {
        let aid = agent_id.encode();
        let lim = limit.clamp(1, 500) as i64;
        let payloads: Vec<String> = match &self.backend {
            SqlBackend::Sqlite(p) => {
                let rows = sqlx::query(
                    "SELECT payload FROM agent_events WHERE agent_id = ?1 AND sequence > ?2 ORDER BY sequence ASC LIMIT ?3",
                )
                .bind(&aid)
                .bind(after_sequence)
                .bind(lim)
                .fetch_all(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
                rows.into_iter().map(|r| r.get("payload")).collect()
            }
            SqlBackend::Postgres(p) => {
                let rows = sqlx::query(
                    "SELECT payload FROM agent_events WHERE agent_id = $1 AND sequence > $2 ORDER BY sequence ASC LIMIT $3",
                )
                .bind(&aid)
                .bind(after_sequence)
                .bind(lim)
                .fetch_all(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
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
                .map_err(|e| DomainError::internal(e.to_string()))?;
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
                .map_err(|e| DomainError::internal(e.to_string()))?;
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
                    .map_err(|e| DomainError::internal(e.to_string()))?
            }
            SqlBackend::Postgres(p) => {
                sqlx::query_scalar("SELECT MAX(sequence) FROM agent_events WHERE agent_id = $1")
                    .bind(&aid)
                    .fetch_one(p)
                    .await
                    .map_err(|e| DomainError::internal(e.to_string()))?
            }
        };
        Ok(max_seq.unwrap_or(0) + 1)
    }

    async fn try_acquire_runtime_lock(
        &self,
        agent_id: PublicId,
        worker_id: &str,
        lease_seconds: i64,
    ) -> DomainResult<Option<Uuid>> {
        let _ = self.reap_expired_runtime_locks().await;
        let lock_id = Uuid::now_v7();
        let aid = agent_id.encode();
        let lid = lock_id.to_string();
        let exp = (Utc::now() + Duration::seconds(lease_seconds)).to_rfc3339();
        let affected = match &self.backend {
            SqlBackend::Sqlite(p) => sqlx::query(
                "INSERT OR IGNORE INTO agent_runtime_locks (agent_id, lock_id, worker_id, lease_expires_at)
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .bind(&aid)
            .bind(&lid)
            .bind(worker_id)
            .bind(&exp)
            .execute(p)
            .await
            .map_err(|e| DomainError::internal(e.to_string()))?
            .rows_affected(),
            SqlBackend::Postgres(p) => sqlx::query(
                "INSERT INTO agent_runtime_locks (agent_id, lock_id, worker_id, lease_expires_at)
                 VALUES ($1, $2, $3, $4) ON CONFLICT (agent_id) DO NOTHING",
            )
            .bind(&aid)
            .bind(&lid)
            .bind(worker_id)
            .bind(&exp)
            .execute(p)
            .await
            .map_err(|e| DomainError::internal(e.to_string()))?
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
        let exp = (Utc::now() + Duration::seconds(lease_seconds)).to_rfc3339();
        let affected = match &self.backend {
            SqlBackend::Sqlite(p) => sqlx::query(
                "UPDATE agent_runtime_locks SET lease_expires_at = ?1 WHERE agent_id = ?2 AND lock_id = ?3 AND cancel_requested_at IS NULL",
            )
            .bind(&exp)
            .bind(&aid)
            .bind(&lid)
            .execute(p)
            .await
            .map_err(|e| DomainError::internal(e.to_string()))?
            .rows_affected(),
            SqlBackend::Postgres(p) => sqlx::query(
                "UPDATE agent_runtime_locks SET lease_expires_at = $1 WHERE agent_id = $2 AND lock_id = $3 AND cancel_requested_at IS NULL",
            )
            .bind(&exp)
            .bind(&aid)
            .bind(&lid)
            .execute(p)
            .await
            .map_err(|e| DomainError::internal(e.to_string()))?
            .rows_affected(),
        };
        Ok(affected > 0)
    }

    async fn release_runtime_lock(&self, agent_id: PublicId, lock_id: Uuid) -> DomainResult<()> {
        let aid = agent_id.encode();
        let lid = lock_id.to_string();
        match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query(
                    "DELETE FROM agent_runtime_locks WHERE agent_id = ?1 AND lock_id = ?2",
                )
                .bind(&aid)
                .bind(&lid)
                .execute(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
            }
            SqlBackend::Postgres(p) => {
                sqlx::query(
                    "DELETE FROM agent_runtime_locks WHERE agent_id = $1 AND lock_id = $2",
                )
                .bind(&aid)
                .bind(&lid)
                .execute(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
            }
        }
        Ok(())
    }

    async fn reap_expired_runtime_locks(&self) -> DomainResult<usize> {
        let now = Utc::now().to_rfc3339();
        let affected = match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query("DELETE FROM agent_runtime_locks WHERE lease_expires_at < ?1")
                    .bind(&now)
                    .execute(p)
                    .await
                    .map_err(|e| DomainError::internal(e.to_string()))?
                    .rows_affected()
            }
            SqlBackend::Postgres(p) => {
                sqlx::query("DELETE FROM agent_runtime_locks WHERE lease_expires_at < $1")
                    .bind(&now)
                    .execute(p)
                    .await
                    .map_err(|e| DomainError::internal(e.to_string()))?
                    .rows_affected()
            }
        };
        Ok(affected as usize)
    }
}

#[async_trait]
impl BlobStorePort for UnifiedSqlStore {
    async fn put_blob(&self, key: &str, content: Bytes) -> DomainResult<String> {
        let digest = content_digest(&content);
        let now = Utc::now().to_rfc3339();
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
                .map_err(|e| DomainError::internal(e.to_string()))?;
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
                .map_err(|e| DomainError::internal(e.to_string()))?;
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
                    .map_err(|e| DomainError::internal(e.to_string()))?;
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
                    .map_err(|e| DomainError::internal(e.to_string()))?;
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
                    .map_err(|e| DomainError::internal(e.to_string()))?;
            }
            SqlBackend::Postgres(p) => {
                sqlx::query("DELETE FROM blobs WHERE key = $1")
                    .bind(key)
                    .execute(p)
                    .await
                    .map_err(|e| DomainError::internal(e.to_string()))?;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl MemoryFileStorePort for UnifiedSqlStore {
    async fn list_files(
        &self,
        store_id: PublicId,
        prefix: Option<&str>,
    ) -> DomainResult<Vec<(String, i64, String, DateTime<Utc>)>> {
        let sid = store_id.encode();
        let rows: Vec<(String, i64, String, String)> = match &self.backend {
            SqlBackend::Sqlite(p) => {
                let res = sqlx::query(
                    "SELECT path, size_bytes, digest, updated_at FROM memory_files WHERE store_id = ?1 ORDER BY path ASC",
                )
                .bind(&sid)
                .fetch_all(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
                res.into_iter()
                    .map(|r| {
                        (
                            r.get("path"),
                            r.get("size_bytes"),
                            r.get("digest"),
                            r.get("updated_at"),
                        )
                    })
                    .collect()
            }
            SqlBackend::Postgres(p) => {
                let res = sqlx::query(
                    "SELECT path, size_bytes, digest, updated_at FROM memory_files WHERE store_id = $1 ORDER BY path ASC",
                )
                .bind(&sid)
                .fetch_all(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
                res.into_iter()
                    .map(|r| {
                        (
                            r.get("path"),
                            r.get("size_bytes"),
                            r.get("digest"),
                            r.get("updated_at"),
                        )
                    })
                    .collect()
            }
        };
        Ok(rows
            .into_iter()
            .filter(|(p, _, _, _)| prefix.is_none_or(|pre| p.starts_with(pre)))
            .map(|(p, sz, dg, ts)| (p, sz, dg, parse_dt(&ts)))
            .collect())
    }

    async fn read_file(&self, store_id: PublicId, path: &str) -> DomainResult<Option<(Bytes, String)>> {
        let sid = store_id.encode();
        match &self.backend {
            SqlBackend::Sqlite(p) => {
                let row = sqlx::query(
                    "SELECT content, digest FROM memory_files WHERE store_id = ?1 AND path = ?2",
                )
                .bind(&sid)
                .bind(path)
                .fetch_optional(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
                Ok(row.map(|r| {
                    let b: Vec<u8> = r.get("content");
                    (Bytes::from(b), r.get("digest"))
                }))
            }
            SqlBackend::Postgres(p) => {
                let row = sqlx::query(
                    "SELECT content, digest FROM memory_files WHERE store_id = $1 AND path = $2",
                )
                .bind(&sid)
                .bind(path)
                .fetch_optional(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
                Ok(row.map(|r| {
                    let b: Vec<u8> = r.get("content");
                    (Bytes::from(b), r.get("digest"))
                }))
            }
        }
    }

    async fn write_file(
        &self,
        store_id: PublicId,
        path: &str,
        content: Bytes,
        digest: &str,
    ) -> DomainResult<()> {
        let sid = store_id.encode();
        let sz = content.len() as i64;
        let now = Utc::now().to_rfc3339();
        let raw = content.to_vec();
        match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query(
                    "INSERT INTO memory_files (store_id, path, content, size_bytes, digest, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(store_id, path) DO UPDATE SET
                        content = excluded.content,
                        size_bytes = excluded.size_bytes,
                        digest = excluded.digest,
                        updated_at = excluded.updated_at",
                )
                .bind(&sid)
                .bind(path)
                .bind(&raw)
                .bind(sz)
                .bind(digest)
                .bind(&now)
                .execute(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
            }
            SqlBackend::Postgres(p) => {
                sqlx::query(
                    "INSERT INTO memory_files (store_id, path, content, size_bytes, digest, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6)
                     ON CONFLICT(store_id, path) DO UPDATE SET
                        content = excluded.content,
                        size_bytes = excluded.size_bytes,
                        digest = excluded.digest,
                        updated_at = excluded.updated_at",
                )
                .bind(&sid)
                .bind(path)
                .bind(&raw)
                .bind(sz)
                .bind(digest)
                .bind(&now)
                .execute(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
            }
        }
        Ok(())
    }

    async fn delete_file(&self, store_id: PublicId, path: &str) -> DomainResult<bool> {
        let sid = store_id.encode();
        let affected = match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query("DELETE FROM memory_files WHERE store_id = ?1 AND path = ?2")
                    .bind(&sid)
                    .bind(path)
                    .execute(p)
                    .await
                    .map_err(|e| DomainError::internal(e.to_string()))?
                    .rows_affected()
            }
            SqlBackend::Postgres(p) => {
                sqlx::query("DELETE FROM memory_files WHERE store_id = $1 AND path = $2")
                    .bind(&sid)
                    .bind(path)
                    .execute(p)
                    .await
                    .map_err(|e| DomainError::internal(e.to_string()))?
                    .rows_affected()
            }
        };
        Ok(affected > 0)
    }

    async fn purge_store(&self, store_id: PublicId) -> DomainResult<usize> {
        let sid = store_id.encode();
        let affected = match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query("DELETE FROM memory_files WHERE store_id = ?1")
                    .bind(&sid)
                    .execute(p)
                    .await
                    .map_err(|e| DomainError::internal(e.to_string()))?
                    .rows_affected()
            }
            SqlBackend::Postgres(p) => {
                sqlx::query("DELETE FROM memory_files WHERE store_id = $1")
                    .bind(&sid)
                    .execute(p)
                    .await
                    .map_err(|e| DomainError::internal(e.to_string()))?
                    .rows_affected()
            }
        };
        Ok(affected as usize)
    }
}

#[async_trait]
impl AuditLogPort for UnifiedSqlStore {
    async fn append(&self, input: AuditRecordInput) -> DomainResult<AuditEntry> {
        let _guard = self.audit_append_lock.lock().await;

        match &self.backend {
            SqlBackend::Sqlite(p) => {
                let tip: Option<(i64, String)> = sqlx::query(
                    "SELECT sequence, entry_hash FROM audit_entries ORDER BY sequence DESC LIMIT 1",
                )
                .fetch_optional(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?
                .map(|r| (r.get("sequence"), r.get("entry_hash")));

                let (next_seq, prev_hash) = match tip {
                    Some((s, h)) => ((s as u64) + 1, h),
                    None => (1u64, GENESIS_AUDIT_HASH.to_owned()),
                };
                let entry = AuditEntry::chain_next(next_seq, prev_hash, input);
                let cat = serde_json::to_string(&entry.category).unwrap_or_default();
                let out = serde_json::to_string(&entry.outcome).unwrap_or_default();
                let det = serde_json::to_string(&entry.details).unwrap_or_else(|_| "{}".to_owned());
                let ts = entry
                    .occurred_at
                    .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
                sqlx::query(
                    "INSERT INTO audit_entries (sequence, org_id, project_id, actor_id, category, action, resource_id, outcome, trace_id, sandbox_zone, details, occurred_at, prev_hash, entry_hash)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                )
                .bind(entry.sequence as i64)
                .bind(entry.org_id.map(|id| id.encode()))
                .bind(entry.project_id.map(|id| id.encode()))
                .bind(entry.actor_id.map(|id| id.encode()))
                .bind(&cat)
                .bind(&entry.action)
                .bind(&entry.resource_id)
                .bind(&out)
                .bind(&entry.trace_id)
                .bind(&entry.sandbox_zone)
                .bind(&det)
                .bind(&ts)
                .bind(&entry.prev_hash)
                .bind(&entry.entry_hash)
                .execute(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
                Ok(entry)
            }
            SqlBackend::Postgres(p) => {
                // Multi-pod serialized audit chain append via transaction-scoped PG advisory lock!
                let mut tx = p
                    .begin()
                    .await
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                sqlx::query("SELECT pg_advisory_xact_lock(739182645)")
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                let tip: Option<(i64, String)> = sqlx::query(
                    "SELECT sequence, entry_hash FROM audit_entries ORDER BY sequence DESC LIMIT 1",
                )
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?
                .map(|r| (r.get("sequence"), r.get("entry_hash")));

                let (next_seq, prev_hash) = match tip {
                    Some((s, h)) => ((s as u64) + 1, h),
                    None => (1u64, GENESIS_AUDIT_HASH.to_owned()),
                };
                let entry = AuditEntry::chain_next(next_seq, prev_hash, input);
                let cat = serde_json::to_string(&entry.category).unwrap_or_default();
                let out = serde_json::to_string(&entry.outcome).unwrap_or_default();
                let det = serde_json::to_string(&entry.details).unwrap_or_else(|_| "{}".to_owned());
                let ts = entry
                    .occurred_at
                    .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
                sqlx::query(
                    "INSERT INTO audit_entries (sequence, org_id, project_id, actor_id, category, action, resource_id, outcome, trace_id, sandbox_zone, details, occurred_at, prev_hash, entry_hash)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
                )
                .bind(entry.sequence as i64)
                .bind(entry.org_id.map(|id| id.encode()))
                .bind(entry.project_id.map(|id| id.encode()))
                .bind(entry.actor_id.map(|id| id.encode()))
                .bind(&cat)
                .bind(&entry.action)
                .bind(&entry.resource_id)
                .bind(&out)
                .bind(&entry.trace_id)
                .bind(&entry.sandbox_zone)
                .bind(&det)
                .bind(&ts)
                .bind(&entry.prev_hash)
                .bind(&entry.entry_hash)
                .execute(&mut *tx)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
                tx.commit()
                    .await
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                Ok(entry)
            }
        }
    }

    async fn list(
        &self,
        org_id: Option<PublicId>,
        after_sequence: u64,
        limit: usize,
    ) -> DomainResult<Vec<AuditEntry>> {
        let lim = limit.clamp(1, 5000) as i64;
        let org_str = org_id.map(|id| id.encode());
        let rows: Vec<AuditEntry> = match &self.backend {
            SqlBackend::Sqlite(p) => {
                let raw = sqlx::query(
                    "SELECT sequence, org_id, project_id, actor_id, category, action, resource_id, outcome, trace_id, sandbox_zone, details, occurred_at, prev_hash, entry_hash
                     FROM audit_entries
                     WHERE sequence > ?1 AND (?2 IS NULL OR org_id = ?2)
                     ORDER BY sequence ASC LIMIT ?3",
                )
                .bind(after_sequence as i64)
                .bind(org_str.as_deref())
                .bind(lim)
                .fetch_all(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
                raw.into_iter()
                    .map(|r| parse_audit_entry(
                        r.get("sequence"),
                        r.get("org_id"),
                        r.get("project_id"),
                        r.get("actor_id"),
                        r.get("category"),
                        r.get("action"),
                        r.get("resource_id"),
                        r.get("outcome"),
                        r.get("trace_id"),
                        r.get("sandbox_zone"),
                        r.get("details"),
                        r.get("occurred_at"),
                        r.get("prev_hash"),
                        r.get("entry_hash"),
                    ))
                    .collect::<DomainResult<Vec<_>>>()?
            }
            SqlBackend::Postgres(p) => {
                let raw = sqlx::query(
                    "SELECT sequence, org_id, project_id, actor_id, category, action, resource_id, outcome, trace_id, sandbox_zone, details, occurred_at, prev_hash, entry_hash
                     FROM audit_entries
                     WHERE sequence > $1 AND ($2::TEXT IS NULL OR org_id = $2)
                     ORDER BY sequence ASC LIMIT $3",
                )
                .bind(after_sequence as i64)
                .bind(org_str.as_deref())
                .bind(lim)
                .fetch_all(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
                raw.into_iter()
                    .map(|r| parse_audit_entry(
                        r.get("sequence"),
                        r.get("org_id"),
                        r.get("project_id"),
                        r.get("actor_id"),
                        r.get("category"),
                        r.get("action"),
                        r.get("resource_id"),
                        r.get("outcome"),
                        r.get("trace_id"),
                        r.get("sandbox_zone"),
                        r.get("details"),
                        r.get("occurred_at"),
                        r.get("prev_hash"),
                        r.get("entry_hash"),
                    ))
                    .collect::<DomainResult<Vec<_>>>()?
            }
        };
        Ok(rows)
    }

    async fn save_checkpoint(&self, cp: AuditCheckpoint) -> DomainResult<()> {
        let ts = cp.signed_at.to_rfc3339();
        match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query(
                    "INSERT OR REPLACE INTO audit_checkpoints (sequence, tip_hash, signed_at, signer_key_id, hybrid_signature_b64)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .bind(cp.sequence as i64)
                .bind(&cp.tip_hash)
                .bind(&ts)
                .bind(&cp.signer_key_id)
                .bind(&cp.hybrid_signature_b64)
                .execute(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
            }
            SqlBackend::Postgres(p) => {
                sqlx::query(
                    "INSERT INTO audit_checkpoints (sequence, tip_hash, signed_at, signer_key_id, hybrid_signature_b64)
                     VALUES ($1, $2, $3, $4, $5)
                     ON CONFLICT(sequence) DO UPDATE SET tip_hash = excluded.tip_hash, hybrid_signature_b64 = excluded.hybrid_signature_b64",
                )
                .bind(cp.sequence as i64)
                .bind(&cp.tip_hash)
                .bind(&ts)
                .bind(&cp.signer_key_id)
                .bind(&cp.hybrid_signature_b64)
                .execute(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
            }
        }
        Ok(())
    }

    async fn latest_checkpoint(&self) -> DomainResult<Option<AuditCheckpoint>> {
        match &self.backend {
            SqlBackend::Sqlite(p) => {
                let row = sqlx::query(
                    "SELECT sequence, tip_hash, signed_at, signer_key_id, hybrid_signature_b64
                     FROM audit_checkpoints ORDER BY sequence DESC LIMIT 1",
                )
                .fetch_optional(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
                Ok(row.map(|r| {
                    let seq: i64 = r.get("sequence");
                    let ts: String = r.get("signed_at");
                    AuditCheckpoint {
                        sequence: seq as u64,
                        tip_hash: r.get("tip_hash"),
                        signed_at: parse_dt(&ts),
                        signer_key_id: r.get("signer_key_id"),
                        hybrid_signature_b64: r.get("hybrid_signature_b64"),
                    }
                }))
            }
            SqlBackend::Postgres(p) => {
                let row = sqlx::query(
                    "SELECT sequence, tip_hash, signed_at, signer_key_id, hybrid_signature_b64
                     FROM audit_checkpoints ORDER BY sequence DESC LIMIT 1",
                )
                .fetch_optional(p)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
                Ok(row.map(|r| {
                    let seq: i64 = r.get("sequence");
                    let ts: String = r.get("signed_at");
                    AuditCheckpoint {
                        sequence: seq as u64,
                        tip_hash: r.get("tip_hash"),
                        signed_at: parse_dt(&ts),
                        signer_key_id: r.get("signer_key_id"),
                        hybrid_signature_b64: r.get("hybrid_signature_b64"),
                    }
                }))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_audit_entry(
    seq: i64,
    org_id: Option<String>,
    project_id: Option<String>,
    actor_id: Option<String>,
    category_str: String,
    action: String,
    resource_id: Option<String>,
    outcome_str: String,
    trace_id: Option<String>,
    sandbox_zone: Option<String>,
    details_str: String,
    occurred_at_str: String,
    prev_hash: String,
    entry_hash: String,
) -> DomainResult<AuditEntry> {
    let category: AuditCategory =
        serde_json::from_str(&category_str).unwrap_or(AuditCategory::System);
    let outcome: AuditOutcome =
        serde_json::from_str(&outcome_str).unwrap_or(AuditOutcome::Succeeded);
    let details: serde_json::Value =
        serde_json::from_str(&details_str).unwrap_or(serde_json::Value::Null);
    Ok(AuditEntry {
        sequence: seq as u64,
        org_id: org_id.as_deref().and_then(|s| PublicId::parse_any(s).ok()),
        project_id: project_id
            .as_deref()
            .and_then(|s| PublicId::parse_any(s).ok()),
        actor_id: actor_id
            .as_deref()
            .and_then(|s| PublicId::parse_any(s).ok()),
        category,
        action,
        resource_id,
        outcome,
        trace_id,
        sandbox_zone,
        details,
        occurred_at: parse_dt(&occurred_at_str),
        prev_hash,
        entry_hash,
    })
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
        let now_s = now.to_rfc3339();
        let exp_s = (now + Duration::seconds(30)).to_rfc3339();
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
                .map_err(|e| DomainError::internal(e.to_string()))?;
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
                .map_err(|e| DomainError::internal(e.to_string()))?;
                Ok(res.rows_affected() > 0)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cobordum_domain::audit::verify_audit_chain;
    use cobordum_domain::public_id::IdKind;

    #[tokio::test]
    async fn sqlite_storage_blobs_memory_and_audit_chain() {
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

        // Virtual memory files
        let ms = PublicId::new(IdKind::MemoryStore);
        store
            .write_file(ms, "notes/todo.md", Bytes::from_static(b"- ship"), "sha256:1")
            .await
            .unwrap();
        let files = store.list_files(ms, Some("notes/")).await.unwrap();
        assert_eq!(files.len(), 1);

        // Tamper-evident audit chain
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
    }
}
