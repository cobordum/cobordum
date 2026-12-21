use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use cobordum_domain::audit::{AuditCheckpoint, AuditEntry, AuditRecordInput};
use cobordum_domain::error::DomainResult;
use cobordum_domain::events::AgentEvent;
use cobordum_domain::public_id::PublicId;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Generic JSON-indexed repository record enabling clean CRUD across all 84 Cobordum tables
/// while keeping strict strongly-typed relational tables for hot paths (identity, RBAC,
/// agents, events, execution head, tool_calls, interactions, memory files, blobs, audit chain).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredResource {
    pub id: String,
    pub org_id: Option<String>,
    pub project_id: Option<String>,
    pub parent_id: Option<String>,
    pub kind: String,
    pub name: Option<String>,
    pub state: Option<String>,
    pub payload: serde_json::Value,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    pub deleted_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Segregated persistence port for generic tenant-scoped resources (orgs, projects, configs,
/// profiles, model providers, models, grants, skills, webhooks, otel exporters, budgets, crons,
/// integrations, machines, pools, processes, artifacts metadata, actors, invitations, tokens).
#[async_trait]
pub trait ResourceStorePort: Send + Sync {
    async fn upsert(&self, rec: StoredResource) -> DomainResult<()>;
    async fn get(&self, kind: &str, id: &str) -> DomainResult<Option<StoredResource>>;
    async fn list(
        &self,
        kind: &str,
        org_id: Option<&str>,
        project_id: Option<&str>,
        parent_id: Option<&str>,
        include_deleted: bool,
    ) -> DomainResult<Vec<StoredResource>>;
    async fn soft_delete(&self, kind: &str, id: &str) -> DomainResult<bool>;
    async fn hard_delete(&self, kind: &str, id: &str) -> DomainResult<bool>;
    async fn find_by_name(
        &self,
        kind: &str,
        org_id: Option<&str>,
        project_id: Option<&str>,
        name: &str,
    ) -> DomainResult<Option<StoredResource>>;
    async fn list_by_state(
        &self,
        kind: &str,
        state: &str,
        limit: usize,
    ) -> DomainResult<Vec<StoredResource>> {
        let rows = self.list(kind, None, None, None, false).await?;
        Ok(rows
            .into_iter()
            .filter(|r| r.state.as_deref() == Some(state))
            .take(limit)
            .collect())
    }
    /// Atomically transitions `state` from `from_state` to `to_state` for a non-deleted resource.
    /// Returns `Ok(true)` if the row matched `from_state` and was updated, `Ok(false)` otherwise.
    async fn transition_state(
        &self,
        kind: &str,
        id: &str,
        from_state: &str,
        to_state: &str,
        updated_at: DateTime<Utc>,
    ) -> DomainResult<bool> {
        let Some(mut rec) = self.get(kind, id).await? else {
            return Ok(false);
        };
        if rec.deleted_at.is_some() || rec.state.as_deref() != Some(from_state) {
            return Ok(false);
        }
        rec.state = Some(to_state.to_owned());
        rec.updated_at = updated_at;
        self.upsert(rec).await?;
        Ok(true)
    }
}

/// Segregated persistence port for append-only agent event logs & durable execution state.
#[async_trait]
pub trait AgentEventStorePort: Send + Sync {
    async fn append_event(&self, event: &AgentEvent) -> DomainResult<i64>;
    async fn list_events(
        &self,
        agent_id: PublicId,
        after_sequence: i64,
        limit: usize,
    ) -> DomainResult<Vec<AgentEvent>>;
    async fn list_turn_events(
        &self,
        agent_id: PublicId,
        turn_id: PublicId,
    ) -> DomainResult<Vec<AgentEvent>>;
    async fn next_sequence(&self, agent_id: PublicId) -> DomainResult<i64>;
    async fn try_acquire_runtime_lock(
        &self,
        agent_id: PublicId,
        worker_id: &str,
        lease_seconds: i64,
    ) -> DomainResult<Option<Uuid>>;
    async fn renew_runtime_lock(
        &self,
        agent_id: PublicId,
        lock_id: Uuid,
        lease_seconds: i64,
    ) -> DomainResult<bool>;
    async fn release_runtime_lock(&self, agent_id: PublicId, lock_id: Uuid) -> DomainResult<()>;
    async fn reap_expired_runtime_locks(&self) -> DomainResult<usize>;
    async fn request_cancel_runtime_lock(&self, _agent_id: PublicId) -> DomainResult<()> {
        Ok(())
    }
}

/// Segregated Blob storage port (DB-backed by default for zero-S3 K8s/local; optional S3 adapter).
#[async_trait]
pub trait BlobStorePort: Send + Sync {
    async fn put_blob(&self, key: &str, content: Bytes) -> DomainResult<String>;
    async fn get_blob(&self, key: &str) -> DomainResult<Option<(Bytes, String)>>;
    async fn delete_blob(&self, key: &str) -> DomainResult<()>;
}

/// Segregated Virtual Memory Store port (DB-backed virtual FS eliminating RWX PVC/NFS in K8s!).
#[async_trait]
pub trait MemoryFileStorePort: Send + Sync {
    async fn list_files(
        &self,
        store_id: PublicId,
        prefix: Option<&str>,
    ) -> DomainResult<Vec<(String, i64, String, chrono::DateTime<chrono::Utc>)>>;
    async fn read_file(
        &self,
        store_id: PublicId,
        path: &str,
    ) -> DomainResult<Option<(Bytes, String)>>;
    async fn write_file(
        &self,
        store_id: PublicId,
        path: &str,
        content: Bytes,
        digest: &str,
    ) -> DomainResult<()>;
    async fn delete_file(&self, store_id: PublicId, path: &str) -> DomainResult<bool>;
    async fn purge_store(&self, store_id: PublicId) -> DomainResult<usize>;
}

/// Segregated Tamper-Evident Audit Ledger port (append-only SHA3-256 hash chain + PQC checkpoints).
#[async_trait]
pub trait AuditLogPort: Send + Sync {
    async fn append(&self, input: AuditRecordInput) -> DomainResult<AuditEntry>;
    async fn list(
        &self,
        org_id: Option<PublicId>,
        after_sequence: u64,
        limit: usize,
    ) -> DomainResult<Vec<AuditEntry>>;
    async fn save_checkpoint(&self, cp: AuditCheckpoint) -> DomainResult<()>;
    async fn latest_checkpoint(&self) -> DomainResult<Option<AuditCheckpoint>>;
}

/// Database health & leader-election port (for K8s `/readyz` and `maintenance` HA).
#[async_trait]
pub trait ClusterHealthPort: Send + Sync {
    async fn ping(&self) -> DomainResult<()>;
    async fn try_advisory_leader_lock(&self, lock_name: &str) -> DomainResult<bool>;
}
