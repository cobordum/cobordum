use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use cobordum_domain::audit::{AuditCheckpoint, AuditEntry, AuditRecordInput};
use cobordum_domain::error::DomainResult;
use cobordum_domain::events::{AgentEvent, EventPage, EventWindow, TurnPage, TurnWindow};
use cobordum_domain::factory_checkpoint::{FactoryRunPhase, FactoryRunSummary};
use cobordum_domain::public_id::PublicId;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A versioned or stateful resource. Events, locks, memory files, blobs and
/// audit records have their own storage interfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// An internal response belongs to exactly one pause. Its key is scoped
/// by the agent and input kind, separately from client idempotency keys.
pub fn response_input_key(turn_sequence: i64) -> String {
    format!("resume:{turn_sequence}")
}

/// Select only work that can still change. Responses are exclusive to
/// their pause, even after the body of an earlier response has expired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingInputs {
    Received,
    ReceivedAndScheduled,
    Response(i64),
}

/// A change to a live, received content input. Anchors must be in the
/// same agent and delivery group. Rank supports older numeric clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BacklogEdit {
    Front,
    Back,
    Before(PublicId),
    After(PublicId),
    Rank(i64),
    Promote,
    Demote,
}

/// Exclusive position in a resource queue ordered by its timestamp and ID.
pub type ResourceCursor = (DateTime<Utc>, String);

/// Installation-wide maintenance observations from a single read. A record
/// with an explicitly zero price is priced. Rows may contribute to both counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelUsageCounts {
    pub recent: u64,
    pub unpriced: u64,
}

/// Live records selected within a write transaction. Omitted fields are wildcards.
#[derive(Debug, Clone, Copy, Default)]
pub struct ResourceFilter<'a> {
    pub id: Option<&'a str>,
    pub org_id: Option<&'a str>,
    pub project_id: Option<&'a str>,
    pub parent_id: Option<&'a str>,
    pub state: Option<&'a str>,
    pub name: Option<&'a str>,
}

/// Status of one exact runtime lock generation. A canceled owner may
/// clean up its own turn, but may no longer publish results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeLeaseStatus {
    Active,
    CancelRequested,
    Lost,
}

/// A short, database-local transaction. Dropping it rolls back all changes.
/// Lock a common parent before validating its children, including absence
/// checks. Acquire multiple parents in a consistent order. Do not call other
/// ports or perform external I/O while holding a transaction.
#[async_trait]
pub trait ResourceWritePort: Send {
    /// Locks a live row until commit. A missing row does not confer a lock.
    async fn lock(&mut self, kind: &str, id: &str) -> DomainResult<Option<StoredResource>>;
    /// Lock the matching lease until commit, after locking the agent.
    /// Missing, replaced and expired generations are all lost. Check
    /// expiration after acquiring the lock, including any wait for its owner.
    async fn lock_runtime_lease(
        &mut self,
        agent_id: PublicId,
        lock_id: Uuid,
    ) -> DomainResult<RuntimeLeaseStatus>;
    /// Reads live rows without taking additional locks.
    async fn list(
        &mut self,
        kind: &str,
        filter: ResourceFilter<'_>,
    ) -> DomainResult<Vec<StoredResource>>;
    /// The same rows as [`ResourceStorePort::usage_since`], read after the
    /// locks that this transaction holds.
    async fn usage_since(
        &mut self,
        org: PublicId,
        since: Option<DateTime<Utc>>,
    ) -> DomainResult<Vec<StoredResource>>;
    /// Live actors in this exact scope that may have this external ID, in ID
    /// order. The caller must compare the complete identity of each candidate.
    async fn actors_by_external_id(
        &mut self,
        org: PublicId,
        project: PublicId,
        external_id: &str,
    ) -> DomainResult<Vec<StoredResource>>;
    /// Under the agent lock, return live unfinished calls from every
    /// turn and completed calls from this turn, in ID order. Staged
    /// updates are visible. A missing state is conservatively unfinished.
    async fn continuation_calls(
        &mut self,
        org: PublicId,
        project: PublicId,
        agent: PublicId,
        turn: PublicId,
    ) -> DomainResult<Vec<StoredResource>> {
        let mut rows = self
            .list(
                "tool_call",
                ResourceFilter {
                    org_id: Some(&org.encode()),
                    project_id: Some(&project.encode()),
                    parent_id: Some(&agent.encode()),
                    ..Default::default()
                },
            )
            .await?;
        let turn = turn.encode();
        rows.retain(|row| {
            row.state.as_deref() != Some("completed") || row.payload["turn_id"] == turn
        });
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(rows)
    }
    async fn insert(&mut self, row: &StoredResource) -> DomainResult<()>;
    /// Serialize a kind-wide live-name uniqueness check and the insert.
    async fn insert_unique_name(&mut self, row: &StoredResource) -> DomainResult<()>;
    /// Composite relationship IDs can be reused after removal within the
    /// exact same scope. An existing live binding always causes a conflict.
    async fn insert_binding(&mut self, row: &StoredResource) -> DomainResult<()>;
    /// Both replace and remove require the exact live snapshot.
    async fn replace(&mut self, prior: &StoredResource, next: &StoredResource) -> DomainResult<()>;
    async fn remove(&mut self, prior: &StoredResource, now: DateTime<Utc>) -> DomainResult<()>;
    /// Insert a never-used skill revision in the same commit as its metadata.
    /// The archive namespace must be shared with BlobStorePort. Implementations
    /// must co-locate these writes or supply equivalent atomicity across stores.
    async fn insert_skill_archive(
        &mut self,
        skill: PublicId,
        revision: PublicId,
        content: Bytes,
        created_at: DateTime<Utc>,
    ) -> DomainResult<String>;
    /// Insert immutable artifact bytes in the same commit as their metadata
    /// and referencing tool result or process mapping. Share the namespace
    /// used by BlobStorePort and return the digest of the inserted bytes.
    async fn insert_artifact_content(
        &mut self,
        artifact: PublicId,
        content: Bytes,
        created_at: DateTime<Utc>,
    ) -> DomainResult<String>;
    /// Read the exact head revision under the skill lock. Never read a different
    /// revision or acquire a second connection during an in-place Markdown edit.
    async fn read_skill_archive(
        &mut self,
        skill: PublicId,
        revision: PublicId,
        expected_digest: &str,
    ) -> DomainResult<Bytes>;
    /// Permanently erase this exact live secret or skill, its grants and all
    /// version rows or revision archives. The caller checks references first.
    async fn erase_secret_or_skill(&mut self, prior: &StoredResource) -> DomainResult<()>;
    /// Remove a live store and its files together, under the same store lock
    /// used by MemoryFileStorePort. Return the number of purged files.
    async fn remove_memory_store(
        &mut self,
        prior: &StoredResource,
        now: DateTime<Utc>,
    ) -> DomainResult<usize>;
    /// After locking this agent, check for live inputs, tools, forms, processes
    /// and runtime leases that an idle archive would disrupt.
    async fn has_pending_agent_work(
        &mut self,
        agent: PublicId,
        now: DateTime<Utc>,
    ) -> DomainResult<bool>;
    /// Close an open factory interaction and its exact paused checkpoint.
    /// Only valid within a transaction that has archived the owning agent.
    async fn cancel_archived_factory_gate(
        &mut self,
        gate: &StoredResource,
        now: DateTime<Utc>,
    ) -> DomainResult<()>;
    /// Stage a checkpoint and its gate in this transaction. On false or
    /// error, roll back the entire transaction, including actor attribution.
    async fn stage_factory_run(
        &mut self,
        expected: Option<StoredResource>,
        updated: StoredResource,
        gate: Option<(Option<StoredResource>, StoredResource)>,
        scope_agents: &[StoredResource],
    ) -> DomainResult<bool>;
    /// Claim a form, its associated tool and terminal result in the current
    /// transaction. On false or error the caller must roll back, including
    /// any speculative actor creation and updates to the owning agent.
    async fn stage_resolution(
        &mut self,
        interaction: StoredResource,
        claim: Option<StoredResource>,
        results: &mut [AgentEvent],
    ) -> DomainResult<bool>;
    /// Stage a waiting input edit and any matching tool results. The caller
    /// may need to admit a continuation before committing a promotion.
    #[allow(clippy::too_many_arguments)]
    async fn stage_waiting_edit(
        &mut self,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        input_id: PublicId,
        edit: BacklogEdit,
        cancellations: Vec<(StoredResource, StoredResource)>,
        results: &mut [AgentEvent],
        now: DateTime<Utc>,
    ) -> DomainResult<StoredResource>;
    /// Resolve a retry under the admission lock without creating a new row.
    /// A retired key is a conflict, an unused key returns None. This also
    /// works when the requested schedule has passed or the queue is full.
    async fn lookup_input_replay(
        &mut self,
        rec: &StoredResource,
    ) -> DomainResult<Option<StoredResource>>;
    /// Stage a queue-head claim and its optional transition to Running.
    /// Drop the entire transaction on a stale claim (None). A worker must
    /// check its exact runtime lease before committing the input and event.
    async fn stage_input_claim(
        &mut self,
        id: &str,
        agent_id: &str,
        now: DateTime<Utc>,
        mode: Option<&str>,
        agent_change: Option<(StoredResource, StoredResource)>,
    ) -> DomainResult<Option<StoredResource>>;
    /// Stage a new input and its conditional tool cancellations, or return
    /// the row for an existing idempotency key without applying cancellations.
    /// The caller can atomically include actor creation and roll it back on replay.
    async fn stage_input(
        &mut self,
        rec: StoredResource,
        limit: usize,
        cancellations: Vec<(StoredResource, StoredResource)>,
        results: &mut [AgentEvent],
    ) -> DomainResult<StoredResource>;
    /// Stage a cron occurrence together with its optional profile launch and
    /// queue entry. On a stale dependency (None), drop the whole transaction.
    async fn stage_cron_input(
        &mut self,
        trigger: (StoredResource, StoredResource),
        profile_launch: Option<(StoredResource, StoredResource)>,
        input: StoredResource,
        limit: usize,
    ) -> DomainResult<Option<StoredResource>>;
    /// Apply the same path, digest and mount checks as MemoryFileStorePort
    /// while committing a report and its generated files together.
    async fn stage_memory_file(
        &mut self,
        store_id: PublicId,
        path: &str,
        write: MemoryFileWrite<'_>,
        now: DateTime<Utc>,
    ) -> DomainResult<String>;
    /// Match the digest before deleting and updating the store count.
    async fn stage_memory_delete(
        &mut self,
        store_id: PublicId,
        path: &str,
        expected_digest: Option<&str>,
        now: DateTime<Utc>,
    ) -> DomainResult<()>;
    /// Append on the shared AuditLogPort chain. Acquire all resource and
    /// memory locks first so that the audit tip is always locked last.
    async fn stage_audit(&mut self, input: AuditRecordInput) -> DomainResult<()>;
    /// Append to the agent log in this transaction. Acquire resource locks
    /// first and publish notifications only after the commit succeeds.
    async fn append_sequenced_event(&mut self, event: &mut AgentEvent) -> DomainResult<()>;
    async fn commit(self: Box<Self>) -> DomainResult<()>;
}

/// Segregated persistence port for generic tenant-scoped resources (orgs, projects, configs,
/// profiles, model providers, models, grants, skills, webhooks, otel exporters, budgets, crons,
/// integrations, machines, pools, processes, artifacts metadata, actors, invitations, tokens).
#[async_trait]
pub trait ResourceStorePort: Send + Sync {
    async fn begin_resource_write(&self) -> DomainResult<Box<dyn ResourceWritePort>>;
    async fn upsert(&self, rec: StoredResource) -> DomainResult<()>;
    /// Atomically apply independent (expected, replacement) pairs.
    /// Each expected snapshot must match exactly, including payload. A
    /// missing expectation inserts a never-used ID. Equal pairs act as
    /// read preconditions. On a stale snapshot return false without writes.
    async fn compare_and_write(
        &self,
        changes: Vec<(Option<StoredResource>, StoredResource)>,
    ) -> DomainResult<bool>;

    /// Live factory metadata, newest first by (creation time, run ID).
    /// Apply tenant, phase and exclusive cursor filters before the limit.
    async fn page_factory_runs(
        &self,
        org: PublicId,
        project: PublicId,
        status: Option<FactoryRunPhase>,
        before: Option<(DateTime<Utc>, PublicId)>,
        limit: u8,
    ) -> DomainResult<Vec<FactoryRunSummary>>;

    /// Insert or compare-and-swap a factory checkpoint and its associated
    /// human gate. Both records must match their exact prior snapshots. None
    /// means the ID must be unused. Only a successful claim permits dispatch.
    async fn transition_factory_run(
        &self,
        expected: Option<StoredResource>,
        updated: StoredResource,
        gate: Option<(Option<StoredResource>, StoredResource)>,
    ) -> DomainResult<bool> {
        self.transition_factory_run_guarded(expected, updated, gate, &[])
            .await
    }

    /// Both opening and claiming a gate require the exact agent snapshots
    /// validated during capture or restore, including its owning agent.
    /// Return false if a guarded worker already has a received input or a
    /// live lease. The caller must acquire its own lease at turn admission.
    async fn transition_factory_run_guarded(
        &self,
        expected: Option<StoredResource>,
        updated: StoredResource,
        gate: Option<(Option<StoredResource>, StoredResource)>,
        scope_agents: &[StoredResource],
    ) -> DomainResult<bool> {
        let mut tx = self.begin_resource_write().await?;
        if !tx
            .stage_factory_run(expected, updated, gate, scope_agents)
            .await?
        {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Atomically save a small catalog entry and optionally insert an immutable
    /// child snapshot. Reject the write if the parent or the live siblings in
    /// (kind, org, project, parent) changed since application validation.
    /// This serializes absence checks as well as updates, even at a fixed clock.
    async fn save_catalog_entry(
        &self,
        parent: &StoredResource,
        siblings: &[StoredResource],
        entry: &StoredResource,
        snapshot: Option<&StoredResource>,
    ) -> DomainResult<()>;

    /// Replace the mutable fields of a live record only if its current state
    /// still matches. Neither its identity nor its tenant scope can change.
    async fn update_if_state(&self, rec: StoredResource, expected: &str) -> DomainResult<bool>;

    /// Resolve an open interaction and claim its pending tool together. A
    /// standalone interaction (e.g. a factory gate) has no tool to claim.
    /// Only the caller receiving `true` may execute the claimed tool.
    /// Terminal claims must carry their corresponding result for atomic append.
    async fn resolve_and_claim_tool(
        &self,
        interaction: StoredResource,
        claim: Option<StoredResource>,
        results: &mut [AgentEvent],
    ) -> DomainResult<bool> {
        let mut tx = self.begin_resource_write().await?;
        if !tx.stage_resolution(interaction, claim, results).await? {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Serialize key lookup, backlog accounting, order assignment and insert
    /// for one agent. An existing key returns its original record so the
    /// caller can compare the requested content and delivery mode.
    async fn enqueue_input_once(
        &self,
        rec: StoredResource,
        limit: usize,
    ) -> DomainResult<StoredResource> {
        self.enqueue_input_with_cancellations(rec, limit, Vec::new(), &mut [])
            .await
    }

    /// Apply the requested (prior snapshot, replacement) pairs only for a
    /// newly inserted input. A conflict rolls back the entire operation.
    /// Supply one ordered result for each canceled tool in the same commit.
    async fn enqueue_input_with_cancellations(
        &self,
        rec: StoredResource,
        limit: usize,
        cancellations: Vec<(StoredResource, StoredResource)>,
        results: &mut [AgentEvent],
    ) -> DomainResult<StoredResource> {
        let mut tx = self.begin_resource_write().await?;
        let input = tx.stage_input(rec, limit, cancellations, results).await?;
        tx.commit().await?;
        Ok(input)
    }

    /// Reorder a delivery group or change groups atomically with any
    /// cancellations requested during promotion and their ordered results.
    #[allow(clippy::too_many_arguments)]
    async fn edit_waiting_input(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        input_id: PublicId,
        edit: BacklogEdit,
        cancellations: Vec<(StoredResource, StoredResource)>,
        results: &mut [AgentEvent],
        now: DateTime<Utc>,
    ) -> DomainResult<StoredResource> {
        let mut tx = self.begin_resource_write().await?;
        let input = tx
            .stage_waiting_edit(
                org_id,
                project_id,
                agent_id,
                input_id,
                edit,
                cancellations,
                results,
                now,
            )
            .await?;
        tx.commit().await?;
        Ok(input)
    }

    /// Advance the exact trigger snapshot, optionally launch an agent from
    /// a checked profile, and admit the input together. None indicates that
    /// a dependency changed. On admission failure no schedule advances.
    async fn commit_cron_input(
        &self,
        trigger: (StoredResource, StoredResource),
        profile_launch: Option<(StoredResource, StoredResource)>,
        input: StoredResource,
        limit: usize,
    ) -> DomainResult<Option<StoredResource>> {
        let mut tx = self.begin_resource_write().await?;
        let saved = tx
            .stage_cron_input(trigger, profile_launch, input, limit)
            .await?;
        if saved.is_some() {
            tx.commit().await?;
        }
        Ok(saved)
    }

    /// Move a due scheduled input to the back of the received queue under
    /// the same admission lock as new messages. Orphans are canceled. A full
    /// backlog leaves the input scheduled for the next maintenance pass.
    async fn release_scheduled_input(
        &self,
        id: &str,
        agent_id: &str,
        now: DateTime<Utc>,
        limit: usize,
    ) -> DomainResult<Option<StoredResource>>;

    /// Atomically consume a live received input for the specified agent.
    /// A content input must still head its delivery queue, with steering
    /// taking precedence. Return the snapshot at claim time or None.
    async fn claim_input(
        &self,
        id: &str,
        agent_id: &str,
        now: DateTime<Utc>,
    ) -> DomainResult<Option<StoredResource>> {
        self.claim_prepared_input(id, agent_id, now, None, None)
            .await
    }

    /// Check the exact agent snapshot and expected delivery mode while
    /// consuming the current head. Either the agent and input advance
    /// together, or a stale worker leaves both unchanged.
    async fn claim_prepared_input(
        &self,
        id: &str,
        agent_id: &str,
        now: DateTime<Utc>,
        mode: Option<&str>,
        agent_change: Option<(StoredResource, StoredResource)>,
    ) -> DomainResult<Option<StoredResource>> {
        let mut tx = self.begin_resource_write().await?;
        let Some(input) = tx
            .stage_input_claim(id, agent_id, now, mode, agent_change)
            .await?
        else {
            return Ok(None);
        };
        tx.commit().await?;
        Ok(Some(input))
    }

    async fn get(&self, kind: &str, id: &str) -> DomainResult<Option<StoredResource>>;
    /// Count all live rows across the installation, optionally in one state.
    /// This maintenance counter is independent of page size and tenant lists.
    async fn count_live(&self, kind: &str, state: Option<&str>) -> DomainResult<u64>;
    /// Count live usage records created since the inclusive cutoff and all
    /// live records lacking both an effective price and a provider quote.
    async fn model_usage_counts(&self, since: DateTime<Utc>) -> DomainResult<ModelUsageCounts>;
    /// Outstanding calls, optionally with open or pending forms for this agent.
    /// Include legacy calls without state, and leave caller policy to the
    /// application. The SQL store reads both kinds in a single snapshot.
    async fn pending_controls(
        &self,
        org: PublicId,
        project: PublicId,
        agent: PublicId,
        include_forms: bool,
    ) -> DomainResult<Vec<StoredResource>> {
        let (org, project, agent) = (org.encode(), project.encode(), agent.encode());
        let list = |kind| self.list(kind, Some(&org), Some(&project), Some(&agent), false);
        let mut controls = list("tool_call").await?;
        controls.retain(|row| row.state.as_deref() != Some("completed"));
        if include_forms {
            controls.extend(
                list("agent_interaction")
                    .await?
                    .into_iter()
                    .filter(|row| matches!(row.state.as_deref(), Some("open" | "pending"))),
            );
        }
        Ok(controls)
    }
    /// Select a single agent's pending queue without loading terminal inputs.
    /// For an exact response, allow unnamed legacy rows only if this turn
    /// has never issued a keyed response. Claim rechecks this under lock.
    async fn pending_inputs(
        &self,
        org: PublicId,
        project: PublicId,
        agent: PublicId,
        selection: PendingInputs,
    ) -> DomainResult<Vec<StoredResource>>;
    /// Non-deleted resolved, consumed and canceled inputs strictly older than
    /// the cutoff, ordered by (updated_at, id) with an exclusive cursor.
    async fn expired_inputs(
        &self,
        cutoff: DateTime<Utc>,
        after: Option<ResourceCursor>,
        limit: u16,
    ) -> DomainResult<Vec<StoredResource>>;
    /// Remove an unchanged terminal input under the same agent lock as
    /// admission. Retain the identity of consumed replay keys and the count
    /// of delivered peer messages without retaining the request body.
    async fn retire_input(
        &self,
        expected: &StoredResource,
        now: DateTime<Utc>,
    ) -> DomainResult<bool>;
    async fn list(
        &self,
        kind: &str,
        org_id: Option<&str>,
        project_id: Option<&str>,
        parent_id: Option<&str>,
        include_deleted: bool,
    ) -> DomainResult<Vec<StoredResource>>;
    /// Live usage records of one organization created at or after an inclusive
    /// bound, oldest first. Without a bound this is the entire history.
    async fn usage_since(
        &self,
        org: PublicId,
        since: Option<DateTime<Utc>>,
    ) -> DomainResult<Vec<StoredResource>>;
    /// Remove finished execution grants last changed before the cutoff, each
    /// together with its receipt. Keep running grants and any grant whose tool
    /// call could still claim it. Visit the oldest `limit` eligible grants and
    /// return the number of removed rows.
    async fn purge_execution_handoffs(
        &self,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> DomainResult<u64>;
    /// Remove up to `limit` daemon report receipts older than the cutoff whose
    /// process has ended or no longer exists. Receipts of a process that still
    /// admits reports are its only replay protection and must remain.
    async fn purge_process_reports(&self, cutoff: DateTime<Utc>, limit: u32) -> DomainResult<u64>;
    async fn soft_delete(&self, kind: &str, id: &str) -> DomainResult<bool>;
    /// Soft-delete only the exact live record that maintenance inspected.
    async fn soft_delete_if_unchanged(
        &self,
        expected: &StoredResource,
        now: DateTime<Utc>,
    ) -> DomainResult<bool>;
    async fn hard_delete(&self, kind: &str, id: &str) -> DomainResult<bool>;
    async fn find_by_name(
        &self,
        kind: &str,
        org_id: Option<&str>,
        project_id: Option<&str>,
        name: &str,
    ) -> DomainResult<Option<StoredResource>>;
    /// Live rows of one kind with this exact name and state, across every
    /// organization, ordered by (created_at, id).
    async fn list_by_name(
        &self,
        kind: &str,
        name: &str,
        state: &str,
    ) -> DomainResult<Vec<StoredResource>>;
    async fn list_by_state(
        &self,
        kind: &str,
        state: &str,
        limit: usize,
    ) -> DomainResult<Vec<StoredResource>> {
        self.list_by_state_after(kind, state, None, limit).await
    }
    /// Page in stable (created_at, id) order even while earlier rows change
    /// state or are deleted. The optional cursor is exclusive.
    async fn list_by_state_after(
        &self,
        kind: &str,
        state: &str,
        after: Option<ResourceCursor>,
        limit: usize,
    ) -> DomainResult<Vec<StoredResource>>;

    /// Atomically transition a live resource, including payload.state when present.
    /// Returns `Ok(true)` if the row matched `from_state` and was updated, `Ok(false)` otherwise.
    async fn transition_state(
        &self,
        kind: &str,
        id: &str,
        from_state: &str,
        to_state: &str,
        updated_at: DateTime<Utc>,
    ) -> DomainResult<bool>;
}

/// Segregated persistence port for append-only agent event logs & durable execution state.
#[async_trait]
pub trait AgentEventStorePort: Send + Sync {
    /// Append a pre-sequenced event, e.g. for replay or import. Gaps are
    /// allowed, but the sequence must advance the owner's existing tip.
    async fn append_event(&self, event: &AgentEvent) -> DomainResult<i64>;
    /// Allocate the sequence and append in one transaction. On success the
    /// caller's event contains the same sequence as the durable payload.
    async fn append_sequenced_event(&self, event: &mut AgentEvent) -> DomainResult<i64>;
    /// Read all owners in a root's stream in durable tree cursor order.
    async fn list_tree_events(
        &self,
        root_agent_id: PublicId,
        after_cursor: i64,
        limit: usize,
    ) -> DomainResult<Vec<(i64, AgentEvent)>>;
    /// Map an owner's local sequence to its durable tree cursor.
    async fn tree_cursor(
        &self,
        root_agent_id: PublicId,
        agent_id: PublicId,
        sequence: i64,
    ) -> DomainResult<Option<i64>>;
    /// Read one window, restricted to a turn when requested. A missing
    /// turn is distinct from a page past the beginning of a known turn.
    async fn page_events(
        &self,
        agent_id: PublicId,
        turn_id: Option<PublicId>,
        window: EventWindow,
    ) -> DomainResult<EventPage>;

    /// The newest context checkpoint of this agent, without reading the log.
    async fn latest_context_checkpoint(
        &self,
        agent_id: PublicId,
    ) -> DomainResult<Option<AgentEvent>>;

    /// Model turns are identified by their opening input. Standalone control
    /// records remain available through page_events.
    async fn page_turns(&self, agent_id: PublicId, window: TurnWindow) -> DomainResult<TurnPage>;

    async fn list_events(
        &self,
        agent_id: PublicId,
        after_sequence: i64,
        limit: usize,
    ) -> DomainResult<Vec<AgentEvent>> {
        let window = EventWindow::new(Some(after_sequence), None, Some(limit.clamp(1, 500)))?;
        Ok(self.page_events(agent_id, None, window).await?.data)
    }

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
    /// Mark the current owner canceled and return the exact generation
    /// that must receive the cancellation signal.
    async fn request_cancel_runtime_lock(&self, agent_id: PublicId) -> DomainResult<Option<Uuid>>;
    /// Mark the live owner only if this agent has not advanced to a
    /// different turn while the cancellation was in flight.
    async fn request_cancel_runtime_lock_if_turn(
        &self,
        agent_id: PublicId,
        target_turn_counter: i64,
    ) -> DomainResult<Option<Uuid>>;
    /// Observe the current generation or a specific one. Use the locking
    /// form in ResourceWritePort for durable changes. A canceled owner may
    /// clean up its turn but cannot start a new provider attempt.
    async fn runtime_lease_status(
        &self,
        agent_id: PublicId,
        lock_id: Option<Uuid>,
    ) -> DomainResult<RuntimeLeaseStatus>;
    /// Test unexpired ownership, including a generation marked for cancellation.
    async fn owns_runtime_lock(&self, agent_id: PublicId, lock_id: Uuid) -> DomainResult<bool> {
        Ok(self.runtime_lease_status(agent_id, Some(lock_id)).await? != RuntimeLeaseStatus::Lost)
    }
    /// Include canceled leases until the interrupted owner releases or expires.
    async fn has_runtime_lock(&self, agent_id: PublicId) -> DomainResult<bool> {
        Ok(self.runtime_lease_status(agent_id, None).await? != RuntimeLeaseStatus::Lost)
    }
}

/// Segregated Blob storage port (DB-backed by default for zero-S3 K8s/local; optional S3 adapter).
#[async_trait]
pub trait BlobStorePort: Send + Sync {
    async fn put_blob(&self, key: &str, content: Bytes) -> DomainResult<String>;
    async fn get_blob(&self, key: &str) -> DomainResult<Option<(Bytes, String)>>;
    async fn delete_blob(&self, key: &str) -> DomainResult<()>;
}

/// An agent write must still target its writable mount at commit. A project
/// manager can write to a store even when agents only have read access.
pub struct MemoryFileWrite<'a> {
    pub content: Bytes,
    pub expected_digest: Option<&'a str>,
    pub force: bool,
    pub append: bool,
    pub agent_mount: Option<&'a str>,
}

impl std::fmt::Debug for MemoryFileWrite<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryFileWrite")
            .field("size_bytes", &self.content.len())
            .field("force", &self.force)
            .field("append", &self.append)
            .finish_non_exhaustive()
    }
}

/// File contents and their owning resource live in the same transactional
/// store. Serialize all mutations on the live store, including absent paths.
#[async_trait]
pub trait MemoryFileStorePort: Send + Sync {
    async fn list_files(
        &self,
        store_id: PublicId,
        prefix: Option<&str>,
    ) -> DomainResult<Vec<(String, i64, String, DateTime<Utc>)>>;
    async fn read_file(
        &self,
        store_id: PublicId,
        path: &str,
    ) -> DomainResult<Option<(Bytes, String)>>;
    /// Compare the digest, optionally append to the current bytes, update the
    /// file count and commit together. Return the canonical content digest.
    async fn write_file_cas(
        &self,
        store_id: PublicId,
        path: &str,
        write: MemoryFileWrite<'_>,
        now: DateTime<Utc>,
    ) -> DomainResult<String>;
    async fn delete_file_cas(
        &self,
        store_id: PublicId,
        path: &str,
        expected_digest: Option<&str>,
        now: DateTime<Utc>,
    ) -> DomainResult<()>;
    /// Remove files left behind by stores deleted in older releases, in one
    /// statement. Must never purge a live store. Return the number of files.
    async fn purge_deleted_stores(&self) -> DomainResult<u64>;
}

/// Segregated Tamper-Evident Audit Ledger port (append-only SHA3-256 hash chain + PQC checkpoints).
#[async_trait]
pub trait AuditLogPort: Send + Sync {
    async fn append(&self, input: AuditRecordInput) -> DomainResult<AuditEntry>;
    /// Sequence and hash of the current committed tip, or the genesis
    /// pair for an empty ledger. A verifier uses this as a finite boundary.
    async fn audit_tip(&self) -> DomainResult<(u64, String)>;
    /// Strictly after a cursor in 0..=MAX_EXACT_SEQUENCE. The limit must
    /// be in 1..=5000. Reject invalid bounds without clamping or wrapping.
    async fn list(
        &self,
        org_id: Option<PublicId>,
        after_sequence: u64,
        limit: usize,
    ) -> DomainResult<Vec<AuditEntry>>;
    async fn save_checkpoint(&self, cp: AuditCheckpoint) -> DomainResult<()>;
    async fn latest_checkpoint(&self) -> DomainResult<Option<AuditCheckpoint>>;
    /// Retrieve an immutable checkpoint when two signers race on one tip.
    async fn checkpoint_at(&self, sequence: u64) -> DomainResult<Option<AuditCheckpoint>>;
}

/// Database health & leader-election port (for K8s `/readyz` and `maintenance` HA).
#[async_trait]
pub trait ClusterHealthPort: Send + Sync {
    async fn ping(&self) -> DomainResult<()>;
    async fn try_advisory_leader_lock(&self, lock_name: &str) -> DomainResult<bool>;
}
