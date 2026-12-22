//! Record what the runtime reads from the real store, and optionally pause a
//! usage read. Everything else is forwarded unchanged.
use super::*;
use chrono::{DateTime, Utc};
use cobordum_domain::events::{AgentEvent, EventPage, EventWindow, TurnPage, TurnWindow};
use cobordum_domain::factory_checkpoint::{FactoryRunPhase, FactoryRunSummary};
use cobordum_ports::storage::{
    AgentEventStorePort, ModelUsageCounts, PendingInputs, ResourceCursor, ResourceStorePort,
    ResourceWritePort, RuntimeLeaseStatus, StoredResource,
};
use std::sync::Mutex;
use tokio::sync::Notify;
use uuid::Uuid;

macro_rules! forward {
    (impl $port:ident for $store:ident {
        $(observed async fn $seen:ident(&$this:ident $(, $a:ident: $t:ty)*) -> $r:ty $body:block)*
        $(async fn $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*
    }) => {
        #[async_trait]
        impl $port for $store {
            $(async fn $seen(&$this $(, $a: $t)*) -> DomainResult<$r> $body)*
            $(async fn $name(&self $(, $arg: $ty)*) -> DomainResult<$ret> {
                self.inner.$name($($arg),*).await
            })*
        }
    };
}

pub(super) struct ObservedEvents {
    pub(super) inner: Arc<dyn AgentEventStorePort>,
    pub(super) rows: AtomicUsize,
}

forward! { impl AgentEventStorePort for ObservedEvents {
    observed async fn page_events(&self, agent: PublicId, turn: Option<PublicId>, window: EventWindow) -> EventPage {
        let page = self.inner.page_events(agent, turn, window).await?;
        self.rows.fetch_add(page.data.len(), Ordering::SeqCst);
        Ok(page)
    }
    async fn append_event(event: &AgentEvent) -> i64;
    async fn append_sequenced_event(event: &mut AgentEvent) -> i64;
    async fn list_tree_events(root: PublicId, after: i64, limit: usize) -> Vec<(i64, AgentEvent)>;
    async fn tree_cursor(root: PublicId, agent: PublicId, sequence: i64) -> Option<i64>;
    async fn latest_context_checkpoint(agent: PublicId) -> Option<AgentEvent>;
    async fn page_turns(agent: PublicId, window: TurnWindow) -> TurnPage;
    async fn list_turn_events(agent: PublicId, turn: PublicId) -> Vec<AgentEvent>;
    async fn next_sequence(agent: PublicId) -> i64;
    async fn try_acquire_runtime_lock(agent: PublicId, worker: &str, seconds: i64) -> Option<Uuid>;
    async fn renew_runtime_lock(agent: PublicId, lock: Uuid, seconds: i64) -> bool;
    async fn release_runtime_lock(agent: PublicId, lock: Uuid) -> ();
    async fn reap_expired_runtime_locks() -> usize;
    async fn request_cancel_runtime_lock(agent: PublicId) -> Option<Uuid>;
    async fn request_cancel_runtime_lock_if_turn(agent: PublicId, turn: i64) -> Option<Uuid>;
    async fn runtime_lease_status(agent: PublicId, lock: Option<Uuid>) -> RuntimeLeaseStatus;
} }

pub(super) struct ObservedResources {
    pub(super) inner: Arc<dyn ResourceStorePort>,
    /// The bound and row count of every ledger read, and unbounded list calls.
    pub(super) usage: Mutex<Vec<(Option<DateTime<Utc>>, usize)>>,
    pub(super) usage_lists: AtomicUsize,
    /// Pause this many of the following ledger reads after they completed.
    pub(super) pauses: AtomicUsize,
    pub(super) arrived: Notify,
    pub(super) proceed: Notify,
}

impl ObservedResources {
    pub(super) fn install(deps: &mut AppDeps) -> Arc<Self> {
        let store = Arc::new(Self {
            inner: deps.resources.clone(),
            usage: Mutex::default(),
            usage_lists: AtomicUsize::new(0),
            pauses: AtomicUsize::new(0),
            arrived: Notify::new(),
            proceed: Notify::new(),
        });
        deps.resources = store.clone();
        store
    }
}

forward! { impl ResourceStorePort for ObservedResources {
    observed async fn usage_since(&self, org: PublicId, since: Option<DateTime<Utc>>) -> Vec<StoredResource> {
        let rows = self.inner.usage_since(org, since).await?;
        self.usage.lock().unwrap().push((since, rows.len()));
        if self.pauses.load(Ordering::SeqCst) > 0 {
            self.pauses.fetch_sub(1, Ordering::SeqCst);
            self.arrived.notify_one();
            tokio::time::timeout(Duration::from_secs(5), self.proceed.notified()).await.unwrap();
        }
        Ok(rows)
    }
    observed async fn list(&self, kind: &str, org: Option<&str>, project: Option<&str>, parent: Option<&str>, deleted: bool) -> Vec<StoredResource> {
        if kind == "model_usage_record" {
            self.usage_lists.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.list(kind, org, project, parent, deleted).await
    }
    async fn begin_resource_write() -> Box<dyn ResourceWritePort>;
    async fn upsert(row: StoredResource) -> ();
    async fn compare_and_write(changes: Vec<(Option<StoredResource>, StoredResource)>) -> bool;
    async fn page_factory_runs(org: PublicId, project: PublicId, status: Option<FactoryRunPhase>, before: Option<(DateTime<Utc>, PublicId)>, limit: u8) -> Vec<FactoryRunSummary>;
    async fn save_catalog_entry(parent: &StoredResource, siblings: &[StoredResource], entry: &StoredResource, snapshot: Option<&StoredResource>) -> ();
    async fn update_if_state(row: StoredResource, expected: &str) -> bool;
    async fn release_scheduled_input(id: &str, agent: &str, now: DateTime<Utc>, limit: usize) -> Option<StoredResource>;
    async fn get(kind: &str, id: &str) -> Option<StoredResource>;
    async fn count_live(kind: &str, state: Option<&str>) -> u64;
    async fn model_usage_counts(since: DateTime<Utc>) -> ModelUsageCounts;
    async fn pending_inputs(org: PublicId, project: PublicId, agent: PublicId, selection: PendingInputs) -> Vec<StoredResource>;
    async fn expired_inputs(cutoff: DateTime<Utc>, after: Option<ResourceCursor>, limit: u16) -> Vec<StoredResource>;
    async fn retire_input(expected: &StoredResource, now: DateTime<Utc>) -> bool;
    async fn purge_execution_handoffs(cutoff: DateTime<Utc>, limit: u32) -> u64;
    async fn purge_process_reports(cutoff: DateTime<Utc>, limit: u32) -> u64;
    async fn soft_delete(kind: &str, id: &str) -> bool;
    async fn soft_delete_if_unchanged(expected: &StoredResource, now: DateTime<Utc>) -> bool;
    async fn hard_delete(kind: &str, id: &str) -> bool;
    async fn find_by_name(kind: &str, org: Option<&str>, project: Option<&str>, name: &str) -> Option<StoredResource>;
    async fn list_by_name(kind: &str, name: &str, state: &str) -> Vec<StoredResource>;
    async fn list_by_state_after(kind: &str, state: &str, after: Option<ResourceCursor>, limit: usize) -> Vec<StoredResource>;
    async fn transition_state(kind: &str, id: &str, from: &str, to: &str, now: DateTime<Utc>) -> bool;
} }
