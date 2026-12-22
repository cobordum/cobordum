//! Lost workers, stuck leases and overlapping senders must not change what a
//! turn already committed or strand the work behind it.
use super::*;
use cobordum_domain::events::{AgentEvent, EventPage, EventWindow, TurnPage, TurnWindow};
use cobordum_ports::storage::{AgentEventStorePort, RuntimeLeaseStatus};
use std::sync::atomic::AtomicBool;
use uuid::Uuid;

/// Fails the next lease release after arming.
struct FailRelease {
    inner: Arc<dyn AgentEventStorePort>,
    armed: AtomicBool,
}

#[async_trait]
impl AgentEventStorePort for FailRelease {
    async fn append_event(&self, event: &AgentEvent) -> DomainResult<i64> {
        self.inner.append_event(event).await
    }
    async fn append_sequenced_event(&self, event: &mut AgentEvent) -> DomainResult<i64> {
        self.inner.append_sequenced_event(event).await
    }
    async fn list_tree_events(
        &self,
        root: PublicId,
        after: i64,
        limit: usize,
    ) -> DomainResult<Vec<(i64, AgentEvent)>> {
        self.inner.list_tree_events(root, after, limit).await
    }
    async fn tree_cursor(
        &self,
        root: PublicId,
        agent: PublicId,
        sequence: i64,
    ) -> DomainResult<Option<i64>> {
        self.inner.tree_cursor(root, agent, sequence).await
    }
    async fn page_events(
        &self,
        agent: PublicId,
        turn: Option<PublicId>,
        window: EventWindow,
    ) -> DomainResult<EventPage> {
        self.inner.page_events(agent, turn, window).await
    }
    async fn page_turns(&self, agent: PublicId, window: TurnWindow) -> DomainResult<TurnPage> {
        self.inner.page_turns(agent, window).await
    }
    async fn list_turn_events(
        &self,
        agent: PublicId,
        turn: PublicId,
    ) -> DomainResult<Vec<AgentEvent>> {
        self.inner.list_turn_events(agent, turn).await
    }
    async fn next_sequence(&self, agent: PublicId) -> DomainResult<i64> {
        self.inner.next_sequence(agent).await
    }
    async fn try_acquire_runtime_lock(
        &self,
        agent: PublicId,
        worker: &str,
        seconds: i64,
    ) -> DomainResult<Option<Uuid>> {
        self.inner
            .try_acquire_runtime_lock(agent, worker, seconds)
            .await
    }
    async fn renew_runtime_lock(
        &self,
        agent: PublicId,
        lock: Uuid,
        seconds: i64,
    ) -> DomainResult<bool> {
        self.inner.renew_runtime_lock(agent, lock, seconds).await
    }
    async fn release_runtime_lock(&self, agent: PublicId, lock: Uuid) -> DomainResult<()> {
        if self.armed.swap(false, Ordering::SeqCst) {
            return Err(DomainError::internal("database is locked"));
        }
        self.inner.release_runtime_lock(agent, lock).await
    }
    async fn reap_expired_runtime_locks(&self) -> DomainResult<usize> {
        self.inner.reap_expired_runtime_locks().await
    }
    async fn request_cancel_runtime_lock(&self, agent: PublicId) -> DomainResult<Option<Uuid>> {
        self.inner.request_cancel_runtime_lock(agent).await
    }
    async fn request_cancel_runtime_lock_if_turn(
        &self,
        agent: PublicId,
        turn: i64,
    ) -> DomainResult<Option<Uuid>> {
        self.inner
            .request_cancel_runtime_lock_if_turn(agent, turn)
            .await
    }
    async fn runtime_lease_status(
        &self,
        agent: PublicId,
        lock: Option<Uuid>,
    ) -> DomainResult<RuntimeLeaseStatus> {
        self.inner.runtime_lease_status(agent, lock).await
    }
}

#[tokio::test]
async fn failed_lease_release_keeps_the_committed_turn_result() {
    let mut fault = None;
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        |_| std::future::ready(Ok(text_resp("done"))),
        |deps| {
            deps.config.queue_only_async = true;
            let store = Arc::new(FailRelease {
                inner: deps.events.clone(),
                armed: AtomicBool::new(false),
            });
            deps.events = store.clone();
            fault = Some(store);
        },
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, org, project, "", None).await;
    let fault = fault.unwrap();
    fault.armed.store(true, Ordering::SeqCst);
    let (input, summary) = app
        .agent_runtime
        .send_input(
            &ctx,
            org,
            project,
            agent.id,
            new_msg("work"),
            AgentInputDeliveryMode::Queued,
            None,
            true,
        )
        .await
        .unwrap();
    assert!(!fault.armed.load(Ordering::SeqCst));
    assert_eq!(summary.unwrap().final_response, "done");
    assert!(
        inputs(&app, "received")
            .await
            .iter()
            .all(|i| i.id != input.id)
    );
    // Dropping the lease retries the release without waiting for expiry.
    tokio::time::timeout(Duration::from_secs(2), async {
        while app.deps.events.has_runtime_lock(agent.id).await.unwrap() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn synchronous_send_to_a_busy_agent_is_queued_without_an_error() {
    let app = scripted_app(|_| text_resp("done")).await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, org, project, "", None).await;
    // The owner already consumed its input, so ours is at the queue head.
    let lease = app
        .deps
        .events
        .try_acquire_runtime_lock(agent.id, "other", 90)
        .await
        .unwrap()
        .unwrap();
    let (input, summary) = app
        .agent_runtime
        .send_input(
            &ctx,
            org,
            project,
            agent.id,
            new_msg("follow-up"),
            AgentInputDeliveryMode::Queued,
            None,
            true,
        )
        .await
        .unwrap();
    assert!(summary.is_none());
    assert_eq!(input.state, AgentInputState::Received);
    let queued = inputs(&app, "received").await;
    assert_eq!(queued.iter().map(|i| i.id).collect::<Vec<_>>(), [input.id]);
    // Worker entry points still report the conflict.
    let error = app
        .agent_runtime
        .run_agent_turn(agent.id, input)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    app.deps
        .events
        .release_runtime_lock(agent.id, lease)
        .await
        .unwrap();
    assert_eq!(run_next(&app, agent.id).await.final_response, "done");
}
