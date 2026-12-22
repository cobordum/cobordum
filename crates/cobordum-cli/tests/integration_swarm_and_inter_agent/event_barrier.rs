//! Suspend a test at a provider boundary or immediately after a selected
//! durable event commits. No database lock is held during the wait.
use super::*;
use cobordum_domain::events::{AgentEvent, SseStreamEvent};
use cobordum_ports::event_bus::{EventBusPort, WorkerControlSignal};
use futures::stream::BoxStream;
use tokio::sync::Notify;

pub(super) struct EventBarrier {
    matches: fn(&AgentEvent) -> bool,
    pub(super) arrived: Notify,
    pub(super) proceed: Notify,
}

impl EventBarrier {
    pub(super) fn new(matches: fn(&AgentEvent) -> bool) -> Self {
        Self {
            matches,
            arrived: Notify::new(),
            proceed: Notify::new(),
        }
    }

    pub(super) async fn suspend(&self) {
        self.arrived.notify_one();
        tokio::time::timeout(Duration::from_secs(5), self.proceed.notified())
            .await
            .unwrap();
    }
}

#[async_trait]
impl EventBusPort for EventBarrier {
    async fn publish_agent_stream(&self, _: PublicId, event: SseStreamEvent) -> DomainResult<()> {
        if let SseStreamEvent::AgentEvent(e) = event
            && (self.matches)(&e)
        {
            self.suspend().await;
        }
        Ok(())
    }
    async fn subscribe_agent_stream(
        &self,
        _: PublicId,
    ) -> DomainResult<BoxStream<'static, SseStreamEvent>> {
        Ok(Box::pin(futures::stream::empty()))
    }
    async fn publish_control(&self, _: WorkerControlSignal) -> DomainResult<()> {
        Ok(())
    }
    async fn subscribe_control(&self) -> DomainResult<BoxStream<'static, WorkerControlSignal>> {
        Ok(Box::pin(futures::stream::empty()))
    }
}
