use async_trait::async_trait;
use cobordum_domain::error::DomainResult;
use cobordum_domain::events::SseStreamEvent;
use cobordum_domain::public_id::PublicId;
use futures::stream::BoxStream;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkerControlSignal {
    CancelAgent {
        agent_id: PublicId,
        runtime_lock_id: Option<Uuid>,
    },
    WakeAgent {
        agent_id: PublicId,
    },
    WakeDaemon {
        machine_id: PublicId,
    },
}

/// EventBus port eliminating Redis: InMemory broadcast locally, Postgres LISTEN/NOTIFY in K8s.
#[async_trait]
pub trait EventBusPort: Send + Sync {
    async fn publish_agent_stream(
        &self,
        root_or_agent_id: PublicId,
        event: SseStreamEvent,
    ) -> DomainResult<()>;

    async fn subscribe_agent_stream(
        &self,
        agent_id: PublicId,
    ) -> DomainResult<BoxStream<'static, SseStreamEvent>>;

    async fn publish_control(&self, signal: WorkerControlSignal) -> DomainResult<()>;

    async fn subscribe_control(&self) -> DomainResult<BoxStream<'static, WorkerControlSignal>>;
}
