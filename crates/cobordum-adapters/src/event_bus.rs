//! Zero-Redis EventBus Adapters:
//! - `InMemoryEventBus`: tokio broadcast channels for local all-in-one deployments.
//! - `PostgresNotifyEventBus`: Postgres `LISTEN/NOTIFY` for horizontally scaled K8s pods.

use async_trait::async_trait;
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::events::SseStreamEvent;
use cobordum_domain::public_id::PublicId;
use cobordum_ports::event_bus::{EventBusPort, WorkerControlSignal};
use dashmap::DashMap;
use futures::StreamExt;
use futures::stream::BoxStream;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;

const CHANNEL_CAPACITY: usize = 512;

/// Zero-dependency in-process EventBus using `tokio::sync::broadcast`.
#[derive(Debug)]
pub struct InMemoryEventBus {
    agent_channels: DashMap<PublicId, broadcast::Sender<SseStreamEvent>>,
    control_tx: broadcast::Sender<WorkerControlSignal>,
}

impl Default for InMemoryEventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryEventBus {
    pub fn new() -> Self {
        let (control_tx, _) = broadcast::channel(CHANNEL_CAPACITY);
        Self {
            agent_channels: DashMap::new(),
            control_tx,
        }
    }

    fn channel_for(&self, agent_id: PublicId) -> broadcast::Sender<SseStreamEvent> {
        self.agent_channels
            .entry(agent_id)
            .or_insert_with(|| broadcast::channel(CHANNEL_CAPACITY).0)
            .clone()
    }
}

#[async_trait]
impl EventBusPort for InMemoryEventBus {
    async fn publish_agent_stream(
        &self,
        root_or_agent_id: PublicId,
        event: SseStreamEvent,
    ) -> DomainResult<()> {
        let tx = self.channel_for(root_or_agent_id);
        let _ = tx.send(event);
        Ok(())
    }

    async fn subscribe_agent_stream(
        &self,
        agent_id: PublicId,
    ) -> DomainResult<BoxStream<'static, SseStreamEvent>> {
        let rx = self.channel_for(agent_id).subscribe();
        let stream = BroadcastStream::new(rx).filter_map(|res| async move { res.ok() });
        Ok(Box::pin(stream))
    }

    async fn publish_control(&self, signal: WorkerControlSignal) -> DomainResult<()> {
        let _ = self.control_tx.send(signal);
        Ok(())
    }

    async fn subscribe_control(&self) -> DomainResult<BoxStream<'static, WorkerControlSignal>> {
        let rx = self.control_tx.subscribe();
        let stream = BroadcastStream::new(rx).filter_map(|res| async move { res.ok() });
        Ok(Box::pin(stream))
    }
}

#[derive(Serialize, Deserialize)]
struct PgStreamEnvelope {
    agent_id: PublicId,
    event: SseStreamEvent,
}

/// Zero-Redis K8s multi-pod EventBus backed by PostgreSQL `LISTEN/NOTIFY`.
#[derive(Debug)]
pub struct PostgresNotifyEventBus {
    pool: PgPool,
    local: InMemoryEventBus,
}

impl PostgresNotifyEventBus {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            local: InMemoryEventBus::new(),
        }
    }

    /// Spawns background PG listener task fanning out cluster notifications to local subscribers.
    pub fn spawn_listener(self: &std::sync::Arc<Self>) {
        let this = std::sync::Arc::clone(self);
        tokio::spawn(async move {
            loop {
                match PgListener::connect_with(&this.pool).await {
                    Ok(mut listener) => {
                        if listener
                            .listen_all(["cobordum_agent_events", "cobordum_worker_control"])
                            .await
                            .is_err()
                        {
                            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                            continue;
                        }
                        while let Ok(notif) = listener.recv().await {
                            match notif.channel() {
                                "cobordum_agent_events" => {
                                    if let Ok(env) =
                                        serde_json::from_str::<PgStreamEnvelope>(notif.payload())
                                    {
                                        let _ = this
                                            .local
                                            .publish_agent_stream(env.agent_id, env.event)
                                            .await;
                                    }
                                }
                                "cobordum_worker_control" => {
                                    if let Ok(sig) =
                                        serde_json::from_str::<WorkerControlSignal>(notif.payload())
                                    {
                                        let _ = this.local.publish_control(sig).await;
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "PG LISTEN reconnect backoff");
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                }
            }
        });
    }
}

#[async_trait]
impl EventBusPort for PostgresNotifyEventBus {
    async fn publish_agent_stream(
        &self,
        root_or_agent_id: PublicId,
        event: SseStreamEvent,
    ) -> DomainResult<()> {
        let payload = serde_json::to_string(&PgStreamEnvelope {
            agent_id: root_or_agent_id,
            event: event.clone(),
        })
        .map_err(|e| DomainError::internal(e.to_string()))?;
        if payload.len() < 7500 {
            // PgListener receives our own NOTIFY and fans out to `self.local` (avoids duplicate local delivery).
            sqlx::query("SELECT pg_notify('cobordum_agent_events', $1)")
                .bind(&payload)
                .execute(&self.pool)
                .await
                .map_err(|e| DomainError::internal(e.to_string()))?;
            Ok(())
        } else {
            // Oversized payloads (>7.5 KiB) fall back to local broadcast (remote subscribers replay from DB).
            self.local.publish_agent_stream(root_or_agent_id, event).await
        }
    }

    async fn subscribe_agent_stream(
        &self,
        agent_id: PublicId,
    ) -> DomainResult<BoxStream<'static, SseStreamEvent>> {
        self.local.subscribe_agent_stream(agent_id).await
    }

    async fn publish_control(&self, signal: WorkerControlSignal) -> DomainResult<()> {
        let payload = serde_json::to_string(&signal)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let _ = sqlx::query("SELECT pg_notify('cobordum_worker_control', $1)")
            .bind(&payload)
            .execute(&self.pool)
            .await;
        self.local.publish_control(signal).await
    }

    async fn subscribe_control(&self) -> DomainResult<BoxStream<'static, WorkerControlSignal>> {
        self.local.subscribe_control().await
    }
}
