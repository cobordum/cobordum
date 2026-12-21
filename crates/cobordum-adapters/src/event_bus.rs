//! Zero-Redis EventBus Adapters:
//! - `InMemoryEventBus`: tokio broadcast channels for local all-in-one deployments.
//! - `PostgresNotifyEventBus`: Postgres `LISTEN/NOTIFY` for horizontally scaled K8s pods.

use async_trait::async_trait;
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::events::{AgentEvent, SseStreamEvent};
use cobordum_domain::public_id::PublicId;
use cobordum_ports::event_bus::{EventBusPort, WorkerControlSignal};
use dashmap::DashMap;
use futures::StreamExt;
use futures::stream::BoxStream;
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgListener;
use sqlx::{PgPool, Row};
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use uuid::Uuid;

const CHANNEL_CAPACITY: usize = 512;
const PRUNE_IDLE_CHANNELS_THRESHOLD: usize = 256;
const PG_NOTIFY_SAFE_MAX_BYTES: usize = 7500;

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

    fn prune_idle_channels(&self) {
        self.agent_channels.retain(|_, tx| tx.receiver_count() > 0);
    }

    fn subscribe_channel(&self, agent_id: PublicId) -> broadcast::Receiver<SseStreamEvent> {
        if self.agent_channels.len() > PRUNE_IDLE_CHANNELS_THRESHOLD {
            self.prune_idle_channels();
        }
        self.agent_channels
            .entry(agent_id)
            .or_insert_with(|| broadcast::channel(CHANNEL_CAPACITY).0)
            .subscribe()
    }
}

#[async_trait]
impl EventBusPort for InMemoryEventBus {
    async fn publish_agent_stream(
        &self,
        root_or_agent_id: PublicId,
        event: SseStreamEvent,
    ) -> DomainResult<()> {
        let mut remove_idle = false;
        if let Some(entry) = self.agent_channels.get(&root_or_agent_id) {
            if entry.receiver_count() == 0 {
                remove_idle = true;
            } else {
                let _ = entry.send(event);
            }
        }
        if remove_idle {
            self.agent_channels
                .remove_if(&root_or_agent_id, |_, tx| tx.receiver_count() == 0);
        }
        Ok(())
    }

    async fn subscribe_agent_stream(
        &self,
        agent_id: PublicId,
    ) -> DomainResult<BoxStream<'static, SseStreamEvent>> {
        let rx = self.subscribe_channel(agent_id);
        let stream = BroadcastStream::new(rx).filter_map(move |res| async move {
            match res {
                Ok(ev) => Some(ev),
                Err(BroadcastStreamRecvError::Lagged(skipped)) => {
                    tracing::warn!(
                        agent_id = %agent_id,
                        skipped,
                        "SSE subscriber lagged behind in-memory agent event broadcast"
                    );
                    None
                }
            }
        });
        Ok(Box::pin(stream))
    }

    async fn publish_control(&self, signal: WorkerControlSignal) -> DomainResult<()> {
        let _ = self.control_tx.send(signal);
        Ok(())
    }

    async fn subscribe_control(&self) -> DomainResult<BoxStream<'static, WorkerControlSignal>> {
        let rx = self.control_tx.subscribe();
        let stream = BroadcastStream::new(rx).filter_map(|res| async move {
            match res {
                Ok(sig) => Some(sig),
                Err(BroadcastStreamRecvError::Lagged(skipped)) => {
                    tracing::warn!(
                        skipped,
                        "worker control subscriber lagged behind broadcast channel"
                    );
                    None
                }
            }
        });
        Ok(Box::pin(stream))
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PgStreamEnvelope {
    #[serde(default)]
    origin_instance_id: Option<Uuid>,
    agent_id: PublicId,
    event: SseStreamEvent,
}

#[derive(Debug, Serialize, Deserialize)]
struct PgReplayWakeupEnvelope {
    #[serde(default)]
    origin_instance_id: Option<Uuid>,
    /// Routing channel agent ID (often `root_agent_id` for descendant subagent fan-out).
    stream_agent_id: PublicId,
    /// Actual event owner `agent_id` in `agent_events(agent_id, sequence)`.
    event_agent_id: PublicId,
    sequence: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PgControlEnvelope {
    origin_instance_id: Uuid,
    signal: WorkerControlSignal,
}

/// Zero-Redis K8s multi-pod EventBus backed by PostgreSQL `LISTEN/NOTIFY`.
#[derive(Debug)]
pub struct PostgresNotifyEventBus {
    pool: PgPool,
    local: InMemoryEventBus,
    origin_instance_id: Uuid,
}

impl PostgresNotifyEventBus {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            local: InMemoryEventBus::new(),
            origin_instance_id: Uuid::new_v4(),
        }
    }

    /// Spawns background PG listener task fanning out remote cluster notifications to local subscribers.
    /// Self-originated envelopes are skipped so local delivery happens exactly once.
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
                                        if env.origin_instance_id == Some(this.origin_instance_id) {
                                            continue;
                                        }
                                        let _ = this
                                            .local
                                            .publish_agent_stream(env.agent_id, env.event)
                                            .await;
                                    } else if let Ok(wakeup) =
                                        serde_json::from_str::<PgReplayWakeupEnvelope>(
                                            notif.payload(),
                                        )
                                    {
                                        if wakeup.origin_instance_id
                                            == Some(this.origin_instance_id)
                                        {
                                            continue;
                                        }
                                        if let Some(seq) = wakeup.sequence {
                                            let aid = wakeup.event_agent_id.encode();
                                            if let Ok(Some(row)) = sqlx::query(
                                                "SELECT payload FROM agent_events WHERE agent_id = $1 AND sequence = $2",
                                            )
                                            .bind(&aid)
                                            .bind(seq)
                                            .fetch_optional(&this.pool)
                                            .await
                                            {
                                                let raw: String = row.get("payload");
                                                if let Ok(ev) =
                                                    serde_json::from_str::<AgentEvent>(&raw)
                                                {
                                                    let _ = this
                                                        .local
                                                        .publish_agent_stream(
                                                            wakeup.stream_agent_id,
                                                            SseStreamEvent::AgentEvent(ev),
                                                        )
                                                        .await;
                                                }
                                            }
                                        }
                                    }
                                }
                                "cobordum_worker_control" => {
                                    if let Ok(env) =
                                        serde_json::from_str::<PgControlEnvelope>(notif.payload())
                                    {
                                        if env.origin_instance_id == this.origin_instance_id {
                                            continue;
                                        }
                                        let _ = this.local.publish_control(env.signal).await;
                                    } else if let Ok(sig) =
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
        // Deliver locally immediately; remote pods receive via PG NOTIFY (self-echo skipped via origin_instance_id).
        self.local
            .publish_agent_stream(root_or_agent_id, event.clone())
            .await?;

        let (event_agent_id, sequence) = match &event {
            SseStreamEvent::AgentEvent(ev) => (ev.agent_id, Some(ev.sequence)),
            _ => (root_or_agent_id, None),
        };
        let full_payload = serde_json::to_string(&PgStreamEnvelope {
            origin_instance_id: Some(self.origin_instance_id),
            agent_id: root_or_agent_id,
            event,
        })
        .map_err(|e| DomainError::internal(e.to_string()))?;

        let wire_payload = if full_payload.len() < PG_NOTIFY_SAFE_MAX_BYTES {
            full_payload
        } else {
            // Oversized payloads (>= 7500 bytes) emit a compact wakeup pointer carrying both
            // routing channel (`stream_agent_id`) and DB row owner (`event_agent_id`).
            serde_json::to_string(&PgReplayWakeupEnvelope {
                origin_instance_id: Some(self.origin_instance_id),
                stream_agent_id: root_or_agent_id,
                event_agent_id,
                sequence,
            })
            .map_err(|e| DomainError::internal(e.to_string()))?
        };

        sqlx::query("SELECT pg_notify('cobordum_agent_events', $1)")
            .bind(&wire_payload)
            .execute(&self.pool)
            .await
            .map_err(|e| DomainError::internal(format!("pg_notify agent_events failed: {e}")))?;
        Ok(())
    }

    async fn subscribe_agent_stream(
        &self,
        agent_id: PublicId,
    ) -> DomainResult<BoxStream<'static, SseStreamEvent>> {
        self.local.subscribe_agent_stream(agent_id).await
    }

    async fn publish_control(&self, signal: WorkerControlSignal) -> DomainResult<()> {
        let payload = serde_json::to_string(&PgControlEnvelope {
            origin_instance_id: self.origin_instance_id,
            signal: signal.clone(),
        })
        .map_err(|e| DomainError::internal(e.to_string()))?;

        sqlx::query("SELECT pg_notify('cobordum_worker_control', $1)")
            .bind(&payload)
            .execute(&self.pool)
            .await
            .map_err(|e| DomainError::internal(format!("pg_notify worker_control failed: {e}")))?;

        // Deliver locally once (listener skips envelopes with matching origin_instance_id).
        self.local.publish_control(signal).await
    }

    async fn subscribe_control(&self) -> DomainResult<BoxStream<'static, WorkerControlSignal>> {
        self.local.subscribe_control().await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use cobordum_domain::public_id::IdKind;

    #[tokio::test]
    async fn in_memory_bus_prunes_idle_channels_and_delivers_active_events() {
        let bus = InMemoryEventBus::new();
        let aid = PublicId::new(IdKind::Agent);

        // Publishing with no subscribers should not leak channel entries
        bus.publish_agent_stream(
            aid,
            SseStreamEvent::Error {
                code: "x".to_owned(),
                error: "y".to_owned(),
            },
        )
        .await
        .unwrap();
        assert_eq!(bus.agent_channels.len(), 0);

        // Subscribe, receive event, drop subscriber, publish again -> channel pruned
        let mut stream = bus.subscribe_agent_stream(aid).await.unwrap();
        assert_eq!(bus.agent_channels.len(), 1);
        bus.publish_agent_stream(
            aid,
            SseStreamEvent::Error {
                code: "ok".to_owned(),
                error: "delivered".to_owned(),
            },
        )
        .await
        .unwrap();
        let received = stream.next().await.unwrap();
        assert!(matches!(received, SseStreamEvent::Error { code, .. } if code == "ok"));
        drop(stream);

        bus.publish_agent_stream(
            aid,
            SseStreamEvent::Error {
                code: "after_drop".to_owned(),
                error: "prune".to_owned(),
            },
        )
        .await
        .unwrap();
        assert_eq!(bus.agent_channels.len(), 0);
    }

    #[test]
    fn compact_replay_wakeup_envelope_preserves_stream_and_event_agent_ids() {
        let root_id = PublicId::new(IdKind::Agent);
        let child_id = PublicId::new(IdKind::Agent);
        let wakeup = PgReplayWakeupEnvelope {
            origin_instance_id: Some(Uuid::new_v4()),
            stream_agent_id: root_id,
            event_agent_id: child_id,
            sequence: Some(42),
        };
        let raw = serde_json::to_string(&wakeup).unwrap();
        assert!(raw.len() < 320);
        let decoded: PgReplayWakeupEnvelope = serde_json::from_str(&raw).unwrap();
        assert_eq!(decoded.stream_agent_id, root_id);
        assert_eq!(decoded.event_agent_id, child_id);
        assert_eq!(decoded.sequence, Some(42));
    }
}
