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
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use std::sync::{Arc, OnceLock};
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

/// A single listener belongs to the bus. The listening task owns only its
/// inputs, so it cannot keep the bus and database pool alive after shutdown.
#[derive(Debug)]
pub struct PostgresNotifyEventBus {
    pool: PgPool,
    local: Arc<InMemoryEventBus>,
    origin_instance_id: Uuid,
    listener: OnceLock<tokio::task::JoinHandle<()>>,
}

impl Drop for PostgresNotifyEventBus {
    fn drop(&mut self) {
        if let Some(task) = self.listener.take() {
            task.abort();
        }
    }
}

impl PostgresNotifyEventBus {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            local: Arc::new(InMemoryEventBus::new()),
            origin_instance_id: Uuid::new_v4(),
            listener: OnceLock::new(),
        }
    }

    /// Safe to call from multiple startup paths. Local publications are
    /// already fanned out, so the listener skips its own envelopes.
    pub fn spawn_listener(&self) {
        self.listener.get_or_init(|| {
            let pool = self.pool.clone();
            let local = Arc::clone(&self.local);
            let origin = self.origin_instance_id;
            tokio::spawn(async move {
                while !pool.is_closed() {
                    if let Err(err) = listen(&pool, &local, origin).await
                        && !pool.is_closed()
                    {
                        tracing::warn!(error = %err, "PG LISTEN reconnect backoff");
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                }
            })
        });
    }
}

/// Choose what remote instances receive. NOTIFY limits a payload to 8000
/// bytes. `None` means no useful notification fits.
fn wire_payload(
    origin: Uuid,
    stream_agent_id: PublicId,
    event: SseStreamEvent,
) -> DomainResult<Option<String>> {
    fn encode(payload: &impl Serialize) -> DomainResult<String> {
        serde_json::to_string(payload).map_err(|e| DomainError::internal(e.to_string()))
    }
    let mut envelope = PgStreamEnvelope {
        origin_instance_id: Some(origin),
        agent_id: stream_agent_id,
        event,
    };
    let full = encode(&envelope)?;
    if full.len() < PG_NOTIFY_SAFE_MAX_BYTES {
        return Ok(Some(full));
    }
    match &mut envelope.event {
        // The listener reads the stored row. Carry both the routing channel
        // and the row's owner.
        SseStreamEvent::AgentEvent(event) => encode(&PgReplayWakeupEnvelope {
            origin_instance_id: Some(origin),
            stream_agent_id,
            event_agent_id: event.agent_id,
            sequence: Some(event.sequence),
        })
        .map(Some),
        // Nothing can replay a tool update. Consumers already fetch the call
        // when its input is missing, so report the state without it.
        SseStreamEvent::ToolCallUpdate(update) => {
            update.input = None;
            encode(&envelope).map(|slim| Some(slim).filter(|s| s.len() < PG_NOTIFY_SAFE_MAX_BYTES))
        }
        // Model previews are superseded by the durable output event.
        SseStreamEvent::ModelOutputDelta(_) | SseStreamEvent::Error { .. } => Ok(None),
    }
}

async fn listen(pool: &PgPool, local: &InMemoryEventBus, origin: Uuid) -> Result<(), sqlx::Error> {
    let mut listener = PgListener::connect_with(pool).await?;
    listener
        .listen_all(["cobordum_agent_events", "cobordum_worker_control"])
        .await?;
    loop {
        let notification = listener.recv().await?;
        let payload = notification.payload();
        match notification.channel() {
            "cobordum_agent_events" => {
                if let Ok(env) = serde_json::from_str::<PgStreamEnvelope>(payload) {
                    if env.origin_instance_id != Some(origin) {
                        let _ = local.publish_agent_stream(env.agent_id, env.event).await;
                    }
                } else if let Ok(wakeup) = serde_json::from_str::<PgReplayWakeupEnvelope>(payload)
                    && wakeup.origin_instance_id != Some(origin)
                    && let Some(sequence) = wakeup.sequence
                {
                    let stored = sqlx::query_scalar::<_, String>(
                        "SELECT payload FROM agent_events WHERE agent_id = $1 AND sequence = $2",
                    )
                    .bind(wakeup.event_agent_id.encode())
                    .bind(sequence)
                    .fetch_optional(pool)
                    .await;
                    if let Ok(Some(raw)) = stored
                        && let Ok(event) = serde_json::from_str::<AgentEvent>(&raw)
                        && (event.agent_id == wakeup.stream_agent_id
                            || event.root_agent_id == wakeup.stream_agent_id)
                    {
                        let _ = local
                            .publish_agent_stream(
                                wakeup.stream_agent_id,
                                SseStreamEvent::AgentEvent(event),
                            )
                            .await;
                    }
                }
            }
            "cobordum_worker_control" => {
                if let Ok(env) = serde_json::from_str::<PgControlEnvelope>(payload) {
                    if env.origin_instance_id != origin {
                        let _ = local.publish_control(env.signal).await;
                    }
                } else if let Ok(signal) = serde_json::from_str::<WorkerControlSignal>(payload) {
                    // Older publishers sent the unwrapped signal.
                    let _ = local.publish_control(signal).await;
                }
            }
            _ => {}
        }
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

        let Some(wire_payload) = wire_payload(self.origin_instance_id, root_or_agent_id, event)?
        else {
            return Ok(());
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
    use cobordum_domain::events::{
        ModelDeltaKind, ModelOutputDeltaEvent, StreamDeltaError, ToolCallUpdateEvent,
    };
    use cobordum_domain::execution::ToolCallState;
    use cobordum_domain::public_id::IdKind;

    fn ready_update(input: String) -> ToolCallUpdateEvent {
        let agent = PublicId::new(IdKind::Agent);
        ToolCallUpdateEvent {
            org_id: PublicId::new(IdKind::Organization),
            project_id: PublicId::new(IdKind::Project),
            agent_id: agent,
            agent_profile_id: None,
            parent_agent_id: None,
            root_agent_id: agent,
            tool_call_id: PublicId::new(IdKind::ToolCall),
            parent_tool_call_id: None,
            state: ToolCallState::Ready,
            name: Some("lookup_ticket".to_owned()),
            input: Some(serde_json::json!({"body": input})),
            interaction_update: None,
        }
    }

    #[test]
    fn oversized_tool_updates_drop_only_their_input() {
        let origin = Uuid::new_v4();
        for (size, kept) in [(100, true), (20 * 1024, false)] {
            let mut update = ready_update("x".repeat(size));
            let agent = update.agent_id;
            let raw = wire_payload(
                origin,
                agent,
                SseStreamEvent::ToolCallUpdate(update.clone()),
            )
            .unwrap()
            .unwrap();
            assert!(raw.len() < PG_NOTIFY_SAFE_MAX_BYTES);
            let sent: PgStreamEnvelope = serde_json::from_str(&raw).unwrap();
            if !kept {
                update.input = None;
            }
            assert_eq!(sent.agent_id, agent);
            assert_eq!(sent.origin_instance_id, Some(origin));
            assert_eq!(sent.event, SseStreamEvent::ToolCallUpdate(update));
        }
    }

    #[test]
    fn oversized_model_previews_send_no_useless_notification() {
        let event = SseStreamEvent::ModelOutputDelta(ModelOutputDeltaEvent {
            agent_id: None,
            turn_id: PublicId::new(IdKind::AgentTurn),
            model_call_context_id: PublicId::new(IdKind::ModelCallContext),
            seq: 1,
            source_seq_start: 1,
            source_seq_end: 1,
            coalesced_count: 1,
            event: ModelDeltaKind::Error {
                error: StreamDeltaError {
                    message: "x".repeat(PG_NOTIFY_SAFE_MAX_BYTES),
                },
            },
        });
        let agent = PublicId::new(IdKind::Agent);
        assert_eq!(wire_payload(Uuid::nil(), agent, event).unwrap(), None);
    }

    #[tokio::test]
    #[ignore = "requires an isolated disposable COBORDUM_TEST_POSTGRES_URL"]
    async fn oversized_tool_update_crosses_independent_pools() {
        let url = std::env::var("COBORDUM_TEST_POSTGRES_URL").unwrap();
        let remote = PostgresNotifyEventBus::new(PgPool::connect(&url).await.unwrap());
        let sender = PostgresNotifyEventBus::new(PgPool::connect(&url).await.unwrap());
        remote.spawn_listener();
        let mut expected = ready_update("x".repeat(20 * 1024));
        let agent = expected.agent_id;
        let mut stream = remote.subscribe_agent_stream(agent).await.unwrap();
        let event = SseStreamEvent::ToolCallUpdate(expected.clone());
        expected.input = None;
        // LISTEN starts asynchronously, so repeat until the first arrival.
        let received = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                sender
                    .publish_agent_stream(agent, event.clone())
                    .await
                    .unwrap();
                let wait = std::time::Duration::from_millis(200);
                if let Ok(received) = tokio::time::timeout(wait, stream.next()).await {
                    return received.unwrap();
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(received, SseStreamEvent::ToolCallUpdate(expected));
    }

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
