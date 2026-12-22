//! Lose the publisher after its database transaction, before the live
//! notification or the immediate delivery attempt. Recover only from SQL.
use super::*;
use cobordum_domain::error::DomainResult;
use cobordum_ports::event_bus::{EventBusPort, WorkerControlSignal};
use cobordum_ports::storage::{AgentEventStorePort, ResourceStorePort};
use futures::stream::BoxStream;
use tokio::sync::mpsc;

struct Interrupt(mpsc::UnboundedSender<AgentEvent>);

#[async_trait::async_trait]
impl EventBusPort for Interrupt {
    async fn publish_agent_stream(&self, _: PublicId, event: SseStreamEvent) -> DomainResult<()> {
        if let SseStreamEvent::AgentEvent(event) = event {
            self.0.send(event).unwrap();
            std::future::pending::<()>().await;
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

async fn interrupt_publisher(database: &str) {
    let store = Arc::new(UnifiedSqlStore::connect(database).await.unwrap());
    let reader = if database == "sqlite::memory:" {
        store.clone()
    } else {
        Arc::new(UnifiedSqlStore::connect(database).await.unwrap())
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (addr, producer) = spawn_server_with_bus(true, store, Arc::new(Interrupt(tx))).await;
    let f = Fixture::at(addr, producer).await;
    let receiver = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&receiver)
        .await;
    let hook = f
        .post(
            "event-webhooks",
            json!({
                "scope":{"type":"agent","agent_id":f.agent},"url":receiver.uri(),
                "event_types":["agent_input"]
            }),
            201,
        )
        .await;
    // The losing select branch drops the publisher future during SSE.
    let event = tokio::select! {
        _ = f.config_change() => panic!("missing post-commit notification"),
        event = rx.recv() => event.unwrap(),
        _ = sleep(Duration::from_secs(8)) => panic!("notification timed out"),
    };
    let log = reader.list_events(event.agent_id, 0, 10).await.unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].id, event.id);
    let id = format!("whd_{}_{}", hook["id"].as_str().unwrap(), event.id);
    let job = reader
        .get(WEBHOOK_JOB, &id)
        .await
        .unwrap()
        .expect("committed event was missing its webhook");
    assert_eq!(job.state.as_deref(), Some("pending"));
    assert_eq!(job.payload["attempts"], 0);
    assert_eq!(job.payload["source"]["sequence"], event.sequence);
    assert!(receiver.received_requests().await.unwrap().is_empty());

    // A shared PostgreSQL test DB can contain unrelated pending work and audit
    // checkpoints. Only run cluster-wide maintenance in this private fixture.
    if database != "sqlite::memory:" {
        return;
    }
    f.race_recovery().await;
    f.await_job(WEBHOOK_JOB, &id, "delivered", 1).await;
    let requests = receiver.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].headers["webhook-id"], id);
    assert_eq!(
        requests[0].body_json::<Value>().unwrap()["data"]["id"],
        event.id.encode()
    );
}

#[tokio::test]
async fn sqlite_maintenance_recovers_after_event_commit() {
    interrupt_publisher("sqlite::memory:").await;
}

#[tokio::test]
#[ignore = "requires an isolated disposable COBORDUM_TEST_POSTGRES_URL"]
async fn postgres_event_and_delivery_visible_across_independent_pools() {
    interrupt_publisher(&std::env::var("COBORDUM_TEST_POSTGRES_URL").unwrap()).await;
}
