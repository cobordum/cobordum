//! Lose the publisher after a tool transition commits, before its live update
//! or the first webhook attempt. The job must already be in SQL.
use super::*;
use cobordum_domain::events::ToolCallUpdateEvent;
use cobordum_domain::webhook::{WebhookEventType, WebhookScopeType};
use cobordum_ports::event_bus::{EventBusPort, WorkerControlSignal};
use cobordum_ports::storage::StoredResource;
use futures::stream::BoxStream;
use tokio::sync::mpsc;
use wiremock::{Mock, MockServer, ResponseTemplate};

const JOB: &str = "webhook_delivery";

struct Interrupt {
    at: ToolCallState,
    seen: mpsc::UnboundedSender<ToolCallUpdateEvent>,
}

#[async_trait]
impl EventBusPort for Interrupt {
    async fn publish_agent_stream(&self, _: PublicId, event: SseStreamEvent) -> DomainResult<()> {
        if let SseStreamEvent::ToolCallUpdate(update) = event
            && update.state == self.at
        {
            self.seen.send(update).unwrap();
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

async fn job(app: &Application, id: &str) -> Option<StoredResource> {
    app.deps.resources.get(JOB, id).await.unwrap()
}

#[tokio::test]
async fn interrupted_publisher_leaves_one_job_for_each_tool_transition() {
    for (step, at) in [
        ("authorize", ToolCallState::Ready),
        ("approve", ToolCallState::Ready),
        ("deny", ToolCallState::Completed),
        ("cancel", ToolCallState::Completed),
    ] {
        let (seen, mut updates) = mpsc::unbounded_channel();
        let app = build_app_with_async_mock_configured(
            SandboxIsolationMode::Direct,
            |_| async { Ok(tool_call_resp("ticket", "lookup_ticket", json!({"id":7}))) },
            |deps| {
                deps.config.queue_only_async = true;
                deps.event_bus = Arc::new(Interrupt { at, seen });
            },
        )
        .await;
        let (ctx, _, org, project) = setup_user_org_project(&app).await;
        let receiver = MockServer::start().await;
        Mock::given(wiremock::matchers::method("POST"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&receiver)
            .await;
        let hook = app
            .platform
            .create_event_webhook(
                &ctx,
                org,
                project,
                WebhookScopeType::Project,
                None,
                None,
                &receiver.uri(),
                vec![WebhookEventType::ToolCallUpdate],
                None,
            )
            .await
            .unwrap();
        let tools = if step == "authorize" {
            CUSTOM.replace("always_ask", "always_allow")
        } else {
            CUSTOM.to_owned()
        };
        let (agent, _) = launch(&app, &ctx, org, project, &tools, None).await;
        let (input, _) = app
            .agent_runtime
            .send_input(
                &ctx,
                org,
                project,
                agent.id,
                new_msg("ticket"),
                AgentInputDeliveryMode::Queued,
                None,
                false,
            )
            .await
            .unwrap();
        let transition = async {
            let run = app
                .agent_runtime
                .run_agent_turn(agent.id, input)
                .await
                .unwrap();
            if step == "cancel" {
                app.agent_runtime
                    .cancel_agent(&ctx, org, project, agent.id)
                    .await
                    .unwrap();
                return;
            }
            let mut answer = approve();
            answer.answers[0].option_indices[0] = usize::from(step == "deny");
            app.agent_runtime
                .resolve_interaction(
                    &ctx,
                    org,
                    project,
                    agent.id,
                    run.paused_on_interaction.unwrap(),
                    answer,
                )
                .await
                .unwrap();
        };
        let update = tokio::select! {
            () = transition => panic!("{step}: missing live update"),
            update = updates.recv() => update.unwrap(),
            () = tokio::time::sleep(Duration::from_secs(5)) => panic!("{step}: timed out"),
        };
        assert_eq!(tool(&app, update.tool_call_id).await.state, at);
        let id = format!("whd_{}_{}_{}", hook.id, update.tool_call_id, at.as_str());
        let pending = job(&app, &id).await.expect("committed without its webhook");
        assert_eq!(pending.state.as_deref(), Some("pending"), "{step}");

        app.platform.run_maintenance_cycle().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while job(&app, &id).await.unwrap().state.as_deref() != Some("delivered") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let sent: Vec<_> = receiver
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|request| request.headers["webhook-id"] == id.as_str())
            .collect();
        assert_eq!(sent.len(), 1, "{step}");
        let body: serde_json::Value = sent[0].body_json().unwrap();
        assert_eq!(body["state"], at.as_str());
    }
}
