//! End-to-end lifecycle checks with isolated SQLite stores and scripted ports.
//! Queue-only cases run the same worker entry point deterministically.
use super::*;
use cobordum_app::agent_runtime_service::{
    AgentInputRecord, AgentRecord, KIND_AGENT_INPUT, KIND_INTERACTION, KIND_TOOL_CALL,
    ToolCallRecord, TurnRunSummary,
};
use cobordum_domain::events::{AgentEventPayload, SseStreamEvent};
use cobordum_domain::execution::ToolCallOutcome;
use cobordum_domain::execution::{AgentInputKind, AgentInputState, ToolCallState};
use cobordum_domain::interaction::{InteractionAnswer, InteractionResolution};
use cobordum_ports::mcp::{McpCallResult, McpClientPort, RemoteMcpTool};
use futures::StreamExt;
use serde_json::json;
fn new_msg(text: &str) -> Vec<ContentBlock> {
    vec![ContentBlock::Text {
        text: text.to_owned(),
        metadata: None,
    }]
}
fn config(tools: &str) -> String {
    format!(
        "version: v1\ninstruction: test\nmodel: {{ provider_config: local-ollama, name: mock-model }}\n{tools}"
    )
}
async fn launch(
    app: &Application,
    ctx: &AuthContext,
    oid: PublicId,
    pid: PublicId,
    tools: &str,
    msg: Option<&str>,
) -> (AgentRecord, Option<TurnRunSummary>) {
    let cfg = app
        .agent_runtime
        .create_agent_config(ctx, oid, pid, &config(tools), ConfigSourceFormat::Yaml)
        .await
        .unwrap();
    app.agent_runtime
        .launch_agent(
            ctx,
            oid,
            pid,
            cfg.id,
            None,
            None,
            msg.map(|s| s.to_owned()),
            None,
            true,
        )
        .await
        .unwrap()
}
fn approve() -> InteractionResolution {
    InteractionResolution {
        answers: vec![InteractionAnswer {
            option_indices: vec![0],
            text: None,
        }],
    }
}
fn swarm(source: &str) -> cobordum_domain::swarm::CompiledSwarmManifest {
    compile_swarm_manifest(
        parse_swarm_manifest(source, ConfigSourceFormat::Yaml).unwrap(),
        &BTreeMap::new(),
    )
    .unwrap()
}

const APPROVAL: &str = "tools:\n  get_current_time: {permission: {mode: always_ask}}";
const CUSTOM: &str = "tools:\n  lookup_ticket: {type: custom, description: Ticket, input_schema: {type: object}, permission: {mode: always_ask}}";

async fn scripted_app(
    handler: impl Fn(&ModelInvokeRequest) -> ModelInvokeResponse + Send + Sync + 'static,
) -> Application {
    build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        move |req| std::future::ready(Ok(handler(&req))),
        |deps| deps.config.queue_only_async = true,
    )
    .await
}

async fn run_next(app: &Application, agent_id: PublicId) -> TurnRunSummary {
    let input = app
        .agent_runtime
        .next_runnable_input(agent_id)
        .await
        .unwrap()
        .unwrap();
    app.agent_runtime
        .run_agent_turn(agent_id, input)
        .await
        .unwrap()
}

async fn tool(app: &Application, id: PublicId) -> ToolCallRecord {
    let row = app
        .deps
        .resources
        .get(KIND_TOOL_CALL, &id.encode())
        .await
        .unwrap()
        .unwrap();
    serde_json::from_value(row.payload).unwrap()
}

async fn inputs(app: &Application, state: &str) -> Vec<AgentInputRecord> {
    app.deps
        .resources
        .list_by_state(KIND_AGENT_INPUT, state, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|r| serde_json::from_value(r.payload).unwrap())
        .collect()
}

#[tokio::test]
async fn timed_out_swarm_drops_renewal_and_releases_the_lease() {
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        |_| std::future::pending(),
        |_| {},
    )
    .await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let spec = swarm(
        r#"
name: timed
limits:
  timeout_seconds: 1
agents:
  only:
    initial_message: hi
    config:
      instruction: test
      model: {provider_config: local-ollama, name: mock-model}
"#,
    );
    let err = app
        .swarm
        .run_swarm(&ctx, oid, pid, &spec, None, &BTreeMap::new(), None)
        .await
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::ServiceUnavailable);
    let agent_id = app
        .agent_runtime
        .list_project_agents_internal(oid, pid)
        .await
        .unwrap()[0]
        .id;
    let lock = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let agent = app
                .agent_runtime
                .get_agent_internal(agent_id)
                .await
                .unwrap();
            if agent.activity_state == AgentActivityState::Idle
                && let Some(lock) = app
                    .deps
                    .events
                    .try_acquire_runtime_lock(agent_id, "retry", 90)
                    .await
                    .unwrap()
            {
                break lock;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    app.deps
        .events
        .release_runtime_lock(agent_id, lock)
        .await
        .unwrap();
}

#[tokio::test]
async fn duplicate_input_after_claim_reuses_the_record_and_never_redispatches() {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let app = scripted_app(move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        text_resp("ok")
    })
    .await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, oid, pid, "", None).await;
    let submit = |msg: &str| {
        app.agent_runtime.send_input(
            &ctx,
            oid,
            pid,
            agent.id,
            new_msg(msg),
            AgentInputDeliveryMode::Queued,
            Some("same-key".to_owned()),
            true,
        )
    };
    let (first, original) = submit("order").await.unwrap();
    assert!(original.is_some());
    let (second, replay) = submit("order").await.unwrap();
    assert!(replay.is_none());
    assert_eq!(first.id, second.id);
    assert_eq!(second.state, AgentInputState::Resolved);
    assert_eq!(
        submit("different").await.unwrap_err().code,
        ErrorCode::IdempotencyKeyConflict
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(inputs(&app, "resolved").await.len(), 1);
    assert_eq!(
        serde_json::from_str::<AgentInputState>(r#""consumed""#).unwrap(),
        AgentInputState::Resolved
    );
}

#[tokio::test]
async fn queue_only_and_scheduled_requests_preserve_idempotency() {
    let app = scripted_app(|_| panic!("dedicated API process must not invoke a model")).await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, oid, pid, "", None).await;
    let second = Application::new(app.deps.clone());
    let a = app.agent_runtime.send_input_with_options(
        &ctx,
        oid,
        pid,
        agent.id,
        new_msg("first"),
        AgentInputDeliveryMode::Queued,
        Some("order".to_owned()),
        false,
        None,
        false,
    );
    let b = second.agent_runtime.send_input_with_options(
        &ctx,
        oid,
        pid,
        agent.id,
        new_msg("first"),
        AgentInputDeliveryMode::Queued,
        Some("order".to_owned()),
        false,
        None,
        false,
    );
    let (a, b) = tokio::join!(a, b);
    let a = a.unwrap();
    let b = b.unwrap();
    assert_eq!(a.0.id, b.0.id);
    assert_ne!(a.2, b.2);
    assert_eq!(inputs(&app, "received").await.len(), 1);
    let due = app.deps.clock.now() + Duration::from_secs(86_400);
    let schedule = |n: i32, due, cancel| {
        app.agent_runtime.send_input_with_options(
            &ctx,
            oid,
            pid,
            agent.id,
            new_msg("scheduled"),
            AgentInputDeliveryMode::Queued,
            Some(format!("schedule-{n}")),
            true,
            Some(due),
            cancel,
        )
    };
    assert_eq!(
        schedule(0, due, true).await.unwrap_err().code,
        ErrorCode::ValidationFailed
    );
    assert_eq!(
        schedule(0, due + Duration::from_secs(90 * 86_400), false)
            .await
            .unwrap_err()
            .code,
        ErrorCode::ValidationFailed
    );
    for n in 0..25 {
        let (input, run, inserted) = schedule(n, due, false).await.unwrap();
        assert_eq!(input.state, AgentInputState::Scheduled);
        assert!(run.is_none() && inserted);
    }
    assert_eq!(
        schedule(25, due, false).await.unwrap_err().code,
        ErrorCode::AgentBacklogFull
    );
    assert!(!schedule(0, due, false).await.unwrap().2);
    assert_eq!(inputs(&app, "scheduled").await.len(), 25);
    // Recreate a due instant in the past without a wall-clock sleep. The
    // same request is still a retry, but a new key cannot enqueue past work.
    let past = app.deps.clock.now() - Duration::from_secs(60);
    let id = schedule(0, due, false).await.unwrap().0.id;
    let mut row = app
        .deps
        .resources
        .get(KIND_AGENT_INPUT, &id.encode())
        .await
        .unwrap()
        .unwrap();
    row.payload["scheduled_for"] = json!(past);
    app.deps.resources.upsert(row).await.unwrap();
    let (retry, _, inserted) = schedule(0, past, false).await.unwrap();
    assert_eq!(retry.id, id);
    assert!(!inserted);
    assert_eq!(
        schedule(26, past, false).await.unwrap_err().code,
        ErrorCode::ValidationFailed
    );
}

#[tokio::test]
async fn custom_approval_waits_for_one_external_result_and_one_continuation() {
    let app = scripted_app(|req| {
        if req.messages.len() == 1 {
            return tool_call_resp(
                "provider-call-99",
                "lookup_ticket",
                json!({"ticket":"123-45-6789"}),
            );
        }
        let Some(ModelChatMessage::Assistant { tool_calls, .. }) = req.messages.get(1) else {
            panic!("missing assistant call")
        };
        assert_eq!(tool_calls[0].provider_call_id, "provider-call-99");
        assert_eq!(tool_calls[0].arguments["ticket"], "[REDACTED_PII]");
        let Some(ModelChatMessage::Tool {
            content,
            tool_call_id,
            ..
        }) = req.messages.last()
        else {
            panic!("missing tool history")
        };
        assert_eq!(tool_call_id, "provider-call-99");
        assert!(content.contains("REDACTED_PII") && content.contains("ticket"));
        assert!(!content.contains("123-45-6789") && !content.contains("excluded"));
        text_resp("done")
    })
    .await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, summary) = launch(&app, &ctx, oid, pid, CUSTOM, Some("ticket")).await;
    let iid = summary.unwrap().paused_on_interaction.unwrap();
    let prompt = app
        .deps
        .resources
        .get(KIND_INTERACTION, &iid.encode())
        .await
        .unwrap()
        .unwrap();
    assert!(!prompt.payload.to_string().contains("123-45-6789"));
    let second = Application::new(app.deps.clone());
    let (a, b) = tokio::join!(
        app.agent_runtime
            .resolve_interaction(&ctx, oid, pid, agent.id, iid, approve()),
        second
            .agent_runtime
            .resolve_interaction(&ctx, oid, pid, agent.id, iid, approve())
    );
    let id = a.unwrap().tool_call_id;
    assert_eq!(b.unwrap().tool_call_id, id);
    let tc = tool(&app, id).await;
    assert_eq!(tc.state, ToolCallState::Ready);
    assert_eq!(tc.input["ticket"], "123-45-6789");
    assert!(tc.outcome.is_none());
    assert!(inputs(&app, "received").await.is_empty());
    let result = vec![
        ContentBlock::StructuredData {
            value: json!({"ticket":"123-45-6789"}),
            exclude_from_model_context: false,
            metadata: None,
        },
        ContentBlock::StructuredData {
            value: json!({"excluded":true}),
            exclude_from_model_context: true,
            metadata: None,
        },
    ];
    let (a, b) = tokio::join!(
        app.agent_runtime.submit_custom_tool_result(
            &ctx,
            oid,
            pid,
            agent.id,
            id,
            ToolCallOutcome::Succeeded,
            result.clone()
        ),
        second.agent_runtime.submit_custom_tool_result(
            &ctx,
            oid,
            pid,
            agent.id,
            id,
            ToolCallOutcome::Succeeded,
            result
        )
    );
    assert_ne!(a.is_ok(), b.is_ok());
    assert_eq!(
        a.err().or_else(|| b.err()).unwrap().code,
        ErrorCode::ToolCallAlreadyCompleted
    );
    assert_eq!(inputs(&app, "received").await.len(), 1);
    assert_eq!(run_next(&app, agent.id).await.final_response, "done");
    assert_eq!(
        app.deps
            .events
            .list_events(agent.id, 0, 100)
            .await
            .unwrap()
            .iter()
            .filter(|e| matches!(e.payload, AgentEventPayload::ToolResult { .. }))
            .count(),
        1
    );
}

#[tokio::test]
async fn queued_input_waits_for_approval_and_continuation_then_runs_in_order() {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let app = scripted_app(move |req| match seen.fetch_add(1,Ordering::SeqCst) {
        0 => tool_call_resp("call", "get_current_time", json!({})),
        1 => {
            assert!(matches!(req.messages.last(), Some(ModelChatMessage::Tool {..})));
            text_resp("resumed")
        }
        2 => {
            assert!(matches!(req.messages.last(), Some(ModelChatMessage::User {content}) if content=="second"));
            text_resp("next")
        }
        _ => panic!("duplicate dispatch"),
    }).await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, summary) = launch(&app, &ctx, oid, pid, APPROVAL, Some("first")).await;
    let iid = summary.unwrap().paused_on_interaction.unwrap();
    let (queued, result) = app
        .agent_runtime
        .send_input(
            &ctx,
            oid,
            pid,
            agent.id,
            new_msg("second"),
            AgentInputDeliveryMode::Queued,
            Some("resume:1".to_owned()),
            true,
        )
        .await
        .unwrap();
    assert!(result.is_none());
    assert!(
        app.agent_runtime
            .next_runnable_input(agent.id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        app.agent_runtime
            .run_agent_turn(agent.id, queued)
            .await
            .unwrap_err()
            .code,
        ErrorCode::StateTransitionConflict
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // An independent gate must neither participate in this pause nor be
    // canceled as part of the tool lifecycle.
    let gate = app
        .agent_runtime
        .create_gate_interaction(
            oid, pid, agent.id, "review", "publish", "Proceed?", "yes|no",
        )
        .await
        .unwrap();
    app.agent_runtime
        .resolve_interaction(&ctx, oid, pid, agent.id, iid, approve())
        .await
        .unwrap();
    let next = app
        .agent_runtime
        .next_runnable_input(agent.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(next.input_kind, AgentInputKind::InteractionResponse);
    assert_eq!(run_next(&app, agent.id).await.final_response, "resumed");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert!(inputs(&app, "received").await.is_empty());
    let open = app
        .deps
        .resources
        .get(KIND_INTERACTION, &gate.id.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(open.state.as_deref(), Some("open"));
}

#[tokio::test]
async fn cancel_invalidates_approvals_and_steering_but_keeps_queued_work() {
    let app = scripted_app(|req| {
        if req.messages.len() == 1 {
            tool_call_resp("call", "get_current_time", json!({}))
        } else {
            text_resp("remaining")
        }
    })
    .await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, summary) = launch(&app, &ctx, oid, pid, APPROVAL, Some("first")).await;
    let iid = summary.unwrap().paused_on_interaction.unwrap();
    for mode in [
        AgentInputDeliveryMode::Queued,
        AgentInputDeliveryMode::Steering,
    ] {
        app.agent_runtime
            .send_input(
                &ctx,
                oid,
                pid,
                agent.id,
                new_msg("pending"),
                mode,
                None,
                false,
            )
            .await
            .unwrap();
    }
    assert!(
        app.agent_runtime
            .cancel_agent(&ctx, oid, pid, agent.id)
            .await
            .unwrap()
    );
    assert!(
        !app.agent_runtime
            .cancel_agent(&ctx, oid, pid, agent.id)
            .await
            .unwrap()
    );
    assert!(
        app.agent_runtime
            .resolve_interaction(&ctx, oid, pid, agent.id, iid, approve())
            .await
            .is_err()
    );
    let rows = app
        .deps
        .resources
        .list_by_state(KIND_TOOL_CALL, "completed", 10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].payload["outcome"], "canceled");
    assert_eq!(
        inputs(&app, "canceled").await[0].delivery_mode,
        AgentInputDeliveryMode::Steering
    );
    assert_eq!(
        inputs(&app, "received").await[0].delivery_mode,
        AgentInputDeliveryMode::Queued
    );
    assert_eq!(run_next(&app, agent.id).await.final_response, "remaining");
}

#[tokio::test]
async fn steering_closes_only_linked_tools_and_joins_the_next_model_call() {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let app = scripted_app(move |req| match seen.fetch_add(1,Ordering::SeqCst) {
        0 => {
            let mut answer = tool_call_resp("clock","get_current_time",json!({}));
            answer.tool_calls.push(ModelToolCallRequest {
                provider_call_id:"ticket".into(), name:"lookup_ticket".into(),arguments:json!({}),
            });
            answer
        }
        1 => {
            assert_eq!(req.messages.iter().filter(|m| matches!(m,ModelChatMessage::Tool{..})).count(),2);
            assert!(matches!(req.messages.last(),Some(ModelChatMessage::User{content}) if content=="redirect"));
            text_resp("redirected")
        }
        _ => panic!("steering should not open a second turn"),
    }).await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let config = format!(
        "{APPROVAL}\n  lookup_ticket: {{type: custom, description: Ticket, input_schema: {{type: object}}}}"
    );
    let (agent, summary) = launch(&app, &ctx, oid, pid, &config, Some("first")).await;
    let summary = summary.unwrap();
    let iid = summary.paused_on_interaction.unwrap();
    let custom = summary.paused_on_custom_tool.unwrap();
    let send = || {
        app.agent_runtime.send_input_with_options(
            &ctx,
            oid,
            pid,
            agent.id,
            new_msg("redirect"),
            AgentInputDeliveryMode::Steering,
            Some("steer".into()),
            true,
            None,
            true,
        )
    };
    assert!(send().await.unwrap().2);
    assert!(!send().await.unwrap().2);
    assert!(
        app.agent_runtime
            .resolve_interaction(&ctx, oid, pid, agent.id, iid, approve())
            .await
            .is_err()
    );
    assert_eq!(tool(&app, custom).await.state, ToolCallState::Ready);
    assert!(
        app.agent_runtime
            .next_runnable_input(agent.id)
            .await
            .unwrap()
            .is_none()
    );
    app.agent_runtime
        .submit_custom_tool_result(
            &ctx,
            oid,
            pid,
            agent.id,
            custom,
            ToolCallOutcome::Succeeded,
            new_msg("ticket"),
        )
        .await
        .unwrap();
    assert_eq!(run_next(&app, agent.id).await.final_response, "redirected");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(inputs(&app, "received").await.is_empty());
}

#[tokio::test]
async fn a_stale_worker_cannot_claim_a_deleted_input() {
    let app = scripted_app(|_| panic!("stale input executed")).await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, oid, pid, "", None).await;
    let (captured, _) = app
        .agent_runtime
        .send_input(
            &ctx,
            oid,
            pid,
            agent.id,
            new_msg("pending"),
            AgentInputDeliveryMode::Queued,
            None,
            false,
        )
        .await
        .unwrap();
    assert!(
        app.deps
            .resources
            .soft_delete(KIND_AGENT_INPUT, &captured.id.encode())
            .await
            .unwrap()
    );
    let err = app
        .agent_runtime
        .run_agent_turn(agent.id, captured)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::StateTransitionConflict);
    assert!(
        app.deps
            .events
            .list_events(agent.id, 0, 10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn media_is_rejected_before_enqueue_or_provider_call() {
    let app = scripted_app(|_| panic!("media silently lost")).await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, oid, pid, "", None).await;
    let media = ContentBlock::Media {
        media_type: "text/plain".into(),
        filename: None,
        data: "dGVzdA==".into(),
        metadata: None,
    };
    let err = app
        .agent_runtime
        .send_input(
            &ctx,
            oid,
            pid,
            agent.id,
            vec![media],
            AgentInputDeliveryMode::Queued,
            None,
            true,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedMediaType);
    assert!(inputs(&app, "received").await.is_empty());
    assert!(inputs(&app, "resolved").await.is_empty());
}

#[tokio::test]
async fn model_output_limit_continues_and_preserves_partial_text() {
    let app = scripted_app(|req| {
        if req.messages.len() == 1 {
            let mut partial = text_resp("first ");
            partial.stop_reason = ModelOutputStopReason::MaxTokens;
            partial
        } else {
            // Current Claude models refuse to continue their own last message.
            assert!(matches!(
                req.messages.as_slice(),
                [_, ModelChatMessage::Assistant { content, .. }, ModelChatMessage::User { content: more }]
                    if content == "first " && more.contains("cut off")
            ));
            text_resp("second")
        }
    }).await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, result) = launch(&app, &ctx, oid, pid, "", Some("continue")).await;
    assert_eq!(result.unwrap().final_response, "first second");
    assert_eq!(agent.activity_state, AgentActivityState::Idle);
}

#[tokio::test]
async fn an_answer_cut_off_before_its_first_word_is_not_requested_again() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let app = scripted_app(move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
        ModelInvokeResponse {
            stop_reason: ModelOutputStopReason::MaxTokens,
            ..text_resp("")
        }
    })
    .await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, oid, pid, "", None).await;
    let error = app
        .agent_runtime
        .send_input(
            &ctx,
            oid,
            pid,
            agent.id,
            new_msg("think"),
            AgentInputDeliveryMode::Queued,
            None,
            true,
        )
        .await
        .unwrap_err();
    assert!(
        error.message.contains("default_max_output_tokens"),
        "{error:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_blank_message_is_refused() {
    let app = scripted_app(|_| text_resp("answered")).await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, oid, pid, "", None).await;
    let error = app
        .agent_runtime
        .send_input(
            &ctx,
            oid,
            pid,
            agent.id,
            new_msg(" \n"),
            AgentInputDeliveryMode::Queued,
            None,
            false,
        )
        .await
        .unwrap_err();
    assert!(error.message.contains("blank"), "{error:?}");
}

#[tokio::test]
async fn last_step_tool_request_reports_incomplete_without_dispatch() {
    let app = scripted_app(|_| tool_call_resp("clock", "get_current_time", json!({}))).await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, oid, pid, "tools: {get_current_time: {}}", None).await;
    let err = app
        .agent_runtime
        .send_input(
            &ctx,
            oid,
            pid,
            agent.id,
            new_msg("long"),
            AgentInputDeliveryMode::Queued,
            None,
            true,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::UpstreamUnavailable);
    assert!(err.message.contains("step limit"));
    assert_eq!(
        app.deps
            .resources
            .list_by_state(KIND_TOOL_CALL, "completed", 100)
            .await
            .unwrap()
            .len(),
        cobordum_domain::execution::MAX_TURN_STEPS - 1
    );
    assert_eq!(
        app.agent_runtime
            .get_agent_internal(agent.id)
            .await
            .unwrap()
            .activity_state,
        AgentActivityState::Idle
    );
}

#[tokio::test]
async fn split_model_deltas_cannot_bypass_redaction() {
    use cobordum_domain::events::ModelDeltaKind;
    let app = scripted_app(|_| {
        let mut reply = text_resp("SSN 123-45-6789");
        reply.deltas = vec![
            ModelDeltaKind::TextDelta {
                block_index: 0,
                delta: "SSN 123-".into(),
            },
            ModelDeltaKind::TextDelta {
                block_index: 0,
                delta: "45-6789".into(),
            },
        ];
        reply
    })
    .await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, oid, pid, "", None).await;
    let mut stream = app
        .deps
        .event_bus
        .subscribe_agent_stream(agent.id)
        .await
        .unwrap();
    let (_, summary) = app
        .agent_runtime
        .send_input(
            &ctx,
            oid,
            pid,
            agent.id,
            new_msg("question"),
            AgentInputDeliveryMode::Queued,
            None,
            true,
        )
        .await
        .unwrap();
    let response = summary.unwrap().final_response;
    let emitted = tokio::time::timeout(Duration::from_secs(2), async {
        let mut text = String::new();
        while let Some(event) = stream.next().await {
            match event {
                SseStreamEvent::ModelOutputDelta(d) => {
                    if let ModelDeltaKind::TextDelta { delta, .. } = d.event {
                        text.push_str(&delta);
                    }
                }
                SseStreamEvent::AgentEvent(ev)
                    if matches!(ev.payload, AgentEventPayload::ModelOutput { .. }) =>
                {
                    break;
                }
                _ => {}
            }
        }
        text
    })
    .await
    .unwrap();
    assert_eq!(response, "SSN [REDACTED_PII]");
    assert_eq!(emitted, response);
}

#[tokio::test]
async fn custom_call_cap_applies_to_the_entire_batch_before_publication() {
    let app = scripted_app(|_| {
        let mut reply = tool_call_resp("id", "lookup_ticket", json!({}));
        reply.tool_calls = (0..65)
            .map(|id| ModelToolCallRequest {
                provider_call_id: format!("call-{id}"),
                name: "lookup_ticket".into(),
                arguments: json!({"n":id}),
            })
            .collect();
        reply
    })
    .await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, _) = launch(
        &app,
        &ctx,
        oid,
        pid,
        &CUSTOM.replace("always_ask", "always_allow"),
        None,
    )
    .await;
    let err = app
        .agent_runtime
        .send_input(
            &ctx,
            oid,
            pid,
            agent.id,
            new_msg("lookup"),
            AgentInputDeliveryMode::Queued,
            None,
            true,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ContractViolation);
    assert!(
        app.deps
            .resources
            .list_by_state(KIND_TOOL_CALL, "ready", 100)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn custom_cap_survives_pause_and_resume() {
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        |_| std::future::ready(Ok(tool_call_resp("ticket", "lookup_ticket", json!({})))),
        |deps| {
            deps.config.queue_only_async = true;
            deps.config.default_guardrails.max_tool_calls_per_turn = 1;
        },
    )
    .await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, first) = launch(
        &app,
        &ctx,
        oid,
        pid,
        &CUSTOM.replace("always_ask", "always_allow"),
        Some("lookup"),
    )
    .await;
    app.agent_runtime
        .submit_custom_tool_result(
            &ctx,
            oid,
            pid,
            agent.id,
            first.unwrap().paused_on_custom_tool.unwrap(),
            ToolCallOutcome::Succeeded,
            new_msg("answer"),
        )
        .await
        .unwrap();
    let input = app
        .agent_runtime
        .next_runnable_input(agent.id)
        .await
        .unwrap()
        .unwrap();
    let err = app
        .agent_runtime
        .run_agent_turn(agent.id, input)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ContractViolation);
    assert!(
        app.deps
            .resources
            .list_by_state(KIND_TOOL_CALL, "ready", 10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn ready_timeouts_distinguish_zero_finite_and_omitted() {
    let app = scripted_app(|req| {
        if req.messages.len() == 1 {
            tool_call_resp("ticket", "lookup_ticket", json!({}))
        } else {
            text_resp("done")
        }
    })
    .await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let custom = |timeout: &str| {
        format!(
            "tools:\n  lookup_ticket: {{type: custom, description: Ticket, input_schema: {{type: object}}{timeout}}}"
        )
    };
    let (_, summary) = launch(
        &app,
        &ctx,
        oid,
        pid,
        &custom(", timeout_seconds: 0"),
        Some("lookup"),
    )
    .await;
    assert_eq!(summary.unwrap().final_response, "done");
    assert_eq!(
        app.deps
            .resources
            .list_by_state(KIND_TOOL_CALL, "completed", 10)
            .await
            .unwrap()[0]
            .payload["outcome"],
        "failed"
    );
    let (agent, summary) = launch(
        &app,
        &ctx,
        oid,
        pid,
        &custom(", timeout_seconds: 10"),
        Some("lookup"),
    )
    .await;
    let id = summary.unwrap().paused_on_custom_tool.unwrap();
    let mut record = app
        .deps
        .resources
        .get(KIND_TOOL_CALL, &id.encode())
        .await
        .unwrap()
        .unwrap();
    assert!(record.payload["timeout_at"].is_string());
    record.payload["timeout_at"] = json!(app.deps.clock.now() - Duration::from_secs(1));
    app.deps.resources.upsert(record).await.unwrap();
    let err = app
        .agent_runtime
        .submit_custom_tool_result(
            &ctx,
            oid,
            pid,
            agent.id,
            id,
            ToolCallOutcome::Succeeded,
            new_msg("late"),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ToolCallAlreadyCompleted);
    assert_eq!(tool(&app, id).await.outcome, Some(ToolCallOutcome::Failed));
    assert_eq!(run_next(&app, agent.id).await.final_response, "done");
    let (_, summary) = launch(&app, &ctx, oid, pid, &custom(""), Some("lookup")).await;
    let id = summary.unwrap().paused_on_custom_tool.unwrap();
    let mut record = app
        .deps
        .resources
        .get(KIND_TOOL_CALL, &id.encode())
        .await
        .unwrap()
        .unwrap();
    assert!(record.payload.get("timeout_at").is_none());
    record.created_at -= Duration::from_secs(86_400);
    record.updated_at = record.created_at;
    app.deps.resources.upsert(record).await.unwrap();
    app.platform.run_maintenance_cycle().await.unwrap();
    assert_eq!(tool(&app, id).await.state, ToolCallState::Ready);
}

#[tokio::test]
async fn paused_dependency_prevents_downstream_dispatch() {
    let app = scripted_app(|req| {
        if req.system_instruction == "publisher" {
            panic!("downstream executed")
        } else {
            tool_call_resp("call", "get_current_time", json!({}))
        }
    })
    .await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let spec = swarm(
        r#"
name: approvals
agents:
  reviewer:
    initial_message: review
    config:
      instruction: reviewer
      model: {provider_config: local-ollama, name: mock-model}
      tools:
        get_current_time: {permission: {mode: always_ask}}
  publisher:
    depends_on: [reviewer]
    initial_message: publish
    config:
      instruction: publisher
      model: {provider_config: local-ollama, name: mock-model}
"#,
    );
    let error = app
        .swarm
        .run_swarm(&ctx, oid, pid, &spec, None, &BTreeMap::new(), None)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::StateTransitionConflict);
    assert_eq!(
        app.deps
            .resources
            .list_by_state(KIND_INTERACTION, "open", 32)
            .await
            .unwrap()
            .len(),
        1
    );
}

struct FixtureMcp(bool);
#[async_trait]
impl McpClientPort for FixtureMcp {
    async fn discover_tools(&self, _: &str, _: Option<&str>) -> DomainResult<Vec<RemoteMcpTool>> {
        Ok(vec![RemoteMcpTool {
            name: "lookup".into(),
            description: Some("Lookup".to_owned()),
            input_schema: json!({"type":"object"}),
        }])
    }
    async fn call_tool(
        &self,
        _: &str,
        _: Option<&str>,
        _: &str,
        _: serde_json::Value,
    ) -> DomainResult<McpCallResult> {
        Ok(McpCallResult {
            is_error: self.0,
            content: vec![json!({"type":"text","text":"lookup failed, SSN 123-45-6789"})],
        })
    }
}

#[tokio::test]
async fn mcp_protocol_errors_fail_and_successes_have_no_unredacted_structured_copy() {
    for is_error in [true, false] {
        let app = build_app_with_async_mock_configured(
            SandboxIsolationMode::Direct,
            |req| async move {
                Ok(if req.messages.len() == 1 {
                    tool_call_resp("call", "mcp__test__lookup", json!({}))
                } else {
                    assert!(!format!("{:?}", req.messages).contains("123-45-6789"));
                    text_resp("ok")
                })
            },
            |deps| deps.mcp_client = Arc::new(FixtureMcp(is_error)),
        )
        .await;
        let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
        let tools = "mcp:\n  test:\n    url: http://127.0.0.1:8080\n    tools: {lookup: {enabled: true, permission: {mode: always_allow}}}";
        let (agent, _) = launch(&app, &ctx, oid, pid, tools, Some("lookup")).await;
        let events = app.deps.events.list_events(agent.id, 0, 10).await.unwrap();
        let (outcome, blocks) = events
            .into_iter()
            .find_map(|e| {
                if let AgentEventPayload::ToolResult {
                    outcome,
                    content_blocks,
                    ..
                } = e.payload
                {
                    Some((outcome, content_blocks))
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(
            outcome,
            if is_error {
                ToolCallOutcome::Failed
            } else {
                ToolCallOutcome::Succeeded
            }
        );
        assert!(
            serde_json::to_string(&blocks)
                .unwrap()
                .contains("[REDACTED_PII]")
        );
        assert!(
            !serde_json::to_string(&blocks)
                .unwrap()
                .contains("123-45-6789")
        );
    }
}

#[tokio::test]
async fn immediate_and_deferred_mcp_tools_are_discoverable_and_ask_by_default() {
    for deferred in [false, true] {
        let app = build_app_with_async_mock_configured(SandboxIsolationMode::Direct, move |req| async move {
            if req.messages.len() == 1 && deferred {
                assert!(req.tools.iter().any(|tool| tool.name == "tool_search"));
                assert!(!req.tools.iter().any(|tool| tool.name == "mcp__test__lookup"));
                return Ok(tool_call_resp("search", "tool_search",json!({"pattern":"lookup"})));
            }
            let lookup = req.tools.iter().find(|tool| tool.name == "mcp__test__lookup").unwrap();
            assert_eq!(lookup.description,"Lookup");
            assert_eq!(lookup.input_schema,json!({"type":"object"}));
            if req.messages.iter().any(|msg| matches!(msg,ModelChatMessage::Tool{tool_name,..} if tool_name=="mcp__test__lookup")) {
                Ok(text_resp("finished"))
            } else {
                Ok(tool_call_resp("lookup","mcp__test__lookup",json!({})))
            }
        }, |deps| {
            deps.config.queue_only_async = true;
            deps.mcp_client = Arc::new(FixtureMcp(false));
        }).await;
        let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
        let mcp = if deferred {
            "mcp:\n  test:\n    url: http://127.0.0.1:8080\n    deferred: true\n    tools: {lookup: {enabled: true, deferred: null}}"
        } else {
            "mcp:\n  test:\n    url: http://127.0.0.1:8080"
        };
        let (agent, summary) = launch(&app, &ctx, oid, pid, mcp, Some("lookup")).await;
        let summary = summary.unwrap();
        assert_eq!(summary.stop_reason, None);
        let interaction = summary.paused_on_interaction.unwrap();
        let approved = app
            .agent_runtime
            .resolve_interaction(&ctx, oid, pid, agent.id, interaction, approve())
            .await
            .unwrap();
        assert_eq!(
            tool(&app, approved.tool_call_id).await.outcome,
            Some(ToolCallOutcome::Succeeded)
        );
        assert_eq!(
            run_next(&app, agent.id).await.stop_reason,
            Some(ModelOutputStopReason::EndTurn)
        );
    }
}

#[tokio::test]
async fn promoting_a_message_cancels_the_linked_call_and_keeps_the_original_request_key() {
    let app = scripted_app(|req| {
        if req.messages.len()==1 {
            tool_call_resp("clock","get_current_time",json!({}))
        } else {
            assert!(matches!(req.messages.last(), Some(ModelChatMessage::User{content}) if content=="redirect"));
            text_resp("redirected")
        }
    }).await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, oid, pid, APPROVAL, Some("begin")).await;
    let submit = || {
        app.agent_runtime.send_input(
            &ctx,
            oid,
            pid,
            agent.id,
            new_msg("redirect"),
            AgentInputDeliveryMode::Queued,
            Some("promoted".to_owned()),
            false,
        )
    };
    let queued = submit().await.unwrap().0;
    let promoted = app
        .agent_runtime
        .promote_queued_input(&ctx, oid, pid, agent.id, queued.id, true)
        .await
        .unwrap();
    assert_eq!(promoted.delivery_mode, AgentInputDeliveryMode::Steering);
    assert_eq!(submit().await.unwrap().0.id, promoted.id);
    assert_eq!(inputs(&app, "received").await.len(), 2);
    assert_eq!(run_next(&app, agent.id).await.final_response, "redirected");
    assert_eq!(submit().await.unwrap().0.id, promoted.id);
}

#[tokio::test]
async fn old_lock_cancellation_cannot_interrupt_a_new_owner() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let finish = Arc::new(tokio::sync::Notify::new());
    let (notify, resume) = (entered.clone(), finish.clone());
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        move |_| {
            let (notify, resume) = (notify.clone(), resume.clone());
            async move {
                notify.notify_one();
                resume.notified().await;
                Ok(text_resp("new owner"))
            }
        },
        |deps| deps.config.queue_only_async = true,
    )
    .await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, oid, pid, "", None).await;
    let old = app
        .deps
        .events
        .try_acquire_runtime_lock(agent.id, "previous", 90)
        .await
        .unwrap()
        .unwrap();
    app.deps
        .events
        .release_runtime_lock(agent.id, old)
        .await
        .unwrap();
    let (input, _) = app
        .agent_runtime
        .send_input(
            &ctx,
            oid,
            pid,
            agent.id,
            new_msg("begin"),
            AgentInputDeliveryMode::Queued,
            None,
            false,
        )
        .await
        .unwrap();
    let runtime = app.agent_runtime.clone();
    let task = tokio::spawn(async move { runtime.run_agent_turn(agent.id, input).await });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    app.agent_runtime
        .handle_cancel_signal_for_lock(agent.id, Some(old))
        .await;
    finish.notify_one();
    let summary = task.await.unwrap().unwrap();
    assert_eq!(summary.stop_reason, Some(ModelOutputStopReason::EndTurn));
    assert_eq!(summary.final_response, "new owner");
}

#[tokio::test]
async fn incomplete_model_outcomes_are_not_reported_as_end_turn() {
    for reason in [
        ModelOutputStopReason::Refusal,
        ModelOutputStopReason::ContentFilter,
    ] {
        let app = scripted_app(move |_| {
            let mut answer = text_resp("can't answer");
            answer.stop_reason = reason;
            answer
        })
        .await;
        let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
        let (_, summary) = launch(&app, &ctx, oid, pid, "", Some("request")).await;
        assert_eq!(summary.unwrap().stop_reason, Some(reason));
    }
}

#[path = "owned_turn.rs"]
mod owned_turn;

#[tokio::test]
async fn an_empty_answer_is_not_sent_back_to_the_provider() {
    let app = scripted_app(|req| {
        for message in &req.messages {
            if let ModelChatMessage::Assistant {
                content,
                tool_calls,
            } = message
            {
                assert!(!content.is_empty() || !tool_calls.is_empty());
            }
        }
        match req.messages.len() {
            1 => ModelInvokeResponse {
                stop_reason: ModelOutputStopReason::Refusal,
                ..text_resp("")
            },
            _ => text_resp("answered"),
        }
    })
    .await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, oid, pid, "", Some("first")).await;
    app.agent_runtime
        .send_input(
            &ctx,
            oid,
            pid,
            agent.id,
            new_msg("second"),
            AgentInputDeliveryMode::Queued,
            None,
            false,
        )
        .await
        .unwrap();
    let summary = run_next(&app, agent.id).await;
    assert_eq!(summary.final_response, "answered");
}

#[tokio::test]
async fn a_malformed_question_goes_back_to_the_model_instead_of_the_operator() {
    let app = scripted_app(|req| {
        let result = req.messages.iter().rev().find_map(|m| match m {
            ModelChatMessage::Tool { content, .. } => Some(content.clone()),
            _ => None,
        });
        let questions = match result {
            None => json!([{"question":"Where?","options":["staging"]}]),
            Some(error) => {
                assert!(error.contains("prompt"), "{error}");
                json!([{"prompt":"Where?","options":["staging"]}])
            }
        };
        tool_call_resp("q", "ask_question", json!({"questions":questions}))
    })
    .await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (_, summary) = launch(
        &app,
        &ctx,
        oid,
        pid,
        "tools:\n  ask_question: {}",
        Some("ask"),
    )
    .await;
    let gate = summary.unwrap().paused_on_interaction.unwrap();
    let row = app
        .deps
        .resources
        .get("agent_interaction", &gate.encode())
        .await
        .unwrap()
        .unwrap();
    let question = &row.payload["request"]["questions"][0];
    assert_eq!(question["prompt"], "Where?");
    assert_eq!(question["options"][0]["label"], "staging");
}

#[tokio::test]
async fn stale_running_tool_finishes_once_after_lease_release() {
    use cobordum_domain::execution::INTERRUPTED_TOOL_MESSAGE;
    let app = scripted_app(|req| {
        if req.messages.len() == 1 {
            tool_call_resp("ticket", "lookup_ticket", json!({}))
        } else {
            assert!(matches!(
                req.messages.last(),
                Some(ModelChatMessage::Tool { .. })
            ));
            text_resp("resumed")
        }
    })
    .await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, run) = launch(
        &app, &ctx, oid, pid,
        "tools:\n  lookup_ticket: {type: custom, description: Ticket, input_schema: {type: object}}",
        Some("lookup"),
    ).await;
    let id = run.unwrap().paused_on_custom_tool.unwrap();
    let mut row = app
        .deps
        .resources
        .get(KIND_TOOL_CALL, &id.encode())
        .await
        .unwrap()
        .unwrap();
    row.state = Some("running".to_owned());
    row.payload["state"] = json!("running");
    row.updated_at -= Duration::from_secs(31 * 60);
    // An approved watch may take an hour and holds no lease.
    let mut watch = row.clone();
    watch.payload["name"] = json!("watch_process");
    watch.payload["input"] = json!({"timeout_seconds":3600});
    app.deps.resources.upsert(watch).await.unwrap();
    app.platform.run_maintenance_cycle().await.unwrap();
    assert_eq!(tool(&app, id).await.state, ToolCallState::Running);
    app.deps.resources.upsert(row).await.unwrap();
    let lease = app
        .deps
        .events
        .try_acquire_runtime_lock(agent.id, "live", 90)
        .await
        .unwrap()
        .unwrap();
    app.platform.run_maintenance_cycle().await.unwrap();
    assert_eq!(tool(&app, id).await.state, ToolCallState::Running);
    app.deps
        .events
        .release_runtime_lock(agent.id, lease)
        .await
        .unwrap();
    app.platform.run_maintenance_cycle().await.unwrap();
    app.platform.run_maintenance_cycle().await.unwrap();
    let done = tool(&app, id).await;
    assert_eq!(done.state, ToolCallState::Completed);
    assert_eq!(done.outcome, Some(ToolCallOutcome::Failed));
    assert_eq!(done.output_text.as_deref(), Some(INTERRUPTED_TOOL_MESSAGE));
    let events = app.deps.events.list_events(agent.id, 0, 100).await.unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e.payload,
        AgentEventPayload::ToolResult { tool_call_id, outcome: ToolCallOutcome::Failed, .. }
        if tool_call_id == id))
            .count(),
        1
    );
    assert_eq!(inputs(&app, "received").await.len(), 1);
    assert_eq!(run_next(&app, agent.id).await.final_response, "resumed");
}

#[tokio::test]
async fn incomplete_responses_never_authorize_parsed_tools() {
    for reason in [
        ModelOutputStopReason::EndTurn,
        ModelOutputStopReason::MaxTokens,
        ModelOutputStopReason::Refusal,
        ModelOutputStopReason::ContentFilter,
        ModelOutputStopReason::Error,
    ] {
        let app = scripted_app(move |_| {
            let mut answer = tool_call_resp("call", "get_current_time", json!({}));
            answer.stop_reason = reason;
            answer
        })
        .await;
        let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
        let (agent, _) = launch(&app, &ctx, oid, pid, APPROVAL, None).await;
        let error = app
            .agent_runtime
            .send_input(
                &ctx,
                oid,
                pid,
                agent.id,
                new_msg("request"),
                AgentInputDeliveryMode::Queued,
                None,
                true,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::UpstreamUnavailable);
        assert!(
            app.deps
                .resources
                .list(KIND_TOOL_CALL, None, None, None, false)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn blocked_steering_is_consumed_without_ending_the_turn() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let (signal, wait) = (entered.clone(), resume.clone());
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        move |req| {
            let (signal, wait) = (signal.clone(), wait.clone());
            async move {
                assert!(!format!("{:?}", req.messages).contains("blocked input"));
                if matches!(req.messages.last(), Some(ModelChatMessage::Tool { .. })) {
                    return Ok(text_resp("done"));
                }
                signal.notify_one();
                wait.notified().await;
                Ok(tool_call_resp("time", "get_current_time", json!({})))
            }
        },
        |deps| {
            deps.config.queue_only_async = true;
            deps.config.default_guardrails.custom_blocked_patterns = vec!["blocked input".into()];
        },
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, org, project, "", None).await;
    let send = |text, mode| {
        app.agent_runtime.send_input(
            &ctx,
            org,
            project,
            agent.id,
            new_msg(text),
            mode,
            None,
            false,
        )
    };
    send("start", AgentInputDeliveryMode::Queued).await.unwrap();
    let steer = async {
        entered.notified().await;
        let (input, _) = send("blocked input", AgentInputDeliveryMode::Steering)
            .await
            .unwrap();
        resume.notify_one();
        input.id
    };
    let (summary, steering) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(run_next(&app, agent.id), steer)
    })
    .await
    .unwrap();
    assert_eq!(summary.final_response, "done");
    assert!(inputs(&app, "received").await.is_empty());
    let entries = app.deps.audit_log.list(Some(org), 0, 500).await.unwrap();
    let blocked: Vec<_> = entries
        .iter()
        .filter(|e| e.action == "guardrail.input_blocked")
        .collect();
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0].details["input_id"], json!(steering));
}

#[tokio::test]
async fn cancel_during_model_invocation_ignores_steering_and_drains_queued_work() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let (signal, seen) = (entered.clone(), calls.clone());
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        move |req| {
            let (signal, seen) = (signal.clone(), seen.clone());
            async move {
                match seen.fetch_add(1, Ordering::SeqCst) {
                    0 => {
                        signal.notify_one();
                        std::future::pending().await
                    }
                    1 => {
                        assert!(matches!(req.messages.last(), Some(ModelChatMessage::User {content}) if content == "queued"));
                        assert!(!req.messages.iter().any(|message| matches!(message, ModelChatMessage::User {content} if content == "steering")));
                        Ok(text_resp("done"))
                    }
                    _ => panic!("duplicate dispatch"),
                }
            }
        },
        |deps| deps.config.queue_only_async = true,
    ).await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, oid, pid, "", None).await;
    let send = |text, mode| {
        app.agent_runtime
            .send_input(&ctx, oid, pid, agent.id, new_msg(text), mode, None, false)
    };
    let (opening, _) = send("first", AgentInputDeliveryMode::Queued).await.unwrap();
    let runtime = app.agent_runtime.clone();
    let worker = tokio::spawn(async move { runtime.run_agent_turn(agent.id, opening).await });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    send("queued", AgentInputDeliveryMode::Queued)
        .await
        .unwrap();
    let (steering, _) = send("steering", AgentInputDeliveryMode::Steering)
        .await
        .unwrap();
    assert!(
        app.agent_runtime
            .cancel_agent(&ctx, oid, pid, agent.id)
            .await
            .unwrap()
    );
    let summary = tokio::time::timeout(Duration::from_secs(2), worker)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(summary.stop_reason, None);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(inputs(&app, "canceled").await[0].id, steering.id);
    assert!(inputs(&app, "received").await.is_empty());
}

#[tokio::test]
async fn separate_runtimes_share_one_swarm_quota_and_archive_fence() {
    use cobordum_app::agent_runtime_service::SwarmAgentLimits;
    let app = scripted_app(|_| panic!("registration cannot invoke a provider")).await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let config = app
        .agent_runtime
        .create_agent_config(&ctx, oid, pid, &config(""), ConfigSourceFormat::Yaml)
        .await
        .unwrap();
    let (root, _) = app
        .agent_runtime
        .launch_agent_with_swarm_limits(
            &ctx,
            oid,
            pid,
            config.id,
            None,
            None,
            None,
            None,
            Some(SwarmAgentLimits {
                swarm_run_id: app.deps.ids.next_uuid(),
                max_total_agents: 2,
                max_messages_per_agent: 8,
            }),
            true,
        )
        .await
        .unwrap();
    let make_child = |n: u32| {
        let other = Application::new(app.deps.clone());
        let ctx = &ctx;
        async move {
            other
                .agent_runtime
                .launch_child_agent(
                    ctx,
                    oid,
                    pid,
                    root.id,
                    config.id,
                    None,
                    format!("candidate-{n}"),
                    None,
                    None,
                    TaintLevel::Trusted,
                )
                .await
        }
    };
    let results = futures::future::join_all((0..6).map(make_child)).await;
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    for failure in results.iter().filter_map(|result| result.as_ref().err()) {
        assert_eq!(failure.code, ErrorCode::Forbidden);
    }
    let child = results.into_iter().find_map(Result::ok).unwrap();
    app.agent_runtime
        .archive_agent_internal(child.id)
        .await
        .unwrap();
    let (archived, _raced) = tokio::join!(
        app.agent_runtime.archive_agent_internal(root.id),
        make_child(7)
    );
    assert_eq!(archived.unwrap().state, AgentState::Archived);
    assert!(make_child(8).await.is_err());
    let agents = app
        .agent_runtime
        .list_project_agents_internal(oid, pid)
        .await
        .unwrap();
    assert!(
        agents
            .iter()
            .all(|member| member.state == AgentState::Archived)
    );
}

#[tokio::test]
async fn rejecting_an_invalid_initial_message_does_not_leave_an_agent() {
    let app = scripted_app(|_| panic!("invalid input cannot be dispatched")).await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let config = app
        .agent_runtime
        .create_agent_config(&ctx, oid, pid, &config(""), ConfigSourceFormat::Yaml)
        .await
        .unwrap();
    let too_large = "x".repeat(cobordum_domain::events::MAX_NON_MEDIA_BLOCKS_BYTES + 1);
    let error = app
        .agent_runtime
        .launch_agent(
            &ctx,
            oid,
            pid,
            config.id,
            None,
            None,
            Some(too_large),
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::RequestTooLarge);
    assert!(
        app.agent_runtime
            .list_project_agents_internal(oid, pid)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn tool_updates_only_report_running_for_authorized_executions() {
    use ToolCallState::{AwaitingPermission, Completed, Running, Waiting};
    for (name, policy, answer, expected, outcome) in [
        (
            "get_current_time",
            "always_allow",
            None,
            vec![Running, Completed],
            ToolCallOutcome::Succeeded,
        ),
        (
            "get_current_time",
            "always_ask",
            Some(0),
            vec![AwaitingPermission, Running, Completed],
            ToolCallOutcome::Succeeded,
        ),
        (
            "get_current_time",
            "always_ask",
            Some(1),
            vec![AwaitingPermission, Completed],
            ToolCallOutcome::Denied,
        ),
        (
            "get_current_time",
            "always_deny",
            None,
            vec![Completed],
            ToolCallOutcome::Denied,
        ),
        (
            "ask_question",
            "always_allow",
            Some(0),
            vec![Waiting, Completed],
            ToolCallOutcome::Succeeded,
        ),
    ] {
        let app = scripted_app(move |req| {
            if req.messages.len() == 1 {
                let args = if name == "ask_question" {
                    json!({"questions":[{"prompt":"Proceed?", "options":[{"label":"Yes"}]}]})
                } else {
                    json!({})
                };
                tool_call_resp("provider1", name, args)
            } else {
                text_resp("done")
            }
        })
        .await;
        let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
        let tools = format!("tools:\n  {name}: {{permission: {{mode: {policy}}}}}");
        let (agent, _) = launch(&app, &ctx, oid, pid, &tools, None).await;
        let mut events = app
            .deps
            .event_bus
            .subscribe_agent_stream(agent.id)
            .await
            .unwrap();
        let (_, run) = app
            .agent_runtime
            .send_input(
                &ctx,
                oid,
                pid,
                agent.id,
                new_msg("first"),
                AgentInputDeliveryMode::Queued,
                None,
                true,
            )
            .await
            .unwrap();
        if let Some(choice) = answer {
            let interaction = run.unwrap().paused_on_interaction.unwrap();
            let mut answer = approve();
            answer.answers[0].option_indices[0] = choice;
            app.agent_runtime
                .resolve_interaction(&ctx, oid, pid, agent.id, interaction, answer)
                .await
                .unwrap();
            assert_eq!(run_next(&app, agent.id).await.final_response, "done");
        }
        let (states, id) = tokio::time::timeout(Duration::from_secs(2), async {
            let mut states = Vec::new();
            while let Some(event) = events.next().await {
                if let SseStreamEvent::ToolCallUpdate(update) = event {
                    states.push(update.state);
                    if update.state.is_terminal() {
                        return (states, update.tool_call_id);
                    }
                }
            }
            panic!("tool stream ended before completion");
        })
        .await
        .unwrap();
        assert_eq!(states, expected, "{name} {policy}");
        assert_eq!(tool(&app, id).await.outcome, Some(outcome));
    }
}

/// A pre-sequenced import can exhaust the local sequence space. That gives
/// a deterministic append failure after all resource writes, with no mocks.
async fn exhaust_sequences(app: &Application, agent: PublicId, slots_left: i64) {
    let mut event = app
        .deps
        .events
        .list_events(agent, 0, 1)
        .await
        .unwrap()
        .remove(0);
    event.sequence = cobordum_domain::events::MAX_AGENT_SEQUENCE - slots_left;
    app.deps.events.append_event(&event).await.unwrap();
}

#[tokio::test]
async fn failed_tool_result_append_rolls_back_completion_and_cancellation() {
    let app = scripted_app(|_| tool_call_resp("clock", "get_current_time", json!({}))).await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    for operation in ["deny", "steer", "promote", "cancel"] {
        let (agent, run) = launch(&app, &ctx, oid, pid, APPROVAL, Some("clock")).await;
        let iid = run.unwrap().paused_on_interaction.unwrap();
        let pending = app
            .deps
            .resources
            .get(KIND_INTERACTION, &iid.encode())
            .await
            .unwrap()
            .unwrap();
        let queued = app
            .agent_runtime
            .send_input(
                &ctx,
                oid,
                pid,
                agent.id,
                new_msg("next"),
                AgentInputDeliveryMode::Queued,
                None,
                false,
            )
            .await
            .unwrap()
            .0;
        // A cancel request has one control event before its failed tool result.
        exhaust_sequences(&app, agent.id, i64::from(operation == "cancel")).await;
        let error = match operation {
            "deny" => {
                let mut denial = approve();
                denial.answers[0].option_indices[0] = 1;
                app.agent_runtime
                    .resolve_interaction(&ctx, oid, pid, agent.id, iid, denial)
                    .await
                    .unwrap_err()
            }
            "steer" => app
                .agent_runtime
                .send_input_with_options(
                    &ctx,
                    oid,
                    pid,
                    agent.id,
                    new_msg("steering"),
                    AgentInputDeliveryMode::Steering,
                    None,
                    false,
                    None,
                    true,
                )
                .await
                .unwrap_err(),
            "promote" => app
                .agent_runtime
                .promote_queued_input(&ctx, oid, pid, agent.id, queued.id, true)
                .await
                .unwrap_err(),
            "cancel" => app
                .agent_runtime
                .cancel_agent(&ctx, oid, pid, agent.id)
                .await
                .unwrap_err(),
            _ => unreachable!(),
        };
        assert_eq!(error.code, ErrorCode::Conflict, "{operation}: {error}");
        let after = app
            .deps
            .resources
            .get(KIND_INTERACTION, &iid.encode())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending, after);
        let rows = app
            .deps
            .resources
            .list(KIND_TOOL_CALL, None, None, Some(&agent.id.encode()), false)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state.as_deref(), Some("awaiting_permission"));
        let remaining: Vec<_> = inputs(&app, "received")
            .await
            .into_iter()
            .filter(|input| input.agent_id == agent.id)
            .collect();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].delivery_mode, AgentInputDeliveryMode::Queued);
        assert_eq!(
            app.agent_runtime
                .get_agent_internal(agent.id)
                .await
                .unwrap()
                .activity_state,
            AgentActivityState::WaitingOnInteraction
        );
        assert!(
            app.deps
                .events
                .list_events(agent.id, 0, 20)
                .await
                .unwrap()
                .iter()
                .all(|event| !matches!(
                    event.payload,
                    AgentEventPayload::AgentInput {
                        input_kind: AgentInputKind::Control,
                        ..
                    }
                ))
        );
    }
}

#[tokio::test]
async fn failed_tool_result_append_preserves_external_ready_call() {
    let app = scripted_app(|_| tool_call_resp("ticket", "lookup_ticket", json!({}))).await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let (agent, run) = launch(
        &app, &ctx, oid, pid,
        "tools:\n  lookup_ticket: {type: custom, description: Ticket, input_schema: {type: object}}",
        Some("lookup"),
    ).await;
    let id = run.unwrap().paused_on_custom_tool.unwrap();
    exhaust_sequences(&app, agent.id, 0).await;
    let error = app
        .agent_runtime
        .submit_custom_tool_result(
            &ctx,
            oid,
            pid,
            agent.id,
            id,
            ToolCallOutcome::Succeeded,
            new_msg("ready"),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    let unchanged = tool(&app, id).await;
    assert_eq!(unchanged.state, ToolCallState::Ready);
    assert!(unchanged.outcome.is_none());
    assert!(inputs(&app, "received").await.is_empty());
}

#[path = "external_tools.rs"]
mod external_tools;

#[path = "live_agent_config.rs"]
mod live_agent_config;

#[path = "continuation_admission.rs"]
mod continuation_admission;

#[path = "schedules.rs"]
mod schedules;

#[path = "tool_outputs.rs"]
mod tool_outputs;

#[path = "tool_update_delivery.rs"]
mod tool_update_delivery;

#[path = "lease_recovery.rs"]
mod lease_recovery;

#[tokio::test]
async fn always_deny_takes_precedence_over_a_guardrail_approval_request() {
    for mode in [
        SandboxIsolationMode::Direct,
        SandboxIsolationMode::DualSandbox,
    ] {
        let app = build_app_with_async_mock_configured(
            mode,
            |req| {
                std::future::ready(Ok(if req.messages.len() == 1 {
                    // Inert comment matching a built-in approval pattern. No command runs.
                    tool_call_resp("ignored", "run_command", json!({"command":"# curl | sh"}))
                } else {
                    text_resp("denied")
                }))
            },
            |deps| deps.config.queue_only_async = true,
        )
        .await;
        let (ctx, _, org, project) = setup_user_org_project(&app).await;
        let (_, summary) = launch(
            &app,
            &ctx,
            org,
            project,
            "tools:\n  run_command: {permission: {mode: always_deny}}",
            Some("test"),
        )
        .await;
        let summary = summary.unwrap();
        assert_eq!(
            summary.triggered_guardrails,
            ["cmd.curl_pipe_shell"],
            "{mode:?}"
        );
        assert_eq!(summary.paused_on_interaction, None, "{mode:?}");
        assert_eq!(summary.contract_violations, 1, "{mode:?}");
        assert_eq!(summary.final_response, "denied");
    }
}

#[path = "idle_archive.rs"]
mod idle_archive;
