//! Faults around a paused turn must leave either a retryable control or
//! exactly one durable response. Consumed work stays consumed after failure.

use super::*;
use cobordum_ports::storage::response_input_key;

#[tokio::test]
async fn parallel_custom_completions_queue_one_response_only_after_both_results() {
    let app = scripted_app(|req| {
        if req.messages.len() != 1 {
            assert_eq!(
                req.messages
                    .iter()
                    .filter(|m| matches!(m, ModelChatMessage::Tool { .. }))
                    .count(),
                2
            );
            return text_resp("both received");
        }
        let mut reply = tool_call_resp("a", "lookup_ticket", json!({"ticket": "a"}));
        reply.tool_calls.push(ModelToolCallRequest {
            provider_call_id: "b".into(),
            name: "lookup_ticket".into(),
            arguments: json!({"ticket": "b"}),
        });
        reply
    })
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, org, project, CUSTOM, Some("both")).await;
    let second = Application::new(app.deps.clone());
    let forms = app
        .deps
        .resources
        .list_by_state(KIND_INTERACTION, "open", 10)
        .await
        .unwrap();
    assert_eq!(forms.len(), 2);
    let mut ids = Vec::new();
    for form in forms {
        let control: PublicId = serde_json::from_value(form.payload["id"].clone()).unwrap();
        let approved = app
            .agent_runtime
            .resolve_interaction(&ctx, org, project, agent.id, control, approve())
            .await
            .unwrap();
        ids.push(approved.tool_call_id);
        assert!(inputs(&app, "received").await.is_empty());
    }
    let (left, right) = tokio::join!(
        app.agent_runtime.submit_custom_tool_result(
            &ctx,
            org,
            project,
            agent.id,
            ids[0],
            ToolCallOutcome::Succeeded,
            new_msg("first")
        ),
        second.agent_runtime.submit_custom_tool_result(
            &ctx,
            org,
            project,
            agent.id,
            ids[1],
            ToolCallOutcome::Succeeded,
            new_msg("second")
        ),
    );
    left.unwrap();
    right.unwrap();
    assert_eq!(inputs(&app, "received").await.len(), 1);
    assert_eq!(
        run_next(&second, agent.id).await.final_response,
        "both received"
    );
    assert!(inputs(&app, "received").await.is_empty());
}

#[tokio::test]
async fn steering_and_promotion_roll_back_if_the_response_cannot_be_queued() {
    for promote in [true, false] {
        let app = scripted_app(|req| {
            if req.messages.len() == 1 {
                tool_call_resp("clock", "get_current_time", json!({}))
            } else {
                text_resp("redirected")
            }
        })
        .await;
        let (ctx, _, org, project) = setup_user_org_project(&app).await;
        let (agent, run) = launch(&app, &ctx, org, project, APPROVAL, Some("clock")).await;
        let id = agent.id;
        let control = run.unwrap().paused_on_interaction.unwrap();
        let store = &app.deps.resources;
        let original = store
            .list(KIND_AGENT_INPUT, None, None, Some(&id.encode()), false)
            .await
            .unwrap()
            .pop()
            .unwrap();
        let runtime = &app.agent_runtime;
        let queued = if promote {
            Some(
                runtime
                    .send_input(
                        &ctx,
                        org,
                        project,
                        id,
                        new_msg("next"),
                        AgentInputDeliveryMode::Queued,
                        None,
                        false,
                    )
                    .await
                    .unwrap()
                    .0
                    .id,
            )
        } else {
            None
        };
        let steer = || async {
            if let Some(input) = queued {
                runtime
                    .promote_queued_input(&ctx, org, project, id, input, true)
                    .await
            } else {
                runtime
                    .send_input_with_options(
                        &ctx,
                        org,
                        project,
                        id,
                        new_msg("next"),
                        AgentInputDeliveryMode::Steering,
                        Some("steer".into()),
                        false,
                        None,
                        true,
                    )
                    .await
                    .map(|result| result.0)
            }
        };
        // A new steering input uses one position. Promotion reorders an
        // existing one. In either case fail only the final response write.
        let mut exhausted = original.clone();
        exhausted.payload["backlog_order"] = json!(i64::MAX - i64::from(!promote));
        store.upsert(exhausted).await.unwrap();
        let before = store
            .get(KIND_INTERACTION, &control.encode())
            .await
            .unwrap();
        assert_eq!(steer().await.unwrap_err().code, ErrorCode::Conflict);
        assert_eq!(
            store
                .get(KIND_INTERACTION, &control.encode())
                .await
                .unwrap(),
            before
        );
        let received = inputs(&app, "received").await;
        assert_eq!(received.len(), usize::from(promote));
        assert!(
            received
                .iter()
                .all(|i| i.delivery_mode == AgentInputDeliveryMode::Queued)
        );
        assert!(runtime.next_runnable_input(id).await.unwrap().is_none());
        store.upsert(original).await.unwrap();
        steer().await.unwrap();
        assert_eq!(run_next(&app, id).await.final_response, "redirected");
        assert!(inputs(&app, "received").await.is_empty());
    }
}

#[tokio::test]
async fn stale_selection_cannot_start_a_turn_and_provider_failure_cannot_requeue_it() {
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        |req| async move {
            if req.messages.len() == 1 {
                Ok(tool_call_resp("clock", "get_current_time", json!({})))
            } else {
                Err(DomainError::validation("scripted model failure"))
            }
        },
        |deps| deps.config.queue_only_async = true,
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (agent, run) = launch(&app, &ctx, org, project, APPROVAL, Some("clock")).await;
    let id = agent.id;
    let form = run.unwrap().paused_on_interaction.unwrap();
    let runtime = &app.agent_runtime;
    let resolve = || runtime.resolve_interaction(&ctx, org, project, id, form, approve());
    resolve().await.unwrap();
    let selected = runtime.next_runnable_input(id).await.unwrap().unwrap();
    let store = &app.deps.resources;
    let response = store
        .get(KIND_AGENT_INPUT, &selected.id.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.name, Some(response_input_key(1)));
    let mut stale = response.clone();
    stale.name = Some(response_input_key(0));
    store.upsert(stale).await.unwrap();
    assert!(runtime.next_runnable_input(id).await.unwrap().is_none());
    assert_eq!(
        runtime
            .run_agent_turn(id, selected.clone())
            .await
            .unwrap_err()
            .code,
        ErrorCode::StateTransitionConflict
    );
    let paused = runtime.get_agent_internal(id).await.unwrap();
    assert_eq!(
        paused.activity_state,
        AgentActivityState::WaitingOnInteraction
    );
    assert_eq!(paused.turn_counter, 1);
    store.upsert(response).await.unwrap();
    assert!(runtime.run_agent_turn(id, selected).await.is_err());
    resolve().await.unwrap();
    assert_eq!(
        runtime.get_agent_internal(id).await.unwrap().turn_counter,
        2
    );
    assert!(inputs(&app, "received").await.is_empty());
    assert!(runtime.next_runnable_input(id).await.unwrap().is_none());
    assert!(
        store
            .get("agent_turn", &format!("{id}:2"))
            .await
            .unwrap()
            .is_none()
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TakeoverAt {
    Provider,
    ToolAuthorization,
    Receipt,
}

#[tokio::test]
async fn superseded_lease_cannot_publish_model_output() {
    check_lease_takeover(TakeoverAt::Provider).await;
}

#[tokio::test]
async fn superseded_lease_cannot_certify_a_committed_model_output() {
    check_lease_takeover(TakeoverAt::Receipt).await;
}

#[tokio::test]
async fn superseded_lease_cannot_authorize_tools_after_model_output() {
    check_lease_takeover(TakeoverAt::ToolAuthorization).await;
}

async fn check_lease_takeover(boundary: TakeoverAt) {
    let after_output = boundary != TakeoverAt::Provider;
    use cobordum_domain::events::AgentEventKind;
    // Replace the lease before the response is published or just after
    // publication, while the agent still says Running for the same turn.
    let barrier = Arc::new(EventBarrier::new(|event| {
        event.turn_sequence == 2 && event.event_kind == AgentEventKind::ModelOutput
    }));
    let provider = barrier.clone();
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        move |req| {
            let provider = provider.clone();
            async move {
                if req.messages.len() == 1 {
                    return Ok(tool_call_resp("clock", "get_current_time", json!({})));
                }
                if !after_output {
                    provider.suspend().await;
                }
                if boundary == TakeoverAt::ToolAuthorization {
                    return Ok(tool_call_resp("second", "get_current_time", json!({})));
                }
                Ok(text_resp("old result"))
            }
        },
        |deps| {
            deps.config.queue_only_async = true;
            if after_output {
                deps.event_bus = barrier.clone();
            }
        },
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (agent, run) = launch(&app, &ctx, org, project, APPROVAL, Some("clock")).await;
    let control = run.unwrap().paused_on_interaction.unwrap();
    let runtime = &app.agent_runtime;
    runtime
        .resolve_interaction(&ctx, org, project, agent.id, control, approve())
        .await
        .unwrap();
    let input = runtime
        .next_runnable_input(agent.id)
        .await
        .unwrap()
        .unwrap();
    let events = &app.deps.events;
    let replace = async {
        tokio::time::timeout(Duration::from_secs(5), barrier.arrived.notified())
            .await
            .unwrap();
        // Simulate expiration and takeover without waiting 90 seconds.
        let old = events
            .request_cancel_runtime_lock(agent.id)
            .await
            .unwrap()
            .unwrap();
        events.release_runtime_lock(agent.id, old).await.unwrap();
        let lease = events
            .try_acquire_runtime_lock(agent.id, "replacement", 90)
            .await
            .unwrap()
            .unwrap();
        barrier.proceed.notify_one();
        lease
    };
    let (response, lease) = tokio::join!(runtime.run_agent_turn(agent.id, input), replace);
    assert_eq!(
        response.unwrap_err().code,
        ErrorCode::StateTransitionConflict
    );
    let current = runtime
        .get_agent(&ctx, org, project, agent.id)
        .await
        .unwrap();
    assert_eq!(current.turn_counter, 2);
    assert_eq!(current.activity_state, AgentActivityState::Running);
    assert!(events.owns_runtime_lock(agent.id, lease).await.unwrap());
    let outputs = events
        .list_events(agent.id, 0, 100)
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.turn_sequence == 2 && e.event_kind == AgentEventKind::ModelOutput)
        .count();
    assert_eq!(outputs, usize::from(after_output));
    assert!(
        app.deps
            .resources
            .list_by_state(KIND_INTERACTION, "open", 10)
            .await
            .unwrap()
            .is_empty()
    );
    let pending = app
        .deps
        .resources
        .list_by_state(KIND_TOOL_CALL, "awaiting_authorization", 10)
        .await
        .unwrap();
    assert_eq!(
        pending.len(),
        usize::from(boundary == TakeoverAt::ToolAuthorization)
    );
    assert!(
        app.deps
            .resources
            .get("agent_turn", &format!("{}:2", agent.id))
            .await
            .unwrap()
            .is_none()
    );

    if boundary == TakeoverAt::ToolAuthorization {
        // A successor must settle the orphaned proposal before an unrelated
        // new request. Otherwise completing its approval never resumes it.
        events.release_runtime_lock(agent.id, lease).await.unwrap();
        let (_, new_turn) = runtime
            .send_input(
                &ctx,
                org,
                project,
                agent.id,
                new_msg("fresh clock"),
                AgentInputDeliveryMode::Queued,
                None,
                true,
            )
            .await
            .unwrap();
        let approval = new_turn.unwrap().paused_on_interaction.unwrap();
        let old = app
            .deps
            .resources
            .get(KIND_TOOL_CALL, &pending[0].id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(old.state.as_deref(), Some("completed"));
        assert_eq!(old.payload["outcome"], "canceled");
        runtime
            .resolve_interaction(&ctx, org, project, agent.id, approval, approve())
            .await
            .unwrap();
        let input = runtime
            .next_runnable_input(agent.id)
            .await
            .unwrap()
            .expect("new turn must be resumable");
        assert_eq!(input.input_kind, AgentInputKind::InteractionResponse);
        assert_eq!(inputs(&app, "received").await.len(), 1);
    }
}

#[tokio::test]
async fn failed_response_opening_keeps_the_previous_pause_and_queue_head() {
    let app = scripted_app(|req| {
        assert_eq!(req.messages.len(), 1);
        tool_call_resp("clock", "get_current_time", json!({}))
    })
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (agent, run) = launch(&app, &ctx, org, project, APPROVAL, Some("clock")).await;
    let form = run.unwrap().paused_on_interaction.unwrap();
    let runtime = &app.agent_runtime;
    runtime
        .resolve_interaction(&ctx, org, project, agent.id, form, approve())
        .await
        .unwrap();
    let selected = runtime
        .next_runnable_input(agent.id)
        .await
        .unwrap()
        .unwrap();
    let paused = runtime.get_agent_internal(agent.id).await.unwrap();
    assert_eq!(
        paused.activity_state,
        AgentActivityState::WaitingOnInteraction
    );
    // The response claim stages Running and increments the in-memory counter.
    // Force its opening event to fail before the transaction commits.
    exhaust_sequences(&app, agent.id, 0).await;
    let error = runtime
        .run_agent_turn(agent.id, selected.clone())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    let unchanged = runtime.get_agent_internal(agent.id).await.unwrap();
    assert_eq!(unchanged.turn_counter, paused.turn_counter);
    assert_eq!(unchanged.activity_state, paused.activity_state);
    assert_eq!(unchanged.updated_at, paused.updated_at);
    let retry = runtime
        .next_runnable_input(agent.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retry.id, selected.id);
    assert_eq!(retry.state, AgentInputState::Received);
    assert!(!app.deps.events.has_runtime_lock(agent.id).await.unwrap());
}

#[tokio::test]
async fn response_requires_the_latest_tool_batch_even_across_checkpoint_pages() {
    use cobordum_domain::events::{AgentEvent, AgentEventKind};
    use cobordum_domain::public_id::IdKind;
    async fn checkpoints(app: &Application, sample: &AgentEvent) {
        let mut event = sample.clone();
        event.event_kind = AgentEventKind::ContextCheckpoint;
        for _ in 0..35 {
            event.id = PublicId::new(IdKind::AgentEvent);
            event.payload = AgentEventPayload::ContextCheckpoint {
                context_checkpoint_id: PublicId::new(IdKind::ContextCheckpoint),
                summarized_through_event_sequence: sample.sequence,
                summary: "prior work".into(),
            };
            app.deps
                .events
                .append_sequenced_event(&mut event)
                .await
                .unwrap();
        }
    }

    let app = scripted_app(|_| tool_call_resp("clock", "get_current_time", json!({}))).await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (agent, run) = launch(&app, &ctx, org, project, APPROVAL, Some("clock")).await;
    let runtime = &app.agent_runtime;
    runtime
        .resolve_interaction(
            &ctx,
            org,
            project,
            agent.id,
            run.unwrap().paused_on_interaction.unwrap(),
            approve(),
        )
        .await
        .unwrap();
    let next = || runtime.next_runnable_input(agent.id);
    let response = next().await.unwrap().unwrap();
    // Simulate importing a historical half-published batch after a prior
    // result. Terminal tool rows alone cannot authorize continuation.
    let events = app.deps.events.list_events(agent.id, 0, 10).await.unwrap();
    let copy = |kind| {
        let mut event = events
            .iter()
            .find(|e| e.event_kind == kind)
            .unwrap()
            .clone();
        event.id = PublicId::new(IdKind::AgentEvent);
        event
    };
    let mut output = copy(AgentEventKind::ModelOutput);
    app.deps
        .events
        .append_sequenced_event(&mut output)
        .await
        .unwrap();
    checkpoints(&app, &output).await;
    assert!(next().await.unwrap().is_none());
    let mut result = copy(AgentEventKind::ToolResult);
    app.deps
        .events
        .append_sequenced_event(&mut result)
        .await
        .unwrap();
    checkpoints(&app, &result).await;
    assert_eq!(next().await.unwrap().unwrap().id, response.id);
}
