//! Model selection and request reconstruction across configuration and lease changes.
use super::*;
use cobordum_domain::compaction::estimate_text_tokens;
use cobordum_domain::events::{AgentEvent, AgentEventKind};
use cobordum_domain::execution::{AgentInputKind, ToolCallOutcome};

async fn replace_config(app: &Application, ctx: &AuthContext, agent: &AgentRecord, source: &str) {
    app.agent_runtime
        .update_agent_config_live(
            ctx,
            agent.org_id,
            agent.project_id,
            agent.id,
            source,
            ConfigSourceFormat::Yaml,
            Some(agent.current_config_id),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn spawned_children_keep_inherited_model_ids_unless_the_model_is_overridden() {
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        |req| async move {
            if req.messages.len() != 1 {
                return Ok(text_resp("done"));
            }
            let mut answer = tool_call_resp(
                "self",
                "spawn_agent",
                json!({"agent":"helper","task":"check"}),
            );
            for name in ["specialist", "other"] {
                answer.tool_calls.push(ModelToolCallRequest {
                    provider_call_id: name.into(),
                    name: "spawn_agent".into(),
                    arguments: json!({"agent":name,"task":"check"}),
                });
            }
            Ok(answer)
        },
        |deps| deps.config.queue_only_async = true,
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (root, _) = configured_agent(&app, &ctx, org, project).await;
    let cfg = app
        .agent_runtime
        .get_agent_config(root.current_config_id)
        .await
        .unwrap();
    let source = format!(
        r#"{}
subagents:
  helper: {{type: self, model: {{default_max_output_tokens: 80}}}}
  specialist: {{type: profile, profile: budget-profile}}
  other: {{type: self, model: {{name: different-slug}}}}
"#,
        cfg.source
    );
    replace_config(&app, &ctx, &root, &source).await;
    let original = app
        .platform
        .patch_configured_model(
            &ctx,
            org,
            None,
            cfg.configured_model_id.unwrap(),
            &json!({"name":"renamed"}),
        )
        .await
        .unwrap();
    let replacement = app
        .platform
        .create_configured_model(
            &ctx,
            org,
            original.model_provider_config_id,
            "display-model",
            "different-slug",
            true,
            None,
        )
        .await
        .unwrap();
    app.platform
        .create_grant(
            &ctx,
            org,
            project,
            KIND_MODEL_GRANT,
            replacement.id,
            json!({}),
        )
        .await
        .unwrap();

    assert_eq!(request(&app, &ctx, &root, "spawn").await.unwrap(), "done");
    let mut bindings = BTreeMap::new();
    for child in app
        .agent_runtime
        .list_project_agents_internal(org, project)
        .await
        .unwrap()
    {
        if let Some(key) = child.subagent_key {
            let config = app
                .agent_runtime
                .get_agent_config(child.current_config_id)
                .await
                .unwrap();
            bindings.insert(key, config.configured_model_id);
        }
    }
    assert_eq!(bindings["helper"], Some(original.id));
    assert_eq!(bindings["specialist"], Some(original.id));
    assert_eq!(bindings["other"], Some(replacement.id));
}

#[tokio::test]
async fn deferred_schemas_must_be_discovered_again_after_an_edit() {
    let step = AtomicUsize::new(0);
    let (_, app) = build_app_with_mock(SandboxIsolationMode::Direct, move |req| {
        let tool = req.tools.iter().find(|t| t.name == "lookup");
        match step.fetch_add(1, Ordering::SeqCst) {
            0 | 2 => {
                assert!(tool.is_none());
                tool_call_resp("search", "tool_search", json!({"pattern":"lookup"}))
            }
            1 | 3 => text_resp(&tool.unwrap().description),
            _ => panic!("unexpected model call"),
        }
    })
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let source = "instruction: test\nmodel: {provider_config: local-ollama, name: demo}\ntools:\n  lookup: {type: custom, deferred: true, description: old, input_schema: {type: object}}";
    let cfg = app
        .agent_runtime
        .create_agent_config(&ctx, org, project, source, ConfigSourceFormat::Yaml)
        .await
        .unwrap();
    let (agent, _) = app
        .agent_runtime
        .launch_agent(&ctx, org, project, cfg.id, None, None, None, None, true)
        .await
        .unwrap();
    assert_eq!(request(&app, &ctx, &agent, "search").await.unwrap(), "old");
    replace_config(&app, &ctx, &agent, &source.replace("old", "new")).await;
    assert_eq!(request(&app, &ctx, &agent, "again").await.unwrap(), "new");
}

#[tokio::test]
async fn implicit_mcp_discovery_requires_a_tool_capable_model() {
    let (_, app) = build_app_with_mock(SandboxIsolationMode::Direct, |_| {
        panic!("unexpected dispatch")
    })
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (root, grant) = configured_agent(&app, &ctx, org, project).await;
    let cfg = app
        .agent_runtime
        .get_agent_config(root.current_config_id)
        .await
        .unwrap();
    app.platform
        .update_model_grant(&ctx, org, project, &grant, &json!({"supports_tools":false}))
        .await
        .unwrap();
    let source = format!(
        r#"{}
tools:
  storage_list: {{enabled: false}}
  storage_read: {{enabled: false}}
  storage_search: {{enabled: false}}
mcp:
  demo: {{url: http://127.0.0.1:8080}}"#,
        cfg.source
    );
    let err = app
        .agent_runtime
        .create_agent_config(&ctx, org, project, &source, ConfigSourceFormat::Yaml)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden);
    let disabled = source.replace("url:", "default_enabled: false, url:");
    app.agent_runtime
        .create_agent_config(&ctx, org, project, &disabled, ConfigSourceFormat::Yaml)
        .await
        .unwrap();
}

#[tokio::test]
async fn repeated_continuations_keep_answers_and_share_the_turn_limit() {
    let step = AtomicUsize::new(0);
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        move |req| {
            let n = step.fetch_add(1, Ordering::SeqCst);
            async move {
                assert!(matches!(req.messages.first(), Some(ModelChatMessage::User{content}) if content=="check tickets"));
                for prior in 0..n {
                    assert!(req.messages.iter().any(|message| matches!(message,
                        ModelChatMessage::Tool{tool_call_id,content,..}
                        if tool_call_id==&format!("lookup-{prior}") && content==&format!("answer-{prior}"))));
                }
                let payload = serde_json::to_string(&(&req.messages, &req.tools)).unwrap();
                let input = estimate_text_tokens(&req.system_instruction) + estimate_text_tokens(&payload);
                // Each scripted tool call reports 30 input and 20 output tokens.
                assert_eq!(input + u64::from(req.max_output_tokens.unwrap()), 1024 - n as u64 * 50);
                Ok(if n < 2 {
                    tool_call_resp(&format!("lookup-{n}"), "lookup_ticket", json!({}))
                } else {
                    text_resp("answered")
                })
            }
        },
        |deps| deps.config.queue_only_async = true,
    ).await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (agent, grant) = configured_agent(&app, &ctx, org, project).await;
    app.platform
        .update_model_grant(
            &ctx,
            org,
            project,
            &grant,
            &json!({"max_tokens_per_turn":1024}),
        )
        .await
        .unwrap();
    let cfg = app
        .agent_runtime
        .get_agent_config(agent.current_config_id)
        .await
        .unwrap();
    let source = format!(
        "{}\ntools:\n  lookup_ticket: {{type: custom, description: Ticket, input_schema: {{type: object}}}}",
        cfg.source
    );
    replace_config(&app, &ctx, &agent, &source).await;
    let mut summary = app
        .agent_runtime
        .send_input(
            &ctx,
            org,
            project,
            agent.id,
            new_msg("check tickets"),
            AgentInputDeliveryMode::Queued,
            None,
            true,
        )
        .await
        .unwrap()
        .1
        .unwrap();
    for n in 0..2 {
        let runtime = Application::new(app.deps.clone()).agent_runtime;
        let id = summary.paused_on_custom_tool.unwrap();
        runtime
            .submit_custom_tool_result(
                &ctx,
                org,
                project,
                agent.id,
                id,
                ToolCallOutcome::Succeeded,
                new_msg(&format!("answer-{n}")),
            )
            .await
            .unwrap();
        let input = runtime
            .next_runnable_input(agent.id)
            .await
            .unwrap()
            .unwrap();
        summary = runtime.run_agent_turn(agent.id, input).await.unwrap();
    }
    assert_eq!(summary.final_response, "answered");
}

#[tokio::test]
async fn quote_heavy_history_is_truncated_to_its_encoded_size() {
    let (_, app) = build_app_with_mock(SandboxIsolationMode::Direct, |req| {
        if req.messages.len() > 1 {
            assert!(
                matches!(req.messages.first(), Some(ModelChatMessage::User{content})
                if content.starts_with("Prior conversation summary:") && content.contains('"'))
            );
        }
        text_resp("OK")
    })
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let cfg = app.agent_runtime.create_agent_config(&ctx, org, project,
        "instruction: test\nmodel: {provider_config: local-ollama, name: mock-model, context_window_tokens: 300, default_max_output_tokens: 1}",
        ConfigSourceFormat::Yaml).await.unwrap();
    let (agent, _) = app
        .agent_runtime
        .launch_agent(&ctx, org, project, cfg.id, None, None, None, None, true)
        .await
        .unwrap();
    request(&app, &ctx, &agent, &"\"".repeat(480))
        .await
        .unwrap();
    request(&app, &ctx, &agent, &"x".repeat(684)).await.unwrap();
}

#[tokio::test]
async fn loaded_deferred_tools_are_not_readvertised_on_the_last_step() {
    use cobordum_domain::execution::MAX_TURN_STEPS;
    let attempts = Arc::new(AtomicUsize::new(0));
    let calls = attempts.clone();
    let (_, app) = build_app_with_mock(SandboxIsolationMode::Direct, move |req| {
        let n = calls.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            tool_call_resp(
                "search",
                "tool_search",
                json!({"pattern":"get_current_time"}),
            )
        } else if n < MAX_TURN_STEPS - 1 {
            assert!(req.tools.iter().any(|tool| tool.name == "get_current_time"));
            tool_call_resp(&format!("clock-{n}"), "get_current_time", json!({}))
        } else {
            assert!(
                req.tools.is_empty(),
                "final step advertised {:?}",
                req.tools.iter().map(|t| &t.name).collect::<Vec<_>>()
            );
            text_resp("done")
        }
    })
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let source = "instruction: test\nmodel: {provider_config: local-ollama, name: demo}\ntools:\n  get_current_time: {deferred: true}";
    let cfg = app
        .agent_runtime
        .create_agent_config(&ctx, org, project, source, ConfigSourceFormat::Yaml)
        .await
        .unwrap();
    let (agent, _) = app
        .agent_runtime
        .launch_agent(&ctx, org, project, cfg.id, None, None, None, None, true)
        .await
        .unwrap();
    assert_eq!(request(&app, &ctx, &agent, "search").await.unwrap(), "done");
    assert_eq!(attempts.load(Ordering::SeqCst), MAX_TURN_STEPS);
}

#[tokio::test]
async fn steering_before_a_retry_rebuilds_history_and_refits_the_same_turn_budget() {
    check_retry_budget(false).await;
}

#[tokio::test]
async fn oversized_steering_cannot_fall_back_to_the_failed_prompt() {
    check_retry_budget(true).await;
}

async fn check_retry_budget(oversized: bool) {
    use tokio::sync::Notify;
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let count = Arc::new(AtomicUsize::new(0));
    let (signal, gate, seen) = (entered.clone(), release.clone(), count.clone());
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        move |req| {
            let (signal, gate) = (signal.clone(), gate.clone());
            let n = seen.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 0 {
                    return Ok(tool_call_resp("search", "tool_search",json!({"pattern":"get_current_time"})));
                }
                // A reassembled request must preserve the tool and result
                // exactly once and only charge for successful attempts.
                assert_eq!(req.tools.iter().filter(|t| t.name == "get_current_time").count(), 1);
                assert_eq!(req.messages.iter().filter(|m| matches!(m, ModelChatMessage::Tool{tool_call_id, ..} if tool_call_id=="search")).count(), 1);
                let payload = serde_json::to_string(&(&req.messages, &req.tools)).unwrap();
                let input = estimate_text_tokens(&req.system_instruction) + estimate_text_tokens(&payload);
                assert_eq!(input + u64::from(req.max_output_tokens.unwrap()), 4096 - 50);
                if n == 1 {
                    signal.notify_one();
                    gate.notified().await;
                    return Err(DomainError::rate_limited("transient", 0));
                }
                let prompts: Vec<_> = req.messages.iter().filter_map(|m| match m {
                    ModelChatMessage::User{content} => Some(content.as_str()),
                    _ => None,
                }).collect();
                assert_eq!(prompts, ["first", "urgent", "additional"]);
                Ok(text_resp("done"))
            }
        },
        |deps| deps.config.queue_only_async = true,
    ).await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (agent, grant) = configured_agent(&app, &ctx, org, project).await;
    app.platform
        .update_model_grant(
            &ctx,
            org,
            project,
            &grant,
            &json!({"max_tokens_per_turn":4096}),
        )
        .await
        .unwrap();
    let source = "instruction: test\nmodel: {provider_config: scripted, name: display-model}\ntools:\n  get_current_time: {deferred: true}";
    replace_config(&app, &ctx, &agent, source).await;
    let steer = async {
        tokio::time::timeout(std::time::Duration::from_secs(3), entered.notified())
            .await
            .unwrap();
        let additional = if oversized {
            "x".repeat(24_000)
        } else {
            "additional".to_owned()
        };
        for (msg, mode) in [
            ("urgent", AgentInputDeliveryMode::Steering),
            ("queued", AgentInputDeliveryMode::Queued),
            (additional.as_str(), AgentInputDeliveryMode::Steering),
        ] {
            app.agent_runtime
                .send_input(
                    &ctx,
                    org,
                    project,
                    agent.id,
                    new_msg(msg),
                    mode,
                    None,
                    false,
                )
                .await
                .unwrap();
        }
        release.notify_one();
    };
    let (out, _) = tokio::join!(request(&app, &ctx, &agent, "first"), steer);
    if oversized {
        assert_eq!(out.unwrap_err().code, ErrorCode::RequestTooLarge);
        assert_eq!(count.load(Ordering::SeqCst), 2);
    } else {
        assert_eq!(out.unwrap(), "done");
        assert_eq!(count.load(Ordering::SeqCst), 3);
    }
    let agent = app
        .agent_runtime
        .get_agent_internal(agent.id)
        .await
        .unwrap();
    assert_eq!(agent.turn_counter, 1);
    let next = app
        .agent_runtime
        .next_runnable_input(agent.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(json!(next.content_blocks), json!(new_msg("queued")));
    let charges = app
        .deps
        .resources
        .list(KIND_USAGE_RECORD, None, None, None, false)
        .await
        .unwrap();
    assert_eq!(charges.len(), if oversized { 1 } else { 2 });
}

#[tokio::test]
async fn superseded_retry_cannot_consume_steering_or_dispatch() {
    check_retry_lease(true).await;
}

#[tokio::test]
async fn canceled_retry_stops_even_before_the_local_signal_arrives() {
    check_retry_lease(false).await;
}

async fn check_retry_lease(takeover: bool) {
    use tokio::sync::Notify;
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let count = Arc::new(AtomicUsize::new(0));
    let (signal, gate, seen) = (entered.clone(), release.clone(), count.clone());
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        move |_| {
            let (signal, gate) = (signal.clone(), gate.clone());
            let n = seen.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 0 {
                    signal.notify_one();
                    gate.notified().await;
                    return Err(DomainError::rate_limited("transient", 0));
                }
                Ok(text_resp("obsolete"))
            }
        },
        |deps| deps.config.queue_only_async = true,
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (agent, _) = configured_agent(&app, &ctx, org, project).await;
    let runtime = &app.agent_runtime;
    let events = &app.deps.events;
    let replace = async {
        tokio::time::timeout(std::time::Duration::from_secs(3), entered.notified())
            .await
            .unwrap();
        let old = events
            .request_cancel_runtime_lock(agent.id)
            .await
            .unwrap()
            .unwrap();
        if !takeover {
            release.notify_one();
            return None;
        }
        let (input, _) = runtime
            .send_input(
                &ctx,
                org,
                project,
                agent.id,
                new_msg("for the new worker"),
                AgentInputDeliveryMode::Steering,
                None,
                false,
            )
            .await
            .unwrap();
        // Keep the same Running row while replacing just the generation.
        events.release_runtime_lock(agent.id, old).await.unwrap();
        let lease = events
            .try_acquire_runtime_lock(agent.id, "replacement", 90)
            .await
            .unwrap()
            .unwrap();
        release.notify_one();
        Some((lease, input.id))
    };
    let (out, replacement) = tokio::join!(request(&app, &ctx, &agent, "first"), replace);
    assert_eq!(out.unwrap_err().code, ErrorCode::StateTransitionConflict);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(events.list_events(agent.id, 0, 100).await.unwrap().len(), 1);
    if let Some((lease, id)) = replacement {
        assert!(events.owns_runtime_lock(agent.id, lease).await.unwrap());
        assert_eq!(
            runtime
                .next_runnable_input(agent.id)
                .await
                .unwrap()
                .unwrap()
                .id,
            id
        );
        events.release_runtime_lock(agent.id, lease).await.unwrap();
    }
}

/// Events of one synthetic turn: its opening request and the model's output.
fn seeded_turn(
    agent: &AgentRecord,
    turn: i64,
    outputs: &[(&str, ModelOutputStopReason)],
) -> Vec<AgentEvent> {
    let turn_id = PublicId::new(IdKind::AgentTurn);
    let blank = |opening, payload, kind| AgentEvent {
        id: PublicId::new(IdKind::AgentEvent),
        org_id: agent.org_id,
        project_id: agent.project_id,
        agent_id: agent.id,
        agent_profile_id: agent.agent_profile_id,
        parent_agent_id: None,
        root_agent_id: agent.root_agent_id,
        turn_id,
        turn_sequence: turn,
        is_opening_event: opening,
        sequence: 0,
        event_kind: kind,
        created_at: chrono::Utc::now(),
        payload,
    };
    let mut events = vec![blank(
        true,
        AgentEventPayload::AgentInput {
            agent_input_id: PublicId::new(IdKind::AgentInput),
            input_kind: AgentInputKind::Content,
            actor_id: None,
            input_idempotency_key: None,
            control_type: None,
            interaction_id: None,
            agent_config_id: None,
            content_blocks: new_msg(&format!("question {turn}")),
        },
        AgentEventKind::AgentInput,
    )];
    for (text, reason) in outputs {
        let payload = json!({"content_blocks":new_msg(text),"stop_reason":reason,
            "model_call_context_id":PublicId::new(IdKind::ModelCallContext)});
        events.push(blank(
            false,
            serde_json::from_value(payload).unwrap(),
            AgentEventKind::ModelOutput,
        ));
    }
    events
}

#[tokio::test]
async fn history_and_latest_output_do_not_read_the_summarized_log() {
    use cobordum_app::agent_runtime_service::turn_output;
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = requests.clone();
    let mut observed = None;
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        move |req| {
            seen.lock().unwrap().push(req.messages);
            std::future::ready(Ok(text_resp("answer")))
        },
        |deps| {
            let store = Arc::new(ObservedEvents {
                inner: deps.events.clone(),
                rows: AtomicUsize::new(0),
            });
            deps.events = store.clone();
            observed = Some(store);
        },
    )
    .await;
    let observed = observed.unwrap();
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (mut agent, _) = configured_agent(&app, &ctx, org, project).await;
    let events = &app.deps.events;
    let end = ModelOutputStopReason::EndTurn;
    let mut log = Vec::new();
    let append = async |log: &mut Vec<AgentEvent>, added: Vec<AgentEvent>| {
        for mut event in added {
            events.append_sequenced_event(&mut event).await.unwrap();
            log.push(event);
        }
    };
    for turn in 1..=600 {
        append(&mut log, seeded_turn(&agent, turn, &[("old answer", end)])).await;
    }
    // Without a checkpoint the whole log is the history.
    request(&app, &ctx, &agent, "all").await.unwrap();
    assert_eq!(requests.lock().unwrap().pop().unwrap().len(), 1201);

    let full = async || events.list_events(agent.id, 1200, 500).await.unwrap();
    let mut checkpoint = full().await.pop().unwrap();
    checkpoint.id = PublicId::new(IdKind::AgentEvent);
    checkpoint.is_opening_event = false;
    checkpoint.event_kind = AgentEventKind::ContextCheckpoint;
    checkpoint.payload = AgentEventPayload::ContextCheckpoint {
        context_checkpoint_id: PublicId::new(IdKind::ContextCheckpoint),
        summarized_through_event_sequence: 1196,
        summary: "earlier work".into(),
    };
    events
        .append_sequenced_event(&mut checkpoint)
        .await
        .unwrap();
    observed.rows.store(0, Ordering::SeqCst);
    request(&app, &ctx, &agent, "next").await.unwrap();
    let read = observed.rows.load(Ordering::SeqCst);
    assert!(read < 200, "read {read} events");
    let user = |text: &str| json!({"User":{"content":text}});
    let assistant = |text: &str| json!({"Assistant":{"content":text,"tool_calls":[]}});
    let sent = requests.lock().unwrap().pop().unwrap();
    let texts: Vec<_> = sent
        .iter()
        .map(|message| match message {
            ModelChatMessage::User { content } => user(content),
            ModelChatMessage::Assistant { content, .. } => assistant(content),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        texts,
        [
            user("Prior conversation summary:\nearlier work"),
            user("question 599"),
            assistant("old answer"),
            user("question 600"),
            assistant("old answer"),
            user("all"),
            assistant("answer"),
            user("next"),
        ]
    );

    // The answer depends only on the latest opening event and what follows.
    let max = ModelOutputStopReason::MaxTokens;
    let mut canceled = seeded_turn(&agent, 703, &[("partial", end)]);
    let mut cancel = seeded_turn(&agent, 703, &[]).remove(0);
    cancel.is_opening_event = false;
    if let AgentEventPayload::AgentInput {
        input_kind,
        control_type,
        ..
    } = &mut cancel.payload
    {
        *input_kind = AgentInputKind::Control;
        *control_type = Some(cobordum_domain::execution::AgentControlType::CancelCurrent);
    }
    canceled.push(cancel);
    let long: Vec<_> = (0..40)
        .map(|_| ("part ", max))
        .chain([("end", end)])
        .collect();
    for (turn, added) in [
        (
            701,
            seeded_turn(
                &agent,
                701,
                &[("draft", ModelOutputStopReason::ToolUse), ("final", end)],
            ),
        ),
        (702, seeded_turn(&agent, 702, &long)),
        (703, canceled),
    ] {
        append(&mut log, added).await;
        for counter in [turn, turn + 1] {
            agent.turn_counter = counter;
            observed.rows.store(0, Ordering::SeqCst);
            let actual = app.agent_runtime.latest_turn_output(&agent).await.unwrap();
            assert!(observed.rows.load(Ordering::SeqCst) < 100);
            assert_eq!(actual, turn_output(&log, counter), "{turn} {counter}");
        }
        agent.turn_counter = turn;
        let (text, _) = app.agent_runtime.latest_turn_output(&agent).await.unwrap();
        let expected = match turn {
            701 => "final".to_owned(),
            702 => format!("{}end", "part ".repeat(40)),
            _ => String::new(),
        };
        assert_eq!(text, expected);
    }
}

#[tokio::test]
async fn reading_another_agent_loads_only_its_recent_events() {
    let mut observed = None;
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        |req| {
            let reply = match req.messages.last() {
                Some(ModelChatMessage::Tool { content, .. }) => text_resp(content),
                Some(ModelChatMessage::User { content }) => {
                    tool_call_resp("read", "read_agent", json!({"agent_id":content,"limit":30}))
                }
                other => panic!("{other:?}"),
            };
            std::future::ready(Ok(reply))
        },
        |deps| {
            let store = Arc::new(ObservedEvents {
                inner: deps.events.clone(),
                rows: AtomicUsize::new(0),
            });
            deps.events = store.clone();
            observed = Some(store);
        },
    )
    .await;
    let observed = observed.unwrap();
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (reader, _) = configured_agent(&app, &ctx, org, project).await;
    let (target, _) = app
        .agent_runtime
        .launch_agent(
            &ctx,
            org,
            project,
            reader.current_config_id,
            None,
            None,
            None,
            None,
            true,
        )
        .await
        .unwrap();
    let end = ModelOutputStopReason::EndTurn;
    for turn in 1..=600 {
        let text = format!("answer {turn}");
        for mut event in seeded_turn(&target, turn, &[(&text, end)]) {
            app.deps
                .events
                .append_sequenced_event(&mut event)
                .await
                .unwrap();
        }
    }
    let mut row = app
        .deps
        .resources
        .get("agent", &target.id.encode())
        .await
        .unwrap()
        .unwrap();
    row.payload["turn_counter"] = json!(600);
    app.deps.resources.upsert(row).await.unwrap();
    let source = "instruction: test\nmodel: {provider_config: scripted, name: display-model}\nagents: {all_project_agents: true}";
    replace_config(&app, &ctx, &reader, source).await;
    observed.rows.store(0, Ordering::SeqCst);
    let answer = request(&app, &ctx, &reader, &target.id.encode())
        .await
        .unwrap();
    let read = observed.rows.load(Ordering::SeqCst);
    assert!(read < 200, "read {read} events");
    let answer: serde_json::Value = serde_json::from_str(&answer).expect(&answer);
    let recent: Vec<_> = (586..=600).map(|turn| format!("answer {turn}")).collect();
    assert_eq!(answer["messages"], json!(recent));
    assert_eq!(answer["latest_response"], "answer 600");
    assert_eq!(answer["events_count"], 30);
}
