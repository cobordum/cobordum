use super::*;
use cobordum_domain::public_id::IdKind;
use tokio::sync::Notify;

#[tokio::test]
async fn paused_remote_approval_cannot_be_retargeted_to_a_different_endpoint() {
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        |req| async move {
            if req.messages.len() == 1 {
                Ok(tool_call_resp("lookup", "mcp__test__lookup", json!({})))
            } else {
                Ok(text_resp("finished"))
            }
        },
        |deps| {
            deps.config.queue_only_async = true;
            deps.mcp_client = Arc::new(FixtureMcp(false));
        },
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let original = "mcp:\n  test:\n    url: http://127.0.0.1:8080";
    let (agent, summary) = launch(&app, &ctx, org, project, original, Some("lookup")).await;
    let pending = summary.unwrap().paused_on_interaction.unwrap();
    let another = Application::new(app.deps.clone());
    another
        .agent_runtime
        .update_agent_config_live(
            &ctx,
            org,
            project,
            agent.id,
            &config(&original.replace("8080", "8081")),
            ConfigSourceFormat::Yaml,
            Some(agent.current_config_id),
        )
        .await
        .unwrap();
    let interaction = app
        .agent_runtime
        .resolve_interaction(&ctx, org, project, agent.id, pending, approve())
        .await
        .unwrap();
    let result = tool(&app, interaction.tool_call_id).await;
    assert_eq!(result.outcome, Some(ToolCallOutcome::Denied));
    assert_eq!(run_next(&app, agent.id).await.final_response, "finished");
}

#[tokio::test]
async fn model_refreshes_durable_config_between_calls_without_steering_input() {
    let requested = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    let (signal, gate) = (requested.clone(), resume.clone());
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        move |req| {
            let (signal, gate) = (signal.clone(), gate.clone());
            let n = count.fetch_add(1, Ordering::SeqCst);
            async move {
                match n {
                    0 => {
                        assert!(req.tools.iter().any(|t| t.name == "get_current_time"));
                        signal.notify_one();
                        gate.notified().await;
                        Ok(tool_call_resp("clock", "get_current_time", json!({})))
                    }
                    1 => {
                        assert!(req.system_instruction.contains("new instruction"));
                        assert!(!req.tools.iter().any(|t| t.name == "get_current_time"));
                        assert!(matches!(
                            req.messages.last(),
                            Some(ModelChatMessage::Tool { tool_call_id, content, .. })
                                if tool_call_id == "clock" && content.contains("configuration changed")
                        ));
                        // A final live edit arrives while the ordinary turn's
                        // last model request is in flight.
                        signal.notify_one();
                        gate.notified().await;
                        Ok(text_resp("new policy"))
                    }
                    _ => panic!("duplicate call"),
                }
            }
        },
        |deps| deps.config.queue_only_async = true,
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (agent, _) = launch(
        &app,
        &ctx,
        org,
        project,
        "tools:\n  get_current_time: {}",
        None,
    )
    .await;
    let another = Application::new(app.deps.clone());
    let update = async {
        let mut current = agent.current_config_id;
        for text in ["new instruction", "newest instruction"] {
            tokio::time::timeout(Duration::from_secs(5), requested.notified())
                .await
                .unwrap();
            let replacement = config("tools:\n  get_current_time: {enabled: false}")
                .replace("instruction: test", &format!("instruction: {text}"));
            let (cfg, _) = another
                .agent_runtime
                .update_agent_config_live(
                    &ctx,
                    org,
                    project,
                    agent.id,
                    &replacement,
                    ConfigSourceFormat::Yaml,
                    Some(current),
                )
                .await
                .unwrap();
            current = cfg.id;
            resume.notify_one();
        }
        current
    };
    let run = app.agent_runtime.send_input(
        &ctx,
        org,
        project,
        agent.id,
        new_msg("time"),
        AgentInputDeliveryMode::Queued,
        None,
        true,
    );
    let (result, current) = tokio::join!(run, update);
    assert_eq!(result.unwrap().1.unwrap().final_response, "new policy");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let saved = app
        .agent_runtime
        .get_agent(&ctx, org, project, agent.id)
        .await
        .unwrap();
    assert_eq!(saved.current_config_id, current);
    assert_eq!(saved.activity_state, AgentActivityState::Idle);
    assert_eq!(saved.turn_counter, 1);
}

#[tokio::test]
async fn ready_notifications_omit_changed_or_oversized_arguments() {
    for input in [
        json!({"ticket":"safe"}),
        json!({"ticket":"123-45-6789"}),
        json!({"ticket":"x".repeat(64*1024)}),
    ] {
        let arguments = input.clone();
        let app =
            scripted_app(move |_| tool_call_resp("ticket", "lookup_ticket", arguments.clone()))
                .await;
        let (ctx, _, org, project) = setup_user_org_project(&app).await;
        let (agent, _) = launch(
            &app,
            &ctx,
            org,
            project,
            &CUSTOM.replace("always_ask", "always_allow"),
            None,
        )
        .await;
        let mut events = app
            .deps
            .event_bus
            .subscribe_agent_stream(agent.id)
            .await
            .unwrap();
        app.agent_runtime
            .send_input(
                &ctx,
                org,
                project,
                agent.id,
                new_msg("first"),
                AgentInputDeliveryMode::Queued,
                None,
                true,
            )
            .await
            .unwrap();
        let update = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(event) = events.next().await {
                if let SseStreamEvent::ToolCallUpdate(update) = event
                    && update.state == ToolCallState::Ready
                {
                    return update;
                }
            }
            panic!("tool stream ended before custom call was ready");
        })
        .await
        .unwrap();
        assert_eq!(update.name.as_deref(), Some("lookup_ticket"));
        assert_eq!(
            update.input.as_ref(),
            (input["ticket"] == "safe").then_some(&input)
        );
        let wire = json!(update);
        assert!(wire.get("agent_profile_id").is_some());
        assert_eq!(wire.get("parent_agent_id"), Some(&serde_json::Value::Null));
        assert_eq!(tool(&app, update.tool_call_id).await.input, input);
    }
}

#[tokio::test]
async fn response_input_preserves_its_actor_through_custom_approval() {
    use cobordum_app::auth_org_service::KIND_ACTOR;
    use cobordum_domain::rbac::OrgRole;
    let app = scripted_app(|req| {
        if req.messages.len() == 1 {
            tool_call_resp("ticket", "lookup_ticket", json!({}))
        } else {
            text_resp("done")
        }
    })
    .await;
    let (user, _, org, project) = setup_user_org_project(&app).await;
    let (api_key, _) = app
        .auth_org
        .create_org_api_key(&user, org, "approver", OrgRole::Admin)
        .await
        .unwrap();
    let key = app
        .auth_org
        .build_auth_context(PrincipalKind::OrgApiKey, api_key.id, false)
        .await
        .unwrap();
    for (principal, external, attribution) in [
        (&user, None, Some("cobordum")),
        (&key, None, None),
        (
            &key,
            Some(serde_json::from_value(json!({"provider_user_id":"reviewer"})).unwrap()),
            Some("external"),
        ),
    ] {
        let (agent, run) = launch(&app, &user, org, project, CUSTOM, Some("request")).await;
        let id = run.unwrap().paused_on_interaction.unwrap();
        let answered = app
            .agent_runtime
            .resolve_interaction_as(principal, org, project, agent.id, id, approve(), external)
            .await
            .unwrap();
        let actor = answered.resolved_by_actor_id;
        assert_eq!(actor.is_some(), attribution.is_some());
        if let Some(id) = actor {
            assert_eq!(id.kind(), IdKind::Actor);
            let record = app
                .deps
                .resources
                .get(KIND_ACTOR, &id.encode())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(record.payload["kind"], attribution.unwrap());
        }
        let call = answered.tool_call_id;
        assert_eq!(tool(&app, call).await.state, ToolCallState::Ready);
        app.agent_runtime
            .submit_custom_tool_result(
                &user,
                org,
                project,
                agent.id,
                call,
                ToolCallOutcome::Succeeded,
                new_msg("ready"),
            )
            .await
            .unwrap();
        let queue = inputs(&app, "received").await;
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].actor_id, actor);
        assert_eq!(run_next(&app, agent.id).await.final_response, "done");
        let events = app.deps.events.list_events(agent.id, 0, 20).await.unwrap();
        assert!(events.iter().any(|e| matches!(e.payload,
              AgentEventPayload::AgentInput{input_kind:AgentInputKind::InteractionResponse, actor_id, ..} if actor_id == actor)));
    }
}

#[tokio::test]
async fn append_failure_rolls_back_external_actor_taint_and_resolution() {
    use cobordum_app::auth_org_service::KIND_ACTOR;
    use cobordum_domain::rbac::OrgRole;
    let app = scripted_app(|_| {
        tool_call_resp(
            "ask",
            "ask_question",
            json!({"questions":[{"prompt":"Proceed?","options":[{"label":"Yes"}]}]}),
        )
    })
    .await;
    let (user, _, org, project) = setup_user_org_project(&app).await;
    let (key, _) = app
        .auth_org
        .create_org_api_key(&user, org, "answers", OrgRole::Admin)
        .await
        .unwrap();
    let ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::OrgApiKey, key.id, false)
        .await
        .unwrap();
    let (agent, run) = launch(
        &app,
        &user,
        org,
        project,
        "tools:\n  ask_question: {}",
        Some("ask"),
    )
    .await;
    let prompt = run.unwrap().paused_on_interaction.unwrap();
    let actors = || async {
        app.deps
            .resources
            .list(
                KIND_ACTOR,
                Some(&org.encode()),
                Some(&project.encode()),
                None,
                false,
            )
            .await
            .unwrap()
    };
    let before = actors().await;
    exhaust_sequences(&app, agent.id, 0).await;
    let external = serde_json::from_value(json!({"provider_user_id":"operator"})).unwrap();
    let error = app
        .agent_runtime
        .resolve_interaction_as(
            &ctx,
            org,
            project,
            agent.id,
            prompt,
            approve(),
            Some(external),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert_eq!(actors().await, before);
    let form = app
        .deps
        .resources
        .get(KIND_INTERACTION, &prompt.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(form.payload["state"], "open");
    assert_eq!(
        app.agent_runtime
            .get_agent_internal(agent.id)
            .await
            .unwrap()
            .taint_level,
        agent.taint_level
    );
    assert!(inputs(&app, "received").await.is_empty());
}
