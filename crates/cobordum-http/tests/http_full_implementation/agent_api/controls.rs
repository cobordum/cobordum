//! Exercise project queues and agent history through Axum, including claims
//! from separate applications sharing a database.
use super::*;
use cobordum_app::auth_org_service::KIND_ACTOR;

fn call(f: &Fixture, owner: &str, name: &str, state: &str) -> StoredResource {
    let now = f.app.deps.clock.now();
    let id = PublicId::new(IdKind::ToolCall);
    StoredResource {
        id: id.encode(),
        org_id: Some(f.org.encode()),
        project_id: Some(f.project.encode()),
        parent_id: Some(owner.into()),
        kind: KIND_TOOL_CALL.into(),
        name: Some(name.into()),
        state: Some(state.into()),
        payload: json!({
            "id":id,"org_id":f.org,"project_id":f.project,"agent_id":owner,
            "turn_id":PublicId::new(IdKind::AgentTurn),"provider_call_id":"opaque-call-id",
            "caller":"model","name":name,"input":{"ticket":"123-45-6789"},
            "tool_type":"custom","state":state,"created_at":now,
            "issued_config_id":PublicId::new(IdKind::AgentConfig),
            "provider_metadata":{"internal":"must stay private"},
        }),
        created_at: now,
        updated_at: now,
        deleted_at: None,
    }
}

fn form(tool: &StoredResource, kind: &str) -> StoredResource {
    let id = PublicId::new(IdKind::AgentInteraction);
    StoredResource {
        id: id.encode(),
        kind: KIND_INTERACTION.into(),
        name: None,
        state: Some("open".into()),
        payload: json!({
            "id":id,"project_id":tool.project_id,"agent_id":tool.parent_id,
            "turn_id":tool.payload["turn_id"],"tool_call_id":tool.id,
            "interaction_kind":kind,"state":"open","created_at":tool.created_at,
            "request":InteractionForm::permission_form(tool.name.as_ref().unwrap(),"{}",None),
            "presentation_receipt":{"internal":"must stay private"},
        }),
        ..tool.clone()
    }
}

async fn rooted(f: &Fixture) -> (String, String) {
    let config = check(f.post("agent-configs", config("controls")), 201).await;
    let profile = f.profile("Controls", id(&config)).await;
    let agent = f.launch(&profile, "Root").await;
    (profile, agent)
}

#[tokio::test]
async fn queues_scope_filter_and_page_before_projecting_public_fields() {
    let f = Fixture::new().await;
    let (profile, root) = rooted(&f).await;
    let child = f.launch(&profile, "Child").await;
    let leaf = f.launch(&profile, "Leaf").await;
    let other = f.launch(&profile, "Peer").await;
    let archived = f.launch(&profile, "Archived").await;
    check(
        f.post(&format!("agents/{archived}/archive"), json!({})),
        200,
    )
    .await;
    for mut row in f.rows(KIND_AGENT).await {
        if row.id == child || row.id == leaf {
            let parent = if row.id == child { &root } else { &child };
            row.parent_id = Some(parent.to_owned());
            row.payload["parent_agent_id"] = json!(parent);
            row.payload["root_agent_id"] = json!(root);
            row.payload["subagent_key"] = json!("worker");
            row.payload["depth"] = json!(if row.id == child { 1 } else { 2 });
            f.app.deps.resources.upsert(row).await.unwrap();
        }
    }
    let mut first = call(&f, &root, "ticket", "ready");
    first.payload["timeout_at"] = json!(first.created_at + chrono::Duration::seconds(60));
    first.payload["timeout_seconds"] = json!(60);
    let mut second = call(&f, &leaf, "search", "ready");
    second.created_at = first.created_at;
    second.payload["created_at"] = json!(first.created_at);
    let mut program = call(&f, &leaf, "program", "ready");
    let parent = PublicId::new(IdKind::ToolCall);
    program.payload["caller"] = json!("program");
    program.payload["parent_tool_call_id"] = json!(parent);
    let mut done = call(&f, &root, "ticket", "completed");
    done.payload["outcome"] = json!("failed");
    done.payload["completed_at"] = json!(done.created_at);
    let mut mismatch = call(&f, &root, "ticket", "ready");
    mismatch.payload["agent_id"] = json!(other);
    let permission = form(&second, "permission");
    let mut gate = form(&first, "question");
    let run = PublicId::new(IdKind::OpenFactoryRun);
    gate.payload["destination"] = json!({"open_factory_run_id":run,"extra":"must stay private"});
    for row in [
        second.clone(),
        first.clone(),
        program.clone(),
        done.clone(),
        mismatch.clone(),
        call(&f, &other, "unrelated", "ready"),
        call(&f, &archived, "search", "ready"),
        gate.clone(),
        permission.clone(),
        form(&call(&f, &archived, "hidden", "ready"), "permission"),
    ] {
        f.app.deps.resources.upsert(row).await.unwrap();
    }
    let queue = format!(
        "tool-calls?type=custom&names=search&names=ticket&state=ready&limit=1&agent_profile_id={profile}"
    );
    let page = check(f.get(&queue), 200).await;
    let mut ids = [&first.id, &second.id];
    ids.sort();
    assert_eq!(page["data"], page["tool_calls"]);
    assert_eq!(page["data"].as_array().unwrap().len(), 1);
    assert_eq!(page["data"][0]["id"], *ids[0]);
    let cursor = page["next_cursor"].as_str().unwrap();
    let next = check(f.get(&format!("{queue}&cursor={cursor}")), 200).await;
    assert_eq!(next["data"][0]["id"], *ids[1]);
    assert!(next["next_cursor"].is_null());
    check(f.get(&format!("tool-calls?cursor={cursor}")), 400).await;
    let path = format!("agents/{root}/tool-calls");
    let public = check(f.get(&format!("{path}/{}", first.id)), 200).await;
    assert_eq!(public["type"], "custom");
    assert_eq!(public["input_redacted"], true);
    assert_eq!(public["tool_call"]["input"], public["input"]);
    assert_eq!(public["timeout_seconds"], 60);
    assert!((1..=60000).contains(&public["expires_in_ms"].as_i64().unwrap()));
    for hidden in [
        "123-45-6789",
        "must stay private",
        "issued_config_id",
        "taint",
        "timeout_at",
    ] {
        assert!(!public.to_string().contains(hidden));
    }
    for id in [&second.id, &mismatch.id] {
        check(f.get(&format!("{path}/{id}")), 404).await;
    }
    assert_eq!(
        check(f.get(&path), 200).await["data"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let history = check(f.get(&format!("{path}?include_subagents=true")), 200).await;
    assert_eq!(history["data"].as_array().unwrap().len(), 4);
    let filtered = check(
        f.get(&format!(
            "{path}?include_subagents=true&parent_tool_call_id={parent}"
        )),
        200,
    )
    .await;
    assert_eq!(filtered["data"][0]["id"], program.id);
    assert_eq!(filtered["data"][0]["parent_tool_call_id"], parent.encode());
    assert_eq!(
        check(f.get(&format!("{path}?state=completed")), 200).await["data"][0]["id"],
        done.id
    );
    let questions = check(f.get("interactions?interaction_kind=question"), 200).await;
    assert_eq!(questions["data"], questions["interactions"]);
    assert_eq!(
        questions["data"][0]["destination"],
        json!({"open_factory_run_id":run})
    );
    assert!(!questions.to_string().contains("must stay private"));
    let forms = check(
        f.get(&format!(
            "agents/{root}/interactions?state=open&include_subagents=true"
        )),
        200,
    )
    .await;
    assert_eq!(forms["data"].as_array().unwrap().len(), 2);
    let approvals = check(
        f.get(&format!(
            "interactions?interaction_kind=permission&agent_profile_id={profile}"
        )),
        200,
    )
    .await;
    assert_eq!(approvals["data"].as_array().unwrap().len(), 1);
    assert_eq!(approvals["data"][0]["agent_name"], "Leaf");
    assert_eq!(approvals["data"][0]["subagent_key"], "worker");
    assert_eq!(approvals["data"][0]["tool_name"], "search");
    check(
        f.post(
            &format!("agents/{root}/interactions/{}/resolve", gate.id),
            json!({"answers":[{"option_indices":[0]}]}),
        ),
        409,
    )
    .await;
    assert!(f.rows(KIND_ACTOR).await.is_empty());
    for path in [
        "tool-calls?names=",
        "tool-calls?type=custom&type=built_in",
        "tool-calls?state=completed",
        "tool-calls?limit=0",
        "interactions?state=open",
        "interactions?interaction_kind=unknown",
        "tool-calls?agent_profile_id=bad",
        "agents/invalid/tool-calls",
    ] {
        check(f.get(path), 400).await;
    }
    check(
        f.get(&format!("agents/{root}/interactions?include_subagents=1")),
        400,
    )
    .await;
    check(
        f.get(&format!(
            "agents/{}/tool-calls",
            PublicId::new(IdKind::Agent)
        )),
        404,
    )
    .await;
}

async fn claim_contract(f: &Fixture, peer: &str) {
    let (_, agent) = rooted(f).await;
    let aid = PublicId::parse(IdKind::Agent, &agent).unwrap();
    let (_, token) = f
        .app
        .auth_org
        .create_org_api_key(&f.ctx, f.org, "resolution", OrgRole::Admin)
        .await
        .unwrap();
    let mut waiting = call(f, &agent, "ask_question", "waiting");
    waiting.payload["tool_type"] = json!("built_in");
    let prompt = form(&waiting, "question");
    let ready = call(f, &agent, "ticket", "ready");
    for row in [waiting.clone(), prompt.clone(), ready.clone()] {
        f.app.deps.resources.upsert(row).await.unwrap();
    }
    let path = format!("agents/{agent}/interactions/{}/resolve", prompt.id);
    let body = |name: &str, index: usize| json!({"answers":[{"option_indices":[index]}],"actor":{"provider_user_id":name,"provider_tenant_id":"example"}});
    let resolve = |url: &str, name: &str, index: usize| {
        f.client
            .post(format!("{url}/{path}"))
            .bearer_auth(&token)
            .json(&body(name, index))
    };
    check(f.post(&path, body("forbidden", 0)), 400).await;
    check(resolve(peer, "invalid", 3), 400).await;
    assert!(f.rows(KIND_ACTOR).await.is_empty());
    let (a, b) = tokio::join!(
        check(resolve(&f.url, "first", 0), 200),
        check(resolve(peer, "second", 0), 200)
    );
    assert_eq!(a, b);
    assert_eq!(a["state"], "resolved");
    assert_eq!(a["interaction"]["id"], prompt.id);
    let actors = f.rows(KIND_ACTOR).await;
    assert_eq!(actors.len(), 1);
    assert_eq!(a["resolved_by_actor_id"], actors[0].id);
    assert_eq!(actors[0].payload["kind"], "external");
    assert!(!a.to_string().contains("must stay private"));
    check(resolve(peer, "conflict", 1), 409).await;
    assert_eq!(f.rows(KIND_ACTOR).await.len(), 1);
    assert_eq!(
        f.rows(KIND_AGENT).await[0].payload["taint_level"],
        "untrusted"
    );
    assert_eq!(check(f.get("interactions"), 200).await["data"], json!([]));
    let history = check(
        f.get(&format!("agents/{agent}/interactions?state=resolved")),
        200,
    )
    .await;
    assert_eq!(history["data"][0]["resolved_by_actor_id"], actors[0].id);
    let result_path = format!("agents/{agent}/tool-calls/{}/result", ready.id);
    let submit = |url: &str, text: &str| {
        f.client.post(format!("{url}/{result_path}")).bearer_auth(&f.pat)
        .json(&json!({"outcome":"succeeded","content_blocks":[
            {"type":"text","text":text},{"type":"structured_data","value":{"user":"123-45-6789"}},
            {"type":"structured_data","value":{"hidden":true},"exclude_from_model_context":true}
        ]}))
    };
    for kind in ["media", "media_ref"] {
        check(
            f.post(
                &result_path,
                json!({"outcome":"succeeded","content_blocks":[{"type":kind}]}),
            ),
            415,
        )
        .await;
    }
    check(
        f.post(
            &result_path,
            json!({"outcome":"denied","content_blocks":[]}),
        ),
        400,
    )
    .await;
    check(f.post(&result_path,json!({"outcome":"failed","content_blocks":[{"type":"text","text":"x".repeat(1024*1024+1)}]})),413).await;
    check(
        f.post(
            &format!("agents/{agent}/tool-calls/{}/result", waiting.id),
            json!({"outcome":"succeeded","content_blocks":[]}),
        ),
        409,
    )
    .await;
    let (a, b) = tokio::join!(submit(&f.url, "one").send(), submit(peer, "two").send());
    let (a, b) = (a.unwrap(), b.unwrap());
    let (winner, loser) = if a.status() == 201 { (a, b) } else { (b, a) };
    assert_eq!(winner.status(), 201);
    assert_eq!(loser.status(), 409);
    assert_eq!(
        loser.json::<Value>().await.unwrap()["code"],
        "tool_call_already_completed"
    );
    let body = winner.json::<Value>().await.unwrap();
    assert_eq!(body["tool_call"]["state"], "completed");
    assert!(!body.to_string().contains("123-45-6789"));
    let events = f.app.deps.events.list_events(aid, 0, 10).await.unwrap();
    assert_eq!(events.len(), 2);
    let saved = json!(events[1]);
    let result = &body["tool_result"];
    assert_eq!(result["event_id"], saved["id"]);
    for key in [
        "agent_id",
        "tool_call_id",
        "created_at",
        "outcome",
        "content_blocks",
    ] {
        assert_eq!(result[key], saved[key], "{key}");
    }
    assert_eq!(
        result["content_blocks"][2]["exclude_from_model_context"],
        true
    );
    assert_eq!(check(f.get("tool-calls"), 200).await["data"], json!([]));
    let mut program = call(f, &agent, "ticket", "ready");
    program.payload["caller"] = json!("program");
    program.payload["parent_tool_call_id"] = json!(waiting.id);
    f.app.deps.resources.upsert(program.clone()).await.unwrap();
    let result = check(
        f.post(
            &format!("agents/{agent}/tool-calls/{}/result", program.id),
            json!({
                "outcome":"failed","content_blocks":[{"type":"text","text":"private"}]
            }),
        ),
        201,
    )
    .await;
    assert!(result["tool_result"].get("event_id").is_none());
    assert_eq!(result["tool_call"]["parent_tool_call_id"], waiting.id);
    assert_eq!(
        f.app.deps.events.list_events(aid, 0, 10).await.unwrap(),
        events
    );
}

#[tokio::test]
async fn exactly_one_resolution_actor_and_one_committed_tool_result() {
    let f = Fixture::new().await;
    claim_contract(&f, &f.url).await;
}

#[tokio::test]
#[ignore = "requires an isolated disposable COBORDUM_TEST_ACCESS_DATABASE_URL"]
async fn claims_are_atomic_across_database_pools() {
    let url = std::env::var("COBORDUM_TEST_ACCESS_DATABASE_URL").unwrap();
    let (a, app) = spawn_server_with_store(
        true,
        Arc::new(UnifiedSqlStore::connect(&url).await.unwrap()),
    )
    .await;
    let (b, _) = spawn_server_with_store(
        true,
        Arc::new(UnifiedSqlStore::connect(&url).await.unwrap()),
    )
    .await;
    let f = Fixture::at(a, app).await;
    claim_contract(
        &f,
        &format!("http://{b}/api/v1/orgs/{}/projects/{}", f.org, f.project),
    )
    .await;
}

#[tokio::test]
async fn stale_operator_cannot_claim_controls_and_cancel_names_the_input() {
    use cobordum_domain::interaction::{InteractionAnswer, InteractionResolution};
    let f = Fixture::new().await;
    let (_, agent) = rooted(&f).await;
    let aid = PublicId::parse(IdKind::Agent, &agent).unwrap();
    let mut paused = f.rows(KIND_AGENT).await.remove(0);
    paused.payload["activity_state"] = json!("waiting_on_interaction");
    paused.payload["turn_counter"] = json!(1);
    let mut waiting = call(&f, &agent, "ask_question", "waiting");
    waiting.payload["tool_type"] = json!("built_in");
    let prompt = form(&waiting, "question");
    let ready = call(&f, &agent, "ticket", "ready");
    for row in [paused, waiting, prompt.clone(), ready.clone()] {
        f.app.deps.resources.upsert(row).await.unwrap();
    }
    let (key, token) = f
        .app
        .auth_org
        .create_org_api_key(&f.ctx, f.org, "viewer", OrgRole::Member)
        .await
        .unwrap();
    let role = |role| {
        f.app
            .auth_org
            .set_project_role(&f.ctx, f.org, f.project, key.id, role)
    };
    role(ProjectRole::Operator).await.unwrap();
    let stale = f
        .app
        .auth_org
        .build_auth_context(PrincipalKind::OrgApiKey, key.id, false)
        .await
        .unwrap();
    role(ProjectRole::Viewer).await.unwrap();
    let submit = |path: &str, body: Value| {
        f.client
            .post(format!("{}/agents/{agent}/{path}", f.url))
            .bearer_auth(&token)
            .json(&body)
    };
    let question = format!("interactions/{}/resolve", prompt.id);
    let answer = json!({"answers":[{"option_indices":[0]}]});
    let result = format!("tool-calls/{}/result", ready.id);
    check(submit(&question, answer.clone()), 403).await;
    check(
        submit(&result, json!({"outcome":"failed","content_blocks":[]})),
        403,
    )
    .await;
    let call = check(
        f.client
            .get(format!("{}/agents/{agent}/tool-calls/{}", f.url, ready.id))
            .bearer_auth(&token),
        200,
    )
    .await;
    assert_eq!(call["input_redacted"], true);
    let err = f
        .app
        .agent_runtime
        .resolve_interaction_as(
            &stale,
            f.org,
            f.project,
            aid,
            PublicId::parse(IdKind::AgentInteraction, &prompt.id).unwrap(),
            InteractionResolution {
                answers: vec![InteractionAnswer {
                    option_indices: vec![0],
                    text: None,
                }],
            },
            Some(serde_json::from_value(json!({"provider_user_id":"forbidden"})).unwrap()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code.http_status(), 403);
    let err = f
        .app
        .agent_runtime
        .submit_custom_tool_result(
            &stale,
            f.org,
            f.project,
            aid,
            PublicId::parse(IdKind::ToolCall, &ready.id).unwrap(),
            ToolCallOutcome::Failed,
            vec![],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code.http_status(), 403);
    assert!(f.rows(KIND_ACTOR).await.is_empty());
    assert!(
        f.app
            .deps
            .events
            .list_events(aid, 0, 10)
            .await
            .unwrap()
            .is_empty()
    );
    let canceled = check(f.post(&format!("agents/{agent}/cancel"), json!({})), 200).await;
    let forms = check(
        f.get(&format!("agents/{agent}/interactions?state=canceled")),
        200,
    )
    .await;
    let input = &canceled["event"]["agent_input_id"];
    assert!(input.is_string());
    assert_eq!(forms["data"][0]["resolved_by_input_id"], *input);
    assert!(forms["data"][0].get("resolved_by_actor_id").is_none());
    check(f.post(&format!("agents/{agent}/{question}"), answer), 409).await;
}
