//! Agent HTTP contracts and transactional changes. All servers are loopback.
use super::*;
use cobordum_app::agent_runtime_service::{KIND_AGENT, KIND_AGENT_CONFIG, KIND_AGENT_PROFILE};
use cobordum_app::platform_service::{KIND_BUDGET, KIND_MODEL_GRANT};
use cobordum_domain::rbac::{AuthContext, OrgRole, ProjectRole};
use cobordum_ports::model_provider::{ModelApiFormat, ModelApiVariant};
use reqwest::{Client, RequestBuilder};
use serde_json::{Value, json};

struct Fixture {
    app: Application,
    ctx: AuthContext,
    org: PublicId,
    project: PublicId,
    pat: String,
    client: Client,
    org_url: String,
    url: String,
    email: String,
}

async fn check(request: RequestBuilder, expected: u16) -> Value {
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let body = response.text().await.unwrap();
    assert_eq!(status, expected, "{body}");
    if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&body).unwrap()
    }
}

fn config(text: &str) -> Value {
    json!({"source_format":"json","source":{"instruction":text,"model":{"name":"local","provider_config":"local-ollama"}}})
}

fn id(value: &Value) -> &str {
    value["id"].as_str().unwrap()
}

impl Fixture {
    async fn new() -> Self {
        let (addr, app) = spawn_server(true).await;
        Self::at(addr, app).await
    }

    async fn at(addr: SocketAddr, app: Application) -> Self {
        let email = format!("{}@example.org", Uuid::new_v4());
        let (uid, pat, org, project, _) = setup_user_org_project(&app, &email).await;
        let ctx = app
            .auth_org
            .build_auth_context(PrincipalKind::User, uid, true)
            .await
            .unwrap();
        let org = PublicId::parse(IdKind::Organization, &org).unwrap();
        let project = PublicId::parse(IdKind::Project, &project).unwrap();
        let org_url = format!("http://{addr}/api/v1/orgs/{org}");
        let url = format!("{org_url}/projects/{project}");
        Self {
            app,
            ctx,
            org,
            project,
            pat,
            client: Client::new(),
            org_url,
            url,
            email,
        }
    }
    fn post(&self, path: &str, body: Value) -> RequestBuilder {
        self.client
            .post(format!("{}/{path}", self.url))
            .bearer_auth(&self.pat)
            .json(&body)
    }
    fn get(&self, path: &str) -> RequestBuilder {
        self.client
            .get(format!("{}/{path}", self.url))
            .bearer_auth(&self.pat)
    }
    async fn rows(&self, kind: &str) -> Vec<StoredResource> {
        self.app
            .deps
            .resources
            .list(
                kind,
                Some(&self.org.encode()),
                Some(&self.project.encode()),
                None,
                false,
            )
            .await
            .unwrap()
    }
    async fn profile(&self, name: &str, config: &str) -> String {
        let p = check(
            self.post("agent-profiles", json!({"config":config,"name":name})),
            201,
        )
        .await;
        assert_eq!(p["current_config"]["id"], config);
        assert_eq!(p["agent_profile"]["id"], p["id"]);
        id(&p).to_owned()
    }
    async fn launch(&self, profile: &str, name: &str) -> String {
        let body = check(
            self.post("agents", json!({"profile":profile,"name":name})),
            201,
        )
        .await;
        assert_eq!(body["agent"]["agent_profile_id"], profile);
        assert_eq!(
            body["agent"]["current_config_id"],
            body["agent_config"]["id"]
        );
        assert_eq!(body["machine_bindings"], json!([]));
        id(&body["agent"]).to_owned()
    }
}

#[tokio::test]
async fn source_preview_identity_and_name_contracts() {
    let f = Fixture::new().await;
    let source = r#"{ "model": {"provider_config":"local-ollama", "name":"local"}, "instruction":"First", "tools":{"get_current_time":{}} }"#;
    let request = || {
        f.client
            .post(format!("{}/agent-configs", f.url))
            .bearer_auth(&f.pat)
            .header("Content-Type", "application/json")
            .body(format!(r#"{{"source_format":"json","source":{source}}}"#))
    };
    let created = check(request(), 201).await;
    assert_eq!(created["source"], source);
    assert_eq!(created["model"]["name"], "local");
    assert_eq!(
        created["compiled_definition"]["tools"]["get_current_time"]["permission"]["mode"],
        "always_allow"
    );
    assert_eq!(check(request(), 200).await, created);
    let cid = id(&created);
    assert_eq!(
        check(f.get(&format!("agent-configs/{cid}")), 200).await,
        created
    );
    let generated = check(f.get(&format!("agent-configs/{cid}/generated-source")), 200).await;
    assert_eq!(generated["source_format"], "yaml");
    let generated = check(
        f.get(&format!(
            "agent-configs/{cid}/generated-source?source_format=json"
        )),
        200,
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(generated["source"].as_str().unwrap()).unwrap()["instruction"],
        "First"
    );
    let preview = check(
        f.post(
            "agent-configs/tools",
            json!({"source_format":"json","source":{
        "model":false,"tools":{"get_current_time":{"enabled":false}}}}),
        ),
        200,
    )
    .await;
    assert!(
        preview["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["name"] == "get_current_time"
                && entry["enabled"] == false
                && entry["permission"]["parameters"] == json!({}))
    );
    check(
        f.post(
            "agent-configs",
            json!({"source_format":"yaml","source":{"instruction":"First"}}),
        ),
        400,
    )
    .await;
    for name in ["", " ", "a\n", " leading"] {
        check(
            f.post("agent-profiles", json!({"name":name,"config":cid})),
            400,
        )
        .await;
    }
    let create = |name: &str| {
        f.post("agent-profiles", json!({"name":name,"config":cid}))
            .header("Idempotency-Key", "profile-once")
    };
    let profile = check(create("Cafe\u{301}"), 201).await;
    assert_eq!(profile["name"], "Café");
    assert_eq!(check(create("other"), 200).await["id"], profile["id"]);
    check(
        f.post("agent-profiles", json!({"name":"Café","config":cid})),
        409,
    )
    .await;
    let path = format!("{}/agent-profiles/{}", f.url, id(&profile));
    let patched = check(
        f.client
            .patch(&path)
            .bearer_auth(&f.pat)
            .json(&json!({"name":"Next"})),
        200,
    )
    .await;
    assert_eq!(patched["current_generation"], 1);
    assert_eq!(patched["name"], "Next");
    check(f.client.delete(&path).bearer_auth(&f.pat), 204).await;
    check(f.client.get(&path).bearer_auth(&f.pat), 404).await;
    check(f.post("agents", json!({"profile":id(&profile)})), 404).await;
    assert_eq!(f.rows(KIND_AGENT_PROFILE).await.len(), 0);
}

#[tokio::test]
async fn filtered_pages_activity_stats_and_archive() {
    let f = Fixture::new().await;
    let cfg = check(f.post("agent-configs", config("first")), 201).await;
    let profile = f.profile("Team", id(&cfg)).await;
    let b = f.launch(&profile, "Beta").await;
    let a = f.launch(&profile, "Alpha").await;
    let path =
        format!("agents?name=*a&sort=name&agent_profile_id={profile}&limit=1&include_usage=true");
    let first = check(f.get(&path), 200).await;
    assert_eq!(first["data"][0]["id"], a);
    assert_eq!(first["data"][0]["activity"]["state"], "idle");
    assert!(first["data"][0]["usage"].is_object());
    let cursor = first["next_cursor"].as_str().unwrap();
    let second = check(f.get(&format!("{path}&cursor={cursor}")), 200).await;
    assert_eq!(second["data"][0]["id"], b);
    assert_eq!(second["next_cursor"], Value::Null);
    check(f.get(&format!("agents?cursor={cursor}")), 400).await;
    check(f.get("agents?limit=0"), 400).await;
    check(
        f.get("agent-profiles?include_stats=true&stats_since=2026-01-01T10:01:00Z"),
        400,
    )
    .await;
    let profiles = check(
        f.client
            .get(format!(
                "{}/agent-profiles?include_stats=true&name=t*",
                f.org_url
            ))
            .bearer_auth(&f.pat),
        200,
    )
    .await;
    assert_eq!(profiles["data"][0]["stats"]["agent_count"], 2);
    assert!(profiles["data"][0]["stats"]["usage"].is_object());
    assert!(
        profiles["data"][0]["current_config"]
            .get("compiled_definition")
            .is_none()
    );
    let fetched = check(f.get(&format!("agents/{a}")), 200).await;
    assert_eq!(fetched["managed"], false);
    assert_eq!(fetched["machine_ids"], json!([]));
    assert!(fetched["mcp_connections"].is_array());
    assert_eq!(
        fetched["agent"]["activity"]["last_activity_at"],
        fetched["agent"]["created_at"]
    );
    let cancel = check(f.post(&format!("agents/{a}/cancel"), json!({})), 200).await;
    assert_eq!(
        cancel,
        json!({"affected":false,"event":null,"runtime_cancel_requested":false})
    );
    for _ in 0..2 {
        let archived = check(f.post(&format!("agents/{a}/archive"), json!({})), 200).await;
        assert_eq!(archived["agent"]["state"], "archived");
    }
    assert_eq!(
        check(f.get("agents?name=alpha"), 200).await["data"],
        json!([])
    );
    let by_org = check(
        f.client
            .get(format!("{}/agents?activity_state=archived", f.org_url))
            .bearer_auth(&f.pat),
        200,
    )
    .await;
    assert_eq!(by_org["data"][0]["id"], a);
    assert_eq!(
        check(f.get("agent-profiles?include_stats=true"), 200).await["data"][0]["stats"]["agent_count"],
        1
    );
    check(
        f.post(&format!("agents/{a}/config"), config("unsaved")),
        409,
    )
    .await;
    assert_eq!(f.rows(KIND_AGENT_CONFIG).await.len(), 1);
}

#[tokio::test]
async fn overview_limits_projects_and_recents_after_collecting_profile_history() {
    let f = Fixture::new().await;
    let cfg = check(f.post("agent-configs", config("first")), 201).await;
    let profile = f.profile("Original", id(&cfg)).await;
    let archived = f.launch(&profile, "First").await;
    check(
        f.post(&format!("agents/{archived}/archive"), json!({})),
        200,
    )
    .await;
    let active = f.launch(&profile, "Second").await;
    for i in 1..=20 {
        f.profile(&format!("Profile {i}"), id(&cfg)).await;
    }
    // The only project with activity is also the oldest project.
    for i in 1..=200 {
        f.app
            .auth_org
            .create_project(&f.ctx, f.org, &format!("Other {i}"))
            .await
            .unwrap();
    }
    let overview = || {
        f.client
            .get(format!("{}/overview", f.org_url))
            .bearer_auth(&f.pat)
    };
    let result = check(overview(), 200).await;
    assert_eq!(result["projects_count"], 201);
    assert_eq!(result["projects"].as_array().unwrap().len(), 200);
    assert_eq!(result["projects"][0]["id"], f.project.encode());
    assert_eq!(result["project_activity"].as_array().unwrap().len(), 1);
    assert_eq!(result["agents_count"], 2);
    assert_eq!(result["recent_agents"].as_array().unwrap().len(), 1);
    assert_eq!(result["recent_agents"][0]["id"], active);
    assert_eq!(result["recent_agents"][0]["activity"]["state"], "idle");
    assert_eq!(
        result["recent_agent_profiles"].as_array().unwrap().len(),
        20
    );
    assert_eq!(result["recent_agent_profiles"][0]["name"], "Profile 20");
    let references = result["referenced_agent_profiles"].as_array().unwrap();
    assert_eq!(references.len(), 21);
    assert!(references.contains(&json!({"id": profile, "name": "Original", "agent_count": 2})));
    check(f.client.delete(&f.url).bearer_auth(&f.pat), 204).await;
    let after = check(overview(), 200).await;
    assert_eq!(after["projects_count"], 200);
    assert_eq!(after["agents_count"], 0);
    assert_eq!(after["recent_agents"], json!([]));
    assert_eq!(after["project_activity"], json!([]));
    assert_eq!(after["referenced_agent_profiles"], json!([]));
}

async fn race_contract(f: &Fixture, peer_url: &str) {
    let peer_post = |path: &str, body: Value| {
        f.client
            .post(format!("{peer_url}/{path}"))
            .bearer_auth(&f.pat)
            .json(&body)
    };
    let pair = |left: RequestBuilder, right: RequestBuilder| async move {
        let (left, right) = tokio::join!(left.send(), right.send());
        let (left, right) = (left.unwrap(), right.unwrap());
        let (a, b) = (left.status().as_u16(), right.status().as_u16());
        let left = left.json::<Value>().await.unwrap();
        let right = right.json::<Value>().await.unwrap();
        if a < b {
            ((a, left), (b, right))
        } else {
            ((b, right), (a, left))
        }
    };
    let ((a, first), (b, duplicate)) = pair(
        f.post("agent-configs", config("first")),
        peer_post("agent-configs", config("first")),
    )
    .await;
    assert_eq!((a, b), (200, 201));
    assert_eq!(first, duplicate);
    let cid = id(&first);
    let profile = f.profile("Test", cid).await;
    let launch = json!({"profile":profile,"name":"answer"});
    let ((a, replay), (b, launch)) = pair(
        f.post("agents", launch.clone())
            .header("Idempotency-Key", "launch"),
        peer_post("agents", launch).header("Idempotency-Key", "launch"),
    )
    .await;
    assert_eq!((a, b), (200, 201));
    assert_eq!(launch["agent"], replay["agent"]);
    assert!(replay.get("agent_config").is_none());
    assert_eq!(f.rows(KIND_AGENT).await.len(), 1);
    let changed_retry = check(
        f.post(
            "agents",
            json!({"name":"ignored","config":PublicId::new(IdKind::AgentConfig)}),
        )
        .header("Idempotency-Key", "launch"),
        200,
    )
    .await;
    assert_eq!(changed_retry, replay);
    let c2 = check(f.post("agent-configs", config("two")), 201).await;
    let c3 = check(f.post("agent-configs", config("three")), 201).await;
    let promote = |c: &Value| json!({"config":id(c),"expected_current_config_id":cid});
    let path = format!("agent-profiles/{profile}/config");
    let ((a, winner), (b, _)) =
        pair(f.post(&path, promote(&c2)), peer_post(&path, promote(&c3))).await;
    assert_eq!((a, b), (200, 409));
    assert_eq!(winner["current_generation"], 2);
    let aid = id(&launch["agent"]);
    assert_eq!(
        check(f.get(&format!("agents/{aid}")), 200).await["agent"]["current_config_id"],
        cid
    );
    let live = |text: &str| {
        let mut body = config(text);
        body["expected_current_config_id"] = json!(cid);
        body
    };
    let path = format!("agents/{aid}/config");
    let ((a, success), (b, _)) =
        pair(f.post(&path, live("four")), peer_post(&path, live("five"))).await;
    assert_eq!((a, b), (200, 409));
    assert_eq!(success["agent_input"]["input_kind"], "config_change");
    assert_eq!(success["agent_input"]["state"], "resolved");
    assert_eq!(f.rows(KIND_AGENT_CONFIG).await.len(), 4);
    let agent_id = PublicId::parse(IdKind::Agent, aid).unwrap();
    let events = f
        .app
        .deps
        .events
        .list_events(agent_id, 0, 10)
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(success["event_id"], events[0].id.encode());
    let saved = check(
        f.post(&path, config("six"))
            .header("Idempotency-Key", "live"),
        200,
    )
    .await;
    let replayed = check(
        f.post(&path, live("ignored"))
            .header("Idempotency-Key", "live"),
        200,
    )
    .await;
    assert_eq!(saved, replayed);
    assert_eq!(f.rows(KIND_AGENT_INPUT).await.len(), 2);
}

#[tokio::test]
async fn two_credential_writers_cannot_attach_to_the_same_provider_snapshot() {
    let f = Fixture::new().await;
    race_provider_credential(&f, &f.app).await;
}

async fn race_provider_credential(f: &Fixture, peer: &Application) {
    use cobordum_app::agent_runtime_service::KIND_MODEL_PROVIDER;
    use cobordum_app::platform_service::ProviderCredential;
    use cobordum_app::secret_skill_memory_service::{KIND_SECRET, KIND_SECRET_VERSION};
    use cobordum_domain::error::ErrorCode;

    let (app, ctx, org) = (&f.app, &f.ctx, f.org);
    let provider = app
        .platform
        .save_provider(
            ctx,
            org,
            None,
            &json!({
                "name":"current","api_format":"ollama-native","base_url":"http://127.0.0.1:8181"
            }),
        )
        .await
        .unwrap();
    let snapshot = app
        .deps
        .resources
        .get(KIND_MODEL_PROVIDER, &provider.id.encode())
        .await
        .unwrap()
        .unwrap();
    let patch = json!({"auth_kind":"bearer_token"});
    let credential = |value: &str| {
        let credential = ProviderCredential::Cli {
            variable: "REVIEW_KEY",
            value: value.to_owned(),
            expected: Some(&snapshot),
        };
        assert!(!format!("{credential:?}").contains(value));
        Some(credential)
    };
    let id = Some(provider.id);
    let (left, right) = tokio::join!(
        app.platform.save_provider_with_credential(
            ctx,
            org,
            id,
            &patch,
            credential("fixture-left")
        ),
        peer.platform.save_provider_with_credential(
            ctx,
            org,
            id,
            &patch,
            credential("fixture-right")
        )
    );
    let winner = match (left, right) {
        (Ok(row), Err(error)) | (Err(error), Ok(row)) => {
            assert_eq!(error.code, ErrorCode::Conflict);
            row.credential_secret_id.unwrap().encode()
        }
        _ => panic!("a single provider snapshot must have one winning writer"),
    };
    let secrets = app
        .deps
        .resources
        .list(KIND_SECRET, Some(&org.encode()), None, None, true)
        .await
        .unwrap();
    let versions = app
        .deps
        .resources
        .list(KIND_SECRET_VERSION, Some(&org.encode()), None, None, true)
        .await
        .unwrap();
    assert_eq!(secrets.len(), 1);
    assert_eq!(versions.len(), 1);
    assert_eq!(secrets[0].id, winner);
    assert_eq!(versions[0].parent_id.as_ref(), Some(&winner));
}

#[tokio::test]
async fn compare_and_swap_and_replay_are_atomic() {
    let f = Fixture::new().await;
    race_contract(&f, &f.url).await;
}

#[tokio::test]
#[ignore = "requires an isolated disposable COBORDUM_TEST_ACCESS_DATABASE_URL"]
async fn compare_and_swap_across_database_pools() {
    let url = std::env::var("COBORDUM_TEST_ACCESS_DATABASE_URL").unwrap();
    let store = Arc::new(UnifiedSqlStore::connect(&url).await.unwrap());
    let (a, app) = spawn_server_with_store(true, store).await;
    let (b, peer) = spawn_server_with_store(
        true,
        Arc::new(UnifiedSqlStore::connect(&url).await.unwrap()),
    )
    .await;
    let f = Fixture::at(a, app).await;
    race_provider_credential(&f, &peer).await;
    race_contract(
        &f,
        &format!("http://{b}/api/v1/orgs/{}/projects/{}", f.org, f.project),
    )
    .await;
}

#[tokio::test]
async fn targeted_edits_expand_deduplicate_and_report_unsaved_changes() {
    let f = Fixture::new().await;
    let yaml = "# untouched\ninstruction: First First\n# model\nmodel: {name: local, provider_config: local-ollama}\n";
    let cfg = check(
        f.post(
            "agent-configs",
            json!({"source_format":"yaml","source":yaml}),
        ),
        201,
    )
    .await;
    let profile = f.profile("Main", id(&cfg)).await;
    let a = f.launch(&profile, "first").await;
    let b = f.launch(&profile, "second").await;
    let mut request = json!({
        "targets":[{"type":"agent","agent_id":b},{"type":"profile","agent_profile_id":profile,"apply_to_instances":true}],
        "edits":[{"type":"replace_text","path":"/instruction","find":"First","replace":"Second"},
            {"type":"set","path":"/tools/get_current_time","value":{"enabled":true}},
            {"type":"replace_text","path":"/instruction","find":"absent","replace":"ignored"}],
        "on_failed_edit":"stop"
    });
    let edit = |body: &Value| {
        f.post("agent-configs/edit", body.clone())
            .header("Idempotency-Key", "edit")
    };
    let failed = check(edit(&request), 200).await;
    assert_eq!(failed["data"][0]["status"], "failed");
    assert_eq!(
        failed["data"][0]["edits"],
        json!(["not_applied", "not_applied", "text_not_found"])
    );
    assert_eq!(failed["data"][1]["status"], "skipped");
    assert_eq!(f.rows(KIND_AGENT_CONFIG).await.len(), 1);
    request["on_failed_edit"] = json!("ignore");
    let updated = check(edit(&request), 200).await;
    let data = updated["data"].as_array().unwrap();
    assert_eq!(data.len(), 3);
    assert_eq!(data[0]["target"]["agent_profile_id"], profile);
    assert_eq!(data[0]["current_generation"], 2);
    assert_eq!(data[1]["target"]["agent_id"], b);
    assert_eq!(data[2]["target"]["agent_id"], a);
    for result in data {
        assert_eq!(result["status"], "updated");
        assert_eq!(result["previous_config_id"], id(&cfg));
        assert_eq!(result["current_config_id"], data[0]["current_config_id"]);
        assert_eq!(
            result["edits"],
            json!(["applied", "applied", "text_not_found"])
        );
    }
    let source = check(
        f.get(&format!(
            "agent-configs/{}",
            data[0]["current_config_id"].as_str().unwrap()
        )),
        200,
    )
    .await;
    let source = source["source"].as_str().unwrap();
    assert!(source.contains("# model\nmodel: {name: local, provider_config: local-ollama}"));
    assert!(source.contains("Second Second"));
    request["edits"] = json!([{"type":"set","path":"/instruction","value":"ignored retry"}]);
    let replay = check(edit(&request), 200).await;
    for result in replay["data"].as_array().unwrap() {
        assert_eq!(result["status"], "updated");
        assert!(result.get("edits").is_none());
    }
    assert_eq!(f.rows(KIND_AGENT_INPUT).await.len(), 2);
    assert_eq!(f.rows(KIND_AGENT_CONFIG).await.len(), 2);
    request["edits"] = json!([{"type":"remove","path":"/model"}]);
    let invalid = check(f.post("agent-configs/edit", request.clone()), 200).await;
    assert_eq!(invalid["data"][0]["status"], "failed");
    assert_eq!(invalid["data"][0]["edits"], json!(["not_applied"]));
    assert_eq!(f.rows(KIND_AGENT_CONFIG).await.len(), 2);
    request["edits"] = json!([{"type":"remove","path":"missing-slash"}]);
    check(f.post("agent-configs/edit", request), 400).await;
}

#[tokio::test]
async fn operator_can_launch_but_cannot_replace_configuration_or_cross_scopes() {
    let f = Fixture::new().await;
    let cfg = check(f.post("agent-configs", config("first")), 201).await;
    let profile = f.profile("Main", id(&cfg)).await;
    let other = f
        .app
        .auth_org
        .create_project(&f.ctx, f.org, "Secret project")
        .await
        .unwrap();
    let email = "operator@example.org";
    let (uid, pat, _, _, _) = setup_user_org_project(&f.app, email).await;
    let operator = f
        .app
        .auth_org
        .build_auth_context(PrincipalKind::User, uid, true)
        .await
        .unwrap();
    let inv = f
        .app
        .auth_org
        .create_invitation(&f.ctx, f.org, email, OrgRole::Member)
        .await
        .unwrap();
    f.app
        .auth_org
        .respond_invitation(&operator, inv.id, true)
        .await
        .unwrap();
    f.app
        .auth_org
        .set_project_role(&f.ctx, f.org, f.project, uid, ProjectRole::Operator)
        .await
        .unwrap();
    let operator = f
        .app
        .auth_org
        .build_auth_context(PrincipalKind::User, uid, true)
        .await
        .unwrap();
    let op = |path: &str, body: Value| {
        f.client
            .post(format!("{}/{path}", f.url))
            .bearer_auth(&pat)
            .json(&body)
    };
    let agent = check(op("agents", json!({"profile":profile})), 201).await;
    let aid = id(&agent["agent"]);
    check(op("agent-configs", config("operator")), 403).await;
    check(
        op("agents", json!({"config_source":config("operator")})),
        403,
    )
    .await;
    check(
        op(
            "agents",
            json!({"config":id(&cfg),"budgets":[{"interval":"day","amount_usd":"1"}]}),
        ),
        403,
    )
    .await;
    check(op(&format!("agents/{aid}/config"), config("operator")), 403).await;
    check(op("agent-configs/edit",json!({"targets":[{"type":"agent","agent_id":aid}],"edits":[{"type":"set","path":"/instruction","value":"forbidden"}]})),403).await;
    let other_url = format!("{}/projects/{}", f.org_url, other.id);
    check(
        f.client
            .get(format!("{other_url}/agents/{aid}"))
            .bearer_auth(&f.pat),
        404,
    )
    .await;
    check(
        f.client
            .get(format!("{other_url}/agent-configs/{}", id(&cfg)))
            .bearer_auth(&f.pat),
        404,
    )
    .await;
    check(
        f.client
            .post(format!("{other_url}/agents"))
            .bearer_auth(&f.pat)
            .json(&json!({"profile":profile})),
        404,
    )
    .await;
    check(
        f.client
            .post(format!("{other_url}/agents"))
            .bearer_auth(&f.pat)
            .json(&json!({"config_source":config("secret")})),
        201,
    )
    .await;
    let visible = check(
        f.client
            .get(format!("{}/agents", f.org_url))
            .bearer_auth(&pat),
        200,
    )
    .await;
    assert_eq!(visible["data"].as_array().unwrap().len(), 1);
    assert_eq!(visible["data"][0]["id"], aid);
    f.app
        .auth_org
        .set_project_role(&f.ctx, f.org, f.project, uid, ProjectRole::Viewer)
        .await
        .unwrap();
    check(op("agents", json!({"profile":profile})), 403).await;
    let aid = PublicId::parse(IdKind::Agent, aid).unwrap();
    let error = f
        .app
        .agent_runtime
        .archive_agent(&operator, f.org, f.project, aid)
        .await
        .unwrap_err();
    assert_eq!(error.code.http_status(), 403);
    assert_eq!(f.rows(KIND_AGENT_CONFIG).await.len(), 1);
    assert_eq!(f.rows(KIND_AGENT).await[0].state.as_deref(), Some("active"));
}

#[tokio::test]
async fn failed_attachments_roll_back_source_profile_actor_and_budget() {
    use cobordum_app::auth_org_service::KIND_ACTOR;
    let f = Fixture::new().await;
    let budget = json!({"interval":"day","amount_usd":"1"});
    let (_, key) = f
        .app
        .auth_org
        .create_org_api_key(&f.ctx, f.org, "test", OrgRole::Admin)
        .await
        .unwrap();
    let body = json!({"config_source":config("new"), "initial_input":{
        "content_blocks":[{"type":"text","text":"hello"}],
        "actor":{"provider_user_id":"from-app"}
    },"budgets":[budget,budget]});
    let launch = |body: &Value| {
        f.client
            .post(format!("{}/agents", f.url))
            .bearer_auth(&key)
            .json(body)
            .header("Idempotency-Key", "attachments")
    };
    check(launch(&body), 409).await;
    for kind in [
        KIND_AGENT,
        KIND_AGENT_CONFIG,
        KIND_AGENT_INPUT,
        KIND_ACTOR,
        KIND_BUDGET,
    ] {
        assert!(
            f.rows(kind).await.is_empty(),
            "{kind} survived failed launch"
        );
    }
    let missing = json!({"config_source":config("new"),"budgets":[budget],"subscriptions":[{
        "integration_id":PublicId::new(IdKind::Integration),"conversation":{"channel":"test"}
    }]});
    check(launch(&missing), 404).await;
    assert!(f.rows(KIND_AGENT_CONFIG).await.is_empty());
    assert!(f.rows(KIND_BUDGET).await.is_empty());
    let launch_ok = check(
        launch(&json!({"config_source":config("new"),"budgets":[budget]})),
        201,
    )
    .await;
    assert_eq!(f.rows(KIND_BUDGET).await.len(), 1);
    assert_eq!(
        check(launch(&missing), 200).await["agent"]["id"],
        launch_ok["agent"]["id"]
    );
    let cid = id(&launch_ok["agent_config"]);
    check(
        f.post(
            "agent-profiles",
            json!({"name":"P","config":cid,"budgets":[budget,budget]}),
        ),
        409,
    )
    .await;
    assert!(f.rows(KIND_AGENT_PROFILE).await.is_empty());
    let profile = check(
        f.post(
            "agent-profiles",
            json!({"name":"P","config":cid,"budgets":[budget]}),
        ),
        201,
    )
    .await;
    assert_eq!(f.rows(KIND_BUDGET).await.len(), 2);
    check(
        f.client
            .delete(format!("{}/agent-profiles/{}", f.url, id(&profile)))
            .bearer_auth(&f.pat),
        204,
    )
    .await;
    assert_eq!(f.rows(KIND_BUDGET).await.len(), 1);
}

async fn check_assistant_visibility(f: &Fixture, model: PublicId) {
    let auth = &f.app.auth_org;
    let guest = auth
        .create_user_with_password(
            "assistant-member@example.org",
            "Str0ng!Passw0rd#2026",
            "Member",
        )
        .await
        .unwrap();
    let session = || auth.authenticate_session(&guest.session_token, None, false);
    let inv = auth
        .create_invitation(&f.ctx, f.org, &guest.user.email, OrgRole::Member)
        .await
        .unwrap();
    auth.respond_invitation(&session().await.unwrap(), inv.id, true)
        .await
        .unwrap();
    auth.set_project_role(
        &f.ctx,
        f.org,
        f.project,
        guest.user.id,
        ProjectRole::Operator,
    )
    .await
    .unwrap();
    let ctx = session().await.unwrap();
    let assistant = f
        .app
        .agent_runtime
        .member_assistant(&ctx, f.org, f.project, model)
        .await
        .unwrap();
    let get = || {
        f.client.get(format!("{}/members/me", f.org_url)).header(
            "Cookie",
            format!("cobordum_session={}", guest.session_token),
        )
    };
    assert_eq!(
        check(get(), 200).await["assistant"]["agent_id"],
        assistant.id.encode()
    );
    auth.remove_project_role(&f.ctx, f.org, f.project, guest.user.id)
        .await
        .unwrap();
    assert_eq!(check(get(), 200).await["assistant"], Value::Null);
    // The same lookup must drop the binding if permission changed during
    // the request, after authentication had already loaded the old grant.
    assert!(
        auth.current_membership(&ctx, f.org)
            .await
            .unwrap()
            .assistant
            .is_none()
    );
}

#[tokio::test]
async fn managed_assistant_and_initial_actor_use_current_model_and_identity() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let chunk = json!({
        "id":"call","object":"chat.completion.chunk","model":"provider-slug",
        "choices":[{"index":0,"delta":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],
        "usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}
    });
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            format!("data: {chunk}\n\ndata: [DONE]\n\n"),
            "text/event-stream",
        ))
        .expect(2)
        .mount(&server)
        .await;
    let f = Fixture::new().await;
    let provider = f
        .app
        .platform
        .create_model_provider_config(
            &f.ctx,
            f.org,
            "scripted",
            ModelApiFormat::OpenaiChatCompletions,
            ModelApiVariant::Default,
            &server.uri(),
            "none",
            None,
        )
        .await
        .unwrap();
    let model = f
        .app
        .platform
        .create_configured_model(
            &f.ctx,
            f.org,
            provider.id,
            "demo",
            "provider-slug",
            true,
            Some(8192),
        )
        .await
        .unwrap();
    let browser = f
        .app
        .auth_org
        .login(&f.email, "Str0ng!Passw0rd#2026")
        .await
        .unwrap();
    let path = format!("{}/assistant-agents", f.org_url);
    let body = json!({"model_id":model.id,"project_id":f.project});
    let member = || {
        f.client
            .post(&path)
            .header(
                "Cookie",
                format!("cobordum_session={}", browser.session_token),
            )
            .header("X-Cobordum-CSRF", &browser.csrf_token)
            .json(&body)
    };
    check(f.client.post(&path).bearer_auth(&f.pat).json(&body), 403).await;
    check(member(), 403).await;
    f.app
        .platform
        .create_grant(
            &f.ctx,
            f.org,
            f.project,
            KIND_MODEL_GRANT,
            model.id,
            json!({}),
        )
        .await
        .unwrap();
    let (first, second) = tokio::join!(check(member(), 200), check(member(), 200));
    assert_eq!(first, second);
    assert_eq!(f.rows(KIND_AGENT).await.len(), 1);
    check_assistant_visibility(&f, model.id).await;
    let me = format!("{}/members/me", f.org_url);
    let session = format!("cobordum_session={}", browser.session_token);
    let membership = || f.client.get(&me).header("Cookie", &session);
    assert_eq!(check(membership(), 200).await["assistant"], first);
    let updated = check(
        f.client
            .patch(&me)
            .header("Cookie", &session)
            .header("X-Cobordum-CSRF", &browser.csrf_token)
            .json(&json!({"welcome_pending": false})),
        200,
    )
    .await;
    assert_eq!(updated["assistant"], first);
    assert_eq!(updated["welcome_pending"], false);
    let aid = first["agent_id"].as_str().unwrap();
    let fetched = check(f.get(&format!("agents/{aid}")), 200).await;
    assert_eq!(fetched["managed"], true);
    let cid = fetched["agent"]["current_config_id"].as_str().unwrap();
    let cfg = check(f.get(&format!("agent-configs/{cid}")), 200).await;
    assert_eq!(cfg["model"]["configured_model_id"], model.id.encode());
    assert_eq!(cfg["model"]["provider_model_slug"], "provider-slug");
    assert_eq!(cfg["model"]["context_window_tokens"], 8192);
    let inline = json!({"source_format":"json","source":{"instruction":"different","model":{"provider_config":"scripted","name":"demo"}}});
    check(f.post(&format!("agents/{aid}/config"), inline.clone()), 403).await;
    check(f.post(&format!("agents/{aid}/archive"), json!({})), 200).await;
    assert_eq!(check(membership(), 200).await["assistant"], Value::Null);

    let launch = json!({"config_source":inline,"initial_input":{
        "content_blocks":[{"type":"text","text":"hello"}],
        "actor":{"provider_user_id":"Pat","display_name":"Pat"}
    },"sync":true});
    check(f.post("agents", launch.clone()), 400).await;
    let (api_key, key) = f
        .app
        .auth_org
        .create_org_api_key(&f.ctx, f.org, "actor", OrgRole::Admin)
        .await
        .unwrap();
    let post = || {
        f.client
            .post(format!("{}/agents", f.url))
            .bearer_auth(&key)
            .header("Idempotency-Key", "actor-1")
            .json(&launch)
    };
    let launched = check(post(), 201).await;
    assert_eq!(launched["agent_input"]["initial_taint"], "untrusted");
    assert_eq!(launched["agent"]["taint_level"], "untrusted");
    assert!(
        launched["agent_input"]["actor_id"]
            .as_str()
            .unwrap()
            .starts_with("actr_")
    );
    assert_eq!(launched["turn_summary"]["final_response"], "ok");
    assert_eq!(
        check(post(), 200).await["agent"]["id"],
        launched["agent"]["id"]
    );
    let direct = check(
        f.client
            .post(format!("{}/agents", f.url))
            .bearer_auth(&key)
            .json(&json!({"config":id(&launched["agent_config"]),"sync":true,"message":"direct"})),
        201,
    )
    .await;
    let direct_actor = direct["agent_input"]["actor_id"].as_str().unwrap();
    assert!(direct_actor.starts_with("actr_"));
    assert_ne!(direct_actor, launched["agent_input"]["actor_id"]);
    let actor = f
        .app
        .deps
        .resources
        .get(cobordum_app::auth_org_service::KIND_ACTOR, direct_actor)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(actor.payload["external_id"], api_key.id.encode());
    server.verify().await;
}

#[derive(Default)]
struct Stops(tokio::sync::Mutex<Vec<(PublicId, PublicId, PublicId)>>);

#[async_trait::async_trait]
impl cobordum_ports::machine_provider::DaemonDispatchPort for Stops {
    async fn dispatch_message(
        &self,
        machine: PublicId,
        runtime: PublicId,
        msg: DaemonWsMessage,
    ) -> cobordum_domain::error::DomainResult<()> {
        if let DaemonWsMessage::ProcessTerminate { process_id } = msg {
            self.0.lock().await.push((machine, runtime, process_id));
        }
        Ok(())
    }
}

#[tokio::test]
async fn cancel_controls_stop_only_live_calls_owned_by_the_current_turn() {
    let f = Fixture::new().await;
    let stops = Arc::new(Stops::default());
    f.app
        .agent_runtime
        .attach_daemon_dispatch(stops.clone())
        .await;
    let cfg = check(f.post("agent-configs", config("first")), 201).await;
    let profile = f.profile("Main", id(&cfg)).await;
    let aid = f.launch(&profile, "first").await;
    let mut agent = f.rows(KIND_AGENT).await.remove(0);
    agent.payload["turn_counter"] = json!(2);
    agent.payload["activity_state"] = json!("running");
    f.app.deps.resources.upsert(agent).await.unwrap();
    let turn = PublicId::new(IdKind::AgentTurn);
    let machine = PublicId::new(IdKind::Machine);
    let runtime = PublicId::new(IdKind::DaemonRuntime);
    let now = f.app.deps.clock.now();
    let make = |kind: &str, id: PublicId, state: &str, mut payload: Value| {
        payload["id"] = json!(id);
        payload["agent_id"] = json!(aid);
        payload["org_id"] = json!(f.org);
        payload["project_id"] = json!(f.project);
        payload["state"] = json!(state);
        payload["created_at"] = json!(now);
        StoredResource {
            id: id.encode(),
            org_id: Some(f.org.encode()),
            project_id: Some(f.project.encode()),
            parent_id: Some(aid.clone()),
            kind: kind.into(),
            name: None,
            state: Some(state.into()),
            payload,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        }
    };
    let active = PublicId::new(IdKind::ToolCall);
    let finished = PublicId::new(IdKind::ToolCall);
    for (id, state) in [(active, "running"), (finished, "completed")] {
        let row = make(
            KIND_TOOL_CALL,
            id,
            state,
            json!({
            "name":"run_command","turn_id":turn,"provider_call_id":"cmd","caller":"model",
            "tool_type":"built_in","input":{"command":"test"}}),
        );
        f.app.deps.resources.upsert(row).await.unwrap();
    }
    let current = PublicId::new(IdKind::Process);
    let earlier = PublicId::new(IdKind::Process);
    let returned = PublicId::new(IdKind::Process);
    for (id, source, sequence) in [
        (current, active, 2),
        (earlier, active, 1),
        (returned, finished, 2),
    ] {
        let row = make(
            KIND_PROCESS,
            id,
            "running",
            json!({
                "source_tool_call_id":source,"source_turn_sequence":sequence,
                "machine_id":machine,"runtime_id":runtime,"command":"test","output_buffer":"",
                "updated_at":now
            }),
        );
        f.app.deps.resources.upsert(row).await.unwrap();
    }
    let summary = check(f.get(&format!("agents/{aid}")), 200).await;
    assert_eq!(
        summary["agent"]["activity"]["running_processes"]["count"],
        3
    );
    let (_, key) = f
        .app
        .auth_org
        .create_org_api_key(&f.ctx, f.org, "cancel", OrgRole::Admin)
        .await
        .unwrap();
    let path = format!("agents/{aid}/cancel");
    let actor = json!({"actor":{"provider_user_id":"shutdown"}});
    check(f.post(&path, actor.clone()), 400).await;
    assert!(stops.0.lock().await.is_empty());
    let canceled = check(
        f.client
            .post(format!("{}/{path}", f.url))
            .bearer_auth(&key)
            .json(&actor),
        200,
    )
    .await;
    assert_eq!(canceled["affected"], true);
    assert_eq!(canceled["runtime_cancel_requested"], false);
    assert_eq!(canceled["event"]["control_type"], "cancel_current");
    assert_eq!(canceled["event"]["actor_id"], canceled["actor_id"]);
    assert_eq!(
        f.rows(KIND_AGENT_INPUT).await[0].id,
        canceled["event"]["agent_input_id"]
    );
    assert_eq!(
        stops.0.lock().await.as_slice(),
        [(machine, runtime, current)]
    );
    assert_eq!(
        check(f.post(&path, json!({})), 200).await["affected"],
        false
    );
    assert_eq!(f.rows(KIND_AGENT_INPUT).await.len(), 1);
    check(f.post(&format!("agents/{aid}/archive"), json!({})), 200).await;
    assert!(stops.0.lock().await.contains(&(machine, runtime, returned)));
}

#[path = "agent_api/controls.rs"]
mod controls;

#[tokio::test]
async fn model_providers_can_be_filtered_sorted_and_paged() {
    let (addr, app) = spawn_server(true).await;
    let (uid, token, org, _, _) = setup_user_org_project(&app, "providers@example.org").await;
    let oid = PublicId::parse(IdKind::Organization, &org).unwrap();
    let ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, uid, true)
        .await
        .unwrap();
    for name in ["alpha", "zulu", "mike"] {
        app.platform
            .create_model_provider_config(
                &ctx,
                oid,
                name,
                cobordum_ports::model_provider::ModelApiFormat::OpenaiChatCompletions,
                cobordum_ports::model_provider::ModelApiVariant::Default,
                "http://127.0.0.1:8181",
                "none",
                None,
            )
            .await
            .unwrap();
    }
    let url = format!("http://{addr}/api/v1/orgs/{org}/model-provider-configs");
    let client = reqwest::Client::new();
    let get = async |query: &str| {
        let request = client.get(format!("{url}?{query}")).bearer_auth(&token);
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        (status, response.json::<Value>().await.unwrap())
    };
    for (query, expected) in [
        ("", vec!["mike", "zulu", "alpha"]),
        ("sort=created_at", vec!["alpha", "zulu", "mike"]),
        ("sort=-name", vec!["zulu", "mike", "alpha"]),
        ("name=ALPHA", vec!["alpha"]),
        ("name=nomatch*", vec![]),
    ] {
        let (_, body) = get(query).await;
        let rows = body["data"].as_array().unwrap().iter();
        let names: Vec<_> = rows.map(|p| p["name"].as_str().unwrap()).collect();
        assert_eq!(names, expected, "{query}");
    }
    let (_, first) = get("sort=name&limit=2").await;
    let cursor = first["next_cursor"].as_str().unwrap();
    let (_, second) = get(&format!("sort=name&limit=2&cursor={cursor}")).await;
    assert_eq!(second["data"][0]["name"], "zulu");
    assert_eq!(second["data"].as_array().unwrap().len(), 1);
    for query in ["sort=bogus", "name="] {
        assert_eq!(get(query).await.0, 400, "{query}");
    }
}
