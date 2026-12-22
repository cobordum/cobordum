//! Loopback control plane and scripted process reports. No subprocesses.
use super::*;
use cobordum_app::auth_org_service::KIND_DAEMON_TOKEN;
use cobordum_domain::secret::{SecretKind, SecretOwnerKind};
use reqwest::{Client, RequestBuilder};

struct Rest {
    base: String,
    client: Client,
    token: String,
}

impl Rest {
    async fn new(f: &Fixture, cfg: &DaemonSessionConfig) -> Self {
        let (_, token) = f
            .app
            .auth_org
            .create_pat(&f.ctx, "machine-test")
            .await
            .unwrap();
        Self {
            base: format!("{}/orgs/{}", cfg.api_url, f.agent.org_id),
            token,
            client: Client::builder().no_proxy().build().unwrap(),
        }
    }

    fn request(&self, method: &str, path: &str) -> RequestBuilder {
        self.client
            .request(method.parse().unwrap(), format!("{}{path}", self.base))
            .bearer_auth(&self.token)
    }
}

async fn response(request: RequestBuilder, expected: u16) -> Value {
    let response = request.send().await.unwrap();
    let status = response.status();
    if status.as_u16() == 204 {
        assert_eq!(expected, 204);
        return Value::Null;
    }
    let body: Value = response.json().await.unwrap();
    assert_eq!(status, expected, "{}", body["error"]);
    body
}

async fn mcp(f: &Fixture, tool: &str, args: Value, expect_error: bool) -> Value {
    let reply = f
        .app
        .platform
        .handle_mcp_jsonrpc(
            &f.ctx,
            &json!({
               "jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":tool,"arguments":args}
            }),
        )
        .await;
    assert_eq!(
        reply["result"]["isError"], expect_error,
        "{}",
        reply["result"]["structuredContent"]["error"]
    );
    reply["result"]["structuredContent"].clone()
}

async fn synthetic_secret(f: &Fixture) -> PublicId {
    f.app
        .secret_skill_memory
        .create_secret(
            &f.ctx,
            f.agent.org_id,
            "synthetic",
            SecretKind::Generic,
            SecretOwnerKind::Org,
            None,
            [("value".to_owned(), "synthetic-123".to_owned())].into(),
            json!({}),
        )
        .await
        .unwrap()
        .id
}

async fn totals(f: &Fixture) -> Vec<usize> {
    let mut result = vec![];
    for kind in [KIND_MACHINE, KIND_MACHINE_GRANT, KIND_DAEMON_TOKEN] {
        result.push(
            f.app
                .deps
                .resources
                .list(kind, Some(&f.agent.org_id.encode()), None, None, false)
                .await
                .unwrap()
                .len(),
        );
    }
    result
}

#[tokio::test]
async fn enrollment_is_atomic_and_ordinary_creation_never_reissues_tokens() {
    let tmp = tempfile::tempdir().unwrap();
    let (f, cfg) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let rest = Rest::new(&f, &cfg).await;
    let pid = f.agent.project_id;
    let secret = synthetic_secret(&f).await;
    let before = totals(&f).await;
    for bad in [
        json!({"display_name":"host","project_ids":[pid,pid]}),
        json!({"display_name":"host","project_ids":[pid,PublicId::new(IdKind::Project)]}),
        json!({"name":"host","display_name":"other"}),
        json!({"display_name":"host","env":{"PATH":"blocked"}}),
        json!({"display_name":"host","metadata":{"observed_platform":"reserved"}}),
        // Resolving an organization secret without a project grant fails
        // after inserting the machine. The transaction must roll it back.
        json!({"display_name":"host","project_ids":[pid],"secret_env":{"VALUE":secret}}),
    ] {
        let result = rest
            .request("POST", "/machines/connect")
            .json(&bad)
            .send()
            .await
            .unwrap();
        assert!(result.status().is_client_error());
        assert_eq!(totals(&f).await, before);
    }
    let create = |name: &str| {
        rest.request("POST", "/machines")
            .header("Idempotency-Key", "create-worker")
            .json(&json!({"display_name":name,"description":"provision separately"}))
    };
    let (a, b) = tokio::join!(create("ordinary").send(), create("ordinary").send());
    let (a, b) = (a.unwrap(), b.unwrap());
    let mut codes = [a.status().as_u16(), b.status().as_u16()];
    codes.sort_unstable();
    assert_eq!(codes, [200, 201]);
    let first: Value = a.json().await.unwrap();
    assert_eq!(first, b.json::<Value>().await.unwrap());
    assert!(first.get("token").is_none());
    assert_eq!(totals(&f).await[2], before[2]);
    response(create("different"), 409).await;
    let mid = first["id"].as_str().unwrap();
    let tokens = format!("/machines/{mid}/daemon-tokens");
    response(
        rest.request("POST", &tokens)
            .header("Idempotency-Key", "replay")
            .json(&json!({})),
        400,
    )
    .await;
    response(
        rest.request("POST", &tokens).json(&json!({"name":null})),
        400,
    )
    .await;
    assert_eq!(totals(&f).await[2], before[2]);
    let issued = response(
        rest.request("POST", &tokens)
            .json(&json!({"name":"on-call","metadata":{"team":"operations"}})),
        201,
    )
    .await;
    assert_eq!(issued["token_record"]["name"], "on-call");
    assert_eq!(issued["token_record"]["metadata"]["team"], "operations");
    let listed = response(rest.request("GET", &tokens), 200).await;
    assert_eq!(listed["data"], json!([issued["token_record"]]));
    assert!(
        !listed
            .to_string()
            .contains(issued["token"].as_str().unwrap())
    );
    let connected=response(rest.request("POST","/machines/connect").json(&json!({
        "display_name":"host","token_name":"sre","project_ids":[pid],"env":{"A":"a"},"cwd":"/work"
    })),201).await;
    assert_eq!(connected["machine"]["display_name"], "host");
    assert!(connected["token"].is_string());
    assert_eq!(connected["token_record"]["name"], "sre");
    assert_eq!(connected["project_grants"][0]["project_id"], pid.encode());
    let host = connected["machine"]["id"].as_str().unwrap();
    let path = format!("/machines/{host}");
    let patched = response(
        rest.request("PATCH", &path)
            .json(&json!({"cwd":"/tmp","env":{"B":"b"}})),
        200,
    )
    .await;
    assert_eq!(patched["cwd"], "/tmp");
    assert_eq!(patched["env"], json!({"B":"b"}));
    response(
        rest.request("PATCH", &path)
            .json(&json!({"never_used":false})),
        400,
    )
    .await;
    assert_eq!(response(rest.request("GET", &path), 200).await, patched);
    let list = format!("/projects/{pid}/machines?name=H*&source_kind=byo");
    let visible = response(rest.request("GET", &list), 200).await;
    assert_eq!(visible["data"].as_array().unwrap().len(), 1);
    assert_eq!(visible["data"][0]["id"], host);
    assert_eq!(
        visible["data"][0]["access"]["sources"][0]["grant_id"],
        connected["project_grants"][0]["id"]
    );
    assert!(visible["data"][0].get("env").is_none());
    let page = response(rest.request("GET", "/machines?sort=name&limit=1"), 200).await;
    let cursor = page["next_cursor"].as_str().unwrap();
    let next = response(
        rest.request(
            "GET",
            &format!("/machines?sort=name&limit=1&cursor={cursor}"),
        ),
        200,
    )
    .await;
    assert_ne!(next["data"][0]["id"], page["data"][0]["id"]);
    response(
        rest.request(
            "GET",
            &format!("/machines?sort=name&name=h*&cursor={cursor}"),
        ),
        400,
    )
    .await;
    let base = format!("/projects/{pid}/machine-grants");
    let grant =
        |which: &str| {
            rest.request("POST",&base).header("Idempotency-Key","direct")
        .json(&json!({"machine_id":which,"description":"build","metadata":{"team":"operations"}}))
        };
    let direct = response(grant(mid), 201).await;
    assert_eq!(direct["grant"]["description"], "build");
    assert_eq!(direct, response(grant(mid), 200).await);
    response(grant(host), 409).await;
    let path = format!("{base}/{}", direct["grant"]["id"].as_str().unwrap());
    assert_eq!(response(rest.request("GET", &path), 200).await, direct);
    response(rest.request("DELETE", &path), 204).await;
    response(rest.request("GET", &path), 404).await;
    // A delayed retry of the original request must not restore withdrawn access.
    response(grant(mid), 409).await;
    response(rest.request("GET", &path), 404).await;
    let machine_path = format!("/machines/{mid}");
    response(rest.request("DELETE", &machine_path), 204).await;
    response(create("ordinary"), 409).await;
    response(rest.request("GET", &machine_path), 404).await;
    let replacement = response(
        rest.request("POST", "/machines")
            .header("Idempotency-Key", "new-machine")
            .json(&json!({"display_name":"ordinary","description":"provision separately"})),
        201,
    )
    .await;
    assert_ne!(replacement["id"], mid);
    response(create("ordinary"), 409).await;
}

#[tokio::test]
async fn pool_and_project_caps_survive_http_mcp_and_provider_round_trip() {
    let tmp = tempfile::tempdir().unwrap();
    let (f, cfg) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let rest = Rest::new(&f, &cfg).await;
    let oid = f.agent.org_id;
    let pid = f.agent.project_id;
    let provider = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&provider)
        .await;
    Mock::given(method("POST"))
        .and(path("/sandboxes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sandboxID":"sandbox-001"})))
        .expect(1)
        .mount(&provider)
        .await;
    let secret = synthetic_secret(&f).await;
    let config = json!({"api_base_url":provider.uri()});
    let settings = json!({"name":"sandbox","provider":"e2b","provider_auth_secret_id":secret,"provider_config":config,
        "default_machine_provider_options":{"template_id":"custom"},"default_machine_env":{"A":"keep","B":"remove"},
        "max_total_machines":0,"max_total_cpu":0,"max_total_memory_mb":0,"max_machine_cpu":2,"max_machine_memory_mb":3072});
    response(
        rest.request("POST", "/machine-pools/check-connection")
            .json(&json!({
                "provider":"e2b","provider_auth_secret_id":secret,"provider_config":config
            })),
        204,
    )
    .await;
    response(
        rest.request("POST", "/machine-pools/check-connection")
            .json(&json!({
                "provider":"e2b","provider_config":config
            })),
        400,
    )
    .await;
    for (key, value) in [
        ("default_machine_secret_env", json!({"ENV_KEY":secret})),
        (
            "default_machine_provider_options",
            json!({"unsupported_option":true}),
        ),
        ("max_total_cpu", json!(-1)),
        ("max_total_memory_mb", json!(4294967297_u64)),
        ("max_machine_cpu", json!(false)),
    ] {
        let mut bad = settings.clone();
        bad[key] = value;
        response(rest.request("POST", "/machine-pools").json(&bad), 400).await;
    }
    let pool = response(rest.request("POST", "/machine-pools").json(&settings), 201).await;
    assert_eq!(
        pool,
        response(rest.request("POST", "/machine-pools").json(&settings), 200).await
    );
    let id = pool["id"].as_str().unwrap();
    assert_eq!(pool["max_total_machines"], 0);
    let base = format!("/machine-pools/{id}");
    let grants = format!("/projects/{pid}/machine-pool-grants");
    for invalid in [
        json!({"max_total_cpu":null}),
        json!({"default_machine_secret_env_overlay":{"TEST":secret}}),
        json!({"delete_after_idle_minutes":4}),
    ] {
        let mut bad = invalid;
        bad["machine_pool_id"] = json!(id);
        response(rest.request("POST", &grants).json(&bad), 400).await;
    }
    let request = || {
        rest.request("POST",&grants).header("Idempotency-Key","quota")
        .json(&json!({"machine_pool_id":id,"max_total_machines":0,"max_total_cpu":0,"max_total_memory_mb":0,
            "max_machine_cpu":1,"max_machine_memory_mb":2048,
            "default_machine_env_overlay":{"B":null,"C":"new"},
            "default_machine_provider_options_overlay":{"templateID":"project"}}))
    };
    let grant = response(request(), 201).await;
    assert_eq!(grant, response(request(), 200).await);
    let gid = grant["id"].as_str().unwrap();
    let path = format!("{grants}/{gid}");
    let attempt = |cpu: u32, memory_mb: u32| {
        f.call(
            "create_machine",
            json!({"machine_pool_id":id,"cpu":cpu,"memory_mb":memory_mb}),
        )
    };
    assert_eq!(
        attempt(1, 1024).await.outcome,
        Some(ToolCallOutcome::Failed)
    );
    let room = json!({"max_total_machines":3,"max_total_cpu":4,"max_total_memory_mb":6144});
    response(rest.request("PUT", &base).json(&room), 200).await;
    assert_eq!(
        attempt(1, 1024).await.outcome,
        Some(ToolCallOutcome::Failed)
    );
    let edit =
        |settings: Value| json!({"org_id":oid,"project_id":pid,"grant_id":gid,"settings":settings});
    mcp(
        &f,
        "grant_pools_edit",
        edit(json!({"max_cpu":1,"max_machine_cpu":1})),
        true,
    )
    .await;
    mcp(
        &f,
        "grant_pools_edit",
        edit(json!({"max_total_memory_mb":6145})),
        true,
    )
    .await;
    mcp(&f, "grant_pools_edit", edit(json!({"unexpected":1})), true).await;
    assert_eq!(response(rest.request("GET", &path), 200).await, grant);
    let updated = mcp(
        &f,
        "grant_pools_edit",
        edit(json!({"max_machines":2,"max_total_cpu":2,"max_total_memory_mb":1536})),
        false,
    )
    .await;
    assert_eq!(updated["max_total_machines"], 2);
    assert_eq!(updated["max_machine_cpu"], 1);
    for (cpu, memory) in [(2, 512), (1, 2049), (1, 1537)] {
        assert_eq!(
            attempt(cpu, memory).await.outcome,
            Some(ToolCallOutcome::Failed)
        );
    }
    assert_eq!(
        attempt(1, 1024).await.outcome,
        Some(ToolCallOutcome::Succeeded)
    );
    assert_eq!(
        attempt(1, 1024).await.outcome,
        Some(ToolCallOutcome::Failed)
    );
    let requests = provider.received_requests().await.unwrap();
    let post = requests.iter().find(|r| r.method == "POST").unwrap();
    let sent: Value = serde_json::from_slice(&post.body).unwrap();
    assert_eq!(sent["templateID"], "project");
    assert_eq!(sent["envVars"]["A"], "keep");
    assert_eq!(sent["envVars"]["C"], "new");
    assert!(sent["envVars"].get("B").is_none());
    let view = response(rest.request("GET", &base), 200).await;
    assert_eq!(
        view["usage"],
        json!({"machines":1,"cpu":1,"memory_mb":1024})
    );
    assert_eq!(
        mcp(
            &f,
            "pools_get",
            json!({"org_id":oid,"machine_pool_id":id}),
            false
        )
        .await,
        view
    );
    let rows = f
        .app
        .deps
        .resources
        .list(KIND_MACHINE, None, None, Some(id), false)
        .await
        .unwrap();
    let mid = &rows[0].id;
    let tokens = format!("/machines/{mid}/daemon-tokens");
    response(rest.request("POST", &tokens).json(&json!({})), 404).await;
    response(rest.request("GET", &tokens), 404).await;
    let project = format!("/projects/{pid}");
    response(
        rest.request("POST", &format!("{project}/machine-grants"))
            .json(&json!({"machine_id":mid})),
        404,
    )
    .await;
    let explicit = response(
        rest.request("GET", &format!("{project}/machine-grants")),
        200,
    )
    .await;
    assert!(
        explicit["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["machine"]["id"] != *mid)
    );
    let visible = format!("{project}/machines?source_kind=pool&machine_pool_id={id}");
    assert_eq!(
        response(rest.request("GET", &visible), 200).await["data"][0]["id"],
        *mid
    );
    let patch = response(
        rest.request("PATCH", &path)
            .json(&json!({"max_total_cpu":null,"description":"new"})),
        200,
    )
    .await;
    assert!(patch["max_total_cpu"].is_null());
    assert_eq!(patch["max_total_memory_mb"], 1536);
    response(rest.request("DELETE", &path), 204).await;
    for kind in [KIND_MACHINE_GRANT, KIND_DAEMON_TOKEN] {
        assert!(
            f.app
                .deps
                .resources
                .list(kind, None, None, Some(mid), false)
                .await
                .unwrap()
                .is_empty()
        );
    }
    assert_eq!(
        response(rest.request("GET", &visible), 200).await["data"],
        json!([])
    );
    let pending = f
        .app
        .deps
        .resources
        .get(KIND_MACHINE, mid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.state.as_deref(), Some("deleting"));
    assert_eq!(
        response(rest.request("GET", &base), 200).await["usage"]["machines"],
        1
    );
}

#[tokio::test]
async fn pool_reservation_counts_across_projects_before_provider_returns() {
    let tmp = tempfile::tempdir().unwrap();
    let database = format!(
        "sqlite://{}?mode=rwc",
        tmp.path().join("machines.db").display()
    );
    Box::pin(reservation_race(&database, tmp.path())).await;
}

#[tokio::test]
#[ignore = "requires an isolated disposable COBORDUM_TEST_MACHINE_DATABASE_URL"]
async fn reservation_across_independent_database_pools() {
    let tmp = tempfile::tempdir().unwrap();
    let database = std::env::var("COBORDUM_TEST_MACHINE_DATABASE_URL").unwrap();
    Box::pin(reservation_race(&database, tmp.path())).await;
}

async fn reservation_race(database: &str, dir: &Path) {
    use axum::{Json, Router, routing::get};
    use tokio::sync::Notify;
    let (f, _) = fixture_with_database(SandboxIsolationMode::Direct, dir, database).await;
    let (worker, worker_model) = scripted_app(SandboxIsolationMode::Direct, database).await;
    let oid = f.agent.org_id;
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let (arrive, go) = (started.clone(), release.clone());
    let endpoint = Router::new().route(
        "/sandboxes",
        get(|| async { "ok" }).post(move || async move {
            arrive.notify_one();
            go.notified().await;
            Json(json!({"sandboxID":"reserved"}))
        }),
    );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(socket, endpoint).await.unwrap() });
    let secret = synthetic_secret(&f).await;
    let pool=f.app.platform.write_pool(&f.ctx,oid,None,&json!({
        "name":"sandbox","provider":"e2b","provider_auth_secret_id":secret,"provider_config":{"api_base_url":url},
        "default_machine_provider_options":{},"max_total_machines":3,"max_total_cpu":1,"max_total_memory_mb":6144,
        "max_machine_cpu":1,"max_machine_memory_mb":2048
    })).await.unwrap();
    let project = f
        .app
        .auth_org
        .create_project(&f.ctx, oid, "second")
        .await
        .unwrap();
    for pid in [f.agent.project_id, project.id] {
        f.app
            .platform
            .grant_machine_access(&f.ctx, oid, pid, pool.id, json!({}))
            .await
            .unwrap();
    }
    let config=f.app.agent_runtime.create_agent_config(&f.ctx,oid,project.id,
        "instruction: fixture\nmodel: {provider_config: local-ollama, name: mock}\nmachine_sources: [{machine_pool_name: sandbox, machine_cpu: 1, initial_num_machines: 0}]",
        ConfigSourceFormat::Yaml).await.unwrap();
    let (agent, _) = f
        .app
        .agent_runtime
        .launch_agent(
            &f.ctx, oid, project.id, config.id, None, None, None, None, true,
        )
        .await
        .unwrap();
    let second = Fixture {
        app: worker,
        ctx: f.ctx.clone(),
        agent,
        script: worker_model,
        machine: f.machine,
    };
    let first = Box::pin(f.call("create_machine", json!({})));
    let concurrent = async {
        started.notified().await;
        let view = f
            .app
            .platform
            .pool_views(&f.ctx, oid, Some(pool.id))
            .await
            .unwrap();
        assert_eq!(view[0]["usage"]["cpu"], 1);
        let denied = Box::pin(second.call("create_machine", json!({}))).await;
        assert_eq!(denied.outcome, Some(ToolCallOutcome::Failed));
        let rows = f
            .app
            .deps
            .resources
            .list(KIND_MACHINE, None, None, Some(&pool.id.encode()), false)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state.as_deref(), Some("provisioning"));
        release.notify_one();
    };
    let (record, ()) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(first, concurrent)
    })
    .await
    .unwrap();
    assert_eq!(record.outcome, Some(ToolCallOutcome::Succeeded));
}

#[tokio::test]
async fn only_opt_in_secret_environment_withholds_output_and_no_secret_is_stored() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let tmp = tempfile::tempdir().unwrap();
    let (f, cfg) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let rt = register(&cfg).await;
    let secret = synthetic_secret(&f).await;
    f.app
        .secret_skill_memory
        .grant_secret_to_project(&f.ctx, f.agent.org_id, secret, f.agent.project_id)
        .await
        .unwrap();
    let url = format!(
        "{}/daemon/runtimes/{rt}/socket",
        cfg.api_url.replace("http://", "ws://")
    );
    let mut request = url.into_client_request().unwrap();
    request.headers_mut().insert(
        "authorization",
        format!("Bearer {}", cfg.token).parse().unwrap(),
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    for sensitive in [false, true] {
        let references = if sensitive {
            json!({"BUILD_KEY":secret})
        } else {
            json!({})
        };
        f.app
            .platform
            .update_machine(
                &f.ctx,
                f.agent.org_id,
                f.machine,
                &json!({
                    "cwd":"/work","env":{"FOO":"bar"},"secret_env":references
                }),
            )
            .await
            .unwrap();
        let result = f
            .call(
                "run_command",
                json!({"command":"synthetic-offer","machine_id":f.machine,"wait_ms":0}),
            )
            .await;
        assert_eq!(result.outcome, Some(ToolCallOutcome::Succeeded));
        let msg = tokio::time::timeout(Duration::from_secs(3), socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let offer: DaemonWsMessage = serde_json::from_str(msg.to_text().unwrap()).unwrap();
        let DaemonWsMessage::ProcessOffer {
            process_id,
            cwd,
            env: Some(env),
            ..
        } = offer
        else {
            panic!("expected a process offer")
        };
        assert_eq!(cwd.as_deref(), Some("/work"));
        assert_eq!(env["FOO"], "bar");
        if sensitive {
            assert_eq!(env["BUILD_KEY"], "synthetic-123");
        } else {
            assert!(env.get("BUILD_KEY").is_none());
        }
        // Emulate fragmented remote reports without launching the command.
        for event in [
            json!({"process_id":process_id,"state":"running","output":"synthetic-"}),
            json!({"process_id":process_id,"state":"exited","exit_code":0,"stdout":"123"}),
        ] {
            let report = DaemonWsMessage::Report {
                report_id: Uuid::now_v7(),
                event,
            };
            socket
                .send(Message::Text(
                    serde_json::to_string(&report).unwrap().into(),
                ))
                .await
                .unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(3), socket.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let ack: DaemonWsMessage = serde_json::from_str(reply.to_text().unwrap()).unwrap();
            assert!(
                matches!(ack,DaemonWsMessage::ReportAck{ack_status,..} if ack_status=="committed")
            );
            let row = f
                .app
                .deps
                .resources
                .get(KIND_PROCESS, &process_id.encode())
                .await
                .unwrap()
                .unwrap();
            if sensitive {
                assert_eq!(
                    row.payload["output_buffer"],
                    "[output withheld for secret environment]"
                );
                assert!(
                    !row.payload["output_buffer"]
                        .to_string()
                        .contains("synthetic-")
                );
                assert!(!row.payload.to_string().contains("synthetic-123"));
            }
        }
        let row = f
            .app
            .deps
            .resources
            .get(KIND_PROCESS, &process_id.encode())
            .await
            .unwrap()
            .unwrap();
        if !sensitive {
            assert_eq!(row.payload["output_buffer"], "synthetic-123");
        }
    }
    socket.close(None).await.unwrap();
}

#[tokio::test]
async fn idle_timeout_counts_work_instead_of_heartbeats_and_fences_before_provider_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let (f, cfg) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let rest = Rest::new(&f, &cfg).await;
    let provider = MockServer::start().await;
    let (pool, _) = pool_fixture(&f, &provider, SandboxProviderKind::E2b).await;
    f.app
        .platform
        .write_pool(
            &f.ctx,
            f.agent.org_id,
            Some(pool),
            &json!({"delete_after_idle_minutes":5}),
        )
        .await
        .unwrap();
    Mock::given(method("POST"))
        .and(path("/sandboxes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sandboxID":"idle"})))
        .expect(1)
        .mount(&provider)
        .await;
    assert_eq!(
        f.call("create_machine", json!({})).await.outcome,
        Some(ToolCallOutcome::Succeeded)
    );
    let resources = &f.app.deps.resources;
    let mut machine = resources
        .list(KIND_MACHINE, None, None, Some(&pool.encode()), false)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let id = machine.id.clone();
    let old = f.app.deps.clock.now() - chrono::Duration::minutes(10);
    machine.created_at = old;
    machine.payload["created_at"] = json!(old);
    machine.payload["lifecycle"]["ready_at"] = json!(old);
    // A recent heartbeat with no work does not extend an idle interval.
    machine.payload["last_observed_at"] = json!(f.app.deps.clock.now());
    machine.payload["status"] = json!("online");
    machine.state = Some("online".into());
    resources.upsert(machine).await.unwrap();
    let process = PublicId::new(IdKind::Process);
    let mut task = cobordum_ports::storage::StoredResource {
        id: process.encode(),
        kind: KIND_PROCESS.into(),
        name: None,
        state: Some("running".into()),
        org_id: Some(f.agent.org_id.encode()),
        project_id: Some(f.agent.project_id.encode()),
        parent_id: Some(f.agent.id.encode()),
        created_at: old,
        updated_at: old,
        deleted_at: None,
        payload: json!({"id":process,"machine_id":id,"runtime_id":PublicId::new(IdKind::DaemonRuntime),
            "agent_id":f.agent.id,"org_id":f.agent.org_id,"project_id":f.agent.project_id,"state":"running","command":"fixture",
            "output_buffer":"","created_at":old,"updated_at":old}),
    };
    resources.upsert(task.clone()).await.unwrap();
    provider.verify().await;
    provider.reset().await;
    Mock::given(method("GET"))
        .and(path("/sandboxes/idle"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"state":"running"})))
        .expect(2)
        .mount(&provider)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/sandboxes/idle"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&provider)
        .await;
    let cycle = || f.app.platform.run_maintenance_cycle();
    cycle().await.unwrap();
    assert_eq!(
        resources
            .get(KIND_MACHINE, &id)
            .await
            .unwrap()
            .unwrap()
            .state
            .as_deref(),
        Some("online")
    );
    task.updated_at = f.app.deps.clock.now();
    task.payload["state"] = json!("exited");
    task.state = Some("exited".into());
    resources.upsert(task.clone()).await.unwrap();
    cycle().await.unwrap();
    assert_eq!(
        resources
            .get(KIND_MACHINE, &id)
            .await
            .unwrap()
            .unwrap()
            .state
            .as_deref(),
        Some("online")
    );
    task.updated_at = old;
    resources.upsert(task).await.unwrap();
    cycle().await.unwrap();
    let state = response(rest.request("GET", &format!("/machines/{id}")), 200).await;
    assert_eq!(state["lifecycle_state"], "delete_failed");
    assert_eq!(state["lifecycle_reason_code"], "idle_timeout");
    assert_eq!(state["delete_attempts"], 1);
    assert_eq!(state["provision_attempts"], 1);
    for kind in [KIND_DAEMON_TOKEN, KIND_MACHINE_GRANT] {
        assert!(
            resources
                .list(kind, None, None, Some(&id), false)
                .await
                .unwrap()
                .is_empty()
        );
    }
    provider.verify().await;
    provider.reset().await;
    Mock::given(method("DELETE"))
        .and(path("/sandboxes/idle"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&provider)
        .await;
    let report = cycle().await.unwrap();
    assert_eq!(report["jobs"]["cleanup_pool_machines"], 1);
    assert!(resources.get(KIND_MACHINE, &id).await.unwrap().is_none());
}

#[tokio::test]
async fn runtime_protection_needs_an_inactive_daemon_and_an_observed_running_resource() {
    let tmp = tempfile::tempdir().unwrap();
    let (f, _) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let provider = MockServer::start().await;
    let (pool, grant) = pool_fixture(&f, &provider, SandboxProviderKind::E2b).await;
    f.app
        .platform
        .write_pool(
            &f.ctx,
            f.agent.org_id,
            Some(pool),
            &json!({"runtime_protection_enabled":true,"delete_after_idle_minutes":5}),
        )
        .await
        .unwrap();
    f.app
        .platform
        .edit_pool_grant(
            &f.ctx,
            f.agent.org_id,
            f.agent.project_id,
            &grant,
            &json!({"delete_after_idle_minutes":0}),
        )
        .await
        .unwrap();
    Mock::given(method("POST"))
        .and(path("/sandboxes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sandboxID":"stranded"})))
        .expect(1)
        .mount(&provider)
        .await;
    assert_eq!(
        f.call("create_machine", json!({})).await.outcome,
        Some(ToolCallOutcome::Succeeded)
    );
    let resources = &f.app.deps.resources;
    let mut machine = resources
        .list(KIND_MACHINE, None, None, Some(&pool.encode()), false)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let id = machine.id.clone();
    assert!(machine.payload["allocation"]["delete_after_idle_minutes"].is_null());
    let old = f.app.deps.clock.now() - chrono::Duration::days(2);
    machine.created_at = old;
    machine.updated_at = old;
    machine.payload["created_at"] = json!(old);
    machine.payload["updated_at"] = json!(old);
    machine.payload["lifecycle"]["ready_at"] = json!(old);
    resources.upsert(machine.clone()).await.unwrap();
    let cycle = || f.app.platform.run_maintenance_cycle();
    cycle().await.unwrap();
    assert!(resources.get(KIND_MACHINE, &id).await.unwrap().is_some());
    provider.verify().await;
    provider.reset().await;
    machine.payload["last_observed_at"] = json!(old);
    resources.upsert(machine).await.unwrap();
    for observation in [
        json!({"sandboxID":"stranded"}),
        json!({"state":"unknown"}),
        json!({"state":"running"}),
    ] {
        let running = observation["state"] == "running";
        Mock::given(method("GET"))
            .and(path("/sandboxes/stranded"))
            .respond_with(ResponseTemplate::new(200).set_body_json(observation))
            .expect(1)
            .mount(&provider)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/sandboxes/stranded"))
            .respond_with(ResponseTemplate::new(204))
            .expect(u64::from(running))
            .mount(&provider)
            .await;
        let report = cycle().await.unwrap();
        assert_eq!(report["runtime_protection_deletions"], u64::from(running));
        assert_eq!(
            resources.get(KIND_MACHINE, &id).await.unwrap().is_none(),
            running
        );
        provider.verify().await;
        provider.reset().await;
    }
}

#[tokio::test]
async fn a_machine_is_recorded_even_if_the_caller_disconnects_during_its_creation() {
    let tmp = tempfile::tempdir().unwrap();
    let (f, _) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let provider = MockServer::start().await;
    let (pool, _) = pool_fixture(&f, &provider, SandboxProviderKind::E2b).await;
    let delay = Duration::from_millis(500);
    Mock::given(method("POST"))
        .and(path("/sandboxes"))
        .respond_with(
            ResponseTemplate::new(201)
                .set_delay(delay)
                .set_body_json(json!({"sandboxID":"kept"})),
        )
        .expect(1)
        .mount(&provider)
        .await;
    let runtime = &f.app.agent_runtime;
    let (org, project) = (f.agent.org_id, f.agent.project_id);
    let config = runtime
        .create_agent_config(
            &f.ctx,
            org,
            project,
            "instruction: fixture\nmodel: {provider_config: local-ollama, name: mock}\nmachine_sources: [{machine_pool_name: sandbox, initial_num_machines: 1}]",
            ConfigSourceFormat::Yaml,
        )
        .await
        .unwrap();
    let launch = runtime.launch_agent(
        &f.ctx, org, project, config.id, None, None, None, None, false,
    );
    let created = async {
        while !provider
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|request| request.url.path() == "/sandboxes" && request.method == "POST")
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        _ = launch => panic!("the launch did not wait for the provider"),
        () = created => {}
    }
    // Shutdown waits for the machine, too.
    tokio::time::timeout(delay * 10, runtime.wait_for_detached())
        .await
        .unwrap();
    let store = &f.app.deps.resources;
    let machines = store
        .list(KIND_MACHINE, None, None, Some(&pool.encode()), false)
        .await
        .unwrap();
    assert_eq!(machines.len(), 1);
    assert_eq!(machines[0].state.as_deref(), Some("offline"));
    assert_eq!(machines[0].payload["provider_resource_id"], "kept");
}

#[tokio::test]
async fn one_hanging_request_postpones_all_machines_of_its_pool() {
    let tmp = tempfile::tempdir().unwrap();
    let (f, _) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let provider = MockServer::start().await;
    let (pool, _) = pool_fixture(&f, &provider, SandboxProviderKind::E2b).await;
    Mock::given(method("POST"))
        .and(path("/sandboxes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sandboxID":"slow"})))
        .mount(&provider)
        .await;
    f.call("create_machine", json!({})).await;
    provider.reset().await;
    let store = &f.app.deps.resources;
    let machine = store
        .list(KIND_MACHINE, None, None, Some(&pool.encode()), false)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let old = f.app.deps.clock.now() - chrono::Duration::hours(48);
    for state in ["deleting", "deleting", "offline", "online"] {
        let mut row = machine.clone();
        row.id = PublicId::new(IdKind::Machine).encode();
        row.state = Some(state.to_owned());
        row.payload["id"] = json!(row.id);
        row.payload["status"] = json!(state);
        row.payload["lifecycle"]["ready_at"] = json!(old);
        row.payload["allocation"]["delete_after_idle_minutes"] = json!(5);
        store.upsert(row).await.unwrap();
    }
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(500).set_delay(Duration::from_secs(6)))
        .expect(1)
        .mount(&provider)
        .await;
    let report = f.app.platform.run_maintenance_cycle().await.unwrap();
    assert_eq!(report["leader"], true, "{report}");
    provider.verify().await;
}

/// A slow but valid status answer, or one machine that cannot be deleted, says
/// nothing about the rest of its pool.
#[tokio::test]
async fn one_bad_machine_does_not_stop_the_cleanup_of_its_pool() {
    let tmp = tempfile::tempdir().unwrap();
    let (f, _) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let provider = MockServer::start().await;
    let (pool, _) = pool_fixture(&f, &provider, SandboxProviderKind::E2b).await;
    let protect = json!({"runtime_protection_enabled":true});
    f.app
        .platform
        .write_pool(&f.ctx, f.agent.org_id, Some(pool), &protect)
        .await
        .unwrap();
    Mock::given(method("POST"))
        .and(path("/sandboxes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sandboxID":"first"})))
        .mount(&provider)
        .await;
    f.call("create_machine", json!({})).await;
    provider.reset().await;
    let store = &f.app.deps.resources;
    let pool = pool.encode();
    let machines = || store.list(KIND_MACHINE, None, None, Some(&pool), false);
    let machine = machines().await.unwrap().pop().unwrap();
    let old = f.app.deps.clock.now() - chrono::Duration::hours(1);
    for (age, name, state) in [
        (4, "silent", "offline"),
        (3, "stuck", "deleting"),
        (2, "stopped", "offline"),
        (1, "removable", "denied"),
        (1, "forgotten", "offline"),
        (0, "retried", "deleting"),
    ] {
        let mut row = machine.clone();
        row.id = PublicId::new(IdKind::Machine).encode();
        row.created_at = old - chrono::Duration::hours(age);
        row.updated_at = old;
        row.state = Some(state.to_owned());
        row.payload["id"] = json!(row.id);
        row.payload["status"] = json!(if state == "denied" { "deleting" } else { state });
        row.payload["provider_resource_id"] = json!(name);
        row.payload["last_observed_at"] = json!(old);
        row.payload["updated_at"] = json!(old - chrono::Duration::minutes(age));
        row.payload["lifecycle"]["delete_failed"] = json!(state == "deleting");
        store.upsert(row).await.unwrap();
    }
    let slow = Duration::from_secs(6);
    Mock::given(path("/sandboxes/silent"))
        .respond_with(ResponseTemplate::new(500).set_delay(slow))
        .mount(&provider)
        .await;
    Mock::given(method("GET"))
        .and(path("/sandboxes/forgotten"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"state":"running"})))
        .mount(&provider)
        .await;
    Mock::given(path("/sandboxes/stuck"))
        .respond_with(ResponseTemplate::new(500).set_delay(slow))
        .expect(1..=2)
        .mount(&provider)
        .await;
    Mock::given(path("/sandboxes/stopped"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(slow)
                .set_body_json(json!({"state":"paused"})),
        )
        .mount(&provider)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(204))
        .with_priority(10)
        .mount(&provider)
        .await;
    let left = async || {
        let rows = machines().await.unwrap();
        let ids = rows
            .iter()
            .map(|r| r.payload["provider_resource_id"].clone());
        ids.map(|id| id.as_str().unwrap().to_owned())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let cycle = || f.app.platform.run_maintenance_cycle();
    cycle().await.unwrap();
    // The stuck machine had the oldest attempt, so the retry waits once.
    let known = |names: &[&str]| names.iter().map(|&n| n.to_owned()).collect();
    assert_eq!(
        left().await,
        known(&[
            "first",
            "forgotten",
            "retried",
            "silent",
            "stopped",
            "stuck"
        ])
    );
    provider.verify().await;
    cycle().await.unwrap();
    // The silent machine blocked the other status checks only once.
    assert_eq!(
        left().await,
        known(&["first", "silent", "stopped", "stuck"])
    );
}

#[tokio::test]
async fn a_hanging_machine_provider_does_not_delay_due_work() {
    use cobordum_app::agent_runtime_service::KIND_AGENT_INPUT;
    let tmp = tempfile::tempdir().unwrap();
    let (f, _) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let provider = MockServer::start().await;
    let (pool, _) = pool_fixture(&f, &provider, SandboxProviderKind::E2b).await;
    Mock::given(method("POST"))
        .and(path("/sandboxes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sandboxID":"slow"})))
        .mount(&provider)
        .await;
    f.call("create_machine", json!({})).await;
    provider.reset().await;
    let store = &f.app.deps.resources;
    let mut machine = store
        .list(KIND_MACHINE, None, None, Some(&pool.encode()), false)
        .await
        .unwrap()
        .pop()
        .unwrap();
    machine.state = Some("online".to_owned());
    machine.payload["status"] = json!("online");
    let mut sibling = machine.clone();
    sibling.id = PublicId::new(IdKind::Machine).encode();
    sibling.payload["id"] = json!(sibling.id);
    store.upsert(machine.clone()).await.unwrap();
    store.upsert(sibling).await.unwrap();
    // After a slow failure, the pool's other machine waits for the next cycle.
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500).set_delay(Duration::from_secs(9)))
        .expect(1)
        .mount(&provider)
        .await;
    let now = f.app.deps.clock.now();
    let id = PublicId::new(IdKind::AgentInput).encode();
    machine.kind = KIND_AGENT_INPUT.to_owned();
    machine.id.clone_from(&id);
    machine.name = None;
    machine.parent_id = Some(PublicId::new(IdKind::Agent).encode());
    machine.state = Some("scheduled".to_owned());
    machine.payload = json!({
        "id": id, "org_id": f.agent.org_id, "project_id": f.agent.project_id,
        "agent_id": machine.parent_id, "state": "scheduled", "content_blocks": [],
        "input_kind": "content", "delivery_mode": "queued", "initial_taint": "trusted",
        "scheduled_for": now + chrono::Duration::seconds(2), "backlog_order": 1,
        "created_at": now,
    });
    store.upsert(machine).await.unwrap();
    let served = async {
        loop {
            let input = store.get(KIND_AGENT_INPUT, &id).await.unwrap().unwrap();
            if input.state.as_deref() != Some("scheduled") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let cycle = f.app.platform.run_maintenance_cycle();
    tokio::pin!(cycle);
    tokio::select! {
        report = &mut cycle => panic!("the input waited for the provider: {report:?}"),
        () = served => {}
    }
    assert_eq!(cycle.await.unwrap()["fired_scheduled_inputs"], 0);
    provider.verify().await;
}

#[tokio::test]
async fn launch_requests_respect_shared_quota_resume_pending_once_and_do_not_replenish() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let tmp = tempfile::tempdir().unwrap();
    let (f, cfg) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let rest = Rest::new(&f, &cfg).await;
    let provider = MockServer::start().await;
    let (pool, _) = pool_fixture(&f, &provider, SandboxProviderKind::E2b).await;
    let calls = AtomicUsize::new(0);
    Mock::given(method("POST"))
        .and(path("/sandboxes"))
        .respond_with(move |_: &wiremock::Request| {
            let index = calls.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(201)
                .set_body_json(json!({"sandboxID":format!("initial-{index}")}))
        })
        .expect(2)
        .mount(&provider)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(204))
        .expect(2)
        .mount(&provider)
        .await;
    let secret = synthetic_secret(&f).await;
    let org = f.agent.org_id;
    let project = f.agent.project_id;
    f.app
        .secret_skill_memory
        .grant_secret_to_project(&f.ctx, org, secret, project)
        .await
        .unwrap();
    let config = |spec: &str| {
        format!(
            "instruction: fixture\nmodel: {{provider_config: local-ollama, name: mock}}\nmachine_sources: [{{machine_pool_name: sandbox, machine_cpu: 1, {spec}}}]"
        )
    };
    let launch = |name: &str, spec: &str| {
        rest.request("POST",&format!("/projects/{project}/agents"))
        .header("Idempotency-Key",name)
        .json(&json!({"config_source":{"source_format":"yaml","source":config(spec)},"name":name}))
    };
    let store = &f.app.deps.resources;
    let agents = || {
        store.list(
            cobordum_app::agent_runtime_service::KIND_AGENT,
            None,
            None,
            None,
            false,
        )
    };
    let count = agents().await.unwrap().len();
    response(
        launch("denied", "max_machines: 2, initial_num_machines: 2"),
        409,
    )
    .await;
    assert_eq!(agents().await.unwrap().len(), count);
    let settings = "env_overlay: {FOO: bar}, secret_env_overlay: {BUILD_KEY: synthetic}, machine_provider_options_overlay: {template_id: special}";
    let first = response(launch("first", settings), 201).await;
    let bindings = first["machine_bindings"].as_array().unwrap();
    assert_eq!(bindings.len(), 1);
    let first_id = bindings[0]["machine_id"].as_str().unwrap();
    assert_eq!(bindings[0]["binding_kind"], "pool");
    let replay = response(launch("first", settings), 200).await;
    assert_eq!(replay["agent"]["id"], first["agent"]["id"]);
    let second = response(launch("second", settings), 201).await;
    assert_eq!(second["machine_bindings"], json!([]));
    let maintain = || f.app.platform.run_maintenance_cycle();
    assert_eq!(
        maintain().await.unwrap()["jobs"]["provision_pool_machines"],
        0
    );
    response(
        rest.request("DELETE", &format!("/machines/{first_id}")),
        204,
    )
    .await;
    assert_eq!(
        maintain().await.unwrap()["jobs"]["provision_pool_machines"],
        1
    );
    let rows = store
        .list(KIND_MACHINE, None, None, Some(&pool.encode()), false)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].payload["owner_agent_id"], second["agent"]["id"]);
    response(
        rest.request("DELETE", &format!("/machines/{}", rows[0].id)),
        204,
    )
    .await;
    assert_eq!(
        maintain().await.unwrap()["jobs"]["provision_pool_machines"],
        0
    );
    assert!(
        store
            .list(KIND_MACHINE, None, None, Some(&pool.encode()), false)
            .await
            .unwrap()
            .is_empty()
    );
    let requests = provider.received_requests().await.unwrap();
    for req in requests.iter().filter(|r| r.method == "POST") {
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(body["templateID"], "special");
        assert_eq!(body["envVars"]["FOO"], "bar");
        assert!(body["envVars"].get("BUILD_KEY").is_none());
        assert!(!body.to_string().contains("synthetic-123"));
    }
}

#[tokio::test]
async fn launch_provider_failure_is_recorded_and_never_automatically_replayed() {
    let tmp = tempfile::tempdir().unwrap();
    let (f, _) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let provider = MockServer::start().await;
    let (pool, _) = pool_fixture(&f, &provider, SandboxProviderKind::E2b).await;
    Mock::given(method("POST"))
        .and(path("/sandboxes"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&provider)
        .await;
    let org = f.agent.org_id;
    let project = f.agent.project_id;
    let config=f.app.agent_runtime.create_agent_config(&f.ctx,org,project,
        "instruction: fixture\nmodel: {provider_config: local-ollama, name: mock}\nmachine_sources: [{machine_pool_name: sandbox, initial_num_machines: 1}]",
        ConfigSourceFormat::Yaml).await.unwrap();
    let (agent, _) = f
        .app
        .agent_runtime
        .launch_agent(
            &f.ctx, org, project, config.id, None, None, None, None, false,
        )
        .await
        .unwrap();
    let store = &f.app.deps.resources;
    let jobs = store
        .list(
            "initial_machines",
            None,
            None,
            Some(&agent.id.encode()),
            false,
        )
        .await
        .unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].state.as_deref(), Some("failed"));
    assert_eq!(jobs[0].payload["completed"], 0);
    let failed = f
        .app
        .agent_runtime
        .failed_machine_requests(&f.ctx, &agent)
        .await
        .unwrap();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["machine_pool_id"], json!(pool));
    assert_eq!(failed[0]["code"], "upstream_unavailable");
    assert!(failed[0]["message"].as_str().unwrap().contains("503"));
    for _ in 0..2 {
        assert_eq!(
            f.app.platform.run_maintenance_cycle().await.unwrap()["jobs"]["provision_pool_machines"],
            0
        );
    }
    assert!(
        store
            .list(KIND_MACHINE, None, None, Some(&pool.encode()), false)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A worker that stops during the provider call looks the same to maintenance
/// as one that is only very late. Neither may publish after the reclaim.
#[tokio::test]
async fn interrupted_allocation_is_reclaimed_by_name_and_a_late_response_publishes_nothing() {
    use axum::{Json, Router, http::StatusCode, routing::post};
    use std::sync::atomic::Ordering::SeqCst;
    use tokio::sync::Notify;
    for kind in [SandboxProviderKind::Docker, SandboxProviderKind::E2b] {
        let docker = kind == SandboxProviderKind::Docker;
        let tmp = tempfile::tempdir().unwrap();
        let (f, _) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
        let (started, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let deleted = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let (arrive, go, log) = (started.clone(), release.clone(), deleted.clone());
        let create = move || async move {
            arrive.notify_one();
            go.notified().await;
            Json(json!({"Id":"late-id","sandboxID":"late-id"}))
        };
        let endpoint = Router::new()
            .route("/containers/create", post(create.clone()))
            .route("/sandboxes", post(create).get(|| async { "ok" }))
            .fallback(move |request: axum::extract::Request| async move {
                if request.method() == axum::http::Method::DELETE {
                    log.lock().unwrap().push(request.uri().path().to_owned());
                }
                StatusCode::NO_CONTENT
            });
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", socket.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(socket, endpoint).await.unwrap() });
        let (org, project) = (f.agent.org_id, f.agent.project_id);
        let pool = f
            .app
            .platform
            .create_machine_pool(
                &f.ctx,
                org,
                "sandbox",
                kind,
                json!({"api_base_url":url}),
                None,
            )
            .await
            .unwrap();
        f.app
            .platform
            .create_grant(&f.ctx, org, project, KIND_POOL_GRANT, pool.id, json!({}))
            .await
            .unwrap();
        let config=f.app.agent_runtime.create_agent_config(&f.ctx,org,project,
            "instruction: fixture\nmodel: {provider_config: local-ollama, name: mock}\nmachine_sources: [{machine_pool_name: sandbox, initial_num_machines: 1}]",
            ConfigSourceFormat::Yaml).await.unwrap();
        let store = &f.app.deps.resources;
        let launch = f.app.agent_runtime.launch_agent(
            &f.ctx, org, project, config.id, None, None, None, None, false,
        );
        let maintain = async {
            started.notified().await;
            f.script.1.store(14, SeqCst);
            f.app.platform.run_maintenance_cycle().await.unwrap();
            let pool = pool.id.encode();
            let rows = || store.list(KIND_MACHINE, None, None, Some(&pool), false);
            let row = rows().await.unwrap().pop().unwrap();
            assert_eq!(row.state.as_deref(), Some("provisioning"));
            f.script.1.store(16, SeqCst);
            f.app.platform.run_maintenance_cycle().await.unwrap();
            let left = rows().await.unwrap();
            if docker {
                assert!(left.is_empty());
                let removed = format!("/containers/{}", row.name.clone().unwrap());
                assert_eq!(*deleted.lock().unwrap(), [removed]);
            } else {
                // The ID is unknown: keep the record and its quota.
                assert_eq!(left, std::slice::from_ref(&row));
                assert!(deleted.lock().unwrap().is_empty());
            }
            release.notify_one();
            row
        };
        let (launched, row) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(launch, maintain)
        })
        .await
        .unwrap();
        let (agent, _) = launched.unwrap();
        let jobs = store
            .list(
                "initial_machines",
                None,
                None,
                Some(&agent.id.encode()),
                false,
            )
            .await
            .unwrap();
        let expected = if docker { "failed" } else { "completed" };
        assert_eq!(jobs[0].state.as_deref(), Some(expected));
        for credential in [KIND_DAEMON_TOKEN, KIND_MACHINE_GRANT] {
            let issued = store
                .list(credential, None, None, Some(&row.id), false)
                .await
                .unwrap();
            assert_eq!(issued.is_empty(), docker, "{credential}");
        }
    }
}

#[tokio::test]
async fn cron_profile_launch_stages_initial_machine_with_input_and_rolls_back_without_profile() {
    use cobordum_app::agent_runtime_service::{KIND_AGENT, KIND_AGENT_INPUT, KIND_AGENT_PROFILE};
    use cobordum_app::platform_service::KIND_CRON_TRIGGER;
    use cobordum_domain::cron::CronTriggerTarget;
    let tmp = tempfile::tempdir().unwrap();
    let (f, _) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let provider = MockServer::start().await;
    let (pool, _) = pool_fixture(&f, &provider, SandboxProviderKind::E2b).await;
    Mock::given(method("POST"))
        .and(path("/sandboxes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sandboxID":"cron-machine"})))
        .expect(1)
        .mount(&provider)
        .await;
    let org = f.agent.org_id;
    let project = f.agent.project_id;
    let runtime = &f.app.agent_runtime;
    let config=runtime.create_agent_config(&f.ctx,org,project,
        "instruction: fixture\nmodel: {provider_config: local-ollama, name: mock}\nmachine_sources: [{machine_pool_name: sandbox, initial_num_machines: 1}]",
        ConfigSourceFormat::Yaml).await.unwrap();
    let profile = runtime
        .create_agent_profile(&f.ctx, org, project, "pooled", "", config.id)
        .await
        .unwrap();
    let trigger = f
        .app
        .platform
        .create_cron_trigger(
            &f.ctx,
            org,
            project,
            "test-schedule",
            "15 1 * * *",
            "UTC",
            "launch",
            CronTriggerTarget::Profile {
                agent_profile_id: profile.id,
                agent_name: None,
            },
        )
        .await
        .unwrap();
    let run = f
        .app
        .platform
        .run_cron(&f.ctx, org, project, trigger.id, Some("first"))
        .await
        .unwrap();
    let agent = run.agent_id.unwrap();
    let input = run.agent_input_id.unwrap();
    let store = &f.app.deps.resources;
    let item = |kind: &'static str| store.list(kind, None, None, None, false);
    let agent_row = store
        .get(KIND_AGENT, &agent.encode())
        .await
        .unwrap()
        .unwrap();
    let input_row = store
        .get(KIND_AGENT_INPUT, &input.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(agent_row.payload["current_config_id"], config.id.encode());
    assert_eq!(input_row.parent_id, Some(agent.encode()));
    let jobs = item("initial_machines").await.unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].state.as_deref(), Some("pending"));
    assert_eq!(jobs[0].payload["pool_id"], pool.encode());
    assert_eq!(jobs[0].parent_id, Some(agent.encode()));
    let replay = f
        .app
        .platform
        .run_cron(&f.ctx, org, project, trigger.id, Some("first"))
        .await
        .unwrap();
    assert_eq!(replay.agent_id, Some(agent));
    assert_eq!(item("initial_machines").await.unwrap(), jobs);
    let prior = item(KIND_CRON_TRIGGER).await.unwrap();
    let agents = item(KIND_AGENT).await.unwrap();
    let inputs = item(KIND_AGENT_INPUT).await.unwrap();
    let missing = store
        .get(KIND_AGENT_PROFILE, &profile.id.encode())
        .await
        .unwrap()
        .unwrap();
    assert!(
        store
            .soft_delete_if_unchanged(&missing, f.app.deps.clock.now())
            .await
            .unwrap()
    );
    assert!(
        f.app
            .platform
            .run_cron(&f.ctx, org, project, trigger.id, Some("second"))
            .await
            .is_err()
    );
    assert_eq!(item(KIND_CRON_TRIGGER).await.unwrap(), prior);
    assert_eq!(item(KIND_AGENT).await.unwrap(), agents);
    assert_eq!(item(KIND_AGENT_INPUT).await.unwrap(), inputs);
    assert_eq!(item("initial_machines").await.unwrap(), jobs);
    assert_eq!(
        f.app.platform.run_maintenance_cycle().await.unwrap()["jobs"]["provision_pool_machines"],
        1
    );
    assert_eq!(
        item("initial_machines").await.unwrap()[0].state.as_deref(),
        Some("completed")
    );
}
