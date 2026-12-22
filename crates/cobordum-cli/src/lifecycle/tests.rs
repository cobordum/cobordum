use super::*;
use crate::{
    Cli, LocalComposeOverrides, RuntimeRole, bootstrap_local_cli_workspace, compose_application,
    worker::WorkerTasks,
};
use clap::Parser;
use cobordum_app::agent_runtime_service::{KIND_AGENT_INPUT, KIND_EXEC_GRANT};
use cobordum_app::platform_service::KIND_DAEMON_RUNTIME;
use cobordum_domain::agent_config::ConfigSourceFormat;
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_http::daemon_ws::global_daemon_ws_hub;
use cobordum_ports::model_provider::{ModelApiFormat, ModelApiVariant};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

async fn compose(database: &str, role: RuntimeRole, arg: &str) -> Application {
    let cli = Cli::try_parse_from([
        "cobordum",
        "--database-url",
        database,
        "--sandbox-mode",
        "dual",
        arg,
    ])
    .unwrap();
    let app = compose_application(
        &cli,
        role,
        &LocalComposeOverrides {
            allow_insecure_dev_override: Some(true),
            pqc_signing_seed_override: Some([27; 32]),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(app.deps.config.queue_only_async);
    app
}

#[tokio::test]
async fn zone_b_leaves_child_input_for_a_later_zone_a_worker() {
    // All three applications have independent SQL pools and event buses.
    let directory = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}/work.db?mode=rwc", directory.path().display());
    let api = compose(&url, RuntimeRole::Api, "api").await;
    let exec = compose(&url, RuntimeRole::ExecSandbox, "exec-worker").await;
    let model = MockServer::start().await;
    let calls = AtomicUsize::new(0);
    Mock::given(method("POST")).and(path("/api/chat")).respond_with(move |req:&Request| {
        let message = match calls.fetch_add(1,Ordering::SeqCst) {
            0 => json!({"role":"assistant","content":"","tool_calls":[{
                "id":"spawn","function":{"name":"spawn_agent","arguments":{"agent":"child","task":"child prompt"}}
            }]}),
            1 => json!({"role":"assistant","content":"root complete"}),
            _ => {
                let body: serde_json::Value = req.body_json().unwrap();
                assert_eq!(body["messages"].as_array().unwrap().last().unwrap()["content"], "child prompt");
                json!({"role":"assistant","content":"child complete"})
            }
        };
        ResponseTemplate::new(200).set_body_json(json!({
            "model":"sample","message":message,"done":true,"done_reason":"stop",
            "prompt_eval_count":10,"eval_count":2
        }))
    }).expect(3).mount(&model).await;
    let (ctx, org, project) = bootstrap_local_cli_workspace(&api).await.unwrap();
    api.platform
        .create_model_provider_config(
            &ctx,
            org,
            "worker-test",
            ModelApiFormat::OllamaNative,
            ModelApiVariant::Default,
            &model.uri(),
            "none",
            None,
        )
        .await
        .unwrap();
    let cfg = api.agent_runtime.create_agent_config(
        &ctx, org, project,
        "instruction: Report\nmodel: {provider_config: worker-test, name: sample}\nmax_depth: 1\nmax_subagents: 1\nsubagents: {child: {type: self}}",
        ConfigSourceFormat::Yaml
    ).await.unwrap();

    let runtime = api.agent_runtime.clone();
    let launch = tokio::spawn(async move {
        runtime
            .launch_agent(
                &ctx,
                org,
                project,
                cfg.id,
                None,
                None,
                Some("root prompt".into()),
                None,
                true,
            )
            .await
    });
    let store = &api.deps.resources;
    timeout(Duration::from_secs(5), async {
        while store
            .list_by_state(KIND_EXEC_GRANT, "pending", 1)
            .await
            .unwrap()
            .is_empty()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let (_stop, rx) = watch::channel(false);
    let mut tasks = WorkerTasks::new(RuntimeRole::ExecSandbox, rx.clone()).unwrap();
    tasks.poll(&exec).await;
    tasks.shutdown().await.unwrap();
    let (_, summary) = timeout(Duration::from_secs(5), launch)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(summary.unwrap().final_response, "root complete");
    let received = store
        .list_by_state(KIND_AGENT_INPUT, "received", 2)
        .await
        .unwrap();
    assert_eq!(received.len(), 1);
    let child = PublicId::parse(IdKind::Agent, received[0].parent_id.as_deref().unwrap()).unwrap();
    assert_eq!(
        api.agent_runtime
            .get_agent_internal(child)
            .await
            .unwrap()
            .turn_counter,
        0
    );
    drop(exec);

    let llm = compose(&url, RuntimeRole::LlmSandbox, "llm-worker").await;
    let mut tasks = WorkerTasks::new(RuntimeRole::LlmSandbox, rx).unwrap();
    tasks.poll(&llm).await;
    tasks.shutdown().await.unwrap();
    assert!(
        store
            .list_by_state(KIND_AGENT_INPUT, "received", 1)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        api.agent_runtime
            .get_agent_internal(child)
            .await
            .unwrap()
            .turn_counter,
        1
    );
}

#[tokio::test]
async fn http_shutdown_closes_event_stream_and_finishes_upgraded_daemon_cleanup() {
    let app = compose("sqlite::memory:", RuntimeRole::DevAllInOne, "serve").await;
    let (ctx, org, project) = bootstrap_local_cli_workspace(&app).await.unwrap();
    let (_, pat) = app.auth_org.create_pat(&ctx, "stream").await.unwrap();
    let config = app
        .agent_runtime
        .create_agent_config(
            &ctx,
            org,
            project,
            "instruction: test\nmodel: {provider_config: local-ollama, name: sample}",
            ConfigSourceFormat::Yaml,
        )
        .await
        .unwrap();
    let (agent, _) = app
        .agent_runtime
        .launch_agent(&ctx, org, project, config.id, None, None, None, None, false)
        .await
        .unwrap();
    let (_, token_id, token) = app
        .platform
        .create_machine_and_daemon_token(&ctx, org, "lifecycle-daemon")
        .await
        .unwrap();
    let daemon = app
        .auth_org
        .authenticate_bearer(&token, "/api/v1/daemon/runtimes")
        .await
        .unwrap();
    let runtime = app
        .platform
        .register_daemon_runtime(&daemon, &token_id.encode(), json!({}))
        .await
        .unwrap();
    let local = "127.0.0.1:0".parse().unwrap();
    let listeners = HttpListeners::bind(local, local).await.unwrap();
    let url = format!("http://{}/api/v1", listeners.api.local_addr().unwrap());
    let (stop, mut rx) = watch::channel(false);
    let server =
        tokio::spawn(listeners.serve(app.clone(), async move { wait_for_shutdown(&mut rx).await }));
    let client = reqwest::Client::new();
    let mut stream = client
        .get(format!(
            "{url}/orgs/{org}/projects/{project}/agents/{}/events/stream",
            agent.id
        ))
        .bearer_auth(pat)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let response = client
        .get(format!("{url}/daemon/runtimes/{runtime}/socket"))
        .bearer_auth(token)
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 101);
    let _socket = response.upgrade().await.unwrap();
    timeout(Duration::from_secs(3), async {
        while !global_daemon_ws_hub().is_runtime_connected(runtime) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // Neither client disconnects first. Completion must imply that the
    // socket owner has unregistered and its session is terminal in SQL.
    stop.send(true).unwrap();
    timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!global_daemon_ws_hub().is_runtime_connected(runtime));
    let row = app
        .deps
        .resources
        .get(KIND_DAEMON_RUNTIME, &runtime.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.state.as_deref(), Some("ended"));
    assert!(stream.chunk().await.unwrap().is_none());
}

#[tokio::test]
async fn draining_worker_finishes_its_current_turn_and_leaves_the_follow_up_queued() {
    use cobordum_domain::events::ContentBlock;
    use cobordum_domain::execution::AgentInputDeliveryMode;
    let app = compose("sqlite::memory:", RuntimeRole::UnifiedWorker, "worker").await;
    let (ctx, org, project) = bootstrap_local_cli_workspace(&app).await.unwrap();
    let (stop, rx) = watch::channel(false);
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(move |_: &Request| {
            // The request is already in flight when the process receives SIGTERM.
            stop.send(true).unwrap();
            ResponseTemplate::new(200).set_body_json(json!({
                "model":"sample","message":{"role":"assistant","content":"first complete"},
                "done":true,"done_reason":"stop","prompt_eval_count":10,"eval_count":2
            }))
        })
        .expect(1)
        .mount(&server)
        .await;
    app.platform
        .create_model_provider_config(
            &ctx,
            org,
            "worker-test",
            ModelApiFormat::OllamaNative,
            ModelApiVariant::Default,
            &server.uri(),
            "none",
            None,
        )
        .await
        .unwrap();
    let cfg = app
        .agent_runtime
        .create_agent_config(
            &ctx,
            org,
            project,
            "instruction: Report\nmodel: {provider_config: worker-test, name: sample}",
            ConfigSourceFormat::Yaml,
        )
        .await
        .unwrap();
    let (agent, _) = app
        .agent_runtime
        .launch_agent(
            &ctx,
            org,
            project,
            cfg.id,
            None,
            None,
            Some("first".into()),
            None,
            false,
        )
        .await
        .unwrap();
    let (second, _) = app
        .agent_runtime
        .send_input(
            &ctx,
            org,
            project,
            agent.id,
            vec![ContentBlock::Text {
                text: "second".into(),
                metadata: None,
            }],
            AgentInputDeliveryMode::Queued,
            None,
            false,
        )
        .await
        .unwrap();
    timeout(
        Duration::from_secs(5),
        run_worker_loop(app.clone(), RuntimeRole::UnifiedWorker, rx),
    )
    .await
    .unwrap()
    .unwrap();
    let current = app
        .agent_runtime
        .get_agent_internal(agent.id)
        .await
        .unwrap();
    assert_eq!(current.turn_counter, 1);
    assert_eq!(
        current.activity_state,
        cobordum_domain::execution::AgentActivityState::Idle
    );
    let remaining = app
        .agent_runtime
        .next_runnable_input(agent.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(remaining.id, second.id);
}

#[test]
fn development_defaults_need_an_explicit_boolean_override() {
    use crate::parse_development_setting;
    use std::env::VarError;
    assert_eq!(
        parse_development_setting(Err(VarError::NotPresent)).unwrap(),
        None
    );
    for value in ["1", "true", " TrUe "] {
        assert_eq!(
            parse_development_setting(Ok(value.into())).unwrap(),
            Some(true)
        );
    }
    for value in ["0", "false", " FALSE "] {
        assert_eq!(
            parse_development_setting(Ok(value.into())).unwrap(),
            Some(false)
        );
    }
    for value in ["", "falsee", "off", "01", "2"] {
        assert!(parse_development_setting(Ok(value.into())).is_err());
    }
    assert!(parse_development_setting(Err(VarError::NotUnicode("invalid".into()))).is_err());
}

#[tokio::test]
async fn maintenance_retains_shutdown_while_finishing_a_cycle() {
    use cobordum_ports::storage::ClusterHealthPort;
    use std::sync::Arc;
    use tokio::sync::Notify;

    #[derive(Default)]
    struct PausedElection {
        started: Notify,
        release: Notify,
    }

    #[async_trait::async_trait]
    impl ClusterHealthPort for PausedElection {
        async fn ping(&self) -> DomainResult<()> {
            Ok(())
        }

        async fn try_advisory_leader_lock(&self, _: &str) -> DomainResult<bool> {
            self.started.notify_one();
            self.release.notified().await;
            Ok(false)
        }
    }

    let deps = compose("sqlite::memory:", RuntimeRole::Maintenance, "maintenance")
        .await
        .deps;
    let mut deps = Arc::try_unwrap(deps).unwrap();
    let election = Arc::new(PausedElection::default());
    deps.health = election.clone();
    let app = Application::new(Arc::new(deps));
    let (stop, mut rx) = watch::channel(false);
    let observed = Arc::new(Notify::new());
    let signal = observed.clone();
    let task = tokio::spawn(run_maintenance(
        app,
        Duration::from_secs(30),
        true,
        async move {
            wait_for_shutdown(&mut rx).await;
            signal.notify_one();
        },
    ));

    timeout(Duration::from_secs(3), async {
        election.started.notified().await;
        stop.send(true).unwrap();
        observed.notified().await;
        assert!(!task.is_finished());
        election.release.notify_one();
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn worker_and_maintenance_serve_their_own_metrics_until_they_stop() {
    for role in [RuntimeRole::UnifiedWorker, RuntimeRole::Maintenance] {
        let app = compose("sqlite::memory:", role, "worker").await;
        app.deps.metrics.record_contract_verdict("denied");
        let listener = bind_role_metrics("127.0.0.1:0".parse().ok()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, mut rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let work = app.clone();
            if role == RuntimeRole::Maintenance {
                let work = run_maintenance(work, Duration::from_secs(30), true, async move {
                    wait_for_shutdown(&mut rx).await
                });
                with_metrics(app, Some(listener), work).await
            } else {
                with_metrics(app, Some(listener), run_worker_loop(work, role, rx)).await
            }
        });
        let body = reqwest::get(format!("http://{addr}/metrics"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            body.contains("cobordum_contract_broker_verdicts_total{"),
            "{body}"
        );
        stop.send(true).unwrap();
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());
    }
}

#[tokio::test]
async fn role_metrics_are_off_by_default_and_a_taken_port_is_not_fatal() {
    let cli = Cli::try_parse_from(["cobordum", "worker"]).unwrap();
    if std::env::var_os("COBORDUM_METRICS_ADDR").is_none() {
        assert_eq!(cli.metrics_addr, None);
    }
    assert!(bind_role_metrics(None).await.is_none());
    let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
    assert!(bind_role_metrics(taken.local_addr().ok()).await.is_none());
}

#[tokio::test]
async fn http_shutdown_waits_for_an_approved_tool_whose_client_left() {
    use cobordum_domain::error::ErrorCode;
    use cobordum_ports::mcp::{McpCallResult, McpClientPort, RemoteMcpTool};
    use std::sync::Arc;
    use tokio::sync::Notify;

    #[derive(Default)]
    struct Gate {
        entered: Notify,
        release: Notify,
    }

    #[async_trait::async_trait]
    impl McpClientPort for Gate {
        async fn discover_tools(
            &self,
            _: &str,
            _: Option<&str>,
        ) -> DomainResult<Vec<RemoteMcpTool>> {
            Err(DomainError::new(ErrorCode::UpstreamUnavailable, "offline"))
        }
        async fn call_tool(
            &self,
            _: &str,
            _: Option<&str>,
            _: &str,
            _: serde_json::Value,
        ) -> DomainResult<McpCallResult> {
            self.entered.notify_one();
            self.release.notified().await;
            Ok(McpCallResult {
                is_error: false,
                content: vec![json!({"type":"text","text":"found"})],
            })
        }
    }

    let model = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "model":"sample","message":{"role":"assistant","content":"","tool_calls":[{
                "id":"call","function":{"name":"mcp__test__lookup","arguments":{}}
            }]},
            "done":true,"done_reason":"stop","prompt_eval_count":10,"eval_count":2
        })))
        .expect(1)
        .mount(&model)
        .await;
    let deps = compose("sqlite::memory:", RuntimeRole::Api, "api")
        .await
        .deps;
    let mut deps = Arc::try_unwrap(deps).unwrap();
    let gate = Arc::new(Gate::default());
    deps.mcp_client = gate.clone();
    deps.config.remote_exec_zone_b = false;
    let app = Application::new(Arc::new(deps));
    let (ctx, org, project) = bootstrap_local_cli_workspace(&app).await.unwrap();
    let (_, pat) = app.auth_org.create_pat(&ctx, "approver").await.unwrap();
    app.platform
        .create_model_provider_config(
            &ctx,
            org,
            "approval-test",
            ModelApiFormat::OllamaNative,
            ModelApiVariant::Default,
            &model.uri(),
            "none",
            None,
        )
        .await
        .unwrap();
    let config = app
        .agent_runtime
        .create_agent_config(
            &ctx,
            org,
            project,
            "instruction: test\nmodel: {provider_config: approval-test, name: sample}\nmcp: {test: {url: 'http://127.0.0.1:8080', tools: {lookup: {enabled: true, permission: {mode: always_ask}}}}}",
            ConfigSourceFormat::Yaml,
        )
        .await
        .unwrap();
    let (agent, summary) = app
        .agent_runtime
        .launch_agent(
            &ctx,
            org,
            project,
            config.id,
            None,
            None,
            Some("lookup".into()),
            None,
            true,
        )
        .await
        .unwrap();
    let form = summary.unwrap().paused_on_interaction.unwrap();
    let local = "127.0.0.1:0".parse().unwrap();
    let listeners = HttpListeners::bind(local, local).await.unwrap();
    let url = format!(
        "http://{}/api/v1/orgs/{org}/projects/{project}/agents/{}/interactions/{form}/resolve",
        listeners.api.local_addr().unwrap(),
        agent.id
    );
    let (stop, mut rx) = watch::channel(false);
    let mut server =
        tokio::spawn(listeners.serve(app.clone(), async move { wait_for_shutdown(&mut rx).await }));
    let request = reqwest::Client::new()
        .post(url)
        .bearer_auth(pat)
        .json(&json!({"answers":[{"option_indices":[0]}]}))
        .send();
    tokio::select! {
        response = request => panic!("approval returned early: {response:?}"),
        () = gate.entered.notified() => {}
        () = tokio::time::sleep(Duration::from_secs(5)) => panic!("tool was not started"),
    }
    stop.send(true).unwrap();
    assert!(
        timeout(Duration::from_millis(300), &mut server)
            .await
            .is_err()
    );
    gate.release.notify_one();
    timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let calls = app
        .deps
        .resources
        .list("tool_call", None, None, Some(&agent.id.encode()), false)
        .await
        .unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].payload["outcome"], "succeeded");
    assert_eq!(
        app.deps
            .resources
            .list_by_state(KIND_AGENT_INPUT, "received", 2)
            .await
            .unwrap()
            .len(),
        1
    );
}
