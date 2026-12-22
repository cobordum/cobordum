//! Real loopback HTTP + WebSocket + shell with an in-memory SQL store and
//! a scripted model. No host fallback, external models or providers.
#![allow(clippy::unwrap_used)]
use super::*;
mod machine_api;
use async_trait::async_trait;
use cobordum_adapters::clock::{SystemClock, SystemIdGenerator};
use cobordum_adapters::crypto_pqc::{
    Aes256GcmEnvelopeCrypto, Argon2idPasswordHasher, HybridPqcKem,
};
use cobordum_adapters::event_bus::InMemoryEventBus;
use cobordum_adapters::machine_providers::UnifiedMachinePoolProvider;
use cobordum_adapters::mcp_client::{InMemoryMcpRegistry, StreamableHttpMcpClient};
use cobordum_adapters::observability::{
    ConsoleEmailAdapter, HttpOutboundDeliveryAdapter, PrometheusMetrics,
};
use cobordum_adapters::rate_limit::InMemoryGcraRateLimiter;
use cobordum_adapters::storage_sql::UnifiedSqlStore;
use cobordum_adapters::web_access::HttpWebAccessAdapter;
use cobordum_app::Application;
use cobordum_app::agent_runtime_service::daemon_relay::KIND_DAEMON_DISPATCH;
use cobordum_app::agent_runtime_service::{
    AgentRecord, KIND_PROCESS, KIND_PROCESS_ACTION, KIND_TOOL_CALL, ToolCallRecord,
};
use cobordum_app::context::{AppConfig, AppDeps};
use cobordum_app::platform_service::{KIND_MACHINE, KIND_MACHINE_GRANT};
use cobordum_domain::agent_config::ConfigSourceFormat;
use cobordum_domain::error::DomainResult;
use cobordum_domain::events::{ContentBlock, ModelOutputStopReason, ModelUsage};
use cobordum_domain::execution::{AgentInputDeliveryMode, ToolCallOutcome};
use cobordum_domain::interaction::{InteractionAnswer, InteractionResolution};
use cobordum_domain::rbac::{AuthContext, PrincipalKind};
use cobordum_domain::sandbox_contract::SandboxIsolationMode;
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_http::daemon_ws::global_daemon_ws_hub;
use cobordum_ports::machine_provider::LocalExecPort;
use cobordum_ports::model_provider::*;
use serde_json::{Value, json};

/// The second field moves the application's clock forward, in minutes.
#[derive(Default)]
struct Script(
    Mutex<Option<ModelToolCallRequest>>,
    std::sync::atomic::AtomicI64,
);

impl cobordum_ports::clock::ClockPort for Script {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        let minutes = self.1.load(std::sync::atomic::Ordering::SeqCst);
        SystemClock.now() + chrono::Duration::minutes(minutes)
    }
}

#[async_trait]
impl ModelProviderPort for Script {
    async fn invoke(&self, _: ModelInvokeRequest) -> DomainResult<ModelInvokeResponse> {
        let call = self.0.lock().await.take();
        Ok(ModelInvokeResponse {
            text: if call.is_some() {
                String::new()
            } else {
                "done".into()
            },
            reasoning: None,
            served_model: "mock".into(),
            provider_metadata: None,
            deltas: vec![],
            stop_reason: if call.is_some() {
                ModelOutputStopReason::ToolUse
            } else {
                ModelOutputStopReason::EndTurn
            },
            tool_calls: call.into_iter().collect(),
            usage: ModelUsage::default(),
        })
    }

    async fn list_models(
        &self,
        _: ModelApiFormat,
        _: &str,
        _: Option<(&str, &str)>,
    ) -> DomainResult<Vec<DiscoveredModel>> {
        Ok(vec![])
    }
}

#[async_trait]
impl LocalExecPort for Script {
    async fn run_command(
        &self,
        _: PublicId,
        _: &str,
        _: &str,
        _: u64,
    ) -> DomainResult<(i32, String)> {
        panic!("remote command routed to the local worker");
    }
}

struct Fixture {
    app: Application,
    ctx: AuthContext,
    agent: AgentRecord,
    script: Arc<Script>,
    machine: PublicId,
}

impl Fixture {
    async fn call(&self, name: &str, arguments: Value) -> ToolCallRecord {
        let key = Uuid::now_v7().to_string();
        *self.script.0.lock().await = Some(ModelToolCallRequest {
            provider_call_id: key.clone(),
            name: name.into(),
            arguments,
        });
        let (_, summary) = self
            .app
            .agent_runtime
            .send_input(
                &self.ctx,
                self.agent.org_id,
                self.agent.project_id,
                self.agent.id,
                vec![ContentBlock::Text {
                    text: name.into(),
                    metadata: None,
                }],
                AgentInputDeliveryMode::Queued,
                None,
                true,
            )
            .await
            .unwrap();
        if let Some(gate) = summary.unwrap().paused_on_interaction {
            self.app
                .agent_runtime
                .resolve_interaction(
                    &self.ctx,
                    self.agent.org_id,
                    self.agent.project_id,
                    self.agent.id,
                    gate,
                    InteractionResolution {
                        answers: vec![InteractionAnswer {
                            option_indices: vec![0],
                            text: None,
                        }],
                    },
                )
                .await
                .unwrap();
            let continuation = self
                .app
                .agent_runtime
                .next_runnable_input(self.agent.id)
                .await
                .unwrap()
                .unwrap();
            self.app
                .agent_runtime
                .run_agent_turn(self.agent.id, continuation)
                .await
                .unwrap();
        }
        self.app
            .deps
            .resources
            .list(
                KIND_TOOL_CALL,
                None,
                None,
                Some(&self.agent.id.encode()),
                false,
            )
            .await
            .unwrap()
            .into_iter()
            .map(|r| serde_json::from_value::<ToolCallRecord>(r.payload).unwrap())
            .find(|tc| tc.provider_call_id == key)
            .unwrap()
    }

    async fn process(&self, state: &str) -> Value {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let rows = self
                    .app
                    .deps
                    .resources
                    .list(
                        KIND_PROCESS,
                        None,
                        None,
                        Some(&self.agent.id.encode()),
                        false,
                    )
                    .await
                    .unwrap();
                if let Some(row) = rows.iter().find(|r| r.state.as_deref() == Some(state)) {
                    return row.payload.clone();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap()
    }
}

async fn fixture(mode: SandboxIsolationMode, dir: &Path) -> (Fixture, DaemonSessionConfig) {
    fixture_with_database(mode, dir, "sqlite::memory:").await
}

async fn scripted_app(mode: SandboxIsolationMode, url: &str) -> (Application, Arc<Script>) {
    let store = Arc::new(UnifiedSqlStore::connect(url).await.unwrap());
    let ssrf = SsrfPolicy {
        allowlist: vec![],
        allow_loopback: true,
    };
    let script = Arc::new(Script::default());
    let outbound = Arc::new(HttpOutboundDeliveryAdapter::new(ssrf.clone()).unwrap());
    let app = Application::new(Arc::new(AppDeps {
        config: AppConfig {
            ssrf_policy: ssrf.clone(),
            docker_pools_enabled: true,
            allow_local_host_exec: true,
            queue_only_async: true,
            sandbox_mode: mode,
            ..Default::default()
        },
        clock: script.clone(),
        ids: Arc::new(SystemIdGenerator),
        resources: store.clone(),
        events: store.clone(),
        blobs: store.clone(),
        memory_files: store.clone(),
        audit_log: store.clone(),
        health: store,
        event_bus: Arc::new(InMemoryEventBus::new()),
        rate_limiter: Arc::new(InMemoryGcraRateLimiter::new()),
        pqc_signer: Arc::new(HybridPqcSigner::generate("daemon-test").unwrap()),
        pqc_kem: Arc::new(HybridPqcKem::generate().unwrap()),
        secret_crypto: Arc::new(Aes256GcmEnvelopeCrypto::dev_default().unwrap()),
        password_hasher: Arc::new(Argon2idPasswordHasher),
        identity_provider: None,
        model_provider: script.clone(),
        machine_provider: Arc::new(UnifiedMachinePoolProvider::new(ssrf.clone()).unwrap()),
        local_exec: script.clone(),
        mcp_client: Arc::new(StreamableHttpMcpClient::new(ssrf.clone()).unwrap()),
        mcp_registry: Arc::new(InMemoryMcpRegistry::with_defaults()),
        web_access: Arc::new(HttpWebAccessAdapter::new(ssrf, None).unwrap()),
        metrics: Arc::new(PrometheusMetrics::new().unwrap()),
        email: Arc::new(ConsoleEmailAdapter),
        webhook_delivery: outbound.clone(),
        otel_delivery: outbound,
    }));
    (app, script)
}

async fn fixture_with_database(
    mode: SandboxIsolationMode,
    dir: &Path,
    url: &str,
) -> (Fixture, DaemonSessionConfig) {
    let (app, script) = scripted_app(mode, url).await;
    let router = cobordum_http::build_router(app.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}/api/v1", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let user = app
        .auth_org
        .create_user_with_password(
            &format!("{}@example.org", Uuid::new_v4()),
            "Str0ng!Passw0rd#2026",
            "Daemon Test",
        )
        .await
        .unwrap()
        .user;
    let ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, user.id, true)
        .await
        .unwrap();
    let (org, project) = app.auth_org.create_org(&ctx, "test").await.unwrap();
    let ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, user.id, true)
        .await
        .unwrap();
    let (machine, _, token) = app
        .platform
        .create_machine_and_daemon_token(&ctx, org.id, "worker")
        .await
        .unwrap();
    app.platform
        .create_grant(
            &ctx,
            org.id,
            project.id,
            KIND_MACHINE_GRANT,
            machine.id,
            json!({}),
        )
        .await
        .unwrap();
    let config = app.agent_runtime.create_agent_config(&ctx, org.id, project.id,
        "instruction: fixture\nmodel: {provider_config: local-ollama, name: mock}\nmachine_sources: [{machine_name: worker}, {machine_pool_name: sandbox, max_machines: 2, machine_cpu: 1, initial_num_machines: 0}]",
        ConfigSourceFormat::Yaml).await.unwrap();
    let (agent, _) = app
        .agent_runtime
        .launch_agent(
            &ctx, org.id, project.id, config.id, None, None, None, None, true,
        )
        .await
        .unwrap();
    let session = DaemonSessionConfig {
        api_url,
        token,
        state_dir: dir.to_owned(),
        ipc_socket: dir.join("fixture.sock"),
        require_pqc_grants: mode == SandboxIsolationMode::DualSandbox,
        broker_pubkey_json: None,
        ws_connect_timeout: WS_CONNECT_TIMEOUT,
    };
    (
        Fixture {
            app,
            ctx,
            agent,
            script,
            machine: machine.id,
        },
        session,
    )
}

async fn exercise(mode: SandboxIsolationMode) {
    let tmp = tempfile::tempdir().unwrap();
    let (f, cfg) = fixture(mode, tmp.path()).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let supervisor = ProcessSupervisor::new();
    let verifier = Arc::new(Mutex::new(BrokerPqcVerifier::empty()));
    let slot = Arc::new(Mutex::new(None));
    let calls = Arc::new(Mutex::new(HashMap::new()));
    let (shutdown, mut shutdown_rx) = watch::channel(false);
    let daemon = run_single_ws_session(
        &cfg,
        &client,
        &verifier,
        &supervisor,
        &slot,
        &calls,
        &mut shutdown_rx,
    );
    let controller = async {
        while !global_daemon_ws_hub().is_machine_connected(f.machine) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut request = json!({"command": "read -r word && printf '%s' \"$word\"", "cwd": tmp.path(), "wait_ms": 100});
        if mode == SandboxIsolationMode::DualSandbox {
            request["machine_id"] = json!(f.machine);
            request["command"] = json!("printf 'signed'");
            request["wait_ms"] = json!(2000);
        }
        let started = f.call("run_command", request).await;
        assert_eq!(
            started.outcome,
            Some(ToolCallOutcome::Succeeded),
            "{started:?}"
        );
        if mode == SandboxIsolationMode::DualSandbox {
            assert_eq!(f.process("exited").await["output_buffer"], "signed");
        } else {
            let process = f.process("running").await;
            let id = &process["id"];
            let write = f
                .call(
                    "write_process",
                    json!({"process_id": id, "data": "héllo\n"}),
                )
                .await;
            assert_eq!(write.outcome, Some(ToolCallOutcome::Succeeded), "{write:?}");
            let exited = f.process("exited").await;
            assert_eq!(exited["output_buffer"], "héllo");
            assert_eq!(exited["exit_code"], 0);
            let actions = f
                .app
                .deps
                .resources
                .list(
                    KIND_PROCESS_ACTION,
                    None,
                    None,
                    Some(id.as_str().unwrap()),
                    false,
                )
                .await
                .unwrap();
            assert_eq!(actions.len(), 1);
            assert_eq!(actions[0].state.as_deref(), Some("succeeded"));
            let second = f.call("run_command", json!({"machine_id": f.machine, "command": "read -r second", "cwd": tmp.path(), "wait_ms": 100})).await;
            assert_eq!(
                second.outcome,
                Some(ToolCallOutcome::Succeeded),
                "{second:?}"
            );
            let running = f.process("running").await;
            let stop = f
                .call(
                    "stop_process",
                    json!({"process_id":running["id"], "mode":"terminate"}),
                )
                .await;
            assert_eq!(stop.outcome, Some(ToolCallOutcome::Succeeded), "{stop:?}");
            assert_eq!(f.process("killed").await["id"], running["id"]);
        }
        shutdown.send(true).unwrap();
    };
    let (result, _) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(daemon, controller)
    })
    .await
    .unwrap();
    assert!(result.unwrap());
    let row = f
        .app
        .deps
        .resources
        .get(KIND_MACHINE, &f.machine.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.state.as_deref(), Some("offline"));
}

#[tokio::test]
async fn agent_stdin_and_stop_round_trip_through_real_daemon() {
    exercise(SandboxIsolationMode::Direct).await;
}

#[tokio::test]
async fn dual_sandbox_forwards_existing_grant_to_strict_daemon() {
    exercise(SandboxIsolationMode::DualSandbox).await;
}

/// A worker without a socket of its own. It shares only the database with
/// the API process, so it also proves that a lost wakeup is recovered.
async fn worker_beside_api(dir: &Path) -> (Fixture, Fixture, DaemonSessionConfig) {
    let url = format!("sqlite://{}?mode=rwc", dir.join("shared.db").display());
    let (api, cfg) = fixture_with_database(SandboxIsolationMode::Direct, dir, &url).await;
    let (app, script) = scripted_app(SandboxIsolationMode::Direct, &url).await;
    let worker = Fixture {
        app,
        script,
        ctx: api.ctx.clone(),
        agent: api.agent.clone(),
        machine: api.machine,
    };
    (api, worker, cfg)
}

#[tokio::test]
async fn worker_process_reaches_a_daemon_connected_to_another_process() {
    let tmp = tempfile::tempdir().unwrap();
    let (_api, worker, cfg) = worker_beside_api(tmp.path()).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let supervisor = ProcessSupervisor::new();
    let verifier = Arc::new(Mutex::new(BrokerPqcVerifier::empty()));
    let slot = Arc::new(Mutex::new(None));
    let calls = Arc::new(Mutex::new(HashMap::new()));
    let (shutdown, mut shutdown_rx) = watch::channel(false);
    let daemon = run_single_ws_session(
        &cfg,
        &client,
        &verifier,
        &supervisor,
        &slot,
        &calls,
        &mut shutdown_rx,
    );
    let controller = async {
        while !global_daemon_ws_hub().is_machine_connected(worker.machine) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let run = json!({"command": "read -r word && printf '%s' \"$word\"", "cwd": tmp.path(), "wait_ms": 100});
        let started = worker.call("run_command", run.clone()).await;
        assert_eq!(
            started.outcome,
            Some(ToolCallOutcome::Succeeded),
            "{started:?}"
        );
        let id = worker.process("running").await["id"].clone();
        // Larger than a sealed token may be, like every signed grant.
        let word = "relayed".repeat(2_000);
        let write = worker
            .call(
                "write_process",
                json!({"process_id": id, "data": format!("{word}\n")}),
            )
            .await;
        assert_eq!(write.outcome, Some(ToolCallOutcome::Succeeded), "{write:?}");
        assert_eq!(worker.process("exited").await["output_buffer"], json!(word));
        worker.call("run_command", run).await;
        let id = worker.process("running").await["id"].clone();
        let stop = worker
            .call(
                "stop_process",
                json!({"process_id": id, "mode": "terminate"}),
            )
            .await;
        assert_eq!(stop.outcome, Some(ToolCallOutcome::Succeeded), "{stop:?}");
        assert_eq!(worker.process("killed").await["id"], id);
        shutdown.send(true).unwrap();
    };
    let (result, _) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(daemon, controller)
    })
    .await
    .unwrap();
    assert!(result.unwrap());
    let left = worker
        .app
        .deps
        .resources
        .list(KIND_DAEMON_DISPATCH, None, None, None, true)
        .await
        .unwrap();
    assert!(left.is_empty(), "{left:?}");
}

#[tokio::test]
async fn unclaimed_relay_is_withdrawn_sealed_and_never_reaches_a_replacement() {
    let tmp = tempfile::tempdir().unwrap();
    let (api, worker, cfg) = worker_beside_api(tmp.path()).await;
    let runtime = register(&cfg).await;
    let resources = &api.app.deps.resources;
    // Connected according to the database, but its socket owner is stuck.
    connect(&api, runtime).await;
    let observe = async {
        loop {
            let rows = resources
                .list(KIND_DAEMON_DISPATCH, None, None, None, false)
                .await
                .unwrap();
            if let Some(row) = rows.into_iter().next() {
                return row;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let request = json!({"command": "printf private-marker", "cwd": tmp.path(), "wait_ms": 0});
    let (attempt, stored) = tokio::join!(worker.call("run_command", request), observe);
    assert_eq!(attempt.outcome, Some(ToolCallOutcome::Failed));
    assert_eq!(stored.parent_id, Some(runtime.encode()));
    assert!(!stored.payload.to_string().contains("private-marker"));
    let claim = |id| api.app.agent_runtime.claim_daemon_message(api.machine, id);
    assert!(claim(runtime).await.unwrap().is_none());

    // Late delivery and delivery to another session are both refused.
    resources.upsert(stored.clone()).await.unwrap();
    assert!(
        claim(PublicId::new(IdKind::DaemonRuntime))
            .await
            .unwrap()
            .is_none()
    );
    resources
        .hard_delete(KIND_DAEMON_DISPATCH, &stored.id)
        .await
        .unwrap();
    let mut late = stored.clone();
    late.created_at -= chrono::Duration::minutes(1);
    resources.upsert(late).await.unwrap();
    assert!(claim(runtime).await.unwrap().is_none());
    api.app.platform.run_maintenance_cycle().await.unwrap();
    assert!(
        resources
            .list(KIND_DAEMON_DISPATCH, None, None, None, true)
            .await
            .unwrap()
            .is_empty()
    );
}

/// The stop of a cancellation can reach the daemon before the command it stops.
#[tokio::test]
async fn a_command_offered_after_its_cancellation_is_stopped() {
    let tmp = tempfile::tempdir().unwrap();
    let (api, worker, cfg) = worker_beside_api(tmp.path()).await;
    let runtime = register(&cfg).await;
    let resources = &api.app.deps.resources;
    connect(&api, runtime).await;
    *worker.script.0.lock().await = Some(ModelToolCallRequest {
        provider_call_id: "late".into(),
        name: "run_command".into(),
        arguments: json!({"command": "true", "cwd": tmp.path(), "wait_ms": 0}),
    });
    let text = "run".to_owned();
    let turn = worker.app.agent_runtime.send_input(
        &worker.ctx,
        worker.agent.org_id,
        worker.agent.project_id,
        worker.agent.id,
        vec![ContentBlock::Text {
            text,
            metadata: None,
        }],
        AgentInputDeliveryMode::Queued,
        None,
        true,
    );
    let claim = async || {
        loop {
            let message = api
                .app
                .agent_runtime
                .claim_daemon_message(api.machine, runtime)
                .await
                .unwrap();
            if let Some(message) = message {
                return message;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let daemon = async {
        let calls = async || {
            resources
                .list(KIND_TOOL_CALL, None, None, None, false)
                .await
                .unwrap()
        };
        while resources
            .list(KIND_DAEMON_DISPATCH, None, None, None, false)
            .await
            .unwrap()
            .is_empty()
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let mut call = calls().await.remove(0);
        call.state = Some("canceled".into());
        resources.upsert(call).await.unwrap();
        let DaemonWsMessage::ProcessOffer { process_id, .. } = claim().await else {
            panic!("expected the offer");
        };
        let stop = claim().await;
        assert!(
            matches!(stop, DaemonWsMessage::ProcessTerminate { process_id: id } if id == process_id)
        );
    };
    let both = async { tokio::join!(turn, daemon) };
    let _ = tokio::time::timeout(Duration::from_secs(30), both)
        .await
        .unwrap();
}

async fn connect(f: &Fixture, runtime: PublicId) {
    let resources = &f.app.deps.resources;
    let row = resources
        .get("daemon_runtime", &runtime.encode())
        .await
        .unwrap()
        .unwrap();
    let mut connected = row.clone();
    connected.payload["socket_connected"] = json!(true);
    assert!(
        resources
            .compare_and_write(vec![(Some(row), connected)])
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn offline_malformed_and_ungranted_targets_never_run_locally() {
    let tmp = tempfile::tempdir().unwrap();
    let (f, _) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    for target in [
        json!(false),
        json!(""),
        json!(f.machine),
        json!(PublicId::new(IdKind::Machine)),
    ] {
        let call = f
            .call(
                "run_command",
                json!({"command":"printf 'never'", "machine_id":target}),
            )
            .await;
        assert_eq!(call.outcome, Some(ToolCallOutcome::Failed));
    }
    assert!(
        f.app
            .deps
            .resources
            .list(KIND_PROCESS, None, None, None, false)
            .await
            .unwrap()
            .is_empty()
    );
}

async fn register(cfg: &DaemonSessionConfig) -> PublicId {
    let v: Value = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("{}/daemon/runtimes", cfg.api_url))
        .bearer_auth(&cfg.token)
        .json(&json!({"daemon_instance_id":Uuid::now_v7()}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    PublicId::parse(IdKind::DaemonRuntime, v["runtime"]["id"].as_str().unwrap()).unwrap()
}

async fn seed_process(f: &Fixture, runtime: PublicId) -> PublicId {
    use cobordum_ports::storage::StoredResource;
    let id = PublicId::new(IdKind::Process);
    let now = f.app.deps.clock.now();
    f.app.deps.resources.upsert(StoredResource {
        id:id.encode(), kind:KIND_PROCESS.into(), name:None, state:Some("running".into()),
        org_id:Some(f.agent.org_id.encode()), project_id:Some(f.agent.project_id.encode()),
        parent_id:Some(f.agent.id.encode()), created_at:now, updated_at:now, deleted_at:None,
        payload:json!({"id":id,"machine_id":f.machine,"runtime_id":runtime,"agent_id":f.agent.id,
            "org_id":f.agent.org_id,"project_id":f.agent.project_id,"state":"running","command":"fixture",
            "output_buffer":"","created_at":now,"updated_at":now}),
    }).await.unwrap();
    id
}

#[tokio::test]
async fn failed_dispatch_has_no_terminal_evidence_and_stale_runtime_cannot_sleep_replacement() {
    let tmp = tempfile::tempdir().unwrap();
    let (f, cfg) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let old = register(&cfg).await;
    let process = seed_process(&f, old).await;
    let attempted = f
        .call(
            "stop_process",
            json!({"process_id":process,"mode":"terminate"}),
        )
        .await;
    assert_eq!(attempted.outcome, Some(ToolCallOutcome::Failed));
    assert_eq!(f.process("running").await["id"], process.encode());
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let operation = |name: &str| {
        client
            .post(format!("{}/daemon/runtimes/{old}/{name}", cfg.api_url))
            .bearer_auth(&cfg.token)
            .send()
    };
    let response = operation("sleep").await.unwrap();
    assert_eq!(response.status(), 409);
    let reply: Value = response.json().await.unwrap();
    assert_eq!(reply["code"], "pending_work");
    let current = register(&cfg).await;
    assert_eq!(f.process("unknown").await["id"], process.encode());
    assert!(!operation("sleep").await.unwrap().status().is_success());
    assert!(operation("end").await.unwrap().status().is_success());
    f.app
        .platform
        .require_active_daemon_runtime(f.machine, current)
        .await
        .unwrap();
    f.app
        .platform
        .delete_machine(&f.ctx, f.agent.org_id, f.machine)
        .await
        .unwrap();
    assert!(
        f.app
            .platform
            .require_active_daemon_runtime(f.machine, current)
            .await
            .is_err()
    );
    assert!(
        f.app
            .deps
            .resources
            .get(KIND_MACHINE, &f.machine.encode())
            .await
            .unwrap()
            .is_none()
    );
    for kind in [
        KIND_MACHINE_GRANT,
        cobordum_app::auth_org_service::KIND_DAEMON_TOKEN,
    ] {
        assert!(
            f.app
                .deps
                .resources
                .list(kind, None, None, Some(&f.machine.encode()), false)
                .await
                .unwrap()
                .is_empty()
        );
    }
    assert!(!operation("end").await.unwrap().status().is_success());
}

#[tokio::test]
async fn single_socket_claim_deduplicates_output_and_rejects_late_reports() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let tmp = tempfile::tempdir().unwrap();
    let (f, cfg) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let rt = register(&cfg).await;
    let id = seed_process(&f, rt).await;
    let request = || {
        let url = format!(
            "{}/daemon/runtimes/{rt}/socket",
            cfg.api_url.replace("http://", "ws://")
        );
        let mut req = url.into_client_request().unwrap();
        req.headers_mut().insert(
            "authorization",
            format!("Bearer {}", cfg.token).parse().unwrap(),
        );
        req
    };
    let (mut socket, _) = tokio_tungstenite::connect_async(request()).await.unwrap();
    let report = Uuid::now_v7();
    // Age every receipt beyond its retention and return how many remain.
    let expire_receipts = async || {
        let store = &f.app.deps.resources;
        let kind = "daemon_process_report";
        for mut row in store.list(kind, None, None, None, false).await.unwrap() {
            row.created_at -= chrono::Duration::days(15);
            row.updated_at = row.created_at;
            // An update keeps the stored creation time.
            store.hard_delete(kind, &row.id).await.unwrap();
            store.upsert(row).await.unwrap();
        }
        f.app.platform.run_maintenance_cycle().await.unwrap();
        let rows = store.list(kind, None, None, None, false).await.unwrap();
        rows.len()
    };
    for (report_id, event, expected) in [
        (
            report,
            json!({"process_id":id,"state":"running","output":"é"}),
            "committed",
        ),
        (
            report,
            json!({"process_id":id,"state":"running","output":"é"}),
            "rejected",
        ),
        (
            Uuid::now_v7(),
            json!({"process_id":id,"state":"exited"}),
            "rejected",
        ),
        (
            Uuid::now_v7(),
            json!({"process_id":id,"state":"exited","exit_code":0}),
            "committed",
        ),
        (
            Uuid::now_v7(),
            json!({"process_id":id,"state":"running","output":"late"}),
            "rejected",
        ),
        (
            report,
            json!({"process_id":id,"state":"running","output":"é"}),
            "rejected",
        ),
    ] {
        let sent = DaemonWsMessage::Report { report_id, event };
        socket
            .send(Message::Text(serde_json::to_string(&sent).unwrap().into()))
            .await
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(3), socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let ack: DaemonWsMessage = serde_json::from_str(reply.to_text().unwrap()).unwrap();
        assert!(
            matches!(ack,DaemonWsMessage::ReportAck {ack_status,report_id:k,..} if k==report_id && ack_status==expected)
        );
        // The receipt of a live process still protects its output. Once the
        // process is final, the last rows replay without any receipt.
        if expected == "committed" {
            let live = report_id == report;
            assert_eq!(expire_receipts().await, usize::from(live));
        }
    }
    let record = f.process("exited").await;
    assert_eq!(record["output_buffer"], "é");
    assert_eq!(record["exit_code"], 0);
    assert!(
        matches!(tokio_tungstenite::connect_async(request()).await,Err(tokio_tungstenite::tungstenite::Error::Http(r)) if r.status()==409)
    );
    assert!(global_daemon_ws_hub().is_runtime_connected(rt));
    socket.close(None).await.unwrap();
}

use cobordum_app::platform_service::KIND_POOL_GRANT;
use cobordum_domain::machine::SandboxProviderKind;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn pool_fixture(
    f: &Fixture,
    provider: &MockServer,
    kind: SandboxProviderKind,
) -> (PublicId, String) {
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(provider)
        .await;
    let pool = f
        .app
        .platform
        .create_machine_pool(
            &f.ctx,
            f.agent.org_id,
            "sandbox",
            kind,
            json!({"api_base_url":provider.uri()}),
            None,
        )
        .await
        .unwrap();
    let grant = f
        .app
        .platform
        .create_grant(
            &f.ctx,
            f.agent.org_id,
            f.agent.project_id,
            KIND_POOL_GRANT,
            pool.id,
            json!({"max_machines":1,"max_cpu":2,"max_memory_mb":2048}),
        )
        .await
        .unwrap();
    (pool.id, grant.id)
}

#[tokio::test]
async fn pool_quota_and_cleanup_apply_to_confirmed_resources_only() {
    let tmp = tempfile::tempdir().unwrap();
    let (f, cfg) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let provider = MockServer::start().await;
    let (pool, grant) = pool_fixture(&f, &provider, SandboxProviderKind::E2b).await;
    Mock::given(method("POST"))
        .and(path("/sandboxes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sandboxID":"sandbox-001"})))
        .expect(1)
        .mount(&provider)
        .await;
    for args in [
        json!({"cpu":0}),
        json!({"cpu":4294967297_u64}),
        json!({"cpu":3}),
        json!({"memory_mb":4096}),
        json!({"machine_pool_id":false}),
    ] {
        assert_eq!(
            f.call("create_machine", args).await.outcome,
            Some(ToolCallOutcome::Failed)
        );
    }
    let created = f
        .call("create_machine", json!({"machine_pool_id":pool}))
        .await;
    assert_eq!(
        created.outcome,
        Some(ToolCallOutcome::Succeeded),
        "{created:?}"
    );
    let rows = f
        .app
        .deps
        .resources
        .list(KIND_MACHINE, None, None, Some(&pool.encode()), false)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let machine = &rows[0];
    assert_eq!(machine.state.as_deref(), Some("offline"));
    assert_eq!(machine.payload["owner_agent_id"], f.agent.id.encode());
    assert_eq!(machine.payload["provider_resource_id"], "sandbox-001");
    let requests = provider.received_requests().await.unwrap();
    let body: Value = serde_json::from_slice(&requests[1].body).unwrap();
    assert_eq!(body["metadata"]["cpu"], "1");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    for token in [
        cfg.token.as_str(),
        body["envVars"]["COBORDUM_MACHINE_TOKEN"].as_str().unwrap(),
        cfg.token.as_str(),
    ] {
        let boot: Value = client
            .post(format!("{}/daemon/bootstrap", cfg.api_url))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let id = PublicId::parse(
            IdKind::Installation,
            boot["installation_id"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(body["metadata"]["installation_id"], id.uuid().to_string());
    }
    assert_eq!(
        f.call("create_machine", json!({})).await.outcome,
        Some(ToolCallOutcome::Failed)
    );
    assert!(
        f.app
            .platform
            .delete_machine_pool(&f.ctx, f.agent.org_id, pool)
            .await
            .is_err()
    );
    let credential = cobordum_app::auth_org_service::KIND_DAEMON_TOKEN;
    for kind in [credential, KIND_MACHINE_GRANT] {
        let issued = f
            .app
            .deps
            .resources
            .list(kind, None, None, Some(&machine.id), false)
            .await
            .unwrap();
        assert_eq!(issued.len(), 1);
        assert!(
            PublicId::parse(
                if kind == credential {
                    IdKind::MachineDaemonToken
                } else {
                    IdKind::ProjectMachineGrant
                },
                &issued[0].id
            )
            .is_ok()
        );
    }
    Mock::given(method("DELETE"))
        .and(path("/sandboxes/sandbox-001"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&provider)
        .await;
    let delete = f
        .call("delete_machine", json!({"machine_id":machine.id}))
        .await;
    assert_eq!(delete.outcome, Some(ToolCallOutcome::Failed));
    let pending = f
        .app
        .deps
        .resources
        .get(KIND_MACHINE, &machine.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.state.as_deref(), Some("deleting"));
    for kind in [credential, KIND_MACHINE_GRANT] {
        assert!(
            f.app
                .deps
                .resources
                .list(kind, None, None, Some(&machine.id), false)
                .await
                .unwrap()
                .is_empty()
        );
    }
    assert!(
        f.app
            .platform
            .delete_machine_pool(&f.ctx, f.agent.org_id, pool)
            .await
            .is_err()
    );
    provider.verify().await;
    provider.reset().await;
    Mock::given(method("DELETE"))
        .and(path("/sandboxes/sandbox-001"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&provider)
        .await;
    f.app.platform.run_maintenance_cycle().await.unwrap();
    assert!(
        f.app
            .deps
            .resources
            .get(KIND_MACHINE, &machine.id)
            .await
            .unwrap()
            .is_none()
    );
    f.app
        .platform
        .delete_machine_pool(&f.ctx, f.agent.org_id, pool)
        .await
        .unwrap();
    assert!(
        f.app
            .deps
            .resources
            .get(KIND_POOL_GRANT, &grant)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn maintenance_leaves_a_deletion_in_progress_to_its_caller() {
    let tmp = tempfile::tempdir().unwrap();
    let (f, _) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let provider = MockServer::start().await;
    let (pool, _) = pool_fixture(&f, &provider, SandboxProviderKind::E2b).await;
    Mock::given(method("POST"))
        .and(path("/sandboxes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sandboxID":"slow-1"})))
        .mount(&provider)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(204).set_delay(Duration::from_millis(500)))
        .expect(1)
        .mount(&provider)
        .await;
    f.call("create_machine", json!({"machine_pool_id":pool}))
        .await;
    let rows = f
        .app
        .deps
        .resources
        .list(KIND_MACHINE, None, None, Some(&pool.encode()), false)
        .await
        .unwrap();
    let machine = PublicId::parse(IdKind::Machine, &rows[0].id).unwrap();
    let maintain = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        f.app.platform.run_maintenance_cycle().await.unwrap();
    };
    let (deleted, ()) = tokio::join!(
        f.app
            .platform
            .delete_machine(&f.ctx, f.agent.org_id, machine),
        maintain
    );
    deleted.unwrap();
    provider.verify().await;
}

#[tokio::test]
async fn failed_provider_rollback_preserves_id_without_issuing_credentials() {
    let tmp = tempfile::tempdir().unwrap();
    let (f, _) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let provider = MockServer::start().await;
    let (pool, _) = pool_fixture(&f, &provider, SandboxProviderKind::Docker).await;
    Mock::given(method("POST"))
        .and(path("/containers/create"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"Id":"fixture-112"})))
        .expect(1)
        .mount(&provider)
        .await;
    Mock::given(method("POST"))
        .and(path("/containers/fixture-112/start"))
        .respond_with(ResponseTemplate::new(500))
        .expect(1)
        .mount(&provider)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/containers/fixture-112"))
        .respond_with(ResponseTemplate::new(500))
        .expect(1)
        .mount(&provider)
        .await;
    let create = f.call("create_machine", json!({})).await;
    assert_eq!(create.outcome, Some(ToolCallOutcome::Failed));
    let rows = f
        .app
        .deps
        .resources
        .list(KIND_MACHINE, None, None, Some(&pool.encode()), false)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state.as_deref(), Some("deleting"));
    assert_eq!(rows[0].payload["provider_resource_id"], "fixture-112");
    assert!(
        f.app
            .deps
            .resources
            .list(
                cobordum_app::auth_org_service::KIND_DAEMON_TOKEN,
                None,
                None,
                Some(&rows[0].id),
                false
            )
            .await
            .unwrap()
            .is_empty()
    );
    provider.verify().await;
    provider.reset().await;
    Mock::given(method("DELETE"))
        .and(path("/containers/fixture-112"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&provider)
        .await;
    f.app.platform.run_maintenance_cycle().await.unwrap();
    assert!(
        f.app
            .deps
            .resources
            .get(KIND_MACHINE, &rows[0].id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn unconfirmed_docker_create_keeps_its_quota_until_it_is_removed_by_name() {
    let tmp = tempfile::tempdir().unwrap();
    let (f, _) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let provider = MockServer::start().await;
    let (pool, _) = pool_fixture(&f, &provider, SandboxProviderKind::Docker).await;
    Mock::given(method("POST"))
        .and(path("/containers/create"))
        .respond_with(ResponseTemplate::new(201).set_body_string("cut off"))
        .expect(1)
        .mount(&provider)
        .await;
    let create = f.call("create_machine", json!({})).await;
    assert_eq!(create.outcome, Some(ToolCallOutcome::Failed));
    let machines = || async {
        f.app
            .deps
            .resources
            .list(KIND_MACHINE, None, None, Some(&pool.encode()), false)
            .await
            .unwrap()
    };
    let rows = machines().await;
    assert_eq!(rows.len(), 1);
    let name = rows[0].name.clone().unwrap();
    assert_eq!(rows[0].state.as_deref(), Some("deleting"));
    assert_eq!(rows[0].payload["provider_resource_id"], name);
    assert_eq!(
        rows[0].payload["lifecycle"]["reason"],
        "provision_unconfirmed"
    );
    // The reservation still counts, and an early 404 would prove nothing.
    let create = f.call("create_machine", json!({})).await;
    assert_eq!(create.outcome, Some(ToolCallOutcome::Failed));
    f.app.platform.run_maintenance_cycle().await.unwrap();
    assert_eq!(machines().await.len(), 1);
    provider.verify().await;
    provider.reset().await;
    Mock::given(method("DELETE"))
        .and(path(format!("/containers/{name}")))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&provider)
        .await;
    f.script.1.store(6, std::sync::atomic::Ordering::SeqCst);
    f.app.platform.run_maintenance_cycle().await.unwrap();
    assert!(machines().await.is_empty());
}

#[tokio::test]
async fn lease_expiry_closes_socket_ownership_and_marks_live_work_unknown() {
    use cobordum_app::platform_service::KIND_DAEMON_RUNTIME;
    let tmp = tempfile::tempdir().unwrap();
    let (f, cfg) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let runtime = register(&cfg).await;
    let process = seed_process(&f, runtime).await;
    let store = &f.app.deps.resources;
    let mut lease = store
        .get(KIND_DAEMON_RUNTIME, &f.machine.encode())
        .await
        .unwrap()
        .unwrap();
    lease.updated_at -= chrono::Duration::minutes(3);
    store.upsert(lease).await.unwrap();
    f.app.platform.run_maintenance_cycle().await.unwrap();
    for (kind, key) in [
        (KIND_MACHINE, f.machine),
        (KIND_DAEMON_RUNTIME, f.machine),
        (KIND_DAEMON_RUNTIME, runtime),
    ] {
        let rec = store.get(kind, &key.encode()).await.unwrap().unwrap();
        assert_eq!(rec.state.as_deref(), Some("offline"));
    }
    let lost = f.process("unknown").await;
    assert_eq!(lost["id"], process.encode());
    assert_eq!(lost["runtime_id"], runtime.encode());
    assert!(lost["exit_code"].is_null());
    let stop = f
        .call(
            "stop_process",
            json!({"process_id":process,"mode":"terminate"}),
        )
        .await;
    assert_eq!(stop.outcome, Some(ToolCallOutcome::Failed));
}

#[tokio::test]
async fn grant_withdrawal_during_provision_cannot_publish_credentials_or_an_online_machine() {
    use axum::{Json, Router, routing::get};
    use tokio::sync::Notify;
    let tmp = tempfile::tempdir().unwrap();
    let (f, _) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let (arrive, go) = (started.clone(), release.clone());
    let endpoint = Router::new().route(
        "/sandboxes",
        get(|| async { "ok" }).post(move || async move {
            arrive.notify_one();
            go.notified().await;
            Json(json!({"sandboxID":"in-flight-id"}))
        }),
    );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(socket, endpoint).await.unwrap();
    });
    let pool = f
        .app
        .platform
        .create_machine_pool(
            &f.ctx,
            f.agent.org_id,
            "sandbox",
            SandboxProviderKind::E2b,
            json!({"api_base_url":url}),
            None,
        )
        .await
        .unwrap();
    let grant = f
        .app
        .platform
        .create_grant(
            &f.ctx,
            f.agent.org_id,
            f.agent.project_id,
            KIND_POOL_GRANT,
            pool.id,
            json!({}),
        )
        .await
        .unwrap();
    let provision = f.call("create_machine", json!({}));
    let revoke = async {
        started.notified().await;
        let pending = f
            .app
            .deps
            .resources
            .list(KIND_MACHINE, None, None, Some(&pool.id.encode()), false)
            .await
            .unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].state.as_deref(), Some("provisioning"));
        assert!(
            f.app
                .platform
                .delete_machine_pool(&f.ctx, f.agent.org_id, pool.id)
                .await
                .is_err()
        );
        f.app
            .platform
            .revoke_machine_grant(
                &f.ctx,
                f.agent.org_id,
                f.agent.project_id,
                KIND_POOL_GRANT,
                &grant.id,
            )
            .await
            .unwrap();
        release.notify_one();
    };
    let (attempt, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(provision, revoke)
    })
    .await
    .unwrap();
    assert_eq!(attempt.outcome, Some(ToolCallOutcome::Failed));
    let pending = f
        .app
        .deps
        .resources
        .list(KIND_MACHINE, None, None, Some(&pool.id.encode()), false)
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].state.as_deref(), Some("deleting"));
    assert_eq!(pending[0].payload["provider_resource_id"], "in-flight-id");
    for kind in [
        KIND_MACHINE_GRANT,
        cobordum_app::auth_org_service::KIND_DAEMON_TOKEN,
    ] {
        assert!(
            f.app
                .deps
                .resources
                .list(kind, None, None, Some(&pending[0].id), false)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn revoking_the_registering_token_fences_its_socket_and_inflight_registration() {
    use cobordum_app::auth_org_service::KIND_DAEMON_TOKEN;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let tmp = tempfile::tempdir().unwrap();
    let (f, mut cfg) = fixture(SandboxIsolationMode::Direct, tmp.path()).await;
    let old = f
        .app
        .deps
        .resources
        .list(
            KIND_DAEMON_TOKEN,
            None,
            None,
            Some(&f.machine.encode()),
            false,
        )
        .await
        .unwrap()
        .pop()
        .unwrap();
    let (id, token) = f
        .app
        .platform
        .mint_daemon_token(&f.ctx, f.agent.org_id, f.machine, "rotated")
        .await
        .unwrap();
    let stale = f
        .app
        .auth_org
        .authenticate_bearer(&token, "/api/v1/daemon/runtimes")
        .await
        .unwrap();
    let (_, pat) = f
        .app
        .auth_org
        .create_pat(&f.ctx, "revoke-test")
        .await
        .unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let instance = Uuid::now_v7();
    let body: Value = client
        .post(format!("{}/daemon/runtimes", cfg.api_url))
        .bearer_auth("provider-injected")
        .header("x-cobordum-machine-token", &token)
        .json(&json!({"daemon_instance_id":instance}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let runtime = PublicId::parse(
        IdKind::DaemonRuntime,
        body["runtime"]["id"].as_str().unwrap(),
    )
    .unwrap();
    let url = format!(
        "{}/daemon/runtimes/{runtime}/socket",
        cfg.api_url.replace("http://", "ws://")
    );
    let req = |value: &str| {
        let mut request = url.clone().into_client_request().unwrap();
        request
            .headers_mut()
            .insert("authorization", format!("Bearer {value}").parse().unwrap());
        request
    };
    assert!(
        matches!(tokio_tungstenite::connect_async(req(&cfg.token)).await,
        Err(tokio_tungstenite::tungstenite::Error::Http(r)) if r.status()==403)
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(req(&token)).await.unwrap();
    let hb = DaemonWsMessage::Heartbeat {
        daemon_instance_id: instance,
        observed_platform: None,
    };
    socket
        .send(Message::Text(serde_json::to_string(&hb).unwrap().into()))
        .await
        .unwrap();
    let ack = tokio::time::timeout(Duration::from_secs(3), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(
        serde_json::from_str::<DaemonWsMessage>(ack.to_text().unwrap()).unwrap(),
        DaemonWsMessage::HeartbeatAck { .. }
    ));
    let revoke = |key: &str| {
        client
            .post(format!(
                "{}/orgs/{}/machines/{}/daemon-tokens/{key}/revoke",
                cfg.api_url, f.agent.org_id, f.machine
            ))
            .bearer_auth(&pat)
            .send()
    };
    let response = revoke(&old.id).await.unwrap();
    assert_eq!(response.status(), 200);
    let revoked: Value = response.json().await.unwrap();
    assert_eq!(revoked["id"], old.id);
    assert!(revoked["revoked_at"].is_string());
    assert_eq!(revoked["revoke_reason"], "revoked");
    f.app
        .platform
        .require_active_daemon_runtime(f.machine, runtime)
        .await
        .unwrap();
    let process = seed_process(&f, runtime).await;
    let (_, fresh) = f
        .app
        .platform
        .mint_daemon_token(&f.ctx, f.agent.org_id, f.machine, "next")
        .await
        .unwrap();
    assert_eq!(revoke(&id.encode()).await.unwrap().status(), 200);
    assert!(!global_daemon_ws_hub().is_runtime_connected(runtime));
    assert!(
        f.app
            .platform
            .require_active_daemon_runtime(f.machine, runtime)
            .await
            .is_err()
    );
    assert_eq!(f.process("unknown").await["id"], process.encode());
    assert!(
        f.app
            .platform
            .register_daemon_runtime(&stale, &id.encode(), json!({}))
            .await
            .is_err()
    );
    cfg.token = fresh;
    let replacement = register(&cfg).await;
    f.app
        .platform
        .require_active_daemon_runtime(f.machine, replacement)
        .await
        .unwrap();
}
