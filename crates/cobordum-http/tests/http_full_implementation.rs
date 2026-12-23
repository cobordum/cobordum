#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use cobordum_adapters::clock::{SystemClock, SystemIdGenerator};
use cobordum_adapters::crypto_pqc::{
    Aes256GcmEnvelopeCrypto, Argon2idPasswordHasher, HybridPqcKem, HybridPqcSigner,
};
use cobordum_adapters::event_bus::InMemoryEventBus;
use cobordum_adapters::machine_providers::{TokioLocalExecAdapter, UnifiedMachinePoolProvider};
use cobordum_adapters::mcp_client::{InMemoryMcpRegistry, StreamableHttpMcpClient};
use cobordum_adapters::model_providers::ReqwestModelProvider;
use cobordum_adapters::observability::{
    ConsoleEmailAdapter, HttpOutboundDeliveryAdapter, PrometheusMetrics,
};
use cobordum_adapters::rate_limit::InMemoryGcraRateLimiter;
use cobordum_adapters::storage_sql::UnifiedSqlStore;
use cobordum_adapters::web_access::HttpWebAccessAdapter;
use cobordum_app::Application;
use cobordum_app::agent_runtime_service::{
    AgentInputRecord, KIND_AGENT_INPUT, KIND_INTERACTION, KIND_PROCESS, KIND_TOOL_CALL,
    ToolCallRecord,
};
use cobordum_app::context::{AppConfig, AppDeps};
use cobordum_app::platform_service::KIND_MACHINE;
use cobordum_domain::events::{
    AgentEvent, AgentEventKind, AgentEventPayload, ContentBlock, ModelDeltaKind,
    ModelOutputDeltaEvent, ModelOutputStopReason, ModelUsage, SseStreamEvent,
};
use cobordum_domain::execution::{
    AgentInputDeliveryMode, AgentInputKind, AgentInputState, ToolCallCaller, ToolCallOutcome,
    ToolCallState, ToolCallType,
};
use cobordum_domain::interaction::{
    AgentInteraction, AgentInteractionKind, AgentInteractionState, InteractionForm,
};
use cobordum_domain::machine::{DaemonWsMessage, ProcessRecord, ProcessState};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::PrincipalKind;
use cobordum_domain::sandbox_contract::SandboxIsolationMode;
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_http::daemon_ws::global_daemon_ws_hub;
use cobordum_ports::storage::StoredResource;
use futures::{SinkExt as _, StreamExt as _};
use hmac::{Hmac, KeyInit as _, Mac};
use sha2::{Digest as _, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

async fn spawn_server(allow_insecure: bool) -> (SocketAddr, Application) {
    let store = Arc::new(UnifiedSqlStore::connect("sqlite::memory:").await.unwrap());
    spawn_server_with_store(allow_insecure, store).await
}

async fn spawn_server_with_store(
    allow_insecure: bool,
    store: Arc<UnifiedSqlStore>,
) -> (SocketAddr, Application) {
    spawn_server_with_bus(allow_insecure, store, Arc::new(InMemoryEventBus::new())).await
}

async fn spawn_server_with_bus(
    allow_insecure: bool,
    store: Arc<UnifiedSqlStore>,
    event_bus: Arc<dyn cobordum_ports::event_bus::EventBusPort>,
) -> (SocketAddr, Application) {
    spawn_server_with(allow_insecure, store, |deps| deps.event_bus = event_bus).await
}

/// Replace individual ports before the server starts.
async fn spawn_server_with(
    allow_insecure: bool,
    store: Arc<UnifiedSqlStore>,
    adjust: impl FnOnce(&mut AppDeps),
) -> (SocketAddr, Application) {
    let ssrf = SsrfPolicy {
        allowlist: Vec::new(),
        allow_loopback: true,
    };
    let outbound = Arc::new(HttpOutboundDeliveryAdapter::new(ssrf.clone()).unwrap());
    let config = AppConfig {
        allow_insecure_dev_defaults: allow_insecure,
        sandbox_mode: SandboxIsolationMode::Direct,
        ssrf_policy: ssrf.clone(),
        ..AppConfig::default()
    };
    let mut deps = AppDeps {
        config,
        clock: Arc::new(SystemClock),
        ids: Arc::new(SystemIdGenerator),
        resources: Arc::clone(&store) as _,
        events: Arc::clone(&store) as _,
        blobs: Arc::clone(&store) as _,
        memory_files: Arc::clone(&store) as _,
        audit_log: Arc::clone(&store) as _,
        health: store as _,
        event_bus: Arc::new(InMemoryEventBus::new()),
        rate_limiter: Arc::new(InMemoryGcraRateLimiter::new()),
        pqc_signer: Arc::new(HybridPqcSigner::generate("http-test-pqc").unwrap()),
        pqc_kem: Arc::new(HybridPqcKem::generate().unwrap()),
        secret_crypto: Arc::new(Aes256GcmEnvelopeCrypto::dev_default().unwrap()),
        password_hasher: Arc::new(Argon2idPasswordHasher),
        identity_provider: None,
        model_provider: Arc::new(ReqwestModelProvider::new(ssrf.clone()).unwrap()),
        machine_provider: Arc::new(UnifiedMachinePoolProvider::new(ssrf.clone()).unwrap()),
        local_exec: Arc::new(TokioLocalExecAdapter),
        mcp_client: Arc::new(StreamableHttpMcpClient::new(ssrf.clone()).unwrap()),
        mcp_registry: Arc::new(InMemoryMcpRegistry::with_defaults()),
        web_access: Arc::new(HttpWebAccessAdapter::new(ssrf, None).unwrap()),
        metrics: Arc::new(PrometheusMetrics::new().unwrap()),
        email: Arc::new(ConsoleEmailAdapter),
        webhook_delivery: Arc::clone(&outbound) as _,
        otel_delivery: outbound as _,
    };
    adjust(&mut deps);
    let app = Application::new(Arc::new(deps));
    let router = cobordum_http::build_router(app.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (addr, app)
}

async fn setup_user_org_project(
    app: &Application,
    email: &str,
) -> (PublicId, String, String, String, String) {
    let tokens = app
        .auth_org
        .create_user_with_password(email, "Str0ng!Passw0rd#2026", "Alice Dev")
        .await
        .unwrap();
    let ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, tokens.user.id, true)
        .await
        .unwrap();
    let (_, pat) = app.auth_org.create_pat(&ctx, "test-pat").await.unwrap();
    let (org, proj) = app.auth_org.create_org(&ctx, "Test Org").await.unwrap();
    (
        tokens.user.id,
        pat,
        org.id.encode(),
        proj.id.encode(),
        tokens.session_token,
    )
}

#[tokio::test]
async fn c4_daemon_ws_hub_heartbeat_process_accept_report_outbound_and_disconnect() {
    let (addr, app) = spawn_server(true).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();
    let (_, pat, org_id, proj_id, _) = setup_user_org_project(&app, "ws-owner@example.com").await;

    // Create machine + daemon token
    let mach_resp: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/machines"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"name": "ws-worker-1"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let machine_id_s = mach_resp["machine"]["id"].as_str().unwrap().to_owned();
    let machine_id = PublicId::parse(IdKind::Machine, &machine_id_s).unwrap();
    let daemon_tok = mach_resp["daemon_token"].as_str().unwrap().to_owned();

    // Bootstrap returns installation_id, pqc_public_keys, heartbeat_interval_seconds, ws_url_template
    let boot: serde_json::Value = client
        .post(format!("{base}/api/v1/daemon/bootstrap"))
        .bearer_auth(&daemon_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        boot["installation_id"]
            .as_str()
            .unwrap()
            .starts_with("inst_")
    );
    assert_eq!(boot["heartbeat_interval_seconds"], 10);
    assert!(boot["pqc_public_keys"]["signature"]["public_key_bundle_b64"].is_string());
    assert!(
        boot["ws_url_template"]
            .as_str()
            .unwrap()
            .contains("/daemon/runtimes/")
    );

    // Register runtime
    let reg: serde_json::Value = client
        .post(format!("{base}/api/v1/daemon/runtimes"))
        .bearer_auth(&daemon_tok)
        .json(&serde_json::json!({"observed_platform": {"os": "linux", "arch": "amd64"}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rt_id_s = reg["runtime"]["id"].as_str().unwrap().to_owned();
    let rt_id = PublicId::parse(IdKind::DaemonRuntime, &rt_id_s).unwrap();

    // Seed a KIND_PROCESS record bound to this machine
    let proc_id = PublicId::new(IdKind::Process);
    let now = app.deps.clock.now();
    let proc_rec = ProcessRecord {
        id: proc_id,
        org_id: PublicId::parse(IdKind::Organization, &org_id).unwrap(),
        project_id: PublicId::parse(IdKind::Project, &proj_id).unwrap(),
        agent_id: PublicId::new(IdKind::Agent),
        machine_id,
        state: ProcessState::Queued,
        command: "echo hello".to_owned(),
        cwd: None,
        exit_code: None,
        output_buffer: String::new(),
        created_at: now,
        updated_at: now,
    };
    app.deps
        .resources
        .upsert(StoredResource {
            id: proc_id.encode(),
            org_id: Some(org_id.clone()),
            project_id: Some(proj_id.clone()),
            parent_id: Some(machine_id_s.clone()),
            kind: KIND_PROCESS.to_owned(),
            name: None,
            state: Some("queued".to_owned()),
            payload: serde_json::to_value(&proc_rec).unwrap(),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await
        .unwrap();

    // Connect real WebSocket
    let ws_url = format!("ws://{addr}/api/v1/daemon/runtimes/{rt_id_s}/socket");
    let mut ws_req = ws_url.into_client_request().unwrap();
    ws_req.headers_mut().insert(
        "Authorization",
        format!("Bearer {daemon_tok}").parse().unwrap(),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();

    // 1. Heartbeat -> HeartbeatAck + machine online
    let hb = DaemonWsMessage::Heartbeat {
        daemon_instance_id: Uuid::now_v7(),
        observed_platform: Some(serde_json::json!({"os": "linux", "arch": "arm64"})),
    };
    ws.send(WsMsg::Text(serde_json::to_string(&hb).unwrap().into()))
        .await
        .unwrap();
    let ack_raw = ws.next().await.unwrap().unwrap().into_text().unwrap();
    let ack: DaemonWsMessage = serde_json::from_str(&ack_raw).unwrap();
    assert!(matches!(ack, DaemonWsMessage::HeartbeatAck { .. }));

    // 2. Outbound push via DaemonWsHub::send_to_machine
    assert!(global_daemon_ws_hub().is_runtime_connected(rt_id));
    global_daemon_ws_hub()
        .send_to_machine(
            machine_id,
            DaemonWsMessage::ProcessTerminate {
                process_id: proc_id,
            },
        )
        .unwrap();
    let pushed_raw = ws.next().await.unwrap().unwrap().into_text().unwrap();
    let pushed: DaemonWsMessage = serde_json::from_str(&pushed_raw).unwrap();
    assert_eq!(
        pushed,
        DaemonWsMessage::ProcessTerminate {
            process_id: proc_id
        }
    );

    // 3. ProcessAccept -> ProcessAcceptAck + KIND_PROCESS state="running"
    ws.send(WsMsg::Text(
        serde_json::to_string(&DaemonWsMessage::ProcessAccept {
            process_id: proc_id,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let pa_raw = ws.next().await.unwrap().unwrap().into_text().unwrap();
    let pa: DaemonWsMessage = serde_json::from_str(&pa_raw).unwrap();
    assert_eq!(
        pa,
        DaemonWsMessage::ProcessAcceptAck {
            process_id: proc_id
        }
    );
    let stored_proc = app
        .deps
        .resources
        .get(KIND_PROCESS, &proc_id.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_proc.state.as_deref(), Some("running"));

    // Sleep rejected while process is running!
    let sleep_busy = client
        .post(format!("{base}/api/v1/daemon/runtimes/{rt_id_s}/sleep"))
        .bearer_auth(&daemon_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(sleep_busy.status(), 409);
    let conflict: serde_json::Value = sleep_busy.json().await.unwrap();
    assert_eq!(conflict["code"], "pending_work");

    // 4. Report -> ReportAck { ack_status: "committed" } + stdout & exit_code stored
    let rep_id = Uuid::now_v7();
    ws.send(WsMsg::Text(
        serde_json::to_string(&DaemonWsMessage::Report {
            report_id: rep_id,
            event: serde_json::json!({
                "process_id": proc_id.encode(),
                "status": "exited",
                "exit_code": 0,
                "stdout": "hello from sandbox\n",
            }),
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let ra_raw = ws.next().await.unwrap().unwrap().into_text().unwrap();
    let ra: DaemonWsMessage = serde_json::from_str(&ra_raw).unwrap();
    assert!(matches!(
        ra,
        DaemonWsMessage::ReportAck { ref ack_status, report_id, .. }
            if ack_status == "committed" && report_id == rep_id
    ));
    let finished_proc = app
        .deps
        .resources
        .get(KIND_PROCESS, &proc_id.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(finished_proc.state.as_deref(), Some("exited"));
    assert_eq!(finished_proc.payload["exit_code"], 0);
    assert!(
        finished_proc.payload["output_buffer"]
            .as_str()
            .unwrap()
            .contains("hello from sandbox")
    );

    // The BYO machine remains online because it has no wake-capable pool.
    let sleep_byo = client
        .post(format!("{base}/api/v1/daemon/runtimes/{rt_id_s}/sleep"))
        .bearer_auth(&daemon_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(sleep_byo.status(), 409);
    let conflict: serde_json::Value = sleep_byo.json().await.unwrap();
    assert_eq!(conflict["code"], "not_wake_capable");
    assert!(global_daemon_ws_hub().is_runtime_connected(rt_id));

    // 5. Close socket -> unregistered from hub + machine offline
    ws.close(None).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    assert!(!global_daemon_ws_hub().is_runtime_connected(rt_id));
    let mach_after = app
        .deps
        .resources
        .get(KIND_MACHINE, &machine_id_s)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mach_after.state.as_deref(), Some("offline"));
}

#[tokio::test]
async fn c5_oidc_pkce_device_flow_password_reset_jwks_connectors_and_mcp_oauth() {
    let (addr, app) = spawn_server(true).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let (_, pat, org_id, _, _) = setup_user_org_project(&app, "oauth-user@example.com").await;

    // 1. JWKS emits RFC 7517 Ed25519 OKP JWK
    let jwks: serde_json::Value = client
        .get(format!("{base}/.well-known/jwks.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let jwk = &jwks["keys"][0];
    assert_eq!(jwk["kty"], "OKP");
    assert_eq!(jwk["crv"], "Ed25519");
    assert_eq!(jwk["alg"], "EdDSA");
    assert_eq!(jwk["use"], "sig");
    let raw_pk = B64URL.decode(jwk["x"].as_str().unwrap()).unwrap();
    assert_eq!(raw_pk.len(), 32);

    // 2. Connectors endpoint returns real connectors
    let conns: serde_json::Value = client
        .get(format!("{base}/api/auth/connectors"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = conns["connectors"].as_array().unwrap();
    assert!(arr.len() >= 3);

    // 3. OAuth2 PKCE S256: C3 consent challenge on GET (never mints code!), reject attacker redirect_uri,
    //    require explicit approve=true on POST, then exchange code -> valid BearerTokenKind::Oauth token
    let verifier = "super-secret-pkce-verifier-string-1234567890";
    let challenge = B64URL.encode(Sha256::digest(verifier.as_bytes()));

    // C3: GET /oauth/authorize returns consent challenge JSON and NEVER mints a code
    let consent_resp: serde_json::Value = client
        .get(format!(
            "{base}/oauth/authorize?response_type=code&client_id=mcp-client-1&redirect_uri=http://127.0.0.1:4321/cb&code_challenge={challenge}&code_challenge_method=S256&scope=openid%20email%20mcp&state=xyz"
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(consent_resp["consent_required"], true);
    assert!(consent_resp.get("code").is_none());

    // C3: Reject arbitrary non-loopback/non-allowlisted redirect_uri
    let bad_redir = client
        .post(format!("{base}/oauth/authorize"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "approve": true,
            "response_type": "code",
            "client_id": "mcp-client-1",
            "redirect_uri": "https://evil-attacker.example/steal",
            "code_challenge": challenge,
            "code_challenge_method": "S256"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_redir.status(), 400);

    // C3: POST without approve=true MUST be rejected (403)
    let unapproved = client
        .post(format!("{base}/oauth/authorize"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "response_type": "code",
            "client_id": "mcp-client-1",
            "redirect_uri": "http://127.0.0.1:4321/cb",
            "code_challenge": challenge,
            "code_challenge_method": "S256"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unapproved.status(), 403);

    // C3: POST with approve=true mints the authorization code
    let auth_resp: serde_json::Value = client
        .post(format!("{base}/oauth/authorize"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "approve": true,
            "response_type": "code",
            "client_id": "mcp-client-1",
            "redirect_uri": "http://127.0.0.1:4321/cb",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": "openid email mcp",
            "state": "xyz"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = auth_resp["code"].as_str().unwrap();

    let tok_resp: serde_json::Value = client
        .post(format!("{base}/oauth/token"))
        .json(&serde_json::json!({
            "grant_type": "authorization_code",
            "code": code,
            "client_id": "mcp-client-1",
            "redirect_uri": "http://127.0.0.1:4321/cb",
            "code_verifier": verifier,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let oauth_access = tok_resp["access_token"].as_str().unwrap();
    assert!(oauth_access.starts_with("cobordum_oauth_v1_"));
    let ui = client
        .get(format!("{base}/api/auth/userinfo"))
        .bearer_auth(oauth_access)
        .send()
        .await
        .unwrap();
    assert_eq!(ui.status(), 200);

    // 4. Device flow end-to-end
    let dc: serde_json::Value = client
        .post(format!("{base}/api/auth/device/code"))
        .json(&serde_json::json!({"client_id": "cli", "scope": "mcp"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let device_code = dc["device_code"].as_str().unwrap();
    let user_code = dc["user_code"].as_str().unwrap();
    let verify_resp = client
        .post(format!("{base}/api/auth/device/verify"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"user_code": user_code, "approve": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(verify_resp.status(), 200);
    let dtok: serde_json::Value = client
        .post(format!("{base}/api/auth/device/token"))
        .json(&serde_json::json!({"device_code": device_code}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        dtok["access_token"]
            .as_str()
            .unwrap()
            .starts_with("cobordum_oauth_v1_")
    );

    // 5. Password reset request + confirm
    let req_reset = client
        .post(format!("{base}/api/auth/password-reset/request"))
        .json(&serde_json::json!({"email": "oauth-user@example.com"}))
        .send()
        .await
        .unwrap();
    assert_eq!(req_reset.status(), 202);
    let raw_reset_tok = app
        .auth_org
        .request_password_reset("oauth-user@example.com")
        .await
        .unwrap()
        .unwrap();
    let conf_reset = client
        .post(format!("{base}/api/auth/password-reset/confirm"))
        .json(&serde_json::json!({
            "token": raw_reset_tok,
            "new_password": "NewStr0ng!Passw0rd#2027"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(conf_reset.status(), 200);
    let login_new = client
        .post(format!("{base}/api/auth/login"))
        .json(&serde_json::json!({
            "email": "oauth-user@example.com",
            "password": "NewStr0ng!Passw0rd#2027"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_new.status(), 200);

    // 6. H3: MCP OAuth start + authenticated callback performs real server-to-server token exchange
    let mock_oauth = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/token"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "tok-mcp-secret-from-token-endpoint",
                "token_type": "Bearer"
            })),
        )
        .mount(&mock_oauth)
        .await;

    let start_mcp: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/secrets/mcp-oauth"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "mcp_server_url": format!("{}/sse", mock_oauth.uri()),
            "token_endpoint": format!("{}/token", mock_oauth.uri()),
            "secret_name": "my-mcp-oauth",
            "scopes": ["tools:read"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let state = start_mcp["state"].as_str().unwrap();
    assert!(
        start_mcp["authorization_url"]
            .as_str()
            .unwrap()
            .contains("code_challenge_method=S256")
    );

    // H3: Unauthenticated callback MUST fail with 401
    let unauth_cb = client
        .get(format!(
            "{base}/api/mcp-oauth/callback?state={state}&code=auth-code-1"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_cb.status(), 401);

    // H3: Authenticated callback by flow initiator exchanges code at token_endpoint and encrypts OauthTokenSet
    let cb: serde_json::Value = client
        .get(format!(
            "{base}/api/mcp-oauth/callback?state={state}&code=auth-code-1"
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cb["status"], "completed");
    assert_eq!(cb["secret"]["name"], "my-mcp-oauth");
    assert!(
        !cb.to_string()
            .contains("tok-mcp-secret-from-token-endpoint")
    );
}

#[tokio::test]
async fn c6_h1_h2_h7_m1_l2_l3_handlers_webhooks_grants_typed_patches_and_otlp() {
    let (addr, app) = spawn_server(true).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();
    let (uid, pat, org_id, proj_id, _) =
        setup_user_org_project(&app, "platform-owner@example.com").await;

    // 1. H1: create_assistant_agent returns 201 + real agent
    let asst = client
        .post(format!("{base}/api/v1/orgs/{org_id}/assistant-agents"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"project_id": proj_id, "name": "Ops Assistant"}))
        .send()
        .await
        .unwrap();
    assert_eq!(asst.status(), 201);
    let asst_json: serde_json::Value = asst.json().await.unwrap();
    let agt_id = asst_json["agent"]["id"].as_str().unwrap().to_owned();
    let cfg_id = asst_json["agent"]["current_config_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. H1 + M2: batch_edit_agent_configs + get_agent_config_generated_source
    let batch: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/agent-configs/edit"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "edits": [{
                "config_id": cfg_id,
                "instruction_append": "Always be concise.",
                "enable_tools": ["get_current_time"]
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let new_cfg_id = batch["results"][0]["new_config_id"].as_str().unwrap();
    assert_ne!(new_cfg_id, cfg_id);
    let gen_src: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/agent-configs/{new_cfg_id}/generated-source"
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        gen_src["canonical_yaml"]
            .as_str()
            .unwrap()
            .contains("Always be concise.")
    );
    assert!(gen_src["effective_definition_hash"].is_string());

    // 3. H1: patch_member_me persists display_name & list_member_projects returns real roles
    let patched_me: serde_json::Value = client
        .patch(format!("{base}/api/v1/orgs/{org_id}/members/me"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"display_name": "Alice Principal"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(patched_me["display_name"], "Alice Principal");

    let put_role = client
        .put(format!(
            "{base}/api/v1/orgs/{org_id}/members/{}/projects/{proj_id}",
            uid.encode()
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"role": "admin"}))
        .send()
        .await
        .unwrap();
    assert_eq!(put_role.status(), 204);
    let member_projs: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/members/{}/projects",
            uid.encode()
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(member_projs["projects"].as_array().unwrap().len(), 1);
    assert_eq!(member_projs["projects"][0]["project_id"], proj_id);

    // 4. H7: Org secret granted to project appears in list_project_secrets & get_project_secret
    let sec: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/secrets"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "name": "shared-api-key",
            "kind": "generic",
            "owner_kind": "org",
            "payload": {"value": "sk-shared-999"}
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sec_id = sec["secret"]["id"].as_str().unwrap();
    let grant_sec = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/secrets/{sec_id}/grants"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"project_id": proj_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(grant_sec.status(), 201);
    let proj_secs: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/secrets"
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        proj_secs["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == sec_id)
    );
    let get_psec = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/secrets/{sec_id}"
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap();
    assert_eq!(get_psec.status(), 200);

    // 5. H1 + H2: Skill update in-place + signed skill archive download
    let skill_md_v1 = "---\nname: deploy-helper\ndescription: v1\n---\n# V1";
    let skill_resp: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/skills"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"skill_md": skill_md_v1}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let skill_id_s = skill_resp["skill"]["id"].as_str().unwrap();
    let skill_md_v2 = "---\nname: deploy-helper\ndescription: v2\n---\n# V2";
    let updated_skill: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/skills/{skill_id_s}"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"skill_md": skill_md_v2}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(updated_skill["skill"]["id"], skill_id_s);
    assert_eq!(updated_skill["skill"]["current_revision_number"], 2);
    let rev_id = PublicId::parse(
        IdKind::SkillRevision,
        updated_skill["skill"]["current_revision_id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let mach_resp: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/machines"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"name": "skill-host"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mid = PublicId::parse(
        IdKind::Machine,
        mach_resp["machine"]["id"].as_str().unwrap(),
    )
    .unwrap();
    let dtok = mach_resp["daemon_token"].as_str().unwrap();
    let (dl_tok, dl_exp) = app
        .secret_skill_memory
        .sign_skill_download_token(
            PublicId::parse(IdKind::Skill, skill_id_s).unwrap(),
            rev_id,
            mid,
        )
        .unwrap();
    let arch_resp = client
        .get(format!(
            "{base}/api/v1/daemon/skills/{skill_id_s}/archive?download_token={dl_tok}&expires_at={dl_exp}&revision_id={rev_id}"
        ))
        .bearer_auth(dtok)
        .send()
        .await
        .unwrap();
    assert_eq!(arch_resp.status(), 200);
    assert_eq!(
        arch_resp.headers()["content-type"],
        "application/octet-stream"
    );
    assert_eq!(arch_resp.text().await.unwrap(), skill_md_v2);

    // 6. H1 + C6: Integration setup, disconnect, GitHub repos 409 when disconnected, Slack webhook HMAC + idempotency + interaction resolve
    let itg: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/integrations"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"name": "gh-main", "kind": "github_pr"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let gh_id = itg["integration"]["id"].as_str().unwrap();
    let repos_unconnected = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/integrations/{gh_id}/github-repositories"
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap();
    assert_eq!(repos_unconnected.status(), 409);

    let setup_gh = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/integrations/{gh_id}/github-setup"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "repositories": [{"id": 1, "full_name": "acme/cobordum"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(setup_gh.status(), 200);
    let repos_ok: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/integrations/{gh_id}/github-repositories"
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(repos_ok["repositories"][0]["full_name"], "acme/cobordum");

    let disc = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/integrations/{gh_id}/disconnect"
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap();
    assert_eq!(disc.status(), 200);
    let repos_after_disc = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/integrations/{gh_id}/github-repositories"
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap();
    assert_eq!(repos_after_disc.status(), 409);

    // Slack integration with per-integration encrypted signing_secret + subscription + interactive approval
    let slack_itg: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/integrations"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"name": "slack-ops", "kind": "slack_thread"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let slack_id = slack_itg["integration"]["id"].as_str().unwrap();
    let slack_secret = "slack-tenant-signing-secret-xyz";
    let setup_sl = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/integrations/{slack_id}/slack-setup"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "credentials": {
                "access_token": "xoxb-test",
                "client_id": "cid",
                "client_secret": "csec",
                "signing_secret": slack_secret
            },
            "settings": {
                "allowed_approver_ids": ["U_APPROVER_1"]
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(setup_sl.status(), 200);
    let _sub = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/integrations/{slack_id}/subscriptions"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "agent_id": agt_id,
            "event_kinds": ["message"],
            "conversation_kind": "channel",
            "conversation_key": "C12345"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(_sub.status(), 201);

    let slack_ts = app.deps.clock.now().timestamp().to_string();
    let slack_body = serde_json::json!({
        "event_id": "Ev-unique-1",
        "event": {"type": "message", "channel": "C12345", "text": "hello agent", "user": "U1"}
    })
    .to_string();
    let mut mac = HmacSha256::new_from_slice(slack_secret.as_bytes()).unwrap();
    mac.update(format!("v0:{slack_ts}:{slack_body}").as_bytes());
    let sig = format!("v0={}", hex::encode(mac.finalize().into_bytes()));

    let wh1: serde_json::Value = client
        .post(format!("{base}/api/integrations/slack/events"))
        .header("x-slack-request-timestamp", &slack_ts)
        .header("x-slack-signature", &sig)
        .header("content-type", "application/json")
        .body(slack_body.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wh1["dispatched"], 1);
    // Duplicate delivery with same event_id MUST be deduplicated (dispatched == 0)
    let wh2: serde_json::Value = client
        .post(format!("{base}/api/integrations/slack/events"))
        .header("x-slack-request-timestamp", &slack_ts)
        .header("x-slack-signature", &sig)
        .header("content-type", "application/json")
        .body(slack_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wh2["dispatched"], 0);
    let inputs = app
        .deps
        .resources
        .list(
            KIND_AGENT_INPUT,
            Some(&org_id),
            Some(&proj_id),
            Some(&agt_id),
            false,
        )
        .await
        .unwrap();
    assert!(!inputs.is_empty());

    // Slack interactive approval resolves an open AgentInteraction!
    let open_int_id = PublicId::new(IdKind::AgentInteraction);
    let interaction = AgentInteraction {
        id: open_int_id,
        project_id: PublicId::parse(IdKind::Project, &proj_id).unwrap(),
        agent_id: PublicId::parse(IdKind::Agent, &agt_id).unwrap(),
        turn_id: PublicId::new(IdKind::AgentTurn),
        tool_call_id: PublicId::new(IdKind::ToolCall),
        interaction_kind: AgentInteractionKind::Permission,
        state: AgentInteractionState::Open,
        request: InteractionForm::permission_form("run_command", "ls", None),
        resolution: None,
        resolved_by_actor_id: None,
        destination: None,
        created_at: app.deps.clock.now(),
        resolved_at: None,
    };
    app.deps
        .resources
        .upsert(StoredResource {
            id: open_int_id.encode(),
            org_id: Some(org_id.clone()),
            project_id: Some(proj_id.clone()),
            parent_id: Some(agt_id.clone()),
            kind: KIND_INTERACTION.to_owned(),
            name: None,
            state: Some("open".to_owned()),
            payload: serde_json::to_value(&interaction).unwrap(),
            created_at: app.deps.clock.now(),
            updated_at: app.deps.clock.now(),
            deleted_at: None,
        })
        .await
        .unwrap();
    // H2: Unallowlisted Slack user MUST get 403 when attempting to approve an interaction
    let bad_actor_body = serde_json::json!({
        "user": {"id": "U_RANDOM_USER"},
        "actions": [{
            "action_id": format!("approve:{}", open_int_id.encode()),
            "value": serde_json::json!({"interaction_id": open_int_id.encode(), "decision": "approve"}).to_string()
        }]
    })
    .to_string();
    let mut bad_mac = HmacSha256::new_from_slice(slack_secret.as_bytes()).unwrap();
    bad_mac.update(format!("v0:{slack_ts}:{bad_actor_body}").as_bytes());
    let bad_sig = format!("v0={}", hex::encode(bad_mac.finalize().into_bytes()));
    let unauth_act = client
        .post(format!("{base}/api/integrations/slack/actions"))
        .header("x-slack-request-timestamp", &slack_ts)
        .header("x-slack-signature", &bad_sig)
        .header("content-type", "application/json")
        .body(bad_actor_body)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_act.status(), 403);

    // H2: Allowlisted Slack user with explicit "approve" resolves the interaction
    let act_body = serde_json::json!({
        "user": {"id": "U_APPROVER_1"},
        "actions": [{
            "action_id": format!("approve:{}", open_int_id.encode()),
            "value": serde_json::json!({"interaction_id": open_int_id.encode(), "decision": "approve"}).to_string()
        }]
    })
    .to_string();
    let mut act_mac = HmacSha256::new_from_slice(slack_secret.as_bytes()).unwrap();
    act_mac.update(format!("v0:{slack_ts}:{act_body}").as_bytes());
    let act_sig = format!("v0={}", hex::encode(act_mac.finalize().into_bytes()));
    let act_resp: serde_json::Value = client
        .post(format!("{base}/api/integrations/slack/actions"))
        .header("x-slack-request-timestamp", &slack_ts)
        .header("x-slack-signature", &act_sig)
        .header("content-type", "application/json")
        .body(act_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(act_resp["interaction_resolved"], true);
    assert_eq!(act_resp["approved"], true);

    // 7. M1: Typed PATCH validations (budget rejects negative USD, cron validates schedule & recalculates next_fire_at)
    let bdg: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/budgets"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "scope": "org",
            "interval": "month",
            "amount_usd": "50.00"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bdg_id = bdg["budget"]["id"].as_str().unwrap();
    let bad_bdg_patch = client
        .patch(format!("{base}/api/v1/orgs/{org_id}/budgets/{bdg_id}"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"amount_usd": "-10.00"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_bdg_patch.status(), 400);

    let cron: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/cron-triggers"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "name": "daily-check",
            "schedule": "0 9 * * *",
            "timezone": "UTC",
            "message_template": "Run check for {{trigger_name}}",
            "target": {"type": "agent", "agent_id": agt_id, "delivery_mode": "queued"}
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cron_id = cron["cron_trigger"]["id"].as_str().unwrap();
    let bad_cron_patch = client
        .patch(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/cron-triggers/{cron_id}"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"schedule": "not-a-cron"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_cron_patch.status(), 400);
    let fired_cron: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/cron-triggers/{cron_id}/run"
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fired_cron["status"], "fired");
    assert!(fired_cron["last_fired_at"].is_string());
    assert!(fired_cron["next_fire_at"].is_string());
    let fetched_cron: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/cron-triggers/{cron_id}"
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(fetched_cron["cron_trigger"]["last_fired_at"].is_string());

    // 8. H2: Install script includes checksum verification
    let script = client
        .get(format!("{base}/install/cobordum-daemon.sh"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(script.contains("sha256sum"));
    assert!(script.contains("shasum -a 256"));
    assert!(script.contains("COBORDUM_RELEASE_BASE_URL"));
    // The daemon accepts parent options only before the install subcommand.
    assert!(script.contains(r#""$TARGET_PATH" --api-url "$COBORDUM_API_URL" install "$@""#));
    assert!(script.contains(&format!(
        "DEFAULT_API_URL='{}'",
        app.deps.config.public_api_url
    )));
    assert!(script.contains(&format!(
        "DEFAULT_RELEASE_BASE_URL='{}'",
        app.deps.config.daemon_release_url
    )));

    // 9. L2: Enriched OTLP trace spans with parentSpanId, endTimeUnixNano, GenAI & tool.name attrs
    let turn_id = PublicId::new(IdKind::AgentTurn);
    let tc_id = PublicId::new(IdKind::ToolCall);
    let aid_pub = PublicId::parse(IdKind::Agent, &agt_id).unwrap();
    let oid_pub = PublicId::parse(IdKind::Organization, &org_id).unwrap();
    let pid_pub = PublicId::parse(IdKind::Project, &proj_id).unwrap();
    let t0 = app.deps.clock.now();
    let seq1 = app.deps.events.next_sequence(aid_pub).await.unwrap();
    app.deps
        .events
        .append_event(&AgentEvent {
            id: PublicId::new(IdKind::AgentEvent),
            org_id: oid_pub,
            project_id: pid_pub,
            agent_id: aid_pub,
            agent_profile_id: None,
            parent_agent_id: None,
            root_agent_id: aid_pub,
            turn_id,
            turn_sequence: 1,
            is_opening_event: true,
            sequence: seq1,
            event_kind: AgentEventKind::ModelOutput,
            created_at: t0,
            payload: AgentEventPayload::ModelOutput {
                model_call_context_id: PublicId::new(IdKind::ModelCallContext),
                stop_reason: ModelOutputStopReason::ToolUse,
                content_blocks: vec![ContentBlock::ToolCall {
                    tool_call_id: tc_id,
                    tool_type: cobordum_domain::execution::ToolCallType::BuiltIn,
                    name: "get_current_time".to_owned(),
                    input: serde_json::json!({}),
                    metadata: None,
                }],
                usage: Some(ModelUsage {
                    input_tokens_total: 120,
                    uncached_input_tokens: Some(100),
                    output_tokens_total: 35,
                    reasoning_output_tokens: None,
                    cache_read_input_tokens: Some(20),
                    cache_write_input_tokens: None,
                    reported_usd: None,
                }),
                provider_metadata: None,
            },
        })
        .await
        .unwrap();
    let seq2 = app.deps.events.next_sequence(aid_pub).await.unwrap();
    app.deps
        .events
        .append_event(&AgentEvent {
            id: PublicId::new(IdKind::AgentEvent),
            org_id: oid_pub,
            project_id: pid_pub,
            agent_id: aid_pub,
            agent_profile_id: None,
            parent_agent_id: None,
            root_agent_id: aid_pub,
            turn_id,
            turn_sequence: 1,
            is_opening_event: false,
            sequence: seq2,
            event_kind: AgentEventKind::ToolResult,
            created_at: t0 + chrono::Duration::milliseconds(42),
            payload: AgentEventPayload::ToolResult {
                tool_call_id: tc_id,
                outcome: ToolCallOutcome::Succeeded,
                content_blocks: vec![ContentBlock::Text {
                    text: "2026-12-21T00:00:00Z".to_owned(),
                    metadata: None,
                }],
            },
        })
        .await
        .unwrap();

    let trace: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/agents/{agt_id}/turns/{}/trace",
            turn_id.encode()
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let spans = trace["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .unwrap();
    assert_eq!(spans.len(), 3); // root turn span + model span + tool span
    assert!(spans[1]["parentSpanId"].is_string());
    assert!(spans[1]["endTimeUnixNano"].is_string());
    let trace_str = trace.to_string();
    assert!(trace_str.contains("gen_ai.usage.input_tokens"));
    assert!(trace_str.contains("get_current_time"));
}

#[tokio::test]
async fn h6_sse_tracks_per_agent_sequence_and_does_not_drop_subagent_seq_1() {
    let (addr, app) = spawn_server(true).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();
    let (_, pat, org_id, proj_id, _) = setup_user_org_project(&app, "sse-owner@example.com").await;

    let asst: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/assistant-agents"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"project_id": proj_id, "name": "Root SSE"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let root_id_s = asst["agent"]["id"].as_str().unwrap();
    let root_id = PublicId::parse(IdKind::Agent, root_id_s).unwrap();
    let oid = PublicId::parse(IdKind::Organization, &org_id).unwrap();
    let pid = PublicId::parse(IdKind::Project, &proj_id).unwrap();

    // Replay has root agent events seq 1..=5
    for seq in 1..=5 {
        app.deps
            .events
            .append_event(&AgentEvent {
                id: PublicId::new(IdKind::AgentEvent),
                org_id: oid,
                project_id: pid,
                agent_id: root_id,
                agent_profile_id: None,
                parent_agent_id: None,
                root_agent_id: root_id,
                turn_id: PublicId::new(IdKind::AgentTurn),
                turn_sequence: seq,
                is_opening_event: true,
                sequence: seq,
                event_kind: AgentEventKind::AgentInput,
                created_at: app.deps.clock.now(),
                payload: AgentEventPayload::AgentInput {
                    agent_input_id: PublicId::new(IdKind::AgentInput),
                    input_kind: AgentInputKind::Content,
                    actor_id: None,
                    input_idempotency_key: None,
                    control_type: None,
                    interaction_id: None,
                    agent_config_id: None,
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("root-{seq}"),
                        metadata: None,
                    }],
                },
            })
            .await
            .unwrap();
    }

    let mut resp = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_id}/agents/{root_id_s}/events/stream"
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Publish a live subagent event with sequence == 1 (which is <= root's last_replayed_seq 5!)
    let child_id = PublicId::new(IdKind::Agent);
    let bus = app.deps.event_bus.clone();
    let now = app.deps.clock.now();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let _ = bus
            .publish_agent_stream(
                root_id,
                SseStreamEvent::AgentEvent(AgentEvent {
                    id: PublicId::new(IdKind::AgentEvent),
                    org_id: oid,
                    project_id: pid,
                    agent_id: child_id,
                    agent_profile_id: None,
                    parent_agent_id: Some(root_id),
                    root_agent_id: root_id,
                    turn_id: PublicId::new(IdKind::AgentTurn),
                    turn_sequence: 1,
                    is_opening_event: true,
                    sequence: 1,
                    event_kind: AgentEventKind::AgentInput,
                    created_at: now,
                    payload: AgentEventPayload::AgentInput {
                        agent_input_id: PublicId::new(IdKind::AgentInput),
                        input_kind: AgentInputKind::Content,
                        actor_id: None,
                        input_idempotency_key: None,
                        control_type: None,
                        interaction_id: None,
                        agent_config_id: None,
                        content_blocks: vec![ContentBlock::Text {
                            text: "subagent-seq-1-arrived".to_owned(),
                            metadata: None,
                        }],
                    },
                }),
            )
            .await;
    });

    let mut collected = String::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(Some(chunk))) =
            tokio::time::timeout(std::time::Duration::from_millis(500), resp.chunk()).await
        {
            collected.push_str(&String::from_utf8_lossy(&chunk));
            if collected.contains("subagent-seq-1-arrived") {
                break;
            }
        }
    }
    assert!(
        collected.contains("root-5") && collected.contains("subagent-seq-1-arrived"),
        "expected both replayed root-5 and live subagent seq=1 in SSE output, got: {collected}"
    );
}

#[tokio::test]
async fn l3_secure_session_emits_host_cookie_and_auth_extract_prioritizes_host_cookie() {
    // allow_insecure_dev_defaults = false => emits __Host-cobordum_session with Secure flag
    let (addr, app) = spawn_server(false).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();
    let _ = app
        .auth_org
        .create_user_with_password("sec@example.com", "Str0ng!Passw0rd#2026", "Sec User")
        .await
        .unwrap();

    let login = client
        .post(format!("{base}/api/auth/login"))
        .json(&serde_json::json!({
            "email": "sec@example.com",
            "password": "Str0ng!Passw0rd#2026"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let set_cookies: Vec<String> = login
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    let host_hdr = set_cookies
        .iter()
        .find(|s| s.starts_with("__Host-cobordum_session="))
        .expect("must emit __Host-cobordum_session when Secure is enabled");
    assert!(host_hdr.contains("Secure"));
    let host_val = host_hdr
        .strip_prefix("__Host-cobordum_session=")
        .unwrap()
        .split(';')
        .next()
        .unwrap();

    // Send an INVALID plain `cobordum_session` FIRST and the valid `__Host-cobordum_session` SECOND:
    // auth_extract MUST prioritize `__Host-cobordum_session` and succeed with 200!
    let me = client
        .get(format!("{base}/api/v1/me"))
        .header(
            reqwest::header::COOKIE,
            format!("cobordum_session=bogus_invalid_token; __Host-cobordum_session={host_val}"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(me.status(), 200);

    // M2: In production (allow_insecure_dev_defaults = false), plain `cobordum_session` alone MUST be rejected (401)!
    let plain_only = client
        .get(format!("{base}/api/v1/me"))
        .header(
            reqwest::header::COOKIE,
            format!("cobordum_session={host_val}"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(plain_only.status(), 401);
}

#[tokio::test]
async fn round1_security_regressions_c2_c4_h1_h4_h5_m1_m4_m5_l2() {
    let (addr, app) = spawn_server(true).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();
    let (_, pat_a, org_id, proj_a, _) = setup_user_org_project(&app, "r1-alice@example.com").await;

    // Create second project B in same org
    let proj_b_resp: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/projects"))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"name": "Project B"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let proj_b = proj_b_resp["project"]["id"].as_str().unwrap().to_owned();

    // Create a secret owned by Project B and a User-owned secret
    let sec_b: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/secrets"))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({
            "name": "proj-b-only-secret",
            "kind": "generic",
            "owner_kind": "project",
            "owner_project_id": proj_b,
            "payload": {"value": "top-secret-b"}
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sec_b_id = sec_b["secret"]["id"].as_str().unwrap();

    let sec_user: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/secrets"))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({
            "name": "alice-personal-secret",
            "kind": "generic",
            "owner_kind": "user",
            "payload": {"value": "personal-token"}
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sec_user_id = sec_user["secret"]["id"].as_str().unwrap();

    // C4: Project A webhook/OTel/integration MUST NOT attach Project B's secret or User-owned secret (404)
    let wh_a: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_a}/event-webhooks"
        ))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({
            "scope_type": "project",
            "url": "https://hooks.example.com/a",
            "event_types": ["model_output"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let wh_a_id = wh_a["event_webhook"]["id"].as_str().unwrap();
    let cross_proj_wh = client
        .patch(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_a}/event-webhooks/{wh_a_id}"
        ))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"signing_secret_id": sec_b_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_proj_wh.status(), 404);

    // C4: Org model provider MUST NOT attach User-owned secret (404)
    let mp: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/model-provider-configs"
        ))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({
            "name": "mp-1",
            "api_format": "openai-chat-completions",
            "base_url": "http://127.0.0.1:11434",
            "auth_kind": "bearer_token"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mp_id = mp["model_provider_config"]["id"].as_str().unwrap();
    let attach_user_sec = client
        .put(format!(
            "{base}/api/v1/orgs/{org_id}/model-provider-configs/{mp_id}"
        ))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"credential_secret_id": sec_user_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(attach_user_sec.status(), 404);

    // M4: Another admin in the same org MUST NOT see Alice's User-owned secret
    let bob = app
        .auth_org
        .create_user_with_password("r1-bob@example.com", "Str0ng!Passw0rd#2026", "Bob Admin")
        .await
        .unwrap();
    let bob_ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, bob.user.id, true)
        .await
        .unwrap();
    let (_, pat_bob) = app.auth_org.create_pat(&bob_ctx, "bob-pat").await.unwrap();
    let inv: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/invitations"))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"email": "r1-bob@example.com", "role": "admin"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let _ = client
        .post(format!(
            "{base}/api/v1/invitations/{}/accept",
            inv["invitation"]["id"].as_str().unwrap()
        ))
        .bearer_auth(&pat_bob)
        .send()
        .await
        .unwrap();
    let bob_list: serde_json::Value = client
        .get(format!("{base}/api/v1/orgs/{org_id}/secrets"))
        .bearer_auth(&pat_bob)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !bob_list["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == sec_user_id)
    );
    let bob_get_user_sec = client
        .get(format!("{base}/api/v1/orgs/{org_id}/secrets/{sec_user_id}"))
        .bearer_auth(&pat_bob)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_get_user_sec.status(), 404);
    let bob_del_user_sec = client
        .delete(format!("{base}/api/v1/orgs/{org_id}/secrets/{sec_user_id}"))
        .bearer_auth(&pat_bob)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_del_user_sec.status(), 403);

    // M1: move_agent_input mutates backlog_order and get_input_backlog sorts accordingly
    let agt_resp: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/assistant-agents"))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"project_id": proj_a, "name": "Backlog Agent"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let agt_id_s = agt_resp["agent"]["id"].as_str().unwrap().to_owned();
    let agt_id = PublicId::parse(IdKind::Agent, &agt_id_s).unwrap();
    let oid = PublicId::parse(IdKind::Organization, &org_id).unwrap();
    let pid_a = PublicId::parse(IdKind::Project, &proj_a).unwrap();
    let now = app.deps.clock.now();
    let inp1_id = PublicId::new(IdKind::AgentInput);
    let inp2_id = PublicId::new(IdKind::AgentInput);
    for (id, order, text) in [(inp1_id, 10i64, "first"), (inp2_id, 20i64, "second")] {
        let rec_val = AgentInputRecord {
            id,
            org_id: oid,
            project_id: pid_a,
            agent_id: agt_id,
            input_kind: AgentInputKind::Content,
            delivery_mode: AgentInputDeliveryMode::Queued,
            state: AgentInputState::Received,
            content_blocks: vec![ContentBlock::Text {
                text: text.to_owned(),
                metadata: None,
            }],
            initial_taint: cobordum_domain::sandbox_contract::TaintLevel::Trusted,
            actor_id: None,
            idempotency_key: None,
            scheduled_for: None,
            backlog_order: order,
            created_at: now,
        };
        app.deps
            .resources
            .upsert(StoredResource {
                id: id.encode(),
                org_id: Some(org_id.clone()),
                project_id: Some(proj_a.clone()),
                parent_id: Some(agt_id_s.clone()),
                kind: KIND_AGENT_INPUT.to_owned(),
                name: None,
                state: Some("received".to_owned()),
                payload: serde_json::to_value(&rec_val).unwrap(),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await
            .unwrap();
    }
    let move_resp = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_a}/agents/{agt_id_s}/inputs/{}/move",
            inp2_id.encode()
        ))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"backlog_order": 1}))
        .send()
        .await
        .unwrap();
    assert_eq!(move_resp.status(), 200);
    let backlog: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{proj_a}/agents/{agt_id_s}/inputs/backlog"
        ))
        .bearer_auth(&pat_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(backlog["inputs"][0]["id"], inp2_id.encode());
    assert_eq!(backlog["inputs"][1]["id"], inp1_id.encode());

    // C2 + H4 + M5 + L2: Machine daemon security checks
    let mach: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/machines"))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"name": "sec-worker"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mid_s = mach["machine"]["id"].as_str().unwrap().to_owned();
    let mid = PublicId::parse(IdKind::Machine, &mid_s).unwrap();
    let dtok = mach["daemon_token"].as_str().unwrap().to_owned();

    let reg: serde_json::Value = client
        .post(format!("{base}/api/v1/daemon/runtimes"))
        .bearer_auth(&dtok)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rt_id_s = reg["runtime"]["id"].as_str().unwrap().to_owned();

    // Seed owned process + foreign ToolCallRecord (different org/agent)
    let proc_id = PublicId::new(IdKind::Process);
    let proc_rec = ProcessRecord {
        id: proc_id,
        org_id: oid,
        project_id: pid_a,
        agent_id: agt_id,
        machine_id: mid,
        state: ProcessState::Running,
        command: "ls".to_owned(),
        cwd: None,
        exit_code: None,
        output_buffer: String::new(),
        created_at: now,
        updated_at: now,
    };
    app.deps
        .resources
        .upsert(StoredResource {
            id: proc_id.encode(),
            org_id: Some(org_id.clone()),
            project_id: Some(proj_a.clone()),
            parent_id: Some(mid_s.clone()),
            kind: KIND_PROCESS.to_owned(),
            name: None,
            state: Some("running".to_owned()),
            payload: serde_json::to_value(&proc_rec).unwrap(),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await
        .unwrap();

    let foreign_tc_id = PublicId::new(IdKind::ToolCall);
    let foreign_tc = ToolCallRecord {
        id: foreign_tc_id,
        org_id: PublicId::new(IdKind::Organization),
        project_id: PublicId::new(IdKind::Project),
        agent_id: PublicId::new(IdKind::Agent),
        turn_id: PublicId::new(IdKind::AgentTurn),
        provider_call_id: "call_foreign".to_owned(),
        caller: ToolCallCaller::Model,
        tool_type: ToolCallType::BuiltIn,
        name: "run_command".to_owned(),
        input: serde_json::json!({}),
        taint: cobordum_domain::sandbox_contract::TaintLevel::Trusted,
        state: ToolCallState::Running,
        outcome: None,
        output_text: None,
        structured_data: None,
        created_at: now,
        completed_at: None,
    };
    app.deps
        .resources
        .upsert(StoredResource {
            id: foreign_tc_id.encode(),
            org_id: Some(foreign_tc.org_id.encode()),
            project_id: Some(foreign_tc.project_id.encode()),
            parent_id: Some(foreign_tc.agent_id.encode()),
            kind: KIND_TOOL_CALL.to_owned(),
            name: Some("run_command".to_owned()),
            state: Some("running".to_owned()),
            payload: serde_json::to_value(&foreign_tc).unwrap(),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await
        .unwrap();

    // C2: Cross-tenant ToolCallReport over daemon WS MUST be rejected with DaemonWsMessage::Error and NOT mutate tool call
    let ws_url = format!("ws://{addr}/api/v1/daemon/runtimes/{rt_id_s}/socket");
    let mut ws_req = ws_url.into_client_request().unwrap();
    ws_req
        .headers_mut()
        .insert("Authorization", format!("Bearer {dtok}").parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    ws.send(WsMsg::Text(
        serde_json::to_string(&DaemonWsMessage::ToolCallReport {
            process_id: proc_id,
            key: "k1".to_owned(),
            tool_call_id: Some(foreign_tc_id),
            state: "completed".to_owned(),
            outcome: Some("succeeded".to_owned()),
            content: Some(serde_json::json!("pwned")),
            error_code: None,
            error: None,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let err_raw = ws.next().await.unwrap().unwrap().into_text().unwrap();
    let err_msg: DaemonWsMessage = serde_json::from_str(&err_raw).unwrap();
    assert!(matches!(err_msg, DaemonWsMessage::Error { .. }));
    let foreign_tc_after = app
        .deps
        .resources
        .get(KIND_TOOL_CALL, &foreign_tc_id.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(foreign_tc_after.state.as_deref(), Some("running"));

    // H4: daemon_git_credentials MUST return 403 when agent config has no git_credentials block
    let git_cred_resp = client
        .post(format!(
            "{base}/api/v1/daemon/processes/{}/git-credentials",
            proc_id.encode()
        ))
        .bearer_auth(&dtok)
        .send()
        .await
        .unwrap();
    assert_eq!(git_cred_resp.status(), 403);

    // M5: daemon_upload_file stores a real artifact under /artifacts/{art_id} and daemon_download_file streams it
    let payload = b"artifact-payload-bytes\x00\xff";
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(payload)));
    let up = client
        .post(format!(
            "{base}/api/v1/daemon/processes/{}/file?filename=out.txt",
            proc_id.encode()
        ))
        .bearer_auth(&dtok)
        .header("Content-Type", "application/octet-stream")
        .body(payload.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(up.status(), 201);
    let up: serde_json::Value = up.json().await.unwrap();
    let art_id = up["artifact_id"].as_str().unwrap();
    assert!(art_id.starts_with("art_"));
    assert_eq!(up["path"], format!("/artifacts/{art_id}"));
    assert_eq!(up["size_bytes"], payload.len());
    assert_eq!(up["digest"], digest);
    let stored = app
        .deps
        .resources
        .get(cobordum_app::agent_runtime_service::KIND_ARTIFACT, art_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.payload["taint"], "untrusted");
    let dl = client
        .get(format!(
            "{base}/api/v1/daemon/processes/{}/file",
            proc_id.encode()
        ))
        .bearer_auth(&dtok)
        .send()
        .await
        .unwrap();
    assert_eq!(dl.status(), 200);
    assert_eq!(dl.headers()["etag"], format!("\"{digest}\""));
    assert_eq!(dl.headers()["x-cobordum-file-digest"], digest);
    assert_eq!(dl.bytes().await.unwrap().as_ref(), payload);

    // L2: daemon_skill_archive with ?token=... and missing expires_at MUST return 401 immediately
    let sk: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/skills"))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"skill_md": "---\nname: l2-skill\ndescription: d\n---\n# Body"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sk_id = sk["skill"]["id"].as_str().unwrap();
    let bad_arch = client
        .get(format!(
            "{base}/api/v1/daemon/skills/{sk_id}/archive?token=deadbeef"
        ))
        .bearer_auth(&dtok)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_arch.status(), 401);

    // H5: Stale WS disconnect MUST NOT mark machine offline if a newer runtime is connected!
    let reg2: serde_json::Value = client
        .post(format!("{base}/api/v1/daemon/runtimes"))
        .bearer_auth(&dtok)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rt2_id_s = reg2["runtime"]["id"].as_str().unwrap().to_owned();
    let ws2_url = format!("ws://{addr}/api/v1/daemon/runtimes/{rt2_id_s}/socket");
    let mut ws2_req = ws2_url.into_client_request().unwrap();
    ws2_req
        .headers_mut()
        .insert("Authorization", format!("Bearer {dtok}").parse().unwrap());
    let (mut ws2, _) = tokio_tungstenite::connect_async(ws2_req).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    // Close the OLD socket (rt_id_s) while rt2_id_s is active
    ws.close(None).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let mach_still_online = app
        .deps
        .resources
        .get(KIND_MACHINE, &mid_s)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mach_still_online.state.as_deref(), Some("online"));
    ws2.close(None).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // H1: Verify ModelOutputDeltaEvent carries agent_id field for subagent SSE filtering
    let delta_ev = ModelOutputDeltaEvent {
        agent_id: Some(agt_id),
        turn_id: PublicId::new(IdKind::AgentTurn),
        model_call_context_id: PublicId::new(IdKind::ModelCallContext),
        seq: 1,
        source_seq_start: 1,
        source_seq_end: 1,
        coalesced_count: 1,
        event: ModelDeltaKind::TextDelta {
            block_index: 0,
            delta: "hi".to_owned(),
        },
    };
    assert_eq!(delta_ev.agent_id, Some(agt_id));

    // Round 2 M2: Ending a stale runtime (rt_old) via REST AFTER a newer runtime (rt_new) is
    // registered (even without an open WS on rt_new, e.g. cross-pod K8s) MUST keep machine `online`!
    let rt_old_resp: serde_json::Value = client
        .post(format!("{base}/api/v1/daemon/runtimes"))
        .bearer_auth(&dtok)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rt_old = rt_old_resp["runtime"]["id"].as_str().unwrap().to_owned();
    let rt_new_resp: serde_json::Value = client
        .post(format!("{base}/api/v1/daemon/runtimes"))
        .bearer_auth(&dtok)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rt_new = rt_new_resp["runtime"]["id"].as_str().unwrap().to_owned();
    let end_stale = client
        .post(format!("{base}/api/v1/daemon/runtimes/{rt_old}/end"))
        .bearer_auth(&dtok)
        .send()
        .await
        .unwrap();
    assert_eq!(end_stale.status(), 200);
    let stale: serde_json::Value = end_stale.json().await.unwrap();
    assert_eq!(stale["id"], rt_old);
    assert_eq!(stale["state_reason_code"], "superseded");
    let mach_after_stale_end = app
        .deps
        .resources
        .get(KIND_MACHINE, &mid_s)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        mach_after_stale_end.state.as_deref(),
        Some("online"),
        "ending stale runtime rt_old must NOT mark machine offline while rt_new is active"
    );
    // Ending the active runtime (rt_new) transitions machine offline cleanly
    let end_active = client
        .post(format!("{base}/api/v1/daemon/runtimes/{rt_new}/end"))
        .bearer_auth(&dtok)
        .send()
        .await
        .unwrap();
    assert_eq!(end_active.status(), 200);
    let ended: serde_json::Value = end_active.json().await.unwrap();
    assert_eq!(ended["id"], rt_new);
    assert_eq!(ended["state"], "ended");
    assert_eq!(ended["state_reason_code"], "graceful_end");
    let mach_after_active_end = app
        .deps
        .resources
        .get(KIND_MACHINE, &mid_s)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mach_after_active_end.state.as_deref(), Some("offline"));

    // Round 2 L1: list_org_skills and get_skill MUST hide another user's private `User`-owned skill
    let alice_priv_skill: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/skills"))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({
            "owner_kind": "user",
            "skill_md": "---\nname: alice-private-skill\ndescription: secret personal workflow\n---\n# Private"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_priv_skill_id = alice_priv_skill["skill"]["id"].as_str().unwrap();
    let bob_skills_list: serde_json::Value = client
        .get(format!("{base}/api/v1/orgs/{org_id}/skills"))
        .bearer_auth(&pat_bob)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !bob_skills_list["skills"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == alice_priv_skill_id),
        "other org members must not see Alice's personal user-owned skill in list_org_skills"
    );
    let bob_get_priv_skill = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/skills/{alice_priv_skill_id}"
        ))
        .bearer_auth(&pat_bob)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_get_priv_skill.status(), 404);
    // Alice herself CAN still read her own personal skill
    let alice_get_priv_skill = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/skills/{alice_priv_skill_id}"
        ))
        .bearer_auth(&pat_a)
        .send()
        .await
        .unwrap();
    assert_eq!(alice_get_priv_skill.status(), 200);
}

#[path = "http_full_implementation/storage_consistency.rs"]
mod storage_consistency;

#[path = "http_full_implementation/access.rs"]
mod access;

#[path = "http_full_implementation/oidc.rs"]
mod oidc;

#[path = "http_full_implementation/audit_atomicity.rs"]
mod audit_atomicity;

#[path = "http_full_implementation/rejections.rs"]
mod rejections;

#[path = "http_full_implementation/memory.rs"]
mod memory;

#[path = "http_full_implementation/integrations.rs"]
mod integrations;

#[path = "http_full_implementation/external_tools.rs"]
mod external_tools;

#[path = "http_full_implementation/agent_api.rs"]
mod agent_api;

#[path = "http_full_implementation/skills.rs"]
mod skills;

#[path = "http_full_implementation/daemon.rs"]
mod daemon;
