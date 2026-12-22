#![allow(clippy::unwrap_used, clippy::expect_used)]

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
use cobordum_app::context::{AppConfig, AppDeps};
use cobordum_domain::sandbox_contract::SandboxIsolationMode;
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_ports::mcp::MCP_PROTOCOL_LATEST;
use regex::Regex;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

async fn spawn_test_server(
    sandbox_mode: SandboxIsolationMode,
) -> (SocketAddr, SocketAddr, Application) {
    let store = Arc::new(UnifiedSqlStore::connect("sqlite::memory:").await.unwrap());
    let ssrf = SsrfPolicy {
        allowlist: Vec::new(),
        allow_loopback: true,
    };
    let outbound = Arc::new(HttpOutboundDeliveryAdapter::new(ssrf.clone()).unwrap());
    let config = AppConfig {
        sandbox_mode,
        ssrf_policy: ssrf.clone(),
        ..AppConfig::default()
    };
    let deps = Arc::new(AppDeps {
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
        pqc_signer: Arc::new(HybridPqcSigner::generate("test-pqc-sig").unwrap()),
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
    });
    let app = Application::new(deps);
    let api_router = cobordum_http::build_router(app.clone());
    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(api_listener, api_router).await;
    });

    let metrics_router = cobordum_http::build_metrics_router(app.clone());
    let metrics_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let metrics_addr = metrics_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(metrics_listener, metrics_router).await;
    });

    (api_addr, metrics_addr, app)
}

#[tokio::test]
async fn full_platform_http_rbac_pqc_mcp_memory_audit_integration() {
    let (addr, metrics_addr, app) = spawn_test_server(SandboxIsolationMode::Direct).await;
    let base = format!("http://{addr}");
    let metrics_base = format!("http://{metrics_addr}");
    let client = reqwest::Client::new();

    // 1. Health, Readiness, Metrics, OpenAPI, PQC Keys
    let h = client.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(h.status(), 200);
    let r: serde_json::Value = client
        .get(format!("{base}/readyz"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["status"], "ready");
    assert_eq!(r["pqc_signer"], "Ed25519+ML-DSA-65");
    assert_eq!(r["pqc_kem"], "X25519+ML-KEM-768");

    let pqc: serde_json::Value = client
        .get(format!("{base}/api/v1/pqc/public-keys"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pqc["signature"]["algorithm"], "Ed25519+ML-DSA-65");
    assert_eq!(pqc["kem"]["algorithm"], "X25519+ML-KEM-768");

    // 2. Create User A & User B, mint PATs
    let user_a = app
        .auth_org
        .create_user_with_password("alice@example.com", "Str0ng!Passw0rd#2026", "Alice")
        .await
        .unwrap();
    let ctx_a = app
        .auth_org
        .build_auth_context(
            cobordum_domain::rbac::PrincipalKind::User,
            user_a.user.id,
            true,
        )
        .await
        .unwrap();
    let (_, pat_a) = app.auth_org.create_pat(&ctx_a, "alice-cli").await.unwrap();

    let user_b = app
        .auth_org
        .create_user_with_password("bob@example.com", "Str0ng!Passw0rd#2026", "Bob")
        .await
        .unwrap();
    let ctx_b = app
        .auth_org
        .build_auth_context(
            cobordum_domain::rbac::PrincipalKind::User,
            user_b.user.id,
            true,
        )
        .await
        .unwrap();
    let (_, pat_b) = app.auth_org.create_pat(&ctx_b, "bob-cli").await.unwrap();

    // 3. Create Org & Project as Alice
    let org_resp: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs"))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"name": "Acme AI"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let org_id = org_resp["organization"]["id"].as_str().unwrap().to_owned();
    let project_id = org_resp["default_project"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(org_id.starts_with("org_"));
    assert!(project_id.starts_with("proj_"));

    // 4. Cross-Tenant Isolation: Bob MUST get 403 on Alice's org
    let cross_tenant = client
        .get(format!("{base}/api/v1/orgs/{org_id}/projects"))
        .bearer_auth(&pat_b)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_tenant.status(), 403);

    // 5. Org API Key cannot be assigned Owner role (400)
    let bad_key = client
        .post(format!("{base}/api/v1/orgs/{org_id}/api-keys"))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"name": "bad", "role": "owner"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_key.status(), 400);

    // 6. Secrets: encrypted at rest, plaintext NEVER returned over HTTP
    let sec_resp: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/secrets"))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({
            "name": "openai-prod",
            "kind": "generic",
            "owner_kind": "org",
            "payload": {"value": "sk-super-secret-do-not-leak"}
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!sec_resp.to_string().contains("sk-super-secret-do-not-leak"));

    // 7. Virtual Memory Store + Strict CAS optimistic concurrency
    let ms_resp: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/memory-stores"
        ))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"name": "knowledge-base", "description": "Shared memory"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ms_id = ms_resp["memory_store"]["id"].as_str().unwrap();

    let w1: serde_json::Value = client
        .put(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/memory-stores/{ms_id}/file?path=docs/readme.md"
        ))
        .bearer_auth(&pat_a)
        .body("version 1")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let digest1 = w1["digest"].as_str().unwrap();

    // Overwriting without expected_digest MUST return 409 expected_digest_required
    let w2_conflict = client
        .put(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/memory-stores/{ms_id}/file?path=docs/readme.md"
        ))
        .bearer_auth(&pat_a)
        .body("version 2")
        .send()
        .await
        .unwrap();
    assert_eq!(w2_conflict.status(), 409);

    // Overwriting WITH expected_digest succeeds
    let w2_ok = client
        .put(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/memory-stores/{ms_id}/file?path=docs/readme.md&expected_digest={digest1}"
        ))
        .bearer_auth(&pat_a)
        .body("version 2")
        .send()
        .await
        .unwrap();
    assert_eq!(w2_ok.status(), 200);

    // 8. OTel Exporter Braintrust protobuf-only validation
    let bad_otel = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/otel-exporters"
        ))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({
            "name": "bt",
            "endpoint_url": "https://api.braintrust.dev/otel/v1/traces",
            "variant": "braintrust",
            "encoding": "json"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_otel.status(), 400);

    // 9. Cobordum `/mcp` JSON-RPC 2.0 server exposes all 75 tools
    let mcp_list: serde_json::Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tools = mcp_list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 75, "expected exact 75 Cobordum /mcp tools");

    // Exercise the real transport in both directions. A request accepted by
    // one half of a mock pair is insufficient evidence of interoperability.
    let mcp_url = format!("{base}/mcp");
    let authorization = format!("Bearer {pat_a}");
    let mcp = &app.deps.mcp_client;
    let discovery = mcp
        .discover_server(&mcp_url, Some(&authorization))
        .await
        .unwrap();
    assert_eq!(
        discovery.protocol_version.as_deref(),
        Some(MCP_PROTOCOL_LATEST)
    );
    assert_eq!(discovery.server_info.unwrap().name, "cobordum");
    assert_eq!(discovery.tools.len(), tools.len());
    let who = mcp
        .call_tool(
            &mcp_url,
            Some(&authorization),
            "whoami",
            serde_json::json!({}),
        )
        .await
        .unwrap();
    assert!(!who.is_error);
    let identity: serde_json::Value =
        serde_json::from_str(who.content[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(identity["principal_id"], user_a.user.id.encode());

    // 10. Machine + Daemon Bootstrap + Runtime Registration
    let mach: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/machines"))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"name": "dev-laptop"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let daemon_tok = mach["daemon_token"].as_str().unwrap();
    let boot = client
        .post(format!("{base}/api/v1/daemon/bootstrap"))
        .bearer_auth(daemon_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(boot.status(), 200);

    // 11. Tamper-Evident Audit Chain + PQC ML-DSA-65 Signed Checkpoint Verification
    let verify: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/audit-logs/verify"))
        .bearer_auth(&pat_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verify["verification"]["valid"], true);
    assert!(verify["verification"]["entries_checked"].as_u64().unwrap() >= 4);
    assert!(
        verify["checkpoint"]["hybrid_signature_b64"]
            .as_str()
            .is_some()
    );

    // 12. Isolated internal `/metrics` port + W3C traceparent + zero public `/metrics` exposure
    let health_resp = client.get(format!("{base}/healthz")).send().await.unwrap();
    assert!(
        health_resp.headers().contains_key("traceparent"),
        "every HTTP response must propagate W3C traceparent header"
    );
    let public_metrics = client.get(format!("{base}/metrics")).send().await.unwrap();
    assert_eq!(
        public_metrics.status(),
        404,
        "/metrics MUST NOT be exposed on the public API listener"
    );
    let internal_health = client
        .get(format!("{metrics_base}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(internal_health.status(), 200);
    let internal_ready = client
        .get(format!("{metrics_base}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(internal_ready.status(), 200);
    let metrics_text = client
        .get(format!("{metrics_base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_text.contains("cobordum_audit_entries_total"));
    assert!(metrics_text.contains("cobordum_http_requests_total"));

    // 13. Adversarial Security & Feature Regression Suite:
    // 13a. MachineDaemon token MUST get 403 on org secrets and org projects (zero org auth!)
    let daemon_sec = client
        .get(format!("{base}/api/v1/orgs/{org_id}/secrets"))
        .bearer_auth(daemon_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(daemon_sec.status(), 403);
    let daemon_proj = client
        .get(format!("{base}/api/v1/orgs/{org_id}/projects"))
        .bearer_auth(daemon_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(daemon_proj.status(), 403);

    // 13b. Cross-tenant IDOR protection: Bob creates his own org & tries to access Alice's secret & memory store via Bob's org/project URL
    let bob_org_resp: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs"))
        .bearer_auth(&pat_b)
        .json(&serde_json::json!({"name": "Bob Corp"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_org_id = bob_org_resp["organization"]["id"].as_str().unwrap();
    let bob_proj_id = bob_org_resp["default_project"]["id"].as_str().unwrap();
    let alice_sec_id = sec_resp["secret"]["id"].as_str().unwrap();

    let idor_secret = client
        .get(format!(
            "{base}/api/v1/orgs/{bob_org_id}/secrets/{alice_sec_id}"
        ))
        .bearer_auth(&pat_b)
        .send()
        .await
        .unwrap();
    assert_eq!(
        idor_secret.status(),
        404,
        "cross-tenant secret IDOR must return 404"
    );

    let idor_ms = client
        .get(format!(
            "{base}/api/v1/orgs/{bob_org_id}/projects/{bob_proj_id}/memory-stores/{ms_id}/file?path=docs/readme.md"
        ))
        .bearer_auth(&pat_b)
        .send()
        .await
        .unwrap();
    assert_eq!(
        idor_ms.status(),
        404,
        "cross-tenant memory file IDOR must return 404"
    );

    // 13c. Secret version rotation increments active_version and never leaks plaintext
    let rot_resp: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/secrets/{alice_sec_id}/versions"
        ))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"payload": {"value": "sk-rotated-v2-secret"}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rot_resp["secret"]["current_version_number"], 2);
    assert!(!rot_resp.to_string().contains("sk-rotated-v2-secret"));

    // 13d. Last-owner removal MUST fail with 409 Conflict
    let remove_last_owner = client
        .delete(format!(
            "{base}/api/v1/orgs/{org_id}/members/{}",
            user_a.user.id.encode()
        ))
        .bearer_auth(&pat_a)
        .send()
        .await
        .unwrap();
    assert_eq!(remove_last_owner.status(), 409);

    // 13e. Real Invitation workflow: Alice invites Bob -> Bob accepts -> Bob can now read Alice's org!
    let inv_resp: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/invitations"))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"email": "bob@example.com", "role": "member"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let inv_id = inv_resp["invitation"]["id"].as_str().unwrap();
    let acc = client
        .post(format!("{base}/api/v1/invitations/{inv_id}/accept"))
        .bearer_auth(&pat_b)
        .send()
        .await
        .unwrap();
    assert_eq!(acc.status(), 200);
    let bob_can_read = client
        .get(format!("{base}/api/v1/orgs/{org_id}/projects"))
        .bearer_auth(&pat_b)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_can_read.status(), 200);

    // 13f. PATCH memory store persists updated description
    let patched_ms: serde_json::Value = client
        .patch(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/memory-stores/{ms_id}"
        ))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"description": "Updated KB description"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        patched_ms["memory_store"]["description"],
        "Updated KB description"
    );

    // 13g. /mcp agents_get enforces strict tenant isolation (Bob is member without project access -> denied!)
    let alice_cfg: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/agent-configs"
        ))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({
            "source_format": "yaml",
            "source": "model:\n  provider_config: local-ollama\n  name: inkling-2-mini:latest\ninstruction: test\n"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cfg_id = alice_cfg["id"].as_str().unwrap();
    let alice_agt: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/agents"
        ))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"config": cfg_id, "name": "secret-agent"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let agt_id = alice_agt["agent"]["id"].as_str().unwrap();
    let bob_mcp_get: serde_json::Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth(&pat_b)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "agents_get", "arguments": {"agent_id": agt_id}}
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        bob_mcp_get["result"]["isError"], true,
        "Bob without project access MUST be denied on /mcp agents_get: {bob_mcp_get}"
    );
    assert!(
        bob_mcp_get["result"]["structuredContent"]["error"]
            .as_str()
            .unwrap_or("")
            .contains("forbidden"),
        "expected forbidden error message: {bob_mcp_get}"
    );

    // 14. P0/P1 Hardening Regression Tests:
    // 14a. P0-1: Bob (Owner of Bob Corp) MUST NOT be able to mint a daemon token for Alice's machine!
    let alice_mach_id = mach["machine"]["id"].as_str().unwrap();
    let hijack_daemon = client
        .post(format!(
            "{base}/api/v1/orgs/{bob_org_id}/machines/{alice_mach_id}/daemon-tokens"
        ))
        .bearer_auth(&pat_b)
        .send()
        .await
        .unwrap();
    assert_eq!(
        hijack_daemon.status(),
        404,
        "cross-tenant daemon token minting must return 404"
    );

    // 14b. P0-4: Project role grant + revocation actually revokes Bob's access!
    let grant_proj = client
        .put(format!(
            "{base}/api/v1/orgs/{org_id}/members/{}/projects/{project_id}",
            user_b.user.id.encode()
        ))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"role": "viewer"}))
        .send()
        .await
        .unwrap();
    assert_eq!(grant_proj.status(), 204);
    let bob_can_see_agent = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/agents/{agt_id}"
        ))
        .bearer_auth(&pat_b)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_can_see_agent.status(), 200);

    let revoke_proj = client
        .delete(format!(
            "{base}/api/v1/orgs/{org_id}/members/{}/projects/{project_id}",
            user_b.user.id.encode()
        ))
        .bearer_auth(&pat_a)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_proj.status(), 204);
    let bob_after_revoke = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/agents/{agt_id}"
        ))
        .bearer_auth(&pat_b)
        .send()
        .await
        .unwrap();
    assert_eq!(
        bob_after_revoke.status(),
        403,
        "revoked member must immediately lose project access"
    );

    // 14c. P1-2: Plain Org Member (Bob) MUST get 403 on org secrets list and sees 0 agents in org list without project role
    let bob_org_secrets = client
        .get(format!("{base}/api/v1/orgs/{org_id}/secrets"))
        .bearer_auth(&pat_b)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_org_secrets.status(), 403);
    let bob_org_agents: serde_json::Value = client
        .get(format!("{base}/api/v1/orgs/{org_id}/agents"))
        .bearer_auth(&pat_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        bob_org_agents["agents"].as_array().unwrap().len(),
        0,
        "org member without project grant must see 0 project agents"
    );

    // 14d. P1-3: PATCH org API key preserves bearer token auth hash & updates mirrored role
    let key_resp: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/api-keys"))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"name": "ci-bot", "role": "admin"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key_id = key_resp["api_key"]["id"].as_str().unwrap();
    let key_tok = key_resp["token"].as_str().unwrap();
    let patch_key = client
        .patch(format!("{base}/api/v1/orgs/{org_id}/api-keys/{key_id}"))
        .bearer_auth(&pat_a)
        .json(&serde_json::json!({"name": "ci-bot-renamed", "role": "member"}))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_key.status(), 200);
    // Token MUST still authenticate (hash not corrupted!) AND now have downgraded `member` role (403 on org secrets!)
    let key_list_projects = client
        .get(format!("{base}/api/v1/orgs/{org_id}/projects"))
        .bearer_auth(key_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(key_list_projects.status(), 200);
    let key_org_secrets = client
        .get(format!("{base}/api/v1/orgs/{org_id}/secrets"))
        .bearer_auth(key_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(
        key_org_secrets.status(),
        403,
        "downgraded org API key must reflect member role immediately"
    );

    // 14e. SSE stream emits standard proxy-agnostic unbuffered headers (zero Nginx annotations needed)
    let sse_resp = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/agents/{agt_id}/events/stream"
        ))
        .bearer_auth(&pat_a)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), 200);
    assert_eq!(
        sse_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-cache, no-transform")
    );
    assert_eq!(
        sse_resp
            .headers()
            .get("x-accel-buffering")
            .and_then(|v| v.to_str().ok()),
        Some("no")
    );
}

#[test]
fn openapi_and_versioned_routes_match_in_both_directions() {
    // All v1 route definitions have the literal Axum form:
    // .route("/path", get(handler).post(other_handler))
    // A terminal .layer(...) may enforce a route-specific body limit.
    // Reject unparsed registrations so changing the router's structure
    // cannot silently remove coverage.
    let routes = include_str!("../../cobordum-http/src/routes.rs")
        .split_once("let v1 = Router::new()")
        .unwrap()
        .1
        .split_once("let cors_layer")
        .unwrap()
        .0;
    let route = Regex::new(
        r#"\.route\(\s*"([^"]+)",\s*((?:\.?\w+\(\w+\))+)(?:\s*\.layer\([\w:]+\(\w+(?:\s*\*\s*\w+)*\)\))?\s*,?\s*\)"#,
    )
    .unwrap();
    let method = Regex::new(r"(\w+)\(\w+\)").unwrap();
    let mut implemented = BTreeSet::new();
    let mut count = 0;
    for captures in route.captures_iter(routes) {
        count += 1;
        for verb in method.captures_iter(&captures[2]) {
            assert!(implemented.insert((captures[1].to_owned(), verb[1].to_owned())));
        }
    }
    assert_eq!(
        count,
        routes.matches(".route(").count(),
        "unparsed v1 route"
    );
    let schema: serde_json::Value =
        serde_yaml::from_str(include_str!("../../../api/openapi/openapi.yaml")).unwrap();
    let mut documented = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for (path, item) in schema["paths"].as_object().unwrap() {
        for verb in [
            "get", "post", "put", "delete", "patch", "options", "trace", "head",
        ] {
            if let Some(operation) = item.get(verb) {
                let id = operation["operationId"].as_str().unwrap();
                assert!(ids.insert(id), "duplicate operation ID {id}");
                documented.insert((path.clone(), verb.to_owned()));
            }
        }
    }
    assert_eq!(
        documented, implemented,
        "versioned HTTP method or path drift"
    );
    assert!(documented.len() >= 231, "unexpected loss of v1 API surface");
}

#[test]
fn documented_error_codes_round_trip_and_match_http_status_class() {
    use cobordum_domain::error::ErrorCode;
    use std::collections::BTreeSet;

    let schema: serde_json::Value =
        serde_yaml::from_str(include_str!("../../../api/openapi/openapi.yaml")).unwrap();
    let definitions = &schema["components"]["schemas"];
    let mut known = BTreeSet::new();
    let mut client = BTreeSet::new();
    let mut server = BTreeSet::new();
    for value in definitions["ErrorCode"]["enum"].as_array().unwrap() {
        let code: ErrorCode = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(&serde_json::to_value(code).unwrap(), value);
        let name = value.as_str().unwrap();
        assert!(known.insert(name), "duplicate error code {name}");
        match code.http_status() {
            400..500 => client.insert(name),
            500..600 => server.insert(name),
            status => panic!("unexpected error status {status}"),
        };
    }
    for (definition, expected) in [
        (&definitions["Error"]["properties"]["code"], known),
        (&definitions["ClientErrorCode"], client),
        (&definitions["ServerErrorCode"], server),
    ] {
        let codes = definition["x-extensible-enum"].as_array().unwrap();
        assert_eq!(codes.len(), expected.len());
        let documented: BTreeSet<_> = codes.iter().map(|value| value.as_str().unwrap()).collect();
        assert_eq!(documented, expected);
    }
}
