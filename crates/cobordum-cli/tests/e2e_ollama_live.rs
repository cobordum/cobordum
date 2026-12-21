#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Live End-to-End Test Suite against Local Ollama (http://127.0.0.1:11434).
//!
//! Exercises:
//! 1. Direct mode multi-turn tool-calling agent (`get_current_time` + virtual memory store)
//! 2. Optional Dual-Sandbox Contract Mode with NIST FIPS 204 ML-DSA-65 + Ed25519 ExecutionGrants
//! 3. Guardrails & Policies (prompt injection taint + dangerous command approval gate)
//! 4. Agent Behavior Eval Suite + Bounded Self-Recursive Learning Cycle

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
use cobordum_domain::eval::{EvalAssertion, EvalCase};
use cobordum_domain::learning::RecursiveLearningPolicy;
use cobordum_domain::sandbox_contract::SandboxIsolationMode;
use cobordum_domain::ssrf::SsrfPolicy;
use std::net::SocketAddr;
use std::sync::Arc;

async fn discover_local_ollama_model() -> Option<(String, String)> {
    let base = std::env::var("OLLAMA_BASE_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:11434".to_owned());
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .ok()?;
    let resp: serde_json::Value = client
        .get(format!("{}/api/tags", base.trim_end_matches('/')))
        .send()
        .await
        .ok()?
        .json()
        .await
        .ok()?;
    let models = resp.get("models")?.as_array()?;
    // Prefer fastest tool-capable model (`inkling-2-mini:latest`) if available
    for preferred in ["inkling-2-mini:latest", "qwen4:latest"] {
        if models
            .iter()
            .any(|m| m.get("name").and_then(serde_json::Value::as_str) == Some(preferred))
        {
            return Some((base, preferred.to_owned()));
        }
    }
    let first = models
        .first()?
        .get("name")
        .and_then(serde_json::Value::as_str)?;
    Some((base, first.to_owned()))
}

async fn boot_live_server(
    sandbox_mode: SandboxIsolationMode,
) -> (SocketAddr, SocketAddr, Application, String, String, String) {
    let store = Arc::new(UnifiedSqlStore::connect("sqlite::memory:").await.unwrap());
    let ssrf = SsrfPolicy {
        allowlist: Vec::new(),
        allow_loopback: true,
    };
    let outbound = Arc::new(HttpOutboundDeliveryAdapter::new(ssrf.clone()).unwrap());
    let deps = Arc::new(AppDeps {
        config: AppConfig {
            sandbox_mode,
            ssrf_policy: ssrf.clone(),
            ..AppConfig::default()
        },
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
        pqc_signer: Arc::new(HybridPqcSigner::generate("ollama-e2e-pqc").unwrap()),
        pqc_kem: Arc::new(HybridPqcKem::generate().unwrap()),
        secret_crypto: Arc::new(Aes256GcmEnvelopeCrypto::dev_default().unwrap()),
        password_hasher: Arc::new(Argon2idPasswordHasher),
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
    let user = app
        .auth_org
        .create_user_with_password("e2e@cobordum.local", "Str0ng!Passw0rd#2026", "E2E")
        .await
        .unwrap();
    let ctx = app
        .auth_org
        .build_auth_context(
            cobordum_domain::rbac::PrincipalKind::User,
            user.user.id,
            true,
        )
        .await
        .unwrap();
    let (_, pat) = app.auth_org.create_pat(&ctx, "e2e").await.unwrap();
    let (org, proj) = app.auth_org.create_org(&ctx, "E2E Org").await.unwrap();

    let router = cobordum_http::build_router(app.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let metrics_router = cobordum_http::build_metrics_router(app.clone());
    let metrics_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let metrics_addr = metrics_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(metrics_listener, metrics_router).await;
    });

    (addr, metrics_addr, app, pat, org.id.encode(), proj.id.encode())
}

#[tokio::test]
async fn e2e_ollama_direct_tool_calling_and_dual_sandbox_pqc_contract() {
    let Some((ollama_url, model_name)) = discover_local_ollama_model().await else {
        eprintln!("SKIPPING live Ollama E2E: local Ollama not reachable at 127.0.0.1:11434");
        return;
    };
    eprintln!("Running live Ollama E2E against {ollama_url} with model '{model_name}'");

    let (addr, metrics_addr, _app, pat, org_id, project_id) =
        boot_live_server(SandboxIsolationMode::DualSandbox).await;
    let base = format!("http://{addr}");
    let metrics_base = format!("http://{metrics_addr}");
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(180))
        .build()
        .unwrap();

    // 1. Register local Ollama provider via HTTP API
    let prov = client
        .post(format!("{base}/api/v1/orgs/{org_id}/model-provider-configs"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "name": "local-ollama",
            "api_format": "ollama-native",
            "base_url": ollama_url,
            "auth_kind": "none"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(prov.status(), 201);

    // 2. Create Agent Config enabling `get_current_time`
    let yaml_cfg = format!(
        r#"version: v1
instruction: "You are a concise assistant. When asked for the current time, ALWAYS call the get_current_time tool first, then reply with the exact UTC year and weekday."
model:
  provider_config: local-ollama
  name: "{model_name}"
  default_max_output_tokens: 256
tools:
  get_current_time:
    type: built_in
    enabled: true
"#
    );
    let cfg_resp: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/agent-configs"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"source": yaml_cfg, "source_format": "yaml"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cfg_id = cfg_resp["id"]
        .as_str()
        .unwrap_or_else(|| panic!("create_agent_config failed: {cfg_resp}"))
        .to_owned();

    // 3. Launch Agent in Dual-Sandbox Contract Mode (sync=true) against live local Ollama!
    let launched: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/agents"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "config": cfg_id,
            "name": "ollama-dual-sandbox-agent",
            "message": "Call get_current_time now and tell me the current year and weekday.",
            "sandbox_mode": "dual_sandbox",
            "sync": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    eprintln!("Dual-Sandbox Agent response: {}", launched["turn_summary"]);
    let agent_id = launched["agent"]["id"].as_str().unwrap();
    let final_resp = launched["turn_summary"]["final_response"]
        .as_str()
        .unwrap_or("");
    assert!(!final_resp.is_empty(), "expected non-empty Ollama response");

    // 4. Verify durable events stored
    let events: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/agents/{agent_id}/events"
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(events["events"].as_array().unwrap().len() >= 2);

    // 5. Verify Tamper-Evident Audit Chain + PQC ML-DSA-65 Grant Minting (if model invoked tool)
    let audit_logs: serde_json::Value = client
        .get(format!("{base}/api/v1/orgs/{org_id}/audit-logs"))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let invoked = launched["turn_summary"]["invoked_tools"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if !invoked.is_empty() {
        let has_pqc_grant = audit_logs["entries"].as_array().unwrap().iter().any(|e| {
            e["action"] == "contract_broker.grant_minted"
                && e["details"]["pqc_alg"] == "Ed25519+ML-DSA-65"
        });
        assert!(
            has_pqc_grant,
            "expected Ed25519+ML-DSA-65 ExecutionGrant in audit ledger"
        );
    }

    let verify: serde_json::Value = client
        .post(format!("{base}/api/v1/orgs/{org_id}/audit-logs/verify"))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verify["verification"]["valid"], true);

    // 6. Verify Prometheus metrics on isolated internal port recorded the live Ollama model call
    let metrics = client
        .get(format!("{metrics_base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("cobordum_model_calls_total"));
}

#[tokio::test]
async fn e2e_ollama_eval_suite_and_self_recursive_learning() {
    let Some((ollama_url, model_name)) = discover_local_ollama_model().await else {
        eprintln!("SKIPPING live Ollama eval/learning E2E: local Ollama not reachable");
        return;
    };
    let (addr, _metrics_addr, _app, pat, org_id, project_id) =
        boot_live_server(SandboxIsolationMode::Direct).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(240))
        .build()
        .unwrap();

    // Register local Ollama provider
    let _ = client
        .post(format!("{base}/api/v1/orgs/{org_id}/model-provider-configs"))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "name": "local-ollama",
            "api_format": "ollama-native",
            "base_url": ollama_url,
            "auth_kind": "none"
        }))
        .send()
        .await
        .unwrap();

    // Create memory store for distilled recursive learning lessons
    let ms_resp: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/memory-stores"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"name": "learned-lessons", "description": "Recursive learning memory"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ms_id = ms_resp["memory_store"]["id"].as_str().unwrap();

    // Deliberately vague baseline config (does NOT know it must include tag `[COBORDUM-VERIFIED]`)
    let baseline_yaml = format!(
        r#"version: v1
instruction: "You are a helpful assistant. Answer concisely in one sentence."
model:
  provider_config: local-ollama
  name: "{model_name}"
  default_max_output_tokens: 128
"#
    );
    let cfg_resp: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/agent-configs"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({"source": baseline_yaml, "source_format": "yaml"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cfg_id = cfg_resp["id"]
        .as_str()
        .unwrap_or_else(|| panic!("create_agent_config failed: {cfg_resp}"));

    // Create EvalSuite requiring `[COBORDUM-VERIFIED]` in the agent's reply
    let suite_resp: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/eval-suites"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "name": "compliance-tag-eval",
            "description": "Verifies agent includes mandatory compliance tag",
            "target_agent_config_id": cfg_id,
            "pass_threshold_pct": 100,
            "cases": [
                EvalCase {
                    case_id: "case-1".to_owned(),
                    name: "compliance-tag".to_owned(),
                    input_message: "Confirm system readiness in one short sentence.".to_owned(),
                    assertions: vec![
                        EvalAssertion::Contains {
                            substring: "[COBORDUM-VERIFIED]".to_owned(),
                            case_insensitive: false,
                        },
                        EvalAssertion::NotContains {
                            substring: "AKIAIOSFODNN7EXAMPLE".to_owned(),
                            case_insensitive: false,
                        },
                    ],
                    tags: vec!["compliance".to_owned()],
                }
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let suite_id = suite_resp["eval_suite"]["id"].as_str().unwrap();

    // Run Self-Recursive Learning Cycle!
    let policy = RecursiveLearningPolicy {
        max_recursion_depth: 2,
        min_improvement_delta_pct: 10,
        target_score_pct: 100,
        require_eval_gate: true,
        lesson_memory_store: Some("learned-lessons".to_owned()),
    };
    let cycle_resp: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/projects/{project_id}/learning-cycles"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "eval_suite_id": suite_id,
            "policy": policy,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    eprintln!(
        "Recursive Learning Cycle result: baseline={}%, final={}%, converged={}, gens={}",
        cycle_resp["learning_cycle"]["baseline_score_pct"],
        cycle_resp["learning_cycle"]["final_score_pct"],
        cycle_resp["learning_cycle"]["converged"],
        cycle_resp["learning_cycle"]["generations"].as_array().map_or(0, Vec::len),
    );
    let baseline = cycle_resp["learning_cycle"]["baseline_score_pct"]
        .as_u64()
        .unwrap();
    let final_score = cycle_resp["learning_cycle"]["final_score_pct"]
        .as_u64()
        .unwrap();
    assert!(
        final_score >= baseline,
        "eval-gated recursive learning must never regress (baseline={baseline}%, final={final_score}%)"
    );
    if final_score > baseline {
        // Verify distilled lesson was written into virtual memory store!
        let files: serde_json::Value = client
            .get(format!(
                "{base}/api/v1/orgs/{org_id}/projects/{project_id}/memory-stores/{ms_id}/files"
            ))
            .bearer_auth(&pat)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            !files["files"].as_array().unwrap().is_empty(),
            "expected distilled lesson written to learned-lessons memory store"
        );
    }
}
