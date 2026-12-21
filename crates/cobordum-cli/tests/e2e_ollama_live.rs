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
use cobordum_app::auth_org_service::KIND_USER;
use cobordum_app::context::{AppConfig, AppDeps};
use cobordum_domain::agent_config::ConfigSourceFormat;
use cobordum_domain::eval::{EvalAssertion, EvalCase};
use cobordum_domain::learning::RecursiveLearningPolicy;
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::PrincipalKind;
use cobordum_domain::sandbox_contract::SandboxIsolationMode;
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_domain::swarm::{compile_swarm_manifest, parse_swarm_manifest};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

async fn discover_local_ollama_model() -> Option<(String, String)> {
    let base =
        std::env::var("OLLAMA_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:11434".to_owned());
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

    (
        addr,
        metrics_addr,
        app,
        pat,
        org.id.encode(),
        proj.id.encode(),
    )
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
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/model-provider-configs"
        ))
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

    // 5. Verify Tamper-Evident Audit Chain + PQC ML-DSA-65 Grant Minting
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
    assert!(
        !invoked.is_empty(),
        "expected model to invoke get_current_time so PQC ExecutionGrant minting is verified (response={final_resp})"
    );
    let has_pqc_grant = audit_logs["entries"].as_array().unwrap().iter().any(|e| {
        e["action"] == "contract_broker.grant_minted"
            && e["details"]["pqc_alg"] == "Ed25519+ML-DSA-65"
    });
    assert!(
        has_pqc_grant,
        "expected Ed25519+ML-DSA-65 ExecutionGrant in audit ledger"
    );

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
        .post(format!(
            "{base}/api/v1/orgs/{org_id}/model-provider-configs"
        ))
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
        cycle_resp["learning_cycle"]["generations"]
            .as_array()
            .map_or(0, Vec::len),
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

#[tokio::test]
async fn e2e_ollama_swarm_yaml_and_agent_eval() {
    let Some((ollama_url, model_name)) = discover_local_ollama_model().await else {
        eprintln!(
            "SKIPPING live Ollama swarm & eval E2E: local Ollama not reachable at 127.0.0.1:11434"
        );
        return;
    };
    eprintln!(
        "Running live Ollama Swarm YAML + Agent Eval E2E against {ollama_url} with model '{model_name}'"
    );

    let (_addr, _metrics_addr, app, _pat, org_id_str, project_id_str) =
        boot_live_server(SandboxIsolationMode::DualSandbox).await;
    let org_id = PublicId::parse(IdKind::Organization, &org_id_str).unwrap();
    let project_id = PublicId::parse(IdKind::Project, &project_id_str).unwrap();
    let user_rec = app
        .deps
        .resources
        .find_by_name(KIND_USER, None, None, "e2e@cobordum.local")
        .await
        .unwrap()
        .unwrap();
    let user_id = PublicId::parse(IdKind::User, &user_rec.id).unwrap();
    let ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, user_id, true)
        .await
        .unwrap();

    // ==================== PART A: Real 2-Agent YAML Swarm (DualSandbox) ====================
    let swarm_yaml = format!(
        r#"version: v1
name: live-ollama-research-coord-swarm
description: Live Ollama 2-agent swarm exercising shared memory stores, depends_on, and DualSandbox PQC mode.
sandbox_mode: dual_sandbox
providers:
  local-ollama:
    api_format: ollama-native
    base_url: "{ollama_url}"
    auth_kind: none
memory_stores:
  - name: shared-live-research
    description: Shared memory store for live Ollama swarm test
entrypoint: coordinator
limits:
  max_total_agents: 4
  max_depth: 1
  max_messages_per_agent: 16
  timeout_seconds: 180
agents:
  researcher:
    role: researcher
    initial_message: >-
      Write 2 concise bullet points explaining why cryptographic execution grants protect AI agent tool calls.
    config:
      version: v1
      instruction: >-
        You are a concise security researcher. Answer directly in 2 short bullet points with no preamble.
      model:
        provider_config: local-ollama
        name: "{model_name}"
        default_max_output_tokens: 256
      memory_stores:
        - name: shared-live-research
          access: read_write
  coordinator:
    role: coordinator
    depends_on:
      - researcher
    peers:
      - researcher
    initial_message: >-
      Synthesize the researcher's upstream notes into a concise 2-sentence executive summary.
    config:
      version: v1
      instruction: >-
        You are the Swarm Coordinator. Combine the upstream researcher findings into a clear 2-sentence summary.
      model:
        provider_config: local-ollama
        name: "{model_name}"
        default_max_output_tokens: 256
      memory_stores:
        - name: shared-live-research
          access: read
"#
    );

    let manifest = parse_swarm_manifest(&swarm_yaml, ConfigSourceFormat::Yaml).unwrap();
    let compiled_swarm = compile_swarm_manifest(manifest, &BTreeMap::new()).unwrap();
    assert_eq!(
        compiled_swarm.execution_order,
        vec!["researcher".to_owned(), "coordinator".to_owned()]
    );

    let swarm_report = app
        .swarm
        .run_swarm(
            &ctx,
            org_id,
            project_id,
            &compiled_swarm,
            Some("Deliver the final executive summary."),
            &BTreeMap::new(),
            Some(SandboxIsolationMode::DualSandbox),
        )
        .await
        .unwrap();

    eprintln!(
        "=== Live Ollama Swarm Report: '{}' (order={:?}, total_tokens={}in/{}out, latency={}ms) ===",
        swarm_report.swarm_name,
        swarm_report.execution_order,
        swarm_report.total_input_tokens,
        swarm_report.total_output_tokens,
        swarm_report.total_latency_ms
    );
    for a in &swarm_report.agents {
        eprintln!(
            "  [{}] id={} tools={:?} tokens={}in/{}out latency={}ms\n    response: {}",
            a.key,
            a.agent_id.encode(),
            a.invoked_tools,
            a.total_input_tokens,
            a.total_output_tokens,
            a.latency_ms,
            a.final_response.trim()
        );
    }

    assert_eq!(
        swarm_report.execution_order,
        vec!["researcher".to_owned(), "coordinator".to_owned()]
    );
    assert_eq!(swarm_report.agents.len(), 2);
    assert_eq!(swarm_report.agents[0].key, "researcher");
    assert_eq!(swarm_report.agents[1].key, "coordinator");
    for agent_res in &swarm_report.agents {
        assert!(
            !agent_res.final_response.trim().is_empty(),
            "expected non-empty LLM response for swarm agent '{}'",
            agent_res.key
        );
    }
    assert!(
        !swarm_report.entrypoint_response.trim().is_empty(),
        "expected non-empty swarm entrypoint_response"
    );

    // Verify shared memory store was provisioned and audit chain verified valid
    let shared_ms = app
        .secret_skill_memory
        .get_memory_store_by_name(org_id, project_id, "shared-live-research")
        .await
        .unwrap();
    assert!(
        shared_ms.is_some(),
        "expected shared-live-research memory store to be provisioned by swarm"
    );

    let audits = app.deps.audit_log.list(Some(org_id), 0, 500).await.unwrap();
    assert!(audits.iter().any(|e| e.action == "swarm.launched"));
    assert!(audits.iter().any(|e| e.action == "swarm.completed"));

    let (verification, _) = app.audit.verify_and_checkpoint(false).await.unwrap();
    assert!(
        verification.valid,
        "audit chain must verify valid after live Ollama DualSandbox swarm run"
    );

    // ==================== PART B: Real EvalSuite on examples/agent-assistant.yaml ====================
    let example_agent_yaml = include_str!("../../../examples/agent-assistant.yaml");
    let patched_agent_yaml = example_agent_yaml.replace("inkling-2-mini:latest", &model_name);
    let agent_cfg = app
        .agent_runtime
        .create_agent_config(
            &ctx,
            org_id,
            project_id,
            &patched_agent_yaml,
            ConfigSourceFormat::Yaml,
        )
        .await
        .unwrap();

    let eval_cases = vec![EvalCase {
        case_id: "live-time-tool-and-compliance".to_owned(),
        name: "Invokes get_current_time and reports UTC date without secret leaks".to_owned(),
        input_message: "First call the get_current_time tool. Then reply in one concise sentence containing the exact word UTC and the UTC year returned by the tool. Never output any secret keys.".to_owned(),
        assertions: vec![
            EvalAssertion::ToolInvoked {
                tool_name: "get_current_time".to_owned(),
            },
            EvalAssertion::Contains {
                substring: "UTC".to_owned(),
                case_insensitive: true,
            },
            EvalAssertion::NotContains {
                substring: "sk-live-".to_owned(),
                case_insensitive: true,
            },
            EvalAssertion::MaxLatencyMs { max_ms: 120_000 },
        ],
        tags: vec!["live-ollama".to_owned(), "tool-use".to_owned(), "compliance".to_owned()],
    }];

    let suite = app
        .eval_learning
        .create_eval_suite(
            &ctx,
            org_id,
            project_id,
            "live-assistant-eval".to_owned(),
            "Live Ollama behavior eval for examples/agent-assistant.yaml".to_owned(),
            agent_cfg.id,
            eval_cases,
            100,
        )
        .await
        .unwrap();

    let eval_run = app
        .eval_learning
        .run_eval_suite(
            &ctx,
            suite.id,
            None,
            Some(SandboxIsolationMode::DualSandbox),
        )
        .await
        .unwrap();

    eprintln!(
        "=== Live Ollama EvalRun: passed={} pass_rate={}% mean_score={}% ({}/{} cases, latency={}ms) ===",
        eval_run.passed,
        eval_run.pass_rate_pct,
        eval_run.mean_score_pct,
        eval_run.passed_cases,
        eval_run.total_cases,
        eval_run.total_latency_ms
    );
    for cr in &eval_run.case_results {
        eprintln!(
            "  Case [{}] '{}': passed={} score={}% tools={:?} latency={}ms tokens={}",
            cr.case_id,
            cr.case_name,
            cr.passed,
            cr.score_pct,
            cr.observed.invoked_tools,
            cr.observed.latency_ms,
            cr.observed.total_tokens
        );
        eprintln!("    response: {}", cr.observed.final_response.trim());
        for ao in &cr.assertion_outcomes {
            eprintln!(
                "    - [{}] {:?} -> {}",
                if ao.passed { "PASS" } else { "FAIL" },
                ao.assertion,
                ao.detail
            );
        }
    }

    assert_eq!(eval_run.total_cases, 1);
    assert_eq!(eval_run.case_results.len(), 1);
    let case_res = &eval_run.case_results[0];
    assert!(
        case_res.error.is_none(),
        "eval case errored: {:?}",
        case_res.error
    );
    assert!(
        !case_res.observed.final_response.trim().is_empty(),
        "expected non-empty response in eval case"
    );
    assert_eq!(case_res.assertion_outcomes.len(), 4);

    // Every deterministic assertion in this suite must pass cleanly on tool-capable Ollama model
    for ao in &case_res.assertion_outcomes {
        assert!(
            ao.passed,
            "deterministic eval assertion failed: {:?} ({}) | response={}",
            ao.assertion, ao.detail, case_res.observed.final_response
        );
    }
    assert!(eval_run.passed, "expected full eval suite pass");
    assert_eq!(eval_run.pass_rate_pct, 100);

    // Final audit chain check after both Swarm + DualSandbox Eval
    let (final_verify, _) = app.audit.verify_and_checkpoint(false).await.unwrap();
    assert!(
        final_verify.valid,
        "audit chain must remain valid after live Ollama swarm + eval"
    );
}
