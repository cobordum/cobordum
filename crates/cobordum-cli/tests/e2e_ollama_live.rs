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
use cobordum_adapters::factory_tree::LocalFsFactoryTreeAdapter;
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
use cobordum_app::open_factory_service::{
    BenchmarkRunRequest, BenchmarkTaskStatus, FactoryProgress, FactoryRunView,
    OpenFactoryRunRequest, OpenFactoryRunStatus,
};
use cobordum_domain::agent_config::ConfigSourceFormat;
use cobordum_domain::error::ErrorCode;
use cobordum_domain::eval::{EvalAssertion, EvalCase};
use cobordum_domain::learning::RecursiveLearningPolicy;
use cobordum_domain::open_factory::{OpenFactoryBundle, compile_open_factory};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::PrincipalKind;
use cobordum_domain::sandbox_contract::SandboxIsolationMode;
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_domain::swarm::{compile_swarm_manifest, parse_swarm_manifest};
use cobordum_ports::factory_tree::FactoryTreeLoaderPort as _;
use cobordum_ports::model_provider::{ModelApiFormat, ModelApiVariant};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

async fn discover_local_ollama_model() -> (String, String) {
    let base =
        std::env::var("OLLAMA_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:11434".to_owned());
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("build Ollama client");
    let resp: serde_json::Value = client
        .get(format!("{}/api/tags", base.trim_end_matches('/')))
        .send()
        .await
        .expect("live tests require Ollama. Start Ollama or set OLLAMA_BASE_URL")
        .error_for_status()
        .expect("Ollama rejected model discovery")
        .json()
        .await
        .expect("parse Ollama model catalog");
    let names: Vec<_> = resp["models"]
        .as_array()
        .expect("Ollama catalog must contain a models array")
        .iter()
        .filter_map(|m| m["name"].as_str())
        .filter(|name| !name.trim().is_empty())
        .collect();
    let model = ["inkling-2-mini:latest", "qwen4:latest"]
        .into_iter()
        .find(|name| names.contains(name))
        .or_else(|| names.first().copied())
        .expect("live tests require at least one model installed in Ollama");
    (base, model.to_owned())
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
#[ignore = "requires a running Ollama with an installed model"]
async fn e2e_ollama_direct_tool_calling_and_dual_sandbox_pqc_contract() {
    let (ollama_url, model_name) = discover_local_ollama_model().await;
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
#[ignore = "requires a running Ollama with an installed model"]
async fn e2e_ollama_eval_suite_and_self_recursive_learning() {
    let (ollama_url, model_name) = discover_local_ollama_model().await;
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
#[ignore = "requires a running Ollama with an installed model"]
async fn e2e_ollama_swarm_yaml_and_agent_eval() {
    let (ollama_url, model_name) = discover_local_ollama_model().await;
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

fn load_live_open_factory_bundle(model_name: &str) -> OpenFactoryBundle {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("examples/open-factory");
    let mut bundle = LocalFsFactoryTreeAdapter::new()
        .load_factory_tree(&root.to_string_lossy(), &BTreeMap::new())
        .unwrap();
    for content in bundle.files.values_mut() {
        *content = content.replace("inkling-2-mini:latest", model_name);
    }
    bundle
}

#[tokio::test]
#[ignore = "requires a running Ollama with an installed model"]
async fn e2e_ollama_open_factory_blueprint_gate_and_scorers() {
    let (ollama_url, model_name) = discover_local_ollama_model().await;
    eprintln!(
        "Running live Ollama Open Factory Blueprint + Gate + Scorers E2E against {ollama_url} with model '{model_name}'"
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

    app.platform
        .create_model_provider_config(
            &ctx,
            org_id,
            "local-ollama",
            ModelApiFormat::OllamaNative,
            ModelApiVariant::Default,
            &ollama_url,
            "none",
            None,
        )
        .await
        .unwrap();

    let bundle = load_live_open_factory_bundle(&model_name);
    let compiled = compile_open_factory(&bundle).unwrap();

    // Pin the original request and scorer policy before pausing at plan_approval.
    let paused = app
        .open_factory
        .run_factory(
            &ctx,
            org_id,
            project_id,
            &compiled,
            &bundle,
            OpenFactoryRunRequest {
                message: Some(
                    "Design, implement, review, and verify a concise readiness summary endpoint exposing DB status without leaking secrets. Return 'pass' on review if solid."
                        .to_owned(),
                ),
                stage: Some("spec".to_owned()),
                run_scorers: true,
                max_transitions: Some(12),
                ..OpenFactoryRunRequest::default()
            },
        )
        .await
        .unwrap();

    eprintln!(
        "=== Live Ollama Open Factory Phase 1: status={:?} pending_gate={:?} ===",
        paused.status, paused.pending_gate
    );
    assert_eq!(paused.status, OpenFactoryRunStatus::PausedOnGate);
    let gate = paused
        .pending_gate
        .as_ref()
        .expect("expected plan_approval gate");
    assert_eq!(gate.stage, "spec");
    assert_eq!(gate.gate, "plan_approval");
    assert!(gate.interaction_id.encode().starts_with("int_"));

    // Drop the input files and compiled graph. Only the persisted state
    // and this visit's interaction ID can drive the rest of the live run.
    drop(compiled);
    drop(bundle);
    let completed_res = app
        .open_factory
        .resume_factory(
            &ctx,
            org_id,
            project_id,
            paused.run_id,
            gate.interaction_id,
            "approved",
        )
        .await;
    let completed = match completed_res {
        Ok(r) => r,
        Err(err) => {
            let agents = app
                .agent_runtime
                .list_project_agents_internal(org_id, project_id)
                .await
                .unwrap_or_default();
            for a in agents {
                let latest = app
                    .agent_runtime
                    .get_agent_latest_response(a.id)
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                eprintln!(
                    "  [DIAG agent name='{}' id={} turns={}] latest_resp (len={}): {:?}",
                    a.name,
                    a.id.encode(),
                    a.turn_counter,
                    latest.len(),
                    latest.chars().take(400).collect::<String>()
                );
            }
            panic!("Phase 2 failed: {err:?}");
        }
    };

    eprintln!(
        "=== Live Ollama Open Factory Phase 2: status={:?} stages={} scorers={} tokens={}in/{}out latency={}ms ===",
        completed.status,
        completed.stages.len(),
        completed.scorers.len(),
        completed.total_input_tokens,
        completed.total_output_tokens,
        completed.total_latency_ms
    );
    assert_eq!(completed.status, OpenFactoryRunStatus::Completed);
    assert_eq!(completed.run_id, paused.run_id);
    assert!(completed.pending_gate.is_none());
    assert_eq!(
        serde_json::to_value(&completed.stages[..paused.stages.len()]).unwrap(),
        serde_json::to_value(&paused.stages).unwrap(),
    );
    let replay = app
        .open_factory
        .resume_factory(
            &ctx,
            org_id,
            project_id,
            paused.run_id,
            gate.interaction_id,
            "approved",
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(replay).unwrap(),
        serde_json::to_value(&completed).unwrap()
    );
    let audits = app.deps.audit_log.list(Some(org_id), 0, 500).await.unwrap();
    assert_eq!(
        audits
            .iter()
            .filter(|e| e.action == "open_factory.gate_resolved")
            .count(),
        1
    );
    assert_eq!(completed.sandbox_mode, SandboxIsolationMode::DualSandbox);
    assert!(completed.total_input_tokens > 0);
    assert!(completed.total_output_tokens > 0);
    let executed_stage_names: Vec<&str> =
        completed.stages.iter().map(|s| s.stage.as_str()).collect();
    assert!(
        executed_stage_names.contains(&"implement")
            && executed_stage_names.contains(&"review")
            && executed_stage_names.contains(&"verify"),
        "expected implement, review, and verify stages to execute, got: {executed_stage_names:?}"
    );
    assert!(completed.stages.len() >= 4);
    assert_eq!(completed.scorers.len(), 2);
    assert!(!completed.final_output.trim().is_empty());

    let (verify, _) = app.audit.verify_and_checkpoint(false).await.unwrap();
    assert!(
        verify.valid,
        "audit chain must remain valid after live Ollama Open Factory run"
    );
}

#[tokio::test]
#[ignore = "requires a running Ollama with an installed model"]
async fn e2e_ollama_open_factory_benchmark_suite() {
    let (ollama_url, model_name) = discover_local_ollama_model().await;
    eprintln!(
        "Running live Ollama Open Factory Benchmark Suite E2E against {ollama_url} with model '{model_name}'"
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

    app.platform
        .create_model_provider_config(
            &ctx,
            org_id,
            "local-ollama",
            ModelApiFormat::OllamaNative,
            ModelApiVariant::Default,
            &ollama_url,
            "none",
            None,
        )
        .await
        .unwrap();

    let bundle = load_live_open_factory_bundle(&model_name);
    let compiled = compile_open_factory(&bundle).unwrap();

    let report_res = app
        .open_factory
        .run_benchmark(
            &ctx,
            org_id,
            project_id,
            &compiled,
            &bundle,
            BenchmarkRunRequest {
                suite: "core-delivery".to_owned(),
                max_transitions: Some(12),
                ..BenchmarkRunRequest::default()
            },
        )
        .await;
    let report = match report_res {
        Ok(r) => r,
        Err(err) => {
            let agents = app
                .agent_runtime
                .list_project_agents_internal(org_id, project_id)
                .await
                .unwrap_or_default();
            for a in agents {
                let latest = app
                    .agent_runtime
                    .get_agent_latest_response(a.id)
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                eprintln!(
                    "  [BENCH DIAG agent name='{}' turns={}] latest (len={}): {:?}",
                    a.name,
                    a.turn_counter,
                    latest.len(),
                    latest.chars().take(400).collect::<String>()
                );
            }
            panic!("benchmark failed: {err:?}");
        }
    };

    eprintln!(
        "=== Live Ollama Open Factory Benchmark '{}': configs={} latency={}ms ===",
        report.suite_name,
        report.configurations.len(),
        report.total_latency_ms
    );
    for cfg in &report.configurations {
        eprintln!(
            "  [config={}] passed={}/{} pass_rate={:.1}% mean_score={:.2} tokens={}in/{}out",
            cfg.configuration_name,
            cfg.passed_tasks,
            cfg.total_tasks,
            cfg.pass_rate * 100.0,
            cfg.mean_score,
            cfg.total_input_tokens,
            cfg.total_output_tokens
        );
    }

    assert_eq!(report.suite_slug, "core-delivery");
    assert_eq!(report.configurations.len(), 2);
    for cfg in &report.configurations {
        assert_eq!(cfg.total_tasks, 1);
        assert!(
            cfg.total_input_tokens > 0,
            "expected >0 input tokens for config '{}'",
            cfg.configuration_name
        );
        assert!(
            cfg.total_output_tokens > 0,
            "expected >0 output tokens for config '{}'",
            cfg.configuration_name
        );
        assert_eq!(cfg.tasks[0].task_slug, "add-health-check");
        let task = &cfg.tasks[0];
        if task.run_status == BenchmarkTaskStatus::Failed {
            // A live reviewer may request another revision on every visit.
            // A persisted transition-limit failure must get no credit or grader calls.
            assert_eq!(task.error_code, Some(ErrorCode::ContractViolation));
            assert_eq!(
                task.correctness_rationale,
                "blueprint stage transition budget exhausted (12 >= 12)"
            );
            assert!(!task.passed && task.score == 0.0 && cfg.passed_tasks == 0);
            assert!(task.scorers.is_empty() && task.final_output.is_empty());
            assert!(task.pending_gate.is_none() && task.paused_tool_interaction.is_none());
            assert!(matches!(
                app.open_factory
                    .inspect_factory_run(&ctx, org_id, project_id, task.run_id)
                    .await
                    .unwrap(),
                FactoryRunView::Progress {
                    state: FactoryProgress::Failed {
                        error_code: ErrorCode::ContractViolation
                    },
                    ..
                }
            ));
            eprintln!(
                "  [config={}] transition limit reached",
                cfg.configuration_name
            );
            continue;
        }
        assert_eq!(task.run_status, BenchmarkTaskStatus::Completed);
        assert!(task.error_code.is_none());
        let FactoryRunView::Report(saved) = app
            .open_factory
            .inspect_factory_run(&ctx, org_id, project_id, task.run_id)
            .await
            .unwrap()
        else {
            panic!("completed task has no durable run report");
        };
        assert_eq!(saved.status, OpenFactoryRunStatus::Completed);
        assert_eq!(saved.final_output, task.final_output);
        assert_eq!(
            serde_json::to_value(&saved.scorers).unwrap(),
            serde_json::to_value(&task.scorers).unwrap()
        );
        // A direct fix can legitimately bypass the specification stage.
        let with_spec = saved.stages.iter().any(|s| s.stage == "spec");
        assert_eq!(task.scorers.len(), 1 + usize::from(with_spec));
        assert!(
            task.scorers
                .iter()
                .any(|s| s.scorer_slug == "task-delivery")
        );
        assert_eq!(
            task.scorers.iter().any(|s| s.scorer_slug == "spec-quality"),
            with_spec,
        );
        assert!(!cfg.tasks[0].final_output.trim().is_empty());
    }

    let (verify, _) = app.audit.verify_and_checkpoint(false).await.unwrap();
    assert!(
        verify.valid,
        "audit chain must remain valid after live Ollama Open Factory benchmark"
    );
}
