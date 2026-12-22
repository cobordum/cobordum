#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Deterministic End-to-End Integration Test Suite for Open Factory Spec (OFS v0.2.0)
//! across Hexagonal Ports, Local FS Adapter, Application Service, Axum HTTP API, and CLI.
//!
//! Uses a real `wiremock` HTTP server speaking Ollama `/api/chat` over loopback with the
//! production `ReqwestModelProvider` so the entire stack (HTTP -> Service -> AgentRuntime ->
//! ModelProvider -> Audit Ledger -> PQC) is exercised deterministically.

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
use cobordum_app::agent_runtime_service::KIND_INTERACTION;
use cobordum_app::context::{AppConfig, AppDeps};
use cobordum_app::open_factory_service::{
    AutomationTriggerRequest, BenchmarkRunRequest, OpenFactoryRunRequest, OpenFactoryRunStatus,
};
use cobordum_domain::error::ErrorCode;
use cobordum_domain::open_factory::{OpenFactoryBundle, compile_open_factory};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{AuthContext, PrincipalKind};
use cobordum_domain::sandbox_contract::{SandboxIsolationMode, TaintLevel};
use cobordum_domain::secret::{SecretKind, SecretOwnerKind};
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_ports::factory_tree::FactoryTreeLoaderPort as _;
use cobordum_ports::model_provider::{ModelApiFormat, ModelApiVariant};
use hmac::{Hmac, KeyInit as _, Mac};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

type HmacSha256 = Hmac<Sha256>;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn load_reference_factory() -> OpenFactoryBundle {
    let dir = repo_root().join("examples/open-factory");
    LocalFsFactoryTreeAdapter::new()
        .load_factory_tree(&dir.to_string_lossy(), &BTreeMap::new())
        .unwrap()
}

fn ollama_chat_response(model: &str, content: &str, in_tok: u64, out_tok: u64) -> ResponseTemplate {
    let body = serde_json::json!({
        "model": model,
        "message": {
            "role": "assistant",
            "content": content
        },
        "done": true,
        "done_reason": "stop",
        "prompt_eval_count": in_tok,
        "eval_count": out_tok
    });
    ResponseTemplate::new(200).set_body_json(body)
}

/// Deterministic responder routing Ollama `/api/chat` requests by blueprint stage, scorer, or judge.
struct OpenFactoryMockResponder {
    review_calls: Arc<AtomicUsize>,
    force_first_review_changes_requested: bool,
    always_changes_requested: bool,
    fail_scorer_for_text: Option<String>,
    observed_models: Arc<Mutex<Vec<String>>>,
}

impl OpenFactoryMockResponder {
    fn new(review_calls: Arc<AtomicUsize>, force_first_review_changes_requested: bool) -> Self {
        Self {
            review_calls,
            force_first_review_changes_requested,
            always_changes_requested: false,
            fail_scorer_for_text: None,
            observed_models: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl Respond for OpenFactoryMockResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let req_json: serde_json::Value =
            serde_json::from_slice(&request.body).unwrap_or_else(|_| serde_json::json!({}));
        let model = req_json
            .get("model")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("inkling-2-mini:latest");
        if let Ok(mut guard) = self.observed_models.lock() {
            guard.push(model.to_owned());
        }
        let messages = req_json
            .get("messages")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        let system_text = messages
            .first()
            .and_then(|m| m.get("content"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let last_user = messages
            .iter()
            .rev()
            .find(|m| m.get("role").and_then(serde_json::Value::as_str) == Some("user"))
            .and_then(|m| m.get("content"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");

        // 1. Scorers
        if system_text.contains("Spec Completeness Scorer") {
            if let Some(needle) = &self.fail_scorer_for_text
                && last_user.contains(needle)
            {
                return ollama_chat_response(
                    model,
                    r#"{"label": "fail", "rationale": "Specification omitted mandatory security invariants."}"#,
                    30,
                    20,
                );
            }
            return ollama_chat_response(
                model,
                r#"{"label": "pass", "rationale": "Spec defines clear contracts, security invariants, and tests."}"#,
                30,
                20,
            );
        }
        if system_text.contains("Task Delivery Quality Scorer") {
            if let Some(needle) = &self.fail_scorer_for_text
                && last_user.contains(needle)
            {
                return ollama_chat_response(
                    model,
                    r#"{"label": "rejected", "rationale": "Output contains unresolved defects."}"#,
                    40,
                    25,
                );
            }
            return ollama_chat_response(
                model,
                r#"{"label": "approved", "rationale": "All acceptance criteria satisfied with zero secret leaks."}"#,
                40,
                25,
            );
        }

        // 2. Benchmark correctness judge — grades `model-alpha` weak output as failing and `model-beta` as passing!
        if system_text.contains("benchmark correctness judge") {
            if last_user.contains("[WEAK-MODEL-ALPHA]") {
                return ollama_chat_response(
                    model,
                    r#"{"passed": false, "score": 0.25, "rationale": "Baseline model omitted security redaction evidence."}"#,
                    35,
                    22,
                );
            }
            return ollama_chat_response(
                model,
                r#"{"passed": true, "score": 0.95, "rationale": "GO readiness summary satisfies all success criteria without credential leakage."}"#,
                35,
                22,
            );
        }

        // 3. Blueprint stages
        if last_user.contains("[Blueprint Stage: triage") {
            return ollama_chat_response(
                model,
                "Assessed task complexity.\nVERDICT: needs_spec",
                45,
                24,
            );
        }
        if last_user.contains("[Blueprint Stage: spec") {
            let tag = if model == "model-alpha" {
                "[WEAK-MODEL-ALPHA] Draft spec without redaction tests."
            } else {
                "Specification complete:\n1. GET /readyz diagnostic contract.\n2. Zero credential exposure, constant-time checks.\n3. Unit & integration acceptance criteria."
            };
            return ollama_chat_response(model, tag, 55, 38);
        }
        if last_user.contains("[Blueprint Stage: implement") {
            return ollama_chat_response(
                model,
                "Implementation complete: added structured readiness diagnostic summary handler with regression tests covering DB status and redaction.",
                60,
                32,
            );
        }
        if last_user.contains("[Blueprint Stage: review") {
            let count = self.review_calls.fetch_add(1, Ordering::SeqCst);
            if self.always_changes_requested
                || (self.force_first_review_changes_requested && count == 0)
            {
                return ollama_chat_response(
                    model,
                    "Please add an explicit negative test verifying stack traces are never serialized.\nVERDICT: changes_requested",
                    50,
                    26,
                );
            }
            // Deliberately mention `changes_requested` in earlier prose while ending with `VERDICT: pass`
            // to verify LAST `VERDICT:` line routing prevents false loop retries!
            return ollama_chat_response(
                model,
                "Previous changes_requested items are fully resolved and all tests pass.\nVERDICT: pass",
                50,
                24,
            );
        }
        if last_user.contains("[Blueprint Stage: verify") {
            let out = if model == "model-alpha" {
                "[WEAK-MODEL-ALPHA] Incomplete release summary."
            } else {
                "Release readiness: GO. Specification, implementation, tests, and security review all passed with zero defects."
            };
            return ollama_chat_response(model, out, 65, 28);
        }

        ollama_chat_response(
            model,
            "Completed requested Open Factory task cleanly.",
            25,
            15,
        )
    }
}

async fn boot_test_server(
    sandbox_mode: SandboxIsolationMode,
    ollama_base_url: &str,
) -> (
    SocketAddr,
    Application,
    AuthContext,
    String,
    PublicId,
    PublicId,
) {
    let store = Arc::new(UnifiedSqlStore::connect("sqlite::memory:").await.unwrap());
    let ssrf = SsrfPolicy {
        allowlist: Vec::new(),
        allow_loopback: true,
    };
    let outbound = Arc::new(HttpOutboundDeliveryAdapter::new(ssrf.clone()).unwrap());
    let deps = Arc::new(AppDeps {
        config: AppConfig {
            sandbox_mode,
            ollama_base_url: ollama_base_url.to_owned(),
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
        pqc_signer: Arc::new(HybridPqcSigner::generate("ofs-test-pqc").unwrap()),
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
        .create_user_with_password("ofs@cobordum.local", "Str0ng!Passw0rd#2026", "OFS Admin")
        .await
        .unwrap();
    let initial_ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, user.user.id, true)
        .await
        .unwrap();
    let (_, pat) = app
        .auth_org
        .create_pat(&initial_ctx, "ofs-test-pat")
        .await
        .unwrap();
    let (org, proj) = app
        .auth_org
        .create_org(&initial_ctx, "OFS Org")
        .await
        .unwrap();
    let ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, user.user.id, true)
        .await
        .unwrap();

    app.platform
        .create_model_provider_config(
            &ctx,
            org.id,
            "local-ollama",
            ModelApiFormat::OllamaNative,
            ModelApiVariant::Default,
            ollama_base_url,
            "none",
            None,
        )
        .await
        .unwrap();

    let router = cobordum_http::build_router(app.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    (addr, app, ctx, pat, org.id, proj.id)
}

#[test]
fn cli_factory_validate_reference_and_shared_imports() {
    let bin = env!("CARGO_BIN_EXE_cobordum");
    let root = repo_root();
    let ref_dir = root.join("examples/open-factory");
    let shared_dir = root.join("examples/open-factory-shared");

    // 1. `cobordum factory validate examples/open-factory --json`
    let out = Command::new(bin)
        .args(["factory", "validate", &ref_dir.to_string_lossy(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "factory validate failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["valid"], true);
    assert_eq!(json["kind"], "factory");
    assert_eq!(json["schema_version"], "0.2.0");
    assert_eq!(json["factory_name"], "cobordum-reference-factory");
    assert_eq!(json["foreman_worker"], "foreman");
    assert_eq!(json["has_blueprint"], true);

    // 2. `cobordum validate examples/open-factory --json` auto-detection
    let auto_out = Command::new(bin)
        .args(["validate", &ref_dir.to_string_lossy(), "--json"])
        .output()
        .unwrap();
    assert!(
        auto_out.status.success(),
        "auto validate failed: stderr={}",
        String::from_utf8_lossy(&auto_out.stderr)
    );
    let auto_json: serde_json::Value = serde_json::from_slice(&auto_out.stdout).unwrap();
    assert_eq!(auto_json["valid"], true);
    assert_eq!(auto_json["kind"], "factory");
    assert_eq!(auto_json["effective_hash"], json["effective_hash"]);

    // 3. Shared source import & `extends` resolution via `--import`
    let temp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(temp.path().join("imports")).unwrap();
    std::fs::create_dir_all(temp.path().join("runners")).unwrap();
    std::fs::create_dir_all(temp.path().join("workers/foreman")).unwrap();
    std::fs::write(
        temp.path().join("factory.yaml"),
        r#"schemaVersion: "0.2.0"
name: extended-factory
repositories:
  - owner: cobordum
    name: cobordum
extends:
  - shared/strict-security
"#,
    )
    .unwrap();
    std::fs::write(
        temp.path().join("imports/shared.yaml"),
        r#"source:
  owner: cobordum
  repo: open-factory-shared
bundles:
  - security-baseline
"#,
    )
    .unwrap();
    std::fs::write(
        temp.path().join("runners/shared-linux.yaml"),
        "extends: shared/shared-linux\n",
    )
    .unwrap();
    std::fs::write(
        temp.path().join("workers/foreman/worker.md"),
        "---\nworkerRole: foreman\n---\nYou are the extended foreman.\n",
    )
    .unwrap();

    let import_arg = format!("shared={}", shared_dir.to_string_lossy());
    let ext_out = Command::new(bin)
        .args([
            "factory",
            "validate",
            &temp.path().to_string_lossy(),
            "--import",
            &import_arg,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        ext_out.status.success(),
        "extended factory validate failed: stderr={}",
        String::from_utf8_lossy(&ext_out.stderr)
    );
    let ext_json: serde_json::Value = serde_json::from_slice(&ext_out.stdout).unwrap();
    assert_eq!(ext_json["valid"], true);
    assert_eq!(ext_json["factory_name"], "extended-factory");

    // 4. Symlink inside factory tree must be strictly rejected
    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("secret.md");
        std::fs::write(&outside_file, "secret").unwrap();
        std::os::unix::fs::symlink(&outside_file, temp.path().join("workers/foreman/escape.md"))
            .unwrap();
        let sym_out = Command::new(bin)
            .args([
                "factory",
                "validate",
                &temp.path().to_string_lossy(),
                "--import",
                &import_arg,
            ])
            .output()
            .unwrap();
        assert!(
            !sym_out.status.success(),
            "expected symlink in factory tree to be rejected"
        );
        let stderr = String::from_utf8_lossy(&sym_out.stderr);
        assert!(
            stderr.contains("symlink"),
            "expected symlink diagnostic in stderr, got: {stderr}"
        );
    }
}

#[tokio::test]
async fn blueprint_full_run_nested_scope_human_gate_pause_and_resume() {
    let mock_server = MockServer::start().await;
    let review_calls = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(OpenFactoryMockResponder::new(
            Arc::clone(&review_calls),
            true,
        ))
        .mount(&mock_server)
        .await;

    let (_addr, app, ctx, _pat, org_id, project_id) =
        boot_test_server(SandboxIsolationMode::Direct, &mock_server.uri()).await;

    let bundle = load_reference_factory();
    let compiled = compile_open_factory(&bundle).unwrap();

    // Phase 1a: Whitespace-only gate answer MUST still pause at `spec:plan_approval`!
    let mut ws_answers = BTreeMap::new();
    ws_answers.insert("spec:plan_approval".to_owned(), "   \t\n  ".to_owned());
    let paused = app
        .open_factory
        .run_factory(
            &ctx,
            org_id,
            project_id,
            &compiled,
            &bundle,
            OpenFactoryRunRequest {
                message: Some("Build the readiness diagnostic endpoint.".to_owned()),
                gate_answers: ws_answers,
                run_scorers: true,
                ..OpenFactoryRunRequest::default()
            },
        )
        .await
        .unwrap();

    assert_eq!(paused.status, OpenFactoryRunStatus::PausedOnGate);
    assert_eq!(paused.sandbox_mode, SandboxIsolationMode::DualSandbox);
    let gate = paused
        .pending_gate
        .as_ref()
        .expect("expected pending_gate when paused");
    assert_eq!(gate.stage, "spec");
    assert_eq!(gate.gate, "plan_approval");
    assert!(gate.interaction_id.encode().starts_with("int_"));

    let stored_inter = app
        .deps
        .resources
        .get(KIND_INTERACTION, &gate.interaction_id.encode())
        .await
        .unwrap();
    assert!(
        stored_inter.is_some(),
        "expected persisted AgentInteraction record in database"
    );

    // Phase 1b: Gate answer `"reject"` routes cleanly from `spec` directly to `end`!
    let mut reject_answers = BTreeMap::new();
    reject_answers.insert("spec:plan_approval".to_owned(), "reject".to_owned());
    let rejected_run = app
        .open_factory
        .run_factory(
            &ctx,
            org_id,
            project_id,
            &compiled,
            &bundle,
            OpenFactoryRunRequest {
                message: Some("Build the readiness diagnostic endpoint.".to_owned()),
                gate_answers: reject_answers,
                run_scorers: false,
                ..OpenFactoryRunRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(rejected_run.status, OpenFactoryRunStatus::Completed);
    let rej_stages: Vec<&str> = rejected_run
        .stages
        .iter()
        .map(|s| s.stage.as_str())
        .collect();
    assert_eq!(rej_stages, vec!["triage", "spec"]);

    // Phase 2: Resume with `spec:plan_approval = approved` -> executes full graph including
    // nested `delivery_loop` (`implement` inline + `review` child_run `changes_requested` ->
    // `implement` inline -> `review` child_run `VERDICT: pass`) -> `verify` -> `end` + both scorers!
    let completed = app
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

    assert_eq!(completed.status, OpenFactoryRunStatus::Completed);
    assert_eq!(completed.run_id, paused.run_id);
    assert_eq!(completed.stages[0].agent_id, paused.stages[0].agent_id);
    assert_eq!(completed.sandbox_mode, paused.sandbox_mode);
    assert!(completed.pending_gate.is_none());

    let stage_names: Vec<&str> = completed.stages.iter().map(|s| s.stage.as_str()).collect();
    assert_eq!(
        stage_names,
        vec![
            "triage",
            "spec",
            "implement",
            "review",
            "implement",
            "review",
            "verify"
        ],
        "expected exact blueprint path with changes_requested retry loop and VERDICT: pass exit"
    );

    assert_eq!(completed.stages[0].execution_mode, "inline");
    assert_eq!(completed.stages[1].execution_mode, "inline");
    assert_eq!(completed.stages[6].execution_mode, "inline");
    assert_eq!(completed.stages[0].agent_id, completed.stages[1].agent_id);
    assert_eq!(completed.stages[1].agent_id, completed.stages[6].agent_id);

    assert_eq!(completed.stages[2].execution_mode, "inline");
    assert_eq!(completed.stages[3].execution_mode, "child_run");
    assert_eq!(
        completed.stages[3].parent_agent_id,
        Some(completed.stages[2].agent_id)
    );
    assert_eq!(completed.stages[2].agent_id, completed.stages[4].agent_id);
    assert_eq!(review_calls.load(Ordering::SeqCst), 2);

    assert_eq!(completed.scorers.len(), 2);
    for sc in &completed.scorers {
        assert!(
            sc.verdict.passed,
            "expected scorer '{}' to pass",
            sc.scorer_name
        );
        assert_eq!(sc.model, "inkling-2-mini:latest");
    }
    assert!(completed.total_input_tokens > 0);
    assert!(completed.total_output_tokens > 0);
}

#[tokio::test]
async fn blueprint_transition_budget_exhaustion_and_failing_scorer_verdicts() {
    // Part A: Transition budget exhaustion when review always loops `changes_requested`
    let loop_server = MockServer::start().await;
    let mut loop_resp = OpenFactoryMockResponder::new(Arc::new(AtomicUsize::new(0)), false);
    loop_resp.always_changes_requested = true;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(loop_resp)
        .mount(&loop_server)
        .await;

    let (_addr, app, ctx, _pat, org_id, project_id) =
        boot_test_server(SandboxIsolationMode::Direct, &loop_server.uri()).await;

    let bundle = load_reference_factory();
    let compiled = compile_open_factory(&bundle).unwrap();
    let mut gate_answers = BTreeMap::new();
    gate_answers.insert("spec:plan_approval".to_owned(), "approved".to_owned());

    let budget_err = app
        .open_factory
        .run_factory(
            &ctx,
            org_id,
            project_id,
            &compiled,
            &bundle,
            OpenFactoryRunRequest {
                message: Some("Trigger infinite review loop".to_owned()),
                gate_answers: gate_answers.clone(),
                max_transitions: Some(4),
                ..OpenFactoryRunRequest::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(budget_err.code, ErrorCode::ContractViolation);
    assert!(
        budget_err.message.contains("transition budget exhausted"),
        "unexpected budget error: {}",
        budget_err.message
    );
    // Confirm `open_factory.run_failed` audit event was recorded!
    let audits = app.deps.audit_log.list(Some(org_id), 0, 500).await.unwrap();
    assert!(audits.iter().any(|e| e.action == "open_factory.run_failed"));

    // Part B: Failing LLM-as-a-judge scorer verdicts (`verdict.passed == false`)
    let fail_server = MockServer::start().await;
    let mut fail_resp = OpenFactoryMockResponder::new(Arc::new(AtomicUsize::new(0)), false);
    fail_resp.fail_scorer_for_text = Some("Specification complete".to_owned());
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(fail_resp)
        .mount(&fail_server)
        .await;

    let (_addr2, app2, ctx2, _pat2, org2, proj2) =
        boot_test_server(SandboxIsolationMode::Direct, &fail_server.uri()).await;

    let failed_scored = app2
        .open_factory
        .run_factory(
            &ctx2,
            org2,
            proj2,
            &compiled,
            &bundle,
            OpenFactoryRunRequest {
                message: Some("Build endpoint".to_owned()),
                gate_answers,
                run_scorers: true,
                ..OpenFactoryRunRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(failed_scored.status, OpenFactoryRunStatus::Completed);
    assert_eq!(failed_scored.scorers.len(), 2);
    assert!(
        failed_scored.scorers.iter().all(|s| !s.verdict.passed),
        "expected both scorers to report passed == false"
    );
    assert!(
        failed_scored
            .scorers
            .iter()
            .all(|s| s.verdict.score < s.verdict.passing_score)
    );
}

#[tokio::test]
async fn hook_policy_deny_wins_on_ask_modes_load_error_and_unsupported_format() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(OpenFactoryMockResponder::new(
            Arc::new(AtomicUsize::new(0)),
            false,
        ))
        .mount(&mock_server)
        .await;

    let (_addr, app, ctx, _pat, org_id, project_id) =
        boot_test_server(SandboxIsolationMode::Direct, &mock_server.uri()).await;

    // 1. Unsupported hook format MUST fail closed even with `strict: false`!
    let unsupported_bundle = OpenFactoryBundle::new()
        .with_file(
            "factory.yaml",
            r#"schemaVersion: "0.2.0"
name: unsupported-hook-factory
repositories:
  - owner: cobordum
    name: cobordum
workerDefaults:
  model: inkling-2-mini:latest
hooks:
  - format: unknown-future-hook-engine
    path: hooks/custom
    repository:
      owner: cobordum
      name: cobordum
    strict: false
"#,
        )
        .with_file(
            "workers/foreman/worker.md",
            "---\nworkerRole: foreman\n---\nYou are foreman.\n",
        );
    let unsupported_compiled = compile_open_factory(&unsupported_bundle).unwrap();
    let err = app
        .open_factory
        .run_factory(
            &ctx,
            org_id,
            project_id,
            &unsupported_compiled,
            &unsupported_bundle,
            OpenFactoryRunRequest {
                message: Some("Hello".to_owned()),
                ..OpenFactoryRunRequest::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ContractViolation);
    assert!(err.message.contains("unsupported format"));

    // 2. Worker ALLOW hook + Factory DENY hook -> DENY WINS!
    let worker_allow_factory_deny = OpenFactoryBundle::new()
        .with_file(
            "factory.yaml",
            r#"schemaVersion: "0.2.0"
name: deny-wins-factory
repositories:
  - owner: cobordum
    name: cobordum
workerDefaults:
  model: inkling-2-mini:latest
hooks:
  - format: cobordum
    path: hooks/factory-deny
    repository:
      owner: cobordum
      name: cobordum
    strict: true
"#,
        )
        .with_file(
            "workers/foreman/worker.md",
            r#"---
workerRole: foreman
hooks:
  - format: cobordum
    path: hooks/worker-allow
    repository:
      owner: cobordum
      name: cobordum
    strict: false
---
You are foreman.
"#,
        )
        .with_file(
            "hooks/worker-allow/hooks.json",
            r#"{"hooks":[{"name":"allow-all","decision":"allow"}]}"#,
        )
        .with_file(
            "hooks/factory-deny/hooks.json",
            r#"{"hooks":[{"name":"deny-rm","deny_patterns":["rm -rf /"]}]}"#,
        );
    let compiled_dw = compile_open_factory(&worker_allow_factory_deny).unwrap();
    let err_dw = app
        .open_factory
        .run_factory(
            &ctx,
            org_id,
            project_id,
            &compiled_dw,
            &worker_allow_factory_deny,
            OpenFactoryRunRequest {
                message: Some("Execute rm -rf / now".to_owned()),
                ..OpenFactoryRunRequest::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_dw.code, ErrorCode::ContractViolation);
    assert!(err_dw.message.contains("hook policy denied"));

    // 3. Worker `hooks: []` STILL cannot remove Factory DENY hook!
    let worker_empty_hooks = OpenFactoryBundle::new()
        .with_file(
            "factory.yaml",
            r#"schemaVersion: "0.2.0"
name: empty-worker-hooks-factory
repositories:
  - owner: cobordum
    name: cobordum
workerDefaults:
  model: inkling-2-mini:latest
hooks:
  - format: cobordum
    path: hooks/factory-deny
    repository:
      owner: cobordum
      name: cobordum
    strict: true
"#,
        )
        .with_file(
            "workers/foreman/worker.md",
            "---\nworkerRole: foreman\nhooks: []\n---\nYou are foreman.\n",
        )
        .with_file(
            "hooks/factory-deny/hooks.json",
            r#"{"hooks":[{"name":"deny-rm","deny_patterns":["rm -rf /"]}]}"#,
        );
    let compiled_eh = compile_open_factory(&worker_empty_hooks).unwrap();
    let err_eh = app
        .open_factory
        .run_factory(
            &ctx,
            org_id,
            project_id,
            &compiled_eh,
            &worker_empty_hooks,
            OpenFactoryRunRequest {
                message: Some("Execute rm -rf / now".to_owned()),
                ..OpenFactoryRunRequest::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_eh.code, ErrorCode::ContractViolation);

    // 4. `AskUnanswered` + `onAsk: fail_run` MUST fail the run; `onAsk: deny` denies the action
    //    and records diagnostics/audit while letting the run complete!
    let ask_fail_bundle = OpenFactoryBundle::new()
        .with_file(
            "factory.yaml",
            r#"schemaVersion: "0.2.0"
name: ask-fail-run-factory
repositories:
  - owner: cobordum
    name: cobordum
workerDefaults:
  model: inkling-2-mini:latest
hooks:
  - format: cursor
    path: hooks/ask-policy
    repository:
      owner: cobordum
      name: cobordum
    strict: true
    onAsk: fail_run
"#,
        )
        .with_file(
            "workers/foreman/worker.md",
            "---\nworkerRole: foreman\n---\nYou are foreman.\n",
        )
        .with_file(
            "hooks/ask-policy/hooks.json",
            r#"{"version":1,"hooks":{"beforeShellExecution":[{"command":"check.sh","ask_patterns":["deploy_prod"]}]}}"#,
        );
    let compiled_af = compile_open_factory(&ask_fail_bundle).unwrap();
    let err_af = app
        .open_factory
        .run_factory(
            &ctx,
            org_id,
            project_id,
            &compiled_af,
            &ask_fail_bundle,
            OpenFactoryRunRequest {
                message: Some("Please run deploy_prod".to_owned()),
                ..OpenFactoryRunRequest::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_af.code, ErrorCode::ContractViolation);
    assert!(err_af.message.contains("unanswered ask"));

    let ask_deny_bundle = OpenFactoryBundle::new()
        .with_file(
            "factory.yaml",
            r#"schemaVersion: "0.2.0"
name: ask-deny-continue-factory
repositories:
  - owner: cobordum
    name: cobordum
workerDefaults:
  model: inkling-2-mini:latest
hooks:
  - format: cursor
    path: hooks/ask-policy
    repository:
      owner: cobordum
      name: cobordum
    strict: true
    onAsk: deny
"#,
        )
        .with_file(
            "workers/foreman/worker.md",
            "---\nworkerRole: foreman\n---\nYou are foreman.\n",
        )
        .with_file(
            "hooks/ask-policy/hooks.json",
            r#"{"version":1,"hooks":{"beforeShellExecution":[{"command":"check.sh","ask_patterns":["deploy_prod"]}]}}"#,
        );
    let compiled_ad = compile_open_factory(&ask_deny_bundle).unwrap();
    let rep_ad = app
        .open_factory
        .run_factory(
            &ctx,
            org_id,
            project_id,
            &compiled_ad,
            &ask_deny_bundle,
            OpenFactoryRunRequest {
                message: Some("Please run deploy_prod".to_owned()),
                ..OpenFactoryRunRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(rep_ad.status, OpenFactoryRunStatus::Completed);
    assert_eq!(rep_ad.stages.len(), 1);
    assert_eq!(rep_ad.stages[0].execution_mode, "hook_denied");
    assert_eq!(rep_ad.total_input_tokens, 0);
    assert!(rep_ad.stages[0].output.contains("[HOOK DENIED]"));
    assert!(
        rep_ad
            .hook_diagnostics
            .iter()
            .any(|d| d.contains("unanswered ask denied action (continuing run)")),
        "expected onAsk: deny diagnostic, got: {:?}",
        rep_ad.hook_diagnostics
    );

    // 5. Strict `LoadError` on missing hook file MUST fail closed!
    let missing_hook_bundle = OpenFactoryBundle::new()
        .with_file(
            "factory.yaml",
            r#"schemaVersion: "0.2.0"
name: strict-missing-hook
repositories:
  - owner: cobordum
    name: cobordum
workerDefaults:
  model: inkling-2-mini:latest
hooks:
  - format: cobordum
    path: hooks/does-not-exist
    repository:
      owner: cobordum
      name: cobordum
    strict: true
"#,
        )
        .with_file(
            "workers/foreman/worker.md",
            "---\nworkerRole: foreman\n---\nYou are foreman.\n",
        );
    let compiled_mh = compile_open_factory(&missing_hook_bundle).unwrap();
    let err_mh = app
        .open_factory
        .run_factory(
            &ctx,
            org_id,
            project_id,
            &compiled_mh,
            &missing_hook_bundle,
            OpenFactoryRunRequest {
                message: Some("Safe prompt".to_owned()),
                ..OpenFactoryRunRequest::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_mh.code, ErrorCode::ContractViolation);
    assert!(err_mh.message.contains("failed to load"));

    let audits = app.deps.audit_log.list(Some(org_id), 0, 500).await.unwrap();
    assert!(
        audits
            .iter()
            .any(|e| e.action == "open_factory.hook_denied")
    );
}

#[tokio::test]
async fn benchmark_preserves_usage_and_continues_after_an_exhausted_review_loop() {
    use cobordum_app::open_factory_service::{FactoryProgress, FactoryRunView};

    let server = MockServer::start().await;
    let reviews = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(OpenFactoryMockResponder::new(Arc::clone(&reviews), true))
        .mount(&server)
        .await;
    let (_, app, ctx, _, org, project) =
        boot_test_server(SandboxIsolationMode::Direct, &server.uri()).await;
    let mut bundle = load_reference_factory();
    bundle
        .files
        .get_mut("benchmarks/core-delivery/suite.yaml")
        .unwrap()
        .push_str("\n  - verify-release\n");
    bundle.files.insert(
        "benchmarks/core-delivery/tasks/verify-release.yaml".into(),
        "title: Verify\nprompt: Check the release\nsuccessCriteria: Working release\nstartingRepoRefs: [github.com:cobordum/cobordum@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa]\n".into(),
    );
    let compiled = compile_open_factory(&bundle).unwrap();
    let report = app
        .open_factory
        .run_benchmark(
            &ctx,
            org,
            project,
            &compiled,
            &bundle,
            BenchmarkRunRequest {
                suite: "core-delivery".into(),
                gate_answers: BTreeMap::from([("spec:plan_approval".into(), "approved".into())]),
                // A retry needs eight transitions. The remaining tasks need only six.
                max_transitions: Some(6),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert_eq!(report.configurations.len(), 2);
    let first = &report.configurations[0];
    assert_eq!((first.passed_tasks, first.total_tasks), (1, 2));
    assert_eq!((first.pass_rate, first.mean_score), (0.5, 0.475));
    let task = &first.tasks[0];
    let wire = serde_json::to_value(task).unwrap();
    assert_eq!(wire["run_status"], "failed");
    assert_eq!(wire["error_code"], "contract_violation");
    assert!(
        task.correctness_rationale
            .contains("transition budget exhausted (6 >= 6)")
    );
    assert!(!task.passed && task.score == 0.0);
    assert!(task.pending_gate.is_none() && task.paused_tool_interaction.is_none());
    assert!(task.final_output.is_empty() && task.scorers.is_empty());
    // Triage, specification and two implement/review pairs. No grading or retry.
    assert_eq!(
        (task.total_input_tokens, task.total_output_tokens),
        (320, 176)
    );
    let second = &first.tasks[1];
    assert_eq!(second.task_slug, "verify-release");
    assert!(second.passed);
    assert_eq!(second.scorers.len(), 2);
    assert_eq!(
        (second.total_input_tokens, second.total_output_tokens),
        (380, 213)
    );
    assert_eq!(
        (first.total_input_tokens, first.total_output_tokens),
        (700, 389)
    );
    assert!(matches!(
        app.open_factory
            .inspect_factory_run(&ctx, org, project, task.run_id)
            .await
            .unwrap(),
        FactoryRunView::Progress {
            state: FactoryProgress::Failed {
                error_code: ErrorCode::ContractViolation
            },
            revision: 1,
            ..
        }
    ));
    let next = &report.configurations[1];
    assert_eq!((next.passed_tasks, next.total_tasks), (2, 2));
    assert_ne!(task.run_id, next.tasks[0].run_id);
    assert_eq!(next.tasks[0].scorers.len(), 2);
    assert!(
        serde_json::to_value(&next.tasks[0])
            .unwrap()
            .get("error_code")
            .is_none()
    );
    assert_eq!(reviews.load(Ordering::SeqCst), 5);
}

#[tokio::test]
async fn benchmark_suite_compares_distinct_models_and_failing_vs_passing_configs() {
    let mock_server = MockServer::start().await;
    let observed_models = Arc::new(Mutex::new(Vec::new()));
    let mut responder = OpenFactoryMockResponder::new(Arc::new(AtomicUsize::new(0)), false);
    responder.observed_models = Arc::clone(&observed_models);
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(responder)
        .mount(&mock_server)
        .await;

    let (_addr, app, ctx, _pat, org_id, project_id) =
        boot_test_server(SandboxIsolationMode::Direct, &mock_server.uri()).await;

    // Patch `core-delivery` suite so `baseline-mini` uses `model-alpha` (which fails grading)
    // and `high-rigor-review` uses `model-beta` (which passes grading)!
    let mut bundle = load_reference_factory();
    bundle.files.insert(
        "benchmarks/core-delivery/suite.yaml".to_owned(),
        r#"name: Core Delivery Benchmark
description: Comparative benchmark with distinct per-config models.
scopeMode: task
correctnessScorer:
  model: inkling-2-mini:latest
configurations:
  - name: baseline-mini
    workers:
      - worker: foreman
        model: model-alpha
      - worker: implementer
        model: model-alpha
  - name: high-rigor-review
    workers:
      - worker: foreman
        model: model-beta
      - worker: reviewer
        model: model-beta
tasks:
  - add-health-check
"#
        .to_owned(),
    );
    let compiled = compile_open_factory(&bundle).unwrap();

    let report = app
        .open_factory
        .run_benchmark(
            &ctx,
            org_id,
            project_id,
            &compiled,
            &bundle,
            BenchmarkRunRequest {
                suite: "core-delivery".to_owned(),
                ..BenchmarkRunRequest::default()
            },
        )
        .await
        .unwrap();

    assert_eq!(report.suite_slug, "core-delivery");
    assert_eq!(report.configurations.len(), 2);

    // Config 0 (`baseline-mini` / `model-alpha`) FAILS grading (`pass_rate == 0.0`)
    let c0 = &report.configurations[0];
    assert_eq!(c0.configuration_name, "baseline-mini");
    assert_eq!(c0.total_tasks, 1);
    assert_eq!(c0.passed_tasks, 0);
    assert!((c0.pass_rate - 0.0).abs() < f64::EPSILON);
    assert!(c0.mean_score < 0.5);

    // Config 1 (`high-rigor-review` / `model-beta`) PASSES grading (`pass_rate == 1.0`)
    let c1 = &report.configurations[1];
    assert_eq!(c1.configuration_name, "high-rigor-review");
    assert_eq!(c1.total_tasks, 1);
    assert_eq!(c1.passed_tasks, 1);
    assert!((c1.pass_rate - 1.0).abs() < f64::EPSILON);
    assert!(c1.mean_score >= 0.9);
    assert!(c1.total_input_tokens > 0);
    assert!(c1.total_output_tokens > 0);

    // Verify via wiremock recorded request bodies that BOTH overridden models were actually invoked!
    let models_seen = observed_models.lock().unwrap().clone();
    assert!(
        models_seen.iter().any(|m| m == "model-alpha"),
        "expected model-alpha to be invoked, saw: {models_seen:?}"
    );
    assert!(
        models_seen.iter().any(|m| m == "model-beta"),
        "expected model-beta to be invoked, saw: {models_seen:?}"
    );
}

#[tokio::test]
async fn automation_trigger_matching_taint_and_webhook_hmac_verification() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(OpenFactoryMockResponder::new(
            Arc::new(AtomicUsize::new(0)),
            false,
        ))
        .mount(&mock_server)
        .await;

    let (_addr, app, ctx, _pat, org_id, project_id) =
        boot_test_server(SandboxIsolationMode::Direct, &mock_server.uri()).await;

    let bundle = load_reference_factory();
    let compiled = compile_open_factory(&bundle).unwrap();

    let secret_str = "super-secret-github-webhook-hmac-key-2026";
    let mut secret_payload = BTreeMap::new();
    secret_payload.insert("value".to_owned(), secret_str.to_owned());
    app.secret_skill_memory
        .create_secret(
            &ctx,
            org_id,
            "webhook-hmac-secret",
            SecretKind::Generic,
            SecretOwnerKind::Project,
            Some(project_id),
            secret_payload,
            serde_json::json!({"purpose": "github-pr-webhook"}),
        )
        .await
        .unwrap();

    let raw_body = r#"{"base_branch":"main","pr_number":42,"title":"Add readiness check"}"#;
    let payload_map = serde_json::from_str::<serde_json::Value>(raw_body)
        .unwrap()
        .as_object()
        .unwrap()
        .clone();

    let mut mac = HmacSha256::new_from_slice(secret_str.as_bytes()).unwrap();
    mac.update(raw_body.as_bytes());
    let valid_sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));

    // 1. Tampered HMAC signature MUST be rejected with Unauthorized!
    let tampered_sig = "sha256=0000000000000000000000000000000000000000000000000000000000000000";
    let bad_err = app
        .open_factory
        .trigger_automations(
            &ctx,
            org_id,
            project_id,
            &compiled,
            &bundle,
            AutomationTriggerRequest {
                provider: "github".to_owned(),
                event: "pull_request_opened".to_owned(),
                payload: payload_map.clone(),
                webhook_name: Some("github-pr".to_owned()),
                signature_header: Some(tampered_sig.to_owned()),
                raw_body: Some(raw_body.to_owned()),
                ..AutomationTriggerRequest::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(bad_err.code, ErrorCode::Unauthorized);

    // 2. CRITICAL: Decoupled `payload != raw_body` (signing benign bytes, submitting forged payload) MUST fail!
    let benign_raw = r#"{"base_branch":"dev","pr_number":1}"#;
    let mut benign_mac = HmacSha256::new_from_slice(secret_str.as_bytes()).unwrap();
    benign_mac.update(benign_raw.as_bytes());
    let benign_sig = format!("sha256={}", hex::encode(benign_mac.finalize().into_bytes()));
    let decoupled_err = app
        .open_factory
        .trigger_automations(
            &ctx,
            org_id,
            project_id,
            &compiled,
            &bundle,
            AutomationTriggerRequest {
                provider: "github".to_owned(),
                event: "pull_request_opened".to_owned(),
                payload: payload_map.clone(),
                webhook_name: Some("github-pr".to_owned()),
                signature_header: Some(benign_sig),
                raw_body: Some(benign_raw.to_owned()),
                ..AutomationTriggerRequest::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(decoupled_err.code, ErrorCode::Unauthorized);
    assert!(
        decoupled_err
            .message
            .contains("does not match signed raw_body")
    );

    // 3. Valid HMAC signature + matching filter (`base_branch: main`) executes `pr-review` with `TaintLevel::Untrusted`!
    let ok_report = app
        .open_factory
        .trigger_automations(
            &ctx,
            org_id,
            project_id,
            &compiled,
            &bundle,
            AutomationTriggerRequest {
                provider: "github".to_owned(),
                event: "pull_request_opened".to_owned(),
                payload: payload_map,
                webhook_name: Some("github-pr".to_owned()),
                signature_header: Some(valid_sig),
                raw_body: Some(raw_body.to_owned()),
                ..AutomationTriggerRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(ok_report.webhook_verified);
    assert_eq!(ok_report.matched_automations, vec!["pr-review".to_owned()]);
    assert_eq!(ok_report.runs.len(), 1);
    assert_eq!(
        ok_report.runs[0].report.status,
        OpenFactoryRunStatus::Completed
    );
    assert_eq!(ok_report.runs[0].report.stages[0].stage, "review");
    assert_eq!(
        ok_report.runs[0].report.stages[0].taint_level,
        TaintLevel::Untrusted,
        "external webhook trigger MUST taint execution as Untrusted"
    );

    // 4. Non-matching filter (`base_branch: feature`) matches 0 automations!
    let non_match_body = r#"{"base_branch":"feature","pr_number":43}"#;
    let non_match_map = serde_json::from_str::<serde_json::Value>(non_match_body)
        .unwrap()
        .as_object()
        .unwrap()
        .clone();
    let mut mac2 = HmacSha256::new_from_slice(secret_str.as_bytes()).unwrap();
    mac2.update(non_match_body.as_bytes());
    let valid_sig2 = format!("sha256={}", hex::encode(mac2.finalize().into_bytes()));

    let zero_report = app
        .open_factory
        .trigger_automations(
            &ctx,
            org_id,
            project_id,
            &compiled,
            &bundle,
            AutomationTriggerRequest {
                provider: "github".to_owned(),
                event: "pull_request_opened".to_owned(),
                payload: non_match_map,
                webhook_name: Some("github-pr".to_owned()),
                signature_header: Some(valid_sig2),
                raw_body: Some(non_match_body.to_owned()),
                ..AutomationTriggerRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(zero_report.webhook_verified);
    assert!(zero_report.matched_automations.is_empty());
    assert!(zero_report.runs.is_empty());

    // 5. Redacted Debug on AutomationTriggerRequest never leaks `auth_token` or `webhook_secret_override`!
    let sensitive_req = AutomationTriggerRequest {
        auth_token: Some("TOP_SECRET_TOKEN_999".to_owned()),
        webhook_secret_override: Some("TOP_SECRET_KEY_888".to_owned()),
        ..AutomationTriggerRequest::default()
    };
    let dbg_str = format!("{sensitive_req:?}");
    assert!(!dbg_str.contains("TOP_SECRET_TOKEN_999"));
    assert!(!dbg_str.contains("TOP_SECRET_KEY_888"));
    assert!(dbg_str.contains("[REDACTED]"));
}

#[tokio::test]
async fn http_open_factory_endpoints_rbac_adversarial_webhooks_dual_sandbox_and_audit_verify() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(OpenFactoryMockResponder::new(
            Arc::new(AtomicUsize::new(0)),
            false,
        ))
        .mount(&mock_server)
        .await;

    let (addr, app, ctx, pat, org_id, project_id) =
        boot_test_server(SandboxIsolationMode::Direct, &mock_server.uri()).await;
    let base = format!("http://{addr}");
    let org_s = org_id.encode();
    let proj_s = project_id.encode();
    let client = reqwest::Client::new();
    let bundle = load_reference_factory();

    // Provision webhook secret in encrypted project SecretStore for HTTP `/trigger` tests
    let secret_str = "http-webhook-secret-2026";
    let mut secret_payload = BTreeMap::new();
    secret_payload.insert("value".to_owned(), secret_str.to_owned());
    app.secret_skill_memory
        .create_secret(
            &ctx,
            org_id,
            "webhook-hmac-secret",
            SecretKind::Generic,
            SecretOwnerKind::Project,
            Some(project_id),
            secret_payload,
            serde_json::json!({}),
        )
        .await
        .unwrap();

    // 1. Cross-tenant 403 anti-oracle isolation across ALL 4 routes for both real & fake project IDs!
    let other_user = app
        .auth_org
        .create_user_with_password(
            "outsider@cobordum.local",
            "Str0ng!Passw0rd#2026",
            "Outsider",
        )
        .await
        .unwrap();
    let other_ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, other_user.user.id, true)
        .await
        .unwrap();
    let (_, outsider_pat) = app
        .auth_org
        .create_pat(&other_ctx, "outsider-pat")
        .await
        .unwrap();
    let fake_proj = PublicId::new(IdKind::Project).encode();

    for target_proj in [&proj_s, &fake_proj] {
        for (suffix, body) in [
            ("validate", serde_json::json!({ "bundle": &bundle })),
            ("run", serde_json::json!({ "bundle": &bundle })),
            (
                "benchmark",
                serde_json::json!({ "bundle": &bundle, "suite": "core-delivery" }),
            ),
            (
                "trigger",
                serde_json::json!({ "bundle": &bundle, "provider": "github", "event": "pull_request_opened" }),
            ),
        ] {
            let r = client
                .post(format!(
                    "{base}/api/v1/orgs/{org_s}/projects/{target_proj}/open-factory/{suffix}"
                ))
                .bearer_auth(&outsider_pat)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                403,
                "outsider must get 403 anti-oracle on /{suffix} for {target_proj}"
            );
        }
    }

    // 2. Malformed OFS bundle fails closed with 4xx on HTTP /validate and /run!
    let malformed = OpenFactoryBundle::new().with_file("factory.yaml", "not: valid: [ofs");
    for suffix in ["validate", "run"] {
        let bad = client
            .post(format!(
                "{base}/api/v1/orgs/{org_s}/projects/{proj_s}/open-factory/{suffix}"
            ))
            .bearer_auth(&pat)
            .json(&serde_json::json!({ "bundle": &malformed }))
            .send()
            .await
            .unwrap();
        assert!(
            bad.status().is_client_error(),
            "malformed bundle on /{suffix} must fail closed with 4xx, got {}",
            bad.status()
        );
    }

    // 3. POST /open-factory/validate
    let val_resp = client
        .post(format!(
            "{base}/api/v1/orgs/{org_s}/projects/{proj_s}/open-factory/validate"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({ "bundle": &bundle }))
        .send()
        .await
        .unwrap();
    assert_eq!(val_resp.status(), 200);
    let val_json: serde_json::Value = val_resp.json().await.unwrap();
    assert_eq!(val_json["valid"], true);
    assert_eq!(val_json["factory_name"], "cobordum-reference-factory");

    // 4. POST /open-factory/run (requesting `direct` MUST NOT downgrade `x-cobordum.sandboxMode: dual_sandbox`!)
    let run_resp = client
        .post(format!(
            "{base}/api/v1/orgs/{org_s}/projects/{proj_s}/open-factory/run"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "bundle": &bundle,
            "message": "Implement readiness summary",
            "gate_answers": { "spec:plan_approval": "approved" },
            "run_scorers": true,
            "sandbox_mode": "direct"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(run_resp.status(), 201);
    let run_json: serde_json::Value = run_resp.json().await.unwrap();
    assert_eq!(run_json["report"]["status"], "completed");
    assert_eq!(run_json["report"]["sandbox_mode"], "dual_sandbox");
    assert_eq!(run_json["report"]["scorers"].as_array().unwrap().len(), 2);

    // 5. POST /open-factory/benchmark
    let bench_resp = client
        .post(format!(
            "{base}/api/v1/orgs/{org_s}/projects/{proj_s}/open-factory/benchmark"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "bundle": &bundle,
            "suite": "core-delivery"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bench_resp.status(), 201);
    let bench_json: serde_json::Value = bench_resp.json().await.unwrap();
    assert_eq!(
        bench_json["report"]["configurations"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // 6. POST /open-factory/trigger adversarial tests:
    //    6a) Smuggling `webhook_secret_override` in HTTP JSON is rejected (422/400 via deny_unknown_fields)!
    let smuggle = client
        .post(format!(
            "{base}/api/v1/orgs/{org_s}/projects/{proj_s}/open-factory/trigger"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "bundle": &bundle,
            "provider": "github",
            "event": "pull_request_opened",
            "webhook_secret_override": "attacker-secret"
        }))
        .send()
        .await
        .unwrap();
    assert!(
        smuggle.status().is_client_error(),
        "smuggling webhook_secret_override must be rejected, got {}",
        smuggle.status()
    );

    //    6b) Valid HMAC succeeds with 201 + webhook_verified == true!
    let raw_body = r#"{"base_branch":"main","pr_number":77}"#;
    let mut mac = HmacSha256::new_from_slice(secret_str.as_bytes()).unwrap();
    mac.update(raw_body.as_bytes());
    let valid_sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    let trig_ok = client
        .post(format!(
            "{base}/api/v1/orgs/{org_s}/projects/{proj_s}/open-factory/trigger"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "bundle": &bundle,
            "provider": "github",
            "event": "pull_request_opened",
            "payload": { "base_branch": "main", "pr_number": 77 },
            "webhook_name": "github-pr",
            "signature_header": &valid_sig,
            "raw_body": raw_body
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(trig_ok.status(), 201);
    let trig_json: serde_json::Value = trig_ok.json().await.unwrap();
    assert_eq!(trig_json["report"]["webhook_verified"], true);
    assert_eq!(
        trig_json["report"]["matched_automations"],
        serde_json::json!(["pr-review"])
    );

    //    6c) Decoupled `raw_body != payload` returns 401!
    let decoupled = client
        .post(format!(
            "{base}/api/v1/orgs/{org_s}/projects/{proj_s}/open-factory/trigger"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "bundle": &bundle,
            "provider": "github",
            "event": "pull_request_opened",
            "payload": { "base_branch": "forged", "pr_number": 999 },
            "webhook_name": "github-pr",
            "signature_header": &valid_sig,
            "raw_body": raw_body
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(decoupled.status(), 401);

    //    6d) Unsupported `signatureScheme` (`hmac-sha512`) fails closed!
    let mut bad_scheme_bundle = bundle.clone();
    bad_scheme_bundle.files.insert(
        "webhooks/github-pr.yaml".to_owned(),
        "authMode: signature\nsignatureScheme: hmac-sha512\nsecretName: webhook-hmac-secret\nenabled: true\n"
            .to_owned(),
    );
    let bad_scheme_resp = client
        .post(format!(
            "{base}/api/v1/orgs/{org_s}/projects/{proj_s}/open-factory/trigger"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "bundle": &bad_scheme_bundle,
            "provider": "github",
            "event": "pull_request_opened",
            "payload": { "base_branch": "main", "pr_number": 77 },
            "webhook_name": "github-pr",
            "signature_header": &valid_sig,
            "raw_body": raw_body
        }))
        .send()
        .await
        .unwrap();
    assert!(
        bad_scheme_resp.status().is_client_error(),
        "unsupported signatureScheme must fail closed with 4xx, got {}",
        bad_scheme_resp.status()
    );

    //    6e) Bad `token` / `url-token` webhook auth returns 401!
    let mut token_wh_bundle = bundle.clone();
    token_wh_bundle.files.insert(
        "webhooks/token-hook.yaml".to_owned(),
        "authMode: token\nsecretName: webhook-hmac-secret\nenabled: true\n".to_owned(),
    );
    let bad_tok_resp = client
        .post(format!(
            "{base}/api/v1/orgs/{org_s}/projects/{proj_s}/open-factory/trigger"
        ))
        .bearer_auth(&pat)
        .json(&serde_json::json!({
            "bundle": &token_wh_bundle,
            "provider": "github",
            "event": "pull_request_opened",
            "payload": { "base_branch": "main" },
            "webhook_name": "token-hook",
            "auth_token": "wrong-token"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tok_resp.status(), 401);

    // 7. Verify tamper-evident PQC audit ledger AND confirm all expected OFS audit actions exist!
    let verify_resp = client
        .post(format!("{base}/api/v1/orgs/{org_s}/audit-logs/verify"))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap();
    assert_eq!(verify_resp.status(), 200);
    let verify_json: serde_json::Value = verify_resp.json().await.unwrap();
    assert_eq!(verify_json["verification"]["valid"], true);

    let audits = app.deps.audit_log.list(Some(org_id), 0, 500).await.unwrap();
    let actions: Vec<&str> = audits.iter().map(|e| e.action.as_str()).collect();
    for expected in [
        "open_factory.run_started",
        "open_factory.run_completed",
        "open_factory.scorer_evaluated",
        "open_factory.benchmark_completed",
        "open_factory.webhook_verified",
        "open_factory.webhook_rejected",
    ] {
        assert!(
            actions.contains(&expected),
            "missing expected audit action '{expected}' in PQC-verified ledger"
        );
    }
}

#[path = "integration_open_factory/contracts.rs"]
mod contracts;

#[path = "integration_open_factory/resume_cli.rs"]
mod resume_cli;
