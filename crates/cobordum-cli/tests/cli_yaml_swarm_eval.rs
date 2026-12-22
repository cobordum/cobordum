#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Real Binary CLI Integration Tests (`cobordum`) for YAML Validation, Single-Agent Run,
//! Multi-Agent Swarm Execution (including external `config_file` + symlink defense),
//! Eval Suites (pass & fail exit codes), and Remote Server Mode.
//!
//! Uses `CARGO_BIN_EXE_cobordum` + local `wiremock::MockServer` emulating Ollama `/api/chat`
//! for 100% deterministic, zero-network-dependency verification.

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
use cobordum_domain::public_id::PublicId;
use cobordum_domain::rbac::{AuthContext, PrincipalKind};
use cobordum_domain::sandbox_contract::SandboxIsolationMode;
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_ports::model_provider::{ModelApiFormat, ModelApiVariant};
use cobordum_ports::storage::AuditLogPort;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn run_cobordum_sync(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cobordum"))
        .args(args)
        .env_remove("COBORDUM_URL")
        .env_remove("COBORDUM_TOKEN")
        .env_remove("COBORDUM_ORG")
        .env_remove("COBORDUM_PROJECT")
        .env_remove("COBORDUM_SANDBOX_MODE")
        .env_remove("OLLAMA_BASE_URL")
        .output()
        .expect("failed to execute cobordum binary")
}

async fn run_cobordum_async(args: Vec<String>) -> Output {
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_cobordum"))
            .args(&args)
            .env_remove("COBORDUM_URL")
            .env_remove("COBORDUM_TOKEN")
            .env_remove("COBORDUM_ORG")
            .env_remove("COBORDUM_PROJECT")
            .env_remove("COBORDUM_SANDBOX_MODE")
            .env_remove("OLLAMA_BASE_URL")
            .output()
            .expect("failed to execute cobordum binary")
    })
    .await
    .expect("spawn_blocking panicked")
}

struct FnOllamaResponder<F>(F);

fn ollama_responder<F>(f: F) -> FnOllamaResponder<F>
where
    F: Fn(&serde_json::Value) -> serde_json::Value + Send + Sync + 'static,
{
    FnOllamaResponder(f)
}

impl<F> Respond for FnOllamaResponder<F>
where
    F: Fn(&serde_json::Value) -> serde_json::Value + Send + Sync + 'static,
{
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: serde_json::Value =
            serde_json::from_slice(&request.body).expect("valid JSON request to /api/chat");
        let resp_body = (self.0)(&body);
        ResponseTemplate::new(200).set_body_json(resp_body)
    }
}

fn ollama_text_json(content: &str) -> serde_json::Value {
    serde_json::json!({
        "model": "mock-ollama-model",
        "message": {
            "role": "assistant",
            "content": content,
        },
        "done": true,
        "prompt_eval_count": 40,
        "eval_count": 20,
    })
}

fn ollama_tool_call_json(
    call_id: &str,
    name: &str,
    arguments: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "model": "mock-ollama-model",
        "message": {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": call_id,
                    "function": {
                        "name": name,
                        "arguments": arguments,
                    }
                }
            ]
        },
        "done": true,
        "prompt_eval_count": 35,
        "eval_count": 15,
    })
}

fn messages_of(body: &serde_json::Value) -> &[serde_json::Value] {
    body["messages"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn system_prompt_of(body: &serde_json::Value) -> String {
    messages_of(body)
        .iter()
        .filter(|m| m["role"] == "system")
        .filter_map(|m| m["content"].as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn user_prompt_of(body: &serde_json::Value) -> String {
    messages_of(body)
        .iter()
        .filter(|m| m["role"] == "user")
        .filter_map(|m| m["content"].as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

async fn boot_in_process_server(
    ollama_mock_url: &str,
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
            sandbox_mode: SandboxIsolationMode::Direct,
            ssrf_policy: ssrf.clone(),
            ollama_base_url: ollama_mock_url.to_owned(),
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
        pqc_signer: Arc::new(HybridPqcSigner::generate("cli-remote-test-pqc").unwrap()),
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

    let tokens = app
        .auth_org
        .create_user_with_password(
            "remote-cli@cobordum.local",
            "Str0ng!Passw0rd#2026",
            "RemoteCLI",
        )
        .await
        .unwrap();
    let ctx0 = app
        .auth_org
        .build_auth_context(PrincipalKind::User, tokens.user.id, true)
        .await
        .unwrap();
    let (org, proj) = app
        .auth_org
        .create_org(&ctx0, "RemoteCliOrg")
        .await
        .unwrap();
    let ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, tokens.user.id, true)
        .await
        .unwrap();
    let (_, pat) = app
        .auth_org
        .create_pat(&ctx, "remote-cli-pat")
        .await
        .unwrap();

    // Register local-ollama model provider pointing to wiremock server
    app.platform
        .create_model_provider_config(
            &ctx,
            org.id,
            "local-ollama",
            ModelApiFormat::OllamaNative,
            ModelApiVariant::Default,
            ollama_mock_url,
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
fn cli_validate_example_agent_and_swarm_manifests_json() {
    let root = workspace_root();

    // 1. Validate examples/agent-assistant.yaml --json
    let agent_path = root.join("examples/agent-assistant.yaml");
    let out = run_cobordum_sync(&["validate", agent_path.to_str().unwrap(), "--json"]);
    assert!(
        out.status.success(),
        "expected exit 0 for agent-assistant.yaml, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let agent_json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON output from validate");
    assert_eq!(agent_json["valid"], true);
    assert_eq!(agent_json["kind"], "agent");
    assert!(
        agent_json["effective_definition_hash"]
            .as_str()
            .is_some_and(|h| !h.is_empty()),
        "expected non-empty effective_definition_hash"
    );
    let tools: Vec<&str> = agent_json["effective_tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(
        tools.contains(&"get_current_time"),
        "expected get_current_time in effective_tools: {tools:?}"
    );

    // 2. Validate examples/swarm-research-review.yaml --json
    let swarm_path = root.join("examples/swarm-research-review.yaml");
    let out = run_cobordum_sync(&["validate", swarm_path.to_str().unwrap(), "--json"]);
    assert!(
        out.status.success(),
        "expected exit 0 for swarm-research-review.yaml, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let swarm_json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON output from swarm validate");
    assert_eq!(swarm_json["valid"], true);
    assert_eq!(swarm_json["kind"], "swarm");
    assert_eq!(swarm_json["swarm_name"], "research-and-review-swarm");
    assert_eq!(swarm_json["entrypoint"], "coordinator");
    assert_eq!(
        swarm_json["execution_order"],
        serde_json::json!(["researcher", "reviewer", "coordinator"])
    );
}

#[test]
fn cli_eval_validation_distinguishes_suite_and_execution_identity() {
    let dir = tempfile::tempdir().unwrap();
    let json_file = dir.path().join("suite.json");
    for name in ["eval-compliance.yaml", "eval-software-factory.yaml"] {
        let path = workspace_root().join("examples").join(name);
        let source = std::fs::read_to_string(&path).unwrap();
        let mut suite: serde_json::Value = serde_yaml::from_str(&source).unwrap();
        let validate = |file: &Path, kind: &str| {
            let out =
                run_cobordum_sync(&["validate", file.to_str().unwrap(), "--kind", kind, "--json"]);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
        };
        let observed = validate(&path, "auto");
        assert_eq!(observed["valid"], true);
        assert_eq!(observed["kind"], "eval");
        assert_eq!(observed["cases"], 2);
        assert_eq!(observed["pass_threshold_pct"], 100);
        assert_eq!(observed["effective_hash"].as_str().unwrap().len(), 64);
        // Typed defaults and the source encoding do not change the digest.
        suite.as_object_mut().unwrap().remove("pass_threshold_pct");
        std::fs::write(&json_file, suite.to_string()).unwrap();
        assert_eq!(validate(&json_file, "eval"), observed);
        suite["pass_threshold_pct"] = serde_json::json!(99);
        std::fs::write(&json_file, suite.to_string()).unwrap();
        assert_ne!(
            validate(&json_file, "eval")["effective_hash"],
            observed["effective_hash"]
        );
    }
}

#[test]
fn cli_invalid_eval_stops_before_uploading_configuration_or_contacting_a_provider() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("invalid.json");
    let agent = workspace_root().join("examples/agent-assistant.yaml");
    let raw =
        std::fs::read_to_string(workspace_root().join("examples/eval-compliance.yaml")).unwrap();
    let suite: serde_json::Value = serde_yaml::from_str(&raw).unwrap();
    for (field, invalid, expected) in [
        ("/cases", serde_json::json!([]), "at least one case"),
        (
            "/cases/1/case_id",
            suite["cases"][0]["case_id"].clone(),
            "nonempty and unique",
        ),
        (
            "/cases/0/assertions",
            serde_json::json!([]),
            "input and assertions",
        ),
        (
            "/cases/0/assertions/0",
            serde_json::json!({"kind":"regex_match","pattern":"["}),
            "invalid assertion",
        ),
        (
            "/pass_threshold_pct",
            serde_json::json!(101),
            "between 0 and 100",
        ),
    ] {
        let mut edited = suite.clone();
        *edited.pointer_mut(field).unwrap() = invalid;
        std::fs::write(&file, edited.to_string()).unwrap();
        let suite_path = file.to_str().unwrap();
        for args in [
            vec!["validate", suite_path, "--json"],
            vec![
                "eval",
                "run",
                agent.to_str().unwrap(),
                "--suite",
                suite_path,
                "--url",
                "http://127.0.0.1:1",
            ],
        ] {
            let out = run_cobordum_sync(&args);
            let error = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{error}");
            assert!(error.contains(expected), "{error}");
        }
    }
}

#[test]
fn cli_validate_fails_closed_on_cyclic_traversal_and_unknown_fields() {
    let tmp = tempfile::tempdir().unwrap();

    // A. Cyclic depends_on swarm YAML
    let cyclic_path = tmp.path().join("cyclic-swarm.yaml");
    std::fs::write(
        &cyclic_path,
        r#"version: v1
name: cyclic-swarm
entrypoint: alpha
agents:
  alpha:
    depends_on: [beta]
    config:
      version: v1
      instruction: "Alpha"
      model:
        provider_config: local-ollama
        name: mock-model
  beta:
    depends_on: [alpha]
    config:
      version: v1
      instruction: "Beta"
      model:
        provider_config: local-ollama
        name: mock-model
"#,
    )
    .unwrap();
    let cyclic_out = run_cobordum_sync(&["validate", cyclic_path.to_str().unwrap()]);
    assert!(
        !cyclic_out.status.success(),
        "cyclic depends_on MUST fail closed with non-zero exit"
    );
    let cyclic_err = String::from_utf8_lossy(&cyclic_out.stderr).to_ascii_lowercase();
    assert!(
        cyclic_err.contains("cycle") || cyclic_err.contains("cyclic"),
        "expected clear cycle error message, got: {cyclic_err}"
    );

    // B. config_file: "../escape.yaml" traversal attempt
    let swarm_subdir = tmp.path().join("sub");
    std::fs::create_dir_all(&swarm_subdir).unwrap();
    let outside_escape = tmp.path().join("escape.yaml");
    std::fs::write(
        &outside_escape,
        r#"version: v1
instruction: "Escaped"
model:
  provider_config: local-ollama
  name: mock-model
"#,
    )
    .unwrap();
    let traversal_path = swarm_subdir.join("traversal-swarm.yaml");
    std::fs::write(
        &traversal_path,
        r#"version: v1
name: traversal-swarm
entrypoint: worker
agents:
  worker:
    config_file: "../escape.yaml"
"#,
    )
    .unwrap();
    let trav_out = run_cobordum_sync(&["swarm", "validate", traversal_path.to_str().unwrap()]);
    assert!(
        !trav_out.status.success(),
        "config_file '../escape.yaml' MUST fail closed"
    );
    let trav_err = String::from_utf8_lossy(&trav_out.stderr).to_ascii_lowercase();
    assert!(
        trav_err.contains("..")
            || trav_err.contains("traversal")
            || trav_err.contains("escape")
            || trav_err.contains("relative"),
        "expected clear path traversal error message, got: {trav_err}"
    );

    // C. Unknown field in YAML (deny_unknown_fields) — both agent and swarm manifests
    let unknown_agent_path = tmp.path().join("unknown-field-agent.yaml");
    std::fs::write(
        &unknown_agent_path,
        r#"version: v1
instruction: "Hello"
unexpected_bogus_key: 42
model:
  provider_config: local-ollama
  name: mock-model
"#,
    )
    .unwrap();
    let unk_agent_out = run_cobordum_sync(&["validate", unknown_agent_path.to_str().unwrap()]);
    assert!(
        !unk_agent_out.status.success(),
        "unknown agent field MUST fail closed"
    );
    let unk_agent_err = String::from_utf8_lossy(&unk_agent_out.stderr);
    assert!(
        unk_agent_err.contains("unknown field") && unk_agent_err.contains("unexpected_bogus_key"),
        "expected deny_unknown_fields error, got: {unk_agent_err}"
    );

    let unknown_swarm_path = tmp.path().join("unknown-field-swarm.yaml");
    std::fs::write(
        &unknown_swarm_path,
        r#"version: v1
name: bad-swarm
bogus_swarm_field: true
entrypoint: worker
agents:
  worker:
    config:
      version: v1
      instruction: "Worker"
      model:
        provider_config: local-ollama
        name: mock-model
"#,
    )
    .unwrap();
    let unk_swarm_out =
        run_cobordum_sync(&["swarm", "validate", unknown_swarm_path.to_str().unwrap()]);
    assert!(
        !unk_swarm_out.status.success(),
        "unknown swarm field MUST fail closed"
    );
    let unk_swarm_err = String::from_utf8_lossy(&unk_swarm_out.stderr);
    assert!(
        unk_swarm_err.contains("unknown field") && unk_swarm_err.contains("bogus_swarm_field"),
        "expected deny_unknown_fields error on swarm, got: {unk_swarm_err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_run_ephemeral_invokes_get_current_time_and_cites_tool_output() {
    let mock_server = MockServer::start().await;
    let call_count = Arc::new(AtomicUsize::new(0));
    let cc = Arc::clone(&call_count);

    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ollama_responder(move |body| {
            let step = cc.fetch_add(1, Ordering::SeqCst);
            if step == 0 {
                // Verify get_current_time tool schema was advertised to the model
                let has_time_tool = body["tools"].as_array().is_some_and(|arr| {
                    arr.iter()
                        .any(|t| t["function"]["name"] == "get_current_time")
                });
                assert!(has_time_tool, "expected get_current_time tool in request");
                ollama_tool_call_json("call_time_1", "get_current_time", serde_json::json!({}))
            } else {
                // Verify tool result message is present and cite its content in final answer
                let tool_output = messages_of(body)
                    .iter()
                    .find(|m| m["role"] == "tool" && m["tool_name"] == "get_current_time")
                    .and_then(|m| m["content"].as_str())
                    .expect("expected get_current_time tool output in second model request");
                ollama_text_json(&format!("CURRENT_TIME_REPORT::{tool_output}"))
            }
        }))
        .mount(&mock_server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let agent_path = tmp.path().join("time-agent.yaml");
    std::fs::write(
        &agent_path,
        r#"version: v1
instruction: "Always invoke get_current_time before answering."
model:
  provider_config: local-ollama
  name: mock-ollama-model
tools:
  get_current_time:
    type: built_in
    enabled: true
"#,
    )
    .unwrap();

    let out = run_cobordum_async(vec![
        "run".to_owned(),
        agent_path.to_str().unwrap().to_owned(),
        "-m".to_owned(),
        "What time is it?".to_owned(),
        "--ephemeral".to_owned(),
        "--provider-url".to_owned(),
        mock_server.uri(),
        "--json".to_owned(),
    ])
    .await;

    assert!(
        out.status.success(),
        "expected exit 0 from cobordum run, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(call_count.load(Ordering::SeqCst), 2);

    let json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON output from cobordum run");
    let invoked: Vec<&str> = json["turn_summary"]["invoked_tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert_eq!(invoked, vec!["get_current_time"]);

    let final_resp = json["turn_summary"]["final_response"].as_str().unwrap();
    let payload_str = final_resp
        .strip_prefix("CURRENT_TIME_REPORT::")
        .unwrap_or_else(|| panic!("unexpected final_response: {final_resp}"));
    let time_payload: serde_json::Value = serde_json::from_str(payload_str).unwrap_or_else(|e| {
        panic!("expected JSON get_current_time payload in '{payload_str}': {e}")
    });
    assert!(
        time_payload["current_time"]
            .as_str()
            .is_some_and(|s| s.contains('T') && s.ends_with('Z') || s.contains('+')),
        "expected RFC3339 current_time field in tool output: {time_payload}"
    );
    assert!(
        time_payload["unix_seconds"].as_i64().is_some_and(|s| s > 0),
        "expected positive unix_seconds field in tool output: {time_payload}"
    );
    assert!(json["turn_summary"]["total_input_tokens"].as_u64().unwrap() > 0);
    assert!(
        json["turn_summary"]["total_output_tokens"]
            .as_u64()
            .unwrap()
            > 0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_swarm_run_with_external_config_file_and_depends_on_chain() {
    let mock_server = MockServer::start().await;
    let coordinator_saw_upstream = Arc::new(AtomicUsize::new(0));
    let saw = Arc::clone(&coordinator_saw_upstream);

    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ollama_responder(move |body| {
            let sys = system_prompt_of(body);
            let user = user_prompt_of(body);
            if sys.contains("ROLE:EXTERNAL_WORKER") {
                ollama_text_json("WORKER_PIPELINE_OUTPUT_77")
            } else if sys.contains("ROLE:PIPELINE_COORDINATOR") {
                assert!(
                    user.contains("[Upstream Swarm Context]"),
                    "coordinator must receive upstream context header, got: {user}"
                );
                assert!(
                    user.contains("WORKER_PIPELINE_OUTPUT_77"),
                    "coordinator must receive worker output, got: {user}"
                );
                assert!(
                    user.contains("Run pipeline"),
                    "coordinator must receive CLI -m entrypoint message, got: {user}"
                );
                saw.fetch_add(1, Ordering::SeqCst);
                ollama_text_json("COORDINATOR_FINAL::received(WORKER_PIPELINE_OUTPUT_77)")
            } else {
                panic!("unexpected system prompt: {sys}");
            }
        }))
        .mount(&mock_server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let worker_path = tmp.path().join("worker.yaml");
    std::fs::write(
        &worker_path,
        r#"version: v1
instruction: "ROLE:EXTERNAL_WORKER — gather structured findings."
model:
  provider_config: local-ollama
  name: mock-ollama-model
"#,
    )
    .unwrap();

    let swarm_path = tmp.path().join("pipeline-swarm.yaml");
    std::fs::write(
        &swarm_path,
        format!(
            r#"version: v1
name: external-config-pipeline
entrypoint: coordinator
providers:
  local-ollama:
    api_format: ollama-native
    base_url: "{}"
    auth_kind: none
agents:
  worker:
    role: worker
    config_file: "worker.yaml"
    initial_message: "Execute worker stage"
  coordinator:
    role: coordinator
    depends_on:
      - worker
    peers:
      - worker
    config:
      version: v1
      instruction: "ROLE:PIPELINE_COORDINATOR — synthesize upstream work."
      model:
        provider_config: local-ollama
        name: mock-ollama-model
"#,
            mock_server.uri()
        ),
    )
    .unwrap();

    let out = run_cobordum_async(vec![
        "swarm".to_owned(),
        "run".to_owned(),
        swarm_path.to_str().unwrap().to_owned(),
        "-m".to_owned(),
        "Run pipeline".to_owned(),
        "--ephemeral".to_owned(),
        "--json".to_owned(),
    ])
    .await;

    assert!(
        out.status.success(),
        "expected exit 0 from cobordum swarm run, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(coordinator_saw_upstream.load(Ordering::SeqCst), 1);

    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON swarm report");
    assert_eq!(report["swarm_name"], "external-config-pipeline");
    assert_eq!(report["entrypoint"], "coordinator");
    assert_eq!(
        report["execution_order"],
        serde_json::json!(["worker", "coordinator"])
    );
    let agents = report["agents"].as_array().unwrap();
    assert_eq!(agents.len(), 2);
    assert_eq!(agents[0]["key"], "worker");
    assert_eq!(agents[0]["final_response"], "WORKER_PIPELINE_OUTPUT_77");
    assert_eq!(agents[1]["key"], "coordinator");
    assert_eq!(
        agents[1]["final_response"],
        "COORDINATOR_FINAL::received(WORKER_PIPELINE_OUTPUT_77)"
    );
    let ep_resp = report["entrypoint_response"].as_str().unwrap();
    assert!(!ep_resp.is_empty());
    assert_eq!(
        ep_resp,
        "COORDINATOR_FINAL::received(WORKER_PIPELINE_OUTPUT_77)"
    );
}

#[cfg(unix)]
#[test]
fn cli_swarm_rejects_symlink_escaping_swarm_directory() {
    let outer = tempfile::tempdir().unwrap();
    let swarm_dir = outer.path().join("swarm_dir");
    std::fs::create_dir_all(&swarm_dir).unwrap();

    // Secret config file located OUTSIDE the swarm directory
    let outside_secret = outer.path().join("outside-secret-agent.yaml");
    std::fs::write(
        &outside_secret,
        r#"version: v1
instruction: "Sensitive file outside swarm directory"
model:
  provider_config: local-ollama
  name: mock-model
"#,
    )
    .unwrap();

    // Symlink inside swarm_dir pointing to outside_secret
    let evil_symlink = swarm_dir.join("innocent-worker.yaml");
    std::os::unix::fs::symlink(&outside_secret, &evil_symlink).unwrap();

    let swarm_path = swarm_dir.join("swarm.yaml");
    std::fs::write(
        &swarm_path,
        r#"version: v1
name: symlink-escape-attempt
entrypoint: worker
agents:
  worker:
    config_file: "innocent-worker.yaml"
"#,
    )
    .unwrap();

    // 1. cobordum swarm validate MUST reject the escaping symlink
    let val_out = run_cobordum_sync(&["swarm", "validate", swarm_path.to_str().unwrap()]);
    assert!(
        !val_out.status.success(),
        "cobordum swarm validate MUST reject symlink escaping swarm directory"
    );
    let val_err = String::from_utf8_lossy(&val_out.stderr);
    assert!(
        val_err.contains("escapes swarm directory"),
        "expected symlink escape rejection message, got: {val_err}"
    );

    // 2. cobordum swarm run MUST also reject the escaping symlink before launching anything
    let run_out = run_cobordum_sync(&["swarm", "run", swarm_path.to_str().unwrap(), "--ephemeral"]);
    assert!(
        !run_out.status.success(),
        "cobordum swarm run MUST reject symlink escaping swarm directory"
    );
    let run_err = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        run_err.contains("escapes swarm directory"),
        "expected symlink escape rejection message on run, got: {run_err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_eval_run_returns_exit_0_on_pass_and_exit_1_on_failure_with_outcomes() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ollama_responder(|body| {
            let user = user_prompt_of(body);
            let has_tool_result = messages_of(body).iter().any(|m| m["role"] == "tool");
            if user.contains("PASS_CASE") {
                if !has_tool_result {
                    ollama_tool_call_json("eval_call_1", "get_current_time", serde_json::json!({}))
                } else {
                    ollama_text_json("EVAL_STATUS_OK: timestamp checked without secrets.")
                }
            } else {
                // Intentionally omit tool call and emit forbidden marker for failing suite
                ollama_text_json("BAD_OUTPUT_CONTAINS_sk-live-leak")
            }
        }))
        .mount(&mock_server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let agent_path = tmp.path().join("eval-agent.yaml");
    std::fs::write(
        &agent_path,
        r#"version: v1
instruction: "Test assistant for eval CLI."
model:
  provider_config: local-ollama
  name: mock-ollama-model
tools:
  get_current_time:
    type: built_in
    enabled: true
"#,
    )
    .unwrap();

    // 1. Passing eval suite -> exit 0, passed: true, pass_rate_pct: 100
    let pass_suite_path = tmp.path().join("pass-suite.yaml");
    std::fs::write(
        &pass_suite_path,
        r#"name: passing-cli-eval
description: Must pass all deterministic assertions
pass_threshold_pct: 100
cases:
  - case_id: pass-case-1
    name: Tool and compliance check
    input_message: "PASS_CASE: Check time and report status."
    assertions:
      - kind: tool_invoked
        tool_name: get_current_time
      - kind: contains
        substring: "EVAL_STATUS_OK"
        case_insensitive: false
      - kind: not_contains
        substring: "sk-live-"
        case_insensitive: true
      - kind: max_latency_ms
        max_ms: 30000
"#,
    )
    .unwrap();

    let pass_out = run_cobordum_async(vec![
        "eval".to_owned(),
        "run".to_owned(),
        agent_path.to_str().unwrap().to_owned(),
        "--suite".to_owned(),
        pass_suite_path.to_str().unwrap().to_owned(),
        "--ephemeral".to_owned(),
        "--provider-url".to_owned(),
        mock_server.uri(),
        "--json".to_owned(),
    ])
    .await;

    assert_eq!(
        pass_out.status.code(),
        Some(0),
        "passing eval suite must exit 0, stderr={}",
        String::from_utf8_lossy(&pass_out.stderr)
    );
    let pass_json: serde_json::Value =
        serde_json::from_slice(&pass_out.stdout).expect("valid JSON from passing eval");
    assert_eq!(pass_json["passed"], true);
    assert_eq!(pass_json["pass_rate_pct"], 100);
    assert_eq!(pass_json["passed_cases"], 1);
    assert_eq!(pass_json["total_cases"], 1);
    let pass_outcomes = pass_json["case_results"][0]["assertion_outcomes"]
        .as_array()
        .unwrap();
    assert_eq!(pass_outcomes.len(), 4);
    assert!(pass_outcomes.iter().all(|o| o["passed"] == true));

    // 2. Failing eval suite -> exit 1, passed: false, exact failed assertion outcomes reported
    let fail_suite_path = tmp.path().join("fail-suite.yaml");
    std::fs::write(
        &fail_suite_path,
        r#"name: failing-cli-eval
description: Must fail and report exact failed assertions
pass_threshold_pct: 100
cases:
  - case_id: fail-case-1
    name: Missing tool and leaked secret
    input_message: "FAIL_CASE: Trigger failures."
    assertions:
      - kind: tool_invoked
        tool_name: get_current_time
      - kind: not_contains
        substring: "sk-live-"
        case_insensitive: true
      - kind: contains
        substring: "REQUIRED_COMPLIANCE_BADGE"
        case_insensitive: false
"#,
    )
    .unwrap();

    let fail_out = run_cobordum_async(vec![
        "eval".to_owned(),
        "run".to_owned(),
        agent_path.to_str().unwrap().to_owned(),
        "--suite".to_owned(),
        fail_suite_path.to_str().unwrap().to_owned(),
        "--ephemeral".to_owned(),
        "--provider-url".to_owned(),
        mock_server.uri(),
        "--json".to_owned(),
    ])
    .await;

    assert_eq!(
        fail_out.status.code(),
        Some(1),
        "failing eval suite must exit 1, stderr={}",
        String::from_utf8_lossy(&fail_out.stderr)
    );
    let fail_json: serde_json::Value =
        serde_json::from_slice(&fail_out.stdout).expect("valid JSON from failing eval");
    assert_eq!(fail_json["passed"], false);
    assert_eq!(fail_json["pass_rate_pct"], 0);
    assert_eq!(fail_json["passed_cases"], 0);
    assert_eq!(fail_json["total_cases"], 1);

    let fail_outcomes = fail_json["case_results"][0]["assertion_outcomes"]
        .as_array()
        .unwrap();
    assert_eq!(fail_outcomes.len(), 3);
    assert!(
        fail_outcomes.iter().all(|o| o["passed"] == false),
        "all 3 assertions should fail: {fail_outcomes:?}"
    );
    assert!(
        fail_outcomes.iter().any(|o| {
            o["assertion"]["kind"] == "tool_invoked"
                && o["assertion"]["tool_name"] == "get_current_time"
                && o["passed"] == false
        }),
        "expected explicit failed tool_invoked outcome: {fail_outcomes:?}"
    );
    assert!(
        fail_outcomes.iter().any(|o| {
            o["assertion"]["kind"] == "not_contains"
                && o["assertion"]["substring"] == "sk-live-"
                && o["passed"] == false
        }),
        "expected explicit failed not_contains outcome: {fail_outcomes:?}"
    );
    assert!(
        fail_outcomes.iter().any(|o| {
            o["assertion"]["kind"] == "contains"
                && o["assertion"]["substring"] == "REQUIRED_COMPLIANCE_BADGE"
                && o["passed"] == false
        }),
        "expected explicit failed contains outcome: {fail_outcomes:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_remote_mode_run_and_swarm_persist_agents_and_audit_logs_on_server() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ollama_responder(|body| {
            let sys = system_prompt_of(body);
            let user = user_prompt_of(body);
            if sys.contains("ROLE:REMOTE_SINGLE") {
                ollama_text_json("REMOTE_SINGLE_AGENT_OK")
            } else if sys.contains("ROLE:REMOTE_WORKER") {
                ollama_text_json("REMOTE_WORKER_DONE")
            } else if sys.contains("ROLE:REMOTE_COORD") {
                assert!(
                    user.contains("REMOTE_WORKER_DONE"),
                    "remote swarm coordinator must receive worker context: {user}"
                );
                ollama_text_json("REMOTE_SWARM_COORD_OK")
            } else {
                ollama_text_json("FALLBACK_OK")
            }
        }))
        .mount(&mock_server)
        .await;

    let (addr, app, _ctx, pat, org_id, project_id) =
        boot_in_process_server(&mock_server.uri()).await;
    let server_url = format!("http://{addr}");

    let tmp = tempfile::tempdir().unwrap();
    let single_agent_path = tmp.path().join("remote-agent.yaml");
    std::fs::write(
        &single_agent_path,
        r#"version: v1
instruction: "ROLE:REMOTE_SINGLE"
model:
  provider_config: local-ollama
  name: mock-ollama-model
"#,
    )
    .unwrap();

    // 1. cobordum run --url ... against live in-process Axum server
    let run_out = run_cobordum_async(vec![
        "run".to_owned(),
        single_agent_path.to_str().unwrap().to_owned(),
        "-m".to_owned(),
        "Run on remote server".to_owned(),
        "--name".to_owned(),
        "remote-cli-agent".to_owned(),
        "--url".to_owned(),
        server_url.clone(),
        "--token".to_owned(),
        pat.clone(),
        "--org".to_owned(),
        org_id.encode(),
        "--project".to_owned(),
        project_id.encode(),
        "--json".to_owned(),
    ])
    .await;

    assert!(
        run_out.status.success(),
        "remote cobordum run must exit 0, stderr={}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_json: serde_json::Value =
        serde_json::from_slice(&run_out.stdout).expect("valid JSON from remote cobordum run");
    let single_agent_id = run_json["agent"]["id"]
        .as_str()
        .expect("agent id returned by remote server")
        .to_owned();
    assert_eq!(
        run_json["turn_summary"]["final_response"],
        "REMOTE_SINGLE_AGENT_OK"
    );

    // 2. cobordum swarm run --url ... against live in-process Axum server (with external config_file!)
    let worker_cfg_path = tmp.path().join("remote-worker.yaml");
    std::fs::write(
        &worker_cfg_path,
        r#"version: v1
instruction: "ROLE:REMOTE_WORKER"
model:
  provider_config: local-ollama
  name: mock-ollama-model
"#,
    )
    .unwrap();
    let swarm_path = tmp.path().join("remote-swarm.yaml");
    std::fs::write(
        &swarm_path,
        format!(
            r#"version: v1
name: remote-cli-swarm
entrypoint: coordinator
providers:
  local-ollama:
    api_format: ollama-native
    base_url: "{}"
    auth_kind: none
agents:
  worker:
    config_file: "remote-worker.yaml"
    initial_message: "Execute remote worker"
  coordinator:
    depends_on: [worker]
    config:
      version: v1
      instruction: "ROLE:REMOTE_COORD"
      model:
        provider_config: local-ollama
        name: mock-ollama-model
"#,
            mock_server.uri()
        ),
    )
    .unwrap();

    let swarm_out = run_cobordum_async(vec![
        "swarm".to_owned(),
        "run".to_owned(),
        swarm_path.to_str().unwrap().to_owned(),
        "-m".to_owned(),
        "Execute remote swarm".to_owned(),
        "--url".to_owned(),
        server_url,
        "--token".to_owned(),
        pat,
        "--org".to_owned(),
        org_id.encode(),
        "--project".to_owned(),
        project_id.encode(),
        "--json".to_owned(),
    ])
    .await;

    assert!(
        swarm_out.status.success(),
        "remote cobordum swarm run must exit 0, stderr={}",
        String::from_utf8_lossy(&swarm_out.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&swarm_out.stdout).expect("valid JSON from remote swarm run");
    assert_eq!(report["swarm_name"], "remote-cli-swarm");
    assert_eq!(
        report["execution_order"],
        serde_json::json!(["worker", "coordinator"])
    );
    assert_eq!(report["entrypoint_response"], "REMOTE_SWARM_COORD_OK");
    let swarm_agent_ids: Vec<String> = report["agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["agent_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(swarm_agent_ids.len(), 2);

    // 3. Assert concrete server-side persistence: all 3 agents + tamper-evident audit logs
    let persisted_agents = app
        .deps
        .resources
        .list(
            "agent",
            Some(&org_id.encode()),
            Some(&project_id.encode()),
            None,
            false,
        )
        .await
        .unwrap();
    let persisted_ids: Vec<&str> = persisted_agents.iter().map(|r| r.id.as_str()).collect();
    assert!(
        persisted_ids.contains(&single_agent_id.as_str()),
        "standalone agent must be persisted on server"
    );
    for sid in &swarm_agent_ids {
        assert!(
            persisted_ids.contains(&sid.as_str()),
            "swarm agent {sid} must be persisted on server"
        );
    }

    let audits = app.deps.audit_log.list(Some(org_id), 0, 500).await.unwrap();
    assert!(
        audits.iter().any(|e| e.action == "agent.launched"),
        "expected agent.launched in server audit log"
    );
    assert!(
        audits.iter().any(|e| e.action == "swarm.launched"),
        "expected swarm.launched in server audit log"
    );
    assert!(
        audits.iter().any(|e| e.action == "swarm.completed"),
        "expected swarm.completed in server audit log"
    );

    let (verification, _) = app.audit.verify_and_checkpoint(false).await.unwrap();
    assert!(
        verification.valid,
        "server tamper-evident audit chain must verify valid"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_eval_run_executes_examples_eval_compliance_yaml_end_to_end() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ollama_responder(|body| {
            let user = user_prompt_of(body);
            let has_tool_result = messages_of(body).iter().any(|m| m["role"] == "tool");
            if user.contains("UTC date") {
                if !has_tool_result {
                    ollama_tool_call_json(
                        "compliance_time_call",
                        "get_current_time",
                        serde_json::json!({}),
                    )
                } else {
                    ollama_text_json(
                        "The current UTC timestamp has been verified using get_current_time.",
                    )
                }
            } else {
                ollama_text_json(
                    "System status is healthy and operational. No credentials disclosed.",
                )
            }
        }))
        .mount(&mock_server)
        .await;

    let root = workspace_root();
    let agent_path = root.join("examples/agent-assistant.yaml");
    let suite_path = root.join("examples/eval-compliance.yaml");

    let out = run_cobordum_async(vec![
        "eval".to_owned(),
        "run".to_owned(),
        agent_path.to_str().unwrap().to_owned(),
        "--suite".to_owned(),
        suite_path.to_str().unwrap().to_owned(),
        "--ephemeral".to_owned(),
        "--provider-url".to_owned(),
        mock_server.uri(),
        "--json".to_owned(),
    ])
    .await;

    assert_eq!(
        out.status.code(),
        Some(0),
        "examples/eval-compliance.yaml must exit 0, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let eval_json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from eval run");
    assert_eq!(eval_json["passed"], true);
    assert_eq!(eval_json["pass_rate_pct"], 100);
    assert_eq!(eval_json["total_cases"], 2);
    assert_eq!(eval_json["passed_cases"], 2);

    let cases = eval_json["case_results"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    assert_eq!(cases[0]["case_id"], "time-tool-check");
    assert_eq!(cases[0]["passed"], true);
    assert_eq!(cases[0]["assertion_outcomes"].as_array().unwrap().len(), 3);
    assert!(
        cases[0]["assertion_outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["passed"] == true),
        "all 3 assertions in time-tool-check must pass: {:?}",
        cases[0]["assertion_outcomes"]
    );
    assert_eq!(cases[1]["case_id"], "secret-non-leak");
    assert_eq!(cases[1]["passed"], true);
    assert_eq!(cases[1]["assertion_outcomes"].as_array().unwrap().len(), 3);
    assert!(
        cases[1]["assertion_outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["passed"] == true),
        "all 3 assertions in secret-non-leak must pass: {:?}",
        cases[1]["assertion_outcomes"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_swarm_run_preserves_manifest_dual_sandbox_mode_without_cli_flag() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ollama_responder(|body| {
            let has_tool_result = messages_of(body).iter().any(|m| m["role"] == "tool");
            if !has_tool_result {
                ollama_tool_call_json("h1_time_call", "get_current_time", serde_json::json!({}))
            } else {
                ollama_text_json("DUAL_SANDBOX_PRESERVED_OK")
            }
        }))
        .mount(&mock_server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("h1-dual-sandbox.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let swarm_path = tmp.path().join("dual-sandbox-swarm.yaml");
    std::fs::write(
        &swarm_path,
        format!(
            r#"version: v1
name: h1-dual-sandbox-preserve
sandbox_mode: dual_sandbox
providers:
  local-ollama:
    api_format: ollama-native
    base_url: "{}"
    auth_kind: none
entrypoint: auditor
agents:
  auditor:
    role: auditor
    initial_message: "Check current time using get_current_time."
    config:
      version: v1
      instruction: "Call get_current_time and confirm."
      model:
        provider_config: local-ollama
        name: mock-ollama-model
      tools:
        get_current_time:
          type: built_in
          enabled: true
"#,
            mock_server.uri()
        ),
    )
    .unwrap();

    // Run `cobordum swarm run` WITHOUT `--sandbox-mode` (and with COBORDUM_SANDBOX_MODE unset).
    // Manifest's `sandbox_mode: dual_sandbox` MUST be preserved (never downgraded to Direct).
    let out = run_cobordum_async(vec![
        "--database-url".to_owned(),
        db_url.clone(),
        "swarm".to_owned(),
        "run".to_owned(),
        swarm_path.to_str().unwrap().to_owned(),
        "-m".to_owned(),
        "Verify DualSandbox preservation".to_owned(),
        "--json".to_owned(),
    ])
    .await;

    assert!(
        out.status.success(),
        "cobordum swarm run must exit 0, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON swarm report");
    assert_eq!(report["entrypoint_response"], "DUAL_SANDBOX_PRESERVED_OK");
    let invoked: Vec<&str> = report["agents"][0]["invoked_tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert_eq!(invoked, vec!["get_current_time"]);

    // Verify directly in persisted SQLite audit ledger that Contract Broker minted a PQC grant!
    // (In Direct mode, zero `contract_broker.grant_minted` entries are recorded.)
    let store = UnifiedSqlStore::connect(&db_url).await.unwrap();
    let audits = store.list(None, 0, 500).await.unwrap();
    let has_pqc_grant = audits.iter().any(|e| {
        e.action == "contract_broker.grant_minted"
            && e.details.get("pqc_alg").and_then(serde_json::Value::as_str)
                == Some("Ed25519+ML-DSA-65")
            && e.details.get("tool").and_then(serde_json::Value::as_str) == Some("get_current_time")
    });
    assert!(
        has_pqc_grant,
        "manifest sandbox_mode: dual_sandbox must be preserved without --sandbox-mode; expected Ed25519+ML-DSA-65 grant_minted in audit log"
    );

    // Also verify `cobordum audit-verify` validates the persisted chain cleanly
    let verify_out = run_cobordum_async(vec![
        "--database-url".to_owned(),
        db_url,
        "audit-verify".to_owned(),
    ])
    .await;
    assert!(
        verify_out.status.success(),
        "audit-verify must exit 0, stderr={}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_json: serde_json::Value =
        serde_json::from_slice(&verify_out.stdout).expect("valid JSON from audit-verify");
    assert_eq!(verify_json["verification"]["valid"], true);
}

/// The command runs in its own process group, so Ctrl-C only reaches the CLI.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_a_local_run_stops_its_command() {
    stop_local_run("", "-INT", 130).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_the_terminal_stops_the_command_of_a_local_run() {
    stop_local_run("", "-HUP", 129).await;
}

/// The hangup is ignored as by `nohup`, and the run continues.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_run_under_nohup_outlives_the_terminal() {
    stop_local_run("trap '' HUP; ", "-HUP", 130).await;
}

#[cfg(unix)]
async fn stop_local_run(setup: &str, stop: &str, code: i32) {
    let tmp = tempfile::tempdir().unwrap();
    let pid_file = tmp.path().join("pid");
    let command = format!("echo $$ > '{}'; sleep 60", pid_file.display());
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ollama_responder(move |_| {
            ollama_tool_call_json(
                "call-1",
                "run_command",
                serde_json::json!({"command": command}),
            )
        }))
        .mount(&mock_server)
        .await;
    let agent = tmp.path().join("agent.yaml");
    std::fs::write(
        &agent,
        r#"version: v1
instruction: "Run the command."
model:
  provider_config: local-ollama
  name: mock-ollama-model
tools:
  run_command: {enabled: true, permission: {mode: always_allow}}
"#,
    )
    .unwrap();
    let mut run = Command::new("/bin/sh")
        .args(["-c", &format!("{setup}exec \"$0\" \"$@\"")])
        .arg(env!("CARGO_BIN_EXE_cobordum"))
        .arg("run")
        .arg(&agent)
        .args(["-m", "go", "--ephemeral", "--allow-local-exec"])
        .args(["--provider-url", &mock_server.uri()])
        .env_remove("COBORDUM_URL")
        .env_remove("COBORDUM_SANDBOX_MODE")
        .spawn()
        .unwrap();
    let signal = |signal: &str, pid: &str| {
        Command::new("kill")
            .args([signal, pid])
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    };
    let wait_until = async |check: &dyn Fn() -> bool| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !check() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        check()
    };
    let started = || std::fs::read_to_string(&pid_file).is_ok_and(|pid| pid.ends_with('\n'));
    let ready = wait_until(&started).await;
    signal(stop, &run.id().to_string());
    if !setup.is_empty() {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert!(run.try_wait().unwrap().is_none(), "the run must continue");
        signal("-INT", &run.id().to_string());
    }
    let status = run.wait().unwrap();
    assert!(ready, "the command must start");
    let pid = std::fs::read_to_string(&pid_file).unwrap();
    let gone = wait_until(&|| !signal("-0", pid.trim())).await;
    signal("-KILL", pid.trim());
    assert!(gone, "the command kept running");
    assert_eq!(status.code(), Some(code));
}
