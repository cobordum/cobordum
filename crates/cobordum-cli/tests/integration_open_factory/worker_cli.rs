//! No resident API or worker. Each operation runs in a new OS process.
use super::*;
use crate::resume_cli::{decoded, invoke_cli};
use cobordum_ports::storage::{AgentEventStorePort, ResourceStorePort};
use serde_json::Value;

fn write_source(bundle: OpenFactoryBundle) -> tempfile::TempDir {
    let source = tempfile::tempdir().unwrap();
    for (name, content) in bundle.files {
        let path = source.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    source
}

async fn start(db: &str, provider: &MockServer) -> Value {
    let source = write_source(with_suffix());
    let report = decoded(
        invoke_cli(&[
            "--database-url",
            db,
            "factory",
            "run",
            source.path().to_str().unwrap(),
            "--provider-url",
            &provider.uri(),
        ])
        .await,
    );
    assert_eq!(report["status"], "paused_on_tool_approval");
    source.close().unwrap();
    report
}

async fn worker(db: &str, run: &str, args: &[&str]) -> std::process::Output {
    let mut command = vec!["--database-url", db, "factory", "worker", run];
    command.extend_from_slice(args);
    invoke_cli(&command).await
}

const ANSWER: &str = r#"{"answers":[{"option_indices":[0]}]}"#;
const RESULT: &str =
    r#"{"outcome":"succeeded","content_blocks":[{"type":"text","text":"ticket ready"}]}"#;

async fn run_on(db: &str, provider: &MockServer, bundle: OpenFactoryBundle) -> Value {
    let source = write_source(bundle);
    decoded(
        invoke_cli(&[
            "--database-url",
            db,
            "factory",
            "run",
            source.path().to_str().unwrap(),
            "--provider-url",
            &provider.uri(),
        ])
        .await,
    )
}

#[tokio::test]
async fn changing_the_shared_provider_cannot_redirect_a_saved_worker_or_gate() {
    let first = worker_provider(vec!["ask_question"]).await;
    let second = worker_provider(vec![]).await;
    let tmp = tempfile::tempdir().unwrap();
    let db = format!(
        "sqlite://{}?mode=rwc",
        tmp.path().join("worker.db").display()
    );
    let paused = run_on(&db, &first, nested_worker()).await;
    let run = paused["run_id"].as_str().unwrap();
    let original = paused["paused_tool_interaction"].as_str().unwrap();
    let answer = ["--question", original, "--resolution", ANSWER];
    let pending = decoded(worker(&db, run, &[]).await);
    assert_eq!(
        run_on(&db, &second, factory("")).await["status"],
        "completed"
    );
    let blocked = worker(&db, run, &answer).await;
    assert!(!blocked.status.success(), "{blocked:?}");
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("provider destination changed"));
    assert_eq!(decoded(worker(&db, run, &[]).await), pending);
    assert_eq!(first.received_requests().await.unwrap().len(), 1);
    assert_eq!(second.received_requests().await.unwrap().len(), 1);
    assert_eq!(
        run_on(&db, &first, factory("")).await["status"],
        "completed"
    );
    let finished = decoded(worker(&db, run, &answer).await);
    assert_eq!(finished["state"], "finished");
    let gated = decoded(
        invoke_cli(&[
            "--database-url",
            &db,
            "factory",
            "resume",
            run,
            "--after-tool",
            original,
        ])
        .await,
    );
    let interaction = gated["pending_gate"]["interaction_id"].as_str().unwrap();
    let resume = [
        "--database-url",
        &db,
        "factory",
        "resume",
        run,
        "--interaction",
        interaction,
        "--answer",
        "accept",
    ];
    assert_eq!(
        run_on(&db, &second, factory("")).await["status"],
        "completed"
    );
    let blocked = invoke_cli(&resume).await;
    assert!(!blocked.status.success(), "{blocked:?}");
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("provider destination changed"));
    let status = ["--database-url", &db, "factory", "status", run];
    assert_eq!(decoded(invoke_cli(&status).await), gated);
    assert_eq!(second.received_requests().await.unwrap().len(), 2);
    assert_eq!(
        run_on(&db, &first, factory("")).await["status"],
        "completed"
    );
    let done = decoded(invoke_cli(&resume).await);
    assert_eq!(done["status"], "completed");
    assert_eq!(done["final_output"], "result-4");
    assert_eq!(first.received_requests().await.unwrap().len(), 5);
    assert_eq!(
        run_on(&db, &second, factory("")).await["status"],
        "completed"
    );
    assert_eq!(decoded(invoke_cli(&resume).await), done);
    assert_eq!(second.received_requests().await.unwrap().len(), 3);
}

async fn with_key(db: &str, args: &[&str], key: &str, stdin: &'static str) -> std::process::Output {
    use std::{io::Write, process::Stdio};
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_cobordum"));
    command.env_clear();
    // Winsock needs SystemRoot to load its providers. Keep Windows paths
    // available without inheriting any application or provider settings.
    #[cfg(windows)]
    for name in ["SYSTEMROOT", "WINDIR", "TEMP", "TMP"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
        .env(
            "COBORDUM_SECRET_ENCRYPTION_KEYS",
            json!({"worker":key}).to_string(),
        )
        .env("COBORDUM_SECRET_ENCRYPTION_ACTIVE_KEY_ID", "worker")
        .args(["--database-url", db, "--sandbox-mode", "dual", "factory"])
        .args(args)
        .arg("--json")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    tokio::task::spawn_blocking(move || {
        let mut child = command.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn custom_permission_requires_the_saved_key_and_a_separate_result() {
    const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const OTHER: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
    let provider = worker_provider(vec!["ticket"]).await;
    let tmp = tempfile::tempdir().unwrap();
    let db = format!(
        "sqlite://{}?mode=rwc",
        tmp.path().join("worker.db").display()
    );
    let mut bundle = with_suffix();
    let source = bundle.files.get_mut("workers/foreman/worker.md").unwrap();
    *source = source.replace(
        "type: custom",
        "type: custom, permission: {mode: always_ask}",
    );
    let source = write_source(bundle);
    let report = decoded(
        with_key(
            &db,
            &[
                "run",
                source.path().to_str().unwrap(),
                "--provider-url",
                &provider.uri(),
            ],
            KEY,
            "",
        )
        .await,
    );
    source.close().unwrap();
    let run = report["run_id"].as_str().unwrap();
    let id = report["paused_tool_interaction"].as_str().unwrap();
    let answer = ["worker", run, "--permission", id, "--decision", "allow"];
    let wrong = with_key(&db, &answer, OTHER, "").await;
    assert!(!wrong.status.success());
    assert!(wrong.stdout.is_empty());
    let err = String::from_utf8_lossy(&wrong.stderr);
    assert!(!err.contains(KEY) && !err.contains(OTHER));
    let pending = decoded(with_key(&db, &["worker", run], KEY, "").await);
    assert_eq!(pending["controls"][0]["interaction_kind"], "permission");
    let ready = decoded(with_key(&db, &answer, KEY, "").await);
    assert_eq!(ready["after_tool"], id);
    assert_eq!(ready["controls"][0]["kind"], "custom_tool");
    assert_eq!(provider.received_requests().await.unwrap().len(), 1);
    let call = ready["controls"][0]["tool_call_id"].as_str().unwrap();
    let submit = ["worker", run, "--tool-call", call, "--result", "-"];
    let finished = decoded(with_key(&db, &submit, KEY, RESULT).await);
    assert_eq!(finished["state"], "finished");
    let resumed = decoded(with_key(&db, &["resume", run, "--after-tool", id], KEY, "").await);
    assert_eq!(resumed["status"], "completed");
    assert_eq!(resumed["stages"][0]["invoked_tools"], json!(["ticket"]));
    assert_eq!(provider.received_requests().await.unwrap().len(), 3);
}

#[tokio::test]
async fn expired_custom_calls_can_finish_without_fabricating_a_result() {
    let provider = worker_provider(vec!["ticket"]).await;
    let tmp = tempfile::tempdir().unwrap();
    let db = format!(
        "sqlite://{}?mode=rwc",
        tmp.path().join("worker.db").display()
    );
    let paused = start(&db, &provider).await;
    let run = paused["run_id"].as_str().unwrap();
    let id = paused["paused_tool_interaction"].as_str().unwrap();
    let expire = ["--expire-tool", id];
    let store = UnifiedSqlStore::connect(&db).await.unwrap();
    let mut row = store.get("tool_call", id).await.unwrap().unwrap();
    // Deterministic clock boundaries without delaying a real process.
    row.payload["timeout_at"] = json!(row.updated_at + Duration::from_secs(3600));
    store.upsert(row.clone()).await.unwrap();
    let ready = decoded(worker(&db, run, &[]).await);
    assert_eq!(ready["controls"][0]["kind"], "custom_tool");
    assert_eq!(
        ready["controls"][0]["timeout_at"],
        row.payload["timeout_at"]
    );
    assert!(!worker(&db, run, &expire).await.status.success());
    row.payload["timeout_at"] = json!(row.updated_at - Duration::from_secs(3600));
    store.upsert(row.clone()).await.unwrap();
    let expired = decoded(worker(&db, run, &[]).await);
    assert_eq!(expired["controls"][0]["kind"], "expired_custom_tool");
    assert_eq!(
        expired["controls"][0]["timeout_at"],
        row.payload["timeout_at"]
    );
    assert!(expired["controls"][0].get("input").is_none());
    assert_eq!(store.get("tool_call", id).await.unwrap().unwrap(), row);
    let late = worker(&db, run, &["--tool-call", id, "--result", RESULT]).await;
    assert!(!late.status.success());
    assert!(String::from_utf8_lossy(&late.stderr).contains("--expire-tool"));
    assert_eq!(store.get("tool_call", id).await.unwrap().unwrap(), row);
    assert_eq!(provider.received_requests().await.unwrap().len(), 1);
    let unrelated = PublicId::new(IdKind::ToolCall).encode();
    assert!(
        !worker(&db, run, &["--expire-tool", &unrelated])
            .await
            .status
            .success()
    );
    let (a, b) = tokio::join!(worker(&db, run, &expire), worker(&db, run, &expire));
    assert_ne!(a.status.success(), b.status.success(), "{a:?} {b:?}");
    let finished = decoded(if a.status.success() { a } else { b });
    assert_eq!(finished["state"], "finished");
    let terminal = store.get("tool_call", id).await.unwrap().unwrap();
    assert_eq!(terminal.payload["outcome"], "failed");
    assert!(
        terminal.payload["output_text"]
            .as_str()
            .unwrap()
            .contains("timed out")
    );
    assert!(!worker(&db, run, &expire).await.status.success());
    let resume = [
        "--database-url",
        &db,
        "factory",
        "resume",
        run,
        "--after-tool",
        id,
    ];
    let done = decoded(invoke_cli(&resume).await);
    assert_eq!(done["status"], "completed");
    assert_eq!(decoded(invoke_cli(&resume).await), done);
    assert_eq!(provider.received_requests().await.unwrap().len(), 3);
}

#[tokio::test]
async fn a_denial_leaves_a_sibling_custom_result_pending_until_the_batch_finishes() {
    let provider = worker_batches(vec![vec!["get_current_time", "ticket"]]).await;
    let tmp = tempfile::tempdir().unwrap();
    let db = format!(
        "sqlite://{}?mode=rwc",
        tmp.path().join("worker.db").display()
    );
    let report = start(&db, &provider).await;
    let run = report["run_id"].as_str().unwrap();
    let original = report["paused_tool_interaction"].as_str().unwrap();
    let pending = decoded(worker(&db, run, &[]).await);
    assert_eq!(pending["controls"].as_array().unwrap().len(), 2);
    let deny = ["--permission", original, "--decision", "deny"];
    let partial = decoded(worker(&db, run, &deny).await);
    assert_eq!(partial["state"], "pending");
    assert_eq!(partial["controls"].as_array().unwrap().len(), 1);
    assert_eq!(partial["controls"][0]["kind"], "custom_tool");
    assert_eq!(partial["after_tool"], original);
    assert!(!worker(&db, run, &deny).await.status.success());
    let resume = [
        "--database-url",
        &db,
        "factory",
        "resume",
        run,
        "--after-tool",
        original,
    ];
    assert!(!invoke_cli(&resume).await.status.success());
    assert_eq!(provider.received_requests().await.unwrap().len(), 1);
    let id = partial["controls"][0]["tool_call_id"].as_str().unwrap();
    let submit = ["--tool-call", id, "--result", RESULT];
    let done = decoded(worker(&db, run, &submit).await);
    assert_eq!(done["state"], "finished");
    assert_eq!(provider.received_requests().await.unwrap().len(), 2);
    assert_eq!(decoded(invoke_cli(&resume).await)["status"], "completed");
    assert_eq!(provider.received_requests().await.unwrap().len(), 3);
}

#[tokio::test]
async fn local_question_permission_and_custom_result_then_resume_once() {
    let provider = worker_provider(vec!["ask_question", "get_current_time", "ticket"]).await;
    let tmp = tempfile::tempdir().unwrap();
    let db = format!(
        "sqlite://{}?mode=rwc",
        tmp.path().join("worker.db").display()
    );
    let report = start(&db, &provider).await;
    let run = report["run_id"].as_str().unwrap();
    let original = report["paused_tool_interaction"].as_str().unwrap();
    let pending = decoded(worker(&db, run, &[]).await);
    assert_eq!(pending["state"], "pending");
    assert_eq!(pending["controls"][0]["interaction_kind"], "question");
    assert_eq!(
        pending["controls"][0]["request"]["questions"][0]["prompt"],
        "Proceed?"
    );
    let unrelated = PublicId::new(IdKind::AgentInteraction).encode();
    for wrong in [
        vec!["--permission", original, "--decision", "allow"],
        vec!["--question", &unrelated, "--resolution", ANSWER],
        vec!["--question", original, "--resolution", "{}"],
        vec![
            "--question",
            original,
            "--resolution",
            ANSWER,
            "--permission",
            original,
            "--decision",
            "allow",
        ],
        vec!["--url", "http://127.0.0.1:1"],
        vec!["--allow-local-exec"],
    ] {
        assert!(
            !worker(&db, run, &wrong).await.status.success(),
            "{wrong:?}"
        );
    }
    assert_eq!(decoded(worker(&db, run, &[]).await), pending);
    assert_eq!(provider.received_requests().await.unwrap().len(), 1);

    let question = ["--question", original, "--resolution", ANSWER];
    let permission = decoded(worker(&db, run, &question).await);
    assert_eq!(permission["after_tool"], original);
    assert_eq!(permission["controls"][0]["interaction_kind"], "permission");
    assert!(!worker(&db, run, &question).await.status.success());
    let id = permission["controls"][0]["interaction_id"]
        .as_str()
        .unwrap();
    let ready = decoded(worker(&db, run, &["--permission", id, "--decision", "allow"]).await);
    assert_eq!(ready["controls"][0]["kind"], "custom_tool");
    assert_eq!(ready["controls"][0]["name"], "ticket");
    let id = ready["controls"][0]["tool_call_id"].as_str().unwrap();
    let result = ["--tool-call", id, "--result", RESULT];
    let finished = decoded(worker(&db, run, &result).await);
    assert_eq!(finished["state"], "finished");
    assert_eq!(finished["after_tool"], original);
    assert!(!worker(&db, run, &result).await.status.success());
    assert_eq!(provider.received_requests().await.unwrap().len(), 4);
    let status = ["--database-url", &db, "factory", "status", run];
    assert_eq!(decoded(invoke_cli(&status).await), report);
    let resume = [
        "--database-url",
        &db,
        "factory",
        "resume",
        run,
        "--after-tool",
        original,
    ];
    let done = decoded(invoke_cli(&resume).await);
    assert_eq!(done["status"], "completed");
    assert_eq!(done["stages"][0]["output"], "result-3");
    assert_eq!(
        done["stages"][0]["invoked_tools"],
        json!(["ask_question", "get_current_time", "ticket"])
    );
    assert_eq!(done["final_output"], "result-4");
    assert_eq!(decoded(invoke_cli(&resume).await), done);
    assert!(!worker(&db, run, &[]).await.status.success());
    assert_eq!(provider.received_requests().await.unwrap().len(), 5);
}

#[tokio::test]
async fn empty_worker_response_never_reports_finished_or_launches_a_suffix() {
    let provider = worker_provider(vec!["ask_question"]).await;
    let tmp = tempfile::tempdir().unwrap();
    let db = format!(
        "sqlite://{}?mode=rwc",
        tmp.path().join("worker.db").display()
    );
    let paused = start(&db, &provider).await;
    let run = paused["run_id"].as_str().unwrap();
    let id = paused["paused_tool_interaction"].as_str().unwrap();
    provider.reset().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ollama_chat_response("worker", "   ", 11, 7))
        .mount(&provider)
        .await;

    for output in [
        worker(&db, run, &["--question", id, "--resolution", ANSWER]).await,
        worker(&db, run, &[]).await,
        invoke_cli(&[
            "--database-url",
            &db,
            "factory",
            "resume",
            run,
            "--after-tool",
            id,
        ])
        .await,
    ] {
        assert!(!output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("without a complete worker response"),
            "{output:?}"
        );
    }
    let status = ["--database-url", &db, "factory", "status", run];
    assert_eq!(decoded(invoke_cli(&status).await), paused);
    assert_eq!(provider.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn contested_worker_response_is_named_and_can_be_reclaimed_once() {
    let provider = worker_provider(vec!["ticket"]).await;
    let tmp = tempfile::tempdir().unwrap();
    let db = format!(
        "sqlite://{}?mode=rwc",
        tmp.path().join("worker.db").display()
    );
    let report = start(&db, &provider).await;
    let run = report["run_id"].as_str().unwrap();
    let control = report["paused_tool_interaction"].as_str().unwrap();
    let agent = PublicId::parse(
        IdKind::Agent,
        report["stages"][0]["agent_id"].as_str().unwrap(),
    )
    .unwrap();
    let store = UnifiedSqlStore::connect(&db).await.unwrap();
    let lock = store
        .try_acquire_runtime_lock(agent, "busy", 90)
        .await
        .unwrap()
        .unwrap();
    let result = ["--tool-call", control, "--result", RESULT];
    let out = worker(&db, run, &result).await;
    assert!(!out.status.success());
    let pending = decoded(worker(&db, run, &[]).await);
    assert_eq!(pending["state"], "queued");
    let input = pending["input_id"].as_str().unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains(input));
    assert_eq!(provider.received_requests().await.unwrap().len(), 1);
    store.release_runtime_lock(agent, lock).await.unwrap();
    assert!(!worker(&db, run, &result).await.status.success());
    let other = PublicId::new(IdKind::AgentInput).encode();
    assert!(
        !worker(&db, run, &["--continue-response", &other])
            .await
            .status
            .success()
    );
    let command = ["--continue-response", input];
    let (a, b) = tokio::join!(worker(&db, run, &command), worker(&db, run, &command));
    assert_eq!(
        a.status.success() as usize + b.status.success() as usize,
        1,
        "{a:?} {b:?}"
    );
    assert_eq!(decoded(worker(&db, run, &[]).await)["state"], "finished");
    assert_eq!(provider.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn paused_benchmark_prints_a_recoverable_run_and_control_and_preserves_task_json() {
    use crate::resume_cli::invoke_cli_text;
    let tmp = tempfile::tempdir().unwrap();
    let db = format!(
        "sqlite://{}?mode=rwc",
        tmp.path().join("bench.db").display()
    );
    let source = write_source(benchmark(
        factory(GATED).with_file("workers/foreman/worker.md", super::worker("foreman")),
        None,
    ));

    for tool in [None, Some("ask_question"), Some("ticket")] {
        let mock = worker_provider(tool.into_iter().collect()).await;
        let uri = mock.uri();
        let args = [
            "--database-url",
            &db,
            "factory",
            "benchmark",
            source.path().to_str().unwrap(),
            "--suite",
            "demo",
            "--provider-url",
            &uri,
            "--gate-answer",
            "plan:approval=",
        ];
        let out = invoke_cli_text(&args).await;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let displayed = String::from_utf8(out.stdout).unwrap();
        assert!(
            displayed.contains("[PAUSED") && !displayed.contains("[FAIL]"),
            "{displayed}"
        );
        let after = displayed.split_once("factory status ").unwrap().1;
        let id = after.split_whitespace().next().unwrap();
        let paused = decoded(invoke_cli(&["--database-url", &db, "factory", "status", id]).await);
        let control = if tool.is_some() {
            &paused["paused_tool_interaction"]
        } else {
            &paused["pending_gate"]["interaction_id"]
        };
        assert!(displayed.contains(control.as_str().unwrap()), "{displayed}");
        assert_eq!(mock.received_requests().await.unwrap().len(), 1);

        let other = worker_provider(tool.into_iter().collect()).await;
        let uri = other.uri();
        let mut args = args;
        args[8] = &uri;
        let report = decoded(invoke_cli(&args).await);
        let task = &report["configurations"][0]["tasks"][0];
        let id = task["run_id"].as_str().unwrap();
        let saved = decoded(invoke_cli(&["--database-url", &db, "factory", "status", id]).await);
        assert_eq!(task["run_status"], saved["status"]);
        assert_eq!(task["pending_gate"], saved["pending_gate"]);
        assert_eq!(
            task["paused_tool_interaction"],
            saved["paused_tool_interaction"]
        );
        assert_eq!(task["paused_tool_interaction"].is_string(), tool.is_some());
        assert_eq!(other.received_requests().await.unwrap().len(), 1);
    }
    let mock = worker_provider(vec![]).await;
    let out = invoke_cli_text(&[
        "factory",
        "benchmark",
        source.path().to_str().unwrap(),
        "--suite",
        "demo",
        "--provider-url",
        &mock.uri(),
        "--gate-answer",
        "plan:approval=",
        "--ephemeral",
    ])
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let printed = String::from_utf8(out.stdout).unwrap();
    assert!(
        printed.contains("Ephemeral") && !printed.contains("factory status "),
        "{printed}"
    );
}

#[tokio::test]
async fn stronger_resume_mode_is_kept_by_reused_parent_and_child_workers() {
    let mock = worker_provider(vec![]).await;
    let tmp = tempfile::tempdir().unwrap();
    let db = format!(
        "sqlite://{}?mode=rwc",
        tmp.path().join("modes.db").display()
    );
    let mut report = run_on(&db, &mock, nested()).await;
    assert_eq!(report["sandbox_mode"], "direct");
    // The strongest process only advances to the next gate. Both agents
    // are reused by later processes whose own default is weaker.
    for (mode, gate, answer, calls) in [
        ("dual", "approval", "approved", 2),
        ("direct", "safety", "yes", 3),
        ("direct", "release", "go", 4),
    ] {
        assert_eq!(report["pending_gate"]["gate"], gate);
        report = decoded(
            invoke_cli(&[
                "--database-url",
                &db,
                "--sandbox-mode",
                mode,
                "factory",
                "resume",
                report["run_id"].as_str().unwrap(),
                "--interaction",
                report["pending_gate"]["interaction_id"].as_str().unwrap(),
                "--answer",
                answer,
            ])
            .await,
        );
        assert_eq!(report["sandbox_mode"], "dual_sandbox");
        assert_eq!(mock.received_requests().await.unwrap().len(), calls);
    }
    assert_eq!(report["status"], "completed");
    let store = UnifiedSqlStore::connect(&db).await.unwrap();
    for (original, resumed) in [(1, 2), (0, 3)] {
        let stage = &report["stages"][resumed];
        let id = stage["agent_id"].as_str().unwrap();
        assert_eq!(report["stages"][original]["agent_id"], id);
        let row = store.get("agent", id).await.unwrap().unwrap();
        assert_eq!(
            row.payload["sandbox_mode_override"], report["sandbox_mode"],
            "{}",
            stage["stage"]
        );
    }
}
