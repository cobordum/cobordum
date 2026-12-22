//! Every CLI call here is a separate process. The provider call count is the
//! observable check that a resume did not replay the already completed stage.
use super::*;
use serde_json::{Value, json};

pub(super) async fn invoke_cli(args: &[&str]) -> std::process::Output {
    let mut args = args.to_vec();
    args.push("--json");
    invoke_cli_text(&args).await
}

pub(super) async fn invoke_cli_text(args: &[&str]) -> std::process::Output {
    invoke_with_database(args, None).await
}

async fn invoke_with_database(args: &[&str], database: Option<&str>) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cobordum"));
    command.args(args).env("RUST_LOG", "error");
    for key in [
        "COBORDUM_URL",
        "COBORDUM_TOKEN",
        "COBORDUM_ORG",
        "COBORDUM_PROJECT",
        "COBORDUM_SANDBOX_MODE",
        "OLLAMA_BASE_URL",
        "COBORDUM_DATABASE_URL",
    ] {
        command.env_remove(key);
    }
    if let Some(database) = database {
        command.env("COBORDUM_DATABASE_URL", database);
    }
    tokio::task::spawn_blocking(move || command.output())
        .await
        .unwrap()
        .unwrap()
}

pub(super) fn decoded(out: std::process::Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)))
}

async fn provider() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ollama_chat_response(
            "inkling-2-mini:latest",
            "Specification complete",
            11,
            7,
        ))
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn process_restart_resumes_without_source_files_or_replayed_work() {
    let db = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        db.path().join("checkpoint.db").display()
    );
    let source = tempfile::tempdir().unwrap();
    for (name, content) in load_reference_factory().files {
        let path = source.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    let mock = provider().await;
    let paused = decoded(
        invoke_cli(&[
            "--database-url",
            &url,
            "factory",
            "run",
            source.path().to_str().unwrap(),
            "--stage",
            "spec",
            "--provider-url",
            &mock.uri(),
        ])
        .await,
    );
    assert_eq!(paused["status"], "paused_on_gate");
    let run = paused["run_id"].as_str().unwrap();
    let interaction = paused["pending_gate"]["interaction_id"].as_str().unwrap();
    assert!(PublicId::parse(IdKind::OpenFactoryRun, run).is_ok());
    assert_eq!(mock.received_requests().await.unwrap().len(), 1);
    source.close().unwrap();
    let recover = [
        "--database-url",
        &url,
        "factory",
        "list",
        "--status",
        "paused_on_gate",
    ];
    let list = decoded(invoke_cli(&recover).await);
    assert_eq!(list["data"].as_array().unwrap().len(), 1);
    assert_eq!(list["data"][0]["run_id"], run);
    assert_eq!(list["data"][0]["status"], paused["status"]);
    assert_eq!(list["data"][0]["factory_name"], paused["factory_name"]);
    assert_eq!(list["data"][0].as_object().unwrap().len(), 5);
    assert_eq!(list["next_cursor"], Value::Null);
    let text = invoke_cli_text(&recover).await;
    assert!(text.status.success());
    assert!(String::from_utf8_lossy(&text.stdout).contains(run));
    let status = ["--database-url", &url, "factory", "status", run];
    assert_eq!(decoded(invoke_cli(&status).await), paused);
    let decide = |id, answer| {
        [
            "--database-url",
            &url,
            "factory",
            "resume",
            run,
            "--interaction",
            id,
            "--answer",
            answer,
        ]
    };
    let revised = decoded(invoke_cli(&decide(interaction, "revise")).await);
    assert_eq!(revised["status"], "paused_on_gate");
    assert_eq!(revised["stages"][0], paused["stages"][0]);
    assert_eq!(revised["stages"].as_array().unwrap().len(), 2);
    let second = revised["pending_gate"]["interaction_id"].as_str().unwrap();
    assert_ne!(second, interaction);
    assert!(
        !invoke_cli(&decide(interaction, "reject"))
            .await
            .status
            .success()
    );
    assert_eq!(
        decoded(invoke_cli(&decide(interaction, "revise")).await),
        revised
    );
    let done = decoded(invoke_cli(&decide(second, "reject")).await);
    assert_eq!(done["status"], "completed");
    assert_eq!(done["run_id"], run);
    assert_eq!(done["stages"], revised["stages"]);
    assert_eq!(done["total_input_tokens"], 22);
    assert_eq!(done["total_output_tokens"], 14);
    assert_eq!(decoded(invoke_cli(&status).await), done);
    assert_eq!(
        decoded(invoke_cli(&recover).await),
        json!({"data": [], "next_cursor": null})
    );
    assert_eq!(decoded(invoke_cli(&decide(second, "reject")).await), done);
    assert_eq!(mock.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn http_resume_is_scoped_and_remote_cli_replays_the_same_decision() {
    let mock = provider().await;
    let (addr, app, ctx, pat, org, project) =
        boot_test_server(SandboxIsolationMode::Direct, &mock.uri()).await;
    let client = reqwest::Client::new();
    let url = format!("http://{addr}");
    let root = format!("{url}/api/v1/orgs/{org}/projects/{project}/open-factory");
    let start = client
        .post(format!("{root}/run"))
        .bearer_auth(&pat)
        .json(&json!({"bundle":load_reference_factory(),"stage":"spec"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let run = start["report"]["run_id"].as_str().unwrap();
    let interaction = start["report"]["pending_gate"]["interaction_id"]
        .as_str()
        .unwrap();
    let other = app
        .auth_org
        .create_project(&ctx, org, "Different")
        .await
        .unwrap();
    for (scope, expected) in [(project, vec![run]), (other.id, vec![])] {
        let page = decoded(
            invoke_cli(&[
                "factory",
                "list",
                "--limit",
                "1",
                "--status",
                "paused_on_gate",
                "--url",
                &url,
                "--token",
                &pat,
                "--org",
                &org.encode(),
                "--project",
                &scope.encode(),
            ])
            .await,
        );
        assert_eq!(
            page["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["run_id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            expected
        );
    }
    let other_path = format!(
        "{url}/api/v1/orgs/{org}/projects/{}/open-factory/runs/{run}",
        other.id
    );
    let path = format!("{root}/runs/{run}");
    let answer = json!({"interaction_id": interaction,"answer":"reject"});
    assert_eq!(
        client
            .get(&other_path)
            .bearer_auth(&pat)
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        client
            .post(format!("{other_path}/resume"))
            .bearer_auth(&pat)
            .json(&answer)
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        client
            .get(&path)
            .bearer_auth(&pat)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap(),
        start
    );
    let resume = format!("{path}/resume");
    for invalid in [
        json!({"interaction_id":interaction,"answer":" "}),
        json!({"interaction_id":interaction,"answer":"reject","stage":"implement"}),
        json!({"interaction_id":PublicId::new(IdKind::AgentInteraction),"answer":"reject"}),
    ] {
        assert!(
            client
                .post(&resume)
                .bearer_auth(&pat)
                .json(&invalid)
                .send()
                .await
                .unwrap()
                .status()
                .is_client_error()
        );
    }
    let report = decoded(
        invoke_cli(&[
            "factory",
            "resume",
            run,
            "--interaction",
            interaction,
            "--answer",
            "reject",
            "--url",
            &url,
            "--token",
            &pat,
            "--org",
            &org.encode(),
            "--project",
            &project.encode(),
        ])
        .await,
    );
    assert_eq!(report["status"], "completed");
    assert_eq!(report["stages"], start["report"]["stages"]);
    let gate = app
        .deps
        .resources
        .get(KIND_INTERACTION, interaction)
        .await
        .unwrap()
        .unwrap();
    let owner = gate.parent_id.as_ref().unwrap();
    let stored = app
        .deps
        .resources
        .get("agent", owner)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.payload["factory_provider_target"]["digest"].is_string());
    let agent = client
        .get(format!(
            "{url}/api/v1/orgs/{org}/projects/{project}/agents/{owner}"
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(agent["agent"]["id"], owner.as_str());
    assert!(agent["agent"].get("factory_provider_target").is_none());
    let history = client
        .get(format!(
            "{url}/api/v1/orgs/{org}/projects/{project}/agents/{owner}/interactions?state=resolved"
        ))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let resolved = &history["interactions"][0];
    assert_eq!(resolved["id"], interaction);
    let actor = resolved["resolved_by_actor_id"].as_str().unwrap();
    assert!(PublicId::parse(IdKind::Actor, actor).is_ok());
    assert_eq!(gate.payload["resolved_by_actor_id"], actor);
    let identity = app
        .deps
        .resources
        .get("actor", actor)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(identity.payload["external_id"], ctx.principal_id.encode());
    assert_eq!(identity.payload["project_id"], project.encode());
    let replay = client
        .post(&resume)
        .bearer_auth(&pat)
        .json(&answer)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(replay["report"], report);
    let saved = decoded(
        invoke_cli(&[
            "factory",
            "status",
            run,
            "--url",
            &url,
            "--token",
            &pat,
            "--org",
            &org.encode(),
            "--project",
            &project.encode(),
        ])
        .await,
    );
    assert_eq!(saved, report);
    assert_eq!(mock.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn losing_the_process_during_an_external_effect_does_not_repeat_the_request() {
    use std::process::Stdio;
    use std::time::Duration;
    let db = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        db.path().join("interrupted.db").display()
    );
    let mock = MockServer::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(move |_: &Request| {
            let response =
                ollama_chat_response("inkling-2-mini:latest", "Specification complete", 11, 7);
            if observed.fetch_add(1, Ordering::SeqCst) == 0 {
                response
            } else {
                response.set_delay(Duration::from_secs(30))
            }
        })
        .mount(&mock)
        .await;
    let source = repo_root().join("examples/open-factory");
    let paused = decoded(
        invoke_cli(&[
            "--database-url",
            &url,
            "factory",
            "run",
            source.to_str().unwrap(),
            "--stage",
            "spec",
            "--provider-url",
            &mock.uri(),
        ])
        .await,
    );
    let run = paused["run_id"].as_str().unwrap();
    let gate = paused["pending_gate"]["interaction_id"].as_str().unwrap();
    let command = [
        "--database-url",
        &url,
        "factory",
        "resume",
        run,
        "--interaction",
        gate,
        "--answer",
        "revise",
    ];
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_cobordum"))
        .args(command)
        .env_remove("COBORDUM_URL")
        .env_remove("COBORDUM_SANDBOX_MODE")
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    // Interrupt only this test's child after the provider saw the new request
    // and before the process can receive its result.
    tokio::time::timeout(Duration::from_secs(10), async {
        while calls.load(Ordering::SeqCst) < 2 {
            assert!(
                child.try_wait().unwrap().is_none(),
                "resume quit before provider call"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    child.kill().await.unwrap();
    let in_flight = decoded(
        invoke_cli(&[
            "--database-url",
            &url,
            "factory",
            "list",
            "--status",
            "running",
        ])
        .await,
    );
    assert_eq!(in_flight["data"][0]["run_id"], run);
    let status = decoded(invoke_cli(&["--database-url", &url, "factory", "status", run]).await);
    assert_eq!(status["status"], "running");
    assert_eq!(status["run_id"], run);
    assert_eq!(status["revision"], 2);
    assert!(status["updated_at"].is_string());
    for hidden in ["pending_gate", "owner", "continuation", "report"] {
        assert!(status.get(hidden).is_none());
    }
    let retry = tokio::time::timeout(Duration::from_secs(10), invoke_cli(&command))
        .await
        .unwrap();
    assert!(!retry.status.success());
    assert!(String::from_utf8_lossy(&retry.stderr).contains("already claimed"));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

/// Separate local CLI processes share only the database and provider. Race
/// both a repeated decision and conflicting answers to the same visit.
async fn race_saved_decision(database: &str) {
    let mock = provider().await;
    let source = repo_root().join("examples/open-factory");
    let start = decoded(
        invoke_with_database(
            &[
                "factory",
                "run",
                source.to_str().unwrap(),
                "--stage",
                "spec",
                "--provider-url",
                &mock.uri(),
                "--json",
            ],
            Some(database),
        )
        .await,
    );
    let id = start["run_id"].as_str().unwrap();
    let original = start["pending_gate"]["interaction_id"].as_str().unwrap();
    let mut current = start.clone();
    for answers in [["revise"; 4], ["revise", "reject", "revise", "reject"]] {
        let control = current["pending_gate"]["interaction_id"].as_str().unwrap();
        let decide = |answer| async move {
            invoke_with_database(
                &[
                    "factory",
                    "resume",
                    id,
                    "--interaction",
                    control,
                    "--answer",
                    answer,
                    "--json",
                ],
                Some(database),
            )
            .await
        };
        let (a, b, c, d) = tokio::join!(
            decide(answers[0]),
            decide(answers[1]),
            decide(answers[2]),
            decide(answers[3])
        );
        let snapshot = decoded(
            invoke_with_database(&["factory", "status", id, "--json"], Some(database)).await,
        );
        // A matching retry can succeed by reading the winner's report.
        // Every rejection must concern this claim, never a storage error.
        let mut successes = 0;
        for (result, answer) in [a, b, c, d].into_iter().zip(answers) {
            if result.status.success() {
                successes += 1;
                assert_eq!(decoded(result), snapshot);
                assert_eq!(answer == "revise", snapshot["status"] == "paused_on_gate");
            } else {
                let error = String::from_utf8_lossy(&result.stderr);
                assert!(
                    [
                        "already claimed or in progress",
                        "already resolved or no longer active",
                        "no longer available for this claim",
                        "scope agent changed while the gate was paused",
                    ]
                    .iter()
                    .any(|expected| error.contains(expected)),
                    "{error}"
                );
            }
        }
        assert!(successes > 0);
        let previous = current["stages"].as_array().unwrap();
        let stages = snapshot["stages"].as_array().unwrap();
        assert!(stages.starts_with(previous));
        assert_eq!(
            stages.len(),
            previous.len() + usize::from(snapshot["status"] == "paused_on_gate")
        );
        assert_eq!(mock.received_requests().await.unwrap().len(), stages.len());
        // Retrying an older accepted answer may only read the newer report.
        let retry = decoded(
            invoke_with_database(
                &[
                    "factory",
                    "resume",
                    id,
                    "--interaction",
                    original,
                    "--answer",
                    "REVISE",
                    "--json",
                ],
                Some(database),
            )
            .await,
        );
        assert_eq!(retry, snapshot);
        current = snapshot;
    }
    if current["status"] == "paused_on_gate" {
        current = decoded(
            invoke_with_database(
                &[
                    "factory",
                    "resume",
                    id,
                    "--interaction",
                    current["pending_gate"]["interaction_id"].as_str().unwrap(),
                    "--answer",
                    "reject",
                    "--json",
                ],
                Some(database),
            )
            .await,
        );
    }
    assert_eq!(current["status"], "completed");
    let count = mock.received_requests().await.unwrap().len();
    assert_eq!(current["stages"].as_array().unwrap().len(), count);
    assert_eq!(current["total_input_tokens"], count * 11);
    assert_eq!(current["total_output_tokens"], count * 7);
}

#[tokio::test]
async fn factory_listing_cannot_initialize_a_missing_database() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("missing.db");
    let database = format!("sqlite://{}?mode=rwc", file.display());
    let result = invoke_cli(&["--database-url", &database, "factory", "list"]).await;
    assert!(!result.status.success());
    assert!(!file.exists());
}

#[tokio::test]
async fn sqlite_resume_across_independent_cli_processes() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        dir.path().join("resume.db").display()
    );
    race_saved_decision(&url).await;
}

#[tokio::test]
#[ignore = "requires an isolated disposable COBORDUM_TEST_POSTGRES_URL"]
async fn postgres_resume_across_independent_cli_pools() {
    let database = std::env::var("COBORDUM_TEST_POSTGRES_URL").unwrap();
    race_saved_decision(&database).await;
}
