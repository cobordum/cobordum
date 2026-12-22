//! Only a completed agent-side continuation may close a worker pause.
//! Waiting, cancellation and new user messages are distinct from success.
use super::*;
use cobordum_domain::execution::{AgentActivityState, MAX_TURN_STEPS};
use serde_json::json;
use std::time::Duration;

#[path = "worker_claims.rs"]
mod worker_claims;
#[path = "worker_cli.rs"]
mod worker_cli;

async fn worker_provider(tools: Vec<&'static str>) -> MockServer {
    worker_batches(tools.into_iter().map(|name| vec![name]).collect()).await
}

async fn worker_batches(batches: Vec<Vec<&'static str>>) -> MockServer {
    let server = MockServer::start().await;
    let count = AtomicUsize::new(0);
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(move |_: &Request| {
            let index = count.fetch_add(1, Ordering::SeqCst);
            let Some(tools) = batches.get(index) else {
                return ollama_chat_response("worker", &format!("result-{index}"), 11, 7);
            };
            let calls = tools.iter().enumerate().map(|(position, name)| {
                let args = if *name == "ask_question" {
                    json!({"questions":[{"prompt":"Proceed?","options":[{"label":"Yes"}]}]})
                } else {
                    json!({})
                };
                json!({"id":format!("tool-{index}-{position}"),"function":{"name":name,"arguments":args}})
            }).collect::<Vec<_>>();
            ResponseTemplate::new(200).set_body_json(json!({
                "model":"worker",
                "message":{"role":"assistant","content":"","tool_calls":calls},
                "done":true, "prompt_eval_count":17,"eval_count":3
            }))
        })
        .mount(&server)
        .await;
    server
}

async fn fixture(tools: Vec<&'static str>) -> (Fixture, SocketAddr, String) {
    let server = worker_provider(tools).await;
    let (addr, app, ctx, token, org, project) =
        boot_test_server(SandboxIsolationMode::Direct, &server.uri()).await;
    (
        Fixture {
            server,
            app,
            ctx,
            org,
            project,
        },
        addr,
        token,
    )
}

fn worker(role: &str) -> String {
    format!(
        r#"---
workerRole: {role}
x-cobordum:
  tools:
    ask_question: {{}}
    get_current_time: {{permission: {{mode: always_ask}}}}
    ticket: {{type: custom, description: Ticket, input_schema: {{type: object}}}}
---
Respond after approval."#
    )
}

fn nested_worker() -> OpenFactoryBundle {
    factory(
        r#"
blueprint:
  worker: foreman
  start: {to: plan}
  stages:
    plan:
      worker: maker
      start: {to: confirm}
      stages:
        confirm:
          worker: maker
          prompt: Generate plan
          gates:
            review: {prompt: "Accept plan?", outputs: "accept | reject"}
          to: end
      to: deliver
    deliver: {worker: foreman, prompt: Deliver, to: end}
"#,
    )
    .with_file("workers/maker/worker.md", worker("implement"))
}

impl Fixture {
    async fn after(&self, report: &OpenFactoryRunReport) -> DomainResult<OpenFactoryRunReport> {
        self.app
            .open_factory
            .resume_factory_after_tool(
                &self.ctx,
                self.org,
                self.project,
                report.run_id,
                report.paused_tool_interaction.unwrap(),
            )
            .await
    }
    async fn wait_until(&self, agent: PublicId, position: i64, activity: AgentActivityState) {
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                let current = self
                    .app
                    .agent_runtime
                    .get_agent_internal(agent)
                    .await
                    .unwrap();
                if current.turn_counter == position
                    && current.activity_state == activity
                    && self
                        .app
                        .deps
                        .resources
                        .get("agent_turn", &format!("{agent}:{position}"))
                        .await
                        .unwrap()
                        .is_some()
                    && !self.app.deps.events.has_runtime_lock(agent).await.unwrap()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    async fn answer(&self, agent: PublicId, id: PublicId) {
        self.app
            .agent_runtime
            .resolve_interaction(
                &self.ctx,
                self.org,
                self.project,
                agent,
                id,
                InteractionResolution {
                    answers: vec![InteractionAnswer {
                        option_indices: vec![0],
                        text: None,
                    }],
                },
            )
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn nested_worker_then_gate_waits_for_the_original_response_and_skips_the_leaf() {
    let (f, _, _) = fixture(vec!["ask_question", "get_current_time"]).await;
    let pause = f
        .run(
            &nested_worker(),
            OpenFactoryRunRequest {
                message: Some("Produce an approved plan".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(pause.status, OpenFactoryRunStatus::PausedOnToolApproval);
    assert_eq!(pause.stages.len(), 1);
    let agent = pause.stages[0].agent_id;
    let control = pause.paused_tool_interaction.unwrap();
    assert_eq!(
        f.after(&pause).await.unwrap_err().code,
        ErrorCode::StateTransitionConflict
    );
    assert_eq!(f.calls().await.len(), 1);
    f.answer(agent, control).await;
    f.wait_until(agent, 2, AgentActivityState::WaitingOnInteraction)
        .await;
    assert!(f.after(&pause).await.is_err());
    let second = f
        .rows(KIND_INTERACTION)
        .await
        .into_iter()
        .find(|r| r.state.as_deref() == Some("open"))
        .unwrap();
    let approval = PublicId::parse(IdKind::AgentInteraction, &second.id).unwrap();
    f.answer(agent, approval).await;
    f.wait_until(agent, 3, AgentActivityState::Idle).await;
    // A follow-up approval is never an alternate key for the original claim.
    assert!(
        f.app
            .open_factory
            .resume_factory_after_tool(&f.ctx, f.org, f.project, pause.run_id, approval)
            .await
            .is_err()
    );
    let gate = f.after(&pause).await.unwrap();
    assert_eq!(gate.status, OpenFactoryRunStatus::PausedOnGate);
    assert_eq!(gate.stages.len(), 1);
    assert_eq!(gate.stages[0].output, "result-2");
    assert_eq!(gate.stages[0].agent_id, agent);
    assert_eq!(
        gate.stages[0].invoked_tools,
        ["ask_question", "get_current_time"]
    );
    assert_eq!(
        (gate.total_input_tokens, gate.total_output_tokens),
        (45, 13)
    );
    assert_eq!(
        f.after(&pause)
            .await
            .unwrap()
            .pending_gate
            .unwrap()
            .interaction_id,
        gate.pending_gate.as_ref().unwrap().interaction_id
    );
    let done = f.resume(&gate, "accept").await.unwrap();
    assert_eq!(done.status, OpenFactoryRunStatus::Completed);
    assert_eq!(done.run_id, pause.run_id);
    assert_eq!(done.stages.len(), 2);
    assert_eq!(done.final_output, "result-3");
    assert_eq!(
        f.after(&pause).await.unwrap().final_output,
        done.final_output
    );
    let calls = f.calls().await;
    assert_eq!(calls.len(), 4);
    let prompt = calls[3]["messages"].as_array().unwrap().last().unwrap()["content"]
        .as_str()
        .unwrap();
    assert!(prompt.contains("[Task Excerpt]\nProduce an approved plan"));
    assert!(prompt.contains("[output #1] confirm:review = accept"));
    assert_eq!(prompt.matches("result-2").count(), 1);
    assert!(!prompt.contains("Proceed?") && !prompt.contains("tool-0"));
    assert_eq!(f.rows(KIND_USAGE_RECORD).await.len(), 4);
}

#[tokio::test]
async fn archived_worker_cannot_leave_its_factory_waiting_forever() {
    let (f, _, _) = fixture(vec!["ask_question"]).await;
    let pause = f.run(&nested_worker(), Default::default()).await.unwrap();
    let root = pause.stages[0].parent_agent_id.unwrap();
    f.app
        .agent_runtime
        .archive_agent(&f.ctx, f.org, f.project, root)
        .await
        .unwrap();
    assert_eq!(f.checkpoint(&pause).await.state.as_deref(), Some("failed"));
    assert!(f.after(&pause).await.is_err());
    assert_eq!(f.calls().await.len(), 1);
}

fn with_suffix() -> OpenFactoryBundle {
    factory(
        r#"
blueprint:
  worker: foreman
  start: {to: plan}
  stages:
    plan: {worker: foreman, prompt: Ask, to: deliver}
    deliver: {worker: foreman, prompt: Deliver, to: end}
"#,
    )
    .with_file("workers/foreman/worker.md", worker("foreman"))
}

fn text(message: &str) -> cobordum_domain::events::ContentBlock {
    cobordum_domain::events::ContentBlock::Text {
        text: message.into(),
        metadata: None,
    }
}

#[tokio::test]
async fn direct_custom_tool_resumes_through_remote_cli_and_http_replay() {
    use crate::resume_cli::{decoded, invoke_cli};
    use cobordum_domain::execution::ToolCallOutcome;

    let (f, addr, token) = fixture(vec!["ticket"]).await;
    let bundle = factory("").with_file("workers/foreman/worker.md", worker("foreman"));
    let pause = f.run(&bundle, Default::default()).await.unwrap();
    let control = pause.paused_tool_interaction.unwrap();
    let agent = pause.stages[0].agent_id;
    assert_eq!(control.kind(), IdKind::ToolCall);
    let url = format!("http://{addr}");
    let resume = format!(
        "{url}/api/v1/orgs/{}/projects/{}/open-factory/runs/{}/resume",
        f.org, f.project, pause.run_id
    );
    let client = reqwest::Client::new();
    let post =
        |body: serde_json::Value| client.post(&resume).bearer_auth(&token).json(&body).send();
    let request = json!({"after_tool":control});
    assert_eq!(post(request.clone()).await.unwrap().status(), 409);
    for invalid in [
        json!({"after_tool":agent}),
        json!({"after_tool":control,"interaction_id":PublicId::new(IdKind::AgentInteraction),"answer":"yes"}),
        json!({"after_tool":control,"answer":"yes"}),
        json!([control]),
    ] {
        assert!(post(invalid).await.unwrap().status().is_client_error());
    }
    f.app
        .agent_runtime
        .submit_custom_tool_result(
            &f.ctx,
            f.org,
            f.project,
            agent,
            control,
            ToolCallOutcome::Succeeded,
            vec![text("ok")],
        )
        .await
        .unwrap();
    f.wait_until(agent, 2, AgentActivityState::Idle).await;
    let run = pause.run_id.encode();
    for invalid in [
        vec!["factory", "resume", &run],
        vec![
            "factory",
            "resume",
            &run,
            "--after-tool",
            "x",
            "--answer",
            "accept",
        ],
        vec!["factory", "resume", &run, "--interaction", "x"],
    ] {
        assert_eq!(invoke_cli(&invalid).await.status.code(), Some(2));
    }
    let report = decoded(
        invoke_cli(&[
            "factory",
            "resume",
            &run,
            "--after-tool",
            &control.encode(),
            "--url",
            &url,
            "--token",
            &token,
            "--org",
            &f.org.encode(),
            "--project",
            &f.project.encode(),
        ])
        .await,
    );
    assert_eq!(report["status"], "completed");
    assert_eq!(report["final_output"], "result-1");
    assert_eq!(report["total_input_tokens"], 28);
    assert_eq!(report["total_output_tokens"], 10);
    assert_eq!(report["stages"][0]["invoked_tools"], json!(["ticket"]));
    let replay: serde_json::Value = post(request)
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(replay["report"], report);
    assert_eq!(f.calls().await.len(), 2);
}

#[tokio::test]
async fn worker_binding_survives_role_change_follow_up_config_edit_cancel_and_archive() {
    use cobordum_app::agent_runtime_service::{ConfigSource, KIND_AGENT};
    use cobordum_domain::rbac::OrgRole;

    let (f, _, _) = fixture(vec!["ask_question", "ask_question"]).await;
    let auth = &f.app.auth_org;
    let (key, _) = auth
        .create_org_api_key(&f.ctx, f.org, "launcher", OrgRole::Admin)
        .await
        .unwrap();
    let launcher = auth
        .build_auth_context(PrincipalKind::OrgApiKey, key.id, false)
        .await
        .unwrap();
    let bundle = nested_worker();
    let paused = f
        .app
        .open_factory
        .run_factory(
            &launcher,
            f.org,
            f.project,
            &compile_open_factory(&bundle).unwrap(),
            &bundle,
            Default::default(),
        )
        .await
        .unwrap();
    let agent = paused.stages[0].agent_id;
    let root = paused.stages[0].parent_agent_id.unwrap();
    let pin = async |id: PublicId| {
        let row = f
            .app
            .deps
            .resources
            .get(KIND_AGENT, &id.encode())
            .await
            .unwrap()
            .unwrap();
        row.payload["factory_provider_target"].clone()
    };
    let original = pin(root).await;
    assert!(original["digest"].is_string());
    assert_eq!(pin(agent).await, original);
    auth.update_org_api_key(&f.ctx, f.org, key.id, None, Some(OrgRole::Member))
        .await
        .unwrap();
    let runtime = &f.app.agent_runtime;
    let control = paused.paused_tool_interaction.unwrap();
    let stale = runtime
        .resolve_interaction(
            &launcher,
            f.org,
            f.project,
            agent,
            control,
            InteractionResolution {
                answers: vec![InteractionAnswer {
                    option_indices: vec![0],
                    text: None,
                }],
            },
        )
        .await
        .unwrap_err();
    assert_eq!(stale.code, ErrorCode::Forbidden);
    assert_eq!(pin(agent).await, original);
    f.answer(agent, control).await;
    f.wait_until(agent, 2, AgentActivityState::WaitingOnInteraction)
        .await;
    assert_eq!(pin(agent).await, original);
    let instance = runtime.get_agent_internal(agent).await.unwrap();
    let mut cfg = runtime
        .get_agent_config(instance.current_config_id)
        .await
        .unwrap();
    cfg.compiled
        .definition
        .instruction
        .push_str(" Keep replies short.");
    let source =
        ConfigSource::from_definition(&cfg.compiled.definition, cfg.source_format).unwrap();
    let edited = runtime
        .change_agent_config(
            &f.ctx,
            f.org,
            f.project,
            agent,
            (source, Some(cfg.id)),
            None,
        )
        .await
        .unwrap();
    assert_ne!(edited.config.id, cfg.id);
    assert_eq!(pin(agent).await, original);
    assert!(
        runtime
            .cancel_agent(&f.ctx, f.org, f.project, agent)
            .await
            .unwrap()
    );
    assert_eq!(pin(agent).await, original);
    let archived = runtime
        .archive_agent(&f.ctx, f.org, f.project, root)
        .await
        .unwrap();
    assert!(json!(archived).get("factory_provider_target").is_none());
    assert_eq!(pin(root).await, original);
    assert_eq!(pin(agent).await, original);
    assert_eq!(f.calls().await.len(), 2);
}

#[tokio::test]
async fn remote_worker_controls_stay_open_until_the_original_provider_is_restored() {
    use cobordum_domain::execution::ToolCallOutcome;
    for tool in ["ask_question", "ticket"] {
        let (f, _, _) = fixture(vec![tool]).await;
        let paused = f.run(&with_suffix(), Default::default()).await.unwrap();
        let agent = paused.stages[0].agent_id;
        let control = paused.paused_tool_interaction.unwrap();
        let update = async |url: String| {
            f.app
                .platform
                .save_provider(
                    &f.ctx,
                    f.org,
                    Some(f.provider_id().await),
                    &json!({"base_url":url}),
                )
                .await
                .unwrap();
        };
        let answer = async || {
            let runtime = &f.app.agent_runtime;
            if tool == "ask_question" {
                runtime
                    .resolve_interaction(
                        &f.ctx,
                        f.org,
                        f.project,
                        agent,
                        control,
                        InteractionResolution {
                            answers: vec![InteractionAnswer {
                                option_indices: vec![0],
                                text: None,
                            }],
                        },
                    )
                    .await
                    .map(|_| ())
            } else {
                runtime
                    .submit_custom_tool_result(
                        &f.ctx,
                        f.org,
                        f.project,
                        agent,
                        control,
                        ToolCallOutcome::Succeeded,
                        vec![text("ok")],
                    )
                    .await
                    .map(|_| ())
            }
        };
        let other = MockServer::start().await;
        update(other.uri()).await;
        assert_eq!(
            answer().await.unwrap_err().code,
            ErrorCode::StateTransitionConflict
        );
        assert_eq!(f.calls().await.len(), 1);
        update(f.server.uri()).await;
        answer().await.unwrap();
        f.wait_until(agent, 2, AgentActivityState::Idle).await;
        assert_eq!(
            f.after(&paused).await.unwrap().status,
            OpenFactoryRunStatus::Completed
        );
        assert_eq!(f.calls().await.len(), 3);
        assert!(other.received_requests().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn two_worker_claims_have_only_one_effect() {
    let (f, _, _) = fixture(vec!["ask_question"]).await;
    let pause = f.run(&with_suffix(), Default::default()).await.unwrap();
    let agent = pause.stages[0].agent_id;
    f.answer(agent, pause.paused_tool_interaction.unwrap())
        .await;
    f.wait_until(agent, 2, AgentActivityState::Idle).await;
    let (first, second) = tokio::join!(f.after(&pause), f.after(&pause));
    assert!(first.is_ok() || second.is_ok(), "{first:?} {second:?}");
    for result in [first, second] {
        match result {
            Ok(report) => {
                assert_eq!(report.status, OpenFactoryRunStatus::Completed);
                assert_eq!(report.stages.len(), 2);
                assert_eq!(report.stages[0].output, "result-1");
                assert_eq!(report.final_output, "result-2");
            }
            Err(err) => assert_eq!(err.code, ErrorCode::StateTransitionConflict),
        }
    }
    assert_eq!(f.after(&pause).await.unwrap().final_output, "result-2");
    assert_eq!(f.calls().await.len(), 3);
    assert_eq!(f.rows(KIND_USAGE_RECORD).await.len(), 3);
}

#[tokio::test]
async fn unrelated_later_prompt_cannot_be_substituted_for_a_continuation() {
    use cobordum_domain::execution::AgentInputDeliveryMode;
    let (f, _, _) = fixture(vec!["ask_question"]).await;
    let pause = f.run(&with_suffix(), Default::default()).await.unwrap();
    let agent = pause.stages[0].agent_id;
    f.answer(agent, pause.paused_tool_interaction.unwrap())
        .await;
    f.wait_until(agent, 2, AgentActivityState::Idle).await;
    f.app
        .agent_runtime
        .send_input(
            &f.ctx,
            f.org,
            f.project,
            agent,
            vec![text("Other task")],
            AgentInputDeliveryMode::Immediate,
            None,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        f.after(&pause).await.unwrap_err().code,
        ErrorCode::StateTransitionConflict
    );
    assert_eq!(f.calls().await.len(), 3);
    assert_eq!(
        f.checkpoint(&pause).await.state.as_deref(),
        Some("paused_on_tool_approval")
    );
}

#[test]
fn worker_tool_declarations_cannot_enable_host_capabilities_or_shadow_builtin_tools() {
    for tool in [
        "run_command: {}",
        "get_current_time: {type: custom, description: Fake, input_schema: {type: object}}",
        "mcp__outside: {type: custom, description: Fake, input_schema: {type: object}}",
        "ticket: {type: custom, description: MissingSchema}",
        "storage_read: {deferred: true}",
    ] {
        let bundle = factory("").with_file(
            "workers/foreman/worker.md",
            format!("---\nworkerRole: foreman\nx-cobordum:\n  tools:\n    {tool}\n---\nBrief."),
        );
        assert!(compile_open_factory(&bundle).is_err(), "{tool}");
    }
}

#[test]
fn shared_workers_require_a_local_decision_before_tools_can_be_enabled() {
    let imported = worker("implement");
    let warp = factory("")
        .with_file(
            "workers/dev/worker.md",
            "---\nextends: warp/core/task-worker@1.0.0\n---\n",
        )
        .with_imported_source(
            "warp",
            OpenFactoryBundle::new().with_file("warp/core/task-worker/worker.md", imported.clone()),
        );
    let shared = factory("")
        .with_file(
            "imports/corp.yaml",
            "source: acme/shared\nworkers:\n  include: [dev]\n",
        )
        .with_imported_source(
            "corp",
            OpenFactoryBundle::new().with_file("workers/dev/worker.md", imported),
        );
    for bundle in [shared, warp] {
        let Err(error) = compile_open_factory(&bundle) else {
            panic!("accepted an imported tool declaration");
        };
        assert!(
            error.message.contains("imported workers cannot supply"),
            "{error:?}"
        );
    }
}

#[tokio::test]
async fn last_allowed_worker_step_cannot_publish_an_unfinishable_custom_tool() {
    let mut calls = vec!["get_current_time"; MAX_TURN_STEPS - 1];
    calls.push("ticket");
    let (f, _, _) = fixture(calls).await;
    let bundle = nested_worker().with_file(
        "workers/maker/worker.md",
        worker("implement").replace("{permission: {mode: always_ask}}", "{}"),
    );
    let err = f.run(&bundle, Default::default()).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::UpstreamUnavailable);
    assert!(err.message.contains("step limit"));
    let requests = f.calls().await;
    assert_eq!(requests.len(), MAX_TURN_STEPS);
    assert!(requests[0]["tools"].is_array());
    assert!(requests.last().unwrap().get("tools").is_none());
    assert_eq!(f.rows(KIND_USAGE_RECORD).await.len(), MAX_TURN_STEPS);
    let controls = f.rows("tool_call").await;
    assert_eq!(controls.len(), MAX_TURN_STEPS - 1);
    assert!(
        controls
            .iter()
            .all(|c| c.state.as_deref() == Some("completed"))
    );
    assert!(f.rows(KIND_INTERACTION).await.is_empty());
    assert_eq!(
        f.rows(KIND_FACTORY_RUN).await[0].state.as_deref(),
        Some("failed")
    );
}

#[tokio::test]
async fn last_allowed_worker_step_can_finish_a_chain_of_approvals() {
    let (f, _, _) = fixture(vec!["ask_question"; MAX_TURN_STEPS - 1]).await;
    let pause = f.run(&nested_worker(), Default::default()).await.unwrap();
    let agent = pause.stages[0].agent_id;
    for n in 2..=MAX_TURN_STEPS {
        let control = f
            .rows(KIND_INTERACTION)
            .await
            .into_iter()
            .find(|r| r.state.as_deref() == Some("open"))
            .unwrap();
        let id = PublicId::parse(IdKind::AgentInteraction, &control.id).unwrap();
        f.answer(agent, id).await;
        let activity = if n == MAX_TURN_STEPS {
            AgentActivityState::Idle
        } else {
            AgentActivityState::WaitingOnInteraction
        };
        f.wait_until(agent, n as i64, activity).await;
    }
    let gate = f.after(&pause).await.unwrap();
    assert_eq!(gate.status, OpenFactoryRunStatus::PausedOnGate);
    assert_eq!(
        gate.stages[0].output,
        format!("result-{}", MAX_TURN_STEPS - 1)
    );
    let calls = f.calls().await;
    assert_eq!(calls.len(), MAX_TURN_STEPS);
    assert!(
        calls[..MAX_TURN_STEPS - 1]
            .iter()
            .all(|req| req["tools"].is_array())
    );
    assert!(calls.last().unwrap().get("tools").is_none());
    assert_eq!(
        f.after(&pause).await.unwrap().status,
        OpenFactoryRunStatus::PausedOnGate
    );
    assert_eq!(f.calls().await.len(), MAX_TURN_STEPS);
}

#[tokio::test]
async fn untrusted_custom_tool_needs_approval_before_exposing_a_ready_call() {
    use cobordum_domain::execution::ToolCallOutcome;
    for mode in [
        SandboxIsolationMode::DualSandbox,
        SandboxIsolationMode::Direct,
    ] {
        let server = worker_provider(vec!["ticket"]).await;
        let (_, app, ctx, _, org, project) = boot_test_server(mode, &server.uri()).await;
        let f = Fixture {
            server,
            app,
            ctx,
            org,
            project,
        };
        let bundle = factory("").with_file("workers/foreman/worker.md", worker("foreman"));
        let pause = f
            .run(
                &bundle,
                OpenFactoryRunRequest {
                    initial_taint: Some(TaintLevel::Untrusted),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let control = pause.paused_tool_interaction.unwrap();
        assert_eq!(control.kind(), IdKind::AgentInteraction, "{mode:?}");
        let agent = pause.stages[0].agent_id;
        let before = f.rows("tool_call").await;
        assert_eq!(before[0].state.as_deref(), Some("awaiting_permission"));
        let call = PublicId::parse(IdKind::ToolCall, &before[0].id).unwrap();
        f.answer(agent, control).await;
        let after = f.rows("tool_call").await;
        assert_eq!(after[0].state.as_deref(), Some("ready"));
        assert_eq!(f.calls().await.len(), 1);
        f.app
            .agent_runtime
            .submit_custom_tool_result(
                &f.ctx,
                f.org,
                f.project,
                agent,
                call,
                ToolCallOutcome::Succeeded,
                vec![text("ok")],
            )
            .await
            .unwrap();
        f.wait_until(agent, 2, AgentActivityState::Idle).await;
        let done = f.after(&pause).await.unwrap();
        assert_eq!(done.status, OpenFactoryRunStatus::Completed);
        assert_eq!(json!(f.after(&pause).await.unwrap()), json!(done));
        assert_eq!(f.calls().await.len(), 2);
    }
}
