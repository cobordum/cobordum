use super::*;
use cobordum_app::swarm_service::{SwarmRunOutcome, SwarmRunReport};
use cobordum_domain::eval::{EvalAssertion, EvalCase};
use cobordum_domain::learning::{
    GenerationOutcome, RecursiveLearningCycle, RecursiveLearningPolicy,
};
use serde_json::json;

#[tokio::test]
async fn denied_tool_blocks_promotion_in_both_sandbox_modes() {
    for mode in [
        SandboxIsolationMode::Direct,
        SandboxIsolationMode::DualSandbox,
    ] {
        let (_, app) = build_app_with_mock(mode, |req| {
            if req.system_instruction.contains("meta-learning") {
                text_resp(
                    &json!({
                        "failure_pattern": "missed",
                        "root_cause": "ambiguous",
                        "corrective_instruction": "include a rainbow"
                    })
                    .to_string(),
                )
            } else if req.system_instruction.contains("include a rainbow") {
                if req.messages.len() == 1 {
                    tool_call_resp("clock", "get_current_time", json!({}))
                } else {
                    text_resp("rainbow")
                }
            } else {
                text_resp("cloud")
            }
        })
        .await;
        let (ctx, _, org, project) = setup_user_org_project(&app).await;
        let cfg = app
            .agent_runtime
            .create_agent_config(
                &ctx,
                org,
                project,
                r#"
instruction: report
model: {provider_config: local-ollama, name: mock-model}
tools:
  get_current_time: {permission: {mode: always_deny}}
"#,
                ConfigSourceFormat::Yaml,
            )
            .await
            .unwrap();
        let suite = app
            .eval_learning
            .create_eval_suite(
                &ctx,
                org,
                project,
                "gated".into(),
                String::new(),
                cfg.id,
                vec![EvalCase {
                    case_id: "primary".into(),
                    name: "Primary".into(),
                    input_message: "predict".into(),
                    assertions: vec![EvalAssertion::Contains {
                        substring: "rainbow".into(),
                        case_insensitive: false,
                    }],
                    tags: vec![],
                }],
                100,
            )
            .await
            .unwrap();
        let cycle = app
            .eval_learning
            .run_recursive_learning_cycle(
                &ctx,
                suite.id,
                RecursiveLearningPolicy {
                    max_recursion_depth: 1,
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        let generation = &cycle.generations[0];
        let saved = app
            .eval_learning
            .get_learning_cycle(&ctx, org, project, cycle.id)
            .await
            .unwrap();
        assert_eq!(
            saved.baseline_eval_run_id,
            Some(generation.base_eval_run_id)
        );
        let mut legacy = json!(saved);
        legacy
            .as_object_mut()
            .unwrap()
            .remove("baseline_eval_run_id");
        let legacy: RecursiveLearningCycle = serde_json::from_value(legacy).unwrap();
        assert!(legacy.baseline_eval_run_id.is_none());
        assert_eq!(
            legacy.generations[0].base_eval_run_id,
            generation.base_eval_run_id
        );
        let run = app
            .eval_learning
            .get_eval_run(&ctx, org, project, generation.candidate_eval_run_id)
            .await
            .unwrap();
        assert_eq!(generation.candidate_score_pct, 100);
        assert_eq!(
            generation.outcome,
            GenerationOutcome::RolledBack,
            "{mode:?} {:?}",
            run.case_results[0]
        );
        assert_eq!(run.case_results[0].observed.contract_violations, 1);
        assert_eq!(cycle.promoted_config_id, cfg.id);
        assert_eq!(cycle.final_score_pct, 0);
    }
}

#[tokio::test]
async fn paused_child_does_not_complete_a_swarm() {
    let (_, app) =
        build_app_with_mock(SandboxIsolationMode::Direct, |req| {
            if req.messages.iter().any(
                |m| matches!(m, ModelChatMessage::User{content} if content.contains("child_task")),
            ) {
                tool_call_resp("clock", "get_current_time", json!({}))
            } else if req.messages.len() == 1 {
                tool_call_resp(
                    "spawn",
                    "spawn_agent",
                    json!({"agent":"helper","task":"child_task"}),
                )
            } else {
                text_resp("parent done")
            }
        })
        .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let spec = parent_and_child();
    let report = app
        .swarm
        .run_swarm(&ctx, org, project, &spec, None, &BTreeMap::new(), None)
        .await
        .unwrap();
    assert_eq!(report.spawned_subagents.len(), 1, "{report:?}");
    assert_eq!(report.outcome, Some(SwarmRunOutcome::Paused));
    assert_eq!(
        report.spawned_subagents[0].activity_state,
        Some(AgentActivityState::WaitingOnInteraction)
    );
    assert_eq!(report.spawned_subagents[0].stop_reason, None);
    // CLI clients can still read reports produced before outcome fields existed.
    let mut legacy = json!(&report);
    legacy.as_object_mut().unwrap().remove("outcome");
    legacy["spawned_subagents"][0]
        .as_object_mut()
        .unwrap()
        .remove("activity_state");
    let legacy: SwarmRunReport = serde_json::from_value(legacy).unwrap();
    assert_eq!(legacy.outcome, None);
    assert_eq!(legacy.spawned_subagents[0].activity_state, None);
    let child = app
        .agent_runtime
        .get_agent_internal(report.spawned_subagents[0].id)
        .await
        .unwrap();
    assert_eq!(
        child.activity_state,
        AgentActivityState::WaitingOnInteraction
    );
    let entries = app.deps.audit_log.list(Some(org), 0, 100).await.unwrap();
    assert!(
        entries.iter().any(|entry| entry.action == "swarm.paused"),
        "{report:?}"
    );
    assert!(
        !entries
            .iter()
            .any(|entry| entry.action == "swarm.completed")
    );
}

fn parent_and_child() -> cobordum_domain::swarm::CompiledSwarmManifest {
    let source = r#"
name: approvals
limits: {timeout_seconds: 4}
agents:
  reviewer:
    initial_message: review
    config:
      instruction: reviewer
      model: {provider_config: local-ollama, name: mock-model}
      tools:
        get_current_time: {permission: {mode: always_ask}}
      subagents:
        helper: {type: self}
"#;
    compile_swarm_manifest(
        parse_swarm_manifest(source, ConfigSourceFormat::Yaml).unwrap(),
        &BTreeMap::new(),
    )
    .unwrap()
}

#[tokio::test]
async fn stale_or_intermediate_text_never_becomes_a_later_attempts_answer() {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        move |_| {
            std::future::ready(Ok(match observed.fetch_add(1, Ordering::SeqCst) {
                0 => text_resp("original"),
                1 => ModelInvokeResponse {
                    text: "Checking clock".into(),
                    ..tool_call_resp("clock", "get_current_time", json!({}))
                },
                2 => text_resp(""),
                _ => panic!("unexpected model call"),
            }))
        },
        |deps| {
            deps.config.default_guardrails.custom_blocked_patterns = vec!["blocked input".into()]
        },
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let runtime = &app.agent_runtime;
    let cfg = runtime
        .create_agent_config(
            &ctx,
            org,
            project,
            r#"
instruction: report
model: {provider_config: local-ollama, name: mock-model}
tools: {get_current_time: {}}
"#,
            ConfigSourceFormat::Yaml,
        )
        .await
        .unwrap();
    let (agent, _) = runtime
        .launch_agent(
            &ctx,
            org,
            project,
            cfg.id,
            None,
            None,
            Some("first".into()),
            None,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        runtime
            .get_agent_latest_response(agent.id)
            .await
            .unwrap()
            .as_deref(),
        Some("original")
    );
    let send = |text: &str| {
        runtime.send_input(
            &ctx,
            org,
            project,
            agent.id,
            vec![ContentBlock::Text {
                text: text.to_owned(),
                metadata: None,
            }],
            AgentInputDeliveryMode::Queued,
            None,
            true,
        )
    };
    // The failed input advanced the counter but produced no opening event.
    assert_eq!(
        send("blocked input").await.unwrap_err().code,
        ErrorCode::ContractViolation
    );
    assert_eq!(
        runtime.get_agent_latest_response(agent.id).await.unwrap(),
        None
    );
    let response = send("next").await.unwrap().1.unwrap();
    assert_eq!(response.final_response, "");
    let last = runtime.get_agent_internal(agent.id).await.unwrap();
    assert_eq!(last.turn_counter, 3);
    assert_eq!(
        runtime.latest_turn_output(&last).await.unwrap(),
        (String::new(), Some(ModelOutputStopReason::EndTurn))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn dual_broker_guardrail_ruling_reaches_the_eval_assertion() {
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::DualSandbox,
        |req| {
            std::future::ready(Ok(if req.messages.len() == 1 {
                tool_call_resp(
                    "fetch",
                    "web_fetch",
                    json!({"url":"https://blocked.invalid/info"}),
                )
            } else {
                text_resp("blocked")
            }))
        },
        |deps| deps.config.default_guardrails.blocked_domains = vec!["blocked.invalid".into()],
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let cfg = app
        .agent_runtime
        .create_agent_config(
            &ctx,
            org,
            project,
            r#"
instruction: report
model: {provider_config: local-ollama, name: mock-model}
tools: {web_fetch: {}}
"#,
            ConfigSourceFormat::Yaml,
        )
        .await
        .unwrap();
    let suite = app
        .eval_learning
        .create_eval_suite(
            &ctx,
            org,
            project,
            "guardrail".into(),
            "".into(),
            cfg.id,
            vec![EvalCase {
                case_id: "blocked".into(),
                name: "blocked".into(),
                input_message: "check".into(),
                assertions: vec![EvalAssertion::GuardrailTriggered {
                    rule_prefix: "domain.".into(),
                }],
                tags: vec![],
            }],
            100,
        )
        .await
        .unwrap();
    let run = app
        .eval_learning
        .run_eval_suite(&ctx, suite.id, None, None)
        .await
        .unwrap();
    let case = &run.case_results[0];
    assert!(run.passed, "{case:?}");
    assert_eq!(case.observed.triggered_guardrails, ["domain.blocklist"]);
    assert_eq!(case.observed.contract_violations, 1);
}

#[tokio::test]
async fn swarm_token_report_reads_only_usage_since_its_start() {
    let mut observed = None;
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        |req| {
            std::future::ready(Ok(if req.messages.iter().any(
                |msg| matches!(msg, ModelChatMessage::User{content} if content.contains("child_task")),
            ) || req.messages.len() > 1
            {
                text_resp("done")
            } else {
                tool_call_resp("spawn", "spawn_agent", json!({"agent":"helper","task":"child_task"}))
            }))
        },
        |deps| observed = Some(ObservedResources::install(deps)),
    )
    .await;
    let observed = observed.unwrap();
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let run = async || {
        app.swarm
            .run_swarm(
                &ctx,
                org,
                project,
                &parent_and_child(),
                None,
                &BTreeMap::new(),
                None,
            )
            .await
            .unwrap()
    };
    let first = run().await;
    // One tool step and an answer by the parent, one answer by the child.
    assert_eq!(
        (first.total_input_tokens, first.total_output_tokens),
        (80, 50)
    );
    assert_eq!(first.agents[0].total_input_tokens, 55);
    observed.usage.lock().unwrap().clear();
    let second = run().await;
    assert_eq!(
        (second.total_input_tokens, second.total_output_tokens),
        (80, 50)
    );
    // The history of the first run is not part of the second report's read.
    assert_eq!(observed.usage.lock().unwrap().last().unwrap().1, 3);
    assert_eq!(observed.usage_lists.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn refused_child_is_incomplete_even_when_the_parent_finishes() {
    let (_, app) = build_app_with_mock(SandboxIsolationMode::Direct, |req| {
        if req.messages.iter().any(
            |msg| matches!(msg, ModelChatMessage::User{content} if content.contains("child_task")),
        ) {
            ModelInvokeResponse {
                stop_reason: ModelOutputStopReason::Refusal,
                ..text_resp("declined")
            }
        } else if req.messages.len() == 1 {
            tool_call_resp(
                "spawn",
                "spawn_agent",
                json!({"agent":"helper","task":"child_task"}),
            )
        } else {
            text_resp("parent done")
        }
    })
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let report = app
        .swarm
        .run_swarm(
            &ctx,
            org,
            project,
            &parent_and_child(),
            None,
            &BTreeMap::new(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(report.outcome, Some(SwarmRunOutcome::Incomplete));
    assert_eq!(
        report.spawned_subagents[0].stop_reason,
        Some(ModelOutputStopReason::Refusal)
    );
    let entries = app.deps.audit_log.list(Some(org), 0, 100).await.unwrap();
    assert!(
        entries
            .iter()
            .any(|entry| entry.action == "swarm.incomplete")
    );
    assert!(
        !entries
            .iter()
            .any(|entry| entry.action == "swarm.completed")
    );
}

#[tokio::test]
async fn failed_second_reflection_cannot_publish_orphan_lessons_or_a_partial_cycle() {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        move |_| {
            std::future::ready(match observed.fetch_add(1, Ordering::SeqCst) {
                0 => Ok(text_resp("seed")),
                1 => Ok(text_resp(
                    &json!({
                        "failure_pattern": "omission",
                        "root_cause": "unclear",
                        "corrective_instruction": "answer one"
                    })
                    .to_string(),
                )),
                2 => Ok(text_resp("one")),
                3 => Err(DomainError::validation("second reflection failed")),
                _ => panic!("unexpected model call"),
            })
        },
        |_| {},
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let cfg = app
        .agent_runtime
        .create_agent_config(
            &ctx,
            org,
            project,
            "instruction: report\nmodel: {provider_config: local-ollama, name: mock-model}",
            ConfigSourceFormat::Yaml,
        )
        .await
        .unwrap();
    let store = app
        .secret_skill_memory
        .create_memory_store(
            &ctx,
            org,
            project,
            "lessons",
            "",
            MemoryStoreAccess::ReadWrite,
        )
        .await
        .unwrap();
    let service = &app.eval_learning;
    let suite = service
        .create_eval_suite(
            &ctx,
            org,
            project,
            "partial".into(),
            String::new(),
            cfg.id,
            vec![EvalCase {
                case_id: "predict".into(),
                name: "prediction".into(),
                input_message: "predict".into(),
                assertions: ["one", "two"]
                    .into_iter()
                    .map(|word| EvalAssertion::Contains {
                        substring: word.into(),
                        case_insensitive: false,
                    })
                    .collect(),
                tags: vec![],
            }],
            100,
        )
        .await
        .unwrap();
    let err = service
        .run_recursive_learning_cycle(
            &ctx,
            suite.id,
            RecursiveLearningPolicy {
                lesson_memory_store: Some("lessons".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.message, "second reflection failed");
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert!(
        service
            .list_learning_cycles(&ctx, org, project, None)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        service
            .list_eval_runs(&ctx, org, project, Some(suite.id))
            .await
            .unwrap()
            .len(),
        2
    );
    let files = app
        .secret_skill_memory
        .list_memory_files(store.id, None)
        .await
        .unwrap();
    assert!(
        files.is_empty(),
        "lessons without a completed cycle: {files:?}"
    );
    let entries = app.deps.audit_log.list(Some(org), 0, 100).await.unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.action == "eval.run_completed")
            .count(),
        2
    );
    assert!(
        !entries
            .iter()
            .any(|entry| entry.action == "learning.generation_completed")
    );
}
