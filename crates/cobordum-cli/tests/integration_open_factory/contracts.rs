//! Regression tests for execution and grading against a deterministic local provider.

use super::*;
use cobordum_app::agent_runtime_service::{
    KIND_AGENT_CONFIG, KIND_AGENT_PROFILE, KIND_MODEL_PROVIDER, KIND_USAGE_RECORD,
};
use cobordum_app::open_factory_service::{
    BenchmarkRunReport, BenchmarkTaskStatus, OpenFactoryRunReport,
};
use cobordum_app::platform_service::KIND_MODEL_GRANT;
use cobordum_app::secret_skill_memory_service::{KIND_MEMORY_STORE, KIND_SKILL};
use cobordum_domain::budget::{BudgetInterval, BudgetScope, ModelPricing};
use cobordum_domain::error::DomainResult;
use cobordum_ports::storage::StoredResource;
use std::collections::BTreeSet;

fn factory(extra: &str) -> OpenFactoryBundle {
    OpenFactoryBundle::new()
        .with_file(
            "factory.yaml",
            format!(
                r#"schemaVersion: "0.2.0"
name: sample
repositories: [{{owner: acme, name: demo}}]
workerDefaults: {{model: worker}}
{extra}
"#
            ),
        )
        .with_file(
            "workers/foreman/worker.md",
            "---\nworkerRole: foreman\n---\nLead.",
        )
}

fn benchmark(bundle: OpenFactoryBundle, judge: Option<&str>) -> OpenFactoryBundle {
    let grading = judge
        .map(|model| format!("correctnessScorer: {{model: {model}}}"))
        .unwrap_or_default();
    bundle
        .with_file("benchmarks/demo/suite.yaml", format!("name: Demo\nscopeMode: task\ntasks: [first]\n{grading}\n"))
        .with_file("benchmarks/demo/tasks/first.yaml",
            "title: Implement\nprompt: Fix issue\nsuccessCriteria: Working implementation\nstartingRepoRefs: [github.com:acme/demo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa]\n")
}

fn with_soft_denial(blueprint: &str) -> OpenFactoryBundle {
    factory(&format!(
        r#"
hooks:
  - format: cursor
    path: hooks/admission
    repository: {{owner: acme, name: demo}}
    strict: true
    onAsk: deny
{blueprint}
"#
    ))
    .with_file(
        "hooks/admission/hooks.json",
        r#"{"version":1,"hooks":{"beforeShellExecution":[{"ask_patterns":["blocked_operation"]}]}}"#,
    )
}

#[tokio::test]
async fn denied_first_leaf_does_not_consume_or_truncate_the_original_task() {
    let f = Fixture::new().await;
    let bundle = with_soft_denial(
        r#"
blueprint:
  worker: foreman
  start: {to: skipped}
  stages:
    skipped: {worker: foreman, prompt: blocked_operation, to: deliver}
    deliver: {worker: foreman, prompt: Deliver, to: end}
"#,
    );
    let task = format!("{}End of original task", "x".repeat(33_000));
    let report = f
        .run(
            &bundle,
            OpenFactoryRunRequest {
                message: Some(task.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(report.stages[0].execution_mode, "hook_denied");
    let calls = f.calls().await;
    assert_eq!(calls.len(), 1);
    let prompt = calls[0]["messages"].as_array().unwrap().last().unwrap()["content"]
        .as_str()
        .unwrap();
    assert!(prompt.contains(&format!("[Task Input]\n{task}")));
    assert!(!prompt.contains("[HOOK DENIED]"));
}

#[tokio::test]
async fn benchmark_cannot_hide_a_denied_gate_route_at_the_last_transition() {
    let f = Fixture::new().await;
    let bundle = benchmark(
        with_soft_denial(
            r#"
blueprint:
  worker: foreman
  start: {to: first}
  stages:
    first: {worker: foreman, prompt: Begin, to: guarded}
    guarded:
      worker: foreman
      prompt: blocked_operation
      gates:
        approval: {prompt: "Proceed?", outputs: "approved | revise"}
      to: deliver
    deliver: {worker: foreman, prompt: Deliver, to: end}
"#,
        ),
        Some("judge"),
    );
    let error = f
        .app
        .open_factory
        .run_benchmark(
            &f.ctx,
            f.org,
            f.project,
            &compile_open_factory(&bundle).unwrap(),
            &bundle,
            BenchmarkRunRequest {
                suite: "demo".into(),
                max_transitions: Some(1),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::ContractViolation);
    assert!(
        error
            .message
            .contains("denied stage 'guarded' has no unconditional exit")
    );
    assert_eq!(f.calls().await.len(), 1);
}

fn scorer(bundle: OpenFactoryBundle, target: &str, model: &str) -> OpenFactoryBundle {
    bundle.with_file(
        "scorers/review/scorer.md",
        format!(
            r#"---
name: Review
{target}
model: {model}
labels:
  - {{value: pass, score: 1.0}}
  - {{value: fail, score: 0.0}}
passingScore: 0.5
samplingRate: 100
---
Grade the work.
"#
        ),
    )
}

fn respond(request: &Request) -> ResponseTemplate {
    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
    let model = body["model"].as_str().unwrap();
    let system = body["messages"][0]["content"].as_str().unwrap_or_default();
    let answer = match model {
        "offline" => return ResponseTemplate::new(503),
        "unknown" => r#"{"label":"unrecognized","rationale":"This does not pass."}"#,
        "scorer" => r#"{"label":"pass","rationale":"Verified."}"#,
        "judge" => r#"{"passed":true,"score":0.95,"rationale":"Verified."}"#,
        "invalid" => r#"{"passed":true}"#,
        _ if system.contains("blueprint router") => r#"{"edge_index":0}"#,
        _ => "Review by human required",
    };
    ollama_chat_response(model, answer, 11, 7)
}

struct Fixture {
    server: MockServer,
    app: Application,
    ctx: AuthContext,
    org: PublicId,
    project: PublicId,
}

impl Fixture {
    async fn new() -> Self {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(respond)
            .mount(&server)
            .await;
        let (_, app, ctx, _, org, project) =
            boot_test_server(SandboxIsolationMode::Direct, &server.uri()).await;
        Self {
            server,
            app,
            ctx,
            org,
            project,
        }
    }

    async fn run(
        &self,
        bundle: &OpenFactoryBundle,
        req: OpenFactoryRunRequest,
    ) -> DomainResult<OpenFactoryRunReport> {
        self.app
            .open_factory
            .run_factory(
                &self.ctx,
                self.org,
                self.project,
                &compile_open_factory(bundle)?,
                bundle,
                req,
            )
            .await
    }

    async fn benchmark(
        &self,
        bundle: &OpenFactoryBundle,
        answers: &[(&str, &str)],
    ) -> DomainResult<BenchmarkRunReport> {
        self.app
            .open_factory
            .run_benchmark(
                &self.ctx,
                self.org,
                self.project,
                &compile_open_factory(bundle)?,
                bundle,
                BenchmarkRunRequest {
                    suite: "demo".to_owned(),
                    gate_answers: answers
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                    ..Default::default()
                },
            )
            .await
    }

    async fn rows(&self, kind: &str) -> Vec<StoredResource> {
        self.app
            .deps
            .resources
            .list(
                kind,
                Some(&self.org.encode()),
                Some(&self.project.encode()),
                None,
                false,
            )
            .await
            .unwrap()
    }

    async fn provider_id(&self) -> PublicId {
        let provider = self
            .app
            .deps
            .resources
            .find_by_name(
                KIND_MODEL_PROVIDER,
                Some(&self.org.encode()),
                None,
                "local-ollama",
            )
            .await
            .unwrap()
            .unwrap();
        PublicId::parse(IdKind::ModelProviderConfig, &provider.id).unwrap()
    }

    async fn calls(&self) -> Vec<serde_json::Value> {
        self.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect()
    }
}

#[tokio::test]
async fn invalid_runs_fail_before_provisioning() {
    let fixture = Fixture::new().await;
    let bundle = load_reference_factory();
    for req in [
        OpenFactoryRunRequest {
            worker: Some("foreman".into()),
            stage: Some("spec".into()),
            ..Default::default()
        },
        OpenFactoryRunRequest {
            max_transitions: Some(0),
            ..Default::default()
        },
        OpenFactoryRunRequest {
            stage: Some("missing".into()),
            ..Default::default()
        },
    ] {
        let error = fixture.run(&bundle, req).await.unwrap_err();
        assert!(matches!(
            error.code,
            ErrorCode::ValidationFailed | ErrorCode::NotFound
        ));
    }
    let no_model = factory("").with_file(
        "workers/foreman/worker.md",
        "---\nworkerRole: foreman\nharness: {type: codex}\n---\nLead.",
    );
    let invalid = fixture
        .run(&no_model, Default::default())
        .await
        .unwrap_err();
    assert!(invalid.message.contains("explicit model"), "{invalid}");
    for kind in [
        KIND_SKILL,
        KIND_AGENT_PROFILE,
        KIND_AGENT_CONFIG,
        KIND_MEMORY_STORE,
        KIND_USAGE_RECORD,
    ] {
        assert!(fixture.rows(kind).await.is_empty(), "{kind}");
    }
    assert!(fixture.calls().await.is_empty());
}

#[tokio::test]
async fn immutable_skills_do_not_change_user_skills_or_previous_worker_profiles() {
    let fixture = Fixture::new().await;
    let original = "---\nname: guide\ndescription: Existing\n---\nUser instructions.";
    fixture
        .app
        .secret_skill_memory
        .create_or_update_skill(
            &fixture.ctx,
            fixture.org,
            SecretOwnerKind::Project,
            Some(fixture.project),
            original,
            original.as_bytes().to_vec().into(),
        )
        .await
        .unwrap();
    for text in ["first", "first", "second"] {
        let bundle = factory("").with_file(
            "skills/guide/SKILL.md",
            format!("---\nname: guide\n---\n{text}"),
        );
        fixture.run(&bundle, Default::default()).await.unwrap();
    }
    let skills = fixture.rows(KIND_SKILL).await;
    assert_eq!(skills.len(), 3);
    assert!(
        skills
            .iter()
            .all(|r| r.payload["current_revision_number"] == 1)
    );
    assert!(
        skills
            .iter()
            .any(|r| r.payload["name"] == "guide" && r.payload["skill_md"] == original)
    );
    let profiles = fixture.rows(KIND_AGENT_PROFILE).await;
    assert_eq!(profiles.len(), 3);
    assert_eq!(
        profiles
            .iter()
            .map(|r| &r.name)
            .collect::<BTreeSet<_>>()
            .len(),
        3
    );
}

const GATED: &str = r#"
blueprint:
  worker: foreman
  start: {to: plan}
  stages:
    plan:
      worker: foreman
      prompt: Plan
      gates:
        approval:
          when: Review by human required
          prompt: Proceed?
          outputs: approved | revise | reject
      to:
        - {stage: implement, when: "approval == 'approved'"}
        - {stage: plan, when: "approval == 'revise'"}
        - {stage: end, when: "approval == 'reject'"}
    implement:
      worker: foreman
      prompt: Implement
      to: end
"#;

#[tokio::test]
async fn human_answers_outrank_benchmark_defaults_and_apply_once() {
    let fixture = Fixture::new().await;
    let bundle = benchmark(factory(GATED), Some("judge"));
    let run = fixture.run(&bundle, Default::default()).await.unwrap();
    assert_eq!(run.status, OpenFactoryRunStatus::PausedOnGate);

    let reject = fixture
        .benchmark(&bundle, &[("approval", "reject")])
        .await
        .unwrap();
    assert_eq!(reject.configurations[0].tasks[0].total_input_tokens, 22); // plan and judge
    let scoped = fixture
        .benchmark(
            &bundle,
            &[("approval", "reject"), ("plan:approval", "approved")],
        )
        .await
        .unwrap();
    assert_eq!(scoped.configurations[0].tasks[0].total_input_tokens, 33); // plan, implement, judge

    for (answer, calls) in [("  ", 1), ("revise", 2)] {
        let report = fixture
            .benchmark(&bundle, &[("approval", answer)])
            .await
            .unwrap();
        let task = &report.configurations[0].tasks[0];
        assert!(!task.passed);
        assert_eq!(task.run_status, BenchmarkTaskStatus::PausedOnGate);
        assert_eq!(task.total_input_tokens, 11 * calls);
    }
    let stores = fixture.rows(KIND_MEMORY_STORE).await;
    assert_eq!(stores.len(), 5);
    assert_eq!(
        stores
            .iter()
            .map(|r| &r.name)
            .collect::<BTreeSet<_>>()
            .len(),
        5
    );
}

const ROUTED: &str = r#"
blueprint:
  worker: foreman
  start: {to: choose}
  stages:
    choose:
      worker: foreman
      prompt: Choose
      to:
        - {stage: build, when: continue}
        - {stage: end, when: finish}
    build:
      worker: maker
      start: {to: implement}
      stages:
        implement: {worker: maker, prompt: Implement, to: verify}
        verify: {worker: maker, prompt: Verify, to: end}
      to: end
"#;

fn routed(extra: &str) -> OpenFactoryBundle {
    factory(&format!("{ROUTED}\n{extra}")).with_file(
        "workers/maker/worker.md",
        "---\nworkerRole: implement\n---\nBuild.",
    )
}

#[tokio::test]
async fn router_scope_scorer_and_judge_are_all_metered() {
    let fixture = Fixture::new().await;
    let bundle = benchmark(
        scorer(routed(""), "stages: [build, verify]", "scorer"),
        Some("judge"),
    );
    let report = fixture.benchmark(&bundle, &[]).await.unwrap();
    let task = &report.configurations[0].tasks[0];
    assert!(task.passed);
    assert_eq!(task.scorers.len(), 1);
    let calls = fixture.calls().await;
    assert_eq!(calls.len(), 6); // choose, router, two nested leaves, scorer, judge
    let transcript =
        calls.iter().find(|r| r["model"] == "scorer").unwrap()["messages"][1]["content"]
            .as_str()
            .unwrap();
    assert_eq!(transcript.matches("[stage=implement ").count(), 1);
    assert_eq!(transcript.matches("[stage=verify ").count(), 1);
    assert!(!transcript.contains("[stage=choose "));
    let usage = fixture.rows(KIND_USAGE_RECORD).await;
    assert_eq!(usage.len(), calls.len());
    assert_eq!(task.total_input_tokens, 66);
    assert_eq!(task.total_output_tokens, 42);
    assert!(
        usage
            .iter()
            .all(|row| row.payload["input_tokens_total"] == 11
                && row.payload["output_tokens_total"] == 7)
    );
    let roots: BTreeSet<_> = usage
        .iter()
        .map(|row| row.payload["root_agent_id"].as_str().unwrap())
        .collect();
    assert_eq!(roots.len(), 1);
}

#[tokio::test]
async fn a_verdict_only_selects_an_edge_that_it_matches_alone() {
    // The router always answers with the index of the last listed edge.
    async fn route(output: &'static str, edges: &str) -> (Vec<String>, Vec<String>) {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(|request: &Request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let text = body["messages"].to_string();
                let answer = if text.contains("blueprint router") {
                    format!(
                        "{{\"edge_index\":{}}}",
                        text.matches("target='").count() - 1
                    )
                } else {
                    output.to_owned()
                };
                ollama_chat_response("worker", &answer, 1, 1)
            })
            .mount(&server)
            .await;
        let (_, app, ctx, _, org, project) =
            boot_test_server(SandboxIsolationMode::Direct, &server.uri()).await;
        let fixture = Fixture {
            server,
            app,
            ctx,
            org,
            project,
        };
        let bundle = factory(&format!(
            r#"
blueprint:
  worker: foreman
  start: {{to: review}}
  stages:
    review:
      worker: foreman
      prompt: Review
      to: [{edges}]
    revise: {{worker: foreman, prompt: Revise, to: end}}
    ship: {{worker: foreman, prompt: Ship, to: end}}
"#
        ));
        let report = fixture
            .run(&bundle, OpenFactoryRunRequest::default())
            .await
            .unwrap();
        let routers = fixture
            .calls()
            .await
            .iter()
            .filter_map(|call| {
                let text = call["messages"].as_array()?.last()?["content"].as_str()?;
                Some(text.split_once("Candidate outgoing edges")?.1.to_owned())
            })
            .collect();
        (
            report.stages.into_iter().map(|s| s.stage).collect(),
            routers,
        )
    }

    // Both conditions contain the word. Only a router can tell them apart.
    const APPROVED: &str = "Looks fine.\nVERDICT: approved";
    let (stages, routers) = route(
        APPROVED,
        r#"{stage: revise, when: "changes are not approved"}, {stage: end, when: "work is rejected"}, {stage: ship, when: "approved"}"#,
    )
    .await;
    assert_eq!(stages, ["review", "ship"]);
    assert_eq!(routers.len(), 1);
    assert!(routers[0].contains("target='revise'") && routers[0].contains("target='ship'"));
    assert!(!routers[0].contains("target='end'"));

    // One match, or several that agree on the target, need no model call.
    for edges in [
        r#"{stage: revise, when: "work is rejected"}, {stage: ship, when: "approved"}"#,
        r#"{stage: ship, when: "approved"}, {stage: ship, when: "approved with remarks"}, {stage: revise, when: "rejected"}"#,
    ] {
        let (stages, routers) = route(APPROVED, edges).await;
        assert_eq!(stages, ["review", "ship"], "{edges}");
        assert!(routers.is_empty(), "{edges}");
    }

    // The word "pass" in the prose must not outweigh the verdict.
    const FAILED: &str = "The tests pass, but a check is missing.\nVERDICT: fail";
    let pass = r#"{stage: ship, when: "review verdict is pass"}"#;
    let changes = r#"{stage: revise, when: "review verdict is changes_requested"}"#;
    let (stages, routers) = route(FAILED, &format!("{pass}, {changes}")).await;
    assert_eq!(stages, ["review", "revise"]);
    assert_eq!(routers.len(), 1);
    for spelling in [
        "The tests pass.\nVERDICT: changes-requested",
        "The tests pass.\n**VERDICT: CHANGES REQUESTED.** See above.",
    ] {
        let (stages, routers) = route(spelling, &format!("{changes}, {pass}")).await;
        assert_eq!(stages, ["review", "revise"], "{spelling}");
        assert!(routers.is_empty(), "{spelling}");
    }
}

fn triggered(prompts: &[(&str, &str)]) -> OpenFactoryBundle {
    let policy = factory(
        "hooks: [{format: cobordum, path: policy.json, repository: {owner: acme, name: demo}}]",
    )
    .with_file(
        "policy.json",
        r#"{"hooks":[{"deny_patterns":["blocked_operation"]}]}"#,
    );
    prompts.iter().fold(policy, |bundle, (name, prompt)| {
        bundle.with_file(
            format!("automations/{name}/automation.md"),
            format!("---\ntriggers: [{{provider: github, event: push}}]\n---\n{prompt}\n"),
        )
    })
}

#[tokio::test]
async fn a_failed_automation_keeps_the_other_reports_and_the_audit_record() {
    let fixture = Fixture::new().await;
    let trigger = async |bundle: &OpenFactoryBundle| {
        fixture
            .app
            .open_factory
            .trigger_automations(
                &fixture.ctx,
                fixture.org,
                fixture.project,
                &compile_open_factory(bundle).unwrap(),
                bundle,
                AutomationTriggerRequest {
                    provider: "github".into(),
                    event: "push".into(),
                    ..Default::default()
                },
            )
            .await
    };
    let audits = async || {
        let mut entries = fixture
            .app
            .audit
            .list(Some(fixture.org), 0, 200)
            .await
            .unwrap();
        entries.retain(|entry| entry.action == "open_factory.automations_triggered");
        entries
    };

    let report = trigger(&triggered(&[
        ("a", "Work."),
        ("b", "blocked_operation"),
        ("c", "Work."),
    ]))
    .await
    .unwrap();
    assert_eq!(report.matched_automations, ["a", "b", "c"]);
    let completed: Vec<_> = report.runs.iter().map(|r| &r.automation_name).collect();
    assert_eq!(completed, ["a", "c"]);
    assert_eq!(report.failures.len(), 1);
    assert_eq!(report.failures[0].automation_name, "b");
    assert_eq!(report.failures[0].error_code, ErrorCode::ContractViolation);
    assert_eq!(fixture.calls().await.len(), 2);
    let records = audits().await;
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].outcome,
        cobordum_domain::audit::AuditOutcome::Failed
    );
    assert_eq!(
        records[0].details["failed_automations"],
        serde_json::json!([{"automation_name": "b", "error_code": "contract_violation"}])
    );

    // Nothing ran, so the sender gets an error. A single match keeps its original message.
    let blocked = [("a", "blocked_operation"), ("b", "blocked_operation")];
    let error = trigger(&triggered(&blocked)).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::ContractViolation);
    assert!(
        error.message.starts_with(
            "none of the 2 matched automations completed, starting with 'a': OFS hook"
        ),
        "{error}"
    );
    let error = trigger(&triggered(&blocked[..1])).await.unwrap_err();
    assert!(error.message.starts_with("OFS hook"), "{error}");
    assert_eq!(audits().await.len(), 3);

    // A report without failures looks the same as before.
    let report = trigger(&triggered(&[("a", "Work.")])).await.unwrap();
    let json = serde_json::to_value(&report).unwrap();
    assert!(json.get("failures").is_none());
}

#[tokio::test]
async fn trigger_cli_prints_every_result_and_exits_with_the_failure() {
    let fixture = Fixture::new().await;
    let root = tempfile::tempdir().unwrap();
    for (name, contents) in &triggered(&[("a", "Work."), ("b", "blocked_operation")]).files {
        let path = root.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }
    let dir = root.path().to_str().unwrap();
    let provider = fixture.server.uri();
    let args = [
        "factory",
        "trigger",
        dir,
        "--provider",
        "github",
        "--event",
        "push",
        "--provider-url",
        &provider,
        "--ephemeral",
    ];
    let out = resume_cli::invoke_cli(&args).await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        stderr.contains("1 of 2 matched automations failed"),
        "{stderr}"
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["runs"][0]["automation_name"], "a");
    assert_eq!(report["failures"][0]["automation_name"], "b");

    let out = resume_cli::invoke_cli_text(&args).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success());
    assert!(stdout.contains("automation 'a':"), "{stdout}");
    assert!(
        stdout.contains("automation 'b' failed: OFS hook policy denied"),
        "{stdout}"
    );
}

#[tokio::test]
async fn failed_judges_and_invalid_labels_never_become_passes() {
    let fixture = Fixture::new().await;
    let scored = scorer(factory(""), "scopeMode: task", "scorer");
    for judge in ["offline", "invalid"] {
        let bundle = benchmark(scored.clone(), Some(judge));
        assert!(fixture.benchmark(&bundle, &[]).await.is_err(), "{judge}");
    }
    let unknown = scorer(factory(""), "scopeMode: task", "unknown");
    let err = fixture
        .run(
            &unknown,
            OpenFactoryRunRequest {
                run_scorers: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ContractViolation);
    for bundle in [
        factory(""),
        scorer(factory(""), "workers: [foreman]", "scorer"),
    ] {
        let report = fixture
            .benchmark(&benchmark(bundle, None), &[])
            .await
            .unwrap();
        assert!(!report.configurations[0].tasks[0].passed);
        assert_eq!(report.configurations[0].tasks[0].score, 0.0);
    }
    assert!(
        fixture
            .benchmark(&benchmark(scored, None), &[])
            .await
            .unwrap()
            .configurations[0]
            .tasks[0]
            .passed
    );
}

#[tokio::test]
async fn hook_denial_cannot_route_or_grade_using_the_blocked_worker() {
    let fixture = Fixture::new().await;
    let policy = r#"
hooks:
  - format: cursor
    path: policy
    repository: {owner: acme, name: demo}
    strict: true
    onAsk: deny
"#;
    let path = "policy/hooks.json";
    let bundle = routed(policy).with_file(
        path,
        r#"{"hooks":{"beforeShellExecution":[{"command":"check.sh"}]}}"#,
    );
    let compiled = compile_open_factory(&bundle).unwrap();
    let changed = bundle.with_file(
        path,
        r#"{"hooks":{"beforeShellExecution":[{"decision":"allow"}]}}"#,
    );
    // Mutating the original bundle cannot change an already compiled policy.
    let err = fixture
        .app
        .open_factory
        .run_factory(
            &fixture.ctx,
            fixture.org,
            fixture.project,
            &compiled,
            &changed,
            Default::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ContractViolation);

    let denied = changed.with_file(
        path,
        r#"{"hooks":{"beforeShellExecution":[{"decision":"ask"}]}}"#,
    );
    let report = fixture
        .benchmark(
            &benchmark(scorer(denied, "scopeMode: task", "scorer"), Some("judge")),
            &[],
        )
        .await
        .unwrap();
    let task = &report.configurations[0].tasks[0];
    assert!(!task.passed);
    assert_eq!(task.total_input_tokens, 0);
    assert!(task.scorers.is_empty());
    assert!(fixture.calls().await.is_empty());
}

#[tokio::test]
async fn worker_inherits_managed_output_limits_and_keeps_unmanaged_fallback() {
    let fixture = Fixture::new().await;
    let bundle = factory("");
    fixture.run(&bundle, Default::default()).await.unwrap();
    let platform = &fixture.app.platform;
    let model = platform
        .create_configured_model(
            &fixture.ctx,
            fixture.org,
            fixture.provider_id().await,
            "worker",
            "worker-slug",
            true,
            None,
        )
        .await
        .unwrap();
    platform
        .create_grant(
            &fixture.ctx,
            fixture.org,
            fixture.project,
            KIND_MODEL_GRANT,
            model.id,
            serde_json::json!({"max_output_tokens":128,"default_max_output_tokens":64,"context_window_tokens":16384}),
        )
        .await
        .unwrap();
    fixture.run(&bundle, Default::default()).await.unwrap();
    let calls = fixture.calls().await;
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0]["options"]["num_predict"], 2048);
    assert_eq!(calls[1]["model"], "worker-slug");
    assert_eq!(calls[1]["options"]["num_predict"], 64);
    assert!(calls[0]["options"]["num_ctx"].is_null());
    assert_eq!(calls[1]["options"]["num_ctx"], 16384);
}

#[tokio::test]
async fn worker_grant_is_checked_before_provisioning_and_budget_before_judging() {
    let fixture = Fixture::new().await;
    let platform = &fixture.app.platform;
    let model = platform
        .create_configured_model_with_pricing(
            &fixture.ctx,
            fixture.org,
            fixture.provider_id().await,
            "worker",
            "worker",
            true,
            None,
            Some(ModelPricing {
                input_mtok: 1_000_000.into(),
                output_mtok: 1_000_000.into(),
                cache_read_mtok: None,
                cache_write_mtok: None,
            }),
        )
        .await
        .unwrap();
    let bundle = benchmark(factory(""), Some("worker"));
    let denied = fixture.benchmark(&bundle, &[]).await.unwrap_err();
    assert_eq!(denied.code, ErrorCode::Forbidden);
    assert!(fixture.rows(KIND_MEMORY_STORE).await.is_empty());
    platform
        .create_grant(
            &fixture.ctx,
            fixture.org,
            fixture.project,
            KIND_MODEL_GRANT,
            model.id,
            serde_json::json!({"enabled": true}),
        )
        .await
        .unwrap();
    platform
        .create_budget(
            &fixture.ctx,
            fixture.org,
            BudgetScope::Project,
            Some(fixture.project),
            None,
            None,
            BudgetInterval::Lifetime,
            "1.00",
            false,
        )
        .await
        .unwrap();
    let exhausted = fixture.benchmark(&bundle, &[]).await.unwrap_err();
    assert_eq!(exhausted.code, ErrorCode::BudgetReached, "{exhausted}");
    assert_eq!(fixture.calls().await.len(), 1);
    assert_eq!(fixture.rows(KIND_USAGE_RECORD).await.len(), 1);
}

#[tokio::test]
async fn remote_commands_forward_execution_controls_and_only_send_compiler_inputs() {
    let remote = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"report": {"accepted": true}})),
        )
        .mount(&remote)
        .await;
    let root = tempfile::tempdir().unwrap();
    let bundle = benchmark(factory(GATED), Some("judge")).with_file(".env", "PRIVATE");
    for (name, contents) in &bundle.files {
        let path = root.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }
    let bin = env!("CARGO_BIN_EXE_cobordum");
    let options: &[(&str, &[&str])] = &[
        ("run", &["--run-scorers"]),
        ("benchmark", &["--suite", "demo"]),
        (
            "trigger",
            &[
                "--provider",
                "github",
                "--event",
                "pull_request_opened",
                "--run-scorers",
            ],
        ),
    ];
    for (command, extra) in options {
        let mut cli = Command::new(bin);
        cli.args(["factory", command])
            .arg(root.path())
            .args(*extra)
            .args([
                "--url",
                &remote.uri(),
                "--token",
                "test-token",
                "--org",
                "org",
                "--project",
                "project",
                "--gate-answer",
                "approval=reject",
                "--gate-answer",
                "plan:approval=",
                "--max-transitions",
                "3",
                "--json",
            ]);
        let out = tokio::task::spawn_blocking(move || cli.output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let requests = remote.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    for ((command, _), req) in options.iter().zip(requests) {
        assert!(
            req.url
                .path()
                .ends_with(&format!("/open-factory/{command}"))
        );
        let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(body["max_transitions"], 3);
        assert_eq!(
            body["gate_answers"],
            serde_json::json!({"approval": "reject", "plan:approval": ""})
        );
        assert_eq!(
            body["run_scorers"].as_bool(),
            (*command != "benchmark").then_some(true)
        );
        assert!(body["bundle"]["files"]["factory.yaml"].is_string());
        assert!(!body.to_string().contains("PRIVATE"));
    }
    for args in [
        ["--stage", "plan", "--worker", "foreman"],
        ["--max-transitions", "0", "--stage", "plan"],
    ] {
        let out = Command::new(bin)
            .args(["factory", "run"])
            .arg(root.path())
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[path = "continuation.rs"]
mod continuation;

#[tokio::test]
async fn simultaneous_factory_runs_share_one_workspace_and_skill_revision() {
    let fixture = Fixture::new().await;
    let bundle = factory("").with_file(
        "skills/guide/SKILL.md",
        "---\nname: guide\n---\nUse the project guide.",
    );
    let (first, second) = tokio::join!(
        fixture.run(&bundle, Default::default()),
        fixture.run(&bundle, Default::default())
    );
    first.unwrap();
    second.unwrap();
    assert_eq!(fixture.rows(KIND_MEMORY_STORE).await.len(), 1);
    let skills = fixture.rows(KIND_SKILL).await;
    assert_eq!(skills.len(), 1);
    assert_eq!(skills[0].payload["current_revision_number"], 1);
    assert_eq!(fixture.rows(KIND_AGENT_PROFILE).await.len(), 2);
}
