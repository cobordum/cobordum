//! Exercise the persisted execution stack through the application boundary.

use super::*;
use cobordum_app::open_factory_service::KIND_FACTORY_RUN;
use cobordum_domain::interaction::{InteractionAnswer, InteractionResolution};

impl Fixture {
    async fn resume(
        &self,
        report: &OpenFactoryRunReport,
        answer: &str,
    ) -> DomainResult<OpenFactoryRunReport> {
        self.app
            .open_factory
            .resume_factory(
                &self.ctx,
                self.org,
                self.project,
                report.run_id,
                report.pending_gate.as_ref().unwrap().interaction_id,
                answer,
            )
            .await
    }

    async fn checkpoint(&self, report: &OpenFactoryRunReport) -> StoredResource {
        self.app
            .deps
            .resources
            .get(KIND_FACTORY_RUN, &report.run_id.encode())
            .await
            .unwrap()
            .unwrap()
    }
}

fn nested() -> OpenFactoryBundle {
    let bundle = factory(
        r#"
blueprint:
  worker: foreman
  start: {to: enter}
  stages:
    enter: {worker: foreman, prompt: Begin, to: build}
    build:
      worker: maker
      start: {to: plan}
      stages:
        plan:
          worker: maker
          prompt: Plan
          gates:
            approval:
              prompt: Proceed?
              outputs: approved | revise | reject
            safety:
              when: "approval == 'approved'"
              prompt: Release approved?
              outputs: yes | no
          to:
            - {stage: plan, when: "approval == 'revise'"}
            - {stage: end, when: "approval == 'reject'"}
            - {stage: execute, when: "safety == 'yes'"}
            - {stage: end, when: "safety == 'no'"}
        execute: {worker: maker, prompt: Build, to: end}
      gates:
        release:
          prompt: Publish?
          outputs: go | stop
      to:
        - {stage: publish, when: "release == 'go'"}
        - {stage: end, when: "release == 'stop'"}
    publish: {worker: foreman, prompt: Publish, to: end}
"#,
    )
    .with_file(
        "workers/maker/worker.md",
        "---\nworkerRole: implement\n---\nBuild.",
    );
    scorer(bundle, "stages: [build]", "scorer")
}

#[tokio::test]
async fn nested_revision_resumes_at_the_next_gate_then_returns_to_the_parent() {
    let fixture = Fixture::new().await;
    let first = fixture
        .run(
            &nested(),
            OpenFactoryRunRequest {
                initial_taint: Some(TaintLevel::Untrusted),
                hook_context_commands: vec!["private-checkpoint-value".to_owned()],
                run_scorers: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let approval = first.pending_gate.as_ref().unwrap();
    assert_eq!(approval.gate, "approval");
    assert_eq!(first.transitions_taken, 1);
    assert_eq!(first.stages.len(), 2);
    let initial = fixture.checkpoint(&first).await;
    assert_eq!(initial.payload["revision"], 1);
    assert!(initial.payload["continuation"].is_object());
    assert!(
        !initial
            .payload
            .to_string()
            .contains("private-checkpoint-value")
    );
    assert_eq!(fixture.calls().await.len(), 2);
    let events = &fixture.app.deps.events;
    let root = first.stages[0].agent_id;
    let prefix = events.list_tree_events(root, 0, 100).await.unwrap();
    let cursor = prefix.last().unwrap().0;

    let generic = fixture
        .app
        .agent_runtime
        .resolve_interaction(
            &fixture.ctx,
            fixture.org,
            fixture.project,
            first.stages[1].agent_id,
            approval.interaction_id,
            InteractionResolution {
                answers: vec![InteractionAnswer {
                    option_indices: vec![0],
                    text: None,
                }],
            },
        )
        .await
        .unwrap_err();
    assert_eq!(generic.code, ErrorCode::StateTransitionConflict);
    for invalid in ["  ", "typo"] {
        assert_eq!(
            fixture.resume(&first, invalid).await.unwrap_err().code,
            ErrorCode::ValidationFailed
        );
    }
    assert_eq!(fixture.checkpoint(&first).await, initial);

    let revised = fixture.resume(&first, "revise").await.unwrap();
    assert_eq!(revised.pending_gate.as_ref().unwrap().gate, "approval");
    assert_ne!(revised.pending_gate, first.pending_gate);
    assert_eq!(revised.stages.len(), 3);
    assert_eq!(revised.transitions_taken, 2);
    assert_eq!(
        fixture
            .resume(&first, " REVISE ")
            .await
            .unwrap()
            .pending_gate,
        revised.pending_gate
    );
    assert_eq!(
        fixture.resume(&first, "approved").await.unwrap_err().code,
        ErrorCode::StateTransitionConflict
    );
    let safety = fixture.resume(&revised, "approved").await.unwrap();
    assert_eq!(safety.pending_gate.as_ref().unwrap().gate, "safety");
    assert_eq!(safety.transitions_taken, revised.transitions_taken);
    assert_eq!(fixture.calls().await.len(), 3);
    let release = fixture.resume(&safety, "yes").await.unwrap();
    assert_eq!(release.pending_gate.as_ref().unwrap().gate, "release");
    assert_eq!(release.transitions_taken, 4);
    assert_eq!(fixture.calls().await.len(), 4);
    let done = fixture.resume(&release, "go").await.unwrap();
    assert_eq!(done.status, OpenFactoryRunStatus::Completed);
    assert_eq!(done.run_id, first.run_id);
    assert_eq!(done.transitions_taken, 6);
    assert_eq!(
        done.stages
            .iter()
            .map(|s| s.stage.as_str())
            .collect::<Vec<_>>(),
        ["enter", "plan", "plan", "execute", "publish"]
    );
    assert_eq!(done.stages[0].agent_id, first.stages[0].agent_id);
    assert_eq!(done.stages[4].agent_id, first.stages[0].agent_id);
    assert!(
        done.stages[1..4]
            .iter()
            .all(|s| s.agent_id == first.stages[1].agent_id)
    );
    assert!(
        done.stages
            .iter()
            .all(|s| s.taint_level == TaintLevel::Untrusted)
    );
    assert_eq!(done.scorers.len(), 1);
    assert_eq!(
        (done.total_input_tokens, done.total_output_tokens),
        (66, 42)
    );
    assert!(done.total_latency_ms >= release.total_latency_ms);

    let saved = fixture.checkpoint(&first).await;
    assert_eq!(saved.payload["revision"], 9);
    assert!(saved.payload["continuation"].is_null());
    assert_eq!(
        saved.payload["report"],
        serde_json::to_value(fixture.resume(&first, "revise").await.unwrap()).unwrap()
    );
    assert_eq!(fixture.rows(KIND_AGENT_PROFILE).await.len(), 2);
    assert_eq!(fixture.rows(KIND_USAGE_RECORD).await.len(), 6);
    // Reconnect at the durable tree cursor from before the first resume.
    // Replayed inputs must agree with the stage records, including the loop.
    let suffix = events.list_tree_events(root, cursor, 100).await.unwrap();
    let mut sequences = BTreeMap::<_, i64>::new();
    let mut openings = Vec::new();
    for (i, (position, event)) in prefix.into_iter().chain(suffix).enumerate() {
        assert_eq!(position, i as i64 + 1);
        assert_eq!(event.org_id, fixture.org);
        assert_eq!(event.project_id, fixture.project);
        assert_eq!(event.root_agent_id, root);
        let sequence = sequences.entry(event.agent_id).or_default();
        *sequence += 1;
        assert_eq!(event.sequence, *sequence);
        if event.is_opening_event {
            openings.push(event.agent_id);
        }
    }
    assert_eq!(
        openings,
        done.stages.iter().map(|s| s.agent_id).collect::<Vec<_>>()
    );
    let calls = fixture.calls().await;
    assert_eq!(calls.len(), 6);
    let publish = calls[4]["messages"].as_array().unwrap().last().unwrap()["content"]
        .as_str()
        .unwrap();
    assert!(publish.contains("[output #3] plan:approval = approved"));
    assert!(publish.contains("[output #3] plan:safety = yes"));
    assert!(publish.contains("[output #4] build:release = go"));
    assert!(!publish.contains("[output #2] plan:approval"));
    let transcript = calls.last().unwrap()["messages"][1]["content"]
        .as_str()
        .unwrap();
    assert_eq!(transcript.matches("[stage=plan ").count(), 2);
    assert_eq!(transcript.matches("[stage=execute ").count(), 1);
    assert!(!transcript.contains("[stage=enter "));
    assert!(!transcript.contains("[stage=publish "));
}

#[tokio::test]
async fn denied_revisit_cannot_reuse_a_previous_approval_after_resume() {
    let f = Fixture::new().await;
    let bundle = factory(
        r#"
hooks:
  - format: cursor
    path: hooks/admission
    repository: {owner: acme, name: demo}
    strict: true
    onAsk: deny
blueprint:
  worker: foreman
  start: {to: review}
  stages:
    review:
      worker: maker
      start: {to: plan}
      stages:
        plan:
          worker: maker
          prompt: Draft
          gates:
            release: {prompt: "Release?", outputs: "approve | reject"}
          to: end
      to: check
    check:
      worker: foreman
      prompt: Check
      gates:
        repeat: {prompt: "Repeat?", outputs: "again | done"}
      to:
        - {stage: review, when: "repeat == 'again'"}
        - {stage: publish, when: "plan:release == 'approve'"}
        - {stage: publish, when: "release == 'approve'"}
        - {stage: end, when: "repeat == 'done'"}
    publish: {worker: foreman, prompt: Publish, to: end}
"#,
    )
    .with_file("workers/maker/worker.md", "---\nworkerRole: implement\n---\nBuild.")
    .with_file("hooks/admission/hooks.json",
        r#"{"version":1,"hooks":{"beforeShellExecution":[{"ask_patterns":["check:repeat = again"],"match_workers":["maker"]}]}}"#);
    let request = |decision: &str| OpenFactoryRunRequest {
        gate_answers: BTreeMap::from([
            ("plan:release".into(), "approve".into()),
            ("check:repeat".into(), decision.into()),
        ]),
        ..Default::default()
    };
    // The approval authorizes publication only while this visit is current.
    let direct = f.run(&bundle, request("done")).await.unwrap();
    assert_eq!(direct.stages.last().unwrap().stage, "publish");
    let paused = f.run(&bundle, request("again")).await.unwrap();
    assert_eq!(paused.pending_gate.as_ref().unwrap().gate, "repeat");
    assert_eq!(paused.stages[2].execution_mode, "hook_denied");

    // An older writer could leave the original decision on the checkpoint.
    // Reject it before resolving the new prompt, even with just its bare key.
    let clean = f.checkpoint(&paused).await;
    for scoped in [true, false] {
        edit_gate_fixture(&f, &paused, |data, _| {
            data["recorded_gates"]["release"] = "approve".into();
            if scoped {
                data["recorded_gates"]["plan:release"] = "approve".into();
            }
        })
        .await;
        let stale = f.checkpoint(&paused).await;
        let error = f.resume(&paused, "done").await.unwrap_err();
        assert_eq!(error.code, ErrorCode::ContractViolation);
        assert!(error.message.contains("invalid or incompatible"));
        assert_eq!(f.checkpoint(&paused).await, stale);
        f.app.deps.resources.upsert(clean.clone()).await.unwrap();
    }
    let done = f.resume(&paused, "done").await.unwrap();
    assert_eq!(done.status, OpenFactoryRunStatus::Completed);
    assert_eq!(
        done.stages
            .iter()
            .map(|s| s.stage.as_str())
            .collect::<Vec<_>>(),
        ["plan", "check", "plan", "check"]
    );
    let calls = f.calls().await;
    assert_eq!(calls.len(), 6);
    let check = calls.last().unwrap()["messages"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()["content"]
        .as_str()
        .unwrap();
    assert!(!check.contains("plan:release = approve"));
}

#[tokio::test]
async fn each_new_worker_gets_one_bounded_task_and_the_decided_output_after_resume() {
    let bundle = factory(
        r#"
blueprint:
  worker: foreman
  start: {to: plan}
  stages:
    plan:
      worker: maker
      prompt: Plan
      gates:
        approval: {prompt: "Proceed?", outputs: "approved | revise"}
      to: build
    build: {worker: foreman, prompt: Build, to: check}
    check: {worker: foreman, prompt: Check, to: test}
    test: {worker: foreman, prompt: Test, to: verify}
    verify: {worker: foreman, prompt: Verify, to: review}
    review: {worker: maker, prompt: Review, to: end}
"#,
    )
    .with_file(
        "workers/maker/worker.md",
        "---\nworkerRole: implement\n---\nBuild.",
    );
    let f = Fixture::new().await;
    let excerpt = "☀".repeat(2_000);
    let task = format!("{excerpt}only-first-leaf");
    let mut request = OpenFactoryRunRequest {
        message: Some(task.clone()),
        ..Default::default()
    };
    let paused = f.run(&bundle, request.clone()).await.unwrap();
    let done = f.resume(&paused, "approved").await.unwrap();
    assert_eq!(done.status, OpenFactoryRunStatus::Completed);
    request
        .gate_answers
        .insert("plan:approval".into(), "approved".into());
    let direct = f.run(&bundle, request).await.unwrap();
    assert_eq!(direct.status, OpenFactoryRunStatus::Completed);

    let calls = f.calls().await;
    assert_eq!(calls.len(), 12);
    let (resumed, uninterrupted) = calls.split_at(6);
    assert_eq!(resumed, uninterrupted);
    let prompts: Vec<_> = resumed
        .iter()
        .map(|call| {
            call["messages"].as_array().unwrap().last().unwrap()["content"]
                .as_str()
                .unwrap()
        })
        .collect();
    assert!(prompts[0].contains(&format!("[Task Input]\n{task}")));
    for i in [1, 5] {
        assert!(prompts[i].contains(&format!("[Task Excerpt]\n{excerpt}")));
        assert!(!prompts[i].contains("only-first-leaf"));
        assert!(prompts[i].contains("[output #1] plan:approval = approved"));
        assert_eq!(prompts[i].matches("[output #1] stage 'plan'").count(), 1);
    }
    for reused in &prompts[2..5] {
        assert!(!reused.contains('☀'));
    }
}

#[tokio::test]
async fn each_gate_at_maximum_nesting_reuses_the_one_completed_leaf() {
    use cobordum_domain::open_factory::MAX_BLUEPRINT_SCOPE_DEPTH as DEPTH;
    use serde_json::json;

    // Each nested scope has a distinct driver. Every enclosing stage
    // has a gate after its child and no new model work.
    let mut body = json!({"worker":"maker_0","prompt":"Run only once"});
    for level in 0..=DEPTH {
        let stage = format!("level_{level}");
        body["gates"] = json!({"review":{"prompt":"Continue?", "outputs":"yes | no"}});
        body["to"] = json!("end");
        let worker = if level == DEPTH {
            "foreman".to_string()
        } else {
            format!("maker_{level}")
        };
        body = json!({"worker":worker,"start":{"to":stage},"stages":{(stage):body}});
    }
    let f = Fixture::new().await;
    let mut bundle = factory(&format!("blueprint: {body}"));
    for level in 0..DEPTH {
        bundle = bundle.with_file(
            format!("workers/maker_{level}/worker.md"),
            "---\nworkerRole: implement\n---\nBuild.",
        );
    }
    let mut report = f.run(&bundle, Default::default()).await.unwrap();
    let mut controls = BTreeSet::new();
    for level in 0..=DEPTH {
        let gate = report.pending_gate.as_ref().unwrap();
        assert_eq!(gate.stage, format!("level_{level}"));
        assert!(controls.insert(gate.interaction_id));
        assert_eq!(report.transitions_taken as usize, level);
        assert_eq!(report.stages.len(), 1);
        assert_eq!(f.calls().await.len(), 1);
        let next = f.resume(&report, "yes").await.unwrap();
        let replay = f.resume(&report, "yes").await.unwrap();
        assert_eq!(json!(replay), json!(next));
        report = next;
    }
    assert_eq!(report.status, OpenFactoryRunStatus::Completed);
    assert_eq!(report.transitions_taken as usize, DEPTH + 1);
    assert_eq!(
        f.checkpoint(&report).await.payload["revision"],
        2 * (DEPTH + 1) + 1
    );
    assert_eq!(f.calls().await.len(), 1);
}

#[tokio::test]
async fn numeric_extensions_preserve_the_compiled_identity_across_a_pause() {
    // This finite value loses one ULP with serde_json's default float parser.
    let bundle = factory(&format!("x-weight: 0.048859934853420196\n{GATED}"));
    let fixture = Fixture::new().await;
    let paused = fixture.run(&bundle, Default::default()).await.unwrap();
    let done = fixture.resume(&paused, "approved").await.unwrap();
    assert_eq!(done.effective_hash, paused.effective_hash);
    assert_eq!(done.status, OpenFactoryRunStatus::Completed);
    assert_eq!(fixture.calls().await.len(), 2);
}

#[tokio::test]
async fn a_bare_answer_is_single_use_across_stages_scopes_and_checkpoints() {
    let bundle = factory(
        r#"
blueprint:
  worker: foreman
  start: {to: build}
  stages:
    build:
      worker: maker
      start: {to: plan}
      stages:
        plan:
          worker: maker
          prompt: Plan
          gates:
            approval: {prompt: "Start?", outputs: "approve | reject"}
            review: {prompt: "Reviewed?", outputs: "yes | no"}
          to: end
      gates:
        approval: {prompt: "Publish?", outputs: "approve | reject"}
      to:
        - {stage: publish, when: "approval == 'approve'"}
        - {stage: end, when: "approval == 'reject'"}
    publish: {worker: foreman, prompt: Publish, to: end}
"#,
    )
    .with_file(
        "workers/maker/worker.md",
        "---\nworkerRole: implement\n---\nBuild.",
    );
    let fixture = Fixture::new().await;
    let mut request = OpenFactoryRunRequest {
        gate_answers: BTreeMap::from([("approval".to_owned(), " APPROVE ".to_owned())]),
        ..Default::default()
    };
    let review = fixture.run(&bundle, request.clone()).await.unwrap();
    assert_eq!(review.pending_gate.as_ref().unwrap().gate, "review");
    let publish = fixture.resume(&review, "yes").await.unwrap();
    let pending = publish.pending_gate.as_ref().unwrap();
    assert_eq!(pending.stage, "build");
    assert_eq!(pending.gate, "approval");
    assert_eq!(fixture.calls().await.len(), 1);
    let done = fixture.resume(&publish, "approve").await.unwrap();
    assert_eq!(done.status, OpenFactoryRunStatus::Completed);
    let calls = fixture.calls().await;
    assert_eq!(calls.len(), 2);
    let prompt = calls[1]["messages"].as_array().unwrap().last().unwrap()["content"]
        .as_str()
        .unwrap();
    assert!(prompt.contains("plan:approval = approve"));
    assert!(prompt.contains("build:approval = approve"));

    // An explicit first decision leaves the bare one available for the parent.
    request
        .gate_answers
        .insert("plan:approval".to_owned(), "reject".to_owned());
    let review = fixture.run(&bundle, request).await.unwrap();
    let done = fixture.resume(&review, "yes").await.unwrap();
    assert_eq!(done.status, OpenFactoryRunStatus::Completed);
    assert_eq!(done.stages.last().unwrap().stage, "publish");
    let calls = fixture.calls().await;
    assert_eq!(calls.len(), 4);
    let prompt = calls[3]["messages"].as_array().unwrap().last().unwrap()["content"]
        .as_str()
        .unwrap();
    assert!(prompt.contains("plan:approval = reject"));
    assert!(prompt.contains("build:approval = approve"));
}

#[tokio::test]
async fn a_bare_answer_only_needs_to_fit_the_first_open_gate_with_that_name() {
    let bundle = factory(
        r#"
blueprint:
  worker: foreman
  start: {to: plan}
  stages:
    plan:
      worker: foreman
      prompt: Plan
      gates:
        review: {prompt: "Review plan?", outputs: "review | skip"}
        approval: {when: "review == 'review'", prompt: "Accept plan?", outputs: "accept | reject"}
      to: deliver
    deliver:
      worker: foreman
      prompt: Deliver
      gates:
        approval: {prompt: "Deliver?", outputs: "yes | no"}
      to: end
"#,
    );
    let fixture = Fixture::new().await;
    let request = |answer: &str| OpenFactoryRunRequest {
        gate_answers: BTreeMap::from([("approval".to_owned(), answer.to_owned())]),
        ..Default::default()
    };

    // Nothing reachable accepts this answer. Reject before provisioning.
    let err = fixture.run(&bundle, request("typo")).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::ValidationFailed);
    assert!(fixture.rows(KIND_AGENT_PROFILE).await.is_empty());
    assert!(fixture.calls().await.is_empty());

    let review = fixture.run(&bundle, request("accept")).await.unwrap();
    let delivery = fixture.resume(&review, "review").await.unwrap();
    assert_eq!(delivery.pending_gate.as_ref().unwrap().stage, "deliver");
    let done = fixture.resume(&delivery, "yes").await.unwrap();
    assert_eq!(done.status, OpenFactoryRunStatus::Completed);

    // A skipped gate leaves the supplied decision available for the next one.
    let review = fixture.run(&bundle, request("yes")).await.unwrap();
    let done = fixture.resume(&review, "skip").await.unwrap();
    assert_eq!(done.status, OpenFactoryRunStatus::Completed);

    // A choice valid only for a later gate must not silently approve it
    // after a human corrects the incompatible first decision.
    let review = fixture.run(&bundle, request("yes")).await.unwrap();
    let plan = fixture.resume(&review, "review").await.unwrap();
    assert_eq!(plan.pending_gate.as_ref().unwrap().gate, "approval");
    assert_eq!(plan.pending_gate.as_ref().unwrap().stage, "plan");
    let delivery = fixture.resume(&plan, "accept").await.unwrap();
    assert_eq!(delivery.pending_gate.as_ref().unwrap().stage, "deliver");
    let done = fixture.resume(&delivery, "no").await.unwrap();
    assert_eq!(done.status, OpenFactoryRunStatus::Completed);
    assert_eq!(fixture.calls().await.len(), 6);
}

#[tokio::test]
async fn a_lost_claim_cannot_publish_its_approver() {
    use cobordum_app::auth_org_service::KIND_ACTOR;
    use cobordum_domain::rbac::OrgRole;

    let f = Fixture::new().await;
    let (api_key, _) = f
        .app
        .auth_org
        .create_org_api_key(&f.ctx, f.org, "launcher", OrgRole::Admin)
        .await
        .unwrap();
    let key = f
        .app
        .auth_org
        .build_auth_context(PrincipalKind::OrgApiKey, api_key.id, false)
        .await
        .unwrap();
    let bundle = factory(GATED);
    let paused = f
        .app
        .open_factory
        .run_factory(
            &key,
            f.org,
            f.project,
            &compile_open_factory(&bundle).unwrap(),
            &bundle,
            Default::default(),
        )
        .await
        .unwrap();
    let actors = f.rows(KIND_ACTOR).await;
    let user = f.ctx.principal_id.encode();
    assert!(!actors.iter().any(|a| a.payload["external_id"] == user));
    let owner = paused.stages[0].agent_id;
    let lease = f
        .app
        .deps
        .events
        .try_acquire_runtime_lock(owner, "busy", 90)
        .await
        .unwrap()
        .unwrap();
    let err = f.resume(&paused, "reject").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::StateTransitionConflict);
    assert_eq!(f.rows(KIND_ACTOR).await, actors);
    f.app
        .deps
        .events
        .release_runtime_lock(owner, lease)
        .await
        .unwrap();
    f.resume(&paused, "reject").await.unwrap();
    f.resume(&paused, "reject").await.unwrap();
    let saved = f.rows(KIND_ACTOR).await;
    assert_eq!(saved.len(), actors.len() + 1);
    let reviewer = saved
        .iter()
        .find(|a| a.payload["external_id"] == user)
        .unwrap();
    let gate = &f.rows(KIND_INTERACTION).await[0];
    assert_eq!(gate.payload["resolved_by_actor_id"], reviewer.id);
    assert_eq!(f.calls().await.len(), 1);
}

#[tokio::test]
async fn exactly_one_concurrent_claim_can_dispatch_the_suffix() {
    let fixture = Fixture::new().await;
    let paused = fixture
        .run(&factory(GATED), Default::default())
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        fixture.resume(&paused, "approved"),
        fixture.resume(&paused, "approved")
    );
    assert!(a.is_ok() || b.is_ok(), "{a:?} {b:?}");
    let terminal = fixture.resume(&paused, "approved").await.unwrap();
    assert_eq!(terminal.status, OpenFactoryRunStatus::Completed);
    for result in [a, b] {
        match result {
            Ok(report) => assert_eq!(
                serde_json::to_value(report).unwrap(),
                serde_json::to_value(&terminal).unwrap()
            ),
            Err(error) => assert_eq!(error.code, ErrorCode::StateTransitionConflict, "{error}"),
        }
    }
    assert_eq!(fixture.checkpoint(&paused).await.payload["revision"], 3);
    assert_eq!(fixture.calls().await.len(), 2);
}

#[tokio::test]
async fn resuming_does_not_reset_budget_or_replay_a_failed_claim() {
    let fixture = Fixture::new().await;
    let paused = fixture
        .run(
            &factory(GATED),
            OpenFactoryRunRequest {
                max_transitions: Some(1),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let revised = fixture.resume(&paused, "revise").await.unwrap();
    assert_eq!(revised.transitions_taken, 1);
    let exhausted = fixture.resume(&revised, "approved").await.unwrap_err();
    assert!(
        exhausted.message.contains("transition budget exhausted"),
        "{exhausted}"
    );
    let failed = fixture.checkpoint(&paused).await;
    assert_eq!(failed.state.as_deref(), Some("failed"));
    assert_eq!(failed.payload["revision"], 5);
    assert_eq!(
        fixture.resume(&revised, "approved").await.unwrap_err().code,
        ErrorCode::StateTransitionConflict
    );
    assert_eq!(fixture.checkpoint(&paused).await, failed);
    assert_eq!(fixture.calls().await.len(), 2);
}

#[tokio::test]
async fn malformed_choice_precedes_provisioning_and_changed_parent_blocks_claim() {
    let fixture = Fixture::new().await;
    let bad_choice = fixture
        .run(
            &factory(GATED),
            OpenFactoryRunRequest {
                gate_answers: BTreeMap::from([("plan:approval".to_owned(), "typo".to_owned())]),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(bad_choice.code, ErrorCode::ValidationFailed);
    assert!(fixture.rows(KIND_FACTORY_RUN).await.is_empty());
    assert!(fixture.rows(KIND_AGENT_PROFILE).await.is_empty());
    assert!(fixture.calls().await.is_empty());

    let paused = fixture.run(&nested(), Default::default()).await.unwrap();
    let before = fixture.checkpoint(&paused).await;
    fixture
        .app
        .agent_runtime
        .enqueue_and_run_agent_turn(
            paused.stages[0].agent_id,
            vec![cobordum_domain::events::ContentBlock::Text {
                text: "Intervening turn".to_owned(),
                metadata: None,
            }],
            Some(fixture.ctx.principal_id),
            TaintLevel::Trusted,
            true,
        )
        .await
        .unwrap();
    let error = fixture.resume(&paused, "revise").await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StateTransitionConflict);
    assert_eq!(fixture.checkpoint(&paused).await, before);
    assert_eq!(
        fixture.rows(KIND_INTERACTION).await[0].state.as_deref(),
        Some("open")
    );
    assert_eq!(fixture.calls().await.len(), 3);
}

#[path = "archive.rs"]
mod archive;
#[path = "provider_target.rs"]
mod provider_target;

#[tokio::test]
async fn positional_router_response_after_resume_cannot_dispatch_a_stage() {
    let bundle = factory(
        r#"
blueprint:
  worker: foreman
  start: {to: choose}
  stages:
    choose:
      worker: foreman
      prompt: Choose
      gates:
        review: {prompt: "Reviewed?", outputs: "yes | no"}
      to:
        - {stage: publish, when: continue}
        - {stage: end, when: finish}
    publish: {worker: foreman, prompt: Publish, to: end}
"#,
    );
    let fixture = Fixture::new().await;
    let paused = fixture.run(&bundle, Default::default()).await.unwrap();
    fixture.server.reset().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ollama_chat_response("worker", "[0, null]", 11, 7))
        .mount(&fixture.server)
        .await;

    let err = fixture.resume(&paused, "yes").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::ContractViolation);
    assert!(err.message.contains("invalid blueprint router decision"));
    assert_eq!(
        fixture.checkpoint(&paused).await.state.as_deref(),
        Some("failed")
    );
    assert_eq!(
        fixture.resume(&paused, "yes").await.unwrap_err().code,
        ErrorCode::StateTransitionConflict
    );
    // The failed decision is metered once. Neither a suffix nor a retry ran.
    assert_eq!(fixture.calls().await.len(), 1);
    assert_eq!(fixture.rows(KIND_USAGE_RECORD).await.len(), 2);
}

#[path = "worker_resume.rs"]
mod worker_resume;

#[tokio::test]
async fn invalid_predicates_never_open_a_run_or_provision_workers() {
    let f = Fixture::new().await;
    for condition in [
        "approval == 'accept' && approval == 'accept'",
        "approval != 'reject' && approval != 'reject'",
        "approval == 'accept' || approval == 'reject'",
        "approval != 'reject' trailing",
        "approval == 'accept",
        "approval != reject now",
        "approval === 'accept'",
        "approvl != 'reject'",
        "approval != 'rejcet'",
    ] {
        for (gate, edge) in [
            (condition, "approval == 'accept'"),
            ("approval == 'accept'", condition),
        ] {
            let bundle = factory(&format!(
                r#"
blueprint:
  worker: foreman
  start: {{to: plan}}
  stages:
    plan:
      worker: foreman
      prompt: Plan
      gates:
        approval: {{prompt: "Accept plan?", outputs: "accept | reject"}}
        publication:
          prompt: "Publish plan?"
          outputs: "yes | no"
          when: "{gate}"
      to:
        - {{stage: deliver, when: "{edge}"}}
        - {{stage: end, when: "approval == 'reject'"}}
    deliver: {{worker: foreman, prompt: Deliver, to: end}}
"#
            ));
            let err = f
                .run(&bundle, Default::default())
                .await
                .expect_err(condition);
            assert_eq!(err.code, ErrorCode::ValidationFailed, "{condition}: {err}");
            assert!(err.message.contains("gate predicate"), "{condition}: {err}");
        }
    }
    assert!(f.rows(KIND_FACTORY_RUN).await.is_empty());
    assert!(f.rows(KIND_AGENT_PROFILE).await.is_empty());
    assert!(f.calls().await.is_empty());
}

/// Reproduce an earlier persisted layout using the normal fixture store.
async fn edit_gate_fixture(
    f: &Fixture,
    paused: &OpenFactoryRunReport,
    edit: impl FnOnce(&mut serde_json::Value, &mut serde_json::Value),
) {
    use cobordum_domain::secret::SecretEnvelopeAad;
    use serde_json::{Value, json};
    const KEY: &str = "open_factory_continuation";
    let mut previous = f.checkpoint(paused).await;
    let pending = paused.pending_gate.as_ref().unwrap();
    let aad = SecretEnvelopeAad {
        schema_version: 1,
        org_id: f.org.encode(),
        secret_id: format!("{KEY}/{}/{}", f.project.encode(), paused.run_id.encode()),
        version_id: pending.interaction_id.encode(),
        version_number: 1,
        kind: SecretKind::Generic,
        payload_keys: vec![KEY.to_owned()],
    };
    let crypto = &f.app.deps.secret_crypto;
    let mut snapshot = crypto
        .decrypt_payload(
            &aad,
            &serde_json::from_value(previous.payload["continuation"].clone()).unwrap(),
        )
        .unwrap();
    let mut data: Value = serde_json::from_str(&snapshot[KEY]).unwrap();
    edit(&mut data, &mut previous.payload["report"]);
    snapshot.insert(KEY.into(), data.to_string());
    previous.payload["continuation"] = json!(crypto.encrypt_payload(&aad, &snapshot).unwrap());
    f.app.deps.resources.upsert(previous).await.unwrap();
}

#[tokio::test]
async fn a_legacy_checkpoint_with_an_invalid_branch_is_rejected_before_claim() {
    use cobordum_domain::open_factory::CompiledOpenFactory;
    use serde_json::json;
    let f = Fixture::new().await;
    let paused = f.run(&factory(GATED), Default::default()).await.unwrap();
    let pending = paused.pending_gate.as_ref().unwrap();
    // Model an older compiler that accepted a compound condition. Load and
    // save the fixture via the normal envelope port, including the correct
    // effective hash, so only predicate validation can reject this snapshot.
    edit_gate_fixture(&f, &paused, |data, report| {
        let mut compiled: CompiledOpenFactory =
            serde_json::from_value(data["compiled"].clone()).unwrap();
        let stage = compiled
            .blueprint
            .as_mut()
            .unwrap()
            .root
            .stages
            .get_mut(&pending.stage)
            .unwrap();
        stage.to[0].when = Some(format!("{0} != 'reject' && {0} != 'reject'", pending.gate));
        compiled.refresh_effective_hash().unwrap();
        report["effective_hash"] = json!(compiled.effective_hash);
        data["compiled"] = json!(compiled);
    })
    .await;
    let before = f.checkpoint(&paused).await;
    let err = f.resume(&paused, "reject").await.unwrap_err();
    assert!(err.message.contains("invalid or incompatible"), "{err}");
    assert_eq!(f.checkpoint(&paused).await, before);
    assert_eq!(
        f.rows(KIND_INTERACTION).await[0].state.as_deref(),
        Some("open")
    );
    assert_eq!(f.calls().await.len(), 1);
}

#[tokio::test]
async fn gate_options_describe_the_answers_accepted_by_the_saved_run() {
    use cobordum_app::agent_runtime_service::KIND_INTERACTION;
    let f = Fixture::new().await;
    for (outputs, answer, accepts_text) in [
        ("yes | no", "YES", false),
        ("instructions", "make it green", true),
    ] {
        let bundle = factory(&format!(
            r#"
blueprint:
  worker: foreman
  start: {{to: plan}}
  stages:
    plan:
      worker: foreman
      prompt: Plan
      gates:
        decision:
          prompt: Proceed?
          outputs: {outputs}
      to: end
"#
        ));
        let paused = f.run(&bundle, Default::default()).await.unwrap();
        let gate = paused.pending_gate.as_ref().unwrap();
        let interaction = f
            .rows(KIND_INTERACTION)
            .await
            .into_iter()
            .find(|r| r.id == gate.interaction_id.encode())
            .unwrap();
        let choices = interaction.payload["request"]["questions"][0]["options"]
            .as_array()
            .unwrap();
        assert_eq!(choices.len(), 2);
        assert_eq!(
            choices.iter().any(|o| o["allows_text"] == true),
            accepts_text
        );
        if !accepts_text {
            let refused = f.resume(&paused, "other").await.unwrap_err();
            assert_eq!(refused.code, ErrorCode::ValidationFailed);
        }
        assert_eq!(
            f.resume(&paused, answer).await.unwrap().status,
            OpenFactoryRunStatus::Completed
        );
    }
}

/// For each non-looping path of the nested fixture, compare every subset
/// of decisions supplied at launch with one uninterrupted reference run.
/// Compare the actual provider requests as well as the published report.
#[tokio::test]
async fn all_pause_combinations_preserve_requests_transitions_and_grades() {
    let bundle = nested();
    let f = Fixture::new().await;
    let mut previous_calls = 0;
    let mut cases = 0;
    for (approval, safety) in [
        ("reject", None),
        ("approved", Some("no")),
        ("approved", Some("yes")),
    ] {
        for release in ["stop", "go"] {
            let mut gates = vec![("plan:approval", approval)];
            if let Some(answer) = safety {
                gates.push(("plan:safety", answer));
            }
            gates.push(("build:release", release));
            let mut reference = None;
            for paused in 0..(1 << gates.len()) {
                let mut request = OpenFactoryRunRequest {
                    initial_taint: Some(TaintLevel::Untrusted),
                    message: Some("Input supplied once".to_owned()),
                    run_scorers: true,
                    ..Default::default()
                };
                for (i, &(key, answer)) in gates.iter().enumerate() {
                    if paused & (1 << i) == 0 {
                        request.gate_answers.insert(key.into(), answer.into());
                    }
                }
                let mut report = f.run(&bundle, request).await.unwrap();
                let id = report.run_id;
                for (i, &(key, answer)) in gates.iter().enumerate() {
                    if paused & (1 << i) != 0 {
                        let gate = report.pending_gate.as_ref().unwrap();
                        assert_eq!(format!("{}:{}", gate.stage, gate.gate), key);
                        report = f.resume(&report, answer).await.unwrap();
                        assert_eq!(report.run_id, id);
                    }
                }
                assert_eq!(report.status, OpenFactoryRunStatus::Completed);
                let mut calls = f.calls().await;
                let requests = calls.split_off(previous_calls);
                previous_calls += requests.len();
                assert_eq!(requests.len(), report.stages.len() + 1);
                // Only identities and wall time differ between independent runs.
                let mut outcome = serde_json::to_value(report).unwrap();
                outcome.as_object_mut().unwrap().remove("run_id");
                outcome.as_object_mut().unwrap().remove("total_latency_ms");
                for stage in outcome["stages"].as_array_mut().unwrap() {
                    for key in ["agent_id", "parent_agent_id", "latency_ms"] {
                        stage.as_object_mut().unwrap().remove(key);
                    }
                }
                let observed = (requests, outcome);
                if let Some(expected) = &reference {
                    assert_eq!(&observed, expected, "path {gates:?} pause mask {paused}");
                } else {
                    reference = Some(observed);
                }
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 40);
    assert_eq!(f.rows(KIND_USAGE_RECORD).await.len(), previous_calls);
}

#[path = "generated_names.rs"]
mod generated_names;
