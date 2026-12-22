//! Exercise orchestrator admission with separate API and queue worker roles.
use super::*;
use cobordum_app::auth_org_service::KIND_ACTOR;
use cobordum_app::open_factory_service::{KIND_FACTORY_RUN, OpenFactoryRunReport};
use cobordum_domain::open_factory::{OpenFactoryBundle, compile_open_factory};
use cobordum_domain::public_id::IdKind;

async fn pause(
    app: &Application,
    ctx: &AuthContext,
    org: PublicId,
    project: PublicId,
) -> OpenFactoryRunReport {
    let source = OpenFactoryBundle::new()
        .with_file(
            "factory.yaml",
            r#"
schemaVersion: "0.2.0"
name: approvals
repositories: [{owner: acme, name: demo}]
workerDefaults: {model: mock-model}
blueprint:
  worker: foreman
  start: {to: plan}
  stages:
    plan:
      worker: foreman
      prompt: Plan
      gates:
        release: {prompt: "Proceed?", outputs: "yes | no"}
      to:
        - {stage: publish, when: continue}
        - {stage: end, when: finish}
    publish: {worker: foreman, prompt: Publish, to: end}
"#,
        )
        .with_file(
            "workers/foreman/worker.md",
            "---\nworkerRole: foreman\n---\nLead.",
        );
    let compiled = compile_open_factory(&source).unwrap();
    app.open_factory
        .run_factory(ctx, org, project, &compiled, &source, Default::default())
        .await
        .unwrap()
}

#[tokio::test]
async fn factory_checkpoint_gate_requires_factory_resume_and_is_closed_on_archive() {
    let app = scripted_app(|_| text_resp("Plan ready")).await;
    let (ctx, _, oid, pid) = setup_user_org_project(&app).await;
    let paused = pause(&app, &ctx, oid, pid).await;
    let agent = paused.stages[0].agent_id;
    let gate = paused.pending_gate.unwrap().interaction_id;
    let error = app
        .agent_runtime
        .resolve_interaction(&ctx, oid, pid, agent, gate, approve())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::StateTransitionConflict);
    assert!(error.message.contains("resume"));
    app.agent_runtime
        .archive_agent_internal(agent)
        .await
        .unwrap();
    let row = app
        .deps
        .resources
        .get(KIND_INTERACTION, &gate.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.state.as_deref(), Some("canceled"));
    let run = app
        .deps
        .resources
        .get(KIND_FACTORY_RUN, &paused.run_id.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.state.as_deref(), Some("failed"));
}

#[tokio::test]
async fn a_lease_or_queued_input_preserves_the_open_gate_and_cannot_leak_the_suffix() {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let app = scripted_app(move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        text_resp("Plan ready")
    })
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let paused = pause(&app, &ctx, org, project).await;
    let agent = paused.stages[0].agent_id;
    let gate = paused.pending_gate.as_ref().unwrap().interaction_id;
    let resume = || {
        app.open_factory
            .resume_factory(&ctx, org, project, paused.run_id, gate, "yes")
    };
    let worker = Application::new(app.deps.clone());
    let lease = worker
        .deps
        .events
        .try_acquire_runtime_lock(agent, "busy", 60)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        resume().await.unwrap_err().code,
        ErrorCode::StateTransitionConflict
    );
    worker
        .deps
        .events
        .release_runtime_lock(agent, lease)
        .await
        .unwrap();
    assert!(
        worker
            .agent_runtime
            .next_runnable_input(agent)
            .await
            .unwrap()
            .is_none()
    );

    let (other, _) = worker
        .agent_runtime
        .send_input(
            &ctx,
            org,
            project,
            agent,
            new_msg("Another task"),
            AgentInputDeliveryMode::Queued,
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        resume().await.unwrap_err().code,
        ErrorCode::StateTransitionConflict
    );
    let unchanged = app
        .open_factory
        .get_factory_run(&ctx, org, project, paused.run_id)
        .await
        .unwrap();
    assert_eq!(unchanged.pending_gate, paused.pending_gate);
    assert_eq!(
        inputs(&app, "received")
            .await
            .iter()
            .map(|i| i.id)
            .collect::<Vec<_>>(),
        [other.id]
    );
    run_next(&worker, agent).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(inputs(&app, "received").await.is_empty());
    assert_eq!(
        resume().await.unwrap_err().code,
        ErrorCode::StateTransitionConflict
    );
}

#[derive(Clone, Copy)]
enum Competition {
    ActiveLease,
    PendingInput,
    CompletedTurn,
}

#[tokio::test]
async fn a_conversation_change_after_claim_blocks_the_next_inline_stage() {
    reject_after_claim(Competition::CompletedTurn).await;
}

#[tokio::test]
async fn losing_the_lease_after_claim_leaves_no_prompt_for_another_worker() {
    reject_after_claim(Competition::ActiveLease).await;
}

#[tokio::test]
async fn an_input_arriving_after_claim_keeps_its_place_without_a_factory_followup() {
    reject_after_claim(Competition::PendingInput).await;
}

async fn reject_after_claim(change: Competition) {
    let entered = Arc::new(tokio::sync::Notify::new());
    let done = Arc::new(tokio::sync::Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        {
            let entered = entered.clone();
            let done = done.clone();
            let calls = calls.clone();
            move |request| {
                let entered = entered.clone();
                let done = done.clone();
                calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    if request.system_instruction.contains("blueprint router") {
                        entered.notify_one();
                        done.notified().await;
                        Ok(text_resp(r#"{"edge_index":0}"#))
                    } else {
                        Ok(text_resp("Plan ready"))
                    }
                }
            }
        },
        |deps| deps.config.queue_only_async = true,
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let paused = pause(&app, &ctx, org, project).await;
    let agent = paused.stages[0].agent_id;
    let gate = paused.pending_gate.unwrap().interaction_id;
    let worker = Application::new(app.deps.clone());
    let resume = app
        .open_factory
        .resume_factory(&ctx, org, project, paused.run_id, gate, "yes");
    let intervening = async {
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        if matches!(change, Competition::ActiveLease) {
            let lease = worker
                .deps
                .events
                .try_acquire_runtime_lock(agent, "another-worker", 60)
                .await
                .unwrap()
                .unwrap();
            done.notify_one();
            return Some(lease);
        }
        let execute = matches!(change, Competition::CompletedTurn);
        let (_, reply) = worker
            .agent_runtime
            .send_input(
                &ctx,
                org,
                project,
                agent,
                new_msg("Another task"),
                AgentInputDeliveryMode::Queued,
                None,
                execute,
            )
            .await
            .unwrap();
        assert_eq!(reply.is_some(), execute);
        done.notify_one();
        None
    };
    let (result, lease) = tokio::join!(resume, intervening);
    let error = result.unwrap_err();
    if let Some(lease) = lease {
        assert_eq!(error.code, ErrorCode::Conflict);
        worker
            .deps
            .events
            .release_runtime_lock(agent, lease)
            .await
            .unwrap();
    } else {
        assert_eq!(error.code, ErrorCode::StateTransitionConflict);
    }
    let run = app
        .deps
        .resources
        .get(KIND_FACTORY_RUN, &paused.run_id.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.state.as_deref(), Some("failed"));
    if matches!(change, Competition::PendingInput) {
        let pending = inputs(&app, "received").await;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].content_blocks, new_msg("Another task"));
        run_next(&worker, agent).await;
    }
    let other = usize::from(!matches!(change, Competition::ActiveLease));
    assert_eq!(calls.load(Ordering::SeqCst), 2 + other); // plan, router and any unrelated input
    assert!(inputs(&app, "received").await.is_empty());
    assert_eq!(inputs(&app, "resolved").await.len(), 1 + other);
}

#[tokio::test]
async fn orchestrator_admission_preserves_actor_and_never_queues_a_rejected_prompt() {
    let app = scripted_app(|_| text_resp("OK")).await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (agent, _) = launch(&app, &ctx, org, project, "", None).await;
    let rt = &app.agent_runtime;
    let submit = || {
        rt.enqueue_and_run_agent_turn(
            agent.id,
            new_msg("Orchestrated"),
            Some(ctx.principal_id),
            TaintLevel::Trusted,
            true,
        )
    };
    let lease = app
        .deps
        .events
        .try_acquire_runtime_lock(agent.id, "busy", 60)
        .await
        .unwrap()
        .unwrap();
    assert!(submit().await.is_err());
    app.deps
        .events
        .release_runtime_lock(agent.id, lease)
        .await
        .unwrap();
    assert!(inputs(&app, "received").await.is_empty());
    let (other, _) = rt
        .enqueue_and_run_agent_turn(agent.id, new_msg("Other"), None, TaintLevel::Trusted, false)
        .await
        .unwrap();
    assert_eq!(
        submit().await.unwrap_err().code,
        ErrorCode::StateTransitionConflict
    );
    let rows = inputs(&app, "received").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, other.id);
    assert!(
        app.deps
            .resources
            .list(
                KIND_ACTOR,
                Some(&org.encode()),
                Some(&project.encode()),
                None,
                false
            )
            .await
            .unwrap()
            .is_empty()
    );
    run_next(&app, agent.id).await;
    let (record, result) = submit().await.unwrap();
    assert_eq!(record.state, AgentInputState::Resolved);
    assert_eq!(record.backlog_order, 2);
    assert!(result.is_some());
    let actor = record.actor_id.unwrap();
    assert_eq!(actor.kind(), IdKind::Actor);
    let (fresh, result) = launch(&app, &ctx, org, project, "", Some("Synchronous launch")).await;
    assert_eq!(fresh.turn_counter, 1);
    assert!(result.is_some());
    let rows = inputs(&app, "resolved").await;
    assert_eq!(rows.len(), 3);
    assert_eq!(
        rows.iter()
            .find(|r| r.agent_id == fresh.id)
            .unwrap()
            .actor_id,
        Some(actor)
    );
    assert!(inputs(&app, "received").await.is_empty());
}
