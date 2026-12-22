use super::*;
use cobordum_domain::cron::CronTriggerTarget;
use std::sync::atomic::AtomicBool;

struct Aged(AtomicBool);
impl cobordum_ports::clock::ClockPort for Aged {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        let age = if self.0.load(Ordering::SeqCst) { 10 } else { 0 };
        chrono::Utc::now() - chrono::Duration::minutes(age)
    }
}

#[tokio::test]
async fn idle_archive_distinguishes_accepted_work_from_empty_subtrees() {
    let clock = Arc::new(Aged(AtomicBool::new(true)));
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        |_| async { panic!("maintenance does not run queued work") },
        |deps| {
            deps.config.queue_only_async = true;
            deps.clock = clock.clone();
        },
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (parent, _) = launch(
        &app,
        &ctx,
        org,
        project,
        "subagents:\n  task: {type: self, archive_after_idle_minutes: 1}",
        None,
    )
    .await;
    let new_child = |owner, key| {
        app.agent_runtime.launch_child_agent(
            &ctx,
            org,
            project,
            owner,
            parent.current_config_id,
            None,
            "child".to_owned(),
            key,
            None,
            TaintLevel::Trusted,
        )
    };
    let mut ids = Vec::new();
    for _ in 0..7 {
        ids.push(new_child(parent.id, Some("task".into())).await.unwrap().id);
    }
    let grandchild = new_child(ids[2], None).await.unwrap();
    clock.0.store(false, Ordering::SeqCst);
    for (i, agent) in [ids[0], ids[1], grandchild.id].into_iter().enumerate() {
        let when = (i == 1).then(|| app.deps.clock.now() + chrono::Duration::minutes(30));
        app.agent_runtime
            .send_input_with_options(
                &ctx,
                org,
                project,
                agent,
                new_msg("pending"),
                AgentInputDeliveryMode::Queued,
                None,
                false,
                when,
                false,
            )
            .await
            .unwrap();
    }
    app.platform
        .create_cron_trigger(
            &ctx,
            org,
            project,
            "wake",
            "0 6 * * *",
            "UTC",
            "wake",
            CronTriggerTarget::Agent {
                agent_id: ids[4],
                delivery_mode: "queued".into(),
            },
        )
        .await
        .unwrap();
    let lease = app
        .deps
        .events
        .try_acquire_runtime_lock(ids[5], "active", 90)
        .await
        .unwrap()
        .unwrap();
    let _recent = new_child(ids[6], None).await.unwrap();
    let result = app.platform.run_maintenance_cycle().await.unwrap();
    assert_eq!(result["archived_idle_agents"], 1);
    assert_eq!(inputs(&app, "received").await.len(), 2);
    assert_eq!(inputs(&app, "scheduled").await.len(), 1);
    for (i, id) in ids.iter().enumerate() {
        let row = app
            .agent_runtime
            .get_agent(&ctx, org, project, *id)
            .await
            .unwrap();
        assert_eq!(row.state == AgentState::Archived, i == 3);
    }
    // A later explicit archive is still allowed to cancel this reminder.
    app.agent_runtime
        .archive_agent(&ctx, org, project, ids[1])
        .await
        .unwrap();
    assert!(inputs(&app, "scheduled").await.is_empty());
    app.deps
        .events
        .release_runtime_lock(ids[5], lease)
        .await
        .unwrap();
    let again = app.platform.run_maintenance_cycle().await.unwrap();
    assert_eq!(again["archived_idle_agents"], 1);
    let expired = app
        .agent_runtime
        .get_agent(&ctx, org, project, ids[5])
        .await
        .unwrap();
    assert_eq!(expired.state, AgentState::Archived);
}
