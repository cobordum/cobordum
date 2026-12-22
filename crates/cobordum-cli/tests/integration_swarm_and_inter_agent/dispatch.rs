//! Budget admission at successful dispatch boundaries.
use super::*;
use cobordum_domain::events::AgentEventKind;
use cobordum_ports::storage::StoredResource;

#[tokio::test]
async fn dispatch_rechecks_grant_and_spend_after_compaction() {
    for expected in [ErrorCode::BudgetReached, ErrorCode::Forbidden] {
        // Pause after compaction and before the first provider call for that input.
        let barrier = Arc::new(EventBarrier::new(|e| {
            e.event_kind == AgentEventKind::ContextCheckpoint
        }));
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let app = build_app_with_async_mock_configured(
            SandboxIsolationMode::Direct,
            move |_| {
                observed.fetch_add(1, Ordering::SeqCst);
                async { Ok(text_resp("charged")) }
            },
            |deps| deps.event_bus = barrier.clone(),
        )
        .await;
        let (ctx, _, org, project) = setup_user_org_project(&app).await;
        let (root, grant) = configured_agent(&app, &ctx, org, project).await;
        let child = new_child(&app, &ctx, &root).await;
        app.platform
            .update_model_grant(
                &ctx,
                org,
                project,
                &grant,
                &json!({"context_window_tokens":1024,"max_output_tokens":256}),
            )
            .await
            .unwrap();
        app.platform
            .create_budget(
                &ctx,
                org,
                BudgetScope::Org,
                None,
                None,
                None,
                BudgetInterval::Lifetime,
                "0.000050",
                false,
            )
            .await
            .unwrap();
        let prompt = "x".repeat(2150);
        request(&app, &ctx, &root, &prompt).await.unwrap();
        let concurrent = async {
            tokio::time::timeout(Duration::from_secs(3), barrier.arrived.notified())
                .await
                .unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            if expected == ErrorCode::BudgetReached {
                request(&app, &ctx, &child, "spend remaining budget")
                    .await
                    .unwrap();
            } else {
                app.platform
                    .update_model_grant(&ctx, org, project, &grant, &json!({"enabled":false}))
                    .await
                    .unwrap();
            }
            barrier.proceed.notify_one();
        };
        let (result, _) = tokio::join!(request(&app, &ctx, &root, &prompt), concurrent);
        assert_eq!(result.unwrap_err().code, expected);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            if expected == ErrorCode::BudgetReached {
                2
            } else {
                1
            }
        );
    }
}

#[tokio::test]
async fn retry_usage_uses_successful_attempt_window() {
    struct Boundary(Arc<AtomicUsize>);
    impl cobordum_ports::clock::ClockPort for Boundary {
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            // Start the first attempt just before the UTC month boundary.
            let midnight = chrono::DateTime::parse_from_rfc3339("2027-01-01T00:00:00Z")
                .unwrap()
                .to_utc();
            if self.0.load(Ordering::SeqCst) == 0 {
                midnight - chrono::Duration::milliseconds(100)
            } else {
                midnight
            }
        }
    }
    let attempts = Arc::new(AtomicUsize::new(0));
    let calls = attempts.clone();
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        move |_| {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 0 {
                    Err(DomainError::rate_limited("retry", 0))
                } else {
                    Ok(text_resp("charged"))
                }
            }
        },
        |deps| deps.clock = Arc::new(Boundary(attempts.clone())),
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (root, _) = configured_agent(&app, &ctx, org, project).await;
    app.platform
        .create_budget(
            &ctx,
            org,
            BudgetScope::Org,
            None,
            None,
            None,
            BudgetInterval::Day,
            "0.000025",
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        request(&app, &ctx, &root, "first").await.unwrap(),
        "charged"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    let spent = app
        .platform
        .budgets_with_usage(&ctx, org, None)
        .await
        .unwrap();
    let second = request(&app, &ctx, &root, "stop").await;
    assert_eq!(spent[0].1.to_string(), "0.000025");
    assert_eq!(second.unwrap_err().code, ErrorCode::BudgetReached);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn an_unusable_answer_is_charged_and_counts_toward_the_budget() {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
            async {
                let mut error = DomainError::new(ErrorCode::UpstreamUnavailable, "invalid answer");
                error.billed_usage = Some(Box::new(text_resp("charged").usage));
                Err(error)
            }
        },
        |_| {},
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (root, _) = configured_agent(&app, &ctx, org, project).await;
    app.platform
        .create_budget(
            &ctx,
            org,
            BudgetScope::Org,
            None,
            None,
            None,
            BudgetInterval::Lifetime,
            "0.000025",
            false,
        )
        .await
        .unwrap();
    let first = request(&app, &ctx, &root, "first").await.unwrap_err();
    assert_eq!(first.message, "invalid answer");
    let spent = app
        .platform
        .budgets_with_usage(&ctx, org, None)
        .await
        .unwrap();
    assert_eq!(spent[0].1.normalize().to_string(), "0.000025");
    assert_eq!(
        request(&app, &ctx, &root, "stop").await.unwrap_err().code,
        ErrorCode::BudgetReached
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn overlapping_calls_finish_then_deny_the_next_admission() {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let pair = Arc::new(tokio::sync::Barrier::new(2));
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        move |_| {
            let pair = pair.clone();
            let ordinal = observed.fetch_add(1, Ordering::SeqCst);
            async move {
                assert!(ordinal < 2);
                tokio::time::timeout(Duration::from_secs(5), pair.wait())
                    .await
                    .unwrap();
                Ok(text_resp("charged"))
            }
        },
        |_| {},
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (root, _) = configured_agent(&app, &ctx, org, project).await;
    let child = new_child(&app, &ctx, &root).await;
    app.platform
        .create_budget(
            &ctx,
            org,
            BudgetScope::Org,
            None,
            None,
            None,
            BudgetInterval::Lifetime,
            "0.000025",
            false,
        )
        .await
        .unwrap();
    let (first, second) = tokio::join!(
        request(&app, &ctx, &root, "first"),
        request(&app, &ctx, &child, "second")
    );
    assert_eq!(first.unwrap(), "charged");
    assert_eq!(second.unwrap(), "charged");
    let spent = app
        .platform
        .budgets_with_usage(&ctx, org, None)
        .await
        .unwrap();
    assert_eq!(spent[0].1.normalize().to_string(), "0.00005");
    assert_eq!(
        request(&app, &ctx, &root, "stop").await.unwrap_err().code,
        ErrorCode::BudgetReached
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

fn usage_row(
    org: PublicId,
    project: PublicId,
    agent: PublicId,
    at: &str,
    usd: &str,
) -> StoredResource {
    let created_at = at.parse().unwrap();
    StoredResource {
        id: format!("usage-{at}"),
        org_id: Some(org.encode()),
        project_id: Some(project.encode()),
        parent_id: Some(agent.encode()),
        kind: KIND_USAGE_RECORD.into(),
        name: None,
        state: Some("committed".into()),
        payload: json!({"root_agent_id":agent,"root_agent_profile_id":null,"effective_usd":usd}),
        created_at,
        updated_at: created_at,
        deleted_at: None,
    }
}

#[tokio::test]
async fn bounded_ledger_reads_match_the_full_history_at_every_window_boundary() {
    struct Noon;
    impl cobordum_ports::clock::ClockPort for Noon {
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            // A Wednesday, so day, week and month start at different times.
            "2027-03-17T12:00:00Z".parse().unwrap()
        }
    }
    let mut observed = None;
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        |_| async { Ok(text_resp("charged")) },
        |deps| {
            deps.clock = Arc::new(Noon);
            observed = Some(ObservedResources::install(deps));
        },
    )
    .await;
    let observed = observed.unwrap();
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (root, _) = configured_agent(&app, &ctx, org, project).await;
    // Distinct decimal digits identify every row in a sum. The last two rows
    // are at and after the present, which the ledger has always excluded.
    let day = ["0.1", "0.2", "0.4", "0.00000000000000000001"];
    for (at, usd) in [
        ("2020-01-01T00:00:00.000000000Z", "100"),
        ("2027-02-28T23:59:59.999999999Z", "10"),
        ("2027-03-01T00:00:00.000000000Z", "1"),
        ("2027-03-14T23:59:59.999999999Z", "2"),
        ("2027-03-15T00:00:00.000000000Z", "0.01"),
        ("2027-03-16T23:59:59.999999999Z", "0.02"),
        ("2027-03-17T00:00:00.000000000Z", day[0]),
        ("2027-03-17T00:00:00.000000001Z", day[1]),
        ("2027-03-17T11:59:59.999999999Z", day[2]),
        ("2027-03-17T12:00:00.000000000Z", day[3]),
        ("2027-03-17T12:00:00.000000001Z", "1000"),
    ] {
        let row = usage_row(org, project, root.id, at, usd);
        app.deps.resources.upsert(row).await.unwrap();
    }
    let mut ids = Vec::new();
    for (scope, interval) in [
        (BudgetScope::Project, BudgetInterval::Day),
        (BudgetScope::Project, BudgetInterval::Week),
        (BudgetScope::Project, BudgetInterval::Month),
        (BudgetScope::Project, BudgetInterval::Lifetime),
    ] {
        let budget = app
            .platform
            .create_budget(
                &ctx,
                org,
                scope,
                Some(project),
                None,
                None,
                interval,
                "0.72",
                false,
            )
            .await
            .unwrap();
        ids.push((budget.id, interval));
    }
    let tail = "0.70000000000000000001";
    let expected = |interval| match interval {
        BudgetInterval::Day => tail.to_owned(),
        BudgetInterval::Week => tail.replacen("0.70", "0.73", 1),
        BudgetInterval::Month => tail.replacen("0.70", "3.73", 1),
        BudgetInterval::Lifetime => tail.replacen("0.70", "113.73", 1),
    };
    // Together the lifetime budget requires the full history. Alone each
    // budget reads its own window and must report the same total.
    for (budget, spent) in app
        .platform
        .budgets_with_usage(&ctx, org, None)
        .await
        .unwrap()
    {
        assert_eq!(spent.to_string(), expected(budget.interval));
    }
    assert_eq!(observed.usage.lock().unwrap().pop().unwrap(), (None, 11));
    for ((id, interval), rows) in ids.iter().zip([5, 7, 9, 11]) {
        let alone = app
            .platform
            .budgets_with_usage(&ctx, org, Some(*id))
            .await
            .unwrap();
        assert_eq!(alone[0].1.to_string(), expected(*interval));
        assert_eq!(observed.usage.lock().unwrap().pop().unwrap().1, rows);
    }

    // Admission takes the same decisions. Only the daily limit is not reached.
    for (id, interval) in ids.iter().rev() {
        if *interval != BudgetInterval::Day {
            let error = request(&app, &ctx, &root, "over").await.unwrap_err();
            assert_eq!(error.code, ErrorCode::BudgetReached);
            app.platform.delete_budget(&ctx, org, *id).await.unwrap();
        }
    }
    observed.usage.lock().unwrap().clear();
    request(&app, &ctx, &root, "within the day").await.unwrap();
    for (since, rows) in observed.usage.lock().unwrap().iter() {
        assert_eq!(since.unwrap().to_rfc3339(), "2027-03-17T00:00:00+00:00");
        assert_eq!(*rows, 5);
    }
    assert_eq!(observed.usage_lists.load(Ordering::SeqCst), 0);
    app.platform
        .update_budget(&ctx, org, ids[0].0, Some("0.7"), None)
        .await
        .unwrap();
    assert_eq!(
        request(&app, &ctx, &root, "today is spent")
            .await
            .unwrap_err()
            .code,
        ErrorCode::BudgetReached
    );
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum BudgetEdit {
    None,
    Raise,
    Delete,
    StillTooLow,
}

#[tokio::test]
async fn budget_edits_during_admission_decide_against_the_committed_limit() {
    for edit in [
        BudgetEdit::None,
        BudgetEdit::Raise,
        BudgetEdit::Delete,
        BudgetEdit::StillTooLow,
    ] {
        let mut observed = None;
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let app = build_app_with_async_mock_configured(
            SandboxIsolationMode::Direct,
            move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                async { Ok(text_resp("charged")) }
            },
            |deps| observed = Some(ObservedResources::install(deps)),
        )
        .await;
        let observed = observed.unwrap();
        let (ctx, _, org, project) = setup_user_org_project(&app).await;
        let (root, _) = configured_agent(&app, &ctx, org, project).await;
        let budget = app
            .platform
            .create_budget(
                &ctx,
                org,
                BudgetScope::Org,
                None,
                None,
                None,
                BudgetInterval::Lifetime,
                "0.000025",
                false,
            )
            .await
            .unwrap();
        request(&app, &ctx, &root, "exhaust").await.unwrap();
        observed.usage.lock().unwrap().clear();
        observed.pauses.store(1, Ordering::SeqCst);
        // The first ledger read has completed, but not the decision.
        let concurrent = async {
            tokio::time::timeout(Duration::from_secs(5), observed.arrived.notified())
                .await
                .unwrap();
            let amount = match edit {
                BudgetEdit::None => None,
                BudgetEdit::Raise => Some("1"),
                BudgetEdit::StillTooLow => Some("0.000024"),
                BudgetEdit::Delete => {
                    app.platform
                        .delete_budget(&ctx, org, budget.id)
                        .await
                        .unwrap();
                    None
                }
            };
            if let Some(amount) = amount {
                app.platform
                    .update_budget(&ctx, org, budget.id, Some(amount), None)
                    .await
                    .unwrap();
            }
            observed.proceed.notify_one();
        };
        let (result, ()) = tokio::join!(request(&app, &ctx, &root, "next"), concurrent);
        let reads = observed.usage.lock().unwrap().len();
        if matches!(edit, BudgetEdit::Raise | BudgetEdit::Delete) {
            assert_eq!(result.unwrap(), "charged", "{edit:?}");
            assert_eq!(calls.load(Ordering::SeqCst), 2);
        } else {
            assert_eq!(
                result.unwrap_err().code,
                ErrorCode::BudgetReached,
                "{edit:?}"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(reads, if edit == BudgetEdit::None { 1 } else { 2 });
        }
    }
}
