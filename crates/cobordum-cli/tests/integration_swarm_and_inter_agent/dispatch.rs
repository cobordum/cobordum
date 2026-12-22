//! Budget admission at successful dispatch boundaries.
use super::*;
use cobordum_domain::events::AgentEventKind;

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
