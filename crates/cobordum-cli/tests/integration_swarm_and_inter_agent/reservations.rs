//! Budgets that hold the estimated cost of the calls in progress.
use super::*;
use cobordum_ports::storage::StoredResource;
use futures::stream::{FuturesUnordered, StreamExt};
use rust_decimal::Decimal;
use tokio::sync::Semaphore;

const RESERVED: &str = "reserved";

/// A provider that answers only after `answers` hands out a permit.
struct Provider {
    started: Arc<AtomicUsize>,
    answers: Arc<Semaphore>,
}

impl Provider {
    fn new() -> Self {
        Self {
            started: Arc::new(AtomicUsize::new(0)),
            answers: Arc::new(Semaphore::new(0)),
        }
    }

    async fn app(&self, store: UnifiedSqlStore) -> Application {
        let (started, answers) = (self.started.clone(), self.answers.clone());
        let store = Arc::new(store);
        build_app_with_async_mock_configured(
            SandboxIsolationMode::Direct,
            move |_| {
                started.fetch_add(1, Ordering::SeqCst);
                let answers = answers.clone();
                async move {
                    answers.acquire().await.unwrap().forget();
                    Ok(text_resp("charged"))
                }
            },
            |deps| {
                deps.resources = store.clone();
                deps.events = store.clone();
                deps.blobs = store.clone();
                deps.memory_files = store.clone();
                deps.audit_log = store.clone();
                deps.health = store;
            },
        )
        .await
    }
}

struct Setup {
    ctx: AuthContext,
    org: PublicId,
    project: PublicId,
    root: AgentRecord,
}

async fn set_up(app: &Application, limits: Option<Value>) -> Setup {
    let email = format!("{}@example.com", uuid::Uuid::new_v4());
    let account = app
        .auth_org
        .create_user_with_password(&email, "Str0ng!Passw0rd#2026", "Owner")
        .await
        .unwrap();
    let context = || {
        app.auth_org
            .build_auth_context(PrincipalKind::User, account.user.id, true)
    };
    let ctx = context().await.unwrap();
    let (org, project) = app.auth_org.create_org(&ctx, "Reservations").await.unwrap();
    let ctx = context().await.unwrap();
    let (root, grant) = configured_agent(app, &ctx, org.id, project.id).await;
    if let Some(limits) = limits {
        app.platform
            .update_model_grant(&ctx, org.id, project.id, &grant, &limits)
            .await
            .unwrap();
    }
    Setup {
        ctx,
        org: org.id,
        project: project.id,
        root,
    }
}

impl Setup {
    async fn budget(&self, app: &Application, amount: &str, reserve: bool) -> PublicId {
        app.platform
            .create_budget(
                &self.ctx,
                self.org,
                BudgetScope::Org,
                None,
                None,
                None,
                BudgetInterval::Lifetime,
                amount,
                reserve,
            )
            .await
            .unwrap()
            .id
    }

    async fn usage(&self, app: &Application) -> Vec<StoredResource> {
        app.deps
            .resources
            .usage_since(self.org, None)
            .await
            .unwrap()
    }

    /// Wait until the provider has received a call, and return its reservation.
    async fn reserved(&self, app: &Application) -> StoredResource {
        for _ in 0..500 {
            let row = self
                .usage(app)
                .await
                .into_iter()
                .find(|r| r.state.as_deref() == Some(RESERVED));
            if let Some(row) = row {
                return row;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no reservation");
    }
}

fn cost(row: &StoredResource) -> Decimal {
    row.payload["effective_usd"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

/// Eight agents of two processes ask at once while the budget covers three.
async fn overlapping_calls_share_what_is_left(a: UnifiedSqlStore, b: UnifiedSqlStore) {
    let provider = Provider::new();
    let (a, b) = (provider.app(a).await, provider.app(b).await);
    let s = set_up(&a, Some(json!({"max_output_tokens": 256}))).await;
    let budget = s.budget(&a, "1", true).await;
    let first = new_child(&a, &s.ctx, &s.root).await;
    let (answer, estimate) = tokio::join!(request(&a, &s.ctx, &first, "same"), async {
        let row = s.reserved(&a).await;
        // Reports and displayed spend contain only real costs.
        let shown = a
            .platform
            .budgets_with_usage(&s.ctx, s.org, None)
            .await
            .unwrap();
        assert_eq!(shown[0].1, Decimal::ZERO);
        let report = a
            .platform
            .usage_summary(&s.ctx, s.org, None, None)
            .await
            .unwrap();
        assert_eq!(report["totals"]["model_calls"], 0);
        provider.answers.add_permits(1);
        cost(&row)
    });
    assert_eq!(answer.unwrap(), "charged");
    // The real cost took the place of the reservation.
    let [settled] = s.usage(&a).await.try_into().unwrap();
    assert_eq!(settled.state.as_deref(), Some("committed"));
    assert_eq!(cost(&settled), Decimal::new(25, 6));

    let amount = cost(&settled) + estimate * Decimal::from(3);
    a.platform
        .update_budget(&s.ctx, s.org, budget, Some(&amount.to_string()), None)
        .await
        .unwrap();
    let mut agents = Vec::new();
    for _ in 0..8 {
        agents.push(new_child(&a, &s.ctx, &s.root).await);
    }
    let mut calls: FuturesUnordered<_> = agents
        .iter()
        .enumerate()
        .map(|(n, agent)| request(if n % 2 == 0 { &a } else { &b }, &s.ctx, agent, "same"))
        .collect();
    // No answer arrives before the others have been turned away.
    for _ in 0..5 {
        let refused = tokio::time::timeout(Duration::from_secs(20), calls.next())
            .await
            .expect("more calls were admitted than the budget covers")
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code, ErrorCode::BudgetReached, "{refused}");
    }
    provider.answers.add_permits(3);
    while let Some(answer) = calls.next().await {
        assert_eq!(answer.unwrap(), "charged");
    }
    assert_eq!(provider.started.load(Ordering::SeqCst), 4);
    let rows = s.usage(&a).await;
    assert_eq!(rows.len(), 4);
    assert!(rows.iter().all(|r| r.state.as_deref() == Some("committed")));
}

#[tokio::test]
async fn a_budget_covers_every_call_that_it_admits() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        dir.path().join("budget.db").display()
    );
    let connect = || async { UnifiedSqlStore::connect(&url).await.unwrap() };
    overlapping_calls_share_what_is_left(connect().await, connect().await).await;
}

#[tokio::test]
#[ignore = "requires an isolated disposable COBORDUM_TEST_POSTGRES_URL"]
async fn budget_reservations_across_independent_pools() {
    let url = std::env::var("COBORDUM_TEST_POSTGRES_URL").unwrap();
    let connect = || async { UnifiedSqlStore::connect(&url).await.unwrap() };
    overlapping_calls_share_what_is_left(connect().await, connect().await).await;
}

#[tokio::test]
async fn a_call_without_a_result_returns_what_it_reserved() {
    let provider = Provider::new();
    let app = provider
        .app(UnifiedSqlStore::connect("sqlite::memory:").await.unwrap())
        .await;
    let s = set_up(&app, Some(json!({"max_output_tokens": 256}))).await;
    s.budget(&app, "1", true).await;
    let (result, ()) = tokio::join!(request(&app, &s.ctx, &s.root, "stop"), async {
        s.reserved(&app).await;
        app.agent_runtime
            .cancel_agent(&s.ctx, s.org, s.project, s.root.id)
            .await
            .unwrap();
    });
    assert_eq!(result.unwrap(), "");
    assert!(s.usage(&app).await.is_empty());

    // The provider fails without reporting usage.
    provider.answers.close();
    let failing = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        |_| async { Err(DomainError::new(ErrorCode::UpstreamUnavailable, "rejected")) },
        |deps| {
            deps.resources = app.deps.resources.clone();
            deps.events = app.deps.events.clone();
            deps.audit_log = app.deps.audit_log.clone();
        },
    )
    .await;
    let other = new_child(&app, &s.ctx, &s.root).await;
    assert!(request(&failing, &s.ctx, &other, "fail").await.is_err());
    assert!(s.usage(&app).await.is_empty());
}

#[tokio::test]
async fn a_reservation_of_a_stopped_process_blocks_the_budget_only_until_it_expires() {
    let provider = Provider::new();
    provider.answers.add_permits(10);
    let app = provider
        .app(UnifiedSqlStore::connect("sqlite::memory:").await.unwrap())
        .await;
    let s = set_up(&app, Some(json!({"max_output_tokens": 256}))).await;
    s.budget(&app, "1", true).await;
    let now = app.deps.clock.now();
    let mut left = StoredResource {
        id: "left-behind".into(),
        org_id: Some(s.org.encode()),
        project_id: Some(s.project.encode()),
        parent_id: Some(s.root.id.encode()),
        kind: KIND_USAGE_RECORD.into(),
        name: None,
        state: Some(RESERVED.into()),
        payload: json!({
            "root_agent_id": s.root.id, "root_agent_profile_id": null, "effective_usd": "1",
            "reserved_until": (now + chrono::Duration::hours(1)).to_rfc3339(),
        }),
        created_at: now,
        updated_at: now,
        deleted_at: None,
    };
    app.deps.resources.upsert(left.clone()).await.unwrap();
    let refused = request(&app, &s.ctx, &s.root, "blocked").await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::BudgetReached);
    app.platform.run_maintenance_cycle().await.unwrap();
    assert_eq!(s.usage(&app).await, [left.clone()]);

    left.payload["reserved_until"] = json!(now.to_rfc3339());
    app.deps.resources.upsert(left).await.unwrap();
    assert_eq!(
        request(&app, &s.ctx, &s.root, "go").await.unwrap(),
        "charged"
    );
    app.platform.run_maintenance_cycle().await.unwrap();
    let [settled] = s.usage(&app).await.try_into().unwrap();
    assert_eq!(settled.state.as_deref(), Some("committed"));
}

#[tokio::test]
async fn only_a_reserving_budget_needs_an_output_limit() {
    let provider = Provider::new();
    provider.answers.add_permits(10);
    let app = provider
        .app(UnifiedSqlStore::connect("sqlite::memory:").await.unwrap())
        .await;
    let s = set_up(&app, None).await;
    let budget = s.budget(&app, "1", false).await;
    assert_eq!(
        request(&app, &s.ctx, &s.root, "plain").await.unwrap(),
        "charged"
    );
    let change = |amount, reserve| {
        app.platform
            .update_budget(&s.ctx, s.org, budget, amount, reserve)
    };
    let changed = change(None, Some(true)).await.unwrap();
    assert!(changed.reserve_estimated_cost);
    assert_eq!(changed.amount_usd, Decimal::ONE);
    let refused = request(&app, &s.ctx, &s.root, "unlimited")
        .await
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::ValidationFailed, "{refused}");
    assert!(refused.message.contains("max_output_tokens"));
    assert_eq!(provider.started.load(Ordering::SeqCst), 1);
    assert_eq!(
        change(None, None).await.unwrap_err().code,
        ErrorCode::ValidationFailed
    );
    // A new amount keeps the setting.
    assert!(
        change(Some("2"), None)
            .await
            .unwrap()
            .reserve_estimated_cost
    );
}
