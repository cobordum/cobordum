//! Factory destinations are stable across process restarts and between model
//! calls. Credential rotation and live project policy still apply.
use super::*;
use serde_json::json;
use std::time::Duration;

fn scored() -> OpenFactoryRunRequest {
    OpenFactoryRunRequest {
        run_scorers: true,
        ..Default::default()
    }
}

#[tokio::test]
async fn implicit_ollama_and_scorer_resume_until_a_catalog_entry_replaces_the_default() {
    let mut f = Fixture::new().await;
    // The test server registers a provider in its own organization. Run
    // under a separate organization with no explicit provider configuration.
    let (other, project) = f
        .app
        .auth_org
        .create_org(&f.ctx, "No catalog")
        .await
        .unwrap();
    f.org = other.id;
    f.project = project.id;
    f.ctx = f
        .app
        .auth_org
        .build_auth_context(PrincipalKind::User, f.ctx.principal_id, true)
        .await
        .unwrap();
    let bundle = scorer(factory(GATED), "scopeMode: task", "scorer");
    let paused = f.run(&bundle, scored()).await.unwrap();
    let done = f.resume(&paused, "approved").await.unwrap();
    assert_eq!(done.status, OpenFactoryRunStatus::Completed);
    assert_eq!(done.scorers.len(), 1);
    assert_eq!(f.calls().await.len(), 3);

    let paused = f.run(&bundle, scored()).await.unwrap();
    let prior = f.checkpoint(&paused).await;
    f.app
        .platform
        .create_model_provider_config(
            &f.ctx,
            f.org,
            "local-ollama",
            ModelApiFormat::OllamaNative,
            ModelApiVariant::Default,
            &f.server.uri(),
            "none",
            None,
        )
        .await
        .unwrap();
    let err = f.resume(&paused, "approved").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::StateTransitionConflict);
    assert_eq!(f.checkpoint(&paused).await, prior);
    assert_eq!(f.calls().await.len(), 4);
}

#[tokio::test]
async fn worker_and_scorer_use_live_credentials_but_require_the_original_path() {
    let f = Fixture::new().await;
    let id = f.provider_id().await;
    let secrets = &f.app.secret_skill_memory;
    let value = |s: &str| BTreeMap::from([("value".to_owned(), s.to_owned())]);
    let secret = secrets
        .create_secret(
            &f.ctx,
            f.org,
            "loopback-fixture",
            SecretKind::Generic,
            SecretOwnerKind::Org,
            None,
            value("test-first"),
            json!({}),
        )
        .await
        .unwrap();
    let update = async |patch: serde_json::Value| {
        f.app
            .platform
            .save_provider(&f.ctx, f.org, Some(id), &patch)
            .await
            .unwrap()
    };
    update(json!({"credential_secret_id":secret.id, "auth_kind":"bearer_token"})).await;
    let paused = f
        .run(
            &scorer(factory(GATED), "scopeMode: task", "scorer"),
            scored(),
        )
        .await
        .unwrap();
    let before = f.checkpoint(&paused).await;
    assert!(!before.payload.to_string().contains("test-first"));
    update(json!({"endpoint_path":"/alternate"})).await;
    let err = f.resume(&paused, "approved").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::StateTransitionConflict);
    assert_eq!(f.checkpoint(&paused).await, before);
    update(json!({"endpoint_path":"/api/chat","request_timeout_ms":12000})).await;
    secrets
        .add_secret_version(&f.ctx, f.org, secret.id, value("test-second"))
        .await
        .unwrap();
    let done = f.resume(&paused, "approved").await.unwrap();
    assert_eq!(done.status, OpenFactoryRunStatus::Completed);
    assert_eq!(done.scorers.len(), 1);
    let requests = f.server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].headers["authorization"], "Bearer test-first");
    for request in &requests[1..] {
        assert_eq!(request.headers["authorization"], "Bearer test-second");
    }
}

#[tokio::test]
async fn revoking_a_managed_model_grant_during_a_pause_prevents_dispatch() {
    let f = Fixture::new().await;
    let platform = &f.app.platform;
    let model = platform
        .create_configured_model(
            &f.ctx,
            f.org,
            f.provider_id().await,
            "worker",
            "catalog-worker",
            true,
            None,
        )
        .await
        .unwrap();
    let grant = platform
        .create_grant(
            &f.ctx,
            f.org,
            f.project,
            KIND_MODEL_GRANT,
            model.id,
            json!({"enabled":true}),
        )
        .await
        .unwrap();
    let paused = f.run(&factory(GATED), Default::default()).await.unwrap();
    platform
        .update_model_grant(
            &f.ctx,
            f.org,
            f.project,
            &grant.id,
            &json!({"enabled":false}),
        )
        .await
        .unwrap();
    assert_eq!(
        f.resume(&paused, "approved").await.unwrap_err().code,
        ErrorCode::Forbidden
    );
    assert_eq!(f.calls().await.len(), 1);
    assert_eq!(f.checkpoint(&paused).await.state.as_deref(), Some("failed"));
    assert!(f.resume(&paused, "approved").await.is_err());
    assert_eq!(f.calls().await.len(), 1);
}

async fn replace_provider_during_call<T>(
    f: &Fixture,
    other: &MockServer,
    operation: impl Future<Output = T>,
) -> T {
    let id = f.provider_id().await;
    f.server.reset().await;
    let entered = Arc::new(tokio::sync::Notify::new());
    let signal = Arc::clone(&entered);
    let (release, wait) = std::sync::mpsc::channel();
    let wait = Mutex::new(wait);
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(move |req: &Request| {
            signal.notify_one();
            wait.lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
            respond(req)
        })
        .mount(&f.server)
        .await;
    let change = async {
        tokio::time::timeout(Duration::from_secs(10), entered.notified())
            .await
            .unwrap();
        f.app
            .platform
            .save_provider(&f.ctx, f.org, Some(id), &json!({"base_url":other.uri()}))
            .await
            .unwrap();
        release.send(()).unwrap();
    };
    let (result, ()) = tokio::join!(operation, change);
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changing_provider_during_a_resumed_call_never_redirects_the_scorer() {
    let f = Fixture::new().await;
    let other = MockServer::start().await;
    let bundle = scorer(factory(GATED), "scopeMode: task", "scorer");
    let paused = f.run(&bundle, scored()).await.unwrap();
    let result = replace_provider_during_call(&f, &other, f.resume(&paused, "approved")).await;
    assert_eq!(result.unwrap_err().code, ErrorCode::StateTransitionConflict);
    assert_eq!(f.calls().await.len(), 1);
    assert!(other.received_requests().await.unwrap().is_empty());
    assert_eq!(f.checkpoint(&paused).await.state.as_deref(), Some("failed"));
    assert!(f.resume(&paused, "approved").await.is_err());
    assert!(other.received_requests().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changing_provider_during_one_task_cannot_redirect_a_later_benchmark_task() {
    let f = Fixture::new().await;
    let other = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(respond)
        .mount(&other)
        .await;
    let bundle = benchmark(factory(""), None)
        .with_file("benchmarks/demo/suite.yaml", "name: Demo\nscopeMode: task\ntasks: [first, second]\n")
        .with_file("benchmarks/demo/tasks/second.yaml",
            "title: Verify\nprompt: Check result\nsuccessCriteria: Working implementation\nstartingRepoRefs: [github.com:acme/demo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa]\n");
    let result = replace_provider_during_call(&f, &other, f.benchmark(&bundle, &[])).await;
    assert!(other.received_requests().await.unwrap().is_empty());
    assert_eq!(result.unwrap_err().code, ErrorCode::StateTransitionConflict);
    assert_eq!(f.calls().await.len(), 1);
    assert_eq!(f.rows(KIND_FACTORY_RUN).await.len(), 1);
}
