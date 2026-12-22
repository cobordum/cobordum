//! Open Factory HTTP routes and ownership of in-flight executions.
use super::*;
use crate::ServerShutdown;
use cobordum_app::open_factory_service::{FactoryRunPage, FactoryRunQuery};
use cobordum_domain::open_factory::CompiledOpenFactory;
use tokio::sync::Semaphore;

// A bundle within the limits can still take seconds of CPU and hold tens of
// megabytes. The slot moves into the blocking task, which outlives its caller.
static COMPILE_SLOTS: Semaphore = Semaphore::const_new(4);

async fn compile_bundle(
    bundle: OpenFactoryBundle,
) -> DomainResult<(OpenFactoryBundle, CompiledOpenFactory)> {
    let slot = COMPILE_SLOTS
        .acquire()
        .await
        .map_err(|_| DomainError::internal("factory compiler is closed"))?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let compiled = compile_open_factory(&bundle)?;
        Ok((bundle, compiled))
    })
    .await
    .map_err(|_| DomainError::internal("factory compilation stopped unexpectedly"))?
}

/// The SQL claim must outlive a disconnected caller. Awaiting a Tokio task
/// forwards its result while connected. Dropping this wait leaves that same
/// task executing, with the HTTP server's existing bounded shutdown ticket.
async fn serve_factory<T: Send + 'static>(
    shutdown: Option<axum::Extension<ServerShutdown>>,
    operation: impl Future<Output = DomainResult<T>> + Send + 'static,
) -> DomainResult<T> {
    let spawn = |ticket| {
        tokio::spawn(async move {
            let result = operation.await;
            drop(ticket);
            result
        })
    };
    let task = match shutdown {
        Some(axum::Extension(ServerShutdown(rx))) => {
            // Serialize admission with the stop signal. Never retain the
            // watch read lock across an await (including the task join).
            let stopping = rx.borrow();
            if *stopping || rx.is_closed() {
                return Err(DomainError::new(
                    ErrorCode::ServiceUnavailable,
                    "server is shutting down",
                ));
            }
            spawn(Some(rx.clone()))
        }
        None => spawn(None),
    };
    task.await
        .map_err(|_| DomainError::internal("factory execution task stopped unexpectedly"))?
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ValidateOpenFactoryReq {
    bundle: OpenFactoryBundle,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RunOpenFactoryReq {
    bundle: OpenFactoryBundle,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    stage: Option<String>,
    #[serde(default)]
    automation: Option<String>,
    #[serde(default)]
    worker: Option<String>,
    #[serde(default)]
    gate_answers: BTreeMap<String, String>,
    #[serde(default)]
    run_scorers: bool,
    #[serde(default)]
    max_transitions: Option<u32>,
    #[serde(default)]
    provider_config: Option<String>,
    #[serde(default)]
    sandbox_mode: Option<SandboxIsolationMode>,
    #[serde(default)]
    hook_context_commands: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BenchmarkOpenFactoryReq {
    bundle: OpenFactoryBundle,
    suite: String,
    #[serde(default)]
    provider_config: Option<String>,
    #[serde(default)]
    sandbox_mode: Option<SandboxIsolationMode>,
    #[serde(default)]
    max_transitions: Option<u32>,
    #[serde(default)]
    gate_answers: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TriggerOpenFactoryReq {
    bundle: OpenFactoryBundle,
    provider: String,
    event: String,
    #[serde(default)]
    payload: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    webhook_name: Option<String>,
    #[serde(default)]
    auth_token: Option<String>,
    #[serde(default)]
    signature_header: Option<String>,
    #[serde(default)]
    raw_body: Option<String>,
    #[serde(default)]
    provider_config: Option<String>,
    #[serde(default)]
    sandbox_mode: Option<SandboxIsolationMode>,
    #[serde(default)]
    run_scorers: bool,
    #[serde(default)]
    max_transitions: Option<u32>,
    #[serde(default)]
    gate_answers: BTreeMap<String, String>,
}

pub(super) async fn validate_open_factory(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<ValidateOpenFactoryReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    // H7: Authorize BEFORE checking project existence or compiling bundle to eliminate cross-tenant oracles.
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let _ = get_scoped_resource(
        &app,
        KIND_PROJECT,
        &pid.encode(),
        Some(&oid.encode()),
        None,
        None,
        "project not found",
    )
    .await?;
    let (_, compiled) = compile_bundle(req.bundle).await?;
    Ok(Json(serde_json::json!({
        "valid": true,
        "schema_version": compiled.schema_version,
        "factory_name": compiled.manifest.name,
        "effective_hash": compiled.effective_hash,
        "foreman_worker": compiled.foreman_worker,
        "workers": compiled.workers.keys().collect::<Vec<_>>(),
        "has_blueprint": compiled.blueprint.is_some(),
        "stages": compiled
            .blueprint
            .as_ref()
            .map(|b| b.all_stage_names.iter().collect::<Vec<_>>())
            .unwrap_or_default(),
        "automations": compiled.automations.keys().collect::<Vec<_>>(),
        "scorers": compiled.scorers.keys().collect::<Vec<_>>(),
        "benchmarks": compiled.benchmarks.keys().collect::<Vec<_>>(),
        "webhooks": compiled.webhooks.keys().collect::<Vec<_>>(),
    })))
}

pub(super) async fn run_open_factory(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    shutdown: Option<axum::Extension<ServerShutdown>>,
    Json(req): Json<RunOpenFactoryReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    // H7: Authorize BEFORE checking project existence or compiling bundle (anti-oracle).
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_PROJECT,
        &pid.encode(),
        Some(&oid.encode()),
        None,
        None,
        "project not found",
    )
    .await?;
    let (bundle, compiled) = compile_bundle(req.bundle).await?;
    let report = serve_factory(shutdown, async move {
        app.open_factory
            .run_factory(
                &ctx,
                oid,
                pid,
                &compiled,
                &bundle,
                OpenFactoryRunRequest {
                    message: req.message,
                    stage: req.stage,
                    automation: req.automation,
                    worker: req.worker,
                    gate_answers: req.gate_answers,
                    run_scorers: req.run_scorers,
                    max_transitions: req.max_transitions,
                    provider_config: req.provider_config,
                    sandbox_mode: req.sandbox_mode,
                    hook_context_commands: req.hook_context_commands,
                    initial_taint: None,
                },
            )
            .await
    })
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "report": report })),
    ))
}

pub(super) async fn list_open_factory_runs(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Query(query): Query<FactoryRunQuery>,
) -> ApiResult<Json<FactoryRunPage>> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let project = PublicId::parse(IdKind::Project, &project_id)?;
    Ok(Json(
        app.open_factory
            .list_factory_runs(&ctx, org, project, query)
            .await?,
    ))
}

pub(super) async fn get_open_factory_run(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, run_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let project = PublicId::parse(IdKind::Project, &project_id)?;
    let run = PublicId::parse(IdKind::OpenFactoryRun, &run_id)?;
    let report = app
        .open_factory
        .inspect_factory_run(&ctx, org, project, run)
        .await?;
    Ok(Json(serde_json::json!({"report":report})))
}

pub(super) async fn resume_open_factory(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, run_id)): Path<(String, String, String)>,
    shutdown: Option<axum::Extension<ServerShutdown>>,
    Json(req): Json<cobordum_app::open_factory_service::FactoryResumeRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let project = PublicId::parse(IdKind::Project, &project_id)?;
    let run = PublicId::parse(IdKind::OpenFactoryRun, &run_id)?;
    let report = serve_factory(shutdown, async move {
        app.open_factory
            .resume_saved_run(&ctx, org, project, run, req)
            .await
    })
    .await?;
    Ok(Json(serde_json::json!({"report":report})))
}

pub(super) async fn benchmark_open_factory(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    shutdown: Option<axum::Extension<ServerShutdown>>,
    Json(req): Json<BenchmarkOpenFactoryReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    // H7: Authorize BEFORE checking project existence or compiling bundle (anti-oracle).
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_PROJECT,
        &pid.encode(),
        Some(&oid.encode()),
        None,
        None,
        "project not found",
    )
    .await?;
    let (bundle, compiled) = compile_bundle(req.bundle).await?;
    let report = serve_factory(shutdown, async move {
        app.open_factory
            .run_benchmark(
                &ctx,
                oid,
                pid,
                &compiled,
                &bundle,
                BenchmarkRunRequest {
                    suite: req.suite,
                    provider_config: req.provider_config,
                    sandbox_mode: req.sandbox_mode,
                    max_transitions: req.max_transitions,
                    gate_answers: req.gate_answers,
                },
            )
            .await
    })
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "report": report })),
    ))
}

pub(super) async fn trigger_open_factory(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    shutdown: Option<axum::Extension<ServerShutdown>>,
    Json(req): Json<TriggerOpenFactoryReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    // H7: Authorize BEFORE checking project existence or compiling bundle (anti-oracle).
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_PROJECT,
        &pid.encode(),
        Some(&oid.encode()),
        None,
        None,
        "project not found",
    )
    .await?;
    let (bundle, compiled) = compile_bundle(req.bundle).await?;
    // HTTP API NEVER reads host env vars or accepts raw webhook secret overrides.
    let report = serve_factory(shutdown, async move {
        app.open_factory
            .trigger_automations(
                &ctx,
                oid,
                pid,
                &compiled,
                &bundle,
                AutomationTriggerRequest {
                    provider: req.provider,
                    event: req.event,
                    payload: req.payload,
                    webhook_name: req.webhook_name,
                    auth_token: req.auth_token,
                    signature_header: req.signature_header,
                    raw_body: req.raw_body,
                    webhook_secret_override: None,
                    provider_config: req.provider_config,
                    sandbox_mode: req.sandbox_mode,
                    run_scorers: req.run_scorers,
                    max_transitions: req.max_transitions,
                    gate_answers: req.gate_answers,
                },
            )
            .await
    })
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "report": report })),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::{oneshot, watch};
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn compiling_a_bundle_leaves_the_async_worker_free() {
        let bundle = OpenFactoryBundle::new()
            .with_file(
                "factory.yaml",
                "schemaVersion: \"0.2.0\"\nname: sample\nrepositories: [{owner: acme, name: demo}]\nworkerDefaults: {model: sample}\n",
            )
            .with_file(
                "workers/foreman/worker.md",
                format!("---\nworkerRole: foreman\n---\n{}", "x".repeat(1024 * 1024)),
            );
        let mut pending = std::pin::pin!(compile_bundle(bundle.clone()));
        // Inline compilation would finish within the first poll.
        assert!(futures::poll!(pending.as_mut()).is_pending());
        assert!(matches!(pending.await, Ok((same, compiled))
            if same == bundle && compiled.foreman_worker == "foreman"));
        assert!(compile_bundle(OpenFactoryBundle::new()).await.is_err());
    }

    #[tokio::test]
    async fn disconnect_retains_drain_ticket_and_shutdown_refuses_new_work() {
        let (stop, rx) = watch::channel(false);
        let (started, running) = oneshot::channel();
        let (release, finish) = oneshot::channel();
        let request = tokio::spawn(serve_factory(
            Some(axum::Extension(ServerShutdown(rx))),
            async move {
                assert!(started.send(()).is_ok());
                assert!(finish.await.is_ok());
                Ok(())
            },
        ));
        assert!(matches!(
            timeout(Duration::from_secs(3), running).await,
            Ok(Ok(()))
        ));
        request.abort();
        assert!(matches!(request.await, Err(error) if error.is_cancelled()));
        assert_eq!(stop.receiver_count(), 1);
        assert!(stop.send(true).is_ok());
        let next: DomainResult<()> = serve_factory(
            Some(axum::Extension(ServerShutdown(stop.subscribe()))),
            async { panic!("no new execution during drain") },
        )
        .await;
        assert!(matches!(next, Err(error) if error.code == ErrorCode::ServiceUnavailable));
        assert_eq!(stop.receiver_count(), 1);
        assert!(release.send(()).is_ok());
        assert!(timeout(Duration::from_secs(3), stop.closed()).await.is_ok());
    }
}
