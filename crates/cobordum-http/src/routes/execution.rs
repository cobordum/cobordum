//! Project-level execution APIs for evals, recursive learning and swarms.
use super::*;
use cobordum_app::eval_learning_service::KIND_EVAL_SUITE;

// ==================== EVAL SUITES & SELF-RECURSIVE LEARNING API ====================

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateEvalSuiteReq {
    name: String,
    #[serde(default)]
    description: String,
    target_agent_config_id: String,
    cases: Vec<EvalCase>,
    #[serde(default = "default_pass_threshold")]
    pass_threshold_pct: u8,
}
fn default_pass_threshold() -> u8 {
    100
}

pub(super) async fn list_eval_suites(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let result = app.eval_learning.list_eval_suites(&ctx, oid, pid).await?;
    Ok(Json(serde_json::json!({"eval_suites":result})))
}

pub(super) async fn create_eval_suite(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<CreateEvalSuiteReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let cid = PublicId::parse(IdKind::AgentConfig, &req.target_agent_config_id)?;
    let suite = app
        .eval_learning
        .create_eval_suite(
            &ctx,
            oid,
            pid,
            req.name,
            req.description,
            cid,
            req.cases,
            req.pass_threshold_pct,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"eval_suite": suite})),
    ))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct RunEvalReq {
    override_config_id: Option<String>,
    sandbox_mode: Option<SandboxIsolationMode>,
}

pub(super) async fn list_eval_runs(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, suite_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let parsed =
        Uuid::parse_str(&suite_id).map_err(|_| DomainError::validation("invalid suite_id"))?;
    let _ = get_scoped_resource(
        &app,
        KIND_EVAL_SUITE,
        &parsed.to_string(),
        Some(&org_id),
        Some(&project_id),
        None,
        "eval suite not found",
    )
    .await?;
    let result = app
        .eval_learning
        .list_eval_runs(&ctx, oid, pid, Some(parsed))
        .await?;
    Ok(Json(serde_json::json!({"eval_runs":result})))
}

pub(super) async fn run_eval_suite(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, suite_id)): Path<(String, String, String)>,
    body: Option<Json<RunEvalReq>>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    let sid = Uuid::parse_str(&suite_id)
        .map_err(|_| ApiError(DomainError::validation("invalid eval suite UUID")))?;
    let _ = get_scoped_resource(
        &app,
        KIND_EVAL_SUITE,
        &sid.to_string(),
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "eval suite not found",
    )
    .await?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let override_cid = req
        .override_config_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::AgentConfig, s))
        .transpose()?;
    let run = app
        .eval_learning
        .run_eval_suite(&ctx, sid, override_cid, req.sandbox_mode)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"eval_run": run})),
    ))
}

pub(super) async fn get_eval_run(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, run_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let parsed = Uuid::parse_str(&run_id).map_err(|_| DomainError::validation("invalid run_id"))?;
    let result = app
        .eval_learning
        .get_eval_run(&ctx, oid, pid, parsed)
        .await?;
    Ok(Json(serde_json::json!({"eval_run":result})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RunLearningCycleReq {
    eval_suite_id: Uuid,
    #[serde(default)]
    policy: RecursiveLearningPolicy,
    sandbox_mode: Option<SandboxIsolationMode>,
}

pub(super) async fn list_learning_cycles(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let result = app
        .eval_learning
        .list_learning_cycles(&ctx, oid, pid, None)
        .await?;
    Ok(Json(serde_json::json!({"learning_cycles":result})))
}

pub(super) async fn run_learning_cycle(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<RunLearningCycleReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_EVAL_SUITE,
        &req.eval_suite_id.to_string(),
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "eval suite not found",
    )
    .await?;
    let cycle = app
        .eval_learning
        .run_recursive_learning_cycle(&ctx, req.eval_suite_id, req.policy, req.sandbox_mode)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"learning_cycle": cycle})),
    ))
}

pub(super) async fn get_learning_cycle(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, cycle_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let parsed =
        Uuid::parse_str(&cycle_id).map_err(|_| DomainError::validation("invalid cycle_id"))?;
    let result = app
        .eval_learning
        .get_learning_cycle(&ctx, oid, pid, parsed)
        .await?;
    Ok(Json(serde_json::json!({"learning_cycle":result})))
}

// ==================== MULTI-AGENT SWARMS API ====================

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ValidateSwarmReq {
    source: serde_json::Value,
    #[serde(default = "default_yaml_fmt")]
    source_format: ConfigSourceFormat,
    #[serde(default)]
    external_configs: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RunSwarmReq {
    source: serde_json::Value,
    #[serde(default = "default_yaml_fmt")]
    source_format: ConfigSourceFormat,
    #[serde(default)]
    external_configs: BTreeMap<String, String>,
    message: Option<String>,
    sandbox_mode: Option<SandboxIsolationMode>,
}

fn compile_swarm_from_http(
    source: serde_json::Value,
    source_format: ConfigSourceFormat,
    external_configs: BTreeMap<String, String>,
) -> DomainResult<cobordum_domain::swarm::CompiledSwarmManifest> {
    let (source_str, effective_format) = match source {
        serde_json::Value::String(s) => (s, source_format),
        other => (
            serde_json::to_string(&other).map_err(|e| DomainError::validation(e.to_string()))?,
            ConfigSourceFormat::Json,
        ),
    };
    let manifest = cobordum_domain::swarm::parse_swarm_manifest(&source_str, effective_format)?;
    let resolved: BTreeMap<String, (String, ConfigSourceFormat)> = external_configs
        .into_iter()
        .map(|(k, v)| {
            let fmt = if k.to_ascii_lowercase().ends_with(".json") {
                ConfigSourceFormat::Json
            } else {
                ConfigSourceFormat::Yaml
            };
            (k, (v, fmt))
        })
        .collect();
    cobordum_domain::swarm::compile_swarm_manifest(manifest, &resolved)
}

pub(super) async fn validate_swarm(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<ValidateSwarmReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    get_scoped_resource(
        &app,
        KIND_PROJECT,
        &project_id,
        Some(&org_id),
        None,
        None,
        "project not found",
    )
    .await?;
    let compiled = compile_swarm_from_http(req.source, req.source_format, req.external_configs)?;
    let agents: BTreeMap<String, _> = compiled
        .agents
        .iter()
        .map(|(k, a)| (k.clone(), &a.compiled_config.effective_tools))
        .collect();
    Ok(Json(serde_json::json!({
        "valid": true,
        "swarm_name": compiled.manifest.name,
        "effective_hash": compiled.effective_hash,
        "entrypoint": compiled.entrypoint,
        "execution_order": compiled.execution_order,
        "agents": agents,
    })))
}

pub(super) async fn run_swarm(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<RunSwarmReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    // H7: Authorize BEFORE checking project existence or compiling to eliminate cross-tenant oracles.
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
    let compiled = compile_swarm_from_http(req.source, req.source_format, req.external_configs)?;
    // HTTP API never reads arbitrary host env vars from user-supplied manifests.
    let secret_env_values = BTreeMap::new();
    let report = app
        .swarm
        .run_swarm(
            &ctx,
            oid,
            pid,
            &compiled,
            req.message.as_deref(),
            &secret_env_values,
            req.sandbox_mode,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "report": report })),
    ))
}
