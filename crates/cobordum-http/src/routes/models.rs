//! Model catalog and project-grant HTTP projections. Mutations are validated
//! by the same application service used by MCP and model dispatch.
use super::*;
use serde_json::{Value, json};

fn model_view(model: &ConfiguredModel) -> Value {
    let mut value = json!(model);
    let options = &model.options;
    value["max_output_tokens"] = json!(options.max_output_tokens);
    value["supports_reasoning"] = json!(options.supports_reasoning.unwrap_or(false));
    value["default_reasoning_effort"] = json!(
        options
            .default_reasoning_effort
            .as_deref()
            .unwrap_or_default()
    );
    value["supported_reasoning_efforts"] = json!(options.supported_reasoning_efforts);
    value["input_modalities"] = json!(options.input_modalities);
    value["output_modalities"] = json!(options.output_modalities);
    value["api_variant_options"] = json!(options.api_variant_options);
    value
}

// Keep the original CLI envelopes as aliases of the documented response fields.
fn model_response(model: &ConfiguredModel) -> Json<Value> {
    let mut value = model_view(model);
    value["configured_model"] = value.clone();
    Json(value)
}

fn grant_view(mut payload: Value) -> Value {
    for key in [
        "supported_reasoning_efforts",
        "input_modalities",
        "output_modalities",
    ] {
        if payload[key].is_null() {
            payload[key] = json!([]);
        }
    }
    payload
}

fn grant_response(payload: Value) -> Json<Value> {
    let grant = grant_view(payload);
    Json(json!({"grant": grant, "model_grant": grant}))
}

fn parse_model(value: Value) -> DomainResult<ConfiguredModel> {
    serde_json::from_value(value)
        .map_err(|e| DomainError::internal(format!("invalid stored model: {e}")))
}

pub(super) async fn list_configured_models(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id)): Path<(String, String)>,
    Query(page): Query<Page>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let _ = get_scoped_resource(
        &app,
        KIND_MODEL_PROVIDER,
        &mpc_id,
        Some(&org_id),
        None,
        None,
        "model provider not found",
    )
    .await?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_CONFIGURED_MODEL,
            Some(&oid.encode()),
            None,
            Some(&mpc_id),
            false,
        )
        .await?;
    let (rows, next_cursor) = page.take(
        &format!("models/{mpc_id}"),
        rows,
        |r| (r.created_at, r.id.clone()),
        true,
    )?;
    let data: Vec<_> = rows
        .into_iter()
        .map(|r| parse_model(r.payload).map(|m| model_view(&m)))
        .collect::<DomainResult<_>>()?;
    Ok(Json(
        json!({"models": data, "data": data, "next_cursor": next_cursor}),
    ))
}

pub(super) async fn create_configured_model(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id)): Path<(String, String)>,
    Json(req): Json<Value>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::ModelProviderConfig, &mpc_id)?;
    let m = app
        .platform
        .create_configured_model_from_fields(&ctx, oid, pid, &req)
        .await?;
    Ok((StatusCode::CREATED, model_response(&m)))
}

pub(super) async fn get_configured_model(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id, mdl_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_CONFIGURED_MODEL,
        &mdl_id,
        Some(&oid.encode()),
        None,
        Some(&mpc_id),
        "configured model not found",
    )
    .await?;
    Ok(model_response(&parse_model(rec.payload)?))
}

pub(super) async fn update_configured_model(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id, mdl_id)): Path<(String, String, String)>,
    Json(patch): Json<Value>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let provider = PublicId::parse(IdKind::ModelProviderConfig, &mpc_id)?;
    let mid = PublicId::parse(IdKind::ConfiguredModel, &mdl_id)?;
    let model = app
        .platform
        .patch_configured_model(&ctx, oid, Some(provider), mid, &patch)
        .await?;
    Ok(model_response(&model))
}

pub(super) async fn delete_configured_model(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id, mdl_id)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let provider = PublicId::parse(IdKind::ModelProviderConfig, &mpc_id)?;
    let model = PublicId::parse(IdKind::ConfiguredModel, &mdl_id)?;
    app.platform
        .delete_configured_model(&ctx, oid, Some(provider), model)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn list_model_grants(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Query(page): Query<Page>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_MODEL_GRANT,
            Some(&oid.encode()),
            Some(&pid.encode()),
            None,
            false,
        )
        .await?;
    let sort = page.sort.as_deref().unwrap_or("-created_at");
    if !matches!(
        sort,
        "name" | "-name" | "created_at" | "-created_at" | "updated_at" | "-updated_at"
    ) {
        return Err(DomainError::validation("unknown grant sort order").into());
    }
    if page
        .name
        .as_ref()
        .is_some_and(|s| !(1..=200).contains(&s.chars().count()))
    {
        return Err(DomainError::validation("invalid model name filter").into());
    }
    let models: BTreeMap<_, _> = app
        .deps
        .resources
        .list(KIND_CONFIGURED_MODEL, Some(&org_id), None, None, false)
        .await?
        .into_iter()
        .map(|r| (r.id, r.payload))
        .collect();
    let providers: BTreeMap<_, _> = app
        .deps
        .resources
        .list(KIND_MODEL_PROVIDER, Some(&org_id), None, None, false)
        .await?
        .into_iter()
        .filter_map(|r| Some((r.id, r.name?)))
        .collect();
    let mut grants = Vec::new();
    for row in rows {
        let Some(payload) = row.parent_id.as_ref().and_then(|id| models.get(id)) else {
            continue;
        };
        let model = parse_model(payload.clone())?;
        let Some(provider) = providers.get(&model.model_provider_config_id.encode()) else {
            continue;
        };
        if page
            .name
            .as_deref()
            .is_none_or(|filter| super::page::name_matches(filter, &model.name))
        {
            grants.push((row, model, provider));
        }
    }
    let (grants, next_cursor) = page.take(
        &format!("grants/{project_id}"),
        grants,
        |(r, m, _)| {
            let order = match sort.trim_start_matches('-') {
                "name" => m.name.to_lowercase(),
                "updated_at" => r
                    .updated_at
                    .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
                _ => r
                    .created_at
                    .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            };
            (order, r.id.clone())
        },
        sort.starts_with('-'),
    )?;
    let mut data = Vec::new();
    let mut legacy = Vec::new();
    for (row, model, provider) in grants {
        let limits = model
            .effective_grant_limits(&row.payload)
            .ok()
            .filter(|_| row.state.as_deref() == Some("active"));
        let reasoning = limits.as_ref().map(|l| &l.options);
        let grant = grant_view(row.payload);
        data.push(json!({
            "grant":grant, "model": {
                "id":model.id, "org_id":model.org_id, "model_provider_config_id": model.model_provider_config_id,
                "name":model.name, "provider_config":provider, "provider_model_slug":model.provider_model_slug,
                "created_at":model.created_at, "updated_at":model.updated_at,
            },
            "supports_tools":limits.as_ref().and_then(|l| l.supports_tools).unwrap_or(false),
            "effective_reasoning":{
                "supports_reasoning":reasoning.and_then(|r|r.supports_reasoning).unwrap_or(false),
                "default_reasoning_effort":reasoning.and_then(|r|r.default_reasoning_effort.as_deref()).unwrap_or_default(),
                "supported_reasoning_efforts":reasoning.map(|r|r.supported_reasoning_efforts.as_slice()).unwrap_or_default()
            }
        }));
        legacy.push(grant);
    }
    Ok(Json(
        json!({"model_grants": legacy, "data": data, "next_cursor": next_cursor}),
    ))
}

pub(super) async fn create_model_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(mut req): Json<Value>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let target = req
        .get("configured_model_id")
        .and_then(Value::as_str)
        .ok_or_else(|| DomainError::validation("configured_model_id is required"))?;
    let mid = PublicId::parse(IdKind::ConfiguredModel, target)?;
    if let Some(obj) = req.as_object_mut() {
        obj.remove("configured_model_id");
    }
    let rec = app
        .platform
        .create_grant(&ctx, oid, pid, KIND_MODEL_GRANT, mid, req)
        .await?;
    Ok((StatusCode::CREATED, grant_response(rec.payload)))
}

pub(super) async fn get_model_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, grant_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_MODEL_GRANT,
        &grant_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "model grant not found",
    )
    .await?;
    Ok(grant_response(rec.payload))
}

pub(super) async fn patch_model_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, grant_id)): Path<(String, String, String)>,
    Json(patch): Json<Value>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let rec = app
        .platform
        .update_model_grant(&ctx, oid, pid, &grant_id, &patch)
        .await?;
    Ok(grant_response(rec.payload))
}

pub(super) async fn delete_model_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, grant_id)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    app.platform
        .revoke_model_grant(&ctx, oid, pid, &grant_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn provider_view(cfg: &ModelProviderConfig) -> Value {
    let mut value = json!(cfg);
    value["endpoint_path"] = json!(cfg.endpoint_path());
    value
}

fn provider_response(cfg: &ModelProviderConfig) -> Json<Value> {
    let mut value = provider_view(cfg);
    value["model_provider_config"] = value.clone();
    Json(value)
}

pub(super) async fn list_model_providers(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rows = app
        .deps
        .resources
        .list(KIND_MODEL_PROVIDER, Some(&oid.encode()), None, None, false)
        .await?;
    let (rows, next_cursor) = page.take(
        &format!("providers/{oid}"),
        rows,
        |r| (r.created_at, r.id.clone()),
        true,
    )?;
    let data: Vec<_> = rows
        .into_iter()
        .map(|r| ModelProviderConfig::from_row(oid, r).map(|p| provider_view(&p)))
        .collect::<DomainResult<_>>()?;
    Ok(Json(
        json!({"data":data,"model_provider_configs":data,"next_cursor":next_cursor}),
    ))
}

pub(super) async fn get_model_provider(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, pid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let id = PublicId::parse(IdKind::ModelProviderConfig, &pid)?;
    let row = get_scoped_resource(
        &app,
        KIND_MODEL_PROVIDER,
        &id.encode(),
        Some(&oid.encode()),
        None,
        None,
        "model provider config not found",
    )
    .await?;
    Ok(provider_response(&ModelProviderConfig::from_row(oid, row)?))
}

// A catalog failure is a warning once the scoped config is known. In
// particular, never put the provider's raw error page into the API response.
async fn catalog(
    app: &Application,
    ctx: &AuthContext,
    org: PublicId,
    id: PublicId,
) -> ApiResult<Value> {
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        app.platform.discover_models(ctx, org, id),
    )
    .await;
    match result {
        Ok(Ok(models)) => {
            let models: Vec<_> = models
                .into_iter()
                .map(|m| {
                    let mut value = json!(m);
                    value["slug"] = json!(m.id);
                    if let Some(fields) = value.as_object_mut() {
                        fields.retain(|_, v| !v.is_null());
                    }
                    value
                })
                .collect();
            Ok(json!({"status":"ok","models":models}))
        }
        Ok(Err(e))
            if matches!(
                e.code,
                ErrorCode::NotFound | ErrorCode::Forbidden | ErrorCode::Unauthorized
            ) =>
        {
            Err(e.into())
        }
        Ok(Err(e)) => Ok(json!({"status":"failed","error":e.code})),
        Err(_) => Ok(json!({"status":"failed","error":"catalog probe timed out"})),
    }
}

pub(super) async fn create_model_provider(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(fields): Json<Value>,
) -> ApiResult<impl IntoResponse> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let cfg = app.platform.save_provider(&ctx, org, None, &fields).await?;
    let config = provider_view(&cfg);
    let probe = catalog(&app, &ctx, org, cfg.id)
        .await
        .unwrap_or_else(|_| json!({"status":"failed","error":"catalog unavailable"}));
    Ok((
        StatusCode::CREATED,
        Json(json!({"config":config,"model_provider_config":config,"model_catalog":probe})),
    ))
}

pub(super) async fn update_model_provider(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, pid)): Path<(String, String)>,
    Json(fields): Json<Value>,
) -> ApiResult<Json<Value>> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let provider = PublicId::parse(IdKind::ModelProviderConfig, &pid)?;
    let cfg = app
        .platform
        .save_provider(&ctx, org, Some(provider), &fields)
        .await?;
    Ok(provider_response(&cfg))
}

pub(super) async fn get_provider_model_catalog(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, pid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let provider = PublicId::parse(IdKind::ModelProviderConfig, &pid)?;
    Ok(Json(catalog(&app, &ctx, org, provider).await?))
}

pub(super) async fn delete_model_provider(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let provider = PublicId::parse(IdKind::ModelProviderConfig, &mpc_id)?;
    app.platform
        .delete_model_provider(&ctx, oid, provider)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
