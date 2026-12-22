//! Documented webhook scope and OTLP exporter projections with the original
//! envelope fields retained for existing clients.
use super::*;
use cobordum_app::platform_service::OtelExporterOptions;
use cobordum_domain::webhook::WebhookPayloadFormat;
use serde_json::{Value, json};

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Scope {
    #[serde(rename = "type")]
    kind: WebhookScopeType,
    agent_profile_id: Option<PublicId>,
    agent_id: Option<PublicId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateWebhookReq {
    scope: Option<Scope>,
    scope_type: Option<WebhookScopeType>,
    agent_profile_id: Option<PublicId>,
    agent_id: Option<PublicId>,
    url: String,
    event_types: Vec<WebhookEventType>,
    payload_format: Option<WebhookPayloadFormat>,
    signing_secret_id: Option<PublicId>,
}

fn webhook_view(mut value: Value) -> Value {
    let mut scope = json!({"type":value["scope_type"]});
    for key in ["agent_id", "agent_profile_id"] {
        if !value[key].is_null() {
            scope[key] = value[key].clone();
        }
    }
    value["scope"] = scope;
    if value.get("payload_format").is_none() {
        value["payload_format"] = json!("raw");
    }
    value
}

fn exporter_view(mut value: Value) -> Value {
    value["endpoint"] = value["endpoint_url"].clone();
    for key in ["auth_options", "headers", "secret_headers"] {
        if value[key].is_null() {
            value[key] = json!({});
        }
    }
    value
}

#[derive(Deserialize)]
pub(super) struct WebhookFilter {
    scope_type: Option<WebhookScopeType>,
    agent_id: Option<PublicId>,
    agent_profile_id: Option<PublicId>,
}

pub(super) async fn list_event_webhooks(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, project)): Path<(String, String)>,
    Query(page): Query<Page>,
    Query(filter): Query<WebhookFilter>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org)?;
    let pid = PublicId::parse(IdKind::Project, &project)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    filter
        .scope_type
        .unwrap_or(WebhookScopeType::Project)
        .validate(filter.agent_profile_id, filter.agent_id)?;
    let mut rows = app
        .deps
        .resources
        .list(KIND_EVENT_WEBHOOK, Some(&org), Some(&project), None, false)
        .await?;
    if let Some(kind) = filter.scope_type {
        rows.retain(|row| {
            row.payload["scope_type"] == json!(kind)
                && row.payload["agent_id"] == json!(filter.agent_id)
                && row.payload["agent_profile_id"] == json!(filter.agent_profile_id)
        });
    }
    let scope = format!(
        "webhooks/{project}/{:?}/{:?}/{:?}",
        filter.scope_type, filter.agent_id, filter.agent_profile_id
    );
    let (rows, next_cursor) = page.take(&scope, rows, |r| (r.created_at, r.id.clone()), false)?;
    let data: Vec<_> = rows.into_iter().map(|r| webhook_view(r.payload)).collect();
    Ok(list_response("event_webhooks", data, next_cursor))
}

pub(super) async fn create_event_webhook(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, project)): Path<(String, String)>,
    Json(req): Json<CreateWebhookReq>,
) -> ApiResult<impl IntoResponse> {
    let format = req.payload_format.unwrap_or(if req.scope.is_some() {
        WebhookPayloadFormat::Envelope
    } else {
        WebhookPayloadFormat::Raw
    });
    let scope = match (
        req.scope,
        req.scope_type,
        req.agent_profile_id,
        req.agent_id,
    ) {
        (Some(scope), None, None, None) => scope,
        (None, Some(kind), agent_profile_id, agent_id) => Scope {
            kind,
            agent_profile_id,
            agent_id,
        },
        _ => return Err(DomainError::validation("provide one complete webhook scope").into()),
    };
    let wh = app
        .platform
        .create_event_webhook_with_format(
            &ctx,
            PublicId::parse(IdKind::Organization, &org)?,
            PublicId::parse(IdKind::Project, &project)?,
            scope.kind,
            scope.agent_profile_id,
            scope.agent_id,
            &req.url,
            req.event_types,
            req.signing_secret_id,
            format,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        with_alias("event_webhook", webhook_view(json!(wh))),
    ))
}

type DeliveryPath = Path<(String, String, String)>;

async fn load(
    app: &Application,
    ctx: &AuthContext,
    path: DeliveryPath,
    kind: &str,
    action: Action,
) -> DomainResult<StoredResource> {
    let Path((org, project, id)) = path;
    ctx.require_project(
        PublicId::parse(IdKind::Organization, &org)?,
        PublicId::parse(IdKind::Project, &project)?,
        action,
    )?;
    get_scoped_resource(
        app,
        kind,
        &id,
        Some(&org),
        Some(&project),
        None,
        "delivery configuration not found",
    )
    .await
}

pub(super) async fn get_event_webhook(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    path: DeliveryPath,
) -> ApiResult<Json<Value>> {
    let row = load(&app, &ctx, path, KIND_EVENT_WEBHOOK, Action::ProjectRead).await?;
    Ok(with_alias("event_webhook", webhook_view(row.payload)))
}

// Missing preserves the reference. Explicit null clears it.
fn secret_change<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Option<PublicId>>, D::Error> {
    Option::<PublicId>::deserialize(d).map(Some)
}

#[derive(Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct PatchEventWebhookReq {
    scope: Option<Scope>,
    url: Option<String>,
    event_types: Option<Vec<WebhookEventType>>,
    #[serde(default, deserialize_with = "secret_change")]
    signing_secret_id: Option<Option<PublicId>>,
    enabled: Option<bool>,
}

async fn save(
    app: &Application,
    ctx: &AuthContext,
    prior: StoredResource,
    name: String,
    enabled: bool,
    payload: Value,
) -> DomainResult<Value> {
    let mut next = prior.clone();
    next.updated_at = app.deps.clock.now();
    next.state = Some(if enabled { "enabled" } else { "disabled" }.to_owned());
    next.name = Some(name);
    next.payload = payload;
    next.payload["updated_at"] = json!(next.updated_at);
    app.secret_skill_memory
        .save_credential_consumer(ctx, Some(&prior), &next)
        .await?;
    Ok(next.payload)
}

pub(super) async fn patch_event_webhook(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    path: DeliveryPath,
    Json(req): Json<PatchEventWebhookReq>,
) -> ApiResult<Json<Value>> {
    let prior = load(&app, &ctx, path, KIND_EVENT_WEBHOOK, Action::ProjectManage).await?;
    if req == PatchEventWebhookReq::default() {
        return Err(DomainError::validation("empty webhook update").into());
    }
    let mut wh: EventWebhook = serde_json::from_value(prior.payload.clone())
        .map_err(|e| DomainError::internal(e.to_string()))?;
    if let Some(url) = req.url {
        wh.url = url;
    }
    if let Some(events) = req.event_types {
        wh.event_types = events;
    }
    if let Some(scope) = req.scope {
        wh.scope_type = scope.kind;
        wh.agent_profile_id = scope.agent_profile_id;
        wh.agent_id = scope.agent_id;
    }
    if let Some(secret) = req.signing_secret_id {
        wh.signing_secret_id = secret;
    }
    if let Some(enabled) = req.enabled {
        wh.enabled = enabled;
    }
    let value = save(&app, &ctx, prior, wh.url.clone(), wh.enabled, json!(wh)).await?;
    Ok(with_alias("event_webhook", webhook_view(value)))
}

async fn delete(
    app: &Application,
    ctx: &AuthContext,
    Path((org, project, id)): DeliveryPath,
    kind: IdKind,
) -> ApiResult<StatusCode> {
    app.platform
        .delete_delivery_destination(
            ctx,
            PublicId::parse(IdKind::Organization, &org)?,
            PublicId::parse(IdKind::Project, &project)?,
            PublicId::parse(kind, &id)?,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete_event_webhook(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    path: DeliveryPath,
) -> ApiResult<StatusCode> {
    delete(&app, &ctx, path, IdKind::EventWebhook).await
}

async fn exporters(
    app: Application,
    ctx: AuthContext,
    org: String,
    project: Option<String>,
    page: Page,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org)?;
    if let Some(project) = &project {
        ctx.require_project(
            oid,
            PublicId::parse(IdKind::Project, project)?,
            Action::ProjectRead,
        )?;
    } else {
        ctx.require_org(oid, Action::OrgRead)?;
    }
    let mut rows = app
        .deps
        .resources
        .list(
            KIND_OTEL_EXPORTER,
            Some(&org),
            project.as_deref(),
            None,
            false,
        )
        .await?;
    rows.retain(|r| {
        r.project_id
            .as_deref()
            .and_then(|id| PublicId::parse(IdKind::Project, id).ok())
            .is_some_and(|pid| ctx.can_project(oid, pid, Action::ProjectRead))
    });
    let (rows, next_cursor) = page.take(
        &format!("exporters/{org}/{project:?}"),
        rows,
        |r| (r.created_at, r.id.clone()),
        false,
    )?;
    let data: Vec<_> = rows.into_iter().map(|r| exporter_view(r.payload)).collect();
    Ok(list_response("otel_exporters", data, next_cursor))
}

pub(super) async fn list_org_otel_exporters(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org): Path<String>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    exporters(app, ctx, org, None, page).await
}

pub(super) async fn list_project_otel_exporters(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, project)): Path<(String, String)>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    exporters(app, ctx, org, Some(project), page).await
}

pub(super) async fn create_otel_exporter(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, project)): Path<(String, String)>,
    Json(req): Json<OtelExporterOptions>,
) -> ApiResult<impl IntoResponse> {
    let exporter = app
        .platform
        .create_otel_exporter_with_options(
            &ctx,
            PublicId::parse(IdKind::Organization, &org)?,
            PublicId::parse(IdKind::Project, &project)?,
            req,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        with_alias("otel_exporter", exporter_view(json!(exporter))),
    ))
}

pub(super) async fn get_otel_exporter(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    path: DeliveryPath,
) -> ApiResult<Json<Value>> {
    let row = load(&app, &ctx, path, KIND_OTEL_EXPORTER, Action::ProjectRead).await?;
    Ok(with_alias("otel_exporter", exporter_view(row.payload)))
}

#[derive(Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct PatchOtelExporterReq {
    name: Option<String>,
    #[serde(alias = "endpoint")]
    endpoint_url: Option<String>,
    variant: Option<OtelExporterVariant>,
    encoding: Option<OtelExporterEncoding>,
    auth_kind: Option<OtelAuthKind>,
    auth_options: Option<Value>,
    #[serde(default, deserialize_with = "secret_change")]
    credential_secret_id: Option<Option<PublicId>>,
    headers: Option<BTreeMap<String, String>>,
    secret_headers: Option<BTreeMap<String, PublicId>>,
    sample_percent: Option<f64>,
    enabled: Option<bool>,
}

pub(super) async fn patch_otel_exporter(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    path: DeliveryPath,
    Json(req): Json<PatchOtelExporterReq>,
) -> ApiResult<Json<Value>> {
    let prior = load(&app, &ctx, path, KIND_OTEL_EXPORTER, Action::ProjectManage).await?;
    if req == PatchOtelExporterReq::default() {
        return Err(DomainError::validation("empty exporter update").into());
    }
    let mut exp: OtelExporter = serde_json::from_value(prior.payload.clone())
        .map_err(|e| DomainError::internal(e.to_string()))?;
    if let Some(name) = req.name {
        cobordum_domain::identity::validate_indexed_text("OTel exporter name", &name)?;
        exp.name = name.trim().to_owned();
    }
    if let Some(url) = req.endpoint_url {
        exp.endpoint_url = url;
    }
    if let Some(variant) = req.variant {
        exp.variant = variant;
    }
    if let Some(encoding) = req.encoding {
        exp.encoding = encoding;
    }
    if let Some(auth) = req.auth_kind
        && auth != exp.auth_kind
    {
        exp.auth_kind = auth;
        exp.auth_options = None;
    }
    if let Some(options) = req.auth_options {
        exp.auth_options = Some(options);
    }
    if let Some(secret) = req.credential_secret_id {
        exp.credential_secret_id = secret;
    }
    if let Some(headers) = req.headers {
        exp.headers = headers;
    }
    if let Some(headers) = req.secret_headers {
        exp.secret_headers = headers;
    }
    if let Some(sample) = req.sample_percent {
        exp.sample_percent = sample;
    }
    if let Some(enabled) = req.enabled {
        exp.enabled = enabled;
    }
    let value = save(&app, &ctx, prior, exp.name.clone(), exp.enabled, json!(exp)).await?;
    Ok(with_alias("otel_exporter", exporter_view(value)))
}

pub(super) async fn delete_otel_exporter(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    path: DeliveryPath,
) -> ApiResult<StatusCode> {
    delete(&app, &ctx, path, IdKind::OtelExporter).await
}

#[derive(Deserialize)]
pub(super) struct TraceQuery {
    #[serde(default)]
    variant: OtelExporterVariant,
}

pub(super) async fn get_turn_trace(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id, turn_id)): Path<(String, String, String, String)>,
    Query(query): Query<TraceQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    let tid = PublicId::parse(IdKind::AgentTurn, &turn_id)?;
    Ok(Json(
        app.agent_runtime
            .get_turn_trace(&ctx, oid, pid, aid, tid, query.variant)
            .await?,
    ))
}
