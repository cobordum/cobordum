//! Canonical machine responses and scoped cursor lists. Request normalization
//! and all mutations are shared with the MCP implementation.
use super::*;
use cobordum_app::auth_org_service::KIND_DAEMON_TOKEN;
use cobordum_app::platform_service::{
    daemon_token_view, machine_detail, machine_grant_view, machine_summary,
};
use cobordum_domain::machine::{Machine, MachineKind, MachinePool};
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MachineQuery {
    name: Option<String>,
    sort: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
    source_kind: Option<MachineKind>,
    machine_pool_id: Option<String>,
}

fn pool_id(s: &str) -> DomainResult<PublicId> {
    PublicId::parse(IdKind::MachinePool, s)
}
fn org_id(s: &str) -> DomainResult<PublicId> {
    PublicId::parse(IdKind::Organization, s)
}
fn machine_id(s: &str) -> DomainResult<PublicId> {
    PublicId::parse(IdKind::Machine, s)
}

fn status(created: bool) -> StatusCode {
    if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    }
}

fn display_name(v: &Value) -> &str {
    v["display_name"]
        .as_str()
        .or_else(|| v["name"].as_str())
        .or_else(|| v.pointer("/machine/display_name").and_then(Value::as_str))
        .or_else(|| v.pointer("/machine_pool/name").and_then(Value::as_str))
        .unwrap_or_default()
}

impl MachineQuery {
    fn page(
        self,
        kind: &str,
        org: PublicId,
        scope: Option<PublicId>,
        mut rows: Vec<Value>,
    ) -> DomainResult<Json<Value>> {
        let pool = self.machine_pool_id.as_deref().map(pool_id).transpose()?;
        if self.source_kind.is_some() && kind != KIND_MACHINE
            || pool.is_some() && !matches!(kind, KIND_POOL_GRANT | KIND_MACHINE)
            || kind == KIND_DAEMON_TOKEN && (self.name.is_some() || self.sort.is_some())
        {
            return Err(DomainError::validation(
                "filter is unavailable on this list",
            ));
        }
        let mut page = Page::from_query(self.limit, self.cursor);
        page.name = self.name;
        page.sort = self.sort;
        if page
            .name
            .as_ref()
            .is_some_and(|s| !(1..=200).contains(&s.chars().count()))
        {
            return Err(DomainError::validation(
                "name filter must contain 1 to 200 characters",
            ));
        }
        let sort = page.sort.as_deref().unwrap_or("-created_at");
        let descending = sort.starts_with('-');
        let field = sort.strip_prefix('-').unwrap_or(sort);
        if !matches!(field, "name" | "updated_at" | "created_at") {
            return Err(DomainError::validation("invalid machine list sort"));
        }
        rows.retain(|v| {
            page.name
                .as_ref()
                .is_none_or(|n| page::name_matches(n, display_name(v)))
                && self
                    .source_kind
                    .is_none_or(|source| v["source_kind"] == json!(source))
                && (kind != KIND_POOL_GRANT
                    || pool.is_none_or(|id| v["grant"]["machine_pool_id"] == id.encode()))
        });
        let query = format!("{kind}/{org}/{scope:?}/{pool:?}/{:?}", self.source_kind);
        let (data, next_cursor) = page.take(
            &query,
            rows,
            |v| {
                let record = v.get("grant").unwrap_or(v);
                let key = if field == "name" {
                    display_name(v).to_lowercase()
                } else {
                    record[field]
                        .as_str()
                        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                        .map(|t| {
                            t.to_utc()
                                .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
                        })
                        .unwrap_or_default()
                };
                (key, record["id"].as_str().unwrap_or_default().to_owned())
            },
            descending,
        )?;
        Ok(Json(json!({"data":data,"next_cursor":next_cursor})))
    }
}

async fn visible(
    app: &Application,
    ctx: &AuthContext,
    org: PublicId,
    project: Option<PublicId>,
    query: MachineQuery,
) -> ApiResult<Json<Value>> {
    let pool = query.machine_pool_id.as_deref().map(pool_id).transpose()?;
    let rows = app
        .platform
        .visible_machines(ctx, org, project, pool)
        .await?;
    Ok(query.page(KIND_MACHINE, org, project, rows)?)
}

pub(super) async fn list_org_machines(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org): Path<String>,
    Query(q): Query<MachineQuery>,
) -> ApiResult<Json<Value>> {
    visible(&app, &ctx, org_id(&org)?, None, q).await
}

pub(super) async fn list_project_machines(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
    Query(q): Query<MachineQuery>,
) -> ApiResult<Json<Value>> {
    let (org, project) = scope(&path)?;
    visible(&app, &ctx, org, Some(project), q).await
}

async fn enroll(
    app: &Application,
    ctx: &AuthContext,
    org: PublicId,
    body: &Value,
    connect: bool,
    key: Option<&str>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    // Legacy callers sent "name" to /machines and expect immediate enrollment.
    let legacy = body.get("name").is_some();
    let result = app
        .platform
        .register_machine_with_key(ctx, org, body, connect || legacy, key)
        .await?;
    let view = if let Some((raw, record)) = result.token {
        if legacy {
            json!({"machine":result.machine,"daemon_token_id":record["id"],"daemon_token":raw,
                "token_record":record,"project_grants":result.project_grants})
        } else {
            json!({"machine":machine_detail(&result.machine),"token":raw,"token_record":record,"project_grants":result.project_grants})
        }
    } else {
        machine_detail(&result.machine)
    };
    Ok((status(result.created), Json(view)))
}

pub(super) async fn create_machine(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    enroll(
        &app,
        &ctx,
        org_id(&org)?,
        &body,
        false,
        idempotency_key(&headers)?,
    )
    .await
}

pub(super) async fn connect_machine(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    enroll(
        &app,
        &ctx,
        org_id(&org)?,
        &body,
        true,
        idempotency_key(&headers)?,
    )
    .await
}

pub(super) async fn get_machine(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, mid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let machine = app
        .platform
        .machine_by_id(&ctx, org_id(&org)?, machine_id(&mid)?)
        .await?;
    let mut view = machine_detail(&machine);
    if let Some(failure) = app
        .deps
        .resources
        .list(KIND_DAEMON_FAILURE, Some(&org), None, Some(&mid), false)
        .await?
        .into_iter()
        .max_by_key(|r| (r.updated_at, r.id.clone()))
    {
        let reason = &failure.payload;
        let stage = reason["code"]
            .as_str()
            .filter(|stage| failure_stage(stage))
            .unwrap_or("daemon_runtime");
        let details = &reason["details"];
        let tail = details["output_tail"]
            .as_str()
            .or_else(|| reason["message"].as_str())
            .unwrap_or_default();
        let start = tail
            .char_indices()
            .rev()
            .nth(8191)
            .map_or(0, |(index, _)| index);
        let mut report = json!({"stage":stage,"output_tail":&tail[start..],"reported_at":failure.updated_at,
            "output_truncated":start!=0||details["output_truncated"]==true});
        for key in ["daemon_version", "target_version"] {
            if details[key].is_string() {
                report[key] = details[key].clone();
            }
        }
        if details["exit_status"].is_i64() {
            report["exit_status"] = details["exit_status"].clone();
        }
        view["failure_report"] = report;
    }
    Ok(Json(view))
}

pub(super) async fn patch_machine(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, mid)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    Ok(Json(machine_detail(
        &app.platform
            .update_machine(&ctx, org_id(&org)?, machine_id(&mid)?, &body)
            .await?,
    )))
}

pub(super) async fn delete_machine(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, mid)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    app.platform
        .delete_machine(&ctx, org_id(&org)?, machine_id(&mid)?)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn list_daemon_tokens(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, mid)): Path<(String, String)>,
    Query(q): Query<MachineQuery>,
) -> ApiResult<Json<Value>> {
    let oid = org_id(&org)?;
    let id = machine_id(&mid)?;
    ctx.require_org(oid, Action::MachineManage)?;
    if app.platform.machine_by_id(&ctx, oid, id).await?.kind != MachineKind::Byo {
        return Err(DomainError::not_found("BYO machine not found").into());
    }
    let tokens = app
        .deps
        .resources
        .list(KIND_DAEMON_TOKEN, Some(&org), None, Some(&mid), false)
        .await?;
    Ok(q.page(
        KIND_DAEMON_TOKEN,
        oid,
        Some(id),
        tokens.iter().map(daemon_token_view).collect(),
    )?)
}

pub(super) async fn create_daemon_token(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, mid)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if idempotency_key(&headers)?.is_some() {
        return Err(DomainError::validation("token issuance cannot be replayed").into());
    }
    let body = if body.is_empty() {
        json!({})
    } else {
        if !has_media_type(&headers, "application/json") {
            return Err(DomainError::new(ErrorCode::UnsupportedMediaType, "expected JSON").into());
        }
        serde_json::from_slice(&body).map_err(|_| DomainError::validation("invalid JSON"))?
    };
    let (raw, record) = app
        .platform
        .issue_daemon_token(&ctx, org_id(&org)?, machine_id(&mid)?, &body)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"token":raw,"token_record":record})),
    ))
}

pub(super) async fn revoke_daemon_token(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, mid, tid)): Path<(String, String, String)>,
) -> ApiResult<Json<Value>> {
    let mid = machine_id(&mid)?;
    let (closed, token) = app
        .platform
        .revoke_daemon_token(&ctx, org_id(&org)?, mid, &tid)
        .await?;
    if let Some(runtime) = closed {
        global_daemon_ws_hub().unregister(runtime, mid);
    }
    Ok(Json(token))
}

pub(super) async fn list_machine_pools(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org): Path<String>,
    Query(q): Query<MachineQuery>,
) -> ApiResult<Json<Value>> {
    let org = org_id(&org)?;
    let rows = app.platform.pool_views(&ctx, org, None).await?;
    Ok(q.page(KIND_MACHINE_POOL, org, None, rows)?)
}

pub(super) async fn create_machine_pool(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (pool, created) = app
        .platform
        .write_pool_with_status(&ctx, org_id(&org)?, None, &body)
        .await?;
    let view = if body.get("max_total_machines").is_none() {
        json!({"machine_pool":pool})
    } else {
        json!(pool)
    };
    Ok((status(created), Json(view)))
}

pub(super) async fn check_pool_connection(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    match app
        .platform
        .check_machine_pool(&ctx, org_id(&org)?, &body)
        .await
    {
        Ok(()) => Ok(StatusCode::NO_CONTENT.into_response()),
        Err(err)
            if matches!(
                err.code,
                ErrorCode::Unprocessable | ErrorCode::UpstreamUnavailable
            ) =>
        {
            Ok((
                if err.code == ErrorCode::Unprocessable {
                    StatusCode::UNPROCESSABLE_ENTITY
                } else {
                    StatusCode::FAILED_DEPENDENCY
                },
                Json(json!({"error":err.message,"code":err.code})),
            )
                .into_response())
        }
        Err(err) => Err(err.into()),
    }
}

pub(super) async fn get_machine_pool(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, pool)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        app.platform
            .pool_views(&ctx, org_id(&org)?, Some(pool_id(&pool)?))
            .await?
            .pop()
            .ok_or_else(|| DomainError::not_found("machine pool not found"))?,
    ))
}

pub(super) async fn update_machine_pool(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, pool)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    Ok(Json(json!(
        app.platform
            .write_pool(&ctx, org_id(&org)?, Some(pool_id(&pool)?), &body)
            .await?
    )))
}

pub(super) async fn delete_machine_pool(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, pool)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    app.platform
        .delete_machine_pool(&ctx, org_id(&org)?, pool_id(&pool)?)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn direct_machine(row: &StoredResource, org: PublicId) -> DomainResult<Machine> {
    let missing = || DomainError::not_found("granted machine not found");
    let m: Machine = serde_json::from_value(row.payload.clone()).map_err(|_| missing())?;
    if m.org_id != org || m.kind != MachineKind::Byo || m.id.encode() != row.id {
        return Err(missing());
    }
    Ok(m)
}

fn required_id(body: &Value, key: &str, kind: IdKind) -> DomainResult<PublicId> {
    let id = body[key]
        .as_str()
        .ok_or_else(|| DomainError::validation(format!("{key} is required")))?;
    PublicId::parse(kind, id)
}

async fn grant_detail(
    app: &Application,
    org: PublicId,
    row: &StoredResource,
) -> DomainResult<Json<Value>> {
    let grant = machine_grant_view(row)?;
    if row.kind == KIND_POOL_GRANT {
        return Ok(Json(grant));
    }
    let id = required_id(&grant, "machine_id", IdKind::Machine)?;
    let target = get_scoped_resource(
        app,
        KIND_MACHINE,
        &id.encode(),
        Some(&org.encode()),
        None,
        None,
        "granted machine not found",
    )
    .await?;
    Ok(Json(
        json!({"grant":grant,"machine":machine_detail(&direct_machine(&target,org)?)}),
    ))
}

async fn grants(
    app: &Application,
    ctx: &AuthContext,
    path: (String, String),
    q: MachineQuery,
    kind: &str,
) -> ApiResult<Json<Value>> {
    let (org, project) = scope(&path)?;
    ctx.require_project(org, project, Action::ProjectRead)?;
    let rows = app
        .deps
        .resources
        .list(kind, Some(&path.0), Some(&path.1), None, false)
        .await?;
    let target_kind = if kind == KIND_POOL_GRANT {
        KIND_MACHINE_POOL
    } else {
        KIND_MACHINE
    };
    let targets = app
        .deps
        .resources
        .list(target_kind, Some(&path.0), None, None, false)
        .await?
        .into_iter()
        .map(|r| (r.id.clone(), r))
        .collect::<BTreeMap<_, _>>();
    let mut list = Vec::new();
    for row in rows {
        if row.payload["source_kind"] == "pool" {
            continue;
        }
        let Some(target) = row.parent_id.as_ref().and_then(|id| targets.get(id)) else {
            continue;
        };
        let grant = machine_grant_view(&row)?;
        if kind == KIND_POOL_GRANT {
            let pool: MachinePool = serde_json::from_value(target.payload.clone())
                .map_err(|_| DomainError::conflict("invalid granted machine pool"))?;
            if pool.org_id != org || pool.id.encode() != target.id {
                continue;
            }
            list.push(json!({"grant":grant,"machine_pool":{
                "id":pool.id,"org_id":pool.org_id,"name":pool.name,"management_kind":pool.settings.management_kind,
                "description":pool.settings.description,"provider":pool.provider,"created_at":pool.created_at,
                "updated_at":pool.updated_at}}));
        } else {
            list.push(
                json!({"grant":grant,"machine":machine_summary(&direct_machine(target,org)?)}),
            );
        }
    }
    Ok(q.page(kind, org, Some(project), list)?)
}

async fn get_grant(
    app: &Application,
    ctx: &AuthContext,
    (org, project, id): (String, String, String),
    kind: &str,
) -> ApiResult<Json<Value>> {
    let oid = org_id(&org)?;
    let pid = PublicId::parse(IdKind::Project, &project)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    PublicId::parse(
        if kind == KIND_POOL_GRANT {
            IdKind::ProjectMachinePoolGrant
        } else {
            IdKind::ProjectMachineGrant
        },
        &id,
    )?;
    let row = get_scoped_resource(
        app,
        kind,
        &id,
        Some(&org),
        Some(&project),
        None,
        "grant not found",
    )
    .await?;
    Ok(grant_detail(app, oid, &row).await?)
}

async fn remove_grant(
    app: &Application,
    ctx: &AuthContext,
    (org, project, id): (String, String, String),
    kind: &str,
) -> ApiResult<StatusCode> {
    app.platform
        .revoke_machine_grant(
            ctx,
            org_id(&org)?,
            PublicId::parse(IdKind::Project, &project)?,
            kind,
            &id,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn list_machine_grants(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
    Query(q): Query<MachineQuery>,
) -> ApiResult<Json<Value>> {
    grants(&app, &ctx, path, q, KIND_MACHINE_GRANT).await
}

pub(super) async fn create_machine_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (org, pid) = scope(&path)?;
    let mid = required_id(&body, "machine_id", IdKind::Machine)?;
    let (row, created) = app
        .platform
        .grant_machine_with_key(&ctx, org, pid, mid, body, idempotency_key(&headers)?)
        .await?;
    Ok((status(created), grant_detail(&app, org, &row).await?))
}

pub(super) async fn get_machine_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String)>,
) -> ApiResult<Json<Value>> {
    get_grant(&app, &ctx, path, KIND_MACHINE_GRANT).await
}

pub(super) async fn delete_machine_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    remove_grant(&app, &ctx, path, KIND_MACHINE_GRANT).await
}

pub(super) async fn list_pool_grants(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
    Query(q): Query<MachineQuery>,
) -> ApiResult<Json<Value>> {
    grants(&app, &ctx, path, q, KIND_POOL_GRANT).await
}

pub(super) async fn create_pool_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (org, pid) = scope(&path)?;
    let pool = required_id(&body, "machine_pool_id", IdKind::MachinePool)?;
    let (row, created) = app
        .platform
        .grant_machine_with_key(&ctx, org, pid, pool, body, idempotency_key(&headers)?)
        .await?;
    Ok((status(created), Json(machine_grant_view(&row)?)))
}

pub(super) async fn patch_pool_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, project, id)): Path<(String, String, String)>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        app.platform
            .edit_pool_grant(
                &ctx,
                org_id(&org)?,
                PublicId::parse(IdKind::Project, &project)?,
                &id,
                &body,
            )
            .await?,
    ))
}

pub(super) async fn get_pool_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String)>,
) -> ApiResult<Json<Value>> {
    get_grant(&app, &ctx, path, KIND_POOL_GRANT).await
}

pub(super) async fn delete_pool_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    remove_grant(&app, &ctx, path, KIND_POOL_GRANT).await
}
