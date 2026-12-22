//! Cron management and manual admission. The application layer shares the
//! transaction and occurrence handling with the maintenance runner.
use super::*;
use cobordum_app::platform_service::{CronDraft, CronPatch, CronRun, CronSnapshot};
use cobordum_domain::cron::CronTriggerTarget;
use serde_json::{Value, json};

#[derive(Deserialize)]
pub(super) struct CronList {
    limit: Option<usize>,
    cursor: Option<String>,
    name: Option<String>,
    sort: Option<String>,
    agent_id: Option<String>,
    agent_profile_id: Option<String>,
    integration_id: Option<String>,
}

fn identity((o, p, c): (String, String, String)) -> DomainResult<(PublicId, PublicId, PublicId)> {
    let (org, project) = scope(&(o, p))?;
    Ok((org, project, PublicId::parse(IdKind::CronTrigger, &c)?))
}

async fn response(
    app: &Application,
    ctx: &AuthContext,
    entry: &CronSnapshot,
    nested_alias: bool,
) -> DomainResult<Value> {
    let mut value = json!(entry.trigger);
    // Previous releases exposed the native domain shape and its schedule
    // field in a nested envelope. Keep a single non-recursive alias.
    if nested_alias {
        value["cron_trigger"] = value.clone();
    }
    value["cron"] = json!(entry.trigger.schedule);
    value["last_run"] = json!(app.platform.cron_last_run(ctx, entry).await?);
    if let Some(report) = &entry.trigger.failure_report
        && report.get("failed_at").is_none()
    {
        let code = report
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("Unknown");
        value["failure_report"] = json!({
            "code":code,
            "message":report["error"].as_str().unwrap_or("Cron trigger failed"),
            "will_retry":matches!(code,"AgentBacklogFull"|"InternalError"),
            "failed_at":report.get("at").cloned().unwrap_or_else(||json!(entry.trigger.updated_at)),
        });
    }
    Ok(value)
}

pub(super) async fn list_cron_triggers(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String)>,
    Query(q): Query<CronList>,
) -> ApiResult<Json<Value>> {
    let (org, project) = scope(&ids)?;
    let parse = |kind, s: Option<String>| s.map(|s| PublicId::parse(kind, &s)).transpose();
    let agent = parse(IdKind::Agent, q.agent_id)?;
    let profile = parse(IdKind::AgentProfile, q.agent_profile_id)?;
    let integration = parse(IdKind::Integration, q.integration_id)?;
    if q.name
        .as_ref()
        .is_some_and(|s| !(1..=200).contains(&s.chars().count()))
    {
        return Err(DomainError::validation("name filter length must be 1..=200").into());
    }
    let sort = q.sort.as_deref().unwrap_or("-created_at");
    let field = sort.strip_prefix('-').unwrap_or(sort);
    if !matches!(field, "name" | "created_at" | "updated_at") {
        return Err(DomainError::validation("invalid cron sort").into());
    }
    let rows = app
        .platform
        .list_crons(&ctx, org, project)
        .await?
        .into_iter()
        .filter(|row| {
            let t = &row.trigger;
            let (a, p, i) = match t.target {
                CronTriggerTarget::Agent { agent_id, .. } => (Some(agent_id), None, None),
                CronTriggerTarget::Profile {
                    agent_profile_id, ..
                } => (None, Some(agent_profile_id), None),
                CronTriggerTarget::Integration { integration_id, .. } => {
                    (None, None, Some(integration_id))
                }
            };
            q.name
                .as_deref()
                .is_none_or(|s| page::name_matches(s, &t.name))
                && (agent.is_none() || agent == a)
                && (profile.is_none() || profile == p)
                && (integration.is_none() || integration == i)
        })
        .collect();
    let filter = json!([
        "crons",
        org,
        project,
        agent,
        profile,
        integration,
        q.name,
        sort
    ])
    .to_string();
    let page = Page::from_query(q.limit, q.cursor);
    let (page, next) = page.take(
        &filter,
        rows,
        |row| {
            let t = &row.trigger;
            (
                if field == "name" {
                    Some(t.name.clone())
                } else {
                    None
                },
                match field {
                    "created_at" => Some(t.created_at),
                    "updated_at" => Some(t.updated_at),
                    _ => None,
                },
                t.id.encode(),
            )
        },
        sort.starts_with('-'),
    )?;
    let mut data = Vec::with_capacity(page.len());
    for row in &page {
        data.push(response(&app, &ctx, row, false).await?);
    }
    let legacy: Vec<_> = page.into_iter().map(|row| row.trigger).collect();
    Ok(Json(
        json!({"data":data,"next_cursor":next,"cron_triggers":legacy}),
    ))
}

pub(super) async fn create_cron_trigger(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String)>,
    headers: HeaderMap,
    Json(draft): Json<CronDraft>,
) -> ApiResult<impl IntoResponse> {
    let (org, project) = scope(&ids)?;
    let (entry, created) = app
        .platform
        .save_cron(&ctx, org, project, draft, idempotency_key(&headers)?)
        .await?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(response(&app, &ctx, &entry, true).await?)))
}

pub(super) async fn get_cron_trigger(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String, String)>,
) -> ApiResult<Json<Value>> {
    let (org, project, id) = identity(ids)?;
    let entry = app.platform.get_cron(&ctx, org, project, id).await?;
    Ok(Json(response(&app, &ctx, &entry, true).await?))
}

pub(super) async fn patch_cron_trigger(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String, String)>,
    Json(patch): Json<CronPatch>,
) -> ApiResult<Json<Value>> {
    let (org, project, id) = identity(ids)?;
    let entry = app
        .platform
        .update_cron(&ctx, org, project, id, patch)
        .await?;
    Ok(Json(response(&app, &ctx, &entry, true).await?))
}

pub(super) async fn delete_cron_trigger(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let (org, project, id) = identity(ids)?;
    app.platform.delete_cron(&ctx, org, project, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn run_cron_trigger(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String, String)>,
    headers: HeaderMap,
) -> ApiResult<Json<CronRun>> {
    let (org, project, id) = identity(ids)?;
    Ok(Json(
        app.platform
            .run_cron(&ctx, org, project, id, idempotency_key(&headers)?)
            .await?,
    ))
}
