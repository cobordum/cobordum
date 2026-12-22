//! Typed budget scopes, tenant-aware usage reports and calendar series.
use super::*;
use axum::extract::RawQuery;
use cobordum_app::platform_service::{SeriesOptions, UsageFilter};
use cobordum_domain::budget::{Budget, BudgetInterval, BudgetScope};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    #[serde(rename = "type")]
    kind: BudgetScope,
    project_id: Option<PublicId>,
    agent_profile_id: Option<PublicId>,
    agent_id: Option<PublicId>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ScopeInput {
    Target(Scope),
    Legacy(BudgetScope),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateBudgetReq {
    scope: ScopeInput,
    interval: BudgetInterval,
    amount_usd: String,
    #[serde(default)]
    reserve_estimated_cost: bool,
    project_id: Option<PublicId>,
    agent_profile_id: Option<PublicId>,
    agent_id: Option<PublicId>,
}

fn view(budget: &Budget, spent: Option<String>) -> Value {
    let mut value = json!(budget);
    let mut target = json!({"type":budget.scope});
    for key in ["project_id", "agent_profile_id", "agent_id"] {
        if let Some(item) = value.as_object_mut().and_then(|v| v.remove(key)) {
            target[key] = item;
        }
    }
    value["scope"] = target;
    if let Some(amount) = spent {
        value["usage"] = json!({"amount_usd":amount});
    }
    value
}

fn response(budget: &Budget, spent: Option<String>) -> Json<Value> {
    let mut value = view(budget, spent);
    value["budget"] = json!(budget);
    Json(value)
}

pub(super) async fn create_budget(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<CreateBudgetReq>,
) -> ApiResult<impl IntoResponse> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let scope = match req.scope {
        ScopeInput::Target(scope) => {
            if scope.kind != BudgetScope::Org && scope.project_id.is_none() {
                return Err(
                    DomainError::validation("project_id is required in this budget scope").into(),
                );
            }
            if req.project_id.is_some() || req.agent_profile_id.is_some() || req.agent_id.is_some()
            {
                return Err(DomainError::validation("duplicate budget scope fields").into());
            }
            scope
        }
        ScopeInput::Legacy(kind) => Scope {
            kind,
            project_id: req.project_id,
            agent_profile_id: req.agent_profile_id,
            agent_id: req.agent_id,
        },
    };
    let budget = app
        .platform
        .create_budget(
            &ctx,
            org,
            scope.kind,
            scope.project_id,
            scope.agent_profile_id,
            scope.agent_id,
            req.interval,
            &req.amount_usd,
            req.reserve_estimated_cost,
        )
        .await?;
    Ok((StatusCode::CREATED, response(&budget, None)))
}

#[derive(Deserialize)]
pub(super) struct BudgetList {
    limit: Option<usize>,
    cursor: Option<String>,
    scope_type: Option<BudgetScope>,
    project_id: Option<PublicId>,
    agent_profile_id: Option<PublicId>,
    agent_id: Option<PublicId>,
}

pub(super) async fn list_budgets(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Query(q): Query<BudgetList>,
) -> ApiResult<Json<Value>> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let target = (q.project_id, q.agent_profile_id, q.agent_id);
    let valid = match (q.scope_type, target) {
        (None | Some(BudgetScope::Org), (None, None, None)) => true,
        (Some(BudgetScope::Project), (Some(p), None, None)) => p.kind() == IdKind::Project,
        (Some(BudgetScope::Profile), (Some(p), Some(id), None)) => {
            p.kind() == IdKind::Project && id.kind() == IdKind::AgentProfile
        }
        (Some(BudgetScope::Agent), (Some(p), None, Some(id))) => {
            p.kind() == IdKind::Project && id.kind() == IdKind::Agent
        }
        _ => false,
    };
    if !valid {
        return Err(DomainError::validation(
            "budget filters require a matching scope_type and IDs",
        )
        .into());
    }
    let mut budgets = app.platform.budgets_with_usage(&ctx, org, None).await?;
    if let Some(kind) = q.scope_type {
        budgets.retain(|(b, _)| {
            b.scope == kind && (b.project_id, b.agent_profile_id, b.agent_id) == target
        });
    }
    let scope = format!("budgets/{org}/{:?}/{:?}", q.scope_type, target);
    let (page, cursor) = Page::from_query(q.limit, q.cursor).take(
        &scope,
        budgets,
        |(b, _)| (b.created_at, b.id.encode()),
        false,
    )?;
    let mut data = Vec::new();
    let mut legacy = Vec::new();
    for (b, cost) in page {
        data.push(view(&b, Some(cost.to_string())));
        legacy.push(b);
    }
    Ok(Json(
        json!({"data":data,"next_cursor":cursor,"budgets":legacy}),
    ))
}

pub(super) async fn get_budget(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let id = PublicId::parse(IdKind::Budget, &id)?;
    let (budget, spent) = app
        .platform
        .budgets_with_usage(&ctx, org, Some(id))
        .await?
        .pop()
        .ok_or_else(|| DomainError::not_found("budget not found"))?;
    Ok(response(&budget, Some(spent.to_string())))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PatchBudgetReq {
    amount_usd: Option<String>,
    reserve_estimated_cost: Option<bool>,
}

pub(super) async fn patch_budget(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, id)): Path<(String, String)>,
    Json(req): Json<PatchBudgetReq>,
) -> ApiResult<Json<Value>> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let id = PublicId::parse(IdKind::Budget, &id)?;
    let budget = app
        .platform
        .update_budget(
            &ctx,
            org,
            id,
            req.amount_usd.as_deref(),
            req.reserve_estimated_cost,
        )
        .await?;
    Ok(response(&budget, None))
}

pub(super) async fn delete_budget(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let id = PublicId::parse(IdKind::Budget, &id)?;
    app.platform.delete_budget(&ctx, org, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn parse<T: DeserializeOwned>(field: &str, value: &str) -> DomainResult<T> {
    serde_json::from_value(json!(value))
        .map_err(|_| DomainError::validation(format!("invalid usage {field}")))
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum ReportScope {
    Org,
    Series,
    Project,
    Profile,
    Agent,
}

/// OpenAPI form-style arrays use repeated query fields. Also accept
/// comma-separated filters from older clients, without ignoring duplicates
/// of singleton parameters or silently widening the result.
fn filters(raw: Option<String>, scope: ReportScope) -> DomainResult<(UsageFilter, SeriesOptions)> {
    let mut query = UsageFilter::default();
    let mut options = SeriesOptions::default();
    let mut singles = std::collections::BTreeSet::new();
    let series = scope == ReportScope::Series;
    for (key, value) in url::form_urlencoded::parse(raw.as_deref().unwrap_or_default().as_bytes()) {
        let field = match key.as_ref() {
            "start" if series => "since",
            "end" if series => "until",
            s => s,
        };
        let list = match field {
            "include_project_ids" if scope == ReportScope::Org => {
                Some((&mut query.include_projects, IdKind::Project))
            }
            "exclude_project_ids" if scope == ReportScope::Org => {
                Some((&mut query.exclude_projects, IdKind::Project))
            }
            "project_ids" if series => Some((&mut query.include_projects, IdKind::Project)),
            "agent_profile_ids" if series => Some((&mut query.profiles, IdKind::AgentProfile)),
            _ => None,
        };
        if let Some((ids, kind)) = list {
            for id in value.split(',') {
                if ids.len() >= 100 {
                    return Err(DomainError::validation("usage filter exceeds 100 IDs"));
                }
                ids.push(PublicId::parse(kind, id)?);
            }
            continue;
        }
        if !singles.insert(field.to_owned()) {
            return Err(DomainError::validation(format!(
                "duplicate usage parameter {field}"
            )));
        }
        match field {
            "since" => query.since = Some(parse(field, &value)?),
            "until" => query.until = Some(parse(field, &value)?),
            "include_subagents"
                if matches!(
                    scope,
                    ReportScope::Profile | ReportScope::Agent | ReportScope::Series
                ) =>
            {
                query.include_subagents = value
                    .parse()
                    .map_err(|_| DomainError::validation("invalid include_subagents"))?
            }
            "metric" if series => options.metric = parse(field, &value)?,
            "interval" if series => options.interval = Some(parse(field, &value)?),
            "timezone" if series && value.len() <= 64 => {
                options.timezone = Some(value.into_owned())
            }
            "group_by" if series => options.group_by = Some(parse(field, &value)?),
            "group_limit" if series => {
                options.group_limit = Some(
                    value
                        .parse()
                        .map_err(|_| DomainError::validation("invalid group_limit"))?,
                )
            }
            _ => {
                return Err(DomainError::validation(format!(
                    "unsupported usage parameter {field}"
                )));
            }
        }
    }
    Ok((query, options))
}

pub(super) async fn get_org_usage(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<Value>> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let (filter, _) = filters(raw, ReportScope::Org)?;
    Ok(Json(app.platform.usage_report(&ctx, org, &filter).await?))
}

pub(super) async fn get_org_usage_timeseries(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<Value>> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let (filter, opts) = filters(raw, ReportScope::Series)?;
    Ok(Json(
        app.platform.usage_series(&ctx, org, &filter, &opts).await?,
    ))
}

pub(super) async fn get_project_usage(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, pid)): Path<(String, String)>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<Value>> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let project = PublicId::parse(IdKind::Project, &pid)?;
    let (mut filter, _) = filters(raw, ReportScope::Project)?;
    filter.include_projects.push(project);
    Ok(Json(app.platform.usage_report(&ctx, org, &filter).await?))
}

pub(super) async fn get_profile_usage(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, pid, profile_id)): Path<(String, String, String)>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<Value>> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let project = PublicId::parse(IdKind::Project, &pid)?;
    let profile = PublicId::parse(IdKind::AgentProfile, &profile_id)?;
    let (mut filter, _) = filters(raw, ReportScope::Profile)?;
    filter.include_projects.push(project);
    filter.profiles.push(profile);
    Ok(Json(app.platform.usage_report(&ctx, org, &filter).await?))
}

pub(super) async fn get_agent_usage(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, pid, agent_id)): Path<(String, String, String)>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<Value>> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let project = PublicId::parse(IdKind::Project, &pid)?;
    let (mut filter, _) = filters(raw, ReportScope::Agent)?;
    filter.include_projects.push(project);
    filter.agent = Some(PublicId::parse(IdKind::Agent, &agent_id)?);
    Ok(Json(app.platform.usage_report(&ctx, org, &filter).await?))
}
