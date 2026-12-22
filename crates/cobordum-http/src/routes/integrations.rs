//! Integration setup, subscriptions and repository discovery.
use super::*;
use cobordum_app::platform_service::IntegrationCredential;
use cobordum_domain::integration::GitHubRepository;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateIntegrationReq {
    name: String,
    #[serde(alias = "integration_kind")]
    kind: IntegrationKind,
    #[serde(default)]
    settings: serde_json::Value,
}

pub(super) async fn list_integration_definitions(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    Ok(Json(app.platform.integration_definitions()))
}

fn integration_view(mut integration: Integration) -> Value {
    // Do not expose credentials embedded in historical settings, even through
    // the compatibility envelope or list responses.
    if let Some(settings) = integration.settings.as_object_mut() {
        settings.retain(|name, _| {
            !Integration::CREDENTIAL_FIELDS
                .iter()
                .any(|key| key.eq_ignore_ascii_case(name))
                && !matches!(name.as_str(), "configured_by_user_id" | "approvers_user_id")
        });
    }
    let mut value = json!(integration);
    if let Some(map) = value.as_object_mut() {
        map.remove("approvers_user_id");
    }
    value["integration_kind"] = json!(integration.kind);
    value["state"] = json!(if integration.enabled && integration.connected {
        "active"
    } else {
        "disconnected"
    });
    value["capabilities"] = integration.kind.capabilities();
    value["provider_config"] = json!({});
    value["provider_agent_display_name"] = json!(
        integration.settings["provider_agent_display_name"]
            .as_str()
            .map(str::trim)
            .filter(|s| s.len() <= 512)
            .unwrap_or_default()
    );
    if integration.kind == IntegrationKind::DiscordThread
        && integration.settings["public_key"].is_string()
    {
        value["provider_config"]["public_key"] = integration.settings["public_key"].clone();
    }
    value
}

fn integration_response(integration: Integration) -> Json<Value> {
    with_alias("integration", integration_view(integration))
}

async fn integrations_page(
    app: Application,
    ctx: AuthContext,
    org: String,
    project: Option<String>,
    page: Page,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org)?;
    if let Some(pid) = &project {
        ctx.require_project(
            oid,
            PublicId::parse(IdKind::Project, pid)?,
            Action::ProjectRead,
        )?;
    } else {
        ctx.require_org(oid, Action::OrgRead)?;
    }
    let mut rows = app
        .deps
        .resources
        .list(
            KIND_INTEGRATION,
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
    page.validate_name()?;
    rows.retain(|row| page.matches_name(row.name.as_deref().unwrap_or_default()));
    let (page, next_cursor) = page.take(
        &format!("integrations/{org}/{project:?}"),
        rows,
        |r| (r.created_at, r.id.clone()),
        true,
    )?;
    let data = page
        .into_iter()
        .map(|r| serde_json::from_value(r.payload).map(integration_view))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| DomainError::internal(e.to_string()))?;
    Ok(list_response("integrations", data, next_cursor))
}

pub(super) async fn list_org_integrations(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org): Path<String>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    integrations_page(app, ctx, org, None, page).await
}

pub(super) async fn list_project_integrations(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, project)): Path<(String, String)>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    integrations_page(app, ctx, org, Some(project), page).await
}

pub(super) async fn create_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<CreateIntegrationReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let itg = app
        .platform
        .create_integration(&ctx, oid, pid, &req.name, req.kind, req.settings)
        .await?;
    Ok((StatusCode::CREATED, integration_response(itg)))
}

pub(super) async fn get_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_INTEGRATION,
        &iid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "integration not found",
    )
    .await?;
    Ok(integration_response(
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?,
    ))
}

#[derive(Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct PatchIntegrationReq {
    name: Option<String>,
    enabled: Option<bool>,
    settings: Option<serde_json::Value>,
    credential_secret_id: Option<String>,
}

pub(super) async fn update_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
    body: Option<Json<PatchIntegrationReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    if req == PatchIntegrationReq::default() {
        return Err(DomainError::validation("empty integration update").into());
    }
    let mut rec = get_scoped_resource(
        &app,
        KIND_INTEGRATION,
        &iid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "integration not found",
    )
    .await?;
    let prior = rec.clone();
    let mut itg: Integration =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if req.name.is_some_and(|name| name.trim() != itg.name) {
        return Err(DomainError::validation("integration name is immutable").into());
    }
    if let Some(en) = req.enabled {
        itg.enabled = en;
    }
    if let Some(settings) = req.settings {
        let settings = app
            .platform
            .integration_settings(&ctx, itg.kind, settings)?;
        itg.approvers_user_id = settings
            .get("allowed_approver_ids")
            .map(|_| ctx.principal_id);
        itg.settings = settings;
    }
    if let Some(ref sec_s) = req.credential_secret_id {
        let sec_id = PublicId::parse(IdKind::Secret, sec_s)?;
        itg.credential_secret_id = Some(sec_id);
    }
    itg.advance_setup_revision()?;
    let now = app.deps.clock.now();
    itg.updated_at = now;
    rec.payload = serde_json::to_value(&itg).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = now;
    app.secret_skill_memory
        .save_credential_consumer(&ctx, Some(&prior), &rec)
        .await?;
    Ok(integration_response(itg))
}

pub(super) async fn delete_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    app.platform
        .delete_integration(&ctx, oid, pid, PublicId::parse(IdKind::Integration, &iid)?)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateIntSubReq {
    agent_id: Option<String>,
    agent_profile_id: Option<String>,
    #[serde(default)]
    event_kinds: Vec<String>,
    conversation_kind: Option<String>,
    conversation_key: Option<String>,
    conversation: Option<Value>,
}

async fn get_integration_row(
    app: &Application,
    oid: PublicId,
    pid: PublicId,
    iid: &str,
) -> DomainResult<Integration> {
    let rec = get_scoped_resource(
        app,
        KIND_INTEGRATION,
        iid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "integration not found",
    )
    .await?;
    serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))
}

async fn subscription_view(
    app: &Application,
    itg: &Integration,
    sub: IntegrationSubscription,
) -> DomainResult<Value> {
    let mut value = json!(sub);
    value["conversation"] = itg
        .kind
        .conversation(&sub.conversation_kind, &sub.conversation_key);
    if let Some(aid) = sub.agent_id
        && let Some(agent) = app.deps.resources.get(KIND_AGENT, &aid.encode()).await?
        && agent.org_id.as_deref() == Some(&itg.org_id.encode())
        && agent.project_id.as_deref() == Some(&itg.project_id.encode())
    {
        value["agent_name"] = agent.payload["name"].clone();
    }
    Ok(value)
}

pub(super) async fn list_integration_subscriptions(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, project, iid)): Path<(String, String, String)>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org)?;
    let pid = PublicId::parse(IdKind::Project, &project)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let itg = get_integration_row(&app, oid, pid, &iid).await?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_INTEGRATION_SUB,
            Some(&org),
            Some(&project),
            Some(&iid),
            false,
        )
        .await?;
    let (page, next_cursor) = page.take(
        &format!("subscriptions/{iid}"),
        rows,
        |r| (r.created_at, r.id.clone()),
        false,
    )?;
    let mut data = Vec::with_capacity(page.len());
    for r in page {
        let sub =
            serde_json::from_value(r.payload).map_err(|e| DomainError::internal(e.to_string()))?;
        data.push(subscription_view(&app, &itg, sub).await?);
    }
    Ok(list_response("subscriptions", data, next_cursor))
}

pub(super) async fn create_integration_subscription(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, project, iid)): Path<(String, String, String)>,
    Json(req): Json<CreateIntSubReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org)?;
    let pid = PublicId::parse(IdKind::Project, &project)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let itg = get_integration_row(&app, oid, pid, &iid).await?;
    let agent = req
        .agent_id
        .as_deref()
        .map(|id| PublicId::parse(IdKind::Agent, id))
        .transpose()?;
    let profile = req
        .agent_profile_id
        .as_deref()
        .map(|id| PublicId::parse(IdKind::AgentProfile, id))
        .transpose()?;
    let (kind, key) = match (
        req.conversation,
        req.conversation_kind,
        req.conversation_key,
    ) {
        (Some(c), None, None) => itg.kind.conversation_key(&c)?,
        (None, Some(kind), Some(key)) => (kind, key),
        _ => {
            return Err(
                DomainError::validation("provide one complete conversation address").into(),
            );
        }
    };
    let sub = app
        .platform
        .create_integration_subscription(
            &ctx,
            oid,
            pid,
            itg.id,
            agent,
            profile,
            req.event_kinds,
            kind,
            key,
        )
        .await?;
    let value = with_alias("subscription", subscription_view(&app, &itg, sub).await?);
    Ok((StatusCode::CREATED, value))
}

pub(super) async fn get_integration_subscription(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, project, iid, sid)): Path<(String, String, String, String)>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org)?;
    let pid = PublicId::parse(IdKind::Project, &project)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let itg = get_integration_row(&app, oid, pid, &iid).await?;
    let rec = get_scoped_resource(
        &app,
        KIND_INTEGRATION_SUB,
        &sid,
        Some(&org),
        Some(&project),
        Some(&iid),
        "subscription not found",
    )
    .await?;
    let sub =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    Ok(with_alias(
        "subscription",
        subscription_view(&app, &itg, sub).await?,
    ))
}

pub(super) async fn delete_integration_subscription(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, project, iid, sid)): Path<(String, String, String, String)>,
) -> ApiResult<StatusCode> {
    app.platform
        .delete_integration_subscription(
            &ctx,
            PublicId::parse(IdKind::Organization, &org)?,
            PublicId::parse(IdKind::Project, &project)?,
            PublicId::parse(IdKind::Integration, &iid)?,
            PublicId::parse(IdKind::IntegrationSubscription, &sid)?,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct SetupIntegrationReq {
    expected_setup_revision: Option<u64>,
    provider_tenant_id: Option<String>,
    provider_account_ref: Option<String>,
    provider_agent_display_name: Option<String>,
    provider_config: Option<BTreeMap<String, String>>,
    #[serde(default)]
    app_name: Option<String>,
    app_configuration_token: Option<String>,
    organization: Option<String>,
    icon: Option<Value>,
    return_to: Option<String>,
    credential_secret_id: Option<String>,
    #[serde(default)]
    credentials: Option<BTreeMap<String, String>>,
    #[serde(default)]
    settings: Option<serde_json::Value>,
    #[serde(default)]
    kind: Option<IntegrationKind>,
    #[serde(default)]
    installation_id: Option<serde_json::Value>,
    #[serde(default)]
    repositories: Option<Vec<serde_json::Value>>,
}

pub(super) async fn setup_integration_inner(
    app: Application,
    ctx: AuthContext,
    org_id: String,
    project_id: String,
    iid: String,
    expected_kind: Option<IntegrationKind>,
    req: SetupIntegrationReq,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let int_id = PublicId::parse(IdKind::Integration, &iid)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;

    let rec = get_scoped_resource(
        &app,
        KIND_INTEGRATION,
        &int_id.encode(),
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "integration not found",
    )
    .await?;
    let existing: Integration =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;

    if let Some(exp) = expected_kind
        && existing.kind != exp
    {
        return Err(ApiError(DomainError::validation(format!(
            "integration kind mismatch: expected '{:?}', found '{:?}'",
            exp, existing.kind
        ))));
    }
    if let Some(req_kind) = req.kind
        && req_kind != existing.kind
    {
        return Err(ApiError(DomainError::validation(format!(
            "requested kind '{req_kind:?}' does not match integration kind '{:?}'",
            existing.kind
        ))));
    }

    if req.app_configuration_token.is_some()
        || req.app_name.is_some()
        || req.organization.is_some()
        || req.icon.is_some()
        || req.return_to.is_some()
        || (expected_kind.is_some()
            && req.credentials.is_none()
            && req.credential_secret_id.is_none()
            && req.repositories.is_none())
    {
        return Err(provider_setup_unavailable().into());
    }
    if req
        .expected_setup_revision
        .is_some_and(|rev| rev != existing.setup_revision)
    {
        return Err(DomainError::conflict("integration setup revision changed").into());
    }
    let mut patch_map = match req.settings {
        Some(serde_json::Value::Object(m)) => m,
        Some(_) => {
            return Err(ApiError(DomainError::validation(
                "settings must be a JSON object",
            )));
        }
        None => serde_json::Map::new(),
    };
    // Both setup spellings target the same map. Silently overwriting an
    // explicit setting would change which callbacks the caller receives.
    let mut add = |name: &str, value: Value| -> DomainResult<()> {
        if patch_map.insert(name.to_owned(), value).is_some() {
            return Err(DomainError::validation(format!(
                "duplicate integration setting '{name}'"
            )));
        }
        Ok(())
    };
    if let Some(tenant) = req.provider_tenant_id {
        let key = match existing.kind {
            IntegrationKind::SlackThread => "team_id",
            IntegrationKind::DiscordThread => "application_id",
            IntegrationKind::GithubPr => "app_id",
        };
        if tenant.trim().is_empty() || tenant.len() > 512 {
            return Err(DomainError::validation("invalid provider identity").into());
        }
        add(key, json!(tenant))?;
    }
    if let Some(account) = req.provider_account_ref {
        if account.trim().is_empty() || account.len() > 512 || req.installation_id.is_some() {
            return Err(DomainError::validation("invalid or duplicate provider account").into());
        }
        let key = if existing.kind == IntegrationKind::GithubPr {
            "installation_id"
        } else {
            "provider_account_ref"
        };
        add(key, json!(account))?;
    }
    if let Some(display) = req.provider_agent_display_name {
        add("provider_agent_display_name", json!(display))?;
    }
    for (name, value) in req.provider_config.unwrap_or_default() {
        if name != "public_key" {
            return Err(DomainError::validation("invalid provider_config field").into());
        }
        add(&name, json!(value))?;
    }
    if let Some(inst_id) = req.installation_id {
        add("installation_id", inst_id)?;
    }
    if let Some(repos) = req.repositories {
        add("repositories", Value::Array(repos))?;
    }
    let settings_patch = Value::Object(patch_map);
    let credential = match (req.credential_secret_id, req.credentials) {
        (Some(id), None) => Some(IntegrationCredential::Existing(PublicId::parse(
            IdKind::Secret,
            &id,
        )?)),
        (None, Some(fields)) => Some(IntegrationCredential::Inline(fields)),
        (None, None) => None,
        (Some(_), Some(_)) => {
            return Err(DomainError::validation(
                "choose either credential_secret_id or credentials",
            )
            .into());
        }
    };

    let updated = app
        .platform
        .setup_integration_if_revision(
            &ctx,
            oid,
            pid,
            int_id,
            credential,
            Some(settings_patch),
            Some(existing.setup_revision),
        )
        .await?;
    let mut view = integration_response(updated);
    view.0["integration_id"] = json!(int_id);
    view.0["status"] = json!("configured");
    Ok(view)
}

pub(super) async fn setup_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
    body: Option<Json<SetupIntegrationReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    setup_integration_inner(
        app,
        ctx,
        org_id,
        project_id,
        iid,
        None,
        body.map(|b| b.0).unwrap_or_default(),
    )
    .await
}

pub(super) async fn setup_slack_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
    body: Option<Json<SetupIntegrationReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    setup_integration_inner(
        app,
        ctx,
        org_id,
        project_id,
        iid,
        Some(IntegrationKind::SlackThread),
        body.map(|b| b.0).unwrap_or_default(),
    )
    .await
}

pub(super) async fn setup_github_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
    body: Option<Json<SetupIntegrationReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    setup_integration_inner(
        app,
        ctx,
        org_id,
        project_id,
        iid,
        Some(IntegrationKind::GithubPr),
        body.map(|b| b.0).unwrap_or_default(),
    )
    .await
}

pub(super) async fn disconnect_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let int_id = PublicId::parse(IdKind::Integration, &iid)?;
    let updated = app
        .platform
        .disconnect_integration(&ctx, oid, pid, int_id)
        .await?;
    let mut view = integration_response(updated);
    view.0["integration_id"] = json!(int_id);
    Ok(view)
}

#[derive(Deserialize)]
pub(super) struct RepositoryQuery {
    cursor: Option<String>,
}

const REPOSITORIES_PER_PAGE: usize = 100;

fn repository_page(cursor: Option<String>, itg: &Integration) -> DomainResult<u32> {
    let Some(cursor) = cursor else {
        return Ok(1);
    };
    let invalid = || DomainError::validation("invalid GitHub repositories cursor");
    if cursor.len() > 512 {
        return Err(invalid());
    }
    let bytes = B64URL.decode(cursor).map_err(|_| invalid())?;
    let (id, revision, page): (PublicId, u64, u32) =
        serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if id != itg.id || revision != itg.setup_revision || page == 0 {
        return Err(invalid());
    }
    Ok(page)
}

fn repository_response<'a>(
    itg: &Integration,
    page: u32,
    rows: &'a [Value],
    more: bool,
    parse: fn(&'a Value) -> Option<GitHubRepository<'a>>,
) -> ApiResult<Json<Value>> {
    let invalid = || {
        DomainError::new(
            ErrorCode::UpstreamUnavailable,
            "invalid GitHub repository page",
        )
    };
    if rows.len() > REPOSITORIES_PER_PAGE {
        return Err(invalid().into());
    }
    let mut data = Vec::with_capacity(rows.len());
    let mut repositories = Vec::with_capacity(rows.len());
    for row in rows {
        let repo = parse(row).ok_or_else(invalid)?;
        let mut item = json!({"id":repo.id,"name":repo.name});
        data.push(item.clone());
        if let Some(full) = repo.full_name {
            item["full_name"] = json!(full);
        }
        repositories.push(item);
    }
    let next_cursor = if more {
        let next = page.checked_add(1).ok_or_else(invalid)?;
        let bytes = serde_json::to_vec(&(itg.id, itg.setup_revision, next))
            .map_err(|e| DomainError::internal(e.to_string()))?;
        Some(B64URL.encode(bytes))
    } else {
        None
    };
    Ok(Json(
        json!({"integration_id":itg.id,"repositories":repositories,"data":data,"next_cursor":next_cursor}),
    ))
}

pub(super) async fn list_github_repositories(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
    Query(query): Query<RepositoryQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let itg = get_integration_row(&app, oid, pid, &iid).await?;
    if itg.kind != IntegrationKind::GithubPr {
        return Err(DomainError::validation("integration is not a GitHub integration").into());
    }
    if !itg.enabled || !itg.connected {
        return Err(DomainError::conflict("GitHub integration is not connected").into());
    }
    let page = repository_page(query.cursor, &itg)?;
    // A one-based u32 page has a representable u64 endpoint even on a
    // 32-bit host. Narrow only for indexing a local slice.
    let offset = u64::from(page - 1) * REPOSITORIES_PER_PAGE as u64;
    if let Some(sid) = itg.credential_secret_id {
        let credentials = app
            .secret_skill_memory
            .decrypt_project_accessible_secret(oid, pid, sid)
            .await?;
        let credentials = unpack_credentials(credentials);
        if let Some((key, token)) = ["installation_token", "access_token", "token"]
            .into_iter()
            .find_map(|k| Some((k, credentials.get(k).filter(|s| !s.trim().is_empty())?)))
        {
            let api_base = itg.settings["api_base_url"]
                .as_str()
                .unwrap_or("https://api.github.com")
                .trim_end_matches('/');
            // Only an App installation can use the installation endpoint. A
            // personal token, or a compatible server such as Forgejo, lists
            // the user's repositories. Forgejo calls the page size `limit`
            // and may return fewer rows, so only its Link header marks the end.
            let installation = key == "installation_token" || token.trim().starts_with("ghs_");
            let url = if installation {
                format!(
                    "{api_base}/installation/repositories?per_page={REPOSITORIES_PER_PAGE}&page={page}"
                )
            } else {
                format!(
                    "{api_base}/user/repos?per_page={REPOSITORIES_PER_PAGE}&limit={REPOSITORIES_PER_PAGE}&page={page}"
                )
            };
            let found = app
                .deps
                .webhook_delivery
                .github_repositories(&url, token)
                .await?;
            let repos = found.repositories;
            let more = if installation {
                repos.len() == REPOSITORIES_PER_PAGE
                    && found
                        .total_count
                        .is_none_or(|n| n > offset + repos.len() as u64)
            } else {
                found.has_next
            };
            return repository_response(&itg, page, &repos, more, GitHubRepository::from_provider);
        }
    }

    // Fallback to persisted granted repositories on connected integration
    if let Some(repos) = itg
        .settings
        .get("repositories")
        .and_then(serde_json::Value::as_array)
    {
        let rest = usize::try_from(offset)
            .ok()
            .and_then(|index| repos.get(index..))
            .unwrap_or_default();
        return repository_response(
            &itg,
            page,
            &rest[..rest.len().min(REPOSITORIES_PER_PAGE)],
            rest.len() > REPOSITORIES_PER_PAGE,
            GitHubRepository::from_snapshot,
        );
    }

    Err(ApiError(DomainError::conflict(
        "GitHub integration has no installation token or granted repositories configured",
    )))
}

pub(super) use cobordum_app::platform_service::unpack_credentials;

/// Guided provider setup requires a real provider exchange. Never mark an
/// installation connected when a caller is only requesting inspection.
pub(super) async fn unavailable_provider_setup(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org, project, id)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let org = PublicId::parse(IdKind::Organization, &org)?;
    let project = PublicId::parse(IdKind::Project, &project)?;
    ctx.require_project(org, project, Action::ProjectManage)?;
    get_integration_row(&app, org, project, &id).await?;
    Err(provider_setup_unavailable().into())
}

fn provider_setup_unavailable() -> DomainError {
    DomainError::new(
        ErrorCode::ServiceUnavailable,
        "guided provider setup is unavailable, configure existing credentials through /setup",
    )
}
