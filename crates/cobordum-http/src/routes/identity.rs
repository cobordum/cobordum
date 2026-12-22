//! Identity responses expose the documented data alongside the original
//! client envelopes. All access filtering precedes cursor selection.
use super::*;
use cobordum_app::auth_org_service::{CurrentMembership, KIND_ORG_API_KEY};
use cobordum_app::platform_service::BudgetAttachment;
use cobordum_domain::identity::{
    OrgApiKey, OrgInvitation, Organization, PersonalAccessToken, Project, non_null_field,
};
use cobordum_domain::rbac::{OrgRole, ProjectAccessSummary, ProjectRole};
use serde_json::{Value, json};

mod overview;
pub(super) use overview::get_org_overview;

fn current_orgs(ctx: &AuthContext, orgs: &[Organization]) -> Vec<Value> {
    orgs.iter().map(|org| json!({"id": org.id, "name": org.name, "created_at": org.created_at, "role": ctx.effective_org_role(org.id)})).collect()
}

fn member_view(details: CurrentMembership) -> Json<Value> {
    let mut view = json!(details.member);
    view["member"] = view.clone();
    view["assistant"] = json!(details.assistant);
    view["assistant_setup_pending"] = false.into();
    Json(view)
}

fn pat_view(token: &PersonalAccessToken) -> Value {
    let mut view = json!(token);
    view["token_id"] = token.id.encode().into();
    view["last_used_at"] = json!(token.last_used_at);
    view["revoked_at"] = json!(token.revoked_at);
    view
}

fn invitation_view(inv: &OrgInvitation) -> Value {
    let mut view = json!(inv);
    view["org_role"] = json!(inv.role);
    view
}

fn key_view(key: &OrgApiKey) -> Value {
    let mut view = json!(key);
    view["token_id"] = key.id.encode().into();
    view["org_role"] = if key.revoked_at.is_some() {
        "".into()
    } else {
        json!(key.role)
    };
    view["updated_at"] = json!(key.updated_at.unwrap_or(key.created_at));
    view["last_used_at"] = json!(key.last_used_at);
    view["revoked_at"] = json!(key.revoked_at);
    view
}

fn actor_view(mut actor: Value) -> Value {
    actor["provider"] = actor["kind"].clone();
    actor["provider_user_id"] = actor["external_id"].clone();
    actor
}

fn visible_project(project: &Project, access: ProjectAccessSummary) -> Value {
    let mut view = json!(project);
    view["project"] = view.clone();
    view["access"] = json!(access);
    view
}

pub(super) async fn get_me(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
) -> ApiResult<Json<Value>> {
    let user = app.auth_org.get_me(&ctx).await?;
    let orgs = app.auth_org.list_orgs(&ctx).await?;
    Ok(Json(
        json!({"user": user, "orgs": current_orgs(&ctx, &orgs)}),
    ))
}

pub(super) async fn delete_me(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
) -> ApiResult<StatusCode> {
    app.auth_org.deactivate_me(&ctx).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NameReq {
    name: String,
}

pub(super) async fn list_pats(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    let tokens = app.auth_org.list_pats(&ctx).await?;
    let (rows, next) = page.take(
        &format!("tokens/{}", ctx.principal_id),
        tokens,
        |t| (t.created_at, t.id.encode()),
        true,
    )?;
    Ok(list_response(
        "tokens",
        rows.iter().map(pat_view).collect(),
        next,
    ))
}

pub(super) async fn create_pat(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Json(req): Json<NameReq>,
) -> ApiResult<impl IntoResponse> {
    let (pat, raw) = app.auth_org.create_pat(&ctx, &req.name).await?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"token_record": pat_view(&pat), "personal_access_token": pat_view(&pat), "token": raw}),
        ),
    ))
}

pub(super) async fn revoke_pat(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(token_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let id = PublicId::parse(IdKind::PersonalAccessToken, &token_id)?;
    let record = app.auth_org.revoke_pat(&ctx, id).await?;
    Ok(Json(pat_view(&record)))
}

pub(super) async fn list_my_invitations(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    let invites = app.auth_org.list_pending_invitations(&ctx, None).await?;
    let (rows, next) = page.take(
        &format!("invitations/{}", ctx.principal_id),
        invites,
        |i| (i.created_at, i.id.encode()),
        false,
    )?;
    Ok(list_response(
        "invitations",
        rows.iter().map(invitation_view).collect(),
        next,
    ))
}

pub(super) async fn accept_invitation(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(inv_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let id = PublicId::parse(IdKind::OrgInvitation, &inv_id)?;
    let status = app.auth_org.respond_invitation(&ctx, id, true).await?;
    Ok(with_alias("status", invitation_view(&status)))
}

pub(super) async fn decline_invitation(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(inv_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let id = PublicId::parse(IdKind::OrgInvitation, &inv_id)?;
    let status = app.auth_org.respond_invitation(&ctx, id, false).await?;
    Ok(with_alias("status", invitation_view(&status)))
}

pub(super) async fn list_orgs(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
) -> ApiResult<Json<Value>> {
    let orgs = app.auth_org.list_orgs(&ctx).await?;
    Ok(Json(
        json!({"data": current_orgs(&ctx, &orgs), "organizations": orgs}),
    ))
}

fn creation_status(created: bool) -> StatusCode {
    if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateResourceReq {
    name: String,
    #[serde(default)]
    budgets: Vec<BudgetAttachment>,
}

pub(super) async fn create_org(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    headers: HeaderMap,
    Json(req): Json<CreateResourceReq>,
) -> ApiResult<impl IntoResponse> {
    let (setup, created) = app
        .auth_org
        .create_org_with_budgets(&ctx, &req.name, idempotency_key(&headers)?, &req.budgets)
        .await?;
    let mut body = json!(setup);
    body["organization"] = body["org"].clone();
    body["default_project"] = body["project"].clone();
    Ok((creation_status(created), Json(body)))
}

pub(super) async fn delete_org(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    app.delete_organization(&ctx, oid).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn list_projects(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let projects = app.auth_org.list_visible_projects(&ctx, oid).await?;
    let (rows, next) = page.take(
        &format!("projects/{oid}/{}", ctx.principal_id),
        projects,
        |(p, _)| (p.created_at, p.id.encode()),
        true,
    )?;
    let data: Vec<_> = rows
        .iter()
        .map(|(p, access)| {
            let mut item = json!(p);
            item["access"] = json!(access);
            item
        })
        .collect();
    let legacy: Vec<_> = rows
        .iter()
        .map(|(project, access)| json!({"project": project, "access": access}))
        .collect();
    Ok(Json(
        json!({"data": data, "projects": legacy, "next_cursor": next}),
    ))
}

pub(super) async fn create_project(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<CreateResourceReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let (project, created) = app
        .auth_org
        .create_project_with_budgets(
            &ctx,
            oid,
            &req.name,
            idempotency_key(&headers)?,
            &req.budgets,
        )
        .await?;
    Ok((
        creation_status(created),
        with_alias("project", json!(project)),
    ))
}

pub(super) async fn get_project(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let proj = app.auth_org.get_project(&ctx, oid, pid).await?;
    let access = ProjectAccessSummary::for_context(&ctx, oid, pid);
    Ok(Json(visible_project(&proj, access)))
}

pub(super) async fn patch_project(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<NameReq>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let proj = app
        .auth_org
        .rename_project(&ctx, oid, pid, &req.name)
        .await?;
    Ok(with_alias("project", json!(proj)))
}

pub(super) async fn delete_project(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    app.delete_project(&ctx, oid, pid).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn list_org_members(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let mut members = app.auth_org.list_org_members(&ctx, oid).await?;
    let sort = page.sort.as_deref().unwrap_or("-created_at");
    if let Some(name) = page.name.as_deref() {
        if !(1..=200).contains(&name.chars().count()) {
            return Err(DomainError::validation("invalid member name filter").into());
        }
        members.retain(|m| super::page::name_matches(name, &m.display_name));
    }
    let scope = format!("members/{oid}");
    let (rows, next) = match sort {
        "name" | "-name" => page.take(
            &scope,
            members,
            // Older accounts can have names that are too long for a cursor.
            |m| {
                let name = m.display_name.to_lowercase();
                (
                    name.chars().take(128).collect::<String>(),
                    m.user_id.encode(),
                )
            },
            sort.starts_with('-'),
        )?,
        "created_at" | "-created_at" => page.take(
            &scope,
            members,
            |m| (m.created_at, m.user_id.encode()),
            sort.starts_with('-'),
        )?,
        _ => return Err(DomainError::validation("unknown member sort order").into()),
    };
    let data: Vec<_> = rows.iter().map(|m| json!({"user_id":m.user_id, "display_name":m.display_name, "email":m.email, "role":m.role, "created_at":m.created_at})).collect();
    Ok(Json(
        json!({"data":data, "members":rows, "next_cursor":next}),
    ))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct PatchMemberMeReq {
    #[serde(default, deserialize_with = "non_null_field")]
    welcome_pending: Option<bool>,
    #[serde(default, deserialize_with = "non_null_field")]
    display_name: Option<String>,
}

pub(super) async fn get_member_me(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    Ok(member_view(
        app.auth_org.current_membership(&ctx, oid).await?,
    ))
}

pub(super) async fn patch_member_me(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<PatchMemberMeReq>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let member = app
        .auth_org
        .update_current_membership(&ctx, oid, req.display_name.as_deref(), req.welcome_pending)
        .await?;
    Ok(member_view(member))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RoleReq {
    role: OrgRole,
}

pub(super) async fn patch_org_member(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, user_id)): Path<(String, String)>,
    Json(req): Json<RoleReq>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let uid = PublicId::parse(IdKind::User, &user_id)?;
    let m = app
        .auth_org
        .update_member_role(&ctx, oid, uid, req.role)
        .await?;
    Ok(with_alias("member", json!(m)))
}

pub(super) async fn delete_org_member(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, user_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let uid = PublicId::parse(IdKind::User, &user_id)?;
    app.auth_org.remove_org_member(&ctx, oid, uid).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn list_member_projects(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, user_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let uid = PublicId::parse(IdKind::User, &user_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let assignments = app.auth_org.list_principal_projects(&ctx, oid, uid).await?;
    Ok(Json(json!({"projects": assignments, "data": assignments})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProjectRoleReq {
    role: ProjectRole,
}

pub(super) async fn set_member_project_role(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, user_id, project_id)): Path<(String, String, String)>,
    Json(req): Json<ProjectRoleReq>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let uid = PublicId::parse(IdKind::User, &user_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    app.auth_org
        .set_project_role(&ctx, oid, pid, uid, req.role)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn remove_member_project_role(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, user_id, project_id)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let uid = PublicId::parse(IdKind::User, &user_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    app.auth_org
        .remove_project_role(&ctx, oid, pid, uid)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateApiKeyReq {
    name: String,
    #[serde(alias = "org_role")]
    role: OrgRole,
}

pub(super) async fn list_org_api_keys(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let keys = app.auth_org.list_org_api_keys(&ctx, oid).await?;
    let (rows, next) = page.take(
        &format!("keys/{oid}"),
        keys,
        |k| (k.created_at, k.id.encode()),
        true,
    )?;
    Ok(list_response(
        "api_keys",
        rows.iter().map(key_view).collect(),
        next,
    ))
}

pub(super) async fn create_org_api_key(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<CreateApiKeyReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let (key, raw) = app
        .auth_org
        .create_org_api_key(&ctx, oid, &req.name, req.role)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"api_key": key_view(&key), "token": raw})),
    ))
}

pub(super) async fn get_org_api_key(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, key_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let rec = get_scoped_resource(
        &app,
        KIND_ORG_API_KEY,
        &key_id,
        Some(&oid.encode()),
        None,
        None,
        "API key not found",
    )
    .await?;
    let key: OrgApiKey =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    Ok(with_alias("api_key", key_view(&key)))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct PatchApiKeyReq {
    #[serde(default, deserialize_with = "non_null_field")]
    name: Option<String>,
    #[serde(default, alias = "org_role", deserialize_with = "non_null_field")]
    role: Option<OrgRole>,
}

pub(super) async fn patch_org_api_key(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, key_id)): Path<(String, String)>,
    body: Option<Json<PatchApiKeyReq>>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let kid = PublicId::parse(IdKind::OrgApiKey, &key_id)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    if req.role.is_none() && req.name.is_none() {
        return Err(DomainError::validation("provide name or org_role").into());
    }
    let updated = app
        .auth_org
        .update_org_api_key(&ctx, oid, kid, req.name, req.role)
        .await?;
    Ok(with_alias("api_key", key_view(&updated)))
}

pub(super) async fn revoke_org_api_key(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, key_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let kid = PublicId::parse(IdKind::OrgApiKey, &key_id)?;
    let record = app.auth_org.revoke_org_api_key(&ctx, oid, kid).await?;
    Ok(Json(key_view(&record)))
}

pub(super) async fn list_api_key_projects(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, key_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let kid = PublicId::parse(IdKind::OrgApiKey, &key_id)?;
    let assignments = app.auth_org.list_principal_projects(&ctx, oid, kid).await?;
    Ok(Json(json!({"projects": assignments, "data": assignments})))
}

pub(super) async fn set_api_key_project_role(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, key_id, project_id)): Path<(String, String, String)>,
    Json(req): Json<ProjectRoleReq>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let kid = PublicId::parse(IdKind::OrgApiKey, &key_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    app.auth_org
        .set_project_role(&ctx, oid, pid, kid, req.role)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn remove_api_key_project_role(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, key_id, project_id)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let kid = PublicId::parse(IdKind::OrgApiKey, &key_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    app.auth_org
        .remove_project_role(&ctx, oid, pid, kid)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateInviteReq {
    email: String,
    role: OrgRole,
}

pub(super) async fn list_org_invitations(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let invites = app
        .auth_org
        .list_pending_invitations(&ctx, Some(oid))
        .await?;
    let (rows, next) = page.take(
        &format!("invitations/{oid}"),
        invites,
        |i| (i.created_at, i.id.encode()),
        true,
    )?;
    Ok(list_response(
        "invitations",
        rows.iter().map(invitation_view).collect(),
        next,
    ))
}

pub(super) async fn create_org_invitation(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<CreateInviteReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let inv = app
        .auth_org
        .create_invitation(&ctx, oid, &req.email, req.role)
        .await?;
    Ok((
        StatusCode::CREATED,
        with_alias("invitation", invitation_view(&inv)),
    ))
}

pub(super) async fn delete_org_invitation(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, inv_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let id = PublicId::parse(IdKind::OrgInvitation, &inv_id)?;
    app.auth_org.delete_invitation(&ctx, oid, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct ActorQuery {
    provider: Option<String>,
    provider_tenant_id: Option<String>,
    provider_user_id: Option<String>,
}

pub(super) async fn list_actors(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Query(query): Query<ActorQuery>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    app.auth_org.get_project(&ctx, oid, pid).await?;
    if !matches!(
        query.provider.as_deref(),
        None | Some("cobordum" | "integration" | "external")
    ) {
        return Err(DomainError::validation("unknown actor provider").into());
    }
    let mut rows = app
        .deps
        .resources
        .list(KIND_ACTOR, Some(&org_id), Some(&project_id), None, false)
        .await?;
    rows.retain(|row| {
        query
            .provider
            .as_ref()
            .is_none_or(|v| row.payload["kind"] == *v)
            && query
                .provider_user_id
                .as_ref()
                .is_none_or(|v| row.payload["external_id"] == *v)
            && query
                .provider_tenant_id
                .as_ref()
                .is_none_or(|v| row.payload["provider_tenant_id"] == *v)
    });
    let scope = json!([
        "actors",
        oid,
        pid,
        query.provider,
        query.provider_tenant_id,
        query.provider_user_id
    ]);
    let (rows, next) = page.take(
        &scope.to_string(),
        rows,
        |r| (r.created_at, r.id.clone()),
        false,
    )?;
    Ok(list_response(
        "actors",
        rows.into_iter().map(|r| actor_view(r.payload)).collect(),
        next,
    ))
}

pub(super) async fn upsert_actor(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<cobordum_domain::identity::ExternalActorParams>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    req.validate()?;
    let actor = app
        .auth_org
        .upsert_actor_in_namespace(
            &ctx,
            oid,
            pid,
            "external",
            req.provider_tenant_id,
            Some(req.provider_user_id),
            req.display_name,
            req.metadata.map(|m| json!(m)),
        )
        .await?;
    Ok(with_alias("actor", actor_view(json!(actor))))
}

pub(super) async fn get_actor(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, actor_id)): Path<(String, String, String)>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let actor_id = PublicId::parse(IdKind::Actor, &actor_id)?;
    app.auth_org.get_project(&ctx, oid, pid).await?;
    let rec = get_scoped_resource(
        &app,
        KIND_ACTOR,
        &actor_id.encode(),
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "actor not found",
    )
    .await?;
    Ok(with_alias("actor", actor_view(rec.payload)))
}
