//! Common views for resources with immutable organization, project or user
//! ownership. Project grants confer availability without changing ownership.
mod grants;
use super::*;
use chrono::{DateTime, Utc};
use cobordum_app::secret_skill_memory_service::{
    KIND_MCP_OAUTH_FLOW, ProjectResource, ResourceGrant,
};
use cobordum_domain::secret::SecretMetadata;
pub(super) use grants::*;

pub(super) use cobordum_app::secret_skill_memory_service::OwnerInput;
use serde_json::{Value, json};

pub(super) fn owner_view(
    kind: SecretOwnerKind,
    project: Option<PublicId>,
    user: Option<PublicId>,
) -> Value {
    match kind {
        SecretOwnerKind::Org => json!({"kind":"org"}),
        SecretOwnerKind::Project => json!({"kind":"project","project_id":project}),
        SecretOwnerKind::User => json!({"kind":"user","user_id":user}),
    }
}

#[derive(Deserialize, serde::Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Source {
    Direct,
    Grant,
}

#[derive(Deserialize)]
pub(super) struct InventoryQuery {
    name: Option<String>,
    cursor: Option<String>,
    sort: Option<String>,
    limit: Option<usize>,
    kind: Option<SecretKind>,
    owner_kind: Option<SecretOwnerKind>,
    owner_project_id: Option<String>,
    availability_source: Option<Source>,
    mcp_oauth_flow_id: Option<String>,
    #[serde(flatten)]
    labels: BTreeMap<String, String>,
}

struct Named<'a> {
    id: PublicId,
    name: &'a str,
    created: DateTime<Utc>,
    updated: Option<DateTime<Utc>>,
}

fn named_page<T>(
    mut rows: Vec<T>,
    page: &Page,
    scope: &str,
    updated: bool,
    fields: impl Fn(&T) -> Named<'_>,
) -> DomainResult<(Vec<T>, Option<String>)> {
    page.validate_name()?;
    let sort = page.sort.as_deref().unwrap_or("-created_at");
    let field = sort.strip_prefix('-').unwrap_or(sort);
    if !matches!(field, "name" | "created_at") && !(field == "updated_at" && updated) {
        return Err(DomainError::validation("invalid resource sort"));
    }
    rows.retain(|row| page.matches_name(fields(row).name));
    page.take(
        scope,
        rows,
        |row| {
            let item = fields(row);
            (
                (field == "name").then(|| item.name.to_owned()),
                match field {
                    "created_at" => Some(item.created),
                    "updated_at" => item.updated,
                    _ => None,
                },
                item.id.encode(),
            )
        },
        sort.starts_with('-'),
    )
}

struct Description<'a> {
    fields: Named<'a>,
    owner_kind: SecretOwnerKind,
    project: Option<PublicId>,
}

trait Item: serde::Serialize {
    const PLURAL: &'static str;
    fn describe(&self) -> Description<'_>;
    fn view(&self) -> Value;
    fn legacy(&self) -> Value;
    fn access(&self, project: PublicId, grant: Option<PublicId>) -> Value;
}

impl Item for SecretMetadata {
    const PLURAL: &'static str = "secrets";

    fn describe(&self) -> Description<'_> {
        Description {
            fields: Named {
                id: self.id,
                name: &self.name,
                created: self.created_at,
                updated: Some(self.updated_at),
            },
            owner_kind: self.owner_kind,
            project: self.owner_project_id,
        }
    }
    fn legacy(&self) -> Value {
        let mut view = json!(self);
        if view["metadata"].is_null() {
            view["metadata"] = json!({});
        }
        view
    }

    fn access(&self, project: PublicId, grant: Option<PublicId>) -> Value {
        let availability = match grant {
            Some(id) => json!({"source":"grant","project_id":project,"grant_id":id}),
            None => json!({"source":"direct","project_id":project}),
        };
        json!({"secret":self.view(),"availability":availability})
    }

    fn view(&self) -> Value {
        let mut view = self.legacy();
        view["owner"] = owner_view(self.owner_kind, self.owner_project_id, self.owner_user_id);
        view
    }
}

pub(super) fn secret_view(secret: &SecretMetadata) -> Json<Value> {
    let mut view = secret.view();
    view["secret"] = secret.legacy();
    Json(view)
}

impl Item for Skill {
    const PLURAL: &'static str = "skills";
    fn describe(&self) -> Description<'_> {
        Description {
            fields: Named {
                id: self.id,
                name: &self.name,
                created: self.created_at,
                updated: Some(self.updated_at),
            },
            owner_kind: self.owner_kind,
            project: self.owner_project_id,
        }
    }
    fn view(&self) -> Value {
        super::skills::skill_summary(self)
    }
    fn legacy(&self) -> Value {
        super::skills::legacy_skill(self)
    }
    fn access(&self, project: PublicId, grant: Option<PublicId>) -> Value {
        let availability = match grant {
            Some(id) => json!({"source":"grant","grant_id":id}),
            None => json!({"source":"direct"}),
        };
        json!({"skill":self.view(),"project_id":project,"availability":availability})
    }
}

fn direct<T>(items: Vec<T>) -> Vec<ProjectResource<T>> {
    items
        .into_iter()
        .map(|resource| ProjectResource {
            resource,
            grant_id: None,
        })
        .collect()
}

fn inventory<T: Item>(
    org: PublicId,
    project: Option<PublicId>,
    query: InventoryQuery,
    mut rows: Vec<ProjectResource<T>>,
) -> ApiResult<Json<Value>> {
    let owner = query
        .owner_project_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::Project, s))
        .transpose()?;
    if project.is_none() {
        if query.availability_source.is_some()
            || (query.owner_kind == Some(SecretOwnerKind::Project)) != owner.is_some()
        {
            return Err(DomainError::validation(
                "select a project owner with owner_kind and owner_project_id together",
            )
            .into());
        }
    } else if owner.is_some() || query.mcp_oauth_flow_id.is_some() {
        return Err(DomainError::validation("invalid project inventory filter").into());
    }
    let scope = json!([
        T::PLURAL,
        org,
        project,
        query.kind,
        query.owner_kind,
        owner,
        query.availability_source,
        query.mcp_oauth_flow_id,
        query.labels
    ])
    .to_string();
    let mut page = Page::from_query(query.limit, query.cursor);
    page.name = query.name;
    page.sort = query.sort;
    rows.retain(|r| {
        let item = r.resource.describe();
        query.owner_kind.is_none_or(|k| k == item.owner_kind)
            && owner.is_none_or(|id| Some(id) == item.project)
            && query
                .availability_source
                .is_none_or(|s| (s == Source::Grant) == r.grant_id.is_some())
    });
    let (page, next) = named_page(rows, &page, &scope, true, |r| r.resource.describe().fields)?;
    let data: Vec<_> = page
        .iter()
        .map(|r| match project {
            Some(id) => r.resource.access(id, r.grant_id),
            None => r.resource.view(),
        })
        .collect();
    let legacy: Vec<_> = page.iter().map(|r| r.resource.legacy()).collect();
    Ok(Json(
        json!({"data":data,(T::PLURAL):legacy,"next_cursor":next}),
    ))
}

async fn secrets(
    app: &Application,
    ctx: &AuthContext,
    org: PublicId,
    project: Option<PublicId>,
    q: InventoryQuery,
) -> ApiResult<Json<Value>> {
    let service = &app.secret_skill_memory;
    let mut rows = match project {
        Some(pid) => service.project_secret_accesses(ctx, org, pid).await?,
        None => {
            let owner = match (q.owner_kind, q.owner_project_id.as_ref()) {
                (Some(SecretOwnerKind::Project), Some(id)) => Some(OwnerInput::Project {
                    project_id: id.clone(),
                }),
                (Some(SecretOwnerKind::Org), None) => Some(OwnerInput::Org {}),
                (Some(SecretOwnerKind::User), None) => Some(OwnerInput::User {}),
                (None, None) => None,
                _ => {
                    return Err(
                        DomainError::validation("project owner requires owner_project_id").into(),
                    );
                }
            };
            direct(service.list_owned_secrets(ctx, org, owner.as_ref()).await?)
        }
    };
    if let Some(raw) = &q.mcp_oauth_flow_id {
        let flow = PublicId::parse(IdKind::McpOauthFlow, raw)?;
        // Metadata can be edited. The committed flow is the attribution record.
        let secret = app
            .deps
            .resources
            .get(KIND_MCP_OAUTH_FLOW, &flow.encode())
            .await?
            .filter(|r| {
                r.org_id.as_deref() == Some(&org.encode())
                    && r.state.as_deref() == Some("completed")
            })
            .and_then(|r| PublicId::parse(IdKind::Secret, r.payload["secret_id"].as_str()?).ok());
        rows.retain(|r| Some(r.resource.id) == secret);
    }
    for (field, value) in &q.labels {
        let key = field
            .strip_prefix("metadata[")
            .and_then(|k| k.strip_suffix(']'))
            .filter(|k| !k.is_empty())
            .ok_or_else(|| DomainError::validation("invalid secret filter"))?;
        rows.retain(|r| r.resource.metadata.get(key).and_then(Value::as_str) == Some(value));
    }
    rows.retain(|r| q.kind.is_none_or(|kind| r.resource.kind == kind));
    inventory(org, project, q, rows)
}

pub(super) async fn list_org_secrets(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org): Path<String>,
    Query(q): Query<InventoryQuery>,
) -> ApiResult<Json<Value>> {
    secrets(
        &app,
        &ctx,
        PublicId::parse(IdKind::Organization, &org)?,
        None,
        q,
    )
    .await
}

pub(super) async fn list_project_secrets(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String)>,
    Query(q): Query<InventoryQuery>,
) -> ApiResult<Json<Value>> {
    let (org, pid) = scope(&ids)?;
    secrets(&app, &ctx, org, Some(pid), q).await
}

pub(super) async fn get_project_secret(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((o, p, s)): Path<(String, String, String)>,
) -> ApiResult<Json<Value>> {
    let (org, project) = scope(&(o, p))?;
    let secret = PublicId::parse(IdKind::Secret, &s)?;
    let row = app
        .secret_skill_memory
        .project_secret_accesses(&ctx, org, project)
        .await?
        .into_iter()
        .find(|r| r.resource.id == secret)
        .ok_or_else(|| DomainError::not_found("secret not available in project"))?;
    Ok(Json(row.resource.access(project, row.grant_id)))
}

async fn skills(
    app: &Application,
    ctx: &AuthContext,
    org: PublicId,
    project: Option<PublicId>,
    q: InventoryQuery,
) -> ApiResult<Json<Value>> {
    if q.kind.is_some() || q.mcp_oauth_flow_id.is_some() || !q.labels.is_empty() {
        return Err(DomainError::validation("invalid skill filter").into());
    }
    let service = &app.secret_skill_memory;
    let rows = match project {
        Some(pid) => service.project_skill_accesses(ctx, org, pid).await?,
        None => direct(service.list_owned_skills(ctx, org).await?),
    };
    inventory(org, project, q, rows)
}

pub(super) async fn list_org_skills(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org): Path<String>,
    Query(q): Query<InventoryQuery>,
) -> ApiResult<Json<Value>> {
    skills(
        &app,
        &ctx,
        PublicId::parse(IdKind::Organization, &org)?,
        None,
        q,
    )
    .await
}

pub(super) async fn list_project_skills(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String)>,
    Query(q): Query<InventoryQuery>,
) -> ApiResult<Json<Value>> {
    let (org, pid) = scope(&ids)?;
    skills(&app, &ctx, org, Some(pid), q).await
}
