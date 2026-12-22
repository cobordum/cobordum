use super::*;

#[derive(Deserialize)]
pub(in crate::routes) struct GrantPath {
    #[serde(rename = "orgID")]
    org: String,
    #[serde(rename = "secretID")]
    secret: Option<String>,
    #[serde(rename = "skillID")]
    skill: Option<String>,
    #[serde(rename = "grantID")]
    grant: Option<String>,
}

impl GrantPath {
    fn target(&self) -> DomainResult<(PublicId, PublicId)> {
        let org = PublicId::parse(IdKind::Organization, &self.org)?;
        let target = match (&self.secret, &self.skill) {
            (Some(id), None) => PublicId::parse(IdKind::Secret, id)?,
            (None, Some(id)) => PublicId::parse(IdKind::Skill, id)?,
            _ => return Err(DomainError::validation("invalid grant target")),
        };
        Ok((org, target))
    }

    fn detail(&self) -> DomainResult<(PublicId, PublicId, PublicId)> {
        let (org, target) = self.target()?;
        let kind = if target.kind() == IdKind::Secret {
            IdKind::SecretGrant
        } else {
            IdKind::SkillGrant
        };
        let id = self
            .grant
            .as_deref()
            .ok_or_else(|| DomainError::validation("missing grant ID"))?;
        Ok((org, target, PublicId::parse(kind, id)?))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct ProjectGrantReq {
    #[serde(alias = "project_id")]
    target_project_id: String,
}

fn grant_record(grant: &ResourceGrant) -> Value {
    let source = if grant.target_id.kind() == IdKind::Secret {
        "secret_id"
    } else {
        "skill_id"
    };
    json!({"id":grant.id,"org_id":grant.org_id,(source):grant.target_id,
        "project_id":grant.project_id,"target_project_id":grant.project_id,"created_at":grant.created_at})
}

pub(in crate::routes) async fn list_resource_grants(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<GrantPath>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    let (org, target) = path.target()?;
    let rows = app
        .secret_skill_memory
        .resource_grants(&ctx, org, target)
        .await?;
    let (page, next) = named_page(
        rows,
        &page,
        &format!("grants:{org}:{target}"),
        false,
        |(g, p)| Named {
            id: g.id,
            name: &p.name,
            created: g.created_at,
            updated: None,
        },
    )?;
    let grants: Vec<_> = page.iter().map(|(g, _)| grant_record(g)).collect();
    let data: Vec<_> = page
        .iter()
        .zip(&grants)
        .map(|((_, project), grant)| json!({"grant":grant,"target_project":project}))
        .collect();
    Ok(Json(
        json!({"data":data,"next_cursor":next,"grants":grants}),
    ))
}

pub(in crate::routes) async fn create_resource_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<GrantPath>,
    Json(req): Json<ProjectGrantReq>,
) -> ApiResult<impl IntoResponse> {
    let (org, target) = path.target()?;
    let pid = PublicId::parse(IdKind::Project, &req.target_project_id)?;
    let service = &app.secret_skill_memory;
    let grant = if target.kind() == IdKind::Secret {
        ResourceGrant::from(
            service
                .grant_secret_to_project(&ctx, org, target, pid)
                .await?,
        )
    } else {
        ResourceGrant::from(
            service
                .grant_skill_to_project(&ctx, org, target, pid)
                .await?,
        )
    };
    Ok((
        StatusCode::CREATED,
        with_alias("grant", grant_record(&grant)),
    ))
}

pub(in crate::routes) async fn get_resource_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<GrantPath>,
) -> ApiResult<Json<Value>> {
    let (org, target, id) = path.detail()?;
    let (grant, _) = app
        .secret_skill_memory
        .resource_grants(&ctx, org, target)
        .await?
        .into_iter()
        .find(|(grant, _)| grant.id == id)
        .ok_or_else(|| DomainError::not_found("grant not found"))?;
    Ok(with_alias("grant", grant_record(&grant)))
}

pub(in crate::routes) async fn delete_resource_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<GrantPath>,
) -> ApiResult<StatusCode> {
    let (org, target, id) = path.detail()?;
    app.secret_skill_memory
        .revoke_grant(&ctx, org, target, id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
