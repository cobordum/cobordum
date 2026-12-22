//! Preserve the evidence that made an owned resource available. A list and
//! its detail view must agree on both the owner and the exact grant.
use super::*;
use cobordum_domain::identity::Project;
use grants::grant_target;

#[derive(Debug, Clone)]
pub struct ProjectResource<T> {
    pub resource: T,
    /// Absent only for direct project ownership.
    pub grant_id: Option<PublicId>,
}

/// Only organization-owned resources may be granted. A grant index entry is
/// usable only if the stored row and its typed payload agree.
pub(super) fn available<T: serde::de::DeserializeOwned>(
    project: PublicId,
    rows: Vec<StoredResource>,
    grants: Vec<StoredResource>,
) -> Vec<ProjectResource<T>> {
    let by_target: BTreeMap<_, _> = grants
        .iter()
        .filter_map(|row| {
            let target = grant_target(row)?;
            Some((target, PublicId::parse_any(&row.id).ok()?))
        })
        .collect();
    rows.into_iter()
        .filter_map(|row| {
            let owner = Owner::of(&row).ok()?;
            let grant_id = match owner.kind {
                SecretOwnerKind::Project if owner.project == Some(project) => None,
                SecretOwnerKind::Org => Some(*by_target.get(row.id.as_str())?),
                _ => return None,
            };
            Some(ProjectResource {
                resource: serde_json::from_value(row.payload).ok()?,
                grant_id,
            })
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct ResourceGrant {
    pub id: PublicId,
    pub org_id: PublicId,
    pub target_id: PublicId,
    pub project_id: PublicId,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

impl From<SecretGrant> for ResourceGrant {
    fn from(g: SecretGrant) -> Self {
        Self {
            id: g.id,
            org_id: g.org_id,
            target_id: g.secret_id,
            project_id: g.project_id,
            created_at: g.created_at,
        }
    }
}

impl From<SkillGrant> for ResourceGrant {
    fn from(g: SkillGrant) -> Self {
        Self {
            id: g.id,
            org_id: g.org_id,
            target_id: g.skill_id,
            project_id: g.project_id,
            created_at: g.created_at,
        }
    }
}

impl SecretSkillMemoryService {
    async fn owned<T: serde::de::DeserializeOwned>(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        kind: &str,
    ) -> DomainResult<Vec<T>> {
        ctx.require_org(org, Action::OrgRead)?;
        self.deps
            .resources
            .list(kind, Some(&org.encode()), None, None, false)
            .await?
            .iter()
            .filter(|row| can_read_owned(ctx, row))
            .map(decode)
            .collect()
    }

    async fn owned_record<T: serde::de::DeserializeOwned>(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        kind: &str,
        id: PublicId,
    ) -> DomainResult<T> {
        ctx.require_org(org, Action::OrgRead)?;
        let row = self
            .deps
            .resources
            .get(kind, &id.encode())
            .await?
            .filter(|row| row.org_id.as_deref() == Some(&org.encode()) && can_read_owned(ctx, row))
            .ok_or_else(|| DomainError::not_found(format!("{kind} not found")))?;
        decode(&row)
    }

    /// The unfiltered inventory needs organization-wide list permission.
    /// A narrower explicit scope only needs authority over that owner.
    pub async fn list_owned_secrets(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        owner: Option<&OwnerInput>,
    ) -> DomainResult<Vec<SecretMetadata>> {
        let filter = owner.map(OwnerInput::parts).transpose()?;
        match filter {
            Some((SecretOwnerKind::User, _)) => ctx.require_user()?,
            Some((SecretOwnerKind::Project, Some(project))) => {
                ctx.require_project(org, project, Action::ProjectSecretsList)?
            }
            _ => ctx.require_org(org, Action::OrgSecretsList)?,
        }
        let mut visible: Vec<SecretMetadata> = self.owned(ctx, org, KIND_SECRET).await?;
        if let Some((kind, project)) = filter {
            visible.retain(|meta| meta.owner_kind == kind && meta.owner_project_id == project);
        }
        Ok(visible)
    }

    pub async fn get_owned_secret(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        secret: PublicId,
    ) -> DomainResult<SecretMetadata> {
        self.owned_record(ctx, org, KIND_SECRET, secret).await
    }

    pub async fn list_owned_skills(
        &self,
        ctx: &AuthContext,
        org: PublicId,
    ) -> DomainResult<Vec<Skill>> {
        self.owned(ctx, org, KIND_SKILL).await
    }

    pub async fn get_owned_skill(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        skill: PublicId,
    ) -> DomainResult<Skill> {
        self.owned_record(ctx, org, KIND_SKILL, skill).await
    }

    pub(super) async fn inventory<T: serde::de::DeserializeOwned>(
        &self,
        org: PublicId,
        project: PublicId,
        kind: &str,
        grant_kind: &str,
    ) -> DomainResult<Vec<ProjectResource<T>>> {
        let org_id = org.encode();
        let rows = self
            .deps
            .resources
            .list(kind, Some(&org_id), None, None, false)
            .await?;
        let grants = self
            .deps
            .resources
            .list(
                grant_kind,
                Some(&org_id),
                Some(&project.encode()),
                None,
                false,
            )
            .await?;
        Ok(available(project, rows, grants))
    }

    pub async fn project_secret_accesses(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
    ) -> DomainResult<Vec<ProjectResource<SecretMetadata>>> {
        ctx.require_project(org, project, Action::ProjectSecretsList)?;
        self.inventory(org, project, KIND_SECRET, KIND_SECRET_GRANT)
            .await
    }

    pub async fn project_skill_accesses(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
    ) -> DomainResult<Vec<ProjectResource<Skill>>> {
        ctx.require_project(org, project, Action::ProjectRead)?;
        self.inventory(org, project, KIND_SKILL, KIND_SKILL_GRANT)
            .await
    }

    pub async fn resource_grants(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        target: PublicId,
    ) -> DomainResult<Vec<(ResourceGrant, Project)>> {
        let (kind, grant_kind, action) = match target.kind() {
            IdKind::Secret => (KIND_SECRET, KIND_SECRET_GRANT, Action::OrgSecretsList),
            IdKind::Skill => (KIND_SKILL, KIND_SKILL_GRANT, Action::OrgRead),
            _ => return Err(DomainError::validation("invalid grant target")),
        };
        ctx.require_org(org, action)?;
        let id = target.encode();
        let org_id = org.encode();
        self.deps
            .resources
            .get(kind, &id)
            .await?
            .filter(|row| row.org_id.as_deref() == Some(&org_id) && can_read_owned(ctx, row))
            .ok_or_else(|| DomainError::not_found("grant target not found"))?;
        let projects: BTreeMap<_, _> = self
            .auth
            .list_visible_projects(ctx, org)
            .await?
            .into_iter()
            .map(|(p, _)| (p.id, p))
            .collect();
        let rows = self
            .deps
            .resources
            .list(grant_kind, Some(&org_id), None, Some(&id), false)
            .await?;
        let mut grants = Vec::new();
        for row in rows {
            if grant_target(&row) != Some(&id) {
                continue;
            }
            let grant = if kind == KIND_SECRET {
                ResourceGrant::from(decode::<SecretGrant>(&row)?)
            } else {
                ResourceGrant::from(decode::<SkillGrant>(&row)?)
            };
            if let Some(project) = projects.get(&grant.project_id) {
                grants.push((grant, project.clone()));
            }
        }
        Ok(grants)
    }
}
