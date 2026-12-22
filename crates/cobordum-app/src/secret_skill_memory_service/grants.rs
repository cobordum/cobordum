//! Ownership and grant checks are shared across HTTP, MCP and agent reads.
use super::*;

/// The indexed relationship and typed payload must describe the same grant.
pub(super) fn grant_target(row: &StoredResource) -> Option<&str> {
    let (id, org, project, target) = match row.kind.as_str() {
        KIND_SECRET_GRANT => {
            let g: SecretGrant = decode(row).ok()?;
            if g.id.kind() != IdKind::SecretGrant || g.secret_id.kind() != IdKind::Secret {
                return None;
            }
            (g.id, g.org_id, g.project_id, g.secret_id)
        }
        KIND_SKILL_GRANT => {
            let g: SkillGrant = decode(row).ok()?;
            if g.id.kind() != IdKind::SkillGrant || g.skill_id.kind() != IdKind::Skill {
                return None;
            }
            (g.id, g.org_id, g.project_id, g.skill_id)
        }
        _ => return None,
    };
    let parent = row.parent_id.as_deref()?;
    (row.state.as_deref() == Some("active")
        && row.deleted_at.is_none()
        && id.encode() == row.id
        && org.kind() == IdKind::Organization
        && project.kind() == IdKind::Project
        && row.org_id.as_deref() == Some(&org.encode())
        && row.project_id.as_deref() == Some(&project.encode())
        && parent == target.encode())
    .then_some(parent)
}

pub(super) fn granted_ids(grants: Vec<StoredResource>) -> BTreeSet<String> {
    grants
        .into_iter()
        .filter_map(|row| {
            grant_target(&row)?;
            row.parent_id
        })
        .collect()
}

impl SecretSkillMemoryService {
    /// HTTP identifies the grant through the source and MCP through the
    /// receiving project. Serialize both paths against grant creation,
    /// credential attachment and project or source removal.
    pub async fn revoke_grant(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        scope: PublicId,
        grant: PublicId,
    ) -> DomainResult<()> {
        let (kind, action) = match grant.kind() {
            IdKind::SecretGrant => (KIND_SECRET_GRANT, Action::OrgSecretsManage),
            IdKind::SkillGrant => (KIND_SKILL_GRANT, Action::OrgManage),
            _ => return Err(DomainError::validation("invalid grant identity")),
        };
        let (mut tx, _) = self.auth.org_write(ctx, org, action).await?;
        let row = tx
            .lock(kind, &grant.encode())
            .await?
            .filter(|r| {
                r.org_id.as_deref() == Some(&org.encode())
                    && match scope.kind() {
                        IdKind::Project => r.project_id.as_deref() == Some(&scope.encode()),
                        IdKind::Secret | IdKind::Skill => {
                            r.parent_id.as_deref() == Some(&scope.encode())
                        }
                        _ => false,
                    }
            })
            .ok_or_else(|| DomainError::not_found("grant not found"))?;
        tx.remove(&row, self.deps.clock.now()).await?;
        self.commit_grant(ctx, org, tx, "grant.revoked", &row).await
    }

    pub async fn grant_secret_to_project(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        secret_id: PublicId,
        project_id: PublicId,
    ) -> DomainResult<SecretGrant> {
        ctx.require_org(org_id, Action::OrgSecretsManage)?;
        let grant = SecretGrant {
            id: PublicId::new(IdKind::SecretGrant),
            org_id,
            secret_id,
            project_id,
            created_at: self.deps.clock.now(),
        };
        let row = self
            .create_grant(
                ctx,
                org_id,
                project_id,
                secret_id,
                grant.id,
                encode(&grant)?,
            )
            .await?;
        decode(&row)
    }

    pub async fn grant_skill_to_project(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        skill_id: PublicId,
        project_id: PublicId,
    ) -> DomainResult<SkillGrant> {
        ctx.require_org(org_id, Action::OrgManage)?;
        let grant = SkillGrant {
            id: PublicId::new(IdKind::SkillGrant),
            org_id,
            skill_id,
            project_id,
            created_at: self.deps.clock.now(),
        };
        let row = self
            .create_grant(ctx, org_id, project_id, skill_id, grant.id, encode(&grant)?)
            .await?;
        decode(&row)
    }

    async fn create_grant(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        target: PublicId,
        grant_id: PublicId,
        payload: serde_json::Value,
    ) -> DomainResult<StoredResource> {
        let (kind, grant_kind) = match (target.kind(), grant_id.kind()) {
            (IdKind::Secret, IdKind::SecretGrant) => (KIND_SECRET, KIND_SECRET_GRANT),
            (IdKind::Skill, IdKind::SkillGrant) => (KIND_SKILL, KIND_SKILL_GRANT),
            _ => return Err(DomainError::validation("invalid grant target")),
        };
        let (mut tx, _) = self
            .auth
            .project_write(ctx, org, project, Action::ProjectManage)
            .await?;
        let resource = tx
            .lock(kind, &target.encode())
            .await?
            .filter(|r| r.org_id.as_deref() == Some(&org.encode()))
            .ok_or_else(|| DomainError::not_found(format!("{kind} not found in organization")))?;
        if Owner::of(&resource)?.kind != SecretOwnerKind::Org {
            return Err(DomainError::forbidden(format!(
                "only organization-owned {kind}s may be granted to projects"
            )));
        }
        let filter = ResourceFilter {
            org_id: Some(&org.encode()),
            project_id: Some(&project.encode()),
            parent_id: Some(&resource.id),
            ..Default::default()
        };
        let mut existing = tx.list(grant_kind, filter).await?;
        if let Some(row) = existing.pop() {
            if !existing.is_empty() || grant_target(&row) != Some(&resource.id) {
                return Err(DomainError::conflict("invalid or ambiguous grant"));
            }
            tx.commit().await?;
            return Ok(row);
        }
        let now = self.deps.clock.now();
        let row = StoredResource {
            id: grant_id.encode(),
            org_id: Some(org.encode()),
            project_id: Some(project.encode()),
            parent_id: Some(target.encode()),
            kind: grant_kind.to_owned(),
            name: None,
            state: Some("active".to_owned()),
            payload,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        tx.insert(&row).await?;
        self.commit_grant(ctx, org, tx, "grant.created", &row)
            .await?;
        Ok(row)
    }

    async fn commit_grant(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        tx: Box<dyn ResourceWritePort>,
        action: &str,
        row: &StoredResource,
    ) -> DomainResult<()> {
        let project = row
            .project_id
            .as_deref()
            .and_then(|id| PublicId::parse(IdKind::Project, id).ok());
        let entry = self.audit.succeeded(
            Some(org),
            project,
            Some(ctx.principal_id),
            AuditCategory::Rbac,
            action,
            Some(row.id.clone()),
            serde_json::json!({"grant_kind": row.kind, "resource_id": row.parent_id}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await
    }
}
