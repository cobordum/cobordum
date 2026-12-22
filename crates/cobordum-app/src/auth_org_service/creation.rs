//! Organization and project creation share a transaction with their replay
//! receipt. Store only IDs so a retry sees the current resource and role.
//! Account and organization locks respectively serialize the first insert.
use super::*;
use crate::platform_service::{BudgetAttachment, stage_creation_budgets};
use chrono::{DateTime, Utc};

const KIND_CREATION: &str = "identity_creation";

#[derive(Debug, Serialize)]
pub struct OrganizationSetup {
    pub org: Organization,
    pub project: Project,
    pub membership: OrgMembership,
}

fn receipt_id(
    actor: PublicId,
    org: Option<PublicId>,
    key: Option<&str>,
) -> DomainResult<Option<String>> {
    let Some(key) = key else {
        return Ok(None);
    };
    if key.trim().is_empty() || key.len() > 255 {
        return Err(DomainError::validation("invalid Idempotency-Key"));
    }
    // Organization ID is absent only for organization creation. Encoded
    // public IDs cannot contain the separator.
    Ok(Some(hash_token_sha256(&format!(
        "{actor}:{}:{key}",
        org.map(PublicId::encode).unwrap_or_default()
    ))))
}

async fn insert_project(
    tx: &mut dyn ResourceWritePort,
    org_id: PublicId,
    actor: PublicId,
    name: &str,
    receipt: Option<String>,
    now: DateTime<Utc>,
) -> DomainResult<Project> {
    let name = resource_name(name)?;
    let proj_id = PublicId::new(IdKind::Project);
    let project = Project {
        id: proj_id,
        org_id,
        name,
        created_at: now,
        updated_at: now,
        deleted_at: None,
    };
    tx.insert(&StoredResource {
        id: proj_id.encode(),
        org_id: Some(org_id.encode()),
        project_id: Some(proj_id.encode()),
        parent_id: Some(org_id.encode()),
        kind: KIND_PROJECT.to_owned(),
        name: Some(project.name.clone()),
        state: Some("active".to_owned()),
        payload: serde_json::to_value(&project)
            .map_err(|e| DomainError::internal(e.to_string()))?,
        created_at: now,
        updated_at: now,
        deleted_at: None,
    })
    .await?;

    if let Some(id) = receipt {
        tx.insert(&StoredResource {
            id,
            kind: KIND_CREATION.to_owned(),
            org_id: Some(org_id.encode()),
            project_id: Some(proj_id.encode()),
            parent_id: Some(actor.encode()),
            name: None,
            state: None,
            payload: serde_json::Value::Null,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
    }
    Ok(project)
}

async fn replay_project(
    tx: &mut dyn ResourceWritePort,
    receipt: &StoredResource,
    org: PublicId,
    actor: PublicId,
) -> DomainResult<Project> {
    let missing = || DomainError::not_found("created project is no longer available");
    if receipt.org_id.as_deref() != Some(&org.encode())
        || receipt.parent_id.as_deref() != Some(&actor.encode())
    {
        return Err(missing());
    }
    let id = receipt.project_id.as_deref().ok_or_else(missing)?;
    let row = tx
        .lock(KIND_PROJECT, id)
        .await?
        .filter(|r| r.org_id == receipt.org_id && r.state.as_deref() == Some("active"))
        .ok_or_else(missing)?;
    let project: Project = deserialize(&row)?;
    if project.org_id != org || project.id.encode() != id {
        return Err(missing());
    }
    Ok(project)
}

impl AuthOrgService {
    pub async fn create_org(
        &self,
        ctx: &AuthContext,
        name: &str,
    ) -> DomainResult<(Organization, Project)> {
        let (setup, _) = self.create_org_once(ctx, name, None).await?;
        Ok((setup.org, setup.project))
    }

    pub async fn create_org_once(
        &self,
        ctx: &AuthContext,
        name: &str,
        key: Option<&str>,
    ) -> DomainResult<(OrganizationSetup, bool)> {
        self.create_org_with_budgets(ctx, name, key, &[]).await
    }

    pub async fn create_org_with_budgets(
        &self,
        ctx: &AuthContext,
        name: &str,
        key: Option<&str>,
        budgets: &[BudgetAttachment],
    ) -> DomainResult<(OrganizationSetup, bool)> {
        ctx.require_user()?;
        let receipt = receipt_id(ctx.principal_id, None, key)?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let me: User = deserialize(&lock_user(&mut *tx, ctx.principal_id).await?)?;
        if let Some(id) = &receipt
            && let Some(prior) = tx.lock(KIND_CREATION, id).await?
        {
            let missing = || DomainError::not_found("created organization is no longer available");
            let oid = prior.org_id.as_deref().ok_or_else(missing)?;
            let org_id = PublicId::parse(IdKind::Organization, oid)?;
            let org: Organization = deserialize(&lock_org(&mut *tx, org_id).await?)?;
            let membership = tx
                .lock(KIND_ORG_MEMBER, &format!("{oid}:{}", me.id))
                .await?
                .and_then(|r| membership::member(&r, org_id))
                .ok_or_else(missing)?;
            let project = replay_project(&mut *tx, &prior, org_id, me.id).await?;
            if membership.role == OrgRole::Member
                && !membership::current_project_grant(&mut *tx, org_id, project.id, me.id)
                    .await?
                    .is_some_and(|role| {
                        cobordum_domain::rbac::project_role_grants(role, Action::ProjectRead)
                    })
            {
                return Err(missing());
            }
            tx.commit().await?;
            return Ok((
                OrganizationSetup {
                    org,
                    project,
                    membership,
                },
                false,
            ));
        }
        let name = resource_name(name)?;
        let now = self.deps.clock.now();
        let org_id = PublicId::new(IdKind::Organization);
        let org = Organization {
            id: org_id,
            name,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        tx.insert(&StoredResource {
            id: org_id.encode(),
            org_id: Some(org_id.encode()),
            project_id: None,
            parent_id: None,
            kind: KIND_ORG.to_owned(),
            name: Some(org.name.clone()),
            state: Some("active".to_owned()),
            payload: serde_json::to_value(&org)
                .map_err(|e| DomainError::internal(e.to_string()))?,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;

        // Owner membership for creator
        let membership = OrgMembership {
            welcome_pending: true,
            org_id,
            user_id: me.id,
            role: OrgRole::Owner,
            email: me.email,
            display_name: me.display_name,
            created_at: now,
        };
        tx.insert(&membership::member_record(&membership)?).await?;

        let project =
            insert_project(&mut *tx, org_id, ctx.principal_id, "Default", receipt, now).await?;
        stage_creation_budgets(&mut *tx, org_id, None, budgets, now).await?;
        let entry = self.audit.succeeded(
            Some(org_id),
            Some(project.id),
            Some(ctx.principal_id),
            AuditCategory::Rbac,
            "org.created",
            Some(org_id.encode()),
            serde_json::json!({"name": org.name}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;

        Ok((
            OrganizationSetup {
                org,
                project,
                membership,
            },
            true,
        ))
    }

    pub async fn create_project(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        name: &str,
    ) -> DomainResult<Project> {
        self.create_project_once(ctx, org_id, name, None)
            .await
            .map(|(project, _)| project)
    }

    pub async fn create_project_once(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        name: &str,
        key: Option<&str>,
    ) -> DomainResult<(Project, bool)> {
        self.create_project_with_budgets(ctx, org_id, name, key, &[])
            .await
    }

    pub async fn create_project_with_budgets(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        name: &str,
        key: Option<&str>,
        budgets: &[BudgetAttachment],
    ) -> DomainResult<(Project, bool)> {
        let receipt = receipt_id(ctx.principal_id, Some(org_id), key)?;
        let (mut tx, _) = self.org_write(ctx, org_id, Action::OrgManage).await?;
        if let Some(id) = &receipt
            && let Some(prior) = tx.lock(KIND_CREATION, id).await?
        {
            let project = replay_project(&mut *tx, &prior, org_id, ctx.principal_id).await?;
            tx.commit().await?;
            return Ok((project, false));
        }
        let now = self.deps.clock.now();
        let project =
            insert_project(&mut *tx, org_id, ctx.principal_id, name, receipt, now).await?;
        stage_creation_budgets(&mut *tx, org_id, Some(project.id), budgets, now).await?;
        let entry = self.audit.succeeded(
            Some(org_id),
            Some(project.id),
            Some(ctx.principal_id),
            AuditCategory::Rbac,
            "project.created",
            Some(project.id.encode()),
            serde_json::json!({"name": project.name}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok((project, true))
    }
}
