//! Ownership never changes after creation. Acquire the organization lock,
//! the project lock when applicable, then the live secret or skill. The
//! resource may have a newer version by the time the final lock is taken.
use super::*;
use crate::agent_runtime_service::{KIND_AGENT, KIND_AGENT_CONFIG, KIND_MODEL_PROVIDER};
use crate::platform_service::{
    KIND_EVENT_WEBHOOK, KIND_INTEGRATION, KIND_MACHINE_POOL, KIND_OTEL_EXPORTER,
};

#[derive(Debug, serde::Deserialize, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OwnerInput {
    User {},
    Project { project_id: String },
    Org {},
}

impl OwnerInput {
    /// Parse the immutable owner. Service writes independently check the live
    /// role and derive user ownership from the authenticated principal.
    pub fn parts(&self) -> DomainResult<(SecretOwnerKind, Option<PublicId>)> {
        Ok(match self {
            Self::User {} => (SecretOwnerKind::User, None),
            Self::Project { project_id } => (
                SecretOwnerKind::Project,
                Some(PublicId::parse(IdKind::Project, project_id)?),
            ),
            Self::Org {} => (SecretOwnerKind::Org, None),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Owner {
    pub kind: SecretOwnerKind,
    pub project: Option<PublicId>,
    pub user: Option<PublicId>,
}

impl Owner {
    pub(super) fn new(
        ctx: &AuthContext,
        kind: SecretOwnerKind,
        project: Option<PublicId>,
    ) -> DomainResult<Self> {
        if (kind == SecretOwnerKind::Project) != project.is_some() {
            return Err(DomainError::validation(
                "owner_project_id must be set exactly for project ownership",
            ));
        }
        Ok(Self {
            kind,
            project,
            user: (kind == SecretOwnerKind::User).then_some(ctx.principal_id),
        })
    }

    pub(super) fn of(row: &StoredResource) -> DomainResult<Self> {
        let (id, org, kind, project, user) = match row.kind.as_str() {
            KIND_SECRET => {
                let meta: SecretMetadata = decode(row)?;
                (
                    meta.id,
                    meta.org_id,
                    meta.owner_kind,
                    meta.owner_project_id,
                    meta.owner_user_id,
                )
            }
            KIND_SKILL => {
                let skill: Skill = decode(row)?;
                (
                    skill.id,
                    skill.org_id,
                    skill.owner_kind,
                    skill.owner_project_id,
                    skill.owner_user_id,
                )
            }
            _ => return Err(DomainError::validation("invalid owned resource kind")),
        };
        if !matches!(
            (row.kind.as_str(), id.kind()),
            (KIND_SECRET, IdKind::Secret) | (KIND_SKILL, IdKind::Skill)
        ) || org.kind() != IdKind::Organization
            || project.is_some_and(|id| id.kind() != IdKind::Project)
            || user.is_some_and(|id| id.kind() != IdKind::User)
            || row.id != id.encode()
            || row.org_id.as_deref() != Some(&org.encode())
            || row.project_id != project.map(PublicId::encode)
            || (kind == SecretOwnerKind::Project) != project.is_some()
            || (kind == SecretOwnerKind::User) != user.is_some()
        {
            return Err(DomainError::internal("inconsistent resource ownership"));
        }
        Ok(Self {
            kind,
            project,
            user,
        })
    }
}

impl SecretSkillMemoryService {
    pub(super) async fn owner_write(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        owner: Owner,
        kind: &str,
    ) -> DomainResult<Box<dyn ResourceWritePort>> {
        let (org_action, project_action) = match kind {
            KIND_SECRET => (Action::OrgSecretsManage, Action::ProjectSecretsManage),
            KIND_SKILL => (Action::OrgManage, Action::ProjectManage),
            _ => return Err(DomainError::validation("invalid owned resource kind")),
        };
        match owner.kind {
            SecretOwnerKind::Org => Ok(self.auth.org_write(ctx, org, org_action).await?.0),
            SecretOwnerKind::Project => {
                let project = owner
                    .project
                    .ok_or_else(|| DomainError::validation("missing owner project"))?;
                Ok(self
                    .auth
                    .project_write(ctx, org, project, project_action)
                    .await?
                    .0)
            }
            SecretOwnerKind::User => {
                ctx.require_user()?;
                if owner.user != Some(ctx.principal_id) {
                    return Err(DomainError::forbidden(
                        "cannot modify another user's resource",
                    ));
                }
                Ok(self.auth.org_write(ctx, org, Action::OrgRead).await?.0)
            }
        }
    }

    pub(super) async fn lock_owned(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        kind: &str,
        id: PublicId,
    ) -> DomainResult<(Box<dyn ResourceWritePort>, StoredResource)> {
        ctx.require_org(org, Action::OrgRead)?;
        let missing = || DomainError::not_found(format!("{kind} not found"));
        let prior = self
            .deps
            .resources
            .get(kind, &id.encode())
            .await?
            .filter(|r| r.org_id.as_deref() == Some(&org.encode()))
            .ok_or_else(missing)?;
        let owner = Owner::of(&prior)?;
        let mut tx = self.owner_write(ctx, org, owner, kind).await?;
        let current = tx
            .lock(kind, &prior.id)
            .await?
            .filter(|r| r.org_id == prior.org_id)
            .ok_or_else(missing)?;
        if Owner::of(&current)? != owner {
            return Err(DomainError::conflict("resource ownership changed"));
        }
        Ok((tx, current))
    }

    pub async fn delete_secret(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: PublicId,
    ) -> DomainResult<()> {
        let (mut tx, row) = self.lock_owned(ctx, org, KIND_SECRET, id).await?;
        let meta: SecretMetadata = decode(&row)?;
        remove_owned_resource(&mut *tx, &row).await?;
        let details = serde_json::json!({"name": meta.name});
        let entry = self.secret_entry(ctx, &meta, "secret.deleted", details);
        self.audit.commit_with_audit(tx, vec![entry]).await
    }

    pub async fn delete_skill(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: PublicId,
    ) -> DomainResult<()> {
        let (mut tx, row) = self.lock_owned(ctx, org, KIND_SKILL, id).await?;
        remove_owned_resource(&mut *tx, &row).await?;
        tx.commit().await
    }
}

fn references_secret(row: &StoredResource, id: &str) -> bool {
    let val = &row.payload;
    [
        "credential_secret_id",
        "provider_auth_secret_id",
        "signing_secret_id",
    ]
    .iter()
    .any(|key| val[key].as_str() == Some(id))
        || val["fallback_credential_secret_ids"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|v| v.as_str() == Some(id)))
        || [
            "secret_headers",
            "secret_env",
            "default_machine_secret_env",
            "default_machine_secret_env_overlay",
        ]
        .iter()
        .any(|key| {
            val[*key]
                .as_object()
                .is_some_and(|map| map.values().any(|v| v.as_str() == Some(id)))
        })
}

async fn check_skill_references(
    tx: &mut dyn ResourceWritePort,
    row: &StoredResource,
    org: ResourceFilter<'_>,
) -> DomainResult<()> {
    let skill: Skill = decode(row)?;
    let mut projects = BTreeSet::new();
    if let Some(pid) = skill.owner_project_id {
        projects.insert(pid.encode());
    }
    for grant in tx
        .list(
            KIND_SKILL_GRANT,
            ResourceFilter {
                parent_id: Some(&row.id),
                ..org
            },
        )
        .await?
    {
        if grants::grant_target(&grant) == Some(&row.id)
            && let Some(pid) = grant.project_id
        {
            projects.insert(pid);
        }
    }
    // A name resolves only in projects with ownership or an active grant.
    // An explicit ID is unambiguous across the organization.
    let active_configs: BTreeSet<_> = tx
        .list(KIND_AGENT, org)
        .await?
        .into_iter()
        .filter(|a| a.payload["state"] == "active")
        .filter_map(|a| {
            Some((
                a.project_id?,
                a.payload["current_config_id"].as_str()?.to_owned(),
            ))
        })
        .collect();
    if active_configs.is_empty() {
        return Ok(());
    }
    for config in tx.list(KIND_AGENT_CONFIG, org).await? {
        let Some(pid) = config.project_id else {
            continue;
        };
        if !active_configs.contains(&(pid.clone(), config.id)) {
            continue;
        }
        if config
            .payload
            .pointer("/compiled/definition/skills")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|skills| {
                skills
                    .iter()
                    .any(|s| s == &row.id || (s == &skill.name && projects.contains(&pid)))
            })
        {
            return Err(DomainError::conflict(
                "an active agent references this skill",
            ));
        }
    }
    Ok(())
}

/// Shared by explicit deletion, account withdrawal and membership removal.
/// The caller holds the organization lock and owns the encompassing commit.
pub(crate) async fn remove_owned_resource(
    tx: &mut dyn ResourceWritePort,
    row: &StoredResource,
) -> DomainResult<()> {
    Owner::of(row)?;
    if tx.lock(&row.kind, &row.id).await?.as_ref() != Some(row) {
        return Err(DomainError::conflict("resource changed before deletion"));
    }
    let org = ResourceFilter {
        org_id: row.org_id.as_deref(),
        ..Default::default()
    };
    if row.kind == KIND_SECRET {
        for kind in [
            KIND_MODEL_PROVIDER,
            KIND_MACHINE_POOL,
            crate::platform_service::KIND_MACHINE,
            crate::platform_service::KIND_POOL_GRANT,
            KIND_INTEGRATION,
            KIND_EVENT_WEBHOOK,
            KIND_OTEL_EXPORTER,
        ] {
            if tx
                .list(kind, org)
                .await?
                .iter()
                .any(|r| references_secret(r, &row.id))
            {
                return Err(DomainError::conflict(format!(
                    "a {kind} still references this secret"
                )));
            }
        }
    } else {
        check_skill_references(tx, row, org).await?;
    }
    tx.erase_secret_or_skill(row).await
}

/// Check visibility through ownership, independently of project grants.
/// Malformed rows are never returned by list or detail handlers.
pub fn can_read_owned(ctx: &AuthContext, row: &StoredResource) -> bool {
    let Some(org) = row
        .org_id
        .as_deref()
        .and_then(|s| PublicId::parse(IdKind::Organization, s).ok())
    else {
        return false;
    };
    let Ok(owner) = Owner::of(row) else {
        return false;
    };
    let secret = row.kind == KIND_SECRET;
    match owner.kind {
        SecretOwnerKind::Org => ctx.can_org(
            org,
            if secret {
                Action::OrgSecretsList
            } else {
                Action::OrgRead
            },
        ),
        SecretOwnerKind::Project => owner.project.is_some_and(|p| {
            ctx.can_project(
                org,
                p,
                if secret {
                    Action::ProjectSecretsList
                } else {
                    Action::ProjectRead
                },
            )
        }),
        SecretOwnerKind::User => {
            ctx.require_user().is_ok()
                && ctx.can_org(org, Action::OrgRead)
                && owner.user == Some(ctx.principal_id)
        }
    }
}
