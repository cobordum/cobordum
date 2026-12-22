use self::membership::{current_role, lock_org, lock_user, remove_rows, withdraw_access};
use crate::audit_service::AuditService;
use crate::context::AppDeps;
use base64::Engine;
use chrono::Duration;
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::bearer_token::{
    BearerTokenKind, encode_unbiased_secret_from_entropy, format_bearer_token, hash_token_sha256,
    parse_bearer_token,
};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::identity::{
    Actor, OrgApiKey, OrgInvitation, OrgMembership, Organization, PersonalAccessToken, Project,
    User, normalize_email, resource_name, validate_password_policy,
};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{
    Action, AuthContext, OrgRole, PrincipalKind, ProjectAccessSummary, ProjectRole,
    validate_api_key_org_role, validate_membership_change,
};
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort, StoredResource};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use subtle::ConstantTimeEq;

mod accounts;
mod authentication;
mod creation;
mod deletion;
mod invitations;
mod membership;
mod oauth;
pub use authentication::{CredentialRef, OAuthScope};
pub use creation::OrganizationSetup;
pub(crate) use membership::current_project_grant;
pub use membership::{CurrentMembership, MemberAssistant};

fn serialize<T: Serialize>(value: &T) -> DomainResult<serde_json::Value> {
    serde_json::to_value(value).map_err(|e| DomainError::internal(e.to_string()))
}

fn deserialize<T: serde::de::DeserializeOwned>(row: &StoredResource) -> DomainResult<T> {
    serde_json::from_value(row.payload.clone()).map_err(|e| DomainError::internal(e.to_string()))
}

pub const KIND_USER: &str = "user";
pub const KIND_CREDENTIAL: &str = "user_credential";
pub const KIND_SESSION: &str = "browser_session";
pub const KIND_PAT: &str = "pat";
pub const KIND_ORG: &str = "org";
pub const KIND_PROJECT: &str = "project";
pub const KIND_ORG_MEMBER: &str = "org_membership";
pub const KIND_PROJECT_MEMBER: &str = "project_membership";
pub const KIND_ORG_API_KEY: &str = "org_api_key";
pub const KIND_INVITATION: &str = "org_invitation";
pub const KIND_ACTOR: &str = "actor";
pub const KIND_VERIFY_TOKEN: &str = "auth_verify_token";
pub const KIND_DEVICE_FLOW: &str = "auth_device_flow";
pub const KIND_OAUTH_TOKEN: &str = "oauth_token";
pub const KIND_OAUTH_CODE: &str = "oauth_code";
pub const KIND_DAEMON_TOKEN: &str = "machine_daemon_token";

#[derive(Clone, Serialize, Deserialize)]
pub struct AuthSessionTokens {
    pub user: User,
    pub session_token: String,
    pub csrf_token: String,
}

impl std::fmt::Debug for AuthSessionTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthSessionTokens")
            .field("user_id", &self.user.id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Serialize)]
pub struct ProjectGrant {
    pub project_id: PublicId,
    pub project_name: String,
    pub role: ProjectRole,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Clone)]
pub struct AuthOrgService {
    deps: Arc<AppDeps>,
    audit: AuditService,
    /// Checked in place of a missing password. See `check_password`.
    decoy_hash: Arc<OnceLock<String>>,
}

impl std::fmt::Debug for AuthOrgService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthOrgService").finish()
    }
}

impl AuthOrgService {
    pub fn new(deps: Arc<AppDeps>, audit: AuditService) -> Self {
        Self {
            deps,
            audit,
            decoy_hash: Arc::default(),
        }
    }

    /// Single-use codes keep their expiry for routine maintenance, but
    /// consuming a code and issuing its replacement always commit together.
    async fn consume_code(
        &self,
        tx: &mut dyn ResourceWritePort,
        code: &StoredResource,
    ) -> DomainResult<()> {
        if tx.lock(&code.kind, &code.id).await?.as_ref() != Some(code) || self.expired(code) {
            return Err(DomainError::unauthorized(
                "invalid or expired authorization code",
            ));
        }
        let mut consumed = code.clone();
        consumed.state = Some("consumed".to_owned());
        consumed.updated_at = self.deps.clock.now();
        tx.replace(code, &consumed).await
    }

    pub async fn get_me(&self, ctx: &AuthContext) -> DomainResult<User> {
        ctx.require_user()?;
        let rec = self
            .deps
            .resources
            .get(KIND_USER, &ctx.principal_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("user not found"))?;
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))
    }

    pub async fn list_orgs(&self, ctx: &AuthContext) -> DomainResult<Vec<Organization>> {
        ctx.require_account()?;
        let mut out = Vec::new();
        for org_id in ctx.org_roles.keys() {
            if ctx.can_org(*org_id, Action::OrgRead)
                && let Some(rec) = self.deps.resources.get(KIND_ORG, &org_id.encode()).await?
                && let Ok(org) = serde_json::from_value::<Organization>(rec.payload)
            {
                out.push(org);
            }
        }
        out.sort_by(|a, b| (&a.name, a.id).cmp(&(&b.name, b.id)));
        Ok(out)
    }

    pub async fn list_visible_projects(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
    ) -> DomainResult<Vec<(Project, ProjectAccessSummary)>> {
        ctx.require_org(org_id, Action::OrgRead)?;
        let rows = self
            .deps
            .resources
            .list(KIND_PROJECT, Some(&org_id.encode()), None, None, false)
            .await?;
        let mut out = Vec::new();
        for r in rows {
            if let Ok(proj) = serde_json::from_value::<Project>(r.payload)
                && ctx.can_project(org_id, proj.id, Action::ProjectRead)
            {
                let access = ProjectAccessSummary::for_context(ctx, org_id, proj.id);
                out.push((proj, access));
            }
        }
        Ok(out)
    }

    pub async fn get_project(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
    ) -> DomainResult<Project> {
        ctx.require_project(org_id, project_id, Action::ProjectRead)?;
        let rec = self
            .deps
            .resources
            .get(KIND_PROJECT, &project_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("project not found"))?;
        if rec.org_id.as_deref() != Some(&org_id.encode()) {
            return Err(DomainError::not_found("project not found in org"));
        }
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))
    }

    pub async fn rename_project(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        new_name: &str,
    ) -> DomainResult<Project> {
        let (mut tx, prior) = self
            .project_write(ctx, org_id, project_id, Action::ProjectManage)
            .await?;
        let mut rec = prior.clone();
        let mut project: Project = deserialize(&rec)?;
        let now = self.deps.clock.now();
        project.name = resource_name(new_name)?;
        project.updated_at = now;
        rec.name = Some(project.name.clone());
        rec.payload =
            serde_json::to_value(&project).map_err(|e| DomainError::internal(e.to_string()))?;
        rec.updated_at = now;
        tx.replace(&prior, &rec).await?;
        let entry = self.audit.succeeded(
            Some(org_id),
            Some(project_id),
            Some(ctx.principal_id),
            AuditCategory::Rbac,
            "project.renamed",
            Some(project_id.encode()),
            serde_json::json!({"name": project.name}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok(project)
    }

    pub async fn list_principal_projects(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        principal_id: PublicId,
    ) -> DomainResult<Vec<ProjectGrant>> {
        let (mut tx, _) = self.org_write(ctx, org_id, Action::OrgManage).await?;
        if current_role(&mut *tx, org_id, principal_id)
            .await?
            .is_none()
        {
            return Err(DomainError::not_found(
                "principal not found in organization",
            ));
        }
        let filter = ResourceFilter {
            org_id: Some(&org_id.encode()),
            parent_id: Some(&principal_id.encode()),
            ..Default::default()
        };
        let rows = tx.list(KIND_PROJECT_MEMBER, filter).await?;
        let projects: HashMap<_, _> = tx
            .list(
                KIND_PROJECT,
                ResourceFilter {
                    org_id: filter.org_id,
                    ..Default::default()
                },
            )
            .await?
            .into_iter()
            .filter_map(|r| Some((r.id, r.name?)))
            .collect();
        tx.commit().await?;
        let mut out = Vec::new();
        for r in rows {
            if let Some(pid_s) = r.project_id.as_deref()
                && let Ok(pid) = PublicId::parse(IdKind::Project, pid_s)
                && let Some(role_v) = r.payload.get("role")
                && let Ok(role) = serde_json::from_value::<ProjectRole>(role_v.clone())
                && let Some(name) = projects.get(pid_s)
                && r.state.as_deref() == Some("active")
            {
                out.push(ProjectGrant {
                    project_id: pid,
                    project_name: name.clone(),
                    role,
                    created_at: r.created_at,
                });
            }
        }
        Ok(out)
    }

    pub async fn create_org_api_key(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        name: &str,
        role: OrgRole,
    ) -> DomainResult<(OrgApiKey, String)> {
        ctx.require_user()?;
        let (mut tx, _) = self.org_write(ctx, org_id, Action::OrgManage).await?;
        validate_api_key_org_role(role)?;
        let name = resource_name(name)?;
        let now = self.deps.clock.now();
        let key_id = PublicId::new(IdKind::OrgApiKey);
        let entropy = self.deps.ids.random_bytes(96);
        let secret = encode_unbiased_secret_from_entropy(&entropy)?;
        let raw_token = format_bearer_token(BearerTokenKind::Org, &secret)?;
        let token_hash = hash_token_sha256(&raw_token);
        let key = OrgApiKey {
            created_by_user_id: (ctx.principal_kind == PrincipalKind::User)
                .then_some(ctx.principal_id),
            updated_at: Some(now),
            id: key_id,
            org_id,
            name,
            role,
            created_at: now,
            last_used_at: None,
            revoked_at: None,
        };
        tx.insert(&StoredResource {
            id: key_id.encode(),
            org_id: Some(org_id.encode()),
            project_id: None,
            parent_id: Some(org_id.encode()),
            kind: KIND_ORG_API_KEY.to_owned(),
            name: Some(token_hash),
            state: Some("active".to_owned()),
            payload: serde_json::to_value(&key)
                .map_err(|e| DomainError::internal(e.to_string()))?,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
        // Mirror org membership for uniform RBAC evaluation
        tx.insert(&StoredResource {
            id: format!("{}:{}", org_id.encode(), key_id.encode()),
            org_id: Some(org_id.encode()),
            project_id: None,
            parent_id: Some(key_id.encode()),
            kind: KIND_ORG_MEMBER.to_owned(),
            name: None,
            state: Some("active".to_owned()),
            payload: serde_json::json!({"role": role}),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
        let entry = self.audit.succeeded(
            Some(org_id),
            None,
            Some(ctx.principal_id),
            AuditCategory::Auth,
            "auth.org_api_key_created",
            Some(key_id.encode()),
            serde_json::json!({"name": key.name, "role": role}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok((key, raw_token))
    }

    pub async fn update_org_api_key(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        key_id: PublicId,
        new_name: Option<String>,
        new_role: Option<OrgRole>,
    ) -> DomainResult<OrgApiKey> {
        ctx.require_user()?;
        let (mut tx, _) = self.org_write(ctx, org_id, Action::OrgManage).await?;
        if let Some(role) = new_role {
            validate_api_key_org_role(role)?;
        }
        let prior = tx
            .lock(KIND_ORG_API_KEY, &key_id.encode())
            .await?
            .filter(|r| {
                r.org_id.as_deref() == Some(&org_id.encode())
                    && r.state.as_deref() == Some("active")
            })
            .ok_or_else(|| DomainError::not_found("API key not found"))?;
        let mut rec = prior.clone();
        let mut key: OrgApiKey = deserialize(&prior)?;
        if key.id != key_id || key.org_id != org_id || key.revoked_at.is_some() {
            return Err(DomainError::not_found("API key not found"));
        }
        if let Some(name) = new_name {
            key.name = resource_name(&name)?;
        }
        let now = self.deps.clock.now();
        if let Some(role) = new_role {
            key.role = role;
            let binding = tx
                .lock(KIND_ORG_MEMBER, &format!("{org_id}:{key_id}"))
                .await?
                .filter(|r| {
                    r.org_id.as_deref() == Some(&org_id.encode())
                        && r.parent_id.as_deref() == Some(&key_id.encode())
                })
                .ok_or_else(|| DomainError::conflict("API key role is missing"))?;
            let mut mirror = binding.clone();
            mirror.payload["role"] = serialize(&role)?;
            mirror.updated_at = now;
            tx.replace(&binding, &mirror).await?;
            if role == OrgRole::Member {
                withdraw_access(&mut *tx, org_id, key_id, Some(role), now).await?;
            }
        }
        key.updated_at = Some(now);
        // IMPORTANT: preserve `rec.name` which stores the SHA-256 token_hash for auth lookup!
        rec.payload =
            serde_json::to_value(&key).map_err(|e| DomainError::internal(e.to_string()))?;
        rec.updated_at = now;
        tx.replace(&prior, &rec).await?;
        let entry = self.audit.succeeded(
            Some(org_id),
            None,
            Some(ctx.principal_id),
            AuditCategory::Auth,
            "auth.org_api_key_updated",
            Some(key_id.encode()),
            serde_json::json!({"name": key.name, "role": key.role}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok(key)
    }

    pub async fn list_org_api_keys(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
    ) -> DomainResult<Vec<OrgApiKey>> {
        ctx.require_org(org_id, Action::OrgManage)?;
        let rows = self
            .deps
            .resources
            .list(KIND_ORG_API_KEY, Some(&org_id.encode()), None, None, true)
            .await?;
        Ok(rows
            .into_iter()
            .filter_map(|r| {
                let mut key: OrgApiKey = serde_json::from_value(r.payload).ok()?;
                if let Some(when) = r.deleted_at {
                    key.revoked_at = Some(when);
                    key.updated_at = Some(when);
                }
                (key.org_id == org_id && key.id.encode() == r.id).then_some(key)
            })
            .collect())
    }

    pub async fn revoke_org_api_key(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        key_id: PublicId,
    ) -> DomainResult<OrgApiKey> {
        ctx.require_user()?;
        let (mut tx, _) = self.org_write(ctx, org_id, Action::OrgManage).await?;
        let Some(rec) = tx.lock(KIND_ORG_API_KEY, &key_id.encode()).await? else {
            drop(tx);
            return self
                .list_org_api_keys(ctx, org_id)
                .await?
                .into_iter()
                .find(|k| k.id == key_id && k.revoked_at.is_some())
                .ok_or_else(|| DomainError::not_found("API key not found"));
        };
        let mut key: OrgApiKey = deserialize(&rec)?;
        if rec.org_id.as_deref() != Some(&org_id.encode())
            || key.org_id != org_id
            || key.id != key_id
        {
            return Err(DomainError::not_found("API key not found"));
        }
        let now = self.deps.clock.now();
        key.revoked_at = Some(now);
        key.updated_at = Some(now);
        withdraw_access(&mut *tx, org_id, key_id, None, now).await?;
        if let Some(mirror) = tx
            .lock(KIND_ORG_MEMBER, &format!("{org_id}:{key_id}"))
            .await?
        {
            tx.remove(&mirror, now).await?;
        }
        tx.remove(&rec, now).await?;
        let entry = self.audit.succeeded(
            Some(org_id),
            None,
            Some(ctx.principal_id),
            AuditCategory::Auth,
            "auth.org_api_key_revoked",
            Some(key_id.encode()),
            serde_json::json!({}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok(key)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_actor(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        kind: &str,
        external_id: Option<String>,
        display_name: &str,
        metadata: serde_json::Value,
    ) -> DomainResult<Actor> {
        self.upsert_actor_in_namespace(
            ctx,
            org_id,
            project_id,
            kind,
            None,
            external_id,
            Some(display_name.to_owned()),
            Some(metadata),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_actor_in_namespace(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        kind: &str,
        tenant_id: Option<String>,
        external_id: Option<String>,
        display_name: Option<String>,
        metadata: Option<serde_json::Value>,
    ) -> DomainResult<Actor> {
        let (mut tx, _) = self
            .project_write(ctx, org_id, project_id, Action::ProjectManage)
            .await?;
        let actor = stage_actor(
            &mut *tx,
            self.deps.clock.now(),
            org_id,
            project_id,
            kind,
            tenant_id,
            external_id,
            display_name,
            metadata,
        )
        .await?;
        tx.commit().await?;
        Ok(actor)
    }
}

/// Stage an identity within an existing transaction that already holds the
/// project lock. Only the caller commits, alongside any attributed input.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn stage_actor(
    tx: &mut dyn ResourceWritePort,
    now: chrono::DateTime<chrono::Utc>,
    org_id: PublicId,
    project_id: PublicId,
    kind: &str,
    tenant_id: Option<String>,
    external_id: Option<String>,
    display_name: Option<String>,
    metadata: Option<serde_json::Value>,
) -> DomainResult<Actor> {
    let existing = if let Some(ext) = &external_id {
        // The index only narrows the candidates. Compare the full identity.
        tx.actors_by_external_id(org_id, project_id, ext)
            .await?
            .into_iter()
            .find(|row| {
                row.payload["kind"] == kind
                    && row.payload["provider_tenant_id"].as_str() == tenant_id.as_deref()
                    && row.payload["external_id"].as_str() == Some(ext.as_str())
            })
    } else {
        None
    };
    let (actor_id, created_at) = if let Some(prev) = &existing {
        (PublicId::parse(IdKind::Actor, &prev.id)?, prev.created_at)
    } else {
        (PublicId::new(IdKind::Actor), now)
    };
    let previous = existing.as_ref().map(deserialize::<Actor>).transpose()?;
    if let Some(record) = &previous
        && display_name
            .as_ref()
            .is_none_or(|name| name == &record.display_name)
        && metadata
            .as_ref()
            .is_none_or(|data| data == &record.metadata)
    {
        return Ok(record.clone());
    }
    let actor = Actor {
        id: actor_id,
        org_id,
        project_id,
        kind: kind.to_owned(),
        external_id,
        provider_tenant_id: tenant_id,
        display_name: display_name
            .or_else(|| previous.as_ref().map(|a| a.display_name.clone()))
            .unwrap_or_default(),
        metadata: metadata
            .or_else(|| previous.map(|a| a.metadata))
            .unwrap_or_else(|| serde_json::json!({})),
        created_at,
        updated_at: now,
    };
    let row = StoredResource {
        id: actor.id.encode(),
        org_id: Some(org_id.encode()),
        project_id: Some(project_id.encode()),
        parent_id: Some(project_id.encode()),
        kind: KIND_ACTOR.to_owned(),
        name: Some(actor.display_name.clone()),
        state: Some("active".to_owned()),
        payload: serde_json::to_value(&actor).map_err(|e| DomainError::internal(e.to_string()))?,
        created_at,
        updated_at: now,
        deleted_at: None,
    };
    if let Some(prior) = existing {
        tx.replace(&prior, &row).await?;
    } else {
        tx.insert(&row).await?;
    }
    Ok(actor)
}
