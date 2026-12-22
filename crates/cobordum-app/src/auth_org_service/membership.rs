//! All writers of memberships, invitations and project grants lock their
//! organization before reading access state. Account changes and admission
//! lock the user first. Never acquire a user lock under an organization lock.
//! Read an account's liveness without locking it instead: deactivation itself
//! must lock every organization whose memberships it removes.
use super::*;
use crate::agent_runtime_service::AgentRuntimeService;
use crate::secret_skill_memory_service::{KIND_SECRET, KIND_SKILL, remove_owned_resource};
use chrono::{DateTime, Utc};
use cobordum_domain::rbac::project_role_grants;

#[derive(Debug, Serialize)]
pub struct MemberAssistant {
    pub agent_id: PublicId,
    pub project_id: PublicId,
}

#[derive(Debug)]
pub struct CurrentMembership {
    pub member: OrgMembership,
    pub assistant: Option<MemberAssistant>,
}

async fn load_membership(
    tx: &mut dyn ResourceWritePort,
    ctx: &AuthContext,
    org: PublicId,
) -> DomainResult<(StoredResource, CurrentMembership)> {
    let uid = ctx.principal_id;
    let missing = || DomainError::not_found("organization membership not found");
    let row = tx
        .lock(KIND_ORG_MEMBER, &membership_id(org, uid))
        .await?
        .ok_or_else(missing)?;
    let member = member(&row, org)
        .filter(|m| m.user_id == uid && Some(m.role) == ctx.effective_org_role(org))
        .ok_or_else(missing)?;
    let assistant = AgentRuntimeService::find_member_assistant(tx, ctx, org)
        .await?
        .map(|agent| MemberAssistant {
            agent_id: agent.id,
            project_id: agent.project_id,
        });
    Ok((row, CurrentMembership { member, assistant }))
}

pub(super) async fn lock_user(
    tx: &mut dyn ResourceWritePort,
    id: PublicId,
) -> DomainResult<StoredResource> {
    let row = tx
        .lock(KIND_USER, &id.encode())
        .await?
        .filter(|r| r.state.as_deref() == Some("active") && r.payload["id"] == id.encode())
        .ok_or_else(|| DomainError::unauthorized("user account is deactivated"))?;
    Ok(row)
}

fn membership_id(org: PublicId, principal: PublicId) -> String {
    format!("{org}:{principal}")
}

pub(super) fn member(row: &StoredResource, org: PublicId) -> Option<OrgMembership> {
    let m: OrgMembership = serde_json::from_value(row.payload.clone()).ok()?;
    (m.org_id == org
        && m.user_id.kind() == IdKind::User
        && row.id == membership_id(org, m.user_id)
        && row.parent_id.as_deref() == Some(&m.user_id.encode())
        && row.state.as_deref() == Some("active")
        && row.org_id.as_deref() == Some(&org.encode()))
    .then_some(m)
}

pub(super) fn member_record(m: &OrgMembership) -> DomainResult<StoredResource> {
    Ok(StoredResource {
        id: membership_id(m.org_id, m.user_id),
        org_id: Some(m.org_id.encode()),
        project_id: None,
        parent_id: Some(m.user_id.encode()),
        kind: KIND_ORG_MEMBER.to_owned(),
        name: None,
        state: Some("active".to_owned()),
        payload: serialize(m)?,
        created_at: m.created_at,
        updated_at: m.created_at,
        deleted_at: None,
    })
}

pub(super) async fn lock_org(
    tx: &mut dyn ResourceWritePort,
    org: PublicId,
) -> DomainResult<StoredResource> {
    tx.lock(KIND_ORG, &org.encode())
        .await?
        .filter(|r| {
            r.state.as_deref() == Some("active") && r.org_id.as_deref() == Some(&org.encode())
        })
        .ok_or_else(|| DomainError::not_found("organization not found"))
}

async fn live_account(tx: &mut dyn ResourceWritePort, user: PublicId) -> DomainResult<bool> {
    let filter = ResourceFilter {
        id: Some(&user.encode()),
        ..Default::default()
    };
    Ok(tx
        .list(KIND_USER, filter)
        .await?
        .iter()
        .any(|r| r.state.as_deref() == Some("active") && r.payload["id"] == user.encode()))
}

/// Return a role only for a live user or a live key in its issuing organization.
/// The mirror is never an independent source of key authority.
pub(super) async fn current_role(
    tx: &mut dyn ResourceWritePort,
    org: PublicId,
    id: PublicId,
) -> DomainResult<Option<OrgRole>> {
    let Some(row) = tx.lock(KIND_ORG_MEMBER, &membership_id(org, id)).await? else {
        return Ok(None);
    };
    if row.state.as_deref() != Some("active")
        || row.org_id.as_deref() != Some(&org.encode())
        || row.parent_id.as_deref() != Some(&id.encode())
    {
        return Ok(None);
    }
    match id.kind() {
        IdKind::User if live_account(tx, id).await? => Ok(member(&row, org).map(|m| m.role)),
        IdKind::OrgApiKey => {
            let Some(key_row) = tx.lock(KIND_ORG_API_KEY, &id.encode()).await? else {
                return Ok(None);
            };
            let key: OrgApiKey = deserialize(&key_row)?;
            Ok((key_row.state.as_deref() == Some("active")
                && key_row.org_id.as_deref() == Some(&org.encode())
                && key.org_id == org
                && key.id == id
                && key.revoked_at.is_none()
                && key.role != OrgRole::Owner
                && row.payload["role"] == serialize(&key.role)?)
            .then_some(key.role))
        }
        _ => Ok(None),
    }
}

pub(crate) async fn current_project_grant(
    tx: &mut dyn ResourceWritePort,
    org: PublicId,
    project: PublicId,
    actor: PublicId,
) -> DomainResult<Option<ProjectRole>> {
    Ok(tx
        .lock(KIND_PROJECT_MEMBER, &format!("{project}:{}", actor))
        .await?
        .filter(|r| {
            r.org_id.as_deref() == Some(&org.encode())
                && r.project_id.as_deref() == Some(&project.encode())
                && r.parent_id.as_deref() == Some(&actor.encode())
                && r.state.as_deref() == Some("active")
        })
        .and_then(|r| serde_json::from_value::<ProjectRole>(r.payload["role"].clone()).ok()))
}

/// A second owner is a sufficient witness. Legacy installations can have a
/// membership row left behind by a deactivated user; it cannot be a witness.
async fn has_other_owner(
    tx: &mut dyn ResourceWritePort,
    org: PublicId,
    target: PublicId,
) -> DomainResult<bool> {
    let filter = ResourceFilter {
        org_id: Some(&org.encode()),
        ..Default::default()
    };
    for row in tx.list(KIND_ORG_MEMBER, filter).await? {
        if let Some(owner) = member(&row, org)
            && owner.user_id != target
            && owner.role == OrgRole::Owner
            && live_account(tx, owner.user_id).await?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) async fn remove_rows(
    tx: &mut dyn ResourceWritePort,
    kind: &str,
    filter: ResourceFilter<'_>,
    now: DateTime<Utc>,
) -> DomainResult<()> {
    for row in tx.list(kind, filter).await? {
        tx.remove(&row, now).await?;
    }
    Ok(())
}

pub(super) async fn withdraw_access(
    tx: &mut dyn ResourceWritePort,
    org: PublicId,
    principal: PublicId,
    remaining: Option<OrgRole>,
    now: DateTime<Utc>,
) -> DomainResult<()> {
    let oid = org.encode();
    let scope = ResourceFilter {
        org_id: Some(&oid),
        ..Default::default()
    };
    if remaining.is_none() {
        let grants = ResourceFilter {
            parent_id: Some(&principal.encode()),
            ..scope
        };
        remove_rows(tx, KIND_PROJECT_MEMBER, grants, now).await?;
        if principal.kind() == IdKind::User {
            let uid = principal.encode();
            for kind in [KIND_SECRET, KIND_SKILL] {
                for row in tx.list(kind, scope).await? {
                    if row.payload["owner_kind"] == "user" && row.payload["owner_user_id"] == uid {
                        remove_owned_resource(tx, &row).await?;
                    }
                }
            }
        }
    }
    for row in tx.list(KIND_INVITATION, scope).await? {
        if row.state.as_deref() != Some("pending") {
            continue;
        }
        let inv: OrgInvitation = deserialize(&row)?;
        if inv.invited_by == principal
            && remaining.is_none_or(|role| {
                validate_membership_change(role, None, Some(inv.role), 1).is_err()
            })
        {
            tx.remove(&row, now).await?;
        }
    }
    Ok(())
}

impl AuthOrgService {
    pub(crate) async fn org_write(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        action: Action,
    ) -> DomainResult<(Box<dyn ResourceWritePort>, OrgRole)> {
        ctx.require_org(org, action)?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        lock_org(&mut *tx, org).await?;
        let role = current_role(&mut *tx, org, ctx.principal_id)
            .await?
            .filter(|&role| Some(role) == ctx.effective_org_role(org))
            .ok_or_else(|| DomainError::forbidden("organization access changed"))?;
        Ok((tx, role))
    }

    pub(crate) async fn project_write(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        action: Action,
    ) -> DomainResult<(Box<dyn ResourceWritePort>, StoredResource)> {
        ctx.require_project(org, project, action)?;
        let (mut tx, role) = self.org_write(ctx, org, Action::OrgRead).await?;
        let project_row = tx
            .lock(KIND_PROJECT, &project.encode())
            .await?
            .filter(|row| {
                row.org_id.as_deref() == Some(&org.encode())
                    && row.state.as_deref() == Some("active")
            })
            .ok_or_else(|| DomainError::not_found("project not found in organization"))?;
        if role == OrgRole::Member {
            let grant = current_project_grant(&mut *tx, org, project, ctx.principal_id).await?;
            if !grant.is_some_and(|r| project_role_grants(r, action)) {
                return Err(DomainError::forbidden("project access changed"));
            }
        }
        Ok((tx, project_row))
    }

    pub async fn update_member_role(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        target: PublicId,
        role: OrgRole,
    ) -> DomainResult<OrgMembership> {
        self.change_member(ctx, org, target, Some(role)).await
    }

    pub async fn remove_org_member(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        target: PublicId,
    ) -> DomainResult<()> {
        self.change_member(ctx, org, target, None).await.map(|_| ())
    }

    async fn change_member(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        target: PublicId,
        next: Option<OrgRole>,
    ) -> DomainResult<OrgMembership> {
        let (mut tx, actor_role) = self.org_write(ctx, org, Action::OrgManage).await?;
        let row = tx
            .lock(KIND_ORG_MEMBER, &membership_id(org, target))
            .await?
            .ok_or_else(|| DomainError::not_found("member not found"))?;
        let mut m = member(&row, org)
            .filter(|m| m.user_id == target)
            .ok_or_else(|| DomainError::not_found("member not found"))?;
        let losing_owner = m.role == OrgRole::Owner && next != Some(OrgRole::Owner);
        let another = losing_owner && has_other_owner(&mut *tx, org, target).await?;
        validate_membership_change(actor_role, Some(m.role), next, 1 + usize::from(another))?;
        let now = self.deps.clock.now();
        if next.is_none()
            || losing_owner
            || (m.role == OrgRole::Admin && next == Some(OrgRole::Member))
        {
            withdraw_access(&mut *tx, org, target, next, now).await?;
        }
        let (action, details) = if let Some(role) = next {
            if !live_account(&mut *tx, target).await? {
                return Err(DomainError::not_found("member not found"));
            }
            m.role = role;
            let mut updated = row.clone();
            updated.payload = serialize(&m)?;
            updated.updated_at = now;
            tx.replace(&row, &updated).await?;
            (
                "rbac.member_role_updated",
                serde_json::json!({"new_role": role}),
            )
        } else {
            tx.remove(&row, now).await?;
            ("rbac.member_removed", serde_json::json!({}))
        };
        let entry = self.audit.succeeded(
            Some(org),
            None,
            Some(ctx.principal_id),
            AuditCategory::Rbac,
            action,
            Some(target.encode()),
            details,
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok(m)
    }

    pub async fn list_org_members(
        &self,
        ctx: &AuthContext,
        org: PublicId,
    ) -> DomainResult<Vec<OrgMembership>> {
        ctx.require_org(org, Action::OrgRead)?;
        let rows = self
            .deps
            .resources
            .list(KIND_ORG_MEMBER, Some(&org.encode()), None, None, false)
            .await?;
        Ok(rows.iter().filter_map(|row| member(row, org)).collect())
    }

    pub async fn deactivate_me(&self, ctx: &AuthContext) -> DomainResult<()> {
        ctx.require_browser_session()?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let uid = ctx.principal_id;
        let account = lock_user(&mut *tx, uid).await?;
        let filter = ResourceFilter {
            parent_id: Some(&account.id),
            ..Default::default()
        };
        let mut rows = tx.list(KIND_ORG_MEMBER, filter).await?;
        rows.sort_by(|a, b| a.org_id.cmp(&b.org_id));
        let now = self.deps.clock.now();
        for row in rows {
            let Some(oid) = row.org_id.as_deref() else {
                return Err(DomainError::internal("membership lacks organization"));
            };
            let org = PublicId::parse(IdKind::Organization, oid)?;
            let active = tx.lock(KIND_ORG, oid).await?.is_some();
            // The membership may have changed while waiting for the org lock.
            let Some(row) = tx.lock(KIND_ORG_MEMBER, &row.id).await? else {
                continue;
            };
            let m = member(&row, org)
                .filter(|m| m.user_id == uid)
                .ok_or_else(|| DomainError::internal("invalid organization membership"))?;
            if active && m.role == OrgRole::Owner && !has_other_owner(&mut *tx, org, uid).await? {
                return Err(DomainError::conflict(
                    "cannot deactivate the sole owner of an active organization",
                ));
            }
            withdraw_access(&mut *tx, org, uid, None, now).await?;
            tx.remove(&row, now).await?;
        }
        for kind in [
            KIND_PROJECT_MEMBER,
            KIND_SESSION,
            KIND_PAT,
            KIND_OAUTH_TOKEN,
            KIND_OAUTH_CODE,
            KIND_VERIFY_TOKEN,
        ] {
            remove_rows(&mut *tx, kind, filter, now).await?;
        }
        if let Some(credential) = tx.lock(KIND_CREDENTIAL, &account.id).await? {
            tx.remove(&credential, now).await?;
        }
        tx.remove(&account, now).await?;
        let entry = self.audit.succeeded(
            None,
            None,
            Some(uid),
            AuditCategory::Auth,
            "auth.user_deactivated",
            Some(account.id),
            serde_json::json!({}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok(())
    }
}

impl AuthOrgService {
    pub async fn current_membership(
        &self,
        ctx: &AuthContext,
        org: PublicId,
    ) -> DomainResult<CurrentMembership> {
        ctx.require_user()?;
        ctx.require_org(org, Action::OrgRead)?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        lock_org(&mut *tx, org).await?;
        let (_, details) = load_membership(&mut *tx, ctx, org).await?;
        tx.commit().await?;
        Ok(details)
    }

    #[deprecated(note = "use update_current_membership")]
    pub async fn update_member_profile(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        display_name: Option<&str>,
        welcome_pending: Option<bool>,
    ) -> DomainResult<OrgMembership> {
        self.update_current_membership(ctx, org, display_name, welcome_pending)
            .await
            .map(|details| details.member)
    }

    pub async fn update_current_membership(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        display_name: Option<&str>,
        welcome_pending: Option<bool>,
    ) -> DomainResult<CurrentMembership> {
        ctx.require_user()?;
        ctx.require_org(org, Action::OrgRead)?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let uid = ctx.principal_id;
        let account = lock_user(&mut *tx, uid).await?;
        lock_org(&mut *tx, org).await?;
        let (row, mut details) = load_membership(&mut *tx, ctx, org).await?;
        let m = &mut details.member;
        if welcome_pending == Some(true) || (display_name.is_none() && welcome_pending.is_none()) {
            return Err(DomainError::validation(
                "provide display_name or set welcome_pending to false",
            ));
        }
        let now = self.deps.clock.now();
        if welcome_pending == Some(false) {
            m.welcome_pending = false;
        }
        if let Some(name) = display_name {
            let name = name.trim();
            if name.is_empty() || name.chars().count() > 128 {
                return Err(DomainError::validation(
                    "display_name must be 1 to 128 characters",
                ));
            }
            let mut updated_user = account.clone();
            updated_user.payload["display_name"] = name.into();
            updated_user.payload["updated_at"] = serialize(&now)?;
            updated_user.updated_at = now;
            tx.replace(&account, &updated_user).await?;
            m.display_name = name.to_owned();
        }
        let mut updated = row.clone();
        updated.payload = serialize(m)?;
        updated.updated_at = now;
        tx.replace(&row, &updated).await?;
        let entry = self.audit.succeeded(
            Some(org),
            None,
            Some(uid),
            AuditCategory::Rbac,
            "member.profile_updated",
            Some(uid.encode()),
            serde_json::json!({"display_name": m.display_name}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok(details)
    }

    pub async fn set_project_role(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        principal: PublicId,
        role: ProjectRole,
    ) -> DomainResult<()> {
        self.change_project_role(ctx, org, project, principal, Some(role))
            .await
    }

    pub async fn remove_project_role(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        principal: PublicId,
    ) -> DomainResult<()> {
        self.change_project_role(ctx, org, project, principal, None)
            .await
    }

    async fn change_project_role(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        principal: PublicId,
        role: Option<ProjectRole>,
    ) -> DomainResult<()> {
        if principal.kind() == IdKind::OrgApiKey {
            ctx.require_user()?;
        }
        let (mut tx, _) = self
            .project_write(ctx, org, project, Action::ProjectAccessManage)
            .await?;
        if current_role(&mut *tx, org, principal).await?.is_none() {
            return Err(DomainError::not_found(
                "principal not found in organization",
            ));
        }
        let id = format!("{project}:{principal}");
        let prior = tx.lock(KIND_PROJECT_MEMBER, &id).await?;
        if let Some(row) = &prior
            && (row.org_id.as_deref() != Some(&org.encode())
                || row.project_id.as_deref() != Some(&project.encode())
                || row.parent_id.as_deref() != Some(&principal.encode()))
        {
            return Err(DomainError::not_found("project grant not found"));
        }
        let now = self.deps.clock.now();
        if let Some(role) = role {
            let grant = StoredResource {
                id,
                org_id: Some(org.encode()),
                project_id: Some(project.encode()),
                parent_id: Some(principal.encode()),
                kind: KIND_PROJECT_MEMBER.to_owned(),
                name: None,
                state: Some("active".to_owned()),
                payload: serde_json::json!({"role": role}),
                created_at: prior.as_ref().map_or(now, |r| r.created_at),
                updated_at: now,
                deleted_at: None,
            };
            if let Some(old) = &prior {
                tx.replace(old, &grant).await?;
            } else {
                tx.insert_binding(&grant).await?;
            }
        } else if let Some(old) = &prior {
            tx.remove(old, now).await?;
        } else {
            return tx.commit().await;
        }
        let (action, details) = match role {
            Some(role) => (
                "rbac.project_role_set",
                serde_json::json!({"new_role": role}),
            ),
            None => ("rbac.project_role_removed", serde_json::json!({})),
        };
        let entry = self.audit.succeeded(
            Some(org),
            Some(project),
            Some(ctx.principal_id),
            AuditCategory::Rbac,
            action,
            Some(principal.encode()),
            details,
        );
        self.audit.commit_with_audit(tx, vec![entry]).await
    }
}
