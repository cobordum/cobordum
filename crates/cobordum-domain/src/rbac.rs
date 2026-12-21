use crate::error::{DomainError, DomainResult};
use crate::public_id::PublicId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    User,
    OrgApiKey,
    MachineDaemon,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrgRole {
    Owner,
    Admin,
    Member,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectRole {
    Admin,
    Developer,
    Operator,
    Viewer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    OrgOwn,
    OrgManage,
    OrgRead,
    OrgSecretsManage,
    OrgSecretsList,
    ProjectAccessManage,
    ProjectManage,
    ProjectRead,
    ProjectSecretsManage,
    ProjectSecretsList,
    AgentOperate,
    AgentRead,
    MachineManage,
    MachineRead,
}

/// Principal's effective authorization context within an organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthContext {
    pub principal_kind: PrincipalKind,
    pub principal_id: PublicId,
    pub has_browser_session: bool,
    pub org_roles: HashMap<PublicId, OrgRole>,
    pub project_roles: HashMap<(PublicId, PublicId), ProjectRole>,
}

impl AuthContext {
    /// Enforce human browser-session requirement (blocks PATs and org API keys).
    pub fn require_browser_session(&self) -> DomainResult<()> {
        if self.principal_kind == PrincipalKind::User && self.has_browser_session {
            Ok(())
        } else {
            Err(DomainError::forbidden(
                "this operation requires an authenticated browser session",
            ))
        }
    }

    pub fn require_user(&self) -> DomainResult<()> {
        if self.principal_kind == PrincipalKind::User {
            Ok(())
        } else {
            Err(DomainError::forbidden(
                "this operation requires a user principal",
            ))
        }
    }

    pub fn require_account(&self) -> DomainResult<()> {
        match self.principal_kind {
            PrincipalKind::User | PrincipalKind::OrgApiKey => Ok(()),
            PrincipalKind::MachineDaemon => Err(DomainError::forbidden(
                "machine daemons cannot perform account operations",
            )),
        }
    }

    pub fn require_machine_daemon(&self) -> DomainResult<()> {
        if self.principal_kind == PrincipalKind::MachineDaemon {
            Ok(())
        } else {
            Err(DomainError::forbidden(
                "this operation requires a machine daemon principal",
            ))
        }
    }

    /// Evaluate effective org role enforcing that:
    /// 1. MachineDaemons NEVER hold org/project API roles (strict isolation).
    /// 2. OrgApiKeys can never hold Owner.
    pub fn effective_org_role(&self, org_id: PublicId) -> Option<OrgRole> {
        if self.principal_kind == PrincipalKind::MachineDaemon {
            return None;
        }
        let role = self.org_roles.get(&org_id).copied()?;
        if self.principal_kind == PrincipalKind::OrgApiKey && role == OrgRole::Owner {
            return None;
        }
        Some(role)
    }

    /// Evaluate effective project role: org Owner/Admin inherit ProjectRole::Admin across org projects.
    pub fn effective_project_role(
        &self,
        org_id: PublicId,
        project_id: PublicId,
    ) -> Option<ProjectRole> {
        let org_role = self.effective_org_role(org_id)?;
        match org_role {
            OrgRole::Owner | OrgRole::Admin => Some(ProjectRole::Admin),
            OrgRole::Member => self.project_roles.get(&(org_id, project_id)).copied(),
        }
    }

    /// Check whether the principal is authorized for an org-scoped action.
    pub fn can_org(&self, org_id: PublicId, action: Action) -> bool {
        let Some(org_role) = self.effective_org_role(org_id) else {
            return false;
        };
        org_role_grants(org_role, action)
    }

    /// Check whether the principal is authorized for a project-scoped action.
    pub fn can_project(&self, org_id: PublicId, project_id: PublicId, action: Action) -> bool {
        if self.effective_org_role(org_id).is_none() {
            return false;
        }
        let Some(proj_role) = self.effective_project_role(org_id, project_id) else {
            return false;
        };
        project_role_grants(proj_role, action)
    }

    pub fn require_org(&self, org_id: PublicId, action: Action) -> DomainResult<()> {
        if self.can_org(org_id, action) {
            Ok(())
        } else {
            Err(DomainError::forbidden(format!(
                "missing required org permission {action:?}"
            )))
        }
    }

    pub fn require_project(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        action: Action,
    ) -> DomainResult<()> {
        if self.can_project(org_id, project_id, action) {
            Ok(())
        } else {
            Err(DomainError::forbidden(format!(
                "missing required project permission {action:?}"
            )))
        }
    }
}

/// Exact Cobordum transitive Action Implication DAG.
pub const fn action_implies(granted: Action, target: Action) -> bool {
    if matches!((granted, target), (a, b) if a as u8 == b as u8) {
        return true;
    }
    match granted {
        Action::OrgOwn => matches!(
            target,
            Action::OrgManage
                | Action::OrgRead
                | Action::OrgSecretsManage
                | Action::OrgSecretsList
                | Action::MachineManage
                | Action::MachineRead
        ),
        Action::OrgManage => matches!(
            target,
            Action::OrgRead
                | Action::OrgSecretsManage
                | Action::OrgSecretsList
                | Action::MachineManage
                | Action::MachineRead
        ),
        Action::OrgSecretsManage => matches!(target, Action::OrgSecretsList),
        Action::ProjectManage => matches!(
            target,
            Action::ProjectRead | Action::ProjectSecretsManage | Action::ProjectSecretsList
        ),
        Action::ProjectSecretsManage => matches!(target, Action::ProjectSecretsList),
        Action::AgentOperate => matches!(target, Action::AgentRead),
        Action::MachineManage => matches!(target, Action::MachineRead),
        _ => false,
    }
}

pub fn org_role_grants(role: OrgRole, target: Action) -> bool {
    let base = match role {
        OrgRole::Owner => Action::OrgOwn,
        OrgRole::Admin => Action::OrgManage,
        OrgRole::Member => Action::OrgRead,
    };
    action_implies(base, target)
}

pub fn project_role_grants(role: ProjectRole, target: Action) -> bool {
    let bases: &[Action] = match role {
        ProjectRole::Admin => &[
            Action::ProjectAccessManage,
            Action::ProjectManage,
            Action::AgentOperate,
        ],
        ProjectRole::Developer => &[Action::ProjectManage, Action::AgentOperate],
        ProjectRole::Operator => &[Action::ProjectRead, Action::AgentOperate],
        ProjectRole::Viewer => &[Action::ProjectRead, Action::AgentRead],
    };
    bases.iter().any(|&b| action_implies(b, target))
}

/// Validates org membership mutation invariants (last-owner protection & owner-only escalation).
pub fn validate_membership_change(
    actor_role: OrgRole,
    target_current_role: Option<OrgRole>,
    target_new_role: Option<OrgRole>,
    current_owner_count: usize,
) -> DomainResult<()> {
    if !org_role_grants(actor_role, Action::OrgManage) {
        return Err(DomainError::forbidden(
            "only org owners or admins can manage memberships",
        ));
    }
    // Only owner can invite/assign owner or modify/remove an existing owner.
    if (target_current_role == Some(OrgRole::Owner) || target_new_role == Some(OrgRole::Owner))
        && actor_role != OrgRole::Owner
    {
        return Err(DomainError::forbidden(
            "only org owners can assign, modify, or remove owners",
        ));
    }
    // Last owner cannot be demoted or removed.
    if target_current_role == Some(OrgRole::Owner)
        && target_new_role != Some(OrgRole::Owner)
        && current_owner_count <= 1
    {
        return Err(DomainError::conflict(
            "cannot remove or demote the last owner of an organization",
        ));
    }
    Ok(())
}

/// Validates that an Org API Key role is never Owner.
pub fn validate_api_key_org_role(role: OrgRole) -> DomainResult<()> {
    if role == OrgRole::Owner {
        return Err(DomainError::validation(
            "organization API keys cannot be assigned the owner role",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectAccessSummary {
    pub can_read: bool,
    pub can_manage: bool,
    pub can_manage_access: bool,
    pub can_operate: bool,
}

impl ProjectAccessSummary {
    pub fn for_context(ctx: &AuthContext, org_id: PublicId, project_id: PublicId) -> Self {
        Self {
            can_read: ctx.can_project(org_id, project_id, Action::ProjectRead),
            can_manage: ctx.can_project(org_id, project_id, Action::ProjectManage),
            can_manage_access: ctx.can_project(org_id, project_id, Action::ProjectAccessManage),
            can_operate: ctx.can_project(org_id, project_id, Action::AgentOperate),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::public_id::IdKind;

    #[test]
    fn enforces_cross_tenant_isolation_and_api_key_non_owner() {
        let org_a = PublicId::new(IdKind::Organization);
        let org_b = PublicId::new(IdKind::Organization);
        let proj_a = PublicId::new(IdKind::Project);
        let proj_b = PublicId::new(IdKind::Project);
        let usr = PublicId::new(IdKind::User);

        let mut org_roles = HashMap::new();
        org_roles.insert(org_a, OrgRole::Owner);
        let ctx = AuthContext {
            principal_kind: PrincipalKind::User,
            principal_id: usr,
            has_browser_session: true,
            org_roles,
            project_roles: HashMap::new(),
        };

        assert!(ctx.can_org(org_a, Action::OrgOwn));
        assert!(ctx.can_project(org_a, proj_a, Action::ProjectAccessManage));
        assert!(!ctx.can_org(org_b, Action::OrgRead));
        assert!(!ctx.can_project(org_b, proj_b, Action::ProjectRead));

        // API key cannot hold Owner
        let mut api_org_roles = HashMap::new();
        api_org_roles.insert(org_a, OrgRole::Owner);
        let api_ctx = AuthContext {
            principal_kind: PrincipalKind::OrgApiKey,
            principal_id: PublicId::new(IdKind::OrgApiKey),
            has_browser_session: false,
            org_roles: api_org_roles,
            project_roles: HashMap::new(),
        };
        assert!(!api_ctx.can_org(org_a, Action::OrgOwn));
        assert!(api_ctx.require_browser_session().is_err());

        // MachineDaemon NEVER holds org/project permissions even if org_roles map contains an entry
        let mut daemon_roles = HashMap::new();
        daemon_roles.insert(org_a, OrgRole::Member);
        let daemon_ctx = AuthContext {
            principal_kind: PrincipalKind::MachineDaemon,
            principal_id: PublicId::new(IdKind::Machine),
            has_browser_session: false,
            org_roles: daemon_roles,
            project_roles: HashMap::new(),
        };
        assert!(!daemon_ctx.can_org(org_a, Action::OrgRead));
        assert!(!daemon_ctx.can_project(org_a, proj_a, Action::ProjectRead));
    }

    #[test]
    fn member_has_zero_project_access_until_granted() {
        let org = PublicId::new(IdKind::Organization);
        let proj = PublicId::new(IdKind::Project);
        let mut org_roles = HashMap::new();
        org_roles.insert(org, OrgRole::Member);
        let ctx = AuthContext {
            principal_kind: PrincipalKind::User,
            principal_id: PublicId::new(IdKind::User),
            has_browser_session: true,
            org_roles,
            project_roles: HashMap::new(),
        };
        assert!(ctx.can_org(org, Action::OrgRead));
        assert!(!ctx.can_org(org, Action::OrgManage));
        assert!(!ctx.can_project(org, proj, Action::ProjectRead));
        assert!(!ctx.can_project(org, proj, Action::AgentRead));
    }

    #[test]
    fn last_owner_cannot_be_demoted_or_removed() {
        assert!(
            validate_membership_change(
                OrgRole::Owner,
                Some(OrgRole::Owner),
                Some(OrgRole::Admin),
                1
            )
            .is_err()
        );
        assert!(validate_membership_change(OrgRole::Owner, Some(OrgRole::Owner), None, 1).is_err());
        assert!(
            validate_membership_change(
                OrgRole::Owner,
                Some(OrgRole::Owner),
                Some(OrgRole::Admin),
                2
            )
            .is_ok()
        );
        assert!(
            validate_membership_change(
                OrgRole::Admin,
                Some(OrgRole::Member),
                Some(OrgRole::Owner),
                2
            )
            .is_err()
        );
    }
}
