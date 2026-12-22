use super::membership::{current_role, lock_org, lock_user, member_record};
use super::*;

fn invitation(row: &StoredResource) -> DomainResult<OrgInvitation> {
    let inv: OrgInvitation = deserialize(row)?;
    if row.id != inv.id.encode()
        || row.org_id.as_deref() != Some(&inv.org_id.encode())
        || row.name.as_deref() != Some(inv.email.as_str())
        || row.state.as_deref() != Some(inv.status.as_str())
    {
        return Err(DomainError::internal("inconsistent invitation record"));
    }
    Ok(inv)
}

impl AuthOrgService {
    pub async fn list_pending_invitations(
        &self,
        ctx: &AuthContext,
        org: Option<PublicId>,
    ) -> DomainResult<Vec<OrgInvitation>> {
        let resources = &self.deps.resources;
        let rows = match org {
            Some(oid) => {
                ctx.require_org(oid, Action::OrgManage)?;
                resources
                    .list(KIND_INVITATION, Some(&oid.encode()), None, None, false)
                    .await?
            }
            // The recipient belongs to no common scope. Select by the exact
            // normalized address, never by reading other tenants' rows.
            None => {
                let email = self.get_me(ctx).await?.email;
                resources
                    .list_by_name(KIND_INVITATION, &email, "pending")
                    .await?
            }
        };
        let now = self.deps.clock.now();
        let mut pending = Vec::new();
        for row in rows {
            if row.state.as_deref() != Some("pending") {
                continue;
            }
            let mut inv = invitation(&row)?;
            if inv.expires_at > now
                && let Some(org) = self
                    .deps
                    .resources
                    .get(KIND_ORG, &inv.org_id.encode())
                    .await?
            {
                inv.org_name = org.name.unwrap_or_default();
                pending.push(inv);
            }
        }
        Ok(pending)
    }

    pub async fn delete_invitation(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: PublicId,
    ) -> DomainResult<()> {
        let (mut tx, _) = self.org_write(ctx, org, Action::OrgManage).await?;
        let row = tx
            .lock(KIND_INVITATION, &id.encode())
            .await?
            .filter(|r| {
                r.org_id.as_deref() == Some(&org.encode()) && r.state.as_deref() == Some("pending")
            })
            .ok_or_else(|| DomainError::not_found("invitation not found"))?;
        tx.remove(&row, self.deps.clock.now()).await?;
        let entry = self.audit.succeeded(
            Some(org),
            None,
            Some(ctx.principal_id),
            AuditCategory::Rbac,
            "rbac.invitation_deleted",
            Some(id.encode()),
            serde_json::json!({}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await
    }

    pub async fn respond_invitation(
        &self,
        ctx: &AuthContext,
        invitation_id: PublicId,
        accept: bool,
    ) -> DomainResult<OrgInvitation> {
        ctx.require_user()?;
        let id = invitation_id.encode();
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let user = lock_user(&mut *tx, ctx.principal_id).await?;
        let me: User = deserialize(&user)?;
        // Read the organization without locking the invitation before its parent.
        let filter = ResourceFilter {
            id: Some(&id),
            name: Some(&me.email),
            ..Default::default()
        };
        let initial = tx
            .list(KIND_INVITATION, filter)
            .await?
            .pop()
            .ok_or_else(|| DomainError::not_found("invitation not found"))?;
        let mut inv = invitation(&initial)?;
        inv.org_name = lock_org(&mut *tx, inv.org_id)
            .await?
            .name
            .unwrap_or_default();
        if inv.status != "pending"
            || tx.lock(KIND_INVITATION, &id).await?.as_ref() != Some(&initial)
        {
            return Err(DomainError::conflict("invitation is no longer pending"));
        }
        let now = self.deps.clock.now();
        if inv.expires_at <= now {
            return Err(DomainError::new(
                cobordum_domain::error::ErrorCode::Gone,
                "invitation has expired",
            ));
        }
        if accept {
            let inviter = current_role(&mut *tx, inv.org_id, inv.invited_by)
                .await?
                .ok_or_else(|| DomainError::conflict("inviter is no longer a member"))?;
            validate_membership_change(inviter, None, Some(inv.role), 1)?;
            // A legacy or concurrent invitation must never overwrite a live
            // membership, even when its recipient is the sole owner.
            let m = OrgMembership {
                welcome_pending: true,
                org_id: inv.org_id,
                user_id: me.id,
                role: inv.role,
                email: me.email,
                display_name: me.display_name,
                created_at: now,
            };
            tx.insert_binding(&member_record(&m)?).await?;
            // Older releases could leave grants behind on removal. A new
            // membership must start with no implicit project assignments.
            remove_rows(
                &mut *tx,
                KIND_PROJECT_MEMBER,
                ResourceFilter {
                    org_id: Some(&inv.org_id.encode()),
                    parent_id: Some(&me.id.encode()),
                    ..Default::default()
                },
                now,
            )
            .await?;
        }
        inv.status = if accept { "accepted" } else { "declined" }.to_owned();
        let mut updated = initial.clone();
        updated.state = Some(inv.status.clone());
        updated.payload = serialize(&inv)?;
        updated.updated_at = now;
        tx.replace(&initial, &updated).await?;
        let entry = self.audit.succeeded(
            Some(inv.org_id),
            None,
            Some(ctx.principal_id),
            AuditCategory::Rbac,
            if accept {
                "rbac.invitation_accepted"
            } else {
                "rbac.invitation_declined"
            },
            Some(id),
            serde_json::json!({"role": inv.role}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok(inv)
    }

    pub async fn create_invitation(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        email: &str,
        role: OrgRole,
    ) -> DomainResult<OrgInvitation> {
        let norm = normalize_email(email)?;
        let (mut tx, actor_role) = self.org_write(ctx, org_id, Action::OrgManage).await?;
        validate_membership_change(actor_role, None, Some(role), 1)?;
        let now = self.deps.clock.now();
        let name = ResourceFilter {
            name: Some(&norm),
            ..Default::default()
        };
        for account in tx.list(KIND_USER, name).await? {
            let user_id = PublicId::parse(IdKind::User, &account.id)?;
            if current_role(&mut *tx, org_id, user_id).await?.is_some() {
                return Err(DomainError::conflict("user is already a member"));
            }
        }
        let scope = ResourceFilter {
            org_id: Some(&org_id.encode()),
            ..name
        };
        for row in tx.list(KIND_INVITATION, scope).await? {
            if row.state.as_deref() == Some("pending") && invitation(&row)?.expires_at > now {
                return Err(DomainError::conflict(
                    "a pending invitation already exists for this email in the organization",
                ));
            }
        }
        let org_name = lock_org(&mut *tx, org_id)
            .await?
            .name
            .ok_or_else(|| DomainError::internal("missing organization name"))?;
        let mut inv = OrgInvitation {
            org_name,
            id: PublicId::new(IdKind::OrgInvitation),
            org_id,
            email: norm.clone(),
            role,
            invited_by: ctx.principal_id,
            status: "pending".to_owned(),
            created_at: now,
            expires_at: now + Duration::days(7),
            email_failed: false,
        };
        tx.insert(&StoredResource {
            id: inv.id.encode(),
            org_id: Some(org_id.encode()),
            project_id: None,
            parent_id: Some(org_id.encode()),
            kind: KIND_INVITATION.to_owned(),
            name: Some(norm.clone()),
            state: Some("pending".to_owned()),
            payload: serialize(&inv)?,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
        let entry = self.audit.succeeded(
            Some(org_id),
            None,
            Some(ctx.principal_id),
            AuditCategory::Rbac,
            "rbac.invitation_created",
            Some(inv.id.encode()),
            serde_json::json!({"email": norm, "role": role}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        let invite_link = format!(
            "{}/invitations/{}",
            self.deps.config.public_url,
            inv.id.encode()
        );
        // The invitation exists now. An error here would hide its ID, and a
        // retry would only report a conflict.
        let sent = self
            .deps
            .email
            .send_email(
                &norm,
                "You have been invited to a Cobordum organization",
                &invite_link,
            )
            .await;
        if let Err(error) = sent {
            tracing::warn!(invitation_id = %inv.id, code = ?error.code, "invitation email failed");
            inv.email_failed = true;
        }
        Ok(inv)
    }
}
