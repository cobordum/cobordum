//! Deletion coordinates runtime cancellation with transactional resource
//! withdrawal. No SQL lock is held across runtime or event-bus calls.
use super::*;
use crate::Application;
use crate::agent_runtime_service::{
    AgentRecord, AgentRuntimeService, KIND_AGENT, KIND_AGENT_PROFILE, KIND_CONFIGURED_MODEL,
    KIND_EXEC_GRANT, KIND_MODEL_PROVIDER,
};
use crate::platform_service::{
    KIND_BUDGET, KIND_CRON_TRIGGER, KIND_DAEMON_RUNTIME, KIND_EVENT_WEBHOOK, KIND_INTEGRATION,
    KIND_INTEGRATION_SUB, KIND_MACHINE, KIND_MACHINE_GRANT, KIND_MACHINE_POOL, KIND_MODEL_GRANT,
    KIND_OTEL_EXPORTER, KIND_POOL_GRANT,
};
use crate::secret_skill_memory_service::{
    KIND_MEMORY_STORE, KIND_SECRET, KIND_SECRET_GRANT, KIND_SKILL, KIND_SKILL_GRANT,
    remove_owned_resource,
};
use cobordum_domain::execution::AgentState;
use std::collections::BTreeSet;

impl Application {
    pub async fn delete_organization(&self, ctx: &AuthContext, org: PublicId) -> DomainResult<()> {
        self.auth_org
            .delete_scope(ctx, org, None, Some(&self.agent_runtime))
            .await
    }

    pub async fn delete_project(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
    ) -> DomainResult<()> {
        self.auth_org
            .delete_scope(ctx, org, Some(project), Some(&self.agent_runtime))
            .await
    }
}

struct LockedScope {
    tx: Box<dyn ResourceWritePort>,
    parent: StoredResource,
    active_roots: BTreeSet<(PublicId, PublicId)>,
}

impl AuthOrgService {
    /// Service-only callers must finish any runtime teardown first. The
    /// application facade coordinates this for HTTP requests.
    pub async fn delete_org(&self, ctx: &AuthContext, org: PublicId) -> DomainResult<()> {
        self.delete_scope(ctx, org, None, None).await
    }

    pub async fn delete_project(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
    ) -> DomainResult<()> {
        self.delete_scope(ctx, org, Some(project), None).await
    }

    async fn lock_deletion(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: Option<PublicId>,
        scope: ResourceFilter<'_>,
    ) -> DomainResult<LockedScope> {
        let (mut tx, parent) = if let Some(pid) = project {
            ctx.require_org(org, Action::OrgManage)?;
            self.project_write(ctx, org, pid, Action::ProjectManage)
                .await?
        } else {
            let (mut tx, _) = self.org_write(ctx, org, Action::OrgOwn).await?;
            let parent = lock_org(&mut *tx, org).await?;
            // Agent tree operations and grants are serialized on the project.
            for row in tx.list(KIND_PROJECT, scope).await? {
                if tx.lock(KIND_PROJECT, &row.id).await?.as_ref() != Some(&row) {
                    return Err(DomainError::conflict("project changed during deletion"));
                }
            }
            (tx, parent)
        };
        // A live pool machine may still be billable, including during
        // provisioning or asynchronous deletion. Preserve its credentials.
        for machine in tx.list(KIND_MACHINE, scope).await? {
            if machine.payload["kind"] == "pool" {
                return Err(DomainError::conflict(
                    "finish pooled machine teardown before deletion",
                ));
            }
            if project.is_none() {
                tx.lock(KIND_MACHINE, &machine.id).await?;
            }
        }
        let mut active_roots = BTreeSet::new();
        let mut members = BTreeSet::new();
        for row in tx.list(KIND_AGENT, scope).await? {
            let agent: AgentRecord = deserialize(&row)?;
            if agent.org_id != org
                || row.id != agent.id.encode()
                || row.project_id.as_deref() != Some(&agent.project_id.encode())
            {
                return Err(DomainError::conflict("inconsistent agent scope"));
            }
            members.insert((agent.project_id, agent.id));
            if agent.state == AgentState::Active {
                ctx.require_project(org, agent.project_id, Action::AgentOperate)?;
                active_roots.insert((agent.project_id, agent.root_agent_id));
            }
        }
        if !active_roots.is_subset(&members) {
            return Err(DomainError::conflict("agent root missing during deletion"));
        }
        Ok(LockedScope {
            tx,
            parent,
            active_roots,
        })
    }

    async fn delete_scope(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: Option<PublicId>,
        runtime: Option<&AgentRuntimeService>,
    ) -> DomainResult<()> {
        let oid = org.encode();
        let pid = project.map(PublicId::encode);
        let scope = ResourceFilter {
            org_id: Some(&oid),
            project_id: pid.as_deref(),
            ..Default::default()
        };
        let mut locked = self.lock_deletion(ctx, org, project, scope).await?;
        if !locked.active_roots.is_empty() {
            let runtime = runtime
                .ok_or_else(|| DomainError::conflict("archive active agents before deletion"))?;
            locked.tx.commit().await?;
            for (project_id, root) in locked.active_roots {
                runtime.archive_agent(ctx, org, project_id, root).await?;
            }
            // A concurrent admission, revocation, or new machine changes
            // this decision. Reacquire the same locks and recheck all facts.
            locked = self.lock_deletion(ctx, org, project, scope).await?;
            if !locked.active_roots.is_empty() {
                return Err(DomainError::conflict("new agents started during deletion"));
            }
        }
        let LockedScope { mut tx, parent, .. } = locked;
        let now = self.deps.clock.now();
        // Keep audit, usage, agent/configuration, event and run history.
        // Only live control-plane resources and access grants are withdrawn.
        for kind in [
            KIND_PROJECT_MEMBER,
            KIND_EXEC_GRANT,
            KIND_MODEL_GRANT,
            KIND_MACHINE_GRANT,
            KIND_POOL_GRANT,
            KIND_AGENT_PROFILE,
            crate::agent_runtime_service::KIND_INITIAL_MACHINES,
            KIND_ACTOR,
            KIND_INTEGRATION_SUB,
            KIND_INTEGRATION,
            KIND_CRON_TRIGGER,
            KIND_EVENT_WEBHOOK,
            KIND_OTEL_EXPORTER,
            KIND_BUDGET,
        ] {
            remove_rows(&mut *tx, kind, scope, now).await?;
        }
        if project.is_none() {
            for kind in [
                KIND_DAEMON_RUNTIME,
                KIND_DAEMON_TOKEN,
                KIND_MACHINE,
                KIND_MACHINE_POOL,
                KIND_CONFIGURED_MODEL,
                KIND_MODEL_PROVIDER,
                KIND_INVITATION,
                KIND_ORG_MEMBER,
                KIND_ORG_API_KEY,
            ] {
                remove_rows(&mut *tx, kind, scope, now).await?;
            }
        }
        for kind in [KIND_SKILL, KIND_SECRET] {
            for row in tx.list(kind, scope).await? {
                if project.is_some()
                    && (row.payload["owner_kind"] != "project"
                        || row.payload["owner_project_id"]
                            != row.project_id.as_deref().unwrap_or_default())
                {
                    return Err(DomainError::conflict(
                        "inconsistent project resource ownership",
                    ));
                }
                remove_owned_resource(&mut *tx, &row).await?;
            }
        }
        for kind in [KIND_SKILL_GRANT, KIND_SECRET_GRANT] {
            remove_rows(&mut *tx, kind, scope, now).await?;
        }
        for store in tx.list(KIND_MEMORY_STORE, scope).await? {
            tx.remove_memory_store(&store, now).await?;
        }
        if project.is_none() {
            remove_rows(&mut *tx, KIND_PROJECT, scope, now).await?;
        }
        tx.remove(&parent, now).await?;
        tx.commit().await?;
        let _ = self
            .audit
            .record(
                Some(org),
                project,
                Some(ctx.principal_id),
                AuditCategory::Rbac,
                if project.is_some() {
                    "project.deleted"
                } else {
                    "org.deleted"
                },
                Some(parent.id),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({}),
            )
            .await;
        Ok(())
    }
}
