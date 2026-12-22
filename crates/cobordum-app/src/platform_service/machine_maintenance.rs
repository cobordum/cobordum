//! Retain a pool machine's provider identity until deletion succeeds. A
//! failed request or an interrupted cycle leaves a durable retry record.
use super::*;
use std::collections::{HashMap, HashSet};
mod idle;
use cobordum_ports::machine_provider::ProviderRuntimeState;

use cobordum_domain::error::ErrorCode;
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};

/// Well above the time limits of create, start and rollback together.
const INTERRUPTED_ALLOCATION_MINUTES: i64 = 15;
/// A failed provider request that took longer counts as hanging.
const SLOW_PROVIDER: std::time::Duration = std::time::Duration::from_secs(5);

/// After one hanging request, the pool's other machines wait for the next
/// maintenance cycle. They use the same endpoint.
#[derive(Default)]
pub(super) struct HangingPools(HashSet<PublicId>);

impl HangingPools {
    fn contains(&self, machine: &Machine) -> bool {
        machine
            .machine_pool_id
            .is_some_and(|pool| self.0.contains(&pool))
    }

    /// Whether this request counts as hanging.
    fn observe(&mut self, machine: &Machine, started: std::time::Instant, succeeded: bool) -> bool {
        let hung = !succeeded && started.elapsed() > SLOW_PROVIDER;
        if hung {
            self.0.extend(machine.machine_pool_id);
        }
        hung
    }
}

/// When a machine's status request last hung. Such machines are checked last,
/// or one of them could keep the rest of its pool waiting in every cycle.
pub(super) type HungStatusChecks = Arc<std::sync::Mutex<HashMap<PublicId, DateTime<Utc>>>>;

/// A create request can still be running after its client gave up.
const UNCONFIRMED_ALLOCATION_GRACE_MINUTES: i64 = 5;

async fn maintenance_pool(
    deps: &AppDeps,
    secrets: &SecretSkillMemoryService,
    machine: &Machine,
) -> DomainResult<(MachinePool, Option<serde_json::Value>)> {
    let pool_id = machine
        .machine_pool_id
        .ok_or_else(|| DomainError::conflict("machine is missing its pool"))?;
    let row = deps
        .resources
        .get(KIND_MACHINE_POOL, &pool_id.encode())
        .await?
        .filter(|row| row.org_id.as_ref() == Some(&machine.org_id.encode()))
        .ok_or_else(|| DomainError::not_found("machine pool not found"))?;
    let pool: MachinePool =
        serde_json::from_value(row.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if pool.id != pool_id || pool.org_id != machine.org_id {
        return Err(DomainError::conflict("machine pool identity mismatch"));
    }
    let credentials = if let Some(secret) = pool.provider_auth_secret_id {
        let value = secrets
            .decrypt_pool_credential(machine.org_id, secret)
            .await?;
        Some(serde_json::to_value(value).map_err(|e| DomainError::internal(e.to_string()))?)
    } else {
        None
    };
    Ok((pool, credentials))
}

impl PlatformService {
    pub(super) async fn maint_confirm_provider_runtimes(
        &self,
        now: DateTime<Utc>,
        hanging: &mut HangingPools,
    ) -> DomainResult<usize> {
        let mut rows = StateRows::new(self.deps.resources.as_ref(), KIND_MACHINE, "online");
        let mut online = Vec::new();
        while let Some(row) = rows.next().await? {
            if let Some(machine) = scoped_machine(&row)
                && machine.kind == MachineKind::Pool
            {
                online.push((row, machine));
            }
        }
        self.hung_status_checks_last(&mut online, now);
        let mut confirmed = 0usize;
        for (row, machine) in online {
            let Some(id) = machine.provider_resource_id.as_deref() else {
                continue;
            };
            if hanging.contains(&machine) {
                continue;
            }
            let Ok((pool, credentials)) =
                maintenance_pool(&self.deps, &self.secret_skill_memory, &machine).await
            else {
                continue;
            };
            let Some(state) = self
                .observe_status(&machine, &pool, credentials.as_ref(), id, now, hanging)
                .await
            else {
                continue;
            };
            confirmed += 1;
            if matches!(
                state,
                ProviderRuntimeState::Terminated | ProviderRuntimeState::Inactive
            ) {
                self.mark_machine_offline(&row, None, now).await?;
            }
        }
        Ok(confirmed)
    }

    fn hung_status_checks_last(
        &self,
        machines: &mut [(StoredResource, Machine)],
        now: DateTime<Utc>,
    ) {
        let mut hung = self
            .hung_status_checks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        hung.retain(|_, at| now.signed_duration_since(*at) < chrono::Duration::days(1));
        machines.sort_by_key(|(_, machine)| hung.get(&machine.id).copied());
    }

    async fn observe_status(
        &self,
        machine: &Machine,
        pool: &MachinePool,
        credentials: Option<&serde_json::Value>,
        id: &str,
        now: DateTime<Utc>,
        hanging: &mut HangingPools,
    ) -> Option<ProviderRuntimeState> {
        let started = std::time::Instant::now();
        let observed = self
            .deps
            .machine_provider
            .observe_runtime(pool.provider, &pool.provider_config, credentials, id)
            .await;
        let mut hung = self
            .hung_status_checks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if hanging.observe(machine, started, observed.is_ok()) {
            hung.insert(machine.id, now);
        } else {
            hung.remove(&machine.id);
        }
        observed.ok()
    }

    /// A worker that stops during a provider call leaves its reservation behind.
    /// If the provider knows the resource by our name, queue its removal. The
    /// exact snapshot check prevents a late response from publishing it. For
    /// other providers the ID is unknown, so keep the quota for the operator.
    pub(super) async fn maint_reclaim_interrupted_allocations(
        &self,
        now: DateTime<Utc>,
    ) -> DomainResult<()> {
        let mut rows = StateRows::new(self.deps.resources.as_ref(), KIND_MACHINE, "provisioning");
        while let Some(row) = rows.next().await? {
            let Some(mut machine) = scoped_machine(&row) else {
                continue;
            };
            if machine.kind != MachineKind::Pool
                || now.signed_duration_since(row.created_at)
                    < chrono::Duration::minutes(INTERRUPTED_ALLOCATION_MINUTES)
            {
                continue;
            }
            let by_name = maintenance_pool(&self.deps, &self.secret_skill_memory, &machine)
                .await
                .is_ok_and(|(pool, _)| pool.provider.resource_id_is_allocation_name());
            if !by_name {
                tracing::warn!(machine_id = %machine.id, name = %machine.name,
                    "interrupted allocation needs an operator: look for this machine at the provider");
                continue;
            }
            self.runtime.abandon_initial_machine(&machine).await?;
            machine.provider_resource_id = Some(machine.name.clone());
            machine.lifecycle.reason = "provision_unconfirmed".into();
            machine.status = MachineStatus::Deleting;
            machine.updated_at = now;
            let pending = StoredResource {
                state: Some("deleting".into()),
                payload: serde_json::json!(&machine),
                updated_at: now,
                ..row.clone()
            };
            self.deps
                .resources
                .compare_and_write(vec![(Some(row), pending)])
                .await?;
        }
        Ok(())
    }

    pub(super) async fn maint_remove_pool_machines(
        &self,
        state: &str,
        now: DateTime<Utc>,
        hanging: &mut HangingPools,
    ) -> DomainResult<usize> {
        let mut rows = StateRows::new(self.deps.resources.as_ref(), KIND_MACHINE, state);
        let mut deleted = 0;
        while let Some(row) = rows.next().await? {
            let Some(machine) = scoped_machine(&row) else {
                continue;
            };
            if machine.lifecycle.delete_failed || deletion_in_flight(&machine, now) {
                continue;
            }
            deleted += self.remove_machine(&row, &machine, now, hanging).await?;
        }
        Ok(deleted)
    }

    /// Start with the oldest attempt. After a hanging one, the pool's next
    /// cycle then starts with another machine.
    pub(super) async fn maint_retry_failed_deletions(
        &self,
        state: &str,
        now: DateTime<Utc>,
    ) -> DomainResult<usize> {
        let mut rows = StateRows::new(self.deps.resources.as_ref(), KIND_MACHINE, state);
        let mut failed = Vec::new();
        while let Some(row) = rows.next().await? {
            // An attempt of this cycle has the time `now`.
            if let Some(machine) = scoped_machine(&row)
                && machine.lifecycle.delete_failed
                && machine.updated_at < now
            {
                failed.push((row, machine));
            }
        }
        failed.sort_by_key(|(_, machine)| machine.updated_at);
        let mut hanging = HangingPools::default();
        let mut deleted = 0;
        for (row, machine) in failed {
            deleted += self
                .remove_machine(&row, &machine, now, &mut hanging)
                .await?;
        }
        Ok(deleted)
    }

    async fn remove_machine(
        &self,
        row: &StoredResource,
        machine: &Machine,
        now: DateTime<Utc>,
        hanging: &mut HangingPools,
    ) -> DomainResult<usize> {
        if hanging.contains(machine) {
            return Ok(0);
        }
        let started = std::time::Instant::now();
        let done =
            finish_machine_deletion(&self.deps, &self.secret_skill_memory, row, machine, now)
                .await?;
        hanging.observe(machine, started, done);
        Ok(usize::from(done))
    }

    pub async fn delete_machine(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        machine: PublicId,
    ) -> DomainResult<()> {
        let (tx, _) = self
            .auth_org
            .org_write(ctx, org, Action::MachineManage)
            .await?;
        let entry = self.audit.succeeded(
            Some(org),
            None,
            Some(ctx.principal_id),
            AuditCategory::MachineDaemon,
            "machine.deleted",
            Some(machine.encode()),
            serde_json::json!({}),
        );
        request_machine_deletion(
            &self.audit,
            &self.secret_skill_memory,
            tx,
            org,
            None,
            machine,
            entry,
        )
        .await
    }

    pub async fn delete_machine_pool(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        pool: PublicId,
    ) -> DomainResult<()> {
        let (mut tx, _) = self
            .auth_org
            .org_write(ctx, org, Action::MachineManage)
            .await?;
        let pool = tx
            .lock(KIND_MACHINE_POOL, &pool.encode())
            .await?
            .filter(|row| row.org_id.as_ref() == Some(&org.encode()))
            .ok_or_else(|| DomainError::not_found("machine pool not found"))?;
        if pool.payload["management_kind"] == "cluster" {
            return Err(DomainError::conflict(
                "cannot delete a cluster-managed machine pool",
            ));
        }
        let filter = ResourceFilter {
            parent_id: Some(&pool.id),
            org_id: pool.org_id.as_deref(),
            ..Default::default()
        };
        if !tx.list(KIND_MACHINE, filter).await?.is_empty() {
            return Err(DomainError::conflict(
                "delete the pool's machines before deleting the pool",
            ));
        }
        let now = self.deps.clock.now();
        let mut entries = Vec::new();
        for grant in tx.list(KIND_POOL_GRANT, filter).await? {
            tx.remove(&grant, now).await?;
            let project = grant.project_id.as_deref();
            entries.push(self.audit.succeeded(
                Some(org),
                project.and_then(|id| PublicId::parse(IdKind::Project, id).ok()),
                Some(ctx.principal_id),
                AuditCategory::Rbac,
                "grant.revoked",
                Some(grant.id),
                serde_json::json!({"grant_kind": KIND_POOL_GRANT, "resource_id": pool.id}),
            ));
        }
        tx.remove(&pool, now).await?;
        self.audit.commit_with_audit(tx, entries).await
    }
}

/// Fence sessions and revoke access before contacting a provider. All three
/// entry points use the same retryable deletion state as maintenance.
/// The audit entry commits with the revoked access and lists it.
pub(crate) async fn request_machine_deletion(
    audit: &AuditService,
    secrets: &SecretSkillMemoryService,
    mut tx: Box<dyn ResourceWritePort>,
    org: PublicId,
    project: Option<PublicId>,
    id: PublicId,
    mut entry: AuditRecordInput,
) -> DomainResult<()> {
    let deps = &audit.deps;
    let mid = id.encode();
    tx.lock(KIND_DAEMON_RUNTIME, &mid).await?;
    let row = tx
        .lock(KIND_MACHINE, &mid)
        .await?
        .filter(|m| m.org_id.as_ref() == Some(&org.encode()))
        .ok_or_else(|| DomainError::not_found("machine not found"))?;
    let mut machine =
        scoped_machine(&row).ok_or_else(|| DomainError::conflict("machine identity mismatch"))?;
    if let Some(project) = project {
        if row.project_id.as_ref() != Some(&project.encode()) || machine.kind != MachineKind::Pool {
            return Err(DomainError::forbidden(
                "agent can only delete this project's pooled machines",
            ));
        }
        let pool = machine
            .machine_pool_id
            .ok_or_else(|| DomainError::conflict("machine pool missing"))?;
        let grants = tx
            .list(
                KIND_POOL_GRANT,
                ResourceFilter {
                    org_id: row.org_id.as_deref(),
                    project_id: row.project_id.as_deref(),
                    parent_id: Some(&pool.encode()),
                    ..Default::default()
                },
            )
            .await?;
        if !grants
            .iter()
            .any(|g| g.state.as_deref() == Some("active") && g.payload["enabled"] != false)
        {
            return Err(DomainError::forbidden("pool grant is unavailable"));
        }
    }
    let now = deps.clock.now();
    if machine.kind == MachineKind::Pool && machine.provider_resource_id.is_none() {
        return Err(DomainError::conflict(
            "pool machine has no confirmed provider resource yet",
        ));
    }
    let revoked = withdraw_machine_access(&mut *tx, &machine, now).await?;
    entry.details["revoked"] = serde_json::json!(revoked);
    if machine.kind == MachineKind::Byo {
        tx.remove(&row, now).await?;
        return audit.commit_with_audit(tx, vec![entry]).await;
    }
    machine.lifecycle.reason = "requested".into();
    machine.status = MachineStatus::Deleting;
    machine.updated_at = now;
    let pending = StoredResource {
        state: Some("deleting".into()),
        payload: serde_json::json!(&machine),
        updated_at: now,
        ..row.clone()
    };
    tx.replace(&row, &pending).await?;
    audit.commit_with_audit(tx, vec![entry]).await?;
    if !finish_machine_deletion(deps, secrets, &pending, &machine, now).await? {
        return Err(DomainError::new(
            ErrorCode::UpstreamUnavailable,
            "machine cleanup is pending provider confirmation and will be retried",
        ));
    }
    Ok(())
}

/// Retire only allocations belonging to this agent. Provider calls happen in
/// the ordinary retrying maintenance path, outside the agent write transaction.
/// An in-flight allocation must pass the agent/config check before publication.
pub(crate) async fn retire_agent_machines(
    tx: &mut dyn ResourceWritePort,
    agent: &AgentRecord,
    pools: Option<&std::collections::BTreeSet<String>>,
    now: DateTime<Utc>,
) -> DomainResult<()> {
    if pools.is_some_and(|p| p.is_empty()) {
        return Ok(());
    }
    let mut allocations = tx
        .list(
            KIND_MACHINE,
            ResourceFilter {
                org_id: Some(&agent.org_id.encode()),
                project_id: Some(&agent.project_id.encode()),
                ..Default::default()
            },
        )
        .await?;
    allocations.retain(|row| row.payload["owner_agent_id"] == agent.id.encode());
    allocations.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    for allocation in allocations {
        tx.lock(KIND_DAEMON_RUNTIME, &allocation.id).await?;
        let Some(row) = tx.lock(KIND_MACHINE, &allocation.id).await? else {
            continue;
        };
        let Some(mut machine) = scoped_machine(&row) else {
            continue;
        };
        if machine.kind != MachineKind::Pool
            || machine.org_id != agent.org_id
            || row.project_id.as_ref() != Some(&agent.project_id.encode())
            || machine.owner_agent_id != Some(agent.id)
            || machine.status == MachineStatus::Deleting
            || machine.provider_resource_id.is_none()
            || pools.is_some_and(|p| {
                !machine
                    .machine_pool_id
                    .is_some_and(|id| p.contains(&id.encode()))
            })
        {
            continue;
        }
        withdraw_machine_access(tx, &machine, now).await?;
        machine.lifecycle.reason = "agent_retired".into();
        machine.status = MachineStatus::Deleting;
        machine.updated_at = now;
        let pending = StoredResource {
            state: Some("deleting".into()),
            payload: serde_json::json!(&machine),
            updated_at: now,
            ..row.clone()
        };
        tx.replace(&row, &pending).await?;
    }
    Ok(())
}

/// Returns the IDs of the revoked daemon tokens and grants.
async fn withdraw_machine_access(
    tx: &mut dyn ResourceWritePort,
    machine: &Machine,
    now: DateTime<Utc>,
) -> DomainResult<Vec<String>> {
    let mid = machine.id.encode();
    let filter = ResourceFilter {
        parent_id: Some(&mid),
        ..Default::default()
    };
    let mut revoked = Vec::new();
    for kind in [KIND_DAEMON_TOKEN, KIND_MACHINE_GRANT] {
        for row in tx.list(kind, filter).await? {
            tx.remove(&row, now).await?;
            revoked.push(row.id);
        }
    }
    for row in tx.list(KIND_DAEMON_RUNTIME, filter).await? {
        if row.state.as_deref() != Some("ended") {
            let mut closed = row.clone();
            closed.state = Some("ended".into());
            closed.payload["state"] = serde_json::json!("ended");
            closed.payload["end_reason"] = serde_json::json!("machine_deleted");
            closed.payload["ended_at"] = serde_json::json!(now);
            closed.updated_at = now;
            tx.replace(&row, &closed).await?;
        }
    }
    daemon_runtime::live_processes(tx, machine, Some(now)).await?;
    Ok(revoked)
}

/// Longer than a provider request may take.
const DELETE_ATTEMPT_SECONDS: i64 = 60;

/// A caller is still waiting for its own provider request. Competing with it
/// would report a failed deletion to that caller although the resource is gone.
fn deletion_in_flight(machine: &Machine, now: DateTime<Utc>) -> bool {
    let lifecycle = &machine.lifecycle;
    machine.status == MachineStatus::Deleting
        && !lifecycle.delete_failed
        && (lifecycle.delete_attempts > 0 || lifecycle.reason == "requested")
        && now - machine.updated_at < chrono::Duration::seconds(DELETE_ATTEMPT_SECONDS)
}

async fn finish_machine_deletion(
    deps: &AppDeps,
    secrets: &SecretSkillMemoryService,
    row: &StoredResource,
    machine: &Machine,
    now: DateTime<Utc>,
) -> DomainResult<bool> {
    if machine.kind != MachineKind::Pool {
        return Ok(false);
    }
    // Until then, a 404 does not prove that the resource will not appear.
    if machine.allocation_unconfirmed()
        && now.signed_duration_since(row.created_at)
            < chrono::Duration::minutes(UNCONFIRMED_ALLOCATION_GRACE_MINUTES)
    {
        return Ok(false);
    }
    let mut claimed = row.clone();
    if let Some(id) = machine.provider_resource_id.as_deref() {
        let Ok((pool, credentials)) = maintenance_pool(deps, secrets, machine).await else {
            tracing::warn!(machine_id = %machine.id, "cannot resolve pool credentials for deletion");
            return Ok(false);
        };
        // One exact snapshot can claim only one provider attempt. A later
        // cycle may safely retry an interrupted DELETE by the original ID.
        let mut next = machine.clone();
        next.lifecycle.delete_attempts = next.lifecycle.delete_attempts.saturating_add(1);
        next.lifecycle.delete_failed = false;
        next.updated_at = now;
        claimed.updated_at = now;
        claimed.payload = serde_json::json!(&next);
        if !deps
            .resources
            .compare_and_write(vec![(Some(row.clone()), claimed.clone())])
            .await?
        {
            return Ok(false);
        }
        if let Err(error) = deps
            .machine_provider
            .delete(
                pool.provider,
                &pool.provider_config,
                credentials.as_ref(),
                id,
            )
            .await
        {
            tracing::warn!(machine_id = %machine.id, code = ?error.code, "provider deletion will be retried");
            next.lifecycle.delete_failed = true;
            let retry = StoredResource {
                payload: serde_json::json!(next),
                ..claimed.clone()
            };
            deps.resources
                .compare_and_write(vec![(Some(claimed), retry)])
                .await?;
            return Ok(false);
        }
    } else if row.state.as_deref() != Some("denied") {
        tracing::warn!(machine_id = %machine.id, "missing provider resource ID for deletion");
        return Ok(false);
    }
    let row = &claimed;
    let mut tx = deps.resources.begin_resource_write().await?;
    tx.lock(KIND_DAEMON_RUNTIME, &row.id).await?;
    if tx.lock(KIND_MACHINE, &row.id).await?.as_ref() != Some(row) {
        return Ok(false);
    }
    withdraw_machine_access(&mut *tx, machine, now).await?;
    tx.remove(row, now).await?;
    tx.commit().await?;
    Ok(true)
}

fn scoped_machine(row: &StoredResource) -> Option<Machine> {
    let machine: Machine = serde_json::from_value(row.payload.clone()).ok()?;
    (machine.id.encode() == row.id && row.org_id.as_ref() == Some(&machine.org_id.encode()))
        .then_some(machine)
}

/// The project lock excludes new offers. Collect exact stop destinations
/// before withdrawing the credentials and record the pending cleanup in the
/// same commit. In-flight allocations must still match the old grant to publish.
pub(super) async fn withdraw_grant(
    tx: &mut dyn ResourceWritePort,
    grant: &StoredResource,
    now: DateTime<Utc>,
) -> DomainResult<Vec<StoredResource>> {
    let parent = grant
        .parent_id
        .as_deref()
        .ok_or_else(|| DomainError::conflict("grant target missing"))?;
    let scope = ResourceFilter {
        org_id: grant.org_id.as_deref(),
        project_id: grant.project_id.as_deref(),
        ..Default::default()
    };
    let pooled = grant.kind == KIND_POOL_GRANT;
    let machines = if pooled {
        tx.list(
            KIND_MACHINE,
            ResourceFilter {
                parent_id: Some(parent),
                ..scope
            },
        )
        .await?
        .into_iter()
        .map(|r| r.id)
        .collect()
    } else {
        std::collections::BTreeSet::from([parent.to_owned()])
    };
    let stops = tx
        .list(KIND_PROCESS, scope)
        .await?
        .into_iter()
        .filter(|row| {
            row.payload["machine_id"]
                .as_str()
                .is_some_and(|id| machines.contains(id))
                && row.payload["id"] == row.id
                && row.payload["org_id"].as_str() == scope.org_id
                && row.payload["project_id"].as_str() == scope.project_id
                && matches!(
                    row.state.as_deref(),
                    Some("queued" | "starting" | "running")
                )
        })
        .collect();
    if pooled {
        for mid in machines {
            tx.lock(KIND_DAEMON_RUNTIME, &mid).await?;
            let Some(row) = tx.lock(KIND_MACHINE, &mid).await? else {
                continue;
            };
            let mut machine = scoped_machine(&row)
                .filter(|m| {
                    m.kind == MachineKind::Pool
                        && row.project_id == grant.project_id
                        && row.org_id == grant.org_id
                        && m.machine_pool_id.is_some_and(|id| id.encode() == parent)
                })
                .ok_or_else(|| DomainError::conflict("invalid pool machine binding"))?;
            if machine.provider_resource_id.is_none() {
                continue;
            }
            withdraw_machine_access(tx, &machine, now).await?;
            machine.lifecycle.reason = "grant_withdrawn".into();
            machine.status = MachineStatus::Deleting;
            machine.updated_at = now;
            let pending = StoredResource {
                state: Some("deleting".into()),
                payload: serde_json::json!(&machine),
                updated_at: now,
                ..row.clone()
            };
            tx.replace(&row, &pending).await?;
        }
    }
    Ok(stops)
}
