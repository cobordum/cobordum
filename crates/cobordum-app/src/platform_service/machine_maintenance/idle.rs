//! Heartbeats indicate connectivity. An idle timer measures time since
//! provisioning or work, independently of heartbeat frequency.
use super::*;

fn idle_since(
    machine: &Machine,
    row: &StoredResource,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    if let Some(allocation) = &machine.allocation {
        let minutes = i64::from(allocation.delete_after_idle_minutes?);
        if minutes < 5 {
            return None;
        }
        let cutoff = now.checked_sub_signed(chrono::Duration::minutes(minutes))?;
        return (machine.lifecycle.ready_at.unwrap_or(machine.created_at) <= cutoff)
            .then_some(cutoff);
    }
    // Preserve the old offline-only policy for pre-allocation records.
    let cutoff = now.checked_sub_signed(chrono::Duration::hours(24))?;
    (machine.status == MachineStatus::Offline && row.updated_at.max(machine.updated_at) <= cutoff)
        .then_some(cutoff)
}

impl PlatformService {
    pub(in crate::platform_service) async fn maint_delete_idle_pool_machines(
        &self,
        now: DateTime<Utc>,
        hanging: &mut HangingPools,
    ) -> DomainResult<(usize, usize)> {
        let mut deleted = 0;
        let mut protected = 0;
        for state in ["offline", "sleeping", "online"] {
            let mut rows = StateRows::new(self.deps.resources.as_ref(), KIND_MACHINE, state);
            while let Some(row) = rows.next().await? {
                let Some(machine) = scoped_machine(&row) else {
                    continue;
                };
                if machine.kind != MachineKind::Pool
                    || machine.provider_resource_id.is_none()
                    || serde_json::json!(machine.status) != state
                    || hanging.contains(&machine)
                {
                    continue;
                }
                let cutoff = idle_since(&machine, &row, now);
                let check_protection = machine.status == MachineStatus::Offline
                    && machine.last_observed_at.is_some()
                    && now.signed_duration_since(row.updated_at.max(machine.updated_at))
                        >= chrono::Duration::minutes(5);
                let observation = if check_protection {
                    self.running_without_daemon(&machine, hanging).await
                } else {
                    None
                };
                if cutoff.is_none() && observation.is_none() {
                    continue;
                }
                let Some((pending, machine)) = self
                    .claim_idle(&row, machine, cutoff, observation.as_ref(), now)
                    .await?
                else {
                    continue;
                };
                let started = std::time::Instant::now();
                let done = finish_machine_deletion(
                    &self.deps,
                    &self.secret_skill_memory,
                    &pending,
                    &machine,
                    now,
                )
                .await?;
                hanging.observe(&machine, started, done);
                if done {
                    if machine.lifecycle.reason == "runtime_protection" {
                        protected += 1
                    } else {
                        deleted += 1
                    }
                }
            }
        }
        Ok((deleted, protected))
    }

    async fn running_without_daemon(
        &self,
        machine: &Machine,
        hanging: &mut HangingPools,
    ) -> Option<MachinePool> {
        let id = machine.provider_resource_id.as_deref()?;
        let pool_id = machine.machine_pool_id?;
        let row = self
            .deps
            .resources
            .get(KIND_MACHINE_POOL, &pool_id.encode())
            .await
            .ok()??;
        if row.payload["runtime_protection_enabled"] != true {
            return None;
        }
        let (pool, credentials) = maintenance_pool(&self.deps, &self.secret_skill_memory, machine)
            .await
            .ok()?;
        if !pool.settings.runtime_protection_enabled {
            return None;
        }
        let started = std::time::Instant::now();
        let observed = self
            .deps
            .machine_provider
            .observe_runtime(
                pool.provider,
                &pool.provider_config,
                credentials.as_ref(),
                id,
            )
            .await;
        hanging.observe(machine, started, observed.is_ok());
        (observed.ok()? == ProviderRuntimeState::Running).then_some(pool)
    }

    async fn claim_idle(
        &self,
        row: &StoredResource,
        mut machine: Machine,
        cutoff: Option<DateTime<Utc>>,
        observation: Option<&MachinePool>,
        now: DateTime<Utc>,
    ) -> DomainResult<Option<(StoredResource, Machine)>> {
        let mut tx = self.deps.resources.begin_resource_write().await?;
        if let Some(project) = row.project_id.as_deref() {
            tx.lock(crate::auth_org_service::KIND_PROJECT, project)
                .await?;
        }
        // A new offer takes the same runtime pointer before creating its
        // process. A registration invalidates any stale provider observation.
        tx.lock(KIND_DAEMON_RUNTIME, &row.id).await?;
        if tx.lock(KIND_MACHINE, &row.id).await?.as_ref() != Some(row) {
            return Ok(None);
        }
        let mut idle = cutoff.is_some();
        let processes = tx
            .list(
                KIND_PROCESS,
                ResourceFilter {
                    org_id: row.org_id.as_deref(),
                    project_id: row.project_id.as_deref(),
                    ..Default::default()
                },
            )
            .await?;
        for process in processes
            .into_iter()
            .filter(|r| r.payload["machine_id"] == row.id)
        {
            if matches!(
                process.state.as_deref(),
                Some("queued" | "starting" | "running")
            ) {
                return Ok(None);
            }
            if cutoff.is_some_and(|t| process.updated_at.max(process.created_at) > t) {
                idle = false;
            }
        }
        let reason = if idle {
            "idle_timeout"
        } else if let Some(expected) = observation {
            let actual = tx
                .lock(KIND_MACHINE_POOL, &expected.id.encode())
                .await?
                .and_then(|r| serde_json::from_value::<MachinePool>(r.payload).ok());
            if actual.as_ref() != Some(expected) {
                return Ok(None);
            }
            "runtime_protection"
        } else {
            return Ok(None);
        };
        withdraw_machine_access(&mut *tx, &machine, now).await?;
        machine.lifecycle.reason = reason.into();
        machine.status = MachineStatus::Deleting;
        machine.updated_at = now;
        let pending = StoredResource {
            state: Some("deleting".into()),
            updated_at: now,
            payload: serde_json::json!(&machine),
            ..row.clone()
        };
        tx.replace(row, &pending).await?;
        tx.commit().await?;
        Ok(Some((pending, machine)))
    }
}
