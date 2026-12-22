//! Reserve project and agent quota in SQL, release locks for provider I/O,
//! then publish the machine, credential and pool grant in one transaction.
use super::*;
use crate::platform_service::{
    KIND_MACHINE, KIND_MACHINE_GRANT, KIND_MACHINE_POOL, KIND_POOL_GRANT, new_daemon_token,
};
use cobordum_domain::machine::{
    PoolGrantSettings, PoolUsage, ProviderOptions, SandboxProviderKind,
};
use cobordum_ports::storage::ResourceFilter;
use serde_json::{Value, json};

fn positive(value: &Value, key: &str) -> DomainResult<Option<u32>> {
    value
        .get(key)
        .filter(|v| !v.is_null())
        .map(|v| {
            v.as_u64()
                .filter(|&n| (1..=i32::MAX as u64).contains(&n))
                .map(|n| n as u32)
                .ok_or_else(|| {
                    DomainError::validation(format!("{key} must be a positive 32-bit integer"))
                })
        })
        .transpose()
}

impl AgentRuntimeService {
    /// Injection and result redaction must resolve the same typed ID or
    /// legacy name, under the same project access check.
    pub(super) async fn machine_secret(
        &self,
        agent: &AgentRecord,
        reference: &str,
    ) -> DomainResult<std::collections::BTreeMap<String, String>> {
        let id = match PublicId::parse(IdKind::Secret, reference) {
            Ok(id) => id,
            Err(_) => {
                self.secret_skill_memory
                    .find_project_accessible_secret_by_name(
                        agent.org_id,
                        agent.project_id,
                        reference,
                    )
                    .await?
                    .ok_or_else(|| {
                        DomainError::not_found("machine environment secret unavailable")
                    })?
                    .id
            }
        };
        self.secret_skill_memory
            .decrypt_project_accessible_secret(agent.org_id, agent.project_id, id)
            .await
    }

    pub(super) async fn provision_machine(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
        input: &Value,
    ) -> DomainResult<Machine> {
        self.provision_for(agent, compiled, input, None).await
    }

    pub(super) async fn provision_for(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
        input: &Value,
        job: Option<&StoredResource>,
    ) -> DomainResult<Machine> {
        if input.as_object().is_none_or(|values| {
            values
                .keys()
                .any(|k| !matches!(k.as_str(), "machine_pool_id" | "cpu" | "memory_mb"))
        }) {
            return Err(DomainError::validation(
                "unsupported create_machine argument",
            ));
        }
        let requested = input
            .get("machine_pool_id")
            .map(|v| {
                v.as_str()
                    .ok_or_else(|| DomainError::validation("machine_pool_id must be a string"))
            })
            .transpose()?;
        let pool = self
            .resolve_agent_granted_pool(agent, compiled, requested)
            .await?;
        if let Some(ep) = pool
            .provider_config
            .get("base_url")
            .or_else(|| pool.provider_config.get("endpoint_url"))
            .and_then(Value::as_str)
        {
            self.deps
                .config
                .ssrf_policy
                .validate_endpoint_url(ep, "machine_pool")?;
        }
        let credentials = if let Some(sec) = pool.provider_auth_secret_id {
            Some(json!(
                self.secret_skill_memory
                    .decrypt_org_credential(agent.org_id, sec)
                    .await?
            ))
        } else {
            None
        };
        let source = compiled
            .definition
            .machine_sources
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|s| s.machine_pool_name.as_ref() == Some(&pool.name));
        let source = source
            .ok_or_else(|| DomainError::forbidden("machine pool is not attached to this agent"))?;
        if pool.provider == SandboxProviderKind::Docker && !self.deps.config.docker_pools_enabled {
            return Err(DomainError::forbidden("docker pools are disabled"));
        }
        let oid = agent.org_id.encode();
        let pid = agent.project_id.encode();
        let pool_id = pool.id.encode();
        let snapshots = self
            .deps
            .resources
            .list(
                KIND_POOL_GRANT,
                Some(&oid),
                Some(&pid),
                Some(&pool_id),
                false,
            )
            .await?;
        let [snapshot] = snapshots.as_slice() else {
            return Err(DomainError::forbidden(
                "a unique machine pool grant is required",
            ));
        };
        let grant_id = PublicId::parse(IdKind::ProjectMachinePoolGrant, &snapshot.id)?;
        if snapshot.state.as_deref() != Some("active") || snapshot.payload["enabled"] == false {
            return Err(DomainError::forbidden("machine pool grant disabled"));
        }
        let settings: PoolGrantSettings = serde_json::from_value(snapshot.payload.clone())
            .map_err(|_| DomainError::conflict("invalid pool grant settings"))?;
        let size = pool.settings.limits.allocation(
            pool.provider,
            grant_id,
            &settings.limits,
            Some(source),
            positive(input, "cpu")?,
            positive(input, "memory_mb")?,
        )?;
        let defaults = pool.settings.machine_defaults(&settings)?;
        let env = self
            .machine_environment(agent, &defaults, Some(source), false)
            .await?;
        let options: ProviderOptions = source
            .machine_provider_options_overlay
            .clone()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| DomainError::validation("invalid machine provider options"))?
            .unwrap_or_default();
        let provider_config = crate::platform_service::provision_config(
            pool.provider,
            &pool.provider_config,
            &[
                &pool.settings.default_machine_provider_options,
                &settings.default_machine_provider_options_overlay,
                &options,
            ],
        )?;
        let installation_id = crate::platform_service::installation_id(&self.deps)
            .await?
            .uuid();
        let mut tx = self.deps.resources.begin_resource_write().await?;
        processes::lock_project(&mut *tx, agent).await?;
        let pool_row = tx
            .lock(KIND_MACHINE_POOL, &pool_id)
            .await?
            .filter(|r| {
                r.org_id.as_ref() == Some(&oid)
                    && serde_json::from_value::<MachinePool>(r.payload.clone())
                        .ok()
                        .as_ref()
                        == Some(&pool)
            })
            .ok_or_else(|| DomainError::conflict("machine pool changed during admission"))?;
        let scope = ResourceFilter {
            org_id: Some(&oid),
            project_id: Some(&pid),
            parent_id: Some(&pool_id),
            ..Default::default()
        };
        let grants = tx.list(KIND_POOL_GRANT, scope).await?;
        let [grant] = grants.as_slice() else {
            return Err(DomainError::forbidden(
                "a unique machine pool grant is required",
            ));
        };
        if grant != snapshot {
            return Err(DomainError::conflict(
                "machine pool grant changed during admission",
            ));
        }
        env.validate(&mut *tx, agent).await?;
        // Each project serializes on its own row, then all projects serialize
        // on this pool. A competing transaction sees our reservation even
        // while the actual provider request is in flight.
        let mut pool_usage = PoolUsage::default();
        let mut project_usage = PoolUsage::default();
        let mut owned = 0usize;
        for row in tx
            .list(
                KIND_MACHINE,
                ResourceFilter {
                    project_id: None,
                    ..scope
                },
            )
            .await?
        {
            let allocation = serde_json::from_value::<Machine>(row.payload.clone())
                .ok()
                .and_then(|m| m.allocation);
            pool_usage.count(allocation)?;
            if row.project_id.as_ref() == Some(&pid) {
                project_usage.count(allocation)?;
                if row
                    .payload
                    .get("owner_agent_id")
                    .is_none_or(|id| id == &agent.id.encode())
                {
                    owned += 1;
                }
            }
        }
        if !pool_usage.admits(&pool.settings.limits, size.cpu, size.memory_mb)
            || !project_usage.admits(&settings.limits, size.cpu, size.memory_mb)
            || owned >= source.max_machines.unwrap_or(1) as usize
        {
            return Err(DomainError::new(
                ErrorCode::ManagedWorkAdmissionDenied,
                "machine pool quota reached or existing size unknown",
            ));
        }
        let id = PublicId::new(IdKind::Machine);
        let now = self.deps.clock.now();
        let mut machine = Machine {
            id,
            org_id: agent.org_id,
            owner_agent_id: Some(agent.id),
            name: machine_allocation_name(installation_id, id.uuid()),
            kind: MachineKind::Pool,
            defaults,
            lifecycle: cobordum_domain::machine::MachineLifecycle {
                provision_attempts: 1,
                ..Default::default()
            },
            allocation: Some(size),
            last_observed_at: None,
            machine_pool_id: Some(pool.id),
            status: MachineStatus::Provisioning,
            provider_resource_id: None,
            sandbox_url: None,
            observed_platform: None,
            created_at: now,
            updated_at: now,
        };
        let (_, daemon_token, token) = new_daemon_token(&self.deps, &machine, "pool")?;
        let reserved = StoredResource {
            id: id.encode(),
            kind: KIND_MACHINE.into(),
            org_id: Some(oid.clone()),
            project_id: Some(pid.clone()),
            parent_id: Some(pool_id.clone()),
            name: Some(machine.name.clone()),
            state: Some("provisioning".into()),
            payload: json!(&machine),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        tx.insert(&reserved).await?;
        let initial = if let Some(row) = job {
            let claim = initial_machines::claim(row, agent, pool.id, grant_id, id, now)?;
            tx.replace(row, &claim).await?;
            Some(claim)
        } else {
            None
        };
        tx.commit().await?;
        // The caller can disconnect while the provider creates the machine.
        // Its ID must still be saved, or nobody could delete the machine.
        let (service, agent, grant) = (self.clone(), agent.clone(), grant.clone());
        let ticket = self.detached.subscribe();
        tokio::spawn(async move {
            let _ticket = ticket;
            let result = service
                .deps
                .machine_provider
                .provision(ProvisionRequest {
                    installation_id,
                    machine_id: id.uuid(),
                    allocation_name: machine.name.clone(),
                    provider: pool.provider,
                    provider_config,
                    credentials,
                    cpu: size.cpu,
                    memory_mb: size.memory_mb,
                    daemon_token,
                    control_plane_url: service.deps.config.public_api_url.clone(),
                    // machine_environment(process_offer=false) contains only
                    // plain variables, including agent overrides and removals.
                    env: env.values.into_iter().collect(),
                })
                .await;
            let outcome = match result {
                Ok(outcome) => outcome,
                Err(failure) => {
                    if let Some(id) = failure.pending_cleanup {
                        machine.provider_resource_id = Some(id);
                        machine.updated_at = service.deps.clock.now();
                        service.keep_pending_cleanup(reserved, machine).await?;
                    } else {
                        service
                            .deps
                            .resources
                            .soft_delete_if_unchanged(&reserved, service.deps.clock.now())
                            .await?;
                    }
                    if let Some(claim) = &initial {
                        service.record_initial_failure(claim, &failure.error).await;
                    }
                    return Err(failure.error);
                }
            };
            let now = service.deps.clock.now();
            machine.provider_resource_id = Some(outcome.provider_resource_id);
            machine.sandbox_url = outcome.sandbox_url;
            machine.updated_at = now;
            machine.status = MachineStatus::Offline;
            machine.lifecycle.ready_at = Some(now);
            let ready = StoredResource {
                state: Some("offline".into()),
                payload: json!(&machine),
                updated_at: now,
                ..reserved.clone()
            };
            let grant_id = PublicId::new(IdKind::ProjectMachineGrant);
            let binding = StoredResource {
                id: grant_id.encode(),
                kind: KIND_MACHINE_GRANT.into(),
                org_id: Some(oid),
                project_id: Some(pid),
                parent_id: Some(id.encode()),
                name: Some(machine.name.clone()),
                state: Some("active".into()),
                payload: json!({"id":grant_id,"org_id":agent.org_id,"project_id":agent.project_id,
                "machine_id":id,"resource_id":id,"machine_pool_id":pool.id,"source_kind":"pool",
                "project_machine_pool_grant_id":size.project_machine_pool_grant_id,
                "description":"","metadata":{},"created_at":now,"updated_at":now}),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            };
            let publish = async {
                let mut tx = service.deps.resources.begin_resource_write().await?;
                processes::lock_project(&mut *tx, &agent).await?;
                tx.replace(&pool_row, &pool_row).await?;
                tx.replace(&grant, &grant).await?;
                tx.replace(&reserved, &ready).await?;
                tx.insert(&token).await?;
                tx.insert(&binding).await?;
                if let Some(claim) = &initial {
                    let next = initial_machines::complete(claim, id, now)?;
                    tx.replace(claim, &next).await?;
                }
                tx.commit().await
            }
            .await;
            if let Err(error) = publish {
                // Preserve the actual provider ID for the maintenance retry. A
                // lost commit acknowledgement must never delete a live machine.
                service.keep_pending_cleanup(reserved, machine).await?;
                if let Some(claim) = &initial {
                    service.record_initial_failure(claim, &error).await;
                }
                return Err(error);
            }
            let _ = service
                .audit
                .record(
                    Some(agent.org_id),
                    Some(agent.project_id),
                    None,
                    AuditCategory::MachineDaemon,
                    "machine.provisioned_by_agent",
                    Some(machine.id.encode()),
                    AuditOutcome::Succeeded,
                    Some("agent_runtime"),
                    json!({"agent_id":agent.id,"pool_id":pool.id,"provider":pool.provider}),
                )
                .await;
            Ok(machine)
        })
        .await
        .map_err(|_| DomainError::internal("machine provisioning stopped unexpectedly"))?
    }

    async fn keep_pending_cleanup(
        &self,
        reserved: StoredResource,
        mut machine: Machine,
    ) -> DomainResult<()> {
        machine.status = MachineStatus::Deleting;
        machine.lifecycle.reason = if machine.allocation_unconfirmed() {
            "provision_unconfirmed"
        } else {
            "provision_failed"
        }
        .into();
        let pending = StoredResource {
            state: Some("deleting".into()),
            payload: json!(&machine),
            updated_at: machine.updated_at,
            ..reserved.clone()
        };
        self.deps
            .resources
            .compare_and_write(vec![(Some(reserved), pending)])
            .await?;
        Ok(())
    }
}
