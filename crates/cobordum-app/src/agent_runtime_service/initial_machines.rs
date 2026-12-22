//! Durable one-time requests, not a desired-size reconciler. The source is
//! bound to an exact agent configuration, pool and project grant at launch.
//! Each provider attempt consumes the pending state in the same commit that
//! reserves capacity. An interrupted or uncertain attempt is never replayed.
use super::configuration::{decode, in_project};
use super::*;
use crate::platform_service::{KIND_MACHINE_POOL, KIND_POOL_GRANT};
use cobordum_domain::machine::{MachineLimits, PoolGrantSettings, ProviderOptions};
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};
use serde_json::json;

pub(crate) const KIND_INITIAL_MACHINES: &str = "initial_machines";

#[derive(Serialize, Deserialize)]
struct InitialMachines {
    id: String,
    org_id: PublicId,
    project_id: PublicId,
    agent_id: PublicId,
    config_id: PublicId,
    pool_id: PublicId,
    grant_id: PublicId,
    requested: u32,
    completed: u32,
    machine_id: Option<PublicId>,
}

impl InitialMachines {
    fn matches(&self, row: &StoredResource, agent: &AgentRecord) -> bool {
        row.kind == KIND_INITIAL_MACHINES
            && row.state.as_deref() == Some("pending")
            && in_project(row, agent.org_id, agent.project_id)
            && self.id == format!("{}/{}", agent.id, self.pool_id)
            && row.name.as_ref() == Some(&self.pool_id.encode())
            && row.parent_id.as_ref() == Some(&agent.id.encode())
            && self.agent_id == agent.id
            && self.config_id == agent.current_config_id
            && agent.state == AgentState::Active
            && self.completed < self.requested
            && self.machine_id.is_none()
    }
}

fn feasible(limits: &MachineLimits, n: u32, cpu: u32, memory: u32) -> bool {
    let fits = |charge: u32, cap: Option<u32>| {
        cap.is_none_or(|bound| u64::from(n) * u64::from(charge) <= u64::from(bound))
    };
    fits(1, limits.max_total_machines)
        && fits(cpu, limits.max_total_cpu)
        && fits(memory, limits.max_total_memory_mb)
}

impl AgentRuntimeService {
    /// Called only when inserting an agent. The project lock serializes
    /// grant changes while the initial bindings are selected.
    pub(crate) async fn stage_initial_machines(
        tx: &mut dyn ResourceWritePort,
        agent: &AgentRecord,
    ) -> DomainResult<()> {
        let org = agent.org_id.encode();
        let project = agent.project_id.encode();
        let config = tx
            .lock(KIND_AGENT_CONFIG, &agent.current_config_id.encode())
            .await?
            .filter(|r| in_project(r, agent.org_id, agent.project_id))
            .ok_or_else(|| DomainError::not_found("agent configuration not found"))?;
        let config: AgentConfigRecord = decode(&config)?;
        if config.id != agent.current_config_id
            || config.org_id != agent.org_id
            || config.project_id != agent.project_id
        {
            return Err(DomainError::conflict(
                "configuration scope does not match agent",
            ));
        }
        let sources = config.compiled.definition.machine_sources.iter().flatten();
        for source in sources {
            let Some(name) = source.machine_pool_name.as_deref() else {
                continue;
            };
            let count = source
                .initial_num_machines
                .unwrap_or(u32::from(source.max_machines != Some(0)));
            if count == 0 {
                continue;
            }
            let pools = tx
                .list(
                    KIND_MACHINE_POOL,
                    ResourceFilter {
                        org_id: Some(&org),
                        name: Some(name),
                        ..Default::default()
                    },
                )
                .await?;
            let [pool] = pools.as_slice() else {
                return Err(DomainError::not_found(
                    "initial machine pool not found or ambiguous",
                ));
            };
            let grants = tx
                .list(
                    KIND_POOL_GRANT,
                    ResourceFilter {
                        org_id: Some(&org),
                        project_id: Some(&project),
                        parent_id: Some(&pool.id),
                        ..Default::default()
                    },
                )
                .await?;
            let [grant] = grants.as_slice() else {
                return Err(DomainError::forbidden(
                    "initial machines require an active project pool grant",
                ));
            };
            let pool: MachinePool = decode(pool)?;
            if pool.org_id != agent.org_id
                || pool.name != name
                || grant.parent_id.as_ref() != Some(&pool.id.encode())
                || grant.state.as_deref() != Some("active")
                || grant.payload["enabled"] == false
            {
                return Err(DomainError::forbidden(
                    "initial machines require an active project pool grant",
                ));
            }
            let grant_id = PublicId::parse(IdKind::ProjectMachinePoolGrant, &grant.id)?;
            let settings: PoolGrantSettings = decode(grant)?;
            let size = pool.settings.limits.allocation(
                pool.provider,
                grant_id,
                &settings.limits,
                Some(source),
                None,
                None,
            )?;
            if !feasible(&pool.settings.limits, count, size.cpu, size.memory_mb)
                || !feasible(&settings.limits, count, size.cpu, size.memory_mb)
            {
                return Err(DomainError::conflict(
                    "initial machine request exceeds pool or project quota",
                ));
            }
            let overlay: ProviderOptions = source
                .machine_provider_options_overlay
                .clone()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| DomainError::validation("invalid initial machine options"))?
                .unwrap_or_default();
            crate::platform_service::provision_config(
                pool.provider,
                &pool.provider_config,
                &[
                    &pool.settings.default_machine_provider_options,
                    &settings.default_machine_provider_options_overlay,
                    &overlay,
                ],
            )?;
            let job = InitialMachines {
                id: format!("{}/{}", agent.id, pool.id),
                org_id: agent.org_id,
                project_id: agent.project_id,
                agent_id: agent.id,
                config_id: agent.current_config_id,
                pool_id: pool.id,
                grant_id,
                requested: count,
                completed: 0,
                machine_id: None,
            };
            tx.insert(&StoredResource {
                id: format!("{}/{}", agent.id, pool.id),
                kind: KIND_INITIAL_MACHINES.into(),
                org_id: Some(org.clone()),
                project_id: Some(project.clone()),
                parent_id: Some(agent.id.encode()),
                name: Some(pool.id.encode()),
                state: Some("pending".into()),
                payload: json!(job),
                created_at: agent.created_at,
                updated_at: agent.created_at,
                deleted_at: None,
            })
            .await?;
        }
        Ok(())
    }

    /// The launch already committed. Leave unclaimed work for maintenance
    /// if this request is interrupted after the transaction releases its locks.
    pub(super) async fn start_initial_machines(&self, agent: &AgentRecord) {
        match self
            .deps
            .resources
            .list(
                KIND_INITIAL_MACHINES,
                Some(&agent.org_id.encode()),
                Some(&agent.project_id.encode()),
                Some(&agent.id.encode()),
                false,
            )
            .await
        {
            Ok(jobs) => {
                for job in jobs {
                    if job.state.as_deref() == Some("pending") {
                        self.process_initial_machines(job).await;
                    }
                }
            }
            Err(err) => {
                tracing::warn!(agent_id=%agent.id,code=?err.code,"initial machine lookup deferred to maintenance")
            }
        }
    }

    pub(crate) async fn process_initial_machines(&self, mut job: StoredResource) -> usize {
        // Bound latency for large requests. Remaining work stays pending.
        let mut published = 0;
        for _ in 0..8 {
            let result = async {
                let request: InitialMachines = decode(&job)?;
                let agent = self.get_agent_internal(request.agent_id).await?;
                if !request.matches(&job, &agent) {
                    return Err(DomainError::conflict(
                        "initial machine binding is no longer active",
                    ));
                }
                let cfg = self.get_agent_config(agent.current_config_id).await?;
                self.provision_for(
                    &agent,
                    &cfg.compiled,
                    &json!({"machine_pool_id":request.pool_id}),
                    Some(&job),
                )
                .await
            }
            .await;
            if let Err(error) = result {
                if !matches!(
                    error.code,
                    ErrorCode::ManagedWorkAdmissionDenied
                        | ErrorCode::InternalError
                        | ErrorCode::ServiceUnavailable
                ) {
                    self.record_initial_failure(&job, &error).await;
                }
                break;
            }
            published += 1;
            match self
                .deps
                .resources
                .get(KIND_INITIAL_MACHINES, &job.id)
                .await
            {
                Ok(Some(next)) if next.state.as_deref() == Some("pending") => job = next,
                _ => break,
            }
        }
        published
    }

    /// Stop the request whose allocation was interrupted. A worker that still
    /// holds the reservation then fails its publication check.
    pub(crate) async fn abandon_initial_machine(&self, machine: &Machine) -> DomainResult<()> {
        let Some(owner) = machine.owner_agent_id else {
            return Ok(());
        };
        let jobs = self
            .deps
            .resources
            .list(
                KIND_INITIAL_MACHINES,
                Some(&machine.org_id.encode()),
                None,
                Some(&owner.encode()),
                false,
            )
            .await?;
        let error = DomainError::new(
            ErrorCode::UpstreamUnavailable,
            "machine allocation was interrupted",
        );
        for job in jobs.iter().filter(|job| {
            job.state.as_deref() == Some("reserved")
                && job.payload["machine_id"] == machine.id.encode()
        }) {
            self.record_initial_failure(job, &error).await;
        }
        Ok(())
    }

    /// Requests that ended without a machine, so that a caller need not wait.
    pub async fn failed_machine_requests(
        &self,
        ctx: &AuthContext,
        agent: &AgentRecord,
    ) -> DomainResult<Vec<serde_json::Value>> {
        ctx.require_project(agent.org_id, agent.project_id, Action::AgentRead)?;
        let jobs = self
            .deps
            .resources
            .list(
                KIND_INITIAL_MACHINES,
                Some(&agent.org_id.encode()),
                Some(&agent.project_id.encode()),
                Some(&agent.id.encode()),
                false,
            )
            .await?;
        Ok(jobs
            .into_iter()
            .filter(|job| job.state.as_deref() == Some("failed"))
            .map(|job| {
                json!({
                    "machine_pool_id": job.payload["pool_id"],
                    "code": job.payload["error_code"],
                    // Older rows have only the code.
                    "message": job.payload["error_message"].as_str().unwrap_or("machine request failed"),
                    "failed_at": job.updated_at,
                })
            })
            .collect())
    }

    pub(super) async fn record_initial_failure(&self, prior: &StoredResource, error: &DomainError) {
        let mut failed = prior.clone();
        failed.state = Some("failed".into());
        failed.updated_at = self.deps.clock.now();
        failed.payload["error_code"] = json!(error.code);
        failed.payload["error_message"] = json!(TurnFailure::message(error));
        // An older request cannot cancel an owner's reservation or progress.
        match self
            .deps
            .resources
            .compare_and_write(vec![(Some(prior.clone()), failed)])
            .await
        {
            Ok(true) => {
                tracing::warn!(job_id=%prior.id,code=?error.code,"initial machine request stopped");
                let _ = self
                    .audit
                    .record(
                        prior
                            .org_id
                            .as_deref()
                            .and_then(|id| PublicId::parse(IdKind::Organization, id).ok()),
                        prior
                            .project_id
                            .as_deref()
                            .and_then(|id| PublicId::parse(IdKind::Project, id).ok()),
                        None,
                        AuditCategory::MachineDaemon,
                        "machine.initial_failed",
                        prior.parent_id.clone(),
                        AuditOutcome::Failed,
                        Some("agent_runtime"),
                        json!({"pool_id":prior.name,"code":error.code}),
                    )
                    .await;
            }
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(job_id=%prior.id,code=?e.code,"could not save initial machine failure")
            }
        }
    }
}

pub(super) fn claim(
    row: &StoredResource,
    agent: &AgentRecord,
    pool: PublicId,
    grant: PublicId,
    machine: PublicId,
    now: DateTime<Utc>,
) -> DomainResult<StoredResource> {
    let mut request: InitialMachines = decode(row)?;
    if !request.matches(row, agent) || request.pool_id != pool || request.grant_id != grant {
        return Err(DomainError::conflict(
            "initial machine request changed before admission",
        ));
    }
    request.machine_id = Some(machine);
    Ok(StoredResource {
        state: Some("reserved".into()),
        payload: json!(request),
        updated_at: now,
        ..row.clone()
    })
}

pub(super) fn complete(
    claim: &StoredResource,
    machine: PublicId,
    now: DateTime<Utc>,
) -> DomainResult<StoredResource> {
    let mut request: InitialMachines = decode(claim)?;
    if claim.state.as_deref() != Some("reserved")
        || request.machine_id != Some(machine)
        || request.completed >= request.requested
    {
        return Err(DomainError::conflict(
            "initial machine reservation is stale",
        ));
    }
    request.completed += 1;
    request.machine_id = None;
    let state = if request.completed == request.requested {
        "completed"
    } else {
        "pending"
    };
    Ok(StoredResource {
        state: Some(state.into()),
        payload: json!(request),
        updated_at: now,
        ..claim.clone()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_time_jobs_reserve_one_unit_and_only_the_owner_can_publish() {
        let now = Utc::now();
        let id = PublicId::new(IdKind::Agent);
        let agent: AgentRecord = serde_json::from_value(json!({
            "id":id,"root_agent_id":id,"org_id":PublicId::new(IdKind::Organization),
            "project_id":PublicId::new(IdKind::Project),"current_config_id":PublicId::new(IdKind::AgentConfig),
            "state":"active","activity_state":"idle","name":"runner","depth":0,
            "turn_counter":0,"created_at":now,"updated_at":now
        })).unwrap();
        let pool = PublicId::new(IdKind::MachinePool);
        let grant = PublicId::new(IdKind::ProjectMachinePoolGrant);
        let machine = PublicId::new(IdKind::Machine);
        let other = PublicId::new(IdKind::Machine);
        let stale_grant = PublicId::new(IdKind::ProjectMachinePoolGrant);
        let mut stale_agent = agent.clone();
        stale_agent.current_config_id = PublicId::new(IdKind::AgentConfig);
        let job_id = format!("{id}/{pool}");
        let mut row = StoredResource {
            id: job_id.clone(),
            kind: KIND_INITIAL_MACHINES.into(),
            org_id: Some(agent.org_id.encode()),
            project_id: Some(agent.project_id.encode()),
            parent_id: Some(id.encode()),
            name: Some(pool.encode()),
            state: Some("pending".into()),
            payload: json!(InitialMachines {
                id: job_id,
                org_id: agent.org_id,
                project_id: agent.project_id,
                agent_id: id,
                config_id: agent.current_config_id,
                pool_id: pool,
                grant_id: grant,
                requested: 0,
                completed: 0,
                machine_id: None
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        // Include malformed counters, the largest u32 increment, stale
        // grant/config revisions and each persisted state in the cross product.
        let counts = [0, 1, 2, 3, 4, u32::MAX - 1, u32::MAX];
        for requested in counts {
            row.payload["requested"] = json!(requested);
            for completed in counts {
                row.payload["completed"] = json!(completed);
                for state in ["pending", "reserved", "failed", "completed"] {
                    row.state = Some(state.into());
                    for owner in [None, Some(other)] {
                        row.payload["machine_id"] = json!(owner);
                        let attempt = claim(&row, &agent, pool, grant, machine, now);
                        assert_eq!(
                            attempt.is_ok(),
                            state == "pending" && owner.is_none() && completed < requested
                        );
                        assert!(claim(&row, &agent, pool, stale_grant, machine, now).is_err());
                        assert!(claim(&row, &stale_agent, pool, grant, machine, now).is_err());
                        assert_eq!(
                            complete(&row, other, now).is_ok(),
                            state == "reserved" && owner.is_some() && completed < requested
                        );
                        let Ok(reserved) = attempt else { continue };
                        assert!(claim(&reserved, &agent, pool, grant, other, now).is_err());
                        assert!(complete(&reserved, other, now).is_err());
                        let published = complete(&reserved, machine, now).unwrap();
                        let next: InitialMachines = decode(&published).unwrap();
                        assert_eq!(next.completed, completed + 1);
                        assert_eq!(next.requested, requested);
                        assert!(next.machine_id.is_none());
                        assert_eq!(
                            published.state.as_deref(),
                            Some(if completed + 1 == requested {
                                "completed"
                            } else {
                                "pending"
                            })
                        );
                        assert_ne!(published, row);
                        assert!(complete(&published, machine, now).is_err());
                        assert_eq!(
                            claim(&published, &agent, pool, grant, other, now).is_ok(),
                            completed + 1 < requested
                        );
                    }
                }
            }
        }
    }
}
