//! A runtime is represented by a machine-keyed pointer and a session row.
//! Serialize session changes and process admission on that pointer. No socket
//! or provider I/O is performed inside the database transaction.
use super::*;
use cobordum_domain::error::ErrorCode;
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};
use serde_json::{Value, json};

#[derive(Debug)]
pub enum DaemonUpdate<'a> {
    Heartbeat {
        instance_id: Uuid,
        observed_platform: Option<Value>,
    },
    Sleep,
    End(&'a str),
}

/// A control-plane installation is shared by the workers using its SQL
/// store. Concurrent first bootstraps choose one durable ID by insert-once.
pub(crate) async fn installation_id(deps: &AppDeps) -> DomainResult<PublicId> {
    const KIND: &str = "daemon_installation";
    const KEY: &str = "control_plane";
    for _ in 0..2 {
        if let Some(row) = deps.resources.get(KIND, KEY).await? {
            return PublicId::parse(
                IdKind::Installation,
                row.payload["installation_id"]
                    .as_str()
                    .ok_or_else(|| DomainError::internal("invalid installation identity"))?,
            );
        }
        let id = PublicId::new(IdKind::Installation);
        let now = deps.clock.now();
        let row = StoredResource {
            id: KEY.to_owned(),
            kind: KIND.to_owned(),
            org_id: None,
            project_id: None,
            parent_id: None,
            name: None,
            state: Some("active".into()),
            payload: json!({"installation_id":id}),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        if deps.resources.compare_and_write(vec![(None, row)]).await? {
            return Ok(id);
        }
    }
    Err(DomainError::conflict(
        "could not initialize installation identity",
    ))
}

fn unavailable() -> DomainError {
    DomainError::new(
        ErrorCode::DaemonRuntimeUnregistered,
        "daemon runtime is no longer active",
    )
}

pub(crate) fn active_runtime(
    pointer: &StoredResource,
    machine_id: PublicId,
) -> DomainResult<PublicId> {
    if pointer.parent_id.as_ref() != Some(&machine_id.encode())
        || pointer.state.as_deref() != Some("online")
        || pointer.payload["machine_id"] != machine_id.encode()
    {
        return Err(unavailable());
    }
    let id = pointer.payload["active_runtime_id"]
        .as_str()
        .ok_or_else(unavailable)?;
    PublicId::parse(IdKind::DaemonRuntime, id)
}

async fn lock_machine(
    tx: &mut dyn ResourceWritePort,
    machine_id: PublicId,
) -> DomainResult<(StoredResource, Machine)> {
    let row = tx
        .lock(KIND_MACHINE, &machine_id.encode())
        .await?
        .ok_or_else(|| DomainError::not_found("machine not found"))?;
    let machine: Machine = serde_json::from_value(row.payload.clone())
        .map_err(|e| DomainError::internal(e.to_string()))?;
    if machine.id != machine_id
        || row.org_id.as_ref() != Some(&machine.org_id.encode())
        || matches!(
            machine.status,
            MachineStatus::Deleting | MachineStatus::Deleted
        )
        || matches!(
            row.state.as_deref(),
            Some("deleting" | "deleted" | "denied")
        )
    {
        return Err(unavailable());
    }
    Ok((row, machine))
}

async fn save_machine(
    tx: &mut dyn ResourceWritePort,
    before: &StoredResource,
    mut machine: Machine,
    now: DateTime<Utc>,
) -> DomainResult<()> {
    let mut next = before.clone();
    machine.updated_at = now;
    next.updated_at = now;
    next.state = json!(machine.status).as_str().map(str::to_owned);
    next.payload = json!(machine);
    tx.replace(before, &next).await
}

/// Report loss of contact without claiming an exit status. New offers lock the
/// same pointer before inserting, so sleep cannot race a queued command.
pub(super) async fn live_processes(
    tx: &mut dyn ResourceWritePort,
    machine: &Machine,
    lost_at: Option<DateTime<Utc>>,
) -> DomainResult<usize> {
    let oid = machine.org_id.encode();
    let rows = tx
        .list(
            KIND_PROCESS,
            ResourceFilter {
                org_id: Some(&oid),
                ..Default::default()
            },
        )
        .await?;
    let mut count = 0;
    for row in rows {
        if row.payload["machine_id"] != machine.id.encode()
            || !matches!(
                row.state.as_deref(),
                Some("queued" | "starting" | "running")
            )
        {
            continue;
        }
        count += 1;
        if let Some(now) = lost_at {
            let mut lost = row.clone();
            lost.updated_at = now;
            lost.state = Some("unknown".to_owned());
            lost.payload["state"] = json!(ProcessState::Unknown);
            lost.payload["updated_at"] = json!(now);
            tx.replace(&row, &lost).await?;
        }
    }
    Ok(count)
}

async fn close_session(
    tx: &mut dyn ResourceWritePort,
    pointer: &StoredResource,
    now: DateTime<Utc>,
    state: &str,
    reason: &str,
) -> DomainResult<()> {
    if let Some(id) = pointer.payload["active_runtime_id"].as_str()
        && PublicId::parse(IdKind::DaemonRuntime, id).is_ok()
        && let Some(session) = tx.lock(KIND_DAEMON_RUNTIME, id).await?
        && session.parent_id.as_ref() == Some(&pointer.id)
        && session.state.as_deref() != Some("ended")
    {
        let mut next = session.clone();
        next.state = Some(state.into());
        next.payload["state"] = json!(state);
        next.payload["end_reason"] = json!(reason);
        next.payload["ended_at"] = json!(now);
        next.updated_at = now;
        tx.replace(&session, &next).await?;
    }
    Ok(())
}

impl PlatformService {
    pub async fn daemon_session(
        &self,
        ctx: &AuthContext,
        runtime: PublicId,
        token_id: &str,
    ) -> DomainResult<StoredResource> {
        ctx.require_machine_daemon()?;
        let session = self
            .deps
            .resources
            .get(KIND_DAEMON_RUNTIME, &runtime.encode())
            .await?
            .ok_or_else(unavailable)?;
        if session.parent_id.as_ref() != Some(&ctx.principal_id.encode())
            || session.payload["token_id"] != token_id
        {
            return Err(DomainError::forbidden(
                "runtime belongs to another machine credential",
            ));
        }
        Ok(session)
    }

    /// The registration and revocation paths lock the same machine and
    /// token. An authenticated request racing a revocation cannot reconnect.
    pub async fn revoke_daemon_token(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        machine_id: PublicId,
        token_id: &str,
    ) -> DomainResult<(Option<PublicId>, Value)> {
        let (mut tx, _) = self
            .auth_org
            .org_write(ctx, org, Action::MachineManage)
            .await?;
        let mid = machine_id.encode();
        let pointer = tx.lock(KIND_DAEMON_RUNTIME, &mid).await?;
        let (row, mut machine) = lock_machine(&mut *tx, machine_id).await?;
        if machine.org_id != org || machine.kind != MachineKind::Byo {
            return Err(DomainError::not_found("BYO machine not found"));
        }
        PublicId::parse(IdKind::MachineDaemonToken, token_id)?;
        let token = tx
            .lock(KIND_DAEMON_TOKEN, token_id)
            .await?
            .filter(|r| r.parent_id.as_ref() == Some(&mid) && r.org_id == row.org_id)
            .ok_or_else(|| DomainError::not_found("daemon token not found"))?;
        let now = self.deps.clock.now();
        if token.state.as_deref() == Some("revoked") {
            tx.commit().await?;
            return Ok((None, daemon_token_view(&token)));
        }
        let mut revoked = token.clone();
        revoked.state = Some("revoked".into());
        revoked.updated_at = now;
        revoked.payload["revoked_at"] = json!(now);
        revoked.payload["revoke_reason"] = json!("revoked");
        tx.replace(&token, &revoked).await?;
        // A missing pointer did not take a row lock. Re-read it after
        // acquiring the machine in case its first registration just won.
        let pointer = match pointer {
            Some(row) => Some(row),
            None => tx.lock(KIND_DAEMON_RUNTIME, &mid).await?,
        };
        let mut closed = None;
        if let Some(prior) = pointer
            && matches!(prior.state.as_deref(), Some("online" | "sleeping"))
            && (prior.payload["token_id"] == token_id || prior.payload["token_id"].is_null())
        {
            closed = prior.payload["active_runtime_id"]
                .as_str()
                .and_then(|id| PublicId::parse(IdKind::DaemonRuntime, id).ok());
            close_session(&mut *tx, &prior, now, "ended", "token_revoked").await?;
            let mut next = prior.clone();
            next.state = Some("ended".into());
            next.updated_at = now;
            next.payload["state"] = json!("ended");
            next.payload["end_reason"] = json!("token_revoked");
            next.payload["ended_at"] = json!(now);
            tx.replace(&prior, &next).await?;
            live_processes(&mut *tx, &machine, Some(now)).await?;
            machine.status = MachineStatus::Offline;
            save_machine(&mut *tx, &row, machine, now).await?;
        }
        let entry = self.audit.succeeded(
            Some(org),
            None,
            Some(ctx.principal_id),
            AuditCategory::MachineDaemon,
            "daemon.token_revoked",
            Some(token_id.to_owned()),
            json!({"machine_id":machine_id}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok((closed, daemon_token_view(&revoked)))
    }

    pub async fn bootstrap_daemon(&self, ctx: &AuthContext) -> DomainResult<(PublicId, PublicId)> {
        ctx.require_machine_daemon()?;
        let row = self
            .deps
            .resources
            .get(KIND_MACHINE, &ctx.principal_id.encode())
            .await?
            .filter(|r| matches!(r.state.as_deref(), Some("offline" | "online" | "sleeping")))
            .ok_or_else(|| DomainError::not_found("machine not found"))?;
        let org = PublicId::parse(
            IdKind::Organization,
            row.org_id
                .as_deref()
                .ok_or_else(|| DomainError::internal("machine is missing organization"))?,
        )?;
        Ok((org, installation_id(&self.deps).await?))
    }

    /// A timeout or provider observation is stale if a newer heartbeat or
    /// registration committed during the scan. The same lock excludes new work.
    pub(super) async fn mark_machine_offline(
        &self,
        row: &StoredResource,
        expected: Option<&StoredResource>,
        now: DateTime<Utc>,
    ) -> DomainResult<bool> {
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let pointer = tx.lock(KIND_DAEMON_RUNTIME, &row.id).await?;
        if expected.is_some() && pointer.as_ref() != expected {
            return Ok(false);
        }
        if let Some(pointer) = pointer
            && pointer.state.as_deref() == Some("online")
        {
            close_session(&mut *tx, &pointer, now, "offline", "machine_offline").await?;
            let mut next = pointer.clone();
            next.state = Some("offline".into());
            next.payload["state"] = json!("offline");
            next.updated_at = now;
            tx.replace(&pointer, &next).await?;
        }
        if tx.lock(KIND_MACHINE, &row.id).await?.as_ref() != Some(row) {
            return Ok(false);
        }
        let mut machine: Machine = serde_json::from_value(row.payload.clone())
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if machine.id.encode() != row.id
            || row.org_id.as_ref() != Some(&machine.org_id.encode())
            || machine.status != MachineStatus::Online
        {
            return Ok(false);
        }
        live_processes(&mut *tx, &machine, Some(now)).await?;
        machine.status = MachineStatus::Offline;
        save_machine(&mut *tx, row, machine, now).await?;
        tx.commit().await?;
        Ok(true)
    }

    pub async fn register_daemon_runtime(
        &self,
        ctx: &AuthContext,
        token_id: &str,
        registration: Value,
    ) -> DomainResult<PublicId> {
        self.register_daemon_session(ctx, token_id, registration)
            .await
            .map(|(id, _)| id)
    }

    /// Return the committed session snapshot for HTTP, even if a subsequent
    /// registration immediately supersedes it.
    pub async fn register_daemon_session(
        &self,
        ctx: &AuthContext,
        token_id: &str,
        registration: Value,
    ) -> DomainResult<(PublicId, StoredResource)> {
        ctx.require_machine_daemon()?;
        let fields = registration.as_object().ok_or_else(|| {
            DomainError::validation("runtime registration requires a JSON object")
        })?;
        // Legacy registrations could omit version, instance and processes.
        // Reject unsupported claims before replacing any active session.
        for (key, value) in fields {
            match key.as_str() {
                "daemon_instance_id" => {}
                "daemon_version" if value.as_str().is_some_and(|s| !s.trim().is_empty()) => {}
                "capacity" | "observed_platform" if value.is_object() => {}
                "processes" if value.is_array() => {
                    if value.as_array().is_some_and(|v| !v.is_empty()) {
                        return Err(DomainError::new(
                            ErrorCode::Unprocessable,
                            "reconciling prior processes is not supported",
                        ));
                    }
                }
                _ => return Err(DomainError::validation("invalid daemon registration field")),
            }
        }
        let supplied = registration
            .get("daemon_instance_id")
            .map(|v| serde_json::from_value::<Uuid>(v.clone()))
            .transpose()
            .map_err(|_| DomainError::validation("invalid daemon_instance_id"))?;
        let instance_id = supplied.unwrap_or_else(|| self.deps.ids.next_uuid());
        let machine_id = ctx.principal_id;
        let mid = machine_id.encode();
        let runtime_id = PublicId::new(IdKind::DaemonRuntime);
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let prior = tx.lock(KIND_DAEMON_RUNTIME, &mid).await?;
        let now = self.deps.clock.now();
        if let Some(pointer) = &prior {
            close_session(&mut *tx, pointer, now, "ended", "superseded").await?;
        }
        let (row, mut machine) = lock_machine(&mut *tx, machine_id).await?;
        let credential = tx
            .lock(KIND_DAEMON_TOKEN, token_id)
            .await?
            .filter(|t| {
                t.parent_id.as_ref() == Some(&mid)
                    && t.org_id == row.org_id
                    && t.state.as_deref() == Some("active")
                    && t.payload["revoked_at"].is_null()
                    && t.payload["machine_id"] == mid
            })
            .ok_or_else(|| DomainError::unauthorized("daemon credential no longer active"))?;
        let mut used = credential.clone();
        used.updated_at = now;
        used.payload["last_used_at"] = json!(now);
        tx.replace(&credential, &used).await?;
        if prior.is_some() {
            live_processes(&mut *tx, &machine, Some(now)).await?;
        }
        machine.last_observed_at = Some(now);
        machine.status = MachineStatus::Online;
        if let Some(platform) = registration.get("observed_platform") {
            machine.observed_platform = Some(platform.clone());
        }
        let mut pointer = StoredResource {
            id: mid.clone(),
            org_id: Some(machine.org_id.encode()),
            project_id: None,
            parent_id: Some(mid),
            kind: KIND_DAEMON_RUNTIME.to_owned(),
            name: Some(instance_id.to_string()),
            state: Some("online".to_owned()),
            payload: json!({
                "machine_id": machine_id, "active_runtime_id": runtime_id, "token_id":token_id,
                "daemon_instance_id": instance_id, "instance_pending": supplied.is_none(),
                "observed_platform": machine.observed_platform, "last_heartbeat_at": now,
                "state": "online",
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        let mut session = pointer.clone();
        session.id = runtime_id.encode();
        session.payload["runtime_id"] = json!(runtime_id);
        session.payload["daemon_version"] = registration["daemon_version"].clone();
        session.payload["capacity"] = registration
            .get("capacity")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if let Some(prior) = prior {
            pointer.created_at = prior.created_at;
            tx.replace(&prior, &pointer).await?;
        } else {
            tx.insert(&pointer).await?;
        }
        tx.insert(&session).await?;
        save_machine(&mut *tx, &row, machine, now).await?;
        tx.commit().await?;
        Ok((runtime_id, session))
    }

    /// The caller can use this snapshot as a read precondition when committing
    /// a report. A lookup failure never grants a session ownership.
    pub async fn require_active_daemon_runtime(
        &self,
        machine_id: PublicId,
        runtime_id: PublicId,
    ) -> DomainResult<StoredResource> {
        let pointer = self
            .deps
            .resources
            .get(KIND_DAEMON_RUNTIME, &machine_id.encode())
            .await?
            .ok_or_else(unavailable)?;
        if active_runtime(&pointer, machine_id)? != runtime_id {
            return Err(unavailable());
        }
        Ok(pointer)
    }

    /// Return the committed session. Ending a superseded session may only
    /// close its own record. Sleep closes the session and leaves the machine
    /// asleep, even when WebSocket teardown arrives afterwards.
    pub async fn update_daemon_runtime(
        &self,
        ctx: &AuthContext,
        runtime_id: PublicId,
        update: DaemonUpdate<'_>,
    ) -> DomainResult<StoredResource> {
        ctx.require_machine_daemon()?;
        let machine_id = ctx.principal_id;
        let mid = machine_id.encode();
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let prior = tx
            .lock(KIND_DAEMON_RUNTIME, &mid)
            .await?
            .ok_or_else(unavailable)?;
        let session = tx
            .lock(KIND_DAEMON_RUNTIME, &runtime_id.encode())
            .await?
            .filter(|s| s.parent_id.as_ref() == Some(&mid))
            .ok_or_else(|| DomainError::not_found("daemon runtime not found"))?;
        let mut next_session = session.clone();
        let mut next = prior.clone();
        let now = self.deps.clock.now();
        let active = prior.parent_id.as_ref() == Some(&mid)
            && prior.payload["active_runtime_id"] == runtime_id.encode();
        if let DaemonUpdate::End(reason) = update {
            if session.state.as_deref() == Some("ended") || !session.payload["ended_at"].is_null() {
                return Ok(session);
            }
            for record in [&mut next_session, &mut next] {
                record.state = Some("ended".into());
                record.updated_at = now;
                record.payload["state"] = json!("ended");
                record.payload["end_reason"] = json!(reason);
                record.payload["ended_at"] = json!(now);
            }
            tx.replace(&session, &next_session).await?;
            if active {
                let (row, mut machine) = lock_machine(&mut *tx, machine_id).await?;
                live_processes(&mut *tx, &machine, Some(now)).await?;
                machine.status = MachineStatus::Offline;
                save_machine(&mut *tx, &row, machine, now).await?;
                tx.replace(&prior, &next).await?;
            }
            tx.commit().await?;
            return Ok(next_session);
        }
        if active_runtime(&prior, machine_id)? != runtime_id
            || session.state.as_deref() != Some("online")
        {
            return Err(unavailable());
        }
        let (row, mut machine) = lock_machine(&mut *tx, machine_id).await?;
        match update {
            DaemonUpdate::Heartbeat {
                instance_id,
                observed_platform,
            } => {
                if prior.payload["instance_pending"] != true
                    && prior.payload["daemon_instance_id"] != instance_id.to_string()
                {
                    return Err(unavailable());
                }
                machine.status = MachineStatus::Online;
                machine.last_observed_at = Some(now);
                if observed_platform.is_some() {
                    machine.observed_platform = observed_platform;
                }
                for record in [&mut next_session, &mut next] {
                    record.name = Some(instance_id.to_string());
                    record.payload["instance_pending"] = json!(false);
                    record.payload["daemon_instance_id"] = json!(instance_id);
                    record.payload["last_heartbeat_at"] = json!(now);
                    record.payload["observed_platform"] = json!(machine.observed_platform);
                }
            }
            DaemonUpdate::Sleep => {
                let busy = live_processes(&mut *tx, &machine, None).await?;
                if busy != 0 {
                    return Err(DomainError::new(
                        ErrorCode::PendingWork,
                        format!("machine has {busy} queued or live processes"),
                    ));
                }
                if machine.kind != MachineKind::Pool
                    || machine.machine_pool_id.is_none()
                    || machine
                        .provider_resource_id
                        .as_deref()
                        .is_none_or(str::is_empty)
                    || machine.sandbox_url.as_deref().is_none_or(str::is_empty)
                    || !machine
                        .allocation
                        .is_some_and(|a| a.provider.supports_sleep_wake())
                {
                    return Err(DomainError::new(
                        ErrorCode::NotWakeCapable,
                        "machine requires a wake-capable pool allocation and sandbox URL",
                    ));
                }
                machine.status = MachineStatus::Sleeping;
                next.state = Some("sleeping".into());
                next.payload["state"] = json!("sleeping");
                next.payload["slept_at"] = json!(now);
                next_session.state = Some("ended".into());
                next_session.payload["state"] = json!("ended");
                next_session.payload["ended_at"] = json!(now);
                next_session.payload["end_reason"] = json!("sleep");
            }
            DaemonUpdate::End(_) => unreachable!(),
        }
        next_session.updated_at = now;
        next.updated_at = now;
        tx.replace(&prior, &next).await?;
        tx.replace(&session, &next_session).await?;
        save_machine(&mut *tx, &row, machine, now).await?;
        tx.commit().await?;
        Ok(next_session)
    }
}
