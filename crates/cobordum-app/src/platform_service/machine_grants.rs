//! Serialize project grants on the organization and project. A grant is the
//! only authority for its allocations. Removing it also retires the dependent
//! credentials and prevents a later grant from reopening the old allocations.
use super::machine_pools::{canonicalize, decode_pool, fields, merge};
use super::*;
use crate::agent_runtime_service::Replay;
use cobordum_domain::error::ErrorCode;
use cobordum_domain::machine::{Metadata, PoolGrantSettings, validate_machine_metadata};
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};
use serde_json::{Value, json};

fn missing() -> DomainError {
    DomainError::not_found("machine or pool grant not found")
}

#[derive(Default, Serialize, Deserialize)]
struct DirectSettings {
    description: String,
    metadata: Metadata,
}

async fn grant_settings(
    tx: &mut dyn ResourceWritePort,
    target: &StoredResource,
    project: PublicId,
    existing: Option<&Value>,
    patch: &Value,
) -> DomainResult<Value> {
    let mut changes = fields(patch)?;
    canonicalize(&mut changes)?;
    if existing.is_none() && changes.values().any(Value::is_null) {
        return Err(DomainError::validation(
            "omit unset fields when creating a machine grant",
        ));
    }
    if existing.is_some() && changes.is_empty() {
        return Err(DomainError::validation(
            "provide at least one grant setting",
        ));
    }
    if target.kind == KIND_MACHINE {
        let machine: Machine =
            serde_json::from_value(target.payload.clone()).map_err(|_| missing())?;
        for id in machine.defaults.secret_env.values() {
            SecretSkillMemoryService::config_secret(tx, machine.org_id, project, &id.encode())
                .await?;
        }
        let direct = merge(&DirectSettings::default(), changes)?;
        validate_machine_metadata(&direct.metadata, false)?;
        return Ok(json!(direct));
    }
    let enabled = match changes.remove("enabled") {
        Some(Value::Bool(v)) => v,
        Some(_) => return Err(DomainError::validation("enabled must be a boolean")),
        None => existing.is_none_or(|v| v["enabled"] != false),
    };
    let mut current: PoolGrantSettings = existing
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| DomainError::conflict("invalid saved pool grant"))?
        .unwrap_or_default();
    if let Some(value) = existing.filter(|value| value.get("description").is_none())
        && let Some(notes) = value["notes"].as_str()
    {
        current.description = notes.to_owned();
    }
    let settings = merge(&current, changes)?;
    let pool = decode_pool(target)?;
    pool.settings
        .limits
        .validate_grant(&settings.limits, pool.provider)?;
    validate_machine_metadata(&settings.metadata, false)?;
    provision_config(
        pool.provider,
        &pool.provider_config,
        &[
            &pool.settings.default_machine_provider_options,
            &settings.default_machine_provider_options_overlay,
        ],
    )?;
    pool.settings.machine_defaults(&settings)?;
    let mut value = json!(settings);
    value["enabled"] = json!(enabled);
    Ok(value)
}

pub(super) fn grant_row(
    target: &StoredResource,
    org: PublicId,
    project: PublicId,
    settings: Value,
    now: DateTime<Utc>,
) -> StoredResource {
    let pool = target.kind == KIND_MACHINE_POOL;
    let (kind, id_kind, key) = if pool {
        (
            KIND_POOL_GRANT,
            IdKind::ProjectMachinePoolGrant,
            "machine_pool_id",
        )
    } else {
        (
            KIND_MACHINE_GRANT,
            IdKind::ProjectMachineGrant,
            "machine_id",
        )
    };
    let id = PublicId::new(id_kind).encode();
    let mut payload = settings;
    payload["id"] = json!(id);
    payload["org_id"] = json!(org);
    payload["project_id"] = json!(project);
    payload[key] = json!(target.id);
    payload["created_at"] = json!(now);
    payload["updated_at"] = json!(now);
    if !pool {
        payload["source_kind"] = json!("explicit");
    }
    StoredResource {
        id,
        org_id: Some(org.encode()),
        project_id: Some(project.encode()),
        parent_id: Some(target.id.clone()),
        kind: kind.into(),
        name: None,
        state: Some(
            if payload["enabled"] == false {
                "disabled"
            } else {
                "active"
            }
            .into(),
        ),
        payload,
        created_at: now,
        updated_at: now,
        deleted_at: None,
    }
}

/// Public grants never include internal replay keys or legacy storage aliases.
pub fn machine_grant_view(row: &StoredResource) -> DomainResult<Value> {
    let Some(target) = row.parent_id.as_deref() else {
        return Err(missing());
    };
    let mut view = if row.kind == KIND_POOL_GRANT {
        let settings: PoolGrantSettings =
            serde_json::from_value(row.payload.clone()).map_err(|_| missing())?;
        let mut settings = json!(settings);
        settings["machine_pool_id"] = json!(target);
        settings["enabled"] =
            json!(row.state.as_deref() == Some("active") && row.payload["enabled"] != false);
        settings
    } else if row.kind == KIND_MACHINE_GRANT && row.payload["source_kind"] != "pool" {
        json!({"machine_id":target,"source_kind":"explicit","description":row.payload["description"].as_str().unwrap_or_default(),
            "metadata":row.payload.get("metadata").cloned().unwrap_or(json!({}))})
    } else {
        return Err(missing());
    };
    if row.payload.get("description").is_none()
        && let Some(notes) = row.payload["notes"].as_str()
    {
        view["description"] = json!(notes);
    }
    view["id"] = json!(row.id);
    view["org_id"] = json!(row.org_id);
    view["project_id"] = json!(row.project_id);
    view["created_at"] = json!(row.created_at);
    view["updated_at"] = json!(row.updated_at);
    Ok(view)
}

impl PlatformService {
    pub async fn grant_machine_access(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        target: PublicId,
        settings: Value,
    ) -> DomainResult<(StoredResource, bool)> {
        self.grant_machine_with_key(ctx, org, project, target, settings, None)
            .await
    }

    pub async fn grant_machine_with_key(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        target: PublicId,
        settings: Value,
        key: Option<&str>,
    ) -> DomainResult<(StoredResource, bool)> {
        let (kind, target_kind, field) = match target.kind() {
            IdKind::Machine => (KIND_MACHINE_GRANT, KIND_MACHINE, "machine_id"),
            IdKind::MachinePool => (KIND_POOL_GRANT, KIND_MACHINE_POOL, "machine_pool_id"),
            _ => return Err(DomainError::validation("expected a machine or pool")),
        };
        ctx.require_org(org, Action::OrgManage)?;
        let (mut tx, _) = self
            .auth_org
            .project_write(ctx, org, project, Action::ProjectAccessManage)
            .await?;
        let target_id = target.encode();
        let oid = org.encode();
        let pid = project.encode();
        let row = tx
            .lock(target_kind, &target_id)
            .await?
            .filter(|r| {
                r.org_id.as_ref() == Some(&oid)
                    && r.payload["id"] == target_id
                    && r.payload["org_id"] == oid
                    && !matches!(r.state.as_deref(), Some("deleted" | "deleting"))
                    && (target_kind == KIND_MACHINE_POOL || r.payload["kind"] == "byo")
            })
            .ok_or_else(missing)?;
        let mut patch = fields(&settings)?;
        if let Some(raw) = patch.remove(field)
            && raw != target_id
        {
            return Err(DomainError::validation("grant target mismatch"));
        }
        let values = grant_settings(&mut *tx, &row, project, None, &Value::Object(patch)).await?;
        let replay = Replay::new(ctx, org, project, kind, key)?;
        let recorded = replay.locked::<String>(&mut *tx).await?;
        let peers = tx
            .list(
                kind,
                ResourceFilter {
                    org_id: Some(&oid),
                    project_id: Some(&pid),
                    ..Default::default()
                },
            )
            .await?;
        let conflict = || {
            DomainError::new(
                ErrorCode::IdempotencyKeyConflict,
                "grant already exists with different settings or target",
            )
        };
        let peer = peers
            .into_iter()
            .find(|r| r.parent_id.as_ref() == Some(&target_id));
        if let Some(prior) = recorded.as_ref()
            && peer.as_ref().map(|r| &r.id) != Some(prior)
        {
            return Err(conflict());
        }
        let now = self.deps.clock.now();
        if let Some(existing) = peer {
            let current = machine_grant_view(&existing)?;
            if fields(&values)?
                .iter()
                .any(|(key, value)| current[key] != *value)
            {
                return Err(conflict());
            }
            if recorded.is_none() {
                replay.stage(&mut *tx, &existing.id, now).await?;
            }
            tx.commit().await?;
            return Ok((existing, false));
        }
        let grant = grant_row(&row, org, project, values, now);
        tx.insert(&grant).await?;
        replay.stage(&mut *tx, &grant.id, now).await?;
        let entry = self.audit.succeeded(
            Some(org),
            Some(project),
            Some(ctx.principal_id),
            AuditCategory::Rbac,
            "grant.created",
            Some(grant.id.clone()),
            json!({"grant_kind":kind,"resource_id":target}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok((grant, true))
    }

    async fn machine_grant_write(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        kind: &str,
        id: &str,
    ) -> DomainResult<(Box<dyn ResourceWritePort>, StoredResource)> {
        let expected = match kind {
            KIND_MACHINE_GRANT => IdKind::ProjectMachineGrant,
            KIND_POOL_GRANT => IdKind::ProjectMachinePoolGrant,
            _ => return Err(missing()),
        };
        PublicId::parse(expected, id)?;
        ctx.require_org(org, Action::OrgManage)?;
        let (mut tx, _) = self
            .auth_org
            .project_write(ctx, org, project, Action::ProjectAccessManage)
            .await?;
        let row = tx
            .lock(kind, id)
            .await?
            .filter(|r| {
                r.org_id.as_ref() == Some(&org.encode())
                    && r.project_id.as_ref() == Some(&project.encode())
                    && r.payload["source_kind"] != "pool"
            })
            .ok_or_else(missing)?;
        Ok((tx, row))
    }

    pub async fn edit_pool_grant(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: &str,
        settings: &Value,
    ) -> DomainResult<Value> {
        let (mut tx, prior) = self
            .machine_grant_write(ctx, org, project, KIND_POOL_GRANT, id)
            .await?;
        let parent = prior.parent_id.as_deref().ok_or_else(missing)?;
        let pool = tx
            .lock(KIND_MACHINE_POOL, parent)
            .await?
            .filter(|p| p.org_id == prior.org_id)
            .ok_or_else(missing)?;
        let values =
            grant_settings(&mut *tx, &pool, project, Some(&prior.payload), settings).await?;
        let mut next = prior.clone();
        next.state = Some(
            if values["enabled"] == false {
                "disabled"
            } else {
                "active"
            }
            .into(),
        );
        next.payload = machine_grant_view(&prior)?;
        next.payload
            .as_object_mut()
            .ok_or_else(missing)?
            .extend(fields(&values)?);
        next.updated_at = self.deps.clock.now();
        next.payload["updated_at"] = json!(next.updated_at);
        let stops = if next.state != prior.state && values["enabled"] == false {
            machine_maintenance::withdraw_grant(&mut *tx, &prior, next.updated_at).await?
        } else {
            vec![]
        };
        tx.replace(&prior, &next).await?;
        let entry = self.audit.succeeded(
            Some(org),
            Some(project),
            Some(ctx.principal_id),
            AuditCategory::Rbac,
            "grant.updated",
            Some(next.id.clone()),
            json!({"grant_kind":KIND_POOL_GRANT,"resource_id":parent,"state":next.state}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        self.runtime.stop_revoked_processes(stops).await;
        Ok(next.payload)
    }

    pub async fn revoke_machine_grant(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        kind: &str,
        id: &str,
    ) -> DomainResult<()> {
        let (mut tx, row) = self
            .machine_grant_write(ctx, org, project, kind, id)
            .await?;
        let now = self.deps.clock.now();
        let stops = machine_maintenance::withdraw_grant(&mut *tx, &row, now).await?;
        tx.remove(&row, now).await?;
        let entry = self.audit.succeeded(
            Some(org),
            Some(project),
            Some(ctx.principal_id),
            AuditCategory::Rbac,
            "grant.revoked",
            Some(row.id.clone()),
            json!({"grant_kind":kind,"resource_id":row.parent_id}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        self.runtime.stop_revoked_processes(stops).await;
        Ok(())
    }
}
