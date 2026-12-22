//! BYO machine creation, atomic enrollment and execution defaults.
//! HTTP and MCP enter through these same typed validation and write paths.
use super::machine_grants::grant_row;
use super::machine_pools::{fields, input, merge};
use super::*;
use crate::agent_runtime_service::Replay;
use cobordum_domain::identity::resource_name;
use cobordum_domain::machine::{MachineDefaults, Metadata, validate_machine_metadata};
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub struct MachineRegistration {
    pub machine: Machine,
    pub created: bool,
    pub token: Option<(String, Value)>,
    pub project_grants: Vec<Value>,
}

impl std::fmt::Debug for MachineRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MachineRegistration")
            .field("machine_id", &self.machine.id)
            .field("project_grants", &self.project_grants.len())
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenRequest {
    #[serde(default = "default_token_name")]
    name: String,
    #[serde(default)]
    metadata: Metadata,
}

fn default_token_name() -> String {
    "daemon".into()
}

fn missing() -> DomainError {
    DomainError::not_found("BYO machine not found in organization")
}

async fn validate_defaults(tx: &mut dyn ResourceWritePort, machine: &Machine) -> DomainResult<()> {
    machine.defaults.validate()?;
    let oid = machine.org_id.encode();
    let names = tx
        .list(
            KIND_MACHINE,
            ResourceFilter {
                org_id: Some(&oid),
                name: Some(&machine.name),
                ..Default::default()
            },
        )
        .await?;
    if names.iter().any(|r| r.id != machine.id.encode()) {
        return Err(DomainError::conflict("machine name is already in use"));
    }
    for id in machine.defaults.secret_env.values() {
        tx.lock(KIND_SECRET, &id.encode())
            .await?
            .filter(|r| {
                r.org_id.as_ref() == Some(&oid)
                    && r.payload["id"] == id.encode()
                    && r.payload["org_id"] == oid
                    && r.payload["owner_kind"] == "org"
                    && r.payload["kind"] == "generic"
                    && r.payload["payload_keys"]
                        .as_array()
                        .is_some_and(|keys| keys.iter().any(|k| k == "value"))
            })
            .ok_or_else(|| {
                DomainError::not_found("expected an organization-owned generic machine secret")
            })?;
    }
    if !machine.defaults.secret_env.is_empty() {
        for grant in tx
            .list(
                KIND_MACHINE_GRANT,
                ResourceFilter {
                    org_id: Some(&oid),
                    parent_id: Some(&machine.id.encode()),
                    ..Default::default()
                },
            )
            .await?
        {
            if grant.state.as_deref() != Some("active") || grant.payload["enabled"] == false {
                continue;
            }
            let pid = PublicId::parse(
                IdKind::Project,
                grant
                    .project_id
                    .as_deref()
                    .ok_or_else(|| DomainError::conflict("grant without a project"))?,
            )?;
            for id in machine.defaults.secret_env.values() {
                SecretSkillMemoryService::config_secret(tx, machine.org_id, pid, &id.encode())
                    .await?;
            }
        }
    }
    Ok(())
}

pub fn daemon_token_view(row: &StoredResource) -> Value {
    let value = &row.payload;
    json!({
        "id":row.id,"machine_id":row.parent_id,"org_id":row.org_id,
        "name":value["name"].as_str().or_else(||value["label"].as_str()).unwrap_or("daemon"),
        "metadata":value.get("metadata").cloned().unwrap_or(json!({})),
        "created_at":row.created_at,"last_used_at":value["last_used_at"],
        "revoked_at":value["revoked_at"],"revoke_reason":value["revoke_reason"].as_str().unwrap_or_default()
    })
}

pub fn machine_summary(m: &Machine) -> Value {
    let lifecycle = match m.status {
        MachineStatus::Provisioning => "provisioning",
        MachineStatus::Deleting if m.lifecycle.delete_failed => "delete_failed",
        MachineStatus::Deleting => "deleting",
        MachineStatus::Deleted => "deleted",
        _ => "active",
    };
    let connection = match m.status {
        MachineStatus::Online => "online",
        MachineStatus::Sleeping => "asleep",
        _ => "offline",
    };
    let provider = if m.kind == MachineKind::Byo {
        json!("byo")
    } else {
        m.allocation
            .map(|a| json!(a.provider))
            .unwrap_or(json!("unknown"))
    };
    json!({
        "id":m.id,"org_id":m.org_id,"source_kind":m.kind,"display_name":m.name,
        "description":m.defaults.description,"provider":provider,"lifecycle_state":lifecycle,
        "connection_state":connection,"last_observed_at":m.last_observed_at,
        "deleted_at":null,"created_at":m.created_at,"updated_at":m.updated_at
    })
}

pub fn machine_detail(m: &Machine) -> Value {
    let mut value = machine_summary(m);
    value["machine_pool_id"] = json!(m.machine_pool_id);
    value["cwd"] = json!(m.defaults.cwd);
    value["env"] = json!(m.defaults.env);
    value["secret_env"] = json!(m.defaults.secret_env);
    value["metadata"] = json!(m.defaults.metadata);
    if let Some(platform) = &m.observed_platform {
        let display = platform
            .as_str()
            .map_or_else(|| platform.to_string(), str::to_owned);
        value["metadata"]["observed_platform"] =
            json!(display.chars().take(512).collect::<String>());
    }
    value["lifecycle_reason_code"] = json!(m.lifecycle.reason);
    value["lifecycle_reason_message"] = json!(if m.lifecycle.delete_failed {
        "Provider cleanup is pending confirmation. Maintenance will retry."
    } else {
        ""
    });
    value["next_reconcile_after"] = Value::Null;
    value["provision_attempts"] = json!(m.lifecycle.provision_attempts);
    value["delete_attempts"] = json!(m.lifecycle.delete_attempts);
    value
}

impl PlatformService {
    pub async fn register_machine(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        body: &Value,
        connect: bool,
    ) -> DomainResult<MachineRegistration> {
        self.register_machine_with_key(ctx, org, body, connect, None)
            .await
    }

    pub async fn register_machine_with_key(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        body: &Value,
        connect: bool,
        key: Option<&str>,
    ) -> DomainResult<MachineRegistration> {
        ctx.require_org(org, Action::MachineManage)?;
        if connect && key.is_some() {
            return Err(DomainError::validation("token issuance cannot be replayed"));
        }
        let mut settings = fields(body)?;
        let name: String = input(
            settings
                .remove("display_name")
                .or_else(|| settings.remove("name"))
                .ok_or_else(|| DomainError::validation("display_name is required"))?,
        )?;
        let name = resource_name(&name)?;
        let mut projects: Vec<PublicId> = Vec::new();
        let mut label = String::from("daemon");
        if connect {
            if let Some(ids) = settings.remove("project_ids") {
                projects = input(ids)?;
            }
            if let Some(raw) = settings.remove("token_name") {
                label = resource_name(&input::<String>(raw)?)?;
            }
        }
        let unique = projects.iter().copied().collect::<BTreeSet<_>>();
        if projects.len() > 100
            || projects.len() != unique.len()
            || projects.iter().any(|p| p.kind() != IdKind::Project)
        {
            return Err(DomainError::validation(
                "provide at most 100 unique project IDs",
            ));
        }
        let defaults = merge(&MachineDefaults::default(), settings)?;
        let (mut tx, _) = self
            .auth_org
            .org_write(ctx, org, Action::MachineManage)
            .await?;
        for project in unique {
            ctx.require_project(org, project, Action::ProjectAccessManage)?;
            tx.lock(KIND_PROJECT, &project.encode())
                .await?
                .filter(|r| {
                    r.org_id.as_ref() == Some(&org.encode()) && r.state.as_deref() == Some("active")
                })
                .ok_or_else(|| DomainError::not_found("project not found in organization"))?;
        }
        let now = self.deps.clock.now();
        let id = PublicId::new(IdKind::Machine);
        let machine = Machine {
            id,
            org_id: org,
            name,
            kind: MachineKind::Byo,
            defaults,
            lifecycle: Default::default(),
            allocation: None,
            last_observed_at: None,
            owner_agent_id: None,
            machine_pool_id: None,
            status: MachineStatus::Offline,
            provider_resource_id: None,
            sandbox_url: None,
            observed_platform: None,
            created_at: now,
            updated_at: now,
        };
        // An enrollment returns a single-use token and is never replayed.
        // Creation without enrollment can return an identical existing
        // machine. Bind keys under the organization lock for their lifetime.
        let replay = Replay::for_organization(ctx, org, KIND_MACHINE, key)?;
        if !connect {
            let oid = org.encode();
            let filter = ResourceFilter {
                org_id: Some(&oid),
                ..Default::default()
            };
            let prior_key = replay.locked::<String>(&mut *tx).await?;
            let peer = tx
                .list(
                    KIND_MACHINE,
                    ResourceFilter {
                        name: Some(&machine.name),
                        ..filter
                    },
                )
                .await?
                .pop();
            let conflict = || {
                DomainError::new(
                    cobordum_domain::error::ErrorCode::IdempotencyKeyConflict,
                    "machine creation key or name conflicts with an existing machine",
                )
            };
            if let Some(id) = &prior_key
                && peer.as_ref().map(|p| &p.id) != Some(id)
            {
                return Err(conflict());
            }
            if let Some(peer) = peer {
                let current: Machine = input(peer.payload)?;
                if current.kind != MachineKind::Byo
                    || current.org_id != org
                    || current.id.encode() != peer.id
                    || current.name != machine.name
                    || current.defaults != machine.defaults
                    || !matches!(
                        current.status,
                        MachineStatus::Online | MachineStatus::Offline | MachineStatus::Sleeping
                    )
                {
                    return Err(conflict());
                }
                if prior_key.is_none() {
                    replay.stage(&mut *tx, &current.id, now).await?;
                }
                tx.commit().await?;
                return Ok(MachineRegistration {
                    machine: current,
                    created: false,
                    token: None,
                    project_grants: vec![],
                });
            }
        }
        validate_defaults(&mut *tx, &machine).await?;
        let row = StoredResource {
            id: id.encode(),
            org_id: Some(org.encode()),
            project_id: None,
            parent_id: Some(org.encode()),
            kind: KIND_MACHINE.to_owned(),
            name: Some(machine.name.clone()),
            state: Some("offline".to_owned()),
            payload: json!(&machine),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        tx.insert(&row).await?;
        replay.stage(&mut *tx, &machine.id, now).await?;
        let mut grants = Vec::new();
        for project in projects {
            for id in machine.defaults.secret_env.values() {
                SecretSkillMemoryService::config_secret(&mut *tx, org, project, &id.encode())
                    .await?;
            }
            let grant = grant_row(
                &row,
                org,
                project,
                json!({"description":"","metadata":{}}),
                now,
            );
            tx.insert(&grant).await?;
            grants.push(grant.payload);
        }
        let token = if connect {
            let (tid, raw, record) = new_daemon_token(&self.deps, &machine, &label)?;
            tx.insert(&record).await?;
            Some((tid, raw, record.payload))
        } else {
            None
        };
        let minted = token
            .iter()
            .map(|(tid, _, _)| self.token_minted(ctx, org, id, *tid))
            .collect();
        self.audit.commit_with_audit(tx, minted).await?;
        Ok(MachineRegistration {
            machine,
            created: true,
            token: token.map(|(_, raw, record)| (raw, record)),
            project_grants: grants,
        })
    }

    pub async fn create_machine_and_daemon_token(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        name: &str,
    ) -> DomainResult<(Machine, PublicId, String)> {
        let created = self
            .register_machine(ctx, org, &json!({"display_name":name}), true)
            .await?;
        let (raw, record) = created
            .token
            .ok_or_else(|| DomainError::internal("daemon token was not issued"))?;
        Ok((created.machine, input(record["id"].clone())?, raw))
    }

    pub async fn update_machine(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: PublicId,
        body: &Value,
    ) -> DomainResult<Machine> {
        let (mut tx, _) = self
            .auth_org
            .org_write(ctx, org, Action::MachineManage)
            .await?;
        let prior = tx
            .lock(KIND_MACHINE, &id.encode())
            .await?
            .filter(|r| {
                r.org_id.as_ref() == Some(&org.encode())
                    && matches!(r.state.as_deref(), Some("offline" | "online" | "sleeping"))
            })
            .ok_or_else(|| DomainError::not_found("machine not found in organization"))?;
        let mut machine: Machine = input(prior.payload.clone())?;
        if machine.id != id || machine.org_id != org {
            return Err(DomainError::conflict("machine identity mismatch"));
        }
        let mut patch = fields(body)?;
        if patch.is_empty() {
            return Err(DomainError::validation(
                "provide at least one machine setting",
            ));
        }
        if let Some(name) = patch.remove("name") {
            if machine.kind != MachineKind::Byo {
                return Err(DomainError::validation("only BYO machines can be renamed"));
            }
            machine.name = resource_name(&input::<String>(name)?)?;
        }
        if let Some(platform) = patch.remove("observed_platform") {
            machine.observed_platform = Some(platform);
        }
        machine.defaults = merge(&machine.defaults, patch)?;
        validate_defaults(&mut *tx, &machine).await?;
        machine.updated_at = self.deps.clock.now();
        let next = StoredResource {
            name: Some(machine.name.clone()),
            payload: json!(&machine),
            updated_at: machine.updated_at,
            ..prior.clone()
        };
        tx.replace(&prior, &next).await?;
        tx.commit().await?;
        Ok(machine)
    }

    pub async fn mint_daemon_token(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        machine: PublicId,
        label: &str,
    ) -> DomainResult<(PublicId, String)> {
        let (raw, record) = self
            .issue_daemon_token(ctx, org, machine, &json!({"name":label}))
            .await?;
        Ok((input(record["id"].clone())?, raw))
    }

    pub async fn issue_daemon_token(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: PublicId,
        body: &Value,
    ) -> DomainResult<(String, Value)> {
        let request: TokenRequest = input(body.clone())?;
        let label = resource_name(&request.name)?;
        validate_machine_metadata(&request.metadata, false)?;
        let (mut tx, _) = self
            .auth_org
            .org_write(ctx, org, Action::MachineManage)
            .await?;
        let row = tx
            .lock(KIND_MACHINE, &id.encode())
            .await?
            .filter(|m| {
                m.org_id.as_ref() == Some(&org.encode())
                    && matches!(m.state.as_deref(), Some("offline" | "online" | "sleeping"))
            })
            .ok_or_else(missing)?;
        let machine: Machine = input(row.payload)?;
        if machine.kind != MachineKind::Byo || machine.org_id != org || machine.id != id {
            return Err(missing());
        }
        let (tid, raw, mut record) = new_daemon_token(&self.deps, &machine, &label)?;
        record.payload["metadata"] = json!(request.metadata);
        tx.insert(&record).await?;
        let minted = self.token_minted(ctx, org, id, tid);
        self.audit.commit_with_audit(tx, vec![minted]).await?;
        Ok((raw, record.payload))
    }
}

impl PlatformService {
    pub async fn machine_by_id(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: PublicId,
    ) -> DomainResult<Machine> {
        ctx.require_org(org, Action::MachineRead)?;
        let row = self
            .deps
            .resources
            .get(KIND_MACHINE, &id.encode())
            .await?
            .filter(|r| {
                r.org_id.as_ref() == Some(&org.encode())
                    && matches!(
                        r.state.as_deref(),
                        Some("offline" | "online" | "sleeping" | "provisioning" | "deleting")
                    )
            })
            .ok_or_else(|| DomainError::not_found("machine not found"))?;
        let machine: Machine = input(row.payload)?;
        if machine.org_id != org || machine.id != id {
            return Err(DomainError::not_found("active machine not found"));
        }
        Ok(machine)
    }

    /// Summaries omit execution defaults. A member can see only a machine
    /// granted to a project the member can read. A project list always
    /// requires a current grant, including for organization administrators.
    pub async fn visible_machines(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: Option<PublicId>,
        pool: Option<PublicId>,
    ) -> DomainResult<Vec<Value>> {
        ctx.require_org(org, Action::OrgRead)?;
        if let Some(pid) = project {
            ctx.require_project(org, pid, Action::ProjectRead)?;
        }
        let oid = org.encode();
        let pid = project.map(PublicId::encode);
        let manage = ctx.can_org(org, Action::MachineManage);
        let mut grants: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for row in self
            .deps
            .resources
            .list(KIND_MACHINE_GRANT, Some(&oid), pid.as_deref(), None, false)
            .await?
        {
            let Some(mid) = row.parent_id else { continue };
            let Some(project) = row
                .project_id
                .as_deref()
                .and_then(|p| PublicId::parse(IdKind::Project, p).ok())
            else {
                continue;
            };
            if row.state.as_deref() != Some("active")
                || row.payload["enabled"] == false
                || !ctx.can_project(org, project, Action::ProjectRead)
                || row.payload["machine_id"] != mid
                || row.payload["project_id"] != project.encode()
            {
                continue;
            }
            let source = if row.payload["source_kind"] == "pool" {
                "pool"
            } else {
                "explicit"
            };
            grants.entry(mid).or_default().push(json!({
                "kind":"project_machine_grant","project_id":project,"grant_id":row.id,
                "grant_source_kind":source
            }));
        }
        let mut result = Vec::new();
        for row in self
            .deps
            .resources
            .list(KIND_MACHINE, Some(&oid), None, None, false)
            .await?
        {
            let mut sources = grants.remove(&row.id).unwrap_or_default();
            if manage && project.is_none() {
                sources.push(json!({"kind":"org_role"}));
            }
            if sources.is_empty() {
                continue;
            }
            let machine: Machine = input(row.payload)?;
            if machine.id.encode() != row.id
                || machine.org_id != org
                || pool.is_some_and(|p| machine.machine_pool_id != Some(p))
            {
                continue;
            }
            let mut visible = machine_summary(&machine);
            visible["access"] = json!({"can_manage":manage,"sources":sources});
            result.push(visible);
        }
        Ok(result)
    }
}
