//! Immutable config creation and replay keys shared by profile, instance and
//! batch mutations. Validation can involve other ports, so prepare first and
//! recheck the mutable references inside the transaction that admits the change.
use super::*;
use crate::auth_org_service::{AuthOrgService, KIND_ORG, KIND_PROJECT};
use crate::platform_service::{ConfiguredModel, KIND_MODEL_GRANT, validate_model_grant};
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

const KIND_REPLAY: &str = "agent_mutation";

pub(super) fn decode<T: DeserializeOwned>(row: &StoredResource) -> DomainResult<T> {
    T::deserialize(&row.payload).map_err(|e| DomainError::internal(e.to_string()))
}

pub(super) fn encode<T: Serialize>(v: &T) -> DomainResult<serde_json::Value> {
    serde_json::to_value(v).map_err(|e| DomainError::internal(e.to_string()))
}

pub(super) fn in_project(row: &StoredResource, org: PublicId, project: PublicId) -> bool {
    row.org_id.as_deref() == Some(&org.encode())
        && row.project_id.as_deref() == Some(&project.encode())
        && row.payload["org_id"] == org.encode()
        && row.payload["project_id"] == project.encode()
        && row.payload["id"] == row.id
}

/// Replay keys are per caller, scope, operation and target. Persist only
/// their digest and the IDs needed to recover an already committed result.
pub(crate) struct Replay {
    id: Option<String>,
    org: PublicId,
    project: Option<PublicId>,
}

impl Replay {
    pub(crate) fn new(
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        operation: &str,
        key: Option<&str>,
    ) -> DomainResult<Self> {
        Self::scoped(ctx, org, Some(project), operation, key)
    }

    pub(crate) fn for_organization(
        ctx: &AuthContext,
        org: PublicId,
        operation: &str,
        key: Option<&str>,
    ) -> DomainResult<Self> {
        Self::scoped(ctx, org, None, operation, key)
    }

    fn scoped(
        ctx: &AuthContext,
        org: PublicId,
        project: Option<PublicId>,
        operation: &str,
        key: Option<&str>,
    ) -> DomainResult<Self> {
        if key.is_some_and(|s| !(1..=255).contains(&s.len())) {
            return Err(DomainError::validation("invalid Idempotency-Key"));
        }
        let id = key.map(|value| {
            // Preserve the exact existing project representation. The
            // organization marker cannot be a public project identifier.
            let scope = project.map_or_else(|| "org".to_owned(), PublicId::encode);
            let input = format!("{org}/{scope}/{}/{operation}/{value}", ctx.principal_id);
            hex::encode(Sha256::digest(input.as_bytes()))
        });
        Ok(Self { id, org, project })
    }

    pub(crate) async fn prior<T: DeserializeOwned>(
        &self,
        runtime: &AgentRuntimeService,
    ) -> DomainResult<Option<T>> {
        let Some(id) = &self.id else { return Ok(None) };
        let row = runtime.deps.resources.get(KIND_REPLAY, id).await?;
        row.as_ref().map(decode).transpose()
    }

    pub(crate) async fn locked<T: DeserializeOwned>(
        &self,
        tx: &mut dyn ResourceWritePort,
    ) -> DomainResult<Option<T>> {
        let Some(id) = &self.id else { return Ok(None) };
        let row = tx.lock(KIND_REPLAY, id).await?;
        row.as_ref().map(decode).transpose()
    }

    pub(crate) async fn stage<T: Serialize>(
        &self,
        tx: &mut dyn ResourceWritePort,
        result: &T,
        now: DateTime<Utc>,
    ) -> DomainResult<()> {
        let Some(id) = &self.id else { return Ok(()) };
        tx.insert(&StoredResource {
            id: id.clone(),
            kind: KIND_REPLAY.to_owned(),
            org_id: Some(self.org.encode()),
            project_id: self.project.map(PublicId::encode),
            parent_id: Some(self.project.unwrap_or(self.org).encode()),
            name: None,
            state: Some("committed".to_owned()),
            payload: encode(result)?,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await
    }
}

#[derive(Debug, Clone)]
pub struct ConfigSource {
    pub source: String,
    pub source_format: ConfigSourceFormat,
}

impl ConfigSource {
    pub fn from_definition(
        value: &impl Serialize,
        source_format: ConfigSourceFormat,
    ) -> DomainResult<Self> {
        let source = match source_format {
            ConfigSourceFormat::Yaml => {
                serde_yaml::to_string(value).map_err(|e| DomainError::validation(e.to_string()))?
            }
            ConfigSourceFormat::Json => serde_json::to_string_pretty(value)
                .map_err(|e| DomainError::validation(e.to_string()))?,
        };
        Ok(Self {
            source,
            source_format,
        })
    }
}

impl AgentRuntimeService {
    pub(crate) async fn project_write(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        permission: Action,
    ) -> DomainResult<Box<dyn ResourceWritePort>> {
        let auth = AuthOrgService::new(Arc::clone(&self.deps), self.audit.clone());
        Ok(auth.project_write(ctx, org, project, permission).await?.0)
    }

    pub async fn create_agent_config(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        source: &str,
        format: ConfigSourceFormat,
    ) -> DomainResult<AgentConfigRecord> {
        self.save_config(ctx, org, project, source, format)
            .await
            .map(|p| p.0)
    }

    pub async fn save_config(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        source: &str,
        format: ConfigSourceFormat,
    ) -> DomainResult<(AgentConfigRecord, bool)> {
        ctx.require_project(org, project, Action::ProjectManage)?;
        let mut cfg = self
            .prepare_config(org, project, source, format, None)
            .await?;
        let mut tx = self
            .project_write(ctx, org, project, Action::ProjectManage)
            .await?;
        let created = Self::stage_config(&mut *tx, &mut cfg).await?;
        tx.commit().await?;
        Ok((cfg, created))
    }

    pub async fn create_agent_config_internal(
        &self,
        org: PublicId,
        project: PublicId,
        source: &str,
        format: ConfigSourceFormat,
    ) -> DomainResult<AgentConfigRecord> {
        self.bind_agent_config(org, project, source, format, None)
            .await
    }

    /// Keep a stable catalog binding for an instruction-only revision even if
    /// the provider has renamed the original model or reused its old name.
    pub(crate) async fn bind_agent_config(
        &self,
        org: PublicId,
        project: PublicId,
        source: &str,
        format: ConfigSourceFormat,
        binding: Option<PublicId>,
    ) -> DomainResult<AgentConfigRecord> {
        let mut cfg = self
            .prepare_config(org, project, source, format, binding)
            .await?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        tx.lock(KIND_ORG, &org.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("organization not found"))?;
        tx.lock(KIND_PROJECT, &project.encode())
            .await?
            .filter(|r| {
                r.org_id.as_deref() == Some(&org.encode()) && r.state.as_deref() == Some("active")
            })
            .ok_or_else(|| DomainError::not_found("project not found"))?;
        Self::stage_config(&mut *tx, &mut cfg).await?;
        tx.commit().await?;
        Ok(cfg)
    }

    pub(super) async fn prepare_config(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        source: &str,
        source_format: ConfigSourceFormat,
        binding: Option<PublicId>,
    ) -> DomainResult<AgentConfigRecord> {
        let compiled = compile_agent_config(source, source_format)?;
        self.prepare_compiled_config(org_id, project_id, source, source_format, binding, compiled)
            .await
    }

    pub(super) async fn prepare_compiled_config(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        source: &str,
        source_format: ConfigSourceFormat,
        binding: Option<PublicId>,
        compiled: CompiledAgentConfig,
    ) -> DomainResult<AgentConfigRecord> {
        self.validate_mcp_servers(&compiled)?;
        let configured_model_id = self
            .select_for_agent(org_id, project_id, &compiled, binding)
            .await?
            .configured_model_id;
        Ok(AgentConfigRecord {
            id: PublicId::new(IdKind::AgentConfig),
            org_id,
            project_id,
            source: source.to_owned(),
            source_format,
            configured_model_id,
            effective_definition_hash: compiled.effective_definition_hash.clone(),
            compiled,
            created_at: self.deps.clock.now(),
        })
    }

    pub(super) async fn check_references(
        tx: &mut dyn ResourceWritePort,
        cfg: &AgentConfigRecord,
    ) -> DomainResult<()> {
        let org = cfg.org_id;
        let project = cfg.project_id;
        let def = &cfg.compiled.definition;
        for server in def.mcp.iter().flat_map(|m| m.values()) {
            if let Some(auth) = &server.auth {
                let meta =
                    SecretSkillMemoryService::config_secret(tx, org, project, &auth.secret_id)
                        .await?;
                if meta.kind != auth.credential_kind()? {
                    return Err(DomainError::validation(
                        "MCP auth does not match the secret kind",
                    ));
                }
            }
        }
        for reference in def
            .machine_sources
            .iter()
            .flatten()
            .flat_map(|s| s.secret_env_overlay.values().flatten())
        {
            let secret =
                SecretSkillMemoryService::config_secret(tx, org, project, reference).await?;
            if secret.kind != cobordum_domain::secret::SecretKind::Generic
                || !secret.payload_keys.iter().any(|key| key == "value")
            {
                return Err(DomainError::validation(
                    "machine environments require a generic secret with a value field",
                ));
            }
        }
        if let Some(model_id) = cfg.configured_model_id {
            let unavailable = || DomainError::forbidden("model is not available in this project");
            let model_row = tx
                .lock(KIND_CONFIGURED_MODEL, &model_id.encode())
                .await?
                .filter(|r| {
                    r.org_id.as_deref() == Some(&org.encode())
                        && r.state.as_deref() == Some("active")
                })
                .ok_or_else(unavailable)?;
            let model: ConfiguredModel = decode(&model_row)?;
            let grants = tx
                .list(
                    KIND_MODEL_GRANT,
                    ResourceFilter {
                        org_id: Some(&org.encode()),
                        project_id: Some(&project.encode()),
                        parent_id: Some(&model_id.encode()),
                        ..Default::default()
                    },
                )
                .await?;
            let [grant] = grants.as_slice() else {
                return Err(unavailable());
            };
            let settings = validate_model_grant(&model, &grant.payload)?;
            if model.org_id != org
                || model.id != model_id
                || !settings.enabled
                || grant.state.as_deref() != Some("active")
            {
                return Err(unavailable());
            }
            model_accounting::check_config_limits(&settings.limits, &cfg.compiled)?;
        }
        Ok(())
    }

    /// Caller holds the live project lock. Two concurrent requests for the
    /// same source can now only insert one config and receive one ID.
    pub(super) async fn stage_config(
        tx: &mut dyn ResourceWritePort,
        cfg: &mut AgentConfigRecord,
    ) -> DomainResult<bool> {
        Self::check_references(tx, cfg).await?;
        let org = cfg.org_id.encode();
        let project = cfg.project_id.encode();
        let prior = tx
            .list(
                KIND_AGENT_CONFIG,
                ResourceFilter {
                    org_id: Some(&org),
                    project_id: Some(&project),
                    name: Some(&cfg.effective_definition_hash),
                    ..Default::default()
                },
            )
            .await?;
        for row in prior {
            let existing: AgentConfigRecord = decode(&row)?;
            if in_project(&row, cfg.org_id, cfg.project_id)
                && existing.source == cfg.source
                && existing.source_format == cfg.source_format
                && existing.configured_model_id == cfg.configured_model_id
                && existing.effective_definition_hash == cfg.effective_definition_hash
            {
                *cfg = existing;
                return Ok(false);
            }
        }
        tx.insert(&StoredResource {
            id: cfg.id.encode(),
            org_id: Some(org),
            project_id: Some(project.clone()),
            parent_id: Some(project),
            kind: KIND_AGENT_CONFIG.to_owned(),
            name: Some(cfg.effective_definition_hash.clone()),
            state: Some("active".to_owned()),
            payload: encode(cfg)?,
            created_at: cfg.created_at,
            updated_at: cfg.created_at,
            deleted_at: None,
        })
        .await?;
        Ok(true)
    }

    pub async fn get_agent_config(&self, id: PublicId) -> DomainResult<AgentConfigRecord> {
        let row = self
            .deps
            .resources
            .get(KIND_AGENT_CONFIG, &id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("agent config not found"))?;
        let cfg: AgentConfigRecord = decode(&row)?;
        if cfg.id != id || !in_project(&row, cfg.org_id, cfg.project_id) {
            return Err(DomainError::not_found("agent config not found"));
        }
        Ok(cfg)
    }

    pub async fn project_config(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
    ) -> DomainResult<AgentConfigRecord> {
        ctx.require_project(org, project, Action::ProjectRead)?;
        let cfg = self.get_agent_config(id).await?;
        if cfg.org_id != org || cfg.project_id != project {
            return Err(DomainError::not_found("agent config not found in project"));
        }
        Ok(cfg)
    }
}
