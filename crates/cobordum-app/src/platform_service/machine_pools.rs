//! Shared request validation for REST and MCP. Normalize old short names
//! before merging the patch. Null clears a nullable field, absence retains it.
use super::*;
use cobordum_domain::identity::resource_name;
use cobordum_domain::machine::{
    MachineLimits, PoolGrantSettings, PoolManagement, PoolSettings, PoolUsage, ProviderOptions,
};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

pub(super) fn input<T: DeserializeOwned>(value: Value) -> DomainResult<T> {
    serde_json::from_value(value)
        .map_err(|e| DomainError::validation(format!("invalid machine settings: {e}")))
}

pub(super) fn fields(value: &Value) -> DomainResult<Map<String, Value>> {
    value
        .as_object()
        .cloned()
        .ok_or_else(|| DomainError::validation("machine settings must be an object"))
}

pub(super) const POOL_ALIASES: &[(&str, &str)] = &[
    ("max_machines", "max_total_machines"),
    ("max_cpu", "max_machine_cpu"),
    ("max_memory_mb", "max_machine_memory_mb"),
    ("default_cpu", "default_machine_cpu"),
    ("default_memory_mb", "default_machine_memory_mb"),
    ("notes", "description"),
];
pub(super) const LEGACY_POOL_KEYS: &[&str] =
    &["name", "provider_auth_secret_id", "provider_config"];

/// Shared by request validation and the MCP pool creation schema.
pub(super) fn required_pool_fields(provider: SandboxProviderKind) -> Vec<&'static str> {
    let mut keys = vec![
        "name",
        "provider_auth_secret_id",
        "default_machine_provider_options",
        "max_total_machines",
        "max_total_memory_mb",
        "max_machine_memory_mb",
    ];
    if provider != SandboxProviderKind::Blaxel {
        keys.extend(["max_machine_cpu", "max_total_cpu"]);
    }
    match provider {
        SandboxProviderKind::Agent37
        | SandboxProviderKind::Arker
        | SandboxProviderKind::Docker
        | SandboxProviderKind::Freestyle
        | SandboxProviderKind::Modal
        | SandboxProviderKind::Tenki
        | SandboxProviderKind::Unikraft => {
            keys.extend(["default_machine_cpu", "default_machine_memory_mb"])
        }
        SandboxProviderKind::Blaxel => keys.push("default_machine_memory_mb"),
        _ => {}
    }
    keys
}

pub(super) fn canonicalize(settings: &mut Map<String, Value>) -> DomainResult<()> {
    for &(old, new) in POOL_ALIASES {
        if let Some(value) = settings.remove(old)
            && settings.insert(new.into(), value).is_some()
        {
            return Err(DomainError::validation(format!(
                "use only one of {new} and {old}"
            )));
        }
    }
    Ok(())
}

pub(super) fn merge<T: DeserializeOwned + Serialize>(
    current: &T,
    patch: Map<String, Value>,
) -> DomainResult<T> {
    let mut destination = fields(&json!(current))?;
    for (key, value) in patch {
        if !destination.contains_key(&key) || key == "management_kind" {
            return Err(DomainError::validation(format!(
                "unknown or immutable machine setting '{key}'"
            )));
        }
        destination.insert(key, value);
    }
    input(Value::Object(destination))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckPool {
    name: Option<String>,
    provider: SandboxProviderKind,
    provider_auth_secret_id: Option<PublicId>,
    #[serde(default)]
    provider_config: ProviderOptions,
    #[serde(default)]
    default_machine_provider_options: ProviderOptions,
}

fn not_found() -> DomainError {
    DomainError::not_found("machine pool not found")
}

pub(crate) fn decode_pool(row: &StoredResource) -> DomainResult<MachinePool> {
    let pool: MachinePool = serde_json::from_value(row.payload.clone())
        .map_err(|e| DomainError::internal(e.to_string()))?;
    if row.kind != KIND_MACHINE_POOL
        || pool.id.kind() != IdKind::MachinePool
        || row.id != pool.id.encode()
        || row.org_id.as_ref() != Some(&pool.org_id.encode())
    {
        return Err(not_found());
    }
    Ok(pool)
}

fn option_name(provider: SandboxProviderKind, name: &str) -> Option<&'static str> {
    match (provider, name) {
        (SandboxProviderKind::E2b | SandboxProviderKind::Novita, "template_id" | "templateID") => {
            Some("template_id")
        }
        (SandboxProviderKind::E2b | SandboxProviderKind::Novita, _) => None,
        (_, "image") => Some("image"),
        _ => None,
    }
}

/// A project or agent overlay can select only an adapter-supported image
/// or template. Endpoint, mode, headers and credentials stay pool-owned.
pub(crate) fn provision_config(
    provider: SandboxProviderKind,
    base: &Value,
    layers: &[&ProviderOptions],
) -> DomainResult<Value> {
    let mut config = fields(base)?;
    let mut endpoints = 0;
    for (key, value) in &config {
        match key.as_str() {
            "api_base_url" | "base_url" | "endpoint_url" | "endpoint" if value.is_string() => {
                endpoints += 1
            }
            "mode" if value == "local_simulated" => {}
            "timeout_seconds"
                if matches!(
                    provider,
                    SandboxProviderKind::E2b | SandboxProviderKind::Novita
                ) && value.as_u64().is_some_and(|n| (60..=86_400).contains(&n)) => {}
            key if option_name(provider, key).is_some()
                && value.as_str().is_some_and(|s| !s.trim().is_empty()) => {}
            _ => {
                return Err(DomainError::validation(format!(
                    "unsupported provider setting '{key}'"
                )));
            }
        }
    }
    if endpoints > 1 || (config.contains_key("templateID") && config.contains_key("template_id")) {
        return Err(DomainError::validation("duplicate provider setting"));
    }
    if let Some(template) = config.remove("templateID") {
        config.insert("template_id".into(), template);
    }
    for layer in layers {
        if layer.contains_key("template_id") && layer.contains_key("templateID") {
            return Err(DomainError::validation("duplicate template option"));
        }
        for (key, value) in *layer {
            let field = option_name(provider, key)
                .filter(|_| {
                    value
                        .as_str()
                        .is_some_and(|v| !v.trim().is_empty() && !v.contains('\0'))
                })
                .ok_or_else(|| {
                    DomainError::validation(format!(
                        "unsupported or invalid machine option '{key}'"
                    ))
                })?;
            config.insert(field.into(), value.clone());
        }
    }
    Ok(Value::Object(config))
}

fn legacy_limits(provider: SandboxProviderKind) -> MachineLimits {
    let cpu = provider != SandboxProviderKind::Blaxel;
    MachineLimits {
        default_machine_cpu: cpu.then_some(2),
        default_machine_memory_mb: Some(2048),
        max_machine_cpu: cpu.then_some(16),
        max_machine_memory_mb: Some(32768),
        max_total_machines: Some(i32::MAX as u32),
        ..Default::default()
    }
}

impl PlatformService {
    async fn probe_pool(
        &self,
        org: PublicId,
        provider: SandboxProviderKind,
        config: &Value,
        credential: Option<PublicId>,
        options: &ProviderOptions,
    ) -> DomainResult<()> {
        if provider == SandboxProviderKind::Docker && !self.deps.config.docker_pools_enabled {
            return Err(DomainError::forbidden(
                "docker pools are disabled (set COBORDUM_DOCKER_POOLS_ENABLED=1)",
            ));
        }
        let config = provision_config(provider, config, &[options])?;
        for key in ["api_base_url", "base_url", "endpoint_url", "endpoint"] {
            if let Some(url) = config[key].as_str() {
                if provider == SandboxProviderKind::Docker && url.starts_with("unix:") {
                    return Err(DomainError::validation(
                        "a pool cannot name a Docker socket; the operator sets COBORDUM_DOCKER_SOCKET on the server, and the pool then omits the endpoint",
                    ));
                }
                let url = self
                    .deps
                    .config
                    .ssrf_policy
                    .validate_endpoint_url(url, "machine_pool")?;
                if url.query().is_some() || url.fragment().is_some() {
                    return Err(DomainError::validation(
                        "machine pool endpoint cannot contain a query or fragment",
                    ));
                }
            }
        }
        let credentials = if let Some(id) = credential {
            if id.kind() != IdKind::Secret {
                return Err(DomainError::validation("expected a provider secret ID"));
            }
            Some(json!(
                self.secret_skill_memory
                    .decrypt_org_credential(org, id)
                    .await?
            ))
        } else {
            None
        };
        self.deps
            .machine_provider
            .check_connection(provider, &config, credentials.as_ref())
            .await
    }

    pub async fn check_machine_pool(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        body: &Value,
    ) -> DomainResult<()> {
        ctx.require_org(org, Action::MachineManage)?;
        let check: CheckPool = input(body.clone())?;
        if let Some(name) = &check.name {
            resource_name(name)?;
        } else if check.provider_auth_secret_id.is_none() {
            return Err(DomainError::validation(
                "provider_auth_secret_id is required",
            ));
        }
        self.probe_pool(
            org,
            check.provider,
            &json!(check.provider_config),
            check.provider_auth_secret_id,
            &check.default_machine_provider_options,
        )
        .await
    }

    pub async fn create_machine_pool(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        name: &str,
        provider: SandboxProviderKind,
        provider_config: Value,
        provider_auth_secret_id: Option<PublicId>,
    ) -> DomainResult<MachinePool> {
        let mut settings =
            json!({"name":name,"provider":provider,"provider_config":provider_config});
        if let Some(secret) = provider_auth_secret_id {
            settings["provider_auth_secret_id"] = json!(secret);
        }
        self.write_pool(ctx, org_id, None, &settings).await
    }

    pub async fn write_pool(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: Option<PublicId>,
        body: &Value,
    ) -> DomainResult<MachinePool> {
        self.write_pool_with_status(ctx, org, id, body)
            .await
            .map(|(pool, _)| pool)
    }

    pub async fn write_pool_with_status(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: Option<PublicId>,
        body: &Value,
    ) -> DomainResult<(MachinePool, bool)> {
        ctx.require_org(org, Action::MachineManage)?;
        let mut patch = fields(body)?;
        if patch.is_empty() {
            return Err(DomainError::validation("provide at least one pool setting"));
        }
        canonicalize(&mut patch)?;
        let prior = if let Some(id) = id {
            Some(
                self.deps
                    .resources
                    .get(KIND_MACHINE_POOL, &id.encode())
                    .await?
                    .filter(|r| r.org_id.as_ref() == Some(&org.encode()))
                    .ok_or_else(not_found)?,
            )
        } else {
            None
        };
        let now = self.deps.clock.now();
        let mut pool = if let Some(row) = &prior {
            let current = decode_pool(row)?;
            if current.settings.management_kind == PoolManagement::Cluster
                && patch.keys().any(|key| {
                    !matches!(
                        key.as_str(),
                        "default_machine_cpu"
                            | "default_machine_memory_mb"
                            | "default_machine_env"
                            | "default_machine_secret_env"
                            | "min_machine_cpu"
                            | "min_machine_memory_mb"
                            | "max_machine_cpu"
                            | "max_machine_memory_mb"
                            | "delete_after_idle_minutes"
                    )
                })
            {
                return Err(DomainError::conflict(
                    "this setting is managed by the cluster",
                ));
            }
            current
        } else {
            let provider: SandboxProviderKind = input(
                patch
                    .remove("provider")
                    .ok_or_else(|| DomainError::validation("provider is required"))?,
            )?;
            let legacy = patch
                .keys()
                .all(|key| LEGACY_POOL_KEYS.contains(&key.as_str()));
            if !legacy {
                for key in required_pool_fields(provider) {
                    if patch.get(key).is_none_or(Value::is_null) {
                        return Err(DomainError::validation(format!(
                            "{key} is required for this pool"
                        )));
                    }
                }
                if patch.values().any(Value::is_null) {
                    return Err(DomainError::validation(
                        "omit unset fields when creating a machine pool",
                    ));
                }
            }
            MachinePool {
                id: PublicId::new(IdKind::MachinePool),
                org_id: org,
                name: String::new(),
                provider,
                provider_config: json!({}),
                provider_auth_secret_id: None,
                settings: PoolSettings {
                    limits: if legacy {
                        legacy_limits(provider)
                    } else {
                        MachineLimits::default()
                    },
                    ..Default::default()
                },
                created_at: now,
                updated_at: now,
            }
        };
        if let Some(name) = patch.remove("name") {
            pool.name = input(name)?;
        }
        pool.name = resource_name(&pool.name)?;
        if let Some(config) = patch.remove("provider_config") {
            pool.provider_config = config;
        }
        if let Some(secret) = patch.remove("provider_auth_secret_id") {
            pool.provider_auth_secret_id = Some(input(secret)?);
        }
        if patch.get("max_total_machines").is_some_and(Value::is_null) {
            return Err(DomainError::validation("max_total_machines cannot be null"));
        }
        pool.settings = merge(&pool.settings, patch)?;
        let limits = &pool.settings.limits;
        limits.validate(pool.provider, false)?;
        pool.settings
            .machine_defaults(&PoolGrantSettings::default())?;
        if prior.is_none()
            && let Some(peer) = self
                .deps
                .resources
                .list(KIND_MACHINE_POOL, Some(&org.encode()), None, None, false)
                .await?
                .into_iter()
                .find(|r| r.name.as_deref() == Some(&pool.name))
        {
            let existing = decode_pool(&peer)?;
            if pool.provider == existing.provider
                && pool.provider_config == existing.provider_config
                && pool.provider_auth_secret_id == existing.provider_auth_secret_id
                && pool.settings == existing.settings
            {
                return Ok((existing, false));
            }
            return Err(DomainError::conflict("machine pool name is already in use"));
        }
        let options = &pool.settings.default_machine_provider_options;
        if prior.as_ref().is_none_or(|row| {
            row.payload["provider_config"] != pool.provider_config
                || row.payload["provider_auth_secret_id"] != json!(pool.provider_auth_secret_id)
                || row.payload["default_machine_provider_options"] != json!(options)
        }) {
            self.probe_pool(
                org,
                pool.provider,
                &pool.provider_config,
                pool.provider_auth_secret_id,
                options,
            )
            .await?;
        }
        pool.updated_at = self.deps.clock.now();
        let row = StoredResource {
            id: pool.id.encode(),
            org_id: Some(org.encode()),
            project_id: None,
            parent_id: Some(org.encode()),
            kind: KIND_MACHINE_POOL.to_owned(),
            name: Some(pool.name.clone()),
            state: Some("active".into()),
            payload: json!(&pool),
            created_at: pool.created_at,
            updated_at: pool.updated_at,
            deleted_at: None,
        };
        self.secret_skill_memory
            .save_credential_consumer(ctx, prior.as_ref(), &row)
            .await?;
        Ok((pool, prior.is_none()))
    }

    pub async fn pool_views(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: Option<PublicId>,
    ) -> DomainResult<Vec<Value>> {
        ctx.require_org(org, Action::MachineRead)?;
        let oid = org.encode();
        let rows = self
            .deps
            .resources
            .list(KIND_MACHINE_POOL, Some(&oid), None, None, false)
            .await?;
        let mut usage = BTreeMap::<String, PoolUsage>::new();
        for row in self
            .deps
            .resources
            .list(KIND_MACHINE, Some(&oid), None, None, false)
            .await?
        {
            let Some(pool) = row.parent_id else { continue };
            if !pool.starts_with("mpo_") {
                continue;
            }
            let allocation = serde_json::from_value::<Machine>(row.payload)
                .ok()
                .and_then(|m| m.allocation);
            usage.entry(pool).or_default().count(allocation)?;
        }
        rows.into_iter()
            .filter(|row| id.is_none_or(|key| row.id == key.encode()))
            .map(|row| {
                let mut pool = decode_pool(&row)?;
                pool.settings
                    .limits
                    .max_total_machines
                    .get_or_insert(i32::MAX as u32);
                let mut view = json!(pool);
                let used = usage.remove(&row.id).unwrap_or_default();
                if !used.unknown_size {
                    view["usage"] = json!(used);
                }
                Ok(view)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_pools_with_a_sandbox_lifetime_can_set_it() {
        let config = |provider, base: Value| provision_config(provider, &base, &[]);
        let day = json!({"timeout_seconds": 86_400});
        assert!(config(SandboxProviderKind::E2b, day.clone()).is_ok());
        assert!(config(SandboxProviderKind::Novita, day.clone()).is_ok());
        assert!(config(SandboxProviderKind::Daytona, day).is_err());
        for bad in [json!(0), json!(86_401), json!("60")] {
            assert!(config(SandboxProviderKind::E2b, json!({"timeout_seconds": bad})).is_err());
        }
        let overlay = ProviderOptions::from_iter([("timeout_seconds".into(), json!(60))]);
        assert!(provision_config(SandboxProviderKind::E2b, &json!({}), &[&overlay]).is_err());
    }
}
