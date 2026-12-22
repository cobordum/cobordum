//! Pool, project and agent limits are independent constraints. Count all
//! reservations, including provider requests that have not completed yet.
use super::{PublicId, SandboxProviderKind};
use crate::agent_config::{MachineSourceConfig, validate_env_var_name};
use crate::error::{DomainError, DomainResult};
use crate::public_id::IdKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub type Metadata = BTreeMap<String, String>;
pub type ProviderOptions = BTreeMap<String, Value>;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MachineDefaults {
    pub description: String,
    pub metadata: Metadata,
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    pub secret_env: BTreeMap<String, PublicId>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolManagement {
    #[default]
    Tenant,
    Cluster,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PoolSettings {
    pub management_kind: PoolManagement,
    pub description: String,
    pub metadata: Metadata,
    pub default_cwd: String,
    pub default_machine_env: BTreeMap<String, String>,
    pub default_machine_secret_env: BTreeMap<String, PublicId>,
    pub default_machine_provider_options: ProviderOptions,
    pub runtime_protection_enabled: bool,
    #[serde(flatten)]
    pub limits: MachineLimits,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PoolGrantSettings {
    pub description: String,
    pub metadata: Metadata,
    pub default_cwd: String,
    pub default_machine_env_overlay: BTreeMap<String, Option<String>>,
    pub default_machine_secret_env_overlay: BTreeMap<String, Option<PublicId>>,
    pub default_machine_provider_options_overlay: ProviderOptions,
    #[serde(flatten)]
    pub limits: MachineLimits,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MachineLimits {
    #[serde(alias = "default_cpu")]
    pub default_machine_cpu: Option<u32>,
    #[serde(alias = "default_memory_mb")]
    pub default_machine_memory_mb: Option<u32>,
    #[serde(alias = "max_machines")]
    pub max_total_machines: Option<u32>,
    pub max_total_cpu: Option<u32>,
    pub max_total_memory_mb: Option<u32>,
    pub min_machine_cpu: Option<u32>,
    pub min_machine_memory_mb: Option<u32>,
    #[serde(alias = "max_cpu")]
    pub max_machine_cpu: Option<u32>,
    #[serde(alias = "max_memory_mb")]
    pub max_machine_memory_mb: Option<u32>,
    pub delete_after_idle_minutes: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Allocation {
    /// Blaxel does not accept a CPU dimension. Its reservation charges zero vCPUs.
    pub cpu: u32,
    pub memory_mb: u32,
    pub project_machine_pool_grant_id: PublicId,
    pub provider: SandboxProviderKind,
    pub delete_after_idle_minutes: Option<u32>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct PoolUsage {
    pub machines: u64,
    pub cpu: u64,
    pub memory_mb: u64,
    /// Older machines carry no reservation size. Never report invented
    /// usage or authorize a bounded resource against an unknown total.
    #[serde(skip)]
    pub unknown_size: bool,
}

impl PoolUsage {
    pub fn count(&mut self, allocation: Option<Allocation>) -> DomainResult<()> {
        let add = |n: u64, increment: u32| {
            n.checked_add(u64::from(increment))
                .ok_or_else(|| DomainError::conflict("machine usage overflow"))
        };
        self.machines = add(self.machines, 1)?;
        if let Some(size) = allocation {
            self.cpu = add(self.cpu, size.cpu)?;
            self.memory_mb = add(self.memory_mb, size.memory_mb)?;
        } else {
            self.unknown_size = true;
        }
        Ok(())
    }

    pub fn admits(self, limits: &MachineLimits, cpu: u32, memory_mb: u32) -> bool {
        let fits = |total: u64, add: u32, limit: Option<u32>| {
            total
                .checked_add(u64::from(add))
                .is_some_and(|sum| limit.is_none_or(|cap| sum <= u64::from(cap)))
        };
        !(self.unknown_size
            && (limits.max_total_cpu.is_some() || limits.max_total_memory_mb.is_some()))
            && fits(self.machines, 1, limits.max_total_machines)
            && fits(self.cpu, cpu, limits.max_total_cpu)
            && fits(self.memory_mb, memory_mb, limits.max_total_memory_mb)
    }
}

fn inside(value: u32, min: Option<u32>, max: Option<u32>) -> bool {
    (1..=i32::MAX as u32).contains(&value)
        && min.is_none_or(|bound| value >= bound)
        && max.is_none_or(|bound| value <= bound)
}

impl MachineLimits {
    pub fn validate(&self, provider: SandboxProviderKind, grant: bool) -> DomainResult<()> {
        if provider == SandboxProviderKind::Blaxel
            && [
                self.default_machine_cpu,
                self.min_machine_cpu,
                self.max_machine_cpu,
                self.max_total_cpu,
            ]
            .iter()
            .any(Option::is_some)
        {
            return Err(DomainError::validation(
                "Blaxel pools do not support CPU settings",
            ));
        }
        if [
            self.max_total_machines,
            self.max_total_cpu,
            self.max_total_memory_mb,
            self.min_machine_cpu,
            self.min_machine_memory_mb,
            self.max_machine_cpu,
            self.max_machine_memory_mb,
        ]
        .into_iter()
        .flatten()
        .any(|n| n > i32::MAX as u32)
            || self
                .delete_after_idle_minutes
                .is_some_and(|n| !(grant && n == 0 || (5..=i32::MAX as u32).contains(&n)))
        {
            return Err(DomainError::validation(
                "invalid aggregate limit, machine size or idle interval",
            ));
        }
        for (min, standard, max) in [
            (
                self.min_machine_cpu,
                self.default_machine_cpu,
                self.max_machine_cpu,
            ),
            (
                self.min_machine_memory_mb,
                self.default_machine_memory_mb,
                self.max_machine_memory_mb,
            ),
        ] {
            if max.is_some_and(|v| v == 0 || min.is_some_and(|low| low > v))
                || standard.is_some_and(|v| !inside(v, min, max))
            {
                return Err(DomainError::validation(
                    "invalid minimum, default or maximum machine size",
                ));
            }
        }
        Ok(())
    }

    pub fn validate_grant(&self, grant: &Self, provider: SandboxProviderKind) -> DomainResult<()> {
        grant.validate(provider, true)?;
        for (min, max, override_min, standard, override_max) in [
            (
                self.min_machine_cpu,
                self.max_machine_cpu,
                grant.min_machine_cpu,
                grant.default_machine_cpu,
                grant.max_machine_cpu,
            ),
            (
                self.min_machine_memory_mb,
                self.max_machine_memory_mb,
                grant.min_machine_memory_mb,
                grant.default_machine_memory_mb,
                grant.max_machine_memory_mb,
            ),
        ] {
            if standard.is_some_and(|n| !inside(n, min, max))
                || override_min.is_some_and(|n| {
                    n < min.unwrap_or_default() || max.is_some_and(|upper| n > upper)
                })
                || override_max.is_some_and(|n| !inside(n, min, max))
            {
                return Err(DomainError::validation(
                    "machine grant size must be within pool bounds",
                ));
            }
        }
        for (pool_cap, project_cap) in [
            (self.max_total_machines, grant.max_total_machines),
            (self.max_total_cpu, grant.max_total_cpu),
            (self.max_total_memory_mb, grant.max_total_memory_mb),
        ] {
            if let (Some(pool), Some(project)) = (pool_cap, project_cap)
                && project > pool
            {
                return Err(DomainError::validation(
                    "machine grant quota exceeds pool quota",
                ));
            }
        }
        Ok(())
    }

    pub fn allocation(
        &self,
        provider: SandboxProviderKind,
        grant_id: PublicId,
        grant: &Self,
        source: Option<&MachineSourceConfig>,
        request_cpu: Option<u32>,
        request_memory: Option<u32>,
    ) -> DomainResult<Allocation> {
        self.validate(provider, false)?;
        grant.validate(provider, true)?;
        let requested_cpu = request_cpu.or(source.and_then(|s| s.machine_cpu));
        let cpu = if provider == SandboxProviderKind::Blaxel {
            if requested_cpu.is_some() {
                return Err(DomainError::validation("Blaxel does not accept a CPU size"));
            }
            0
        } else {
            let n = requested_cpu
                .or(grant.default_machine_cpu)
                .or(self.default_machine_cpu)
                .unwrap_or(2);
            if !inside(n, self.min_machine_cpu, self.max_machine_cpu)
                || !inside(n, grant.min_machine_cpu, grant.max_machine_cpu)
            {
                return Err(DomainError::validation(
                    "cpu is outside pool or project limits",
                ));
            }
            n
        };
        let memory_mb = request_memory
            .or(source.and_then(|s| s.machine_memory_mb))
            .or(grant.default_machine_memory_mb)
            .or(self.default_machine_memory_mb)
            .unwrap_or(2048);
        if !inside(
            memory_mb,
            self.min_machine_memory_mb,
            self.max_machine_memory_mb,
        ) || !inside(
            memory_mb,
            grant.min_machine_memory_mb,
            grant.max_machine_memory_mb,
        ) {
            return Err(DomainError::validation(
                "memory_mb is outside pool or project limits",
            ));
        }
        Ok(Allocation {
            cpu,
            memory_mb,
            provider,
            project_machine_pool_grant_id: grant_id,
            delete_after_idle_minutes: source
                .and_then(|s| s.delete_after_idle_minutes)
                .or(grant.delete_after_idle_minutes)
                .or(self.delete_after_idle_minutes)
                .filter(|&n| n > 0),
        })
    }
}

pub fn validate_machine_metadata(metadata: &Metadata, machine: bool) -> DomainResult<()> {
    if metadata.len() > if machine { 15 } else { 16 }
        || machine && metadata.contains_key("observed_platform")
        || metadata
            .iter()
            .any(|(k, v)| !(1..=64).contains(&k.chars().count()) || v.chars().count() > 512)
    {
        return Err(DomainError::validation(
            "invalid metadata or reserved observed_platform key",
        ));
    }
    Ok(())
}

pub fn validate_machine_env(key: &str) -> DomainResult<()> {
    validate_env_var_name(key)?;
    if blocked_process_variable(key) || key.eq_ignore_ascii_case("PATH") {
        return Err(DomainError::validation(
            "environment key is reserved by the daemon",
        ));
    }
    Ok(())
}

pub fn blocked_process_variable(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("COR_")
        || upper.starts_with("CORECLR_")
        || matches!(
            upper.as_str(),
            "BASH_ENV"
                | "ENV"
                | "SHELLOPTS"
                | "PS4"
                | "PROMPT_COMMAND"
                | "IFS"
                | "CDPATH"
                | "COMSPEC"
                | "PATHEXT"
                | "PSMODULEPATH"
                | "SYSTEMROOT"
                | "WINDIR"
        )
}

impl MachineDefaults {
    pub fn validate(&self) -> DomainResult<()> {
        validate_machine_metadata(&self.metadata, true)?;
        if self.cwd.chars().count() > 4096
            || self.cwd.trim() != self.cwd
            || self.cwd.contains('\0')
            || self.description.contains('\0')
        {
            return Err(DomainError::validation(
                "invalid machine cwd or description",
            ));
        }
        for key in self.env.keys().chain(self.secret_env.keys()) {
            validate_machine_env(key)?;
        }
        if self.env.values().any(|v| v.contains('\0'))
            || self
                .secret_env
                .values()
                .any(|id| id.kind() != IdKind::Secret)
            || self.secret_env.keys().any(|k| self.env.contains_key(k))
        {
            return Err(DomainError::validation(
                "invalid or conflicting machine environment",
            ));
        }
        Ok(())
    }
}

pub fn apply_overlay<T: Clone>(map: &mut BTreeMap<String, T>, layer: &BTreeMap<String, Option<T>>) {
    for (k, v) in layer {
        if let Some(value) = v {
            map.insert(k.clone(), value.clone());
        } else {
            map.remove(k);
        }
    }
}

impl PoolSettings {
    pub fn machine_defaults(&self, grant: &PoolGrantSettings) -> DomainResult<MachineDefaults> {
        // The current adapters send provider startup variables as ordinary
        // configuration, which may be recorded by the provider. Never put
        // resolved secrets in that configuration.
        if !self.default_machine_secret_env.is_empty()
            || grant
                .default_machine_secret_env_overlay
                .values()
                .any(Option::is_some)
        {
            return Err(DomainError::validation(
                "pool startup secrets are unsupported by this provider transport; use secret_env_overlay on the agent machine source for process-only injection",
            ));
        }
        let mut defaults = MachineDefaults {
            description: self.description.clone(),
            metadata: self.metadata.clone(),
            cwd: if grant.default_cwd.is_empty() {
                &self.default_cwd
            } else {
                &grant.default_cwd
            }
            .clone(),
            env: self.default_machine_env.clone(),
            secret_env: self.default_machine_secret_env.clone(),
        };
        for key in grant
            .default_machine_env_overlay
            .keys()
            .chain(grant.default_machine_secret_env_overlay.keys())
        {
            validate_machine_env(key)?;
        }
        apply_overlay(&mut defaults.env, &grant.default_machine_env_overlay);
        apply_overlay(
            &mut defaults.secret_env,
            &grant.default_machine_secret_env_overlay,
        );
        defaults.validate()?;
        Ok(defaults)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    #[test]
    fn quota_admission_matches_unbounded_arithmetic_on_edges_and_small_domains() {
        let cases = [0, 1, 2, 3, 5, i32::MAX as u64, u64::MAX - 1, u64::MAX];
        for cap in [
            None,
            Some(0),
            Some(1),
            Some(2),
            Some(4),
            Some(i32::MAX as u32),
        ] {
            for usage in cases {
                for n in [0, 1, 2, 3, i32::MAX as u32] {
                    let fits = |add| {
                        u128::from(usage) + u128::from(add)
                            <= u128::from(cap.map_or(u64::MAX, u64::from))
                    };
                    for unknown in [false, true] {
                        let mut counts = PoolUsage {
                            unknown_size: unknown,
                            ..Default::default()
                        };
                        let quota = MachineLimits {
                            max_total_machines: cap,
                            ..Default::default()
                        };
                        counts.machines = usage;
                        assert_eq!(counts.admits(&quota, n, n), fits(1u32));
                        let quota = MachineLimits {
                            max_total_cpu: cap,
                            ..Default::default()
                        };
                        counts.machines = 0;
                        counts.cpu = usage;
                        let expected = fits(n) && (!unknown || cap.is_none());
                        assert_eq!(counts.admits(&quota, n, 1), expected);
                        let quota = MachineLimits {
                            max_total_memory_mb: cap,
                            ..Default::default()
                        };
                        counts.cpu = 0;
                        counts.memory_mb = usage;
                        assert_eq!(counts.admits(&quota, 0, n), expected);
                    }
                }
            }
        }
    }

    #[test]
    fn pool_and_project_bounds_both_apply_and_zero_is_not_inherit() {
        let id = PublicId::new(IdKind::ProjectMachinePoolGrant);
        let provider = SandboxProviderKind::Docker;
        for pool_min in 0..=4 {
            for pool_max in 1..=4 {
                for grant_min in 0..=4 {
                    for grant_max in 1..=4 {
                        for value in 0..=5 {
                            let policy = |a, b| MachineLimits {
                                min_machine_cpu: Some(a),
                                max_machine_cpu: Some(b),
                                ..Default::default()
                            };
                            let pool = policy(pool_min, pool_max);
                            let grant = policy(grant_min, grant_max);
                            let admitted = pool
                                .allocation(provider, id, &grant, None, Some(value), None)
                                .is_ok();
                            assert_eq!(
                                admitted,
                                value > 0
                                    && value >= pool_min.max(grant_min)
                                    && value <= pool_max.min(grant_max)
                            );
                        }
                    }
                }
            }
        }
        let pool = MachineLimits {
            delete_after_idle_minutes: Some(10),
            ..Default::default()
        };
        let mut grant = MachineLimits::default();
        for (requested, expected) in [(None, Some(10)), (Some(0), None), (Some(5), Some(5))] {
            grant.delete_after_idle_minutes = requested;
            assert_eq!(
                pool.allocation(provider, id, &grant, None, None, None)
                    .ok()
                    .map(|a| a.delete_after_idle_minutes),
                Some(expected)
            );
        }
    }

    #[test]
    fn legacy_flat_settings_keep_their_meaning_when_reserialized() {
        let settings: PoolSettings = serde_json::from_value(json!({
            "name":"legacy", "max_cpu":8, "default_cpu":3, "max_memory_mb":2048,
            "default_memory_mb":1024, "max_total_machines":0
        }))
        .unwrap();
        let data = json!(&settings);
        assert_eq!(data["default_machine_cpu"], 3);
        assert_eq!(data["max_machine_cpu"], 8);
        assert_eq!(data["default_machine_memory_mb"], 1024);
        assert_eq!(data["max_machine_memory_mb"], 2048);
        assert_eq!(data["max_total_machines"], 0);
        assert_eq!(
            serde_json::from_value::<PoolSettings>(data).unwrap(),
            settings
        );
    }
}
