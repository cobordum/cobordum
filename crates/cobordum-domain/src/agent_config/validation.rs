//! Shared declaration checks for manifests, API edits, launch and factory workers.
#[cfg(test)]
mod tests;

use super::*;
use crate::{identity::resource_name, memory::validate_memory_store_name, public_id::IdKind};
use serde_json::Value;

pub(super) fn valid_name(name: &str, max_len: usize, underscores: bool) -> bool {
    name.len() <= max_len
        && name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || (underscores && c == b'_'))
}

fn identifier(name: &str) -> bool {
    name.len() <= 64
        && name
            .as_bytes()
            .first()
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

fn valid_custom_input(schema: &Value) -> bool {
    schema["type"] == "object"
        && schema.get("properties").is_none_or(|value| {
            value
                .as_object()
                .is_some_and(|fields| fields.values().all(Value::is_object))
        })
        && schema.get("required").is_none_or(|value| {
            value.as_array().is_some_and(|names| {
                names
                    .iter()
                    .all(|n| n.as_str().is_some_and(|n| !n.is_empty()))
            })
        })
}

impl ToolConfigEntry {
    pub(crate) fn validate_declaration(&self, name: &str) -> DomainResult<()> {
        let invalid = |reason: &str| DomainError::validation(format!("tool '{name}': {reason}"));
        let builtin = tool_catalog::builtin_tool(name);
        if name.starts_with("mcp__") {
            return Err(invalid("configure MCP tools under mcp"));
        }
        if let Some(permission) = &self.permission {
            permission.validate(name)?;
        }
        match self.tool_type {
            ConfigToolType::BuiltIn => {
                let code_mode = if let Some(tool) = builtin {
                    tool.code_mode
                } else if let Some((_, operation)) = name
                    .strip_prefix("int__")
                    .and_then(|s| s.split_once("__"))
                    .filter(|(i, op)| {
                        name.len() <= 64 && valid_name(i, 32, false) && valid_name(op, 64, true)
                    })
                {
                    matches!(operation, "read" | "list_attached_pull_requests")
                } else {
                    return Err(invalid("unknown built-in or malformed integration tool"));
                };
                if self.description.is_some()
                    || self.input_schema.is_some()
                    || self.timeout_seconds.is_some()
                {
                    return Err(invalid(
                        "description, input_schema and timeout_seconds are custom-only",
                    ));
                }
                if !code_mode && self.code_mode.is_some() {
                    return Err(invalid("code_mode is unavailable on this tool"));
                }
                if name == "tool_search" && self.deferred {
                    return Err(invalid("tool_search cannot be deferred"));
                }
            }
            ConfigToolType::Custom => {
                if !identifier(name)
                    || builtin.is_some()
                    || name == "call_deferred_tool"
                    || name.starts_with("int__")
                {
                    return Err(invalid("invalid or reserved custom tool name"));
                }
                if self
                    .description
                    .as_ref()
                    .is_none_or(|v| v.trim().is_empty())
                {
                    return Err(invalid("a non-empty description is required"));
                }
                if !self.input_schema.as_ref().is_some_and(valid_custom_input) {
                    return Err(invalid(
                        "input_schema must describe an object with valid properties and required names",
                    ));
                }
                if self.timeout_seconds.is_some_and(|n| n > 86_400) {
                    return Err(invalid("timeout_seconds cannot exceed 86400"));
                }
            }
        }
        Ok(())
    }
}

fn positive_i32(n: u32) -> bool {
    (1..=i32::MAX as u32).contains(&n)
}

impl MachineSourceConfig {
    pub(super) fn validate(&mut self) -> DomainResult<()> {
        match (&mut self.machine_name, &mut self.machine_pool_name) {
            (Some(name), None) => {
                *name = resource_name(name)?;
                if self.max_machines.is_some()
                    || self.initial_num_machines.is_some()
                    || self.delete_after_idle_minutes.is_some()
                    || self.machine_cpu.is_some()
                    || self.machine_memory_mb.is_some()
                    || self.machine_provider_options_overlay.is_some()
                {
                    return Err(DomainError::validation(
                        "pool-specific settings are forbidden on BYO machines",
                    ));
                }
            }
            (None, Some(name)) => {
                *name = resource_name(name)?;
                let max = self.max_machines.unwrap_or(1);
                if self.initial_num_machines.is_some_and(|n| n > max) {
                    return Err(DomainError::validation(
                        "initial_num_machines cannot exceed max_machines",
                    ));
                }
                if self
                    .delete_after_idle_minutes
                    .is_some_and(|n| n != 0 && !(5..=i32::MAX as u32).contains(&n))
                    || self.machine_cpu.is_some_and(|n| !positive_i32(n))
                    || self.machine_memory_mb.is_some_and(|n| !positive_i32(n))
                    || self
                        .machine_provider_options_overlay
                        .as_ref()
                        .is_some_and(|v| !v.is_object())
                {
                    return Err(DomainError::validation(
                        "invalid machine pool size, idle timeout or provider options",
                    ));
                }
            }
            _ => {
                return Err(DomainError::validation(
                    "each machine source requires exactly one machine_name or machine_pool_name",
                ));
            }
        }
        for field in [&self.cwd, &self.description].into_iter().flatten() {
            if field.chars().count() > 4096 || field.contains('\0') {
                return Err(DomainError::validation(
                    "invalid machine cwd or description",
                ));
            }
        }
        for key in self
            .env_overlay
            .keys()
            .chain(self.secret_env_overlay.keys())
        {
            crate::machine::validate_machine_env(key)?;
        }
        for secret in self.secret_env_overlay.values_mut().flatten() {
            *secret = resource_name(secret)?;
        }
        if self
            .env_overlay
            .values()
            .flatten()
            .any(|v| v.contains('\0'))
        {
            return Err(DomainError::validation(
                "environment values cannot contain NUL",
            ));
        }
        Ok(())
    }
}

impl AgentConfigDefinition {
    pub(super) fn validate_references(&mut self) -> DomainResult<()> {
        let mut skills = BTreeSet::new();
        for name in self.skills.iter_mut().flatten() {
            *name = resource_name(name)?;
            if !skills.insert(name.as_str()) {
                return Err(DomainError::validation("duplicate skill reference"));
            }
        }
        let mut stores = BTreeSet::new();
        for store in self.memory_stores.iter().flatten() {
            validate_memory_store_name(&store.name)?;
            if !stores.insert(&store.name) {
                return Err(DomainError::validation("duplicate memory store reference"));
            }
        }
        if let Some(access) = &self.agents {
            for (kind, ids) in [
                (IdKind::Agent, &access.agent_ids),
                (IdKind::AgentProfile, &access.agent_profile_ids),
            ] {
                let mut unique = BTreeSet::new();
                if ids.len() > 100 {
                    return Err(DomainError::validation(
                        "at most 100 peer targets per ID list",
                    ));
                }
                for id in ids {
                    if !unique.insert(PublicId::parse(kind, id)?) {
                        return Err(DomainError::validation("duplicate peer target"));
                    }
                }
            }
        }
        for (key, settings) in self.interaction_handlers.iter().flatten() {
            if !valid_name(key, 32, false) || !settings.as_object().is_some_and(|o| o.is_empty()) {
                return Err(DomainError::validation(
                    "invalid integration name or interaction handler settings",
                ));
            }
        }
        if let Some(git) = &self.git_credentials {
            let ids = &git.repository_ids;
            if !valid_name(&git.integration, 32, false)
                || ids.len() > 500
                || ids.iter().any(|id| *id < 1)
                || ids.iter().collect::<BTreeSet<_>>().len() != ids.len()
            {
                return Err(DomainError::validation(
                    "invalid git integration or repository IDs",
                ));
            }
        }
        if self.max_subagents.is_some_and(|n| !positive_i32(n)) {
            return Err(DomainError::validation(
                "max_subagents must be between 1 and 2147483647",
            ));
        }
        for (key, sub) in self.subagents.iter_mut().flatten() {
            if !identifier(key)
                || sub.max_instances.is_some_and(|n| !positive_i32(n))
                || sub
                    .archive_after_idle_minutes
                    .is_some_and(|n| !positive_i32(n))
            {
                return Err(DomainError::validation(format!(
                    "invalid subagent name or quota '{key}'"
                )));
            }
            match (&*sub.kind, &mut sub.profile) {
                ("self", None) => {}
                ("profile", Some(name)) => *name = resource_name(name)?,
                _ => {
                    return Err(DomainError::validation(format!(
                        "subagent '{key}' must be self without a profile or profile with a name"
                    )));
                }
            }
        }
        Ok(())
    }
}
