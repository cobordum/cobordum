use crate::error::{DomainError, DomainResult};
use crate::permission::{ToolPermission, ToolPermissionMode};
use crate::public_id::PublicId;
use crate::tool_catalog;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const DEFAULT_SUBAGENT_DEPTH: u32 = 1;
pub const MAX_SUBAGENT_DEPTH: u32 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigSourceFormat {
    Yaml,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CacheRetention {
    None,
    #[default]
    Short,
    Long,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelReasoningConfig {
    pub effort: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentModelConfig {
    pub provider_config: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_max_output_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_retention: Option<CacheRetention>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<ModelReasoningConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineSourceConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_pool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env_overlay: BTreeMap<String, Option<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_env_overlay: BTreeMap<String, Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_machines: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_num_machines: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_after_idle_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_cpu: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_memory_mb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_provider_options_overlay: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConfigToolType {
    #[default]
    BuiltIn,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolConfigEntry {
    #[serde(rename = "type", default)]
    pub tool_type: ConfigToolType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<ToolPermission>,
    #[serde(default)]
    pub deferred: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_mode: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAuthConfig {
    #[serde(rename = "type")]
    pub auth_type: String, // bearer | oauth | sigv4
    pub secret_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpToolOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<ToolPermission>,
    #[serde(default)]
    pub deferred: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_mode: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerConfig {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<McpAuthConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<ToolPermission>,
    #[serde(default)]
    pub deferred: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_mode: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tools: BTreeMap<String, McpToolOverride>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryStoreAccess {
    Read,
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryStoreAttachment {
    pub name: String,
    pub access: MemoryStoreAccess,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubagentInstructionOverride {
    pub append: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubagentModelOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_config: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_max_output_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_retention: Option<CacheRetention>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<ModelReasoningConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubagentDefinition {
    #[serde(rename = "type")]
    pub kind: String, // profile | self
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<SubagentModelOverride>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruction: Option<SubagentInstructionOverride>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_instances: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_after_idle_minutes: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PeerAgentsConfig {
    #[serde(default)]
    pub all_project_agents: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agent_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agent_profile_ids: Vec<String>,
}

impl PeerAgentsConfig {
    pub fn has_peers(&self) -> bool {
        self.all_project_agents
            || !self.agent_ids.is_empty()
            || !self.agent_profile_ids.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitCredentialsConfig {
    pub integration: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repository_ids: Vec<i64>,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeModeConfig {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_allowed: Option<bool>,
}

/// Complete Cobordum v1 AgentConfig definition (`additionalProperties: false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfigDefinition {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub instruction: String,
    pub model: AgentModelConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_sources: Option<Vec<MachineSourceConfig>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<BTreeMap<String, ToolConfigEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<BTreeMap<String, McpServerConfig>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_stores: Option<Vec<MemoryStoreAttachment>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skills: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subagents: Option<BTreeMap<String, SubagentDefinition>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_subagents: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agents: Option<PeerAgentsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interaction_handlers: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_credentials: Option<GitCredentialsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_mode: Option<CodeModeConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledAgentConfig {
    pub definition: AgentConfigDefinition,
    pub effective_tools: BTreeMap<String, ToolConfigEntry>,
    pub effective_definition_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfigRecord {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub source: String,
    pub source_format: ConfigSourceFormat,
    pub effective_definition_hash: String,
    pub compiled: CompiledAgentConfig,
    pub created_at: DateTime<Utc>,
}

/// Parses, validates, injects Cobordum's exact implicit default tools, and computes canonical SHA-256 hash.
pub fn compile_agent_config(
    source: &str,
    format: ConfigSourceFormat,
) -> DomainResult<CompiledAgentConfig> {
    let def: AgentConfigDefinition = match format {
        ConfigSourceFormat::Yaml => serde_yaml::from_str(source)
            .map_err(|e| DomainError::validation(format!("invalid YAML agent config: {e}")))?,
        ConfigSourceFormat::Json => serde_json::from_str(source)
            .map_err(|e| DomainError::validation(format!("invalid JSON agent config: {e}")))?,
    };
    compile_agent_config_definition(def)
}

/// Validates an already-deserialized `AgentConfigDefinition`, injects Cobordum's implicit default tools,
/// and computes the canonical SHA-256 effective definition hash.
pub fn compile_agent_config_definition(
    mut def: AgentConfigDefinition,
) -> DomainResult<CompiledAgentConfig> {
    if let Some(v) = &def.version
        && v != "v1"
    {
        return Err(DomainError::validation(format!(
            "unsupported agent config version '{v}' (expected 'v1')"
        )));
    }
    def.instruction = def.instruction.trim().to_owned();
    if def.instruction.is_empty() {
        return Err(DomainError::validation("instruction cannot be empty"));
    }
    if def.model.provider_config.trim().is_empty() || def.model.name.trim().is_empty() {
        return Err(DomainError::validation(
            "model.provider_config and model.name are required",
        ));
    }
    if let Some(depth) = def.max_depth
        && !(1..=MAX_SUBAGENT_DEPTH).contains(&depth)
    {
        return Err(DomainError::validation(format!(
            "max_depth must be between 1 and {MAX_SUBAGENT_DEPTH}"
        )));
    }
    if let Some(subagents) = &def.subagents {
        for (key, sub) in subagents {
            if key.trim().is_empty() {
                return Err(DomainError::validation("subagent key cannot be empty"));
            }
            match sub.kind.as_str() {
                "self" => {}
                "profile" => {
                    if sub
                        .profile
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                    {
                        return Err(DomainError::validation(format!(
                            "subagent '{key}' of type 'profile' requires a non-empty profile"
                        )));
                    }
                }
                other => {
                    return Err(DomainError::validation(format!(
                        "subagent '{key}' has invalid type '{other}' (expected 'self' or 'profile')"
                    )));
                }
            }
            if let Some(model_override) = &sub.model {
                if let Some(provider_cfg) = &model_override.provider_config
                    && provider_cfg.trim().is_empty()
                {
                    return Err(DomainError::validation(format!(
                        "subagent '{key}' model.provider_config override cannot be empty"
                    )));
                }
                if let Some(model_name) = &model_override.name
                    && model_name.trim().is_empty()
                {
                    return Err(DomainError::validation(format!(
                        "subagent '{key}' model.name override cannot be empty"
                    )));
                }
            }
        }
    }
    let has_subagents = def.subagents.as_ref().is_some_and(|s| !s.is_empty());
    if def.max_subagents.is_some() && !has_subagents {
        return Err(DomainError::validation(
            "max_subagents cannot be set when subagents is empty",
        ));
    }

    // Validate machine_sources & env var rules (reject COBORDUM_* prefix)
    let mut has_machines = false;
    let mut has_pools = false;
    if let Some(sources) = &def.machine_sources {
        for ms in sources {
            has_machines = true;
            match (&ms.machine_name, &ms.machine_pool_name) {
                (Some(_), Some(_)) | (None, None) => {
                    return Err(DomainError::validation(
                        "each machine_source must specify exactly one of machine_name or machine_pool_name",
                    ));
                }
                (Some(_), None) => {
                    if ms.max_machines.is_some()
                        || ms.initial_num_machines.is_some()
                        || ms.delete_after_idle_minutes.is_some()
                        || ms.machine_cpu.is_some()
                        || ms.machine_memory_mb.is_some()
                    {
                        return Err(DomainError::validation(
                            "pool sizing fields are forbidden on BYO machine_name sources",
                        ));
                    }
                }
                (None, Some(_)) => {
                    has_pools = true;
                    let max_m = ms.max_machines.unwrap_or(1);
                    let init_m = ms
                        .initial_num_machines
                        .unwrap_or(if max_m == 0 { 0 } else { 1 });
                    if init_m > max_m {
                        return Err(DomainError::validation(
                            "initial_num_machines cannot exceed max_machines",
                        ));
                    }
                }
            }
            for k in ms
                .env_overlay
                .keys()
                .chain(ms.secret_env_overlay.keys())
            {
                validate_env_var_name(k)?;
            }
        }
    }

    // Validate explicit tools & compute effective tool map
    let mut effective_tools = def.tools.clone().unwrap_or_default();
    let mut any_deferred = false;
    for (name, entry) in &effective_tools {
        if name.starts_with("mcp__") {
            return Err(DomainError::validation(
                "tools map cannot contain mcp__ prefixed keys; configure under mcp:",
            ));
        }
        if let Some(perm) = &entry.permission {
            perm.validate(name)?;
        }
        if entry.tool_type == ConfigToolType::Custom {
            if name == "tool_search" || name == "call_deferred_tool" || name.starts_with("int__") {
                return Err(DomainError::validation(format!(
                    "custom tool cannot use reserved name '{name}'"
                )));
            }
            if entry
                .description
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            {
                return Err(DomainError::validation(format!(
                    "custom tool '{name}' requires a non-empty description"
                )));
            }
            if entry.input_schema.is_none() {
                return Err(DomainError::validation(format!(
                    "custom tool '{name}' requires input_schema"
                )));
            }
        }
        if entry.enabled.unwrap_or(true) && entry.deferred {
            if name == "tool_search" {
                return Err(DomainError::validation("tool_search cannot be deferred"));
            }
            any_deferred = true;
        }
    }

    if let Some(mcp_map) = &def.mcp {
        for srv in mcp_map.values() {
            if srv.default_enabled.unwrap_or(true) && srv.deferred {
                any_deferred = true;
            }
            for t in srv.tools.values() {
                if t.enabled.unwrap_or(srv.default_enabled.unwrap_or(true)) && t.deferred {
                    any_deferred = true;
                }
            }
        }
    }

    // Apply exact Cobordum implicit default tool injection rules (9 rules)
    let mut implicit = BTreeSet::new();
    if has_machines {
        for name in tool_catalog::MACHINE_TOOL_NAMES {
            implicit.insert(name);
        }
    }
    if has_pools {
        for name in tool_catalog::MACHINE_POOL_TOOL_NAMES {
            implicit.insert(name);
        }
    }
    if def.skills.as_ref().is_some_and(|s| !s.is_empty()) {
        implicit.insert("skill");
    }
    if def.git_credentials.is_some() {
        implicit.insert("list_github_repositories");
    }
    if has_subagents {
        implicit.insert("spawn_agent");
        implicit.insert("stop_agent");
    }
    if has_subagents || def.agents.as_ref().is_some_and(PeerAgentsConfig::has_peers) {
        implicit.insert("list_agents");
        implicit.insert("read_agent");
        implicit.insert("send_agent_message");
    }
    if def
        .memory_stores
        .as_ref()
        .is_some_and(|ms| ms.iter().any(|m| m.access == MemoryStoreAccess::ReadWrite))
    {
        implicit.insert("storage_write");
    }
    if any_deferred {
        if effective_tools
            .get("tool_search")
            .and_then(|t| t.enabled)
            == Some(false)
        {
            return Err(DomainError::validation(
                "tool_search cannot be disabled while deferred tools exist",
            ));
        }
        implicit.insert("tool_search");
    }
    let any_explicit_enabled = effective_tools
        .values()
        .any(|t| t.enabled.unwrap_or(true));
    if !implicit.is_empty()
        || def.mcp.as_ref().is_some_and(|m| !m.is_empty())
        || def.memory_stores.as_ref().is_some_and(|m| !m.is_empty())
        || any_explicit_enabled
    {
        implicit.insert("storage_list");
        implicit.insert("storage_read");
        implicit.insert("storage_search");
    }

    for name in implicit {
        effective_tools
            .entry(name.to_owned())
            .or_insert_with(|| ToolConfigEntry {
                tool_type: ConfigToolType::BuiltIn,
                enabled: Some(true),
                permission: Some(ToolPermission {
                    mode: ToolPermissionMode::AlwaysAllow,
                    parameters: serde_json::json!({}),
                }),
                deferred: false,
                code_mode: None,
                description: None,
                input_schema: None,
                timeout_seconds: None,
            });
    }

    let canonical_bytes = serde_json::to_vec(&(&def, &effective_tools))
        .map_err(|e| DomainError::internal(format!("canonical hash serialization failed: {e}")))?;
    let mut h = Sha256::new();
    h.update(&canonical_bytes);
    let hash = hex::encode(h.finalize());

    Ok(CompiledAgentConfig {
        definition: def,
        effective_tools,
        effective_definition_hash: hash,
    })
}

fn is_stripped_subagent_tool(name: &str) -> bool {
    name.starts_with("int__")
        || name == "list_interaction_handlers"
        || name == "set_interaction_handler"
        || name == "list_github_repositories"
}

const DEPTH_CAP_STRIPPED_TOOLS: [&str; 5] = [
    "spawn_agent",
    "stop_agent",
    "list_agents",
    "read_agent",
    "send_agent_message",
];

/// Derives child subagent config enforcing Cobordum's exact stripping & depth inheritance rules.
pub fn derive_subagent_config(
    base: &CompiledAgentConfig,
    sub: &SubagentDefinition,
    current_depth: u32,
) -> CompiledAgentConfig {
    let mut child = base.clone();
    child.definition.agents = None;
    child.definition.interaction_handlers = None;
    child.definition.git_credentials = None;
    if let Some(def_tools) = &mut child.definition.tools {
        def_tools.retain(|name, _| !is_stripped_subagent_tool(name));
    }
    child
        .effective_tools
        .retain(|name, _| !is_stripped_subagent_tool(name));

    let effective_max_depth = child
        .definition
        .max_depth
        .unwrap_or(DEFAULT_SUBAGENT_DEPTH)
        .min(MAX_SUBAGENT_DEPTH);
    if current_depth >= effective_max_depth {
        child.definition.subagents = None;
        child.definition.max_subagents = None;
        for tool in DEPTH_CAP_STRIPPED_TOOLS {
            if let Some(def_tools) = &mut child.definition.tools {
                def_tools.remove(tool);
            }
            child.effective_tools.remove(tool);
        }
    }

    if let Some(instr) = &sub.instruction
        && !instr.append.trim().is_empty()
    {
        child.definition.instruction = format!(
            "{}\n\n{}",
            child.definition.instruction.trim(),
            instr.append.trim()
        );
    }

    if let Some(m) = &sub.model {
        if let Some(p) = &m.provider_config
            && !p.trim().is_empty()
        {
            child.definition.model.provider_config = p.trim().to_owned();
        }
        if let Some(n) = &m.name
            && !n.trim().is_empty()
        {
            child.definition.model.name = n.trim().to_owned();
        }
        if m.context_window_tokens.is_some() {
            child.definition.model.context_window_tokens = m.context_window_tokens;
        }
        if m.default_max_output_tokens.is_some() {
            child.definition.model.default_max_output_tokens = m.default_max_output_tokens;
        }
        if m.cache_retention.is_some() {
            child.definition.model.cache_retention = m.cache_retention;
        }
        if m.reasoning.is_some() {
            child.definition.model.reasoning = m.reasoning.clone();
        }
    }

    let canonical_bytes =
        serde_json::to_vec(&(&child.definition, &child.effective_tools)).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(&canonical_bytes);
    child.effective_definition_hash = hex::encode(h.finalize());
    child
}

pub fn validate_env_var_name(name: &str) -> DomainResult<()> {
    if name.is_empty() || name.contains('=') || name.contains('\0') {
        return Err(DomainError::validation(format!(
            "invalid environment variable name '{name}'"
        )));
    }
    if name.to_ascii_uppercase().starts_with("COBORDUM_") {
        return Err(DomainError::validation(format!(
            "environment variable '{name}' uses reserved COBORDUM_ prefix"
        )));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn compiles_yaml_and_injects_implicit_tools() {
        let yaml = r#"
version: v1
instruction: "You are a helpful engineering agent."
model:
  provider_config: local-ollama
  name: inkling-2-mini:latest
machine_sources:
  - machine_pool_name: default-pool
memory_stores:
  - name: team-notes
    access: read_write
"#;
        let compiled = compile_agent_config(yaml, ConfigSourceFormat::Yaml).unwrap();
        assert!(compiled.effective_tools.contains_key("run_command"));
        assert!(compiled.effective_tools.contains_key("create_machine"));
        assert!(compiled.effective_tools.contains_key("storage_write"));
        assert!(compiled.effective_tools.contains_key("storage_read"));
    }

    #[test]
    fn validates_subagent_kind_and_profile() {
        let valid_yaml = r#"
version: v1
instruction: "Orchestrator"
model:
  provider_config: local-ollama
  name: qwen3:8b
subagents:
  helper:
    type: self
  specialist:
    type: profile
    profile: security-auditor
"#;
        let compiled = compile_agent_config(valid_yaml, ConfigSourceFormat::Yaml).unwrap();
        assert!(compiled.effective_tools.contains_key("spawn_agent"));
        assert!(compiled.effective_tools.contains_key("stop_agent"));
        assert!(compiled.effective_tools.contains_key("send_agent_message"));

        let missing_profile = r#"
version: v1
instruction: "Orchestrator"
model:
  provider_config: local-ollama
  name: qwen3:8b
subagents:
  specialist:
    type: profile
"#;
        assert!(compile_agent_config(missing_profile, ConfigSourceFormat::Yaml).is_err());

        let invalid_kind = r#"
version: v1
instruction: "Orchestrator"
model:
  provider_config: local-ollama
  name: qwen3:8b
subagents:
  specialist:
    type: remote
"#;
        assert!(compile_agent_config(invalid_kind, ConfigSourceFormat::Yaml).is_err());

        // Blank model override fields must be rejected
        let blank_model_name = r#"
version: v1
instruction: "Orchestrator"
model:
  provider_config: local-ollama
  name: qwen3:8b
subagents:
  helper:
    type: self
    model:
      name: "   "
"#;
        assert!(compile_agent_config(blank_model_name, ConfigSourceFormat::Yaml).is_err());

        let blank_provider_override = r#"
version: v1
instruction: "Orchestrator"
model:
  provider_config: local-ollama
  name: qwen3:8b
subagents:
  helper:
    type: self
    model:
      provider_config: ""
"#;
        assert!(compile_agent_config(blank_provider_override, ConfigSourceFormat::Yaml).is_err());
    }

    #[test]
    fn derive_subagent_strips_tools_from_definition_and_effective_and_survives_recompilation() {
        let parent_yaml = r#"
version: v1
instruction: "Parent orchestrator"
model:
  provider_config: local-ollama
  name: qwen3:8b
max_depth: 1
git_credentials:
  integration: github-prod
  read_only: true
agents:
  all_project_agents: true
tools:
  list_github_repositories:
    enabled: true
  list_interaction_handlers:
    enabled: true
  set_interaction_handler:
    enabled: true
  int__slack__post:
    enabled: true
  spawn_agent:
    enabled: true
  stop_agent:
    enabled: true
  list_agents:
    enabled: true
  read_agent:
    enabled: true
  send_agent_message:
    enabled: true
  get_current_time:
    enabled: true
subagents:
  worker:
    type: self
"#;
        let parent = compile_agent_config(parent_yaml, ConfigSourceFormat::Yaml).unwrap();
        let sub = parent
            .definition
            .subagents
            .as_ref()
            .unwrap()
            .get("worker")
            .unwrap()
            .clone();

        // Derive at depth == effective_max_depth (1 >= 1)
        let child = derive_subagent_config(&parent, &sub, 1);
        let recompiled = compile_agent_config_definition(child.definition.clone()).unwrap();

        let forbidden = [
            "list_github_repositories",
            "list_interaction_handlers",
            "set_interaction_handler",
            "int__slack__post",
            "spawn_agent",
            "stop_agent",
            "list_agents",
            "read_agent",
            "send_agent_message",
        ];
        for tool in forbidden {
            assert!(
                !child
                    .definition
                    .tools
                    .as_ref()
                    .unwrap()
                    .contains_key(tool),
                "expected '{tool}' to be stripped from child.definition.tools"
            );
            assert!(
                !child.effective_tools.contains_key(tool),
                "expected '{tool}' to be stripped from child.effective_tools"
            );
            assert!(
                !recompiled.effective_tools.contains_key(tool),
                "expected recompilation NOT to resurrect '{tool}'"
            );
        }
        assert!(recompiled.effective_tools.contains_key("get_current_time"));
    }

    #[test]
    fn derive_subagent_applies_partial_model_overrides_independently() {
        let parent_yaml = r#"
version: v1
instruction: "Parent"
model:
  provider_config: local-ollama
  name: qwen3:8b
subagents:
  only_name:
    type: self
    model:
      name: qwen3:32b
  only_provider:
    type: self
    model:
      provider_config: cloud-openai
"#;
        let parent = compile_agent_config(parent_yaml, ConfigSourceFormat::Yaml).unwrap();
        let subs = parent.definition.subagents.as_ref().unwrap();

        let child_name = derive_subagent_config(&parent, subs.get("only_name").unwrap(), 0);
        assert_eq!(child_name.definition.model.provider_config, "local-ollama");
        assert_eq!(child_name.definition.model.name, "qwen3:32b");

        let child_prov = derive_subagent_config(&parent, subs.get("only_provider").unwrap(), 0);
        assert_eq!(child_prov.definition.model.provider_config, "cloud-openai");
        assert_eq!(child_prov.definition.model.name, "qwen3:8b");
    }
}
