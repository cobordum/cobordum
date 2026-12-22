//! Pure Hexagonal domain model for Cobordum multi-agent swarms and inter-agent governance.
//!
//! All functions in this module are 100% pure, deterministic, and side-effect free,
//! mirroring Cobordum's formal Z3 verification invariants.

use crate::agent_config::{
    AgentConfigDefinition, CompiledAgentConfig, ConfigSourceFormat, MAX_SUBAGENT_DEPTH,
    PeerAgentsConfig, compile_with_swarm_peers, validate_env_var_name,
};
use crate::error::{DomainError, DomainResult};
use crate::events::ModelOutputStopReason;
use crate::execution::AgentActivityState;
use crate::memory::validate_memory_store_name;
use crate::public_id::PublicId;
use crate::sandbox_contract::SandboxIsolationMode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use url::Url;

pub const MAX_SWARM_AGENTS: u32 = 64;
pub const DEFAULT_SWARM_MAX_AGENTS: u32 = 16;
pub const DEFAULT_SWARM_MAX_DEPTH: u32 = 2;
pub const MAX_SWARM_MESSAGES_PER_AGENT: u32 = 256;
pub const DEFAULT_SWARM_MAX_MESSAGES_PER_AGENT: u32 = 64;
pub const MAX_SWARM_TIMEOUT_SECONDS: u64 = 3600;
pub const DEFAULT_SWARM_TIMEOUT_SECONDS: u64 = 300;

/// Canonical `ModelApiFormat` wire names supported by `cobordum-ports::model_provider::ModelApiFormat`.
pub const SUPPORTED_PROVIDER_API_FORMATS: [&str; 4] = [
    "ollama-native",
    "openai-chat-completions",
    "openai-responses",
    "anthropic-messages",
];

/// Supported authentication kinds for declarative swarm provider specs.
pub const SUPPORTED_PROVIDER_AUTH_KINDS: [&str; 3] = ["none", "bearer", "api_key"];

fn default_swarm_max_agents() -> u32 {
    DEFAULT_SWARM_MAX_AGENTS
}

fn default_swarm_max_depth() -> u32 {
    DEFAULT_SWARM_MAX_DEPTH
}

fn default_swarm_max_messages_per_agent() -> u32 {
    DEFAULT_SWARM_MAX_MESSAGES_PER_AGENT
}

fn default_swarm_timeout_seconds() -> u64 {
    DEFAULT_SWARM_TIMEOUT_SECONDS
}

/// Ordered by severity for aggregation across roots and descendants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmRunOutcome {
    Completed,
    Paused,
    Incomplete,
}

impl SwarmRunOutcome {
    pub fn classify(
        activity: AgentActivityState,
        started: bool,
        reason: Option<ModelOutputStopReason>,
    ) -> Self {
        match activity {
            AgentActivityState::WaitingOnInteraction => Self::Paused,
            AgentActivityState::Idle if !started => Self::Completed,
            AgentActivityState::Idle | AgentActivityState::Archived
                if reason == Some(ModelOutputStopReason::EndTurn) =>
            {
                Self::Completed
            }
            _ => Self::Incomplete,
        }
    }
}

/// Declarative provider specification in a swarm manifest.
/// Never stores raw secrets: credentials must be referenced via `api_key_env`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmProviderSpec {
    pub api_format: String,
    pub base_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
}

/// Declarative shared memory store specification in a swarm manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmMemoryStoreSpec {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Resource and safety limits enforced across a swarm run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmLimits {
    #[serde(default = "default_swarm_max_agents")]
    pub max_total_agents: u32,
    #[serde(default = "default_swarm_max_depth")]
    pub max_depth: u32,
    #[serde(default = "default_swarm_max_messages_per_agent")]
    pub max_messages_per_agent: u32,
    #[serde(default = "default_swarm_timeout_seconds")]
    pub timeout_seconds: u64,
}

impl Default for SwarmLimits {
    fn default() -> Self {
        Self {
            max_total_agents: DEFAULT_SWARM_MAX_AGENTS,
            max_depth: DEFAULT_SWARM_MAX_DEPTH,
            max_messages_per_agent: DEFAULT_SWARM_MAX_MESSAGES_PER_AGENT,
            timeout_seconds: DEFAULT_SWARM_TIMEOUT_SECONDS,
        }
    }
}

/// Declarative specification of a single agent node inside a swarm manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmAgentSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<AgentConfigDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_message: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<String>,
    #[serde(default)]
    pub all_peers: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_mode: Option<SandboxIsolationMode>,
}

/// Declarative Cobordum v1 multi-agent swarm manifest (`additionalProperties: false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmManifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_mode: Option<SandboxIsolationMode>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub providers: BTreeMap<String, SwarmProviderSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory_stores: Vec<SwarmMemoryStoreSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub limits: SwarmLimits,
    pub agents: BTreeMap<String, SwarmAgentSpec>,
}

/// Validated and compiled swarm agent ready for orchestration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledSwarmAgent {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    pub compiled_config: CompiledAgentConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_message: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_peers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_mode: Option<SandboxIsolationMode>,
}

/// Fully validated, topologically ordered, and content-hashed swarm manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledSwarmManifest {
    pub manifest: SwarmManifest,
    pub agents: BTreeMap<String, CompiledSwarmAgent>,
    pub execution_order: Vec<String>,
    pub entrypoint: String,
    pub effective_hash: String,
}

/// Validates a relative `config_file` path without touching the filesystem.
fn validate_relative_config_path(agent_key: &str, raw: &str) -> DomainResult<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DomainError::validation(format!(
            "swarm agent '{agent_key}' config_file cannot be empty"
        )));
    }
    if trimmed.contains('\0') || trimmed.chars().any(char::is_control) {
        return Err(DomainError::validation(format!(
            "swarm agent '{agent_key}' config_file contains forbidden control characters"
        )));
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(DomainError::validation(format!(
            "swarm agent '{agent_key}' config_file must be a relative path, not absolute"
        )));
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(DomainError::validation(format!(
            "swarm agent '{agent_key}' config_file must be a relative path without drive prefix"
        )));
    }
    for segment in trimmed.split(['/', '\\']) {
        if segment == ".." {
            return Err(DomainError::validation(format!(
                "swarm agent '{agent_key}' config_file cannot contain '..' path traversal components"
            )));
        }
    }
    Ok(())
}

fn validate_provider_spec(name: &str, spec: &SwarmProviderSpec) -> DomainResult<()> {
    crate::identity::validate_provider_name(name)?;
    if !SUPPORTED_PROVIDER_API_FORMATS.contains(&spec.api_format.as_str()) {
        return Err(DomainError::validation(format!(
            "provider '{name}' has unsupported api_format '{}' (supported: {})",
            spec.api_format,
            SUPPORTED_PROVIDER_API_FORMATS.join(", ")
        )));
    }
    let base_url = spec.base_url.trim();
    if base_url.is_empty() {
        return Err(DomainError::validation(format!(
            "provider '{name}' base_url cannot be empty"
        )));
    }
    let parsed = Url::parse(base_url).map_err(|e| {
        DomainError::validation(format!("provider '{name}' has invalid base_url: {e}"))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || !parsed.has_host() {
        return Err(DomainError::validation(format!(
            "provider '{name}' base_url must use http:// or https:// with a valid host"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DomainError::validation(format!(
            "provider '{name}' base_url cannot contain embedded userinfo credentials"
        )));
    }
    if parsed.fragment().is_some() || parsed.query().is_some() {
        return Err(DomainError::validation(format!(
            "provider '{name}' base_url cannot contain a URL fragment or query"
        )));
    }
    let auth_kind = spec.auth_kind.as_deref().unwrap_or("none");
    if !SUPPORTED_PROVIDER_AUTH_KINDS.contains(&auth_kind) {
        return Err(DomainError::validation(format!(
            "provider '{name}' has unsupported auth_kind '{auth_kind}' (supported: {})",
            SUPPORTED_PROVIDER_AUTH_KINDS.join(", ")
        )));
    }
    if auth_kind == "none" && spec.api_key_env.is_some() {
        return Err(DomainError::validation(
            "provider cannot specify api_key_env when auth_kind is 'none'",
        ));
    }
    if let Some(env_name) = &spec.api_key_env {
        if env_name.chars().any(char::is_whitespace) {
            return Err(DomainError::validation(format!(
                "provider '{name}' api_key_env '{env_name}' cannot contain whitespace"
            )));
        }
        validate_env_var_name(env_name)?;
    }
    Ok(())
}

fn validate_limits(limits: &SwarmLimits) -> DomainResult<()> {
    if !(1..=MAX_SWARM_AGENTS).contains(&limits.max_total_agents) {
        return Err(DomainError::validation(format!(
            "limits.max_total_agents must be between 1 and {MAX_SWARM_AGENTS}"
        )));
    }
    if !(1..=MAX_SUBAGENT_DEPTH).contains(&limits.max_depth) {
        return Err(DomainError::validation(format!(
            "limits.max_depth must be between 1 and {MAX_SUBAGENT_DEPTH}"
        )));
    }
    if !(1..=MAX_SWARM_MESSAGES_PER_AGENT).contains(&limits.max_messages_per_agent) {
        return Err(DomainError::validation(format!(
            "limits.max_messages_per_agent must be between 1 and {MAX_SWARM_MESSAGES_PER_AGENT}"
        )));
    }
    if !(1..=MAX_SWARM_TIMEOUT_SECONDS).contains(&limits.timeout_seconds) {
        return Err(DomainError::validation(format!(
            "limits.timeout_seconds must be between 1 and {MAX_SWARM_TIMEOUT_SECONDS}"
        )));
    }
    Ok(())
}

/// Validates structural invariants of a `SwarmManifest` and returns the deterministic topological order.
fn validate_swarm_manifest_structure(manifest: &SwarmManifest) -> DomainResult<Vec<String>> {
    if let Some(v) = &manifest.version
        && v != "v1"
    {
        return Err(DomainError::validation(format!(
            "unsupported swarm manifest version '{v}' (expected 'v1')"
        )));
    }
    if manifest.name.trim().is_empty() {
        return Err(DomainError::validation(
            "swarm manifest name cannot be empty",
        ));
    }
    validate_limits(&manifest.limits)?;

    for (provider_name, provider_spec) in &manifest.providers {
        validate_provider_spec(provider_name, provider_spec)?;
    }

    let mut seen_stores = BTreeSet::new();
    for store in &manifest.memory_stores {
        validate_memory_store_name(&store.name)?;
        if !seen_stores.insert(store.name.as_str()) {
            return Err(DomainError::validation(format!(
                "duplicate memory store '{}' in swarm manifest",
                store.name
            )));
        }
    }

    if manifest.agents.is_empty() {
        return Err(DomainError::validation(
            "swarm manifest must define at least one agent",
        ));
    }
    if manifest.agents.len() > manifest.limits.max_total_agents as usize {
        return Err(DomainError::validation(format!(
            "swarm defines {} agents, exceeding limits.max_total_agents ({})",
            manifest.agents.len(),
            manifest.limits.max_total_agents
        )));
    }

    let mut deps_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (key, spec) in &manifest.agents {
        if key.trim().is_empty() {
            return Err(DomainError::validation("swarm agent key cannot be empty"));
        }
        match (&spec.config, &spec.config_file) {
            (Some(_), Some(_)) => {
                return Err(DomainError::validation(format!(
                    "swarm agent '{key}' cannot specify both inline config and config_file"
                )));
            }
            (None, None) => {
                return Err(DomainError::validation(format!(
                    "swarm agent '{key}' must specify either inline config or config_file"
                )));
            }
            (None, Some(path)) => {
                validate_relative_config_path(key, path)?;
            }
            (Some(_), None) => {}
        }

        for peer in &spec.peers {
            if peer == key {
                return Err(DomainError::validation(format!(
                    "swarm agent '{key}' cannot list itself in peers"
                )));
            }
            if !manifest.agents.contains_key(peer) {
                return Err(DomainError::validation(format!(
                    "swarm agent '{key}' references unknown peer '{peer}'"
                )));
            }
        }

        deps_map.insert(key.clone(), spec.depends_on.clone());
    }

    if let Some(ep) = &manifest.entrypoint
        && !manifest.agents.contains_key(ep)
    {
        return Err(DomainError::validation(format!(
            "swarm entrypoint '{ep}' does not match any defined agent"
        )));
    }

    validate_swarm_dag(&deps_map)
}

/// Validates a `depends_on` graph via deterministic Kahn's algorithm (`BTreeSet` ready queue).
/// Rejects unknown references, self-dependencies, and any cycle.
pub fn validate_swarm_dag(deps: &BTreeMap<String, Vec<String>>) -> DomainResult<Vec<String>> {
    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();

    for key in deps.keys() {
        in_degree.insert(key.as_str(), 0);
        dependents.insert(key.as_str(), BTreeSet::new());
    }

    for (agent, agent_deps) in deps {
        let mut unique_deps = BTreeSet::new();
        for dep in agent_deps {
            if dep == agent {
                return Err(DomainError::validation(format!(
                    "swarm agent '{agent}' cannot depend on itself"
                )));
            }
            if !deps.contains_key(dep) {
                return Err(DomainError::validation(format!(
                    "swarm agent '{agent}' depends on unknown agent '{dep}'"
                )));
            }
            if unique_deps.insert(dep.as_str()) {
                if let Some(deg) = in_degree.get_mut(agent.as_str()) {
                    *deg += 1;
                }
                if let Some(children) = dependents.get_mut(dep.as_str()) {
                    children.insert(agent.as_str());
                }
            }
        }
    }

    let mut ready: BTreeSet<&str> = in_degree
        .iter()
        .filter_map(|(&node, &deg)| (deg == 0).then_some(node))
        .collect();

    let mut order = Vec::with_capacity(deps.len());
    while let Some(next) = ready.pop_first() {
        order.push(next.to_owned());
        if let Some(children) = dependents.get(next) {
            for &child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(child);
                    }
                }
            }
        }
    }

    if order.len() != deps.len() {
        let cycle_nodes: Vec<&str> = in_degree
            .into_iter()
            .filter_map(|(node, deg)| (deg > 0).then_some(node))
            .collect();
        return Err(DomainError::validation(format!(
            "swarm depends_on graph contains a cycle involving: {}",
            cycle_nodes.join(", ")
        )));
    }

    Ok(order)
}

/// Parses and validates a raw YAML or JSON swarm manifest (structure, limits, path traversal,
/// mutual exclusivity of `config` vs `config_file`, peer references, and DAG acyclicity).
pub fn parse_swarm_manifest(
    source: &str,
    format: ConfigSourceFormat,
) -> DomainResult<SwarmManifest> {
    let manifest: SwarmManifest = match format {
        ConfigSourceFormat::Yaml => serde_yaml::from_str(source)
            .map_err(|e| DomainError::validation(format!("invalid YAML swarm manifest: {e}")))?,
        ConfigSourceFormat::Json => serde_json::from_str(source)
            .map_err(|e| DomainError::validation(format!("invalid JSON swarm manifest: {e}")))?,
    };
    validate_swarm_manifest_structure(&manifest)?;
    Ok(manifest)
}

/// Monotonic upgrade-only sandbox isolation merge: `DualSandbox` always dominates `Direct`.
pub const fn merge_sandbox_mode(
    a: Option<SandboxIsolationMode>,
    b: Option<SandboxIsolationMode>,
) -> Option<SandboxIsolationMode> {
    match (a, b) {
        (Some(SandboxIsolationMode::DualSandbox), _)
        | (_, Some(SandboxIsolationMode::DualSandbox)) => Some(SandboxIsolationMode::DualSandbox),
        (Some(mode), _) => Some(mode),
        (None, other) => other,
    }
}

/// Compiles a validated `SwarmManifest` together with any resolved external agent config files.
///
/// `resolved_external_configs` may be keyed by `config_file` path (preferred) or by agent key.
pub fn compile_swarm_manifest(
    manifest: SwarmManifest,
    resolved_external_configs: &BTreeMap<String, (String, ConfigSourceFormat)>,
) -> DomainResult<CompiledSwarmManifest> {
    let execution_order = validate_swarm_manifest_structure(&manifest)?;

    // Determine entrypoint: explicit, or unique terminal sink (last in execution_order), else error.
    let entrypoint = if let Some(ep) = &manifest.entrypoint {
        ep.clone()
    } else if manifest.agents.len() == 1 {
        execution_order.first().cloned().ok_or_else(|| {
            DomainError::validation("swarm manifest must define at least one agent")
        })?
    } else {
        let mut depended_upon: BTreeSet<&str> = BTreeSet::new();
        for spec in manifest.agents.values() {
            for dep in &spec.depends_on {
                depended_upon.insert(dep.as_str());
            }
        }
        let sinks: Vec<&str> = manifest
            .agents
            .keys()
            .map(String::as_str)
            .filter(|k| !depended_upon.contains(k))
            .collect();
        if sinks.len() == 1 {
            execution_order
                .last()
                .cloned()
                .ok_or_else(|| DomainError::validation("failed to resolve swarm entrypoint"))?
        } else {
            return Err(DomainError::validation(format!(
                "swarm has multiple terminal agents ({}) and no explicit entrypoint; set 'entrypoint' to disambiguate",
                sinks.join(", ")
            )));
        }
    };

    let mut compiled_agents = BTreeMap::new();
    for (key, spec) in &manifest.agents {
        let resolved_peers: Vec<String> = if spec.all_peers {
            manifest
                .agents
                .keys()
                .filter(|other| other.as_str() != key.as_str())
                .cloned()
                .collect()
        } else {
            let unique: BTreeSet<String> = spec
                .peers
                .iter()
                .filter(|other| other.as_str() != key.as_str())
                .cloned()
                .collect();
            unique.into_iter().collect()
        };

        let def: AgentConfigDefinition = if let Some(inline_def) = &spec.config {
            inline_def.clone()
        } else if let Some(config_file) = &spec.config_file {
            let (raw_source, fmt) = resolved_external_configs
                .get(config_file)
                .or_else(|| resolved_external_configs.get(key))
                .ok_or_else(|| {
                    DomainError::validation(format!(
                        "missing resolved external config '{config_file}' for swarm agent '{key}'"
                    ))
                })?;
            match fmt {
                ConfigSourceFormat::Yaml => serde_yaml::from_str(raw_source).map_err(|e| {
                    DomainError::validation(format!(
                        "invalid YAML external config '{config_file}' for swarm agent '{key}': {e}"
                    ))
                })?,
                ConfigSourceFormat::Json => serde_json::from_str(raw_source).map_err(|e| {
                    DomainError::validation(format!(
                        "invalid JSON external config '{config_file}' for swarm agent '{key}': {e}"
                    ))
                })?,
            }
        } else {
            return Err(DomainError::validation(format!(
                "swarm agent '{key}' must specify either inline config or config_file"
            )));
        };

        // A swarm-scoped binding supersedes any project-wide peer grant,
        // even in a one-member swarm where all_peers resolves to nobody.
        let peers =
            (spec.all_peers || !resolved_peers.is_empty()).then_some(resolved_peers.as_slice());
        let compiled_config = compile_with_swarm_peers(def, peers).map_err(|e| {
            DomainError::validation(format!("invalid agent config for swarm agent '{key}': {e}"))
        })?;

        compiled_agents.insert(
            key.clone(),
            CompiledSwarmAgent {
                key: key.clone(),
                role: spec.role.clone(),
                compiled_config,
                initial_message: spec.initial_message.clone(),
                depends_on: spec.depends_on.clone(),
                resolved_peers,
                sandbox_mode: merge_sandbox_mode(spec.sandbox_mode, manifest.sandbox_mode),
            },
        );
    }

    let canonical_bytes =
        serde_json::to_vec(&(&manifest, &compiled_agents, &execution_order, &entrypoint)).map_err(
            |e| DomainError::internal(format!("failed to hash compiled swarm manifest: {e}")),
        )?;
    let mut hasher = Sha256::new();
    hasher.update(&canonical_bytes);
    let effective_hash = hex::encode(hasher.finalize());

    Ok(CompiledSwarmManifest {
        manifest,
        agents: compiled_agents,
        execution_order,
        entrypoint,
        effective_hash,
    })
}

// ============================================================================
// Pure Inter-Agent Governance Functions (mirrored 1:1 in formal Z3 proofs)
// ============================================================================

/// Pure value projection of an agent's identity and lineage for governance decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentIdentityView {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub root_agent_id: PublicId,
    pub parent_agent_id: Option<PublicId>,
    pub agent_profile_id: Option<PublicId>,
    pub depth: u32,
    pub is_active: bool,
}

/// Inter-agent operations governed by tenant, lineage, and peer authorization policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterAgentAction {
    List,
    Read,
    SendMessage,
    Stop,
}

/// Relationship of a target agent relative to a caller agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRelation {
    SelfAgent,
    DirectChild,
    Descendant,
    AuthorizedPeer,
    Unauthorized,
}

/// Pure classifier of `target` relative to `caller` enforcing strict multi-tenant isolation.
pub fn classify_agent_relation(
    caller: &AgentIdentityView,
    target: &AgentIdentityView,
    caller_peers: Option<&PeerAgentsConfig>,
    target_is_descendant: bool,
) -> AgentRelation {
    if caller.org_id != target.org_id || caller.project_id != target.project_id {
        return AgentRelation::Unauthorized;
    }
    if caller.id == target.id {
        return AgentRelation::SelfAgent;
    }
    if target.parent_agent_id == Some(caller.id) {
        return AgentRelation::DirectChild;
    }
    if target_is_descendant && target.root_agent_id == caller.root_agent_id {
        return AgentRelation::Descendant;
    }
    if let Some(peers) = caller_peers {
        let target_id_encoded = target.id.encode();
        let profile_match = target.agent_profile_id.is_some_and(|pid| {
            let pid_encoded = pid.encode();
            peers.agent_profile_ids.iter().any(|p| p == &pid_encoded)
        });
        if peers.all_project_agents
            || peers.agent_ids.iter().any(|id| id == &target_id_encoded)
            || profile_match
        {
            return AgentRelation::AuthorizedPeer;
        }
    }
    AgentRelation::Unauthorized
}

/// Authorizes an inter-agent action according to Cobordum's strict governance lattice:
/// - Cross-org / cross-project is ALWAYS denied.
/// - `Stop` is ONLY permitted on `DirectChild | Descendant` (NEVER self, peer, or unauthorized).
/// - `Read` | `List` is permitted on `DirectChild | Descendant | AuthorizedPeer`.
/// - `SendMessage` requires `DirectChild | Descendant | AuthorizedPeer` AND `target.is_active == true`.
pub fn authorize_inter_agent_action(
    caller: &AgentIdentityView,
    target: &AgentIdentityView,
    caller_peers: Option<&PeerAgentsConfig>,
    target_is_descendant: bool,
    action: InterAgentAction,
) -> DomainResult<AgentRelation> {
    let relation = classify_agent_relation(caller, target, caller_peers, target_is_descendant);
    match action {
        InterAgentAction::Stop => match relation {
            AgentRelation::DirectChild | AgentRelation::Descendant => Ok(relation),
            AgentRelation::SelfAgent => Err(DomainError::forbidden(
                "agent cannot stop itself via stop_agent",
            )),
            AgentRelation::AuthorizedPeer => Err(DomainError::forbidden(
                "peer agents cannot stop each other; only an ancestor can stop a descendant",
            )),
            AgentRelation::Unauthorized => Err(DomainError::forbidden(
                "caller is not authorized to stop target agent",
            )),
        },
        InterAgentAction::Read | InterAgentAction::List => match relation {
            AgentRelation::DirectChild
            | AgentRelation::Descendant
            | AgentRelation::AuthorizedPeer => Ok(relation),
            AgentRelation::SelfAgent => Err(DomainError::forbidden(
                "cannot target self for inter-agent read/list action",
            )),
            AgentRelation::Unauthorized => Err(DomainError::forbidden(
                "caller is not authorized to access target agent",
            )),
        },
        InterAgentAction::SendMessage => match relation {
            AgentRelation::DirectChild
            | AgentRelation::Descendant
            | AgentRelation::AuthorizedPeer => {
                if !target.is_active {
                    return Err(DomainError::conflict(
                        "cannot send message to an inactive or archived agent",
                    ));
                }
                Ok(relation)
            }
            AgentRelation::SelfAgent => Err(DomainError::forbidden(
                "agent cannot send inter-agent message to itself",
            )),
            AgentRelation::Unauthorized => Err(DomainError::forbidden(
                "caller is not authorized to message target agent",
            )),
        },
    }
}

/// Inputs for deterministic subagent / swarm spawn admission checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnQuotaInput {
    pub caller_depth: u32,
    pub effective_max_depth: u32,
    pub active_children_total: u32,
    pub max_subagents: Option<u32>,
    pub active_children_for_key: u32,
    pub max_instances_for_key: Option<u32>,
    pub swarm_total_agents: u32,
    pub max_swarm_agents: u32,
}

/// Enforces hard upper bounds on subagent recursion depth, swarm cardinality, total children,
/// and per-subagent-key instance quotas.
pub fn check_spawn_quota(q: &SpawnQuotaInput) -> DomainResult<()> {
    let effective_max = q.effective_max_depth.min(MAX_SUBAGENT_DEPTH);
    if q.caller_depth >= effective_max {
        return Err(DomainError::forbidden(format!(
            "subagent depth limit reached (caller_depth={}, effective_max_depth={effective_max})",
            q.caller_depth
        )));
    }
    let effective_swarm_cap = q.max_swarm_agents.min(MAX_SWARM_AGENTS);
    if q.swarm_total_agents >= effective_swarm_cap {
        return Err(DomainError::forbidden(format!(
            "swarm agent limit reached (swarm_total_agents={}, max_swarm_agents={effective_swarm_cap})",
            q.swarm_total_agents
        )));
    }
    if let Some(max_sub) = q.max_subagents
        && q.active_children_total >= max_sub
    {
        return Err(DomainError::forbidden(format!(
            "max_subagents limit reached (active_children_total={}, max_subagents={max_sub})",
            q.active_children_total
        )));
    }
    if let Some(max_inst) = q.max_instances_for_key
        && q.active_children_for_key >= max_inst
    {
        return Err(DomainError::forbidden(format!(
            "max_instances limit reached (active_children_for_key={}, max_instances_for_key={max_inst})",
            q.active_children_for_key
        )));
    }
    Ok(())
}

/// Checks whether `target_id` is a strict descendant of `ancestor_id` using a parent lookup map.
/// Bounded by `MAX_SUBAGENT_DEPTH + 1` hops with a visited set to guarantee termination even on corrupted cycles.
pub fn is_descendant_of(
    ancestor_id: PublicId,
    target_id: PublicId,
    parent_map: &BTreeMap<PublicId, Option<PublicId>>,
) -> bool {
    if ancestor_id == target_id {
        return false;
    }
    let mut visited = BTreeSet::new();
    visited.insert(target_id);
    let mut current = target_id;
    for _ in 0..=(MAX_SUBAGENT_DEPTH as usize) {
        let Some(Some(parent)) = parent_map.get(&current) else {
            return false;
        };
        if *parent == ancestor_id {
            return true;
        }
        if !visited.insert(*parent) {
            return false;
        }
        current = *parent;
    }
    false
}

/// Collects all descendant agent IDs reachable from `root_id` via deterministic BFS with cycle protection.
/// Used for cascading `stop_agent(archive=true)`.
pub fn collect_descendant_ids(
    root_id: PublicId,
    agents: &[(PublicId, Option<PublicId>)],
) -> Vec<PublicId> {
    let mut children_by_parent: BTreeMap<PublicId, BTreeSet<PublicId>> = BTreeMap::new();
    for &(agent_id, parent_id) in agents {
        if let Some(pid) = parent_id {
            children_by_parent.entry(pid).or_default().insert(agent_id);
        }
    }

    let mut visited = BTreeSet::new();
    visited.insert(root_id);
    let mut queue = VecDeque::new();
    queue.push_back(root_id);
    let mut descendants = Vec::new();

    while let Some(current) = queue.pop_front() {
        if let Some(children) = children_by_parent.get(&current) {
            for &child in children {
                if visited.insert(child) {
                    descendants.push(child);
                    queue.push_back(child);
                }
            }
        }
    }

    descendants
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::public_id::IdKind;
    use proptest::prelude::*;
    use uuid::Uuid;

    fn sample_inline_swarm_yaml() -> &'static str {
        r#"
version: v1
name: code-review-swarm
description: Multi-agent research and review swarm
sandbox_mode: dual_sandbox
providers:
  local-ollama:
    api_format: ollama-native
    base_url: http://127.0.0.1:11434
    auth_kind: none
memory_stores:
  - name: shared-findings
    description: Shared workspace findings
limits:
  max_total_agents: 8
  max_depth: 3
  max_messages_per_agent: 32
  timeout_seconds: 180
agents:
  researcher:
    role: researcher
    config:
      version: v1
      instruction: "Gather facts and write them to shared-findings."
      model:
        provider_config: local-ollama
        name: qwen3:8b
      memory_stores:
        - name: shared-findings
          access: read_write
    initial_message: "Analyze the repository."
  reviewer:
    role: reviewer
    depends_on:
      - researcher
    peers:
      - researcher
    config:
      version: v1
      instruction: "Review findings from researcher."
      model:
        provider_config: local-ollama
        name: qwen3:8b
    initial_message: "Audit researcher output."
"#
    }

    fn make_id(kind: IdKind, seed: u128) -> PublicId {
        let non_zero = if seed == 0 { 1 } else { seed };
        PublicId::from_uuid(kind, Uuid::from_u128(non_zero)).unwrap()
    }

    fn sample_agent_view(
        id: PublicId,
        org_id: PublicId,
        project_id: PublicId,
        root_agent_id: PublicId,
        parent_agent_id: Option<PublicId>,
        depth: u32,
        is_active: bool,
    ) -> AgentIdentityView {
        AgentIdentityView {
            id,
            org_id,
            project_id,
            root_agent_id,
            parent_agent_id,
            agent_profile_id: None,
            depth,
            is_active,
        }
    }

    #[test]
    fn compiles_valid_inline_swarm_and_injects_peer_tools() {
        let manifest =
            parse_swarm_manifest(sample_inline_swarm_yaml(), ConfigSourceFormat::Yaml).unwrap();
        let compiled = compile_swarm_manifest(manifest, &BTreeMap::new()).unwrap();

        assert_eq!(compiled.execution_order, vec!["researcher", "reviewer"]);
        assert_eq!(compiled.entrypoint, "reviewer");
        assert_eq!(compiled.effective_hash.len(), 64);

        let reviewer = compiled.agents.get("reviewer").unwrap();
        assert_eq!(reviewer.resolved_peers, vec!["researcher"]);
        assert_eq!(
            reviewer.sandbox_mode,
            Some(SandboxIsolationMode::DualSandbox)
        );
        for tool in [
            "list_agents",
            "read_agent",
            "send_agent_message",
            "storage_list",
            "storage_read",
            "storage_search",
        ] {
            assert!(
                reviewer.compiled_config.effective_tools.contains_key(tool),
                "expected peer tool '{tool}' to be injected"
            );
        }
    }

    #[test]
    fn compiles_external_config_file_and_all_peers() {
        let swarm_yaml = r#"
version: v1
name: external-config-swarm
entrypoint: lead
agents:
  lead:
    all_peers: true
    config_file: agents/lead.yaml
  worker:
    depends_on: [lead]
    config_file: agents/worker.yaml
"#;
        let lead_cfg = r#"
version: v1
instruction: "Coordinate workers."
model:
  provider_config: local-ollama
  name: qwen3:8b
"#;
        let worker_cfg = r#"
version: v1
instruction: "Execute tasks."
model:
  provider_config: local-ollama
  name: qwen3:8b
"#;
        let manifest = parse_swarm_manifest(swarm_yaml, ConfigSourceFormat::Yaml).unwrap();
        let mut ext = BTreeMap::new();
        ext.insert(
            "agents/lead.yaml".to_owned(),
            (lead_cfg.to_owned(), ConfigSourceFormat::Yaml),
        );
        ext.insert(
            "agents/worker.yaml".to_owned(),
            (worker_cfg.to_owned(), ConfigSourceFormat::Yaml),
        );
        let compiled = compile_swarm_manifest(manifest, &ext).unwrap();
        assert_eq!(compiled.entrypoint, "lead");
        assert_eq!(compiled.execution_order, vec!["lead", "worker"]);
        let lead = compiled.agents.get("lead").unwrap();
        assert_eq!(lead.resolved_peers, vec!["worker"]);
        assert!(
            lead.compiled_config
                .effective_tools
                .contains_key("list_agents")
        );
        assert!(
            lead.compiled_config
                .effective_tools
                .contains_key("read_agent")
        );
        assert!(
            lead.compiled_config
                .effective_tools
                .contains_key("send_agent_message")
        );
        let lead_peers = lead.compiled_config.definition.agents.as_ref().unwrap();
        assert!(
            !lead_peers.all_project_agents,
            "all_peers must NOT set all_project_agents=true (cross-swarm isolation)"
        );
        assert_eq!(lead_peers.agent_ids, vec!["worker"]);
    }

    #[test]
    fn all_peers_in_a_singleton_swarm_does_not_inherit_project_wide_access() {
        let manifest = parse_swarm_manifest(
            r#"
version: v1
name: singleton
agents:
  only:
    all_peers: true
    config:
      instruction: "Lead"
      model: {provider_config: local, name: test}
      agents: {all_project_agents: true}
"#,
            ConfigSourceFormat::Yaml,
        )
        .unwrap();
        let compiled = compile_swarm_manifest(manifest, &BTreeMap::new()).unwrap();
        let only = &compiled.agents["only"];
        assert!(only.resolved_peers.is_empty());
        assert!(
            !only
                .compiled_config
                .definition
                .agents
                .as_ref()
                .unwrap()
                .has_peers()
        );
        assert!(
            !only
                .compiled_config
                .effective_tools
                .contains_key("list_agents")
        );
    }

    #[test]
    fn rejects_ambiguous_entrypoint_when_multiple_independent_agents() {
        let yaml = r#"
version: v1
name: ambiguous-swarm
agents:
  alpha:
    config:
      instruction: "Alpha agent."
      model: { provider_config: local-ollama, name: qwen3:8b }
  beta:
    config:
      instruction: "Beta agent."
      model: { provider_config: local-ollama, name: qwen3:8b }
"#;
        let manifest = parse_swarm_manifest(yaml, ConfigSourceFormat::Yaml).unwrap();
        let err = compile_swarm_manifest(manifest, &BTreeMap::new()).unwrap_err();
        assert!(err.message.contains("entrypoint"));
    }

    #[test]
    fn topological_ordering_is_deterministic_with_lexicographical_tie_breaking() {
        let mut deps = BTreeMap::new();
        deps.insert("z_root".to_owned(), vec![]);
        deps.insert("a_root".to_owned(), vec![]);
        deps.insert("m_mid".to_owned(), vec!["a_root".to_owned()]);
        deps.insert(
            "final".to_owned(),
            vec!["z_root".to_owned(), "m_mid".to_owned()],
        );

        let order = validate_swarm_dag(&deps).unwrap();
        assert_eq!(order, vec!["a_root", "m_mid", "z_root", "final"]);
    }

    #[test]
    fn rejects_self_2_cycle_and_3_cycle_dags() {
        // Self-cycle
        let mut self_dep = BTreeMap::new();
        self_dep.insert("a".to_owned(), vec!["a".to_owned()]);
        assert!(validate_swarm_dag(&self_dep).is_err());

        // 2-cycle
        let mut two_cycle = BTreeMap::new();
        two_cycle.insert("a".to_owned(), vec!["b".to_owned()]);
        two_cycle.insert("b".to_owned(), vec!["a".to_owned()]);
        assert!(validate_swarm_dag(&two_cycle).is_err());

        // 3-cycle
        let mut three_cycle = BTreeMap::new();
        three_cycle.insert("a".to_owned(), vec!["c".to_owned()]);
        three_cycle.insert("b".to_owned(), vec!["a".to_owned()]);
        three_cycle.insert("c".to_owned(), vec!["b".to_owned()]);
        assert!(validate_swarm_dag(&three_cycle).is_err());

        // Unknown dependency
        let mut unknown = BTreeMap::new();
        unknown.insert("a".to_owned(), vec!["ghost".to_owned()]);
        assert!(validate_swarm_dag(&unknown).is_err());
    }

    #[test]
    fn rejects_path_traversal_and_config_exclusivity_violations() {
        for bad_path in [
            "../secret.yaml",
            "agents/../../etc/passwd",
            "/etc/passwd",
            "\\windows\\system32\\cfg.yaml",
            "C:\\agents\\a.yaml",
        ] {
            let yaml = format!(
                r#"
name: bad-path-swarm
agents:
  a:
    config_file: "{bad_path}"
"#
            );
            assert!(
                parse_swarm_manifest(&yaml, ConfigSourceFormat::Yaml).is_err(),
                "expected path '{bad_path}' to be rejected"
            );
        }

        // Both config and config_file
        let both = r#"
name: both-cfg
agents:
  a:
    config_file: agents/a.yaml
    config:
      instruction: "hi"
      model: { provider_config: local-ollama, name: qwen3:8b }
"#;
        assert!(parse_swarm_manifest(both, ConfigSourceFormat::Yaml).is_err());

        // Neither config nor config_file
        let neither = r#"
name: neither-cfg
agents:
  a:
    role: worker
"#;
        assert!(parse_swarm_manifest(neither, ConfigSourceFormat::Yaml).is_err());
    }

    #[test]
    fn validates_provider_specs_and_limits() {
        let bad_format = r#"
name: bad-provider
providers:
  p1:
    api_format: invalid-format
    base_url: http://127.0.0.1:11434
agents:
  a:
    config:
      instruction: "hi"
      model: { provider_config: p1, name: m1 }
"#;
        assert!(parse_swarm_manifest(bad_format, ConfigSourceFormat::Yaml).is_err());

        let bad_env = r#"
name: bad-env
providers:
  p1:
    api_format: openai-responses
    base_url: https://api.openai.com/v1
    auth_kind: bearer
    api_key_env: COBORDUM_SECRET
agents:
  a:
    config:
      instruction: "hi"
      model: { provider_config: p1, name: gpt-5 }
"#;
        assert!(parse_swarm_manifest(bad_env, ConfigSourceFormat::Yaml).is_err());

        let bad_limits = r#"
name: bad-limits
limits:
  max_total_agents: 65
agents:
  a:
    config:
      instruction: "hi"
      model: { provider_config: local-ollama, name: qwen3:8b }
"#;
        assert!(parse_swarm_manifest(bad_limits, ConfigSourceFormat::Yaml).is_err());

        // Provider URL with embedded userinfo credentials must be rejected
        let userinfo_url = r#"
name: userinfo-provider
providers:
  p1:
    api_format: openai-responses
    base_url: https://user:secret@api.openai.com/v1
agents:
  a:
    config:
      instruction: "hi"
      model: { provider_config: p1, name: gpt-5 }
"#;
        assert!(parse_swarm_manifest(userinfo_url, ConfigSourceFormat::Yaml).is_err());

        // Provider URL with username-only userinfo must be rejected
        let username_only_url = r#"
name: username-provider
providers:
  p1:
    api_format: openai-responses
    base_url: https://admin@api.openai.com/v1
agents:
  a:
    config:
      instruction: "hi"
      model: { provider_config: p1, name: gpt-5 }
"#;
        assert!(parse_swarm_manifest(username_only_url, ConfigSourceFormat::Yaml).is_err());

        // Provider URL with fragment must be rejected
        let fragment_url = r#"
name: fragment-provider
providers:
  p1:
    api_format: openai-responses
    base_url: https://api.openai.com/v1#frag
agents:
  a:
    config:
      instruction: "hi"
      model: { provider_config: p1, name: gpt-5 }
"#;
        assert!(parse_swarm_manifest(fragment_url, ConfigSourceFormat::Yaml).is_err());

        // Contradictory auth_kind: none (explicit or omitted default) with api_key_env must be rejected
        let explicit_none_with_key = r#"
name: none-with-key
providers:
  p1:
    api_format: openai-responses
    base_url: https://api.openai.com/v1
    auth_kind: none
    api_key_env: OPENAI_API_KEY
agents:
  a:
    config:
      instruction: "hi"
      model: { provider_config: p1, name: gpt-5 }
"#;
        assert!(parse_swarm_manifest(explicit_none_with_key, ConfigSourceFormat::Yaml).is_err());

        let implicit_none_with_key = r#"
name: default-none-with-key
providers:
  p1:
    api_format: openai-responses
    base_url: https://api.openai.com/v1
    api_key_env: OPENAI_API_KEY
agents:
  a:
    config:
      instruction: "hi"
      model: { provider_config: p1, name: gpt-5 }
"#;
        assert!(parse_swarm_manifest(implicit_none_with_key, ConfigSourceFormat::Yaml).is_err());
    }

    #[test]
    fn merge_sandbox_mode_is_upgrade_only_and_prevents_downgrade() {
        use SandboxIsolationMode::{Direct, DualSandbox};

        assert_eq!(merge_sandbox_mode(None, None), None);
        assert_eq!(merge_sandbox_mode(Some(Direct), None), Some(Direct));
        assert_eq!(merge_sandbox_mode(None, Some(Direct)), Some(Direct));
        assert_eq!(merge_sandbox_mode(Some(Direct), Some(Direct)), Some(Direct));
        assert_eq!(
            merge_sandbox_mode(Some(Direct), Some(DualSandbox)),
            Some(DualSandbox)
        );
        assert_eq!(
            merge_sandbox_mode(Some(DualSandbox), Some(Direct)),
            Some(DualSandbox)
        );
        assert_eq!(
            merge_sandbox_mode(None, Some(DualSandbox)),
            Some(DualSandbox)
        );
        assert_eq!(
            merge_sandbox_mode(Some(DualSandbox), None),
            Some(DualSandbox)
        );

        let yaml = r#"
version: v1
name: dual-sandbox-swarm
sandbox_mode: dual_sandbox
agents:
  attempted_downgrade:
    sandbox_mode: direct
    config:
      instruction: "Try to run direct."
      model: { provider_config: local-ollama, name: qwen3:8b }
"#;
        let manifest = parse_swarm_manifest(yaml, ConfigSourceFormat::Yaml).unwrap();
        let compiled = compile_swarm_manifest(manifest, &BTreeMap::new()).unwrap();
        let agent = compiled.agents.get("attempted_downgrade").unwrap();
        assert_eq!(agent.sandbox_mode, Some(DualSandbox));
    }

    #[test]
    fn check_spawn_quota_enforces_all_boundaries() {
        let base = SpawnQuotaInput {
            caller_depth: 1,
            effective_max_depth: 2,
            active_children_total: 1,
            max_subagents: Some(2),
            active_children_for_key: 0,
            max_instances_for_key: Some(1),
            swarm_total_agents: 3,
            max_swarm_agents: 4,
        };
        assert!(check_spawn_quota(&base).is_ok());

        // Depth reached
        let mut q = base.clone();
        q.caller_depth = 2;
        assert!(check_spawn_quota(&q).is_err());

        // Hard ceiling on MAX_SUBAGENT_DEPTH even when effective_max_depth > MAX_SUBAGENT_DEPTH
        let mut q = base.clone();
        q.caller_depth = MAX_SUBAGENT_DEPTH;
        q.effective_max_depth = MAX_SUBAGENT_DEPTH + 10;
        assert!(check_spawn_quota(&q).is_err());

        // Swarm total reached
        let mut q = base.clone();
        q.swarm_total_agents = 4;
        assert!(check_spawn_quota(&q).is_err());

        // Hard ceiling on MAX_SWARM_AGENTS
        let mut q = base.clone();
        q.swarm_total_agents = MAX_SWARM_AGENTS;
        q.max_swarm_agents = MAX_SWARM_AGENTS + 50;
        assert!(check_spawn_quota(&q).is_err());

        // max_subagents reached
        let mut q = base.clone();
        q.active_children_total = 2;
        assert!(check_spawn_quota(&q).is_err());

        // max_instances_for_key reached
        let mut q = base;
        q.active_children_for_key = 1;
        assert!(check_spawn_quota(&q).is_err());
    }

    #[test]
    fn inter_agent_authorization_enforces_tenant_and_stop_invariants() {
        let org1 = make_id(IdKind::Organization, 1);
        let org2 = make_id(IdKind::Organization, 2);
        let proj1 = make_id(IdKind::Project, 10);
        let proj2 = make_id(IdKind::Project, 20);
        let root = make_id(IdKind::Agent, 100);
        let child = make_id(IdKind::Agent, 101);
        let grandchild = make_id(IdKind::Agent, 102);
        let peer = make_id(IdKind::Agent, 200);

        let root_view = sample_agent_view(root, org1, proj1, root, None, 0, true);
        let child_view = sample_agent_view(child, org1, proj1, root, Some(root), 1, true);
        let grandchild_view =
            sample_agent_view(grandchild, org1, proj1, root, Some(child), 2, true);
        let peer_view = sample_agent_view(peer, org1, proj1, peer, None, 0, true);
        let cross_org_view = sample_agent_view(peer, org2, proj1, peer, None, 0, true);
        let cross_proj_view = sample_agent_view(peer, org1, proj2, peer, None, 0, true);
        let archived_child = sample_agent_view(child, org1, proj1, root, Some(root), 1, false);

        let all_peers = PeerAgentsConfig {
            all_project_agents: true,
            agent_ids: vec![peer.encode()],
            agent_profile_ids: vec![],
        };

        // Direct child & descendant can be stopped
        assert_eq!(
            authorize_inter_agent_action(
                &root_view,
                &child_view,
                None,
                true,
                InterAgentAction::Stop
            )
            .unwrap(),
            AgentRelation::DirectChild
        );
        assert_eq!(
            authorize_inter_agent_action(
                &root_view,
                &grandchild_view,
                None,
                true,
                InterAgentAction::Stop
            )
            .unwrap(),
            AgentRelation::Descendant
        );

        // Self cannot be stopped
        assert!(
            authorize_inter_agent_action(
                &root_view,
                &root_view,
                Some(&all_peers),
                false,
                InterAgentAction::Stop
            )
            .is_err()
        );

        // Authorized peer can Read/List/SendMessage, NEVER Stop
        assert_eq!(
            authorize_inter_agent_action(
                &root_view,
                &peer_view,
                Some(&all_peers),
                false,
                InterAgentAction::Read
            )
            .unwrap(),
            AgentRelation::AuthorizedPeer
        );
        assert_eq!(
            authorize_inter_agent_action(
                &root_view,
                &peer_view,
                Some(&all_peers),
                false,
                InterAgentAction::SendMessage
            )
            .unwrap(),
            AgentRelation::AuthorizedPeer
        );
        assert!(
            authorize_inter_agent_action(
                &root_view,
                &peer_view,
                Some(&all_peers),
                false,
                InterAgentAction::Stop
            )
            .is_err()
        );

        // Cross-org and cross-project ALWAYS rejected even with all_project_agents=true
        for action in [
            InterAgentAction::List,
            InterAgentAction::Read,
            InterAgentAction::SendMessage,
            InterAgentAction::Stop,
        ] {
            assert!(
                authorize_inter_agent_action(
                    &root_view,
                    &cross_org_view,
                    Some(&all_peers),
                    true,
                    action
                )
                .is_err()
            );
            assert!(
                authorize_inter_agent_action(
                    &root_view,
                    &cross_proj_view,
                    Some(&all_peers),
                    true,
                    action
                )
                .is_err()
            );
        }

        // Archived child cannot receive messages, though can be read
        assert!(
            authorize_inter_agent_action(
                &root_view,
                &archived_child,
                None,
                true,
                InterAgentAction::SendMessage
            )
            .is_err()
        );
        assert!(
            authorize_inter_agent_action(
                &root_view,
                &archived_child,
                None,
                true,
                InterAgentAction::Read
            )
            .is_ok()
        );
    }

    #[test]
    fn descendant_queries_and_cascade_collect_handle_trees_and_corrupted_cycles() {
        let r = make_id(IdKind::Agent, 1);
        let c1 = make_id(IdKind::Agent, 2);
        let c2 = make_id(IdKind::Agent, 3);
        let gc1 = make_id(IdKind::Agent, 4);
        let unrelated = make_id(IdKind::Agent, 5);

        let mut parent_map = BTreeMap::new();
        parent_map.insert(r, None);
        parent_map.insert(c1, Some(r));
        parent_map.insert(c2, Some(r));
        parent_map.insert(gc1, Some(c1));
        parent_map.insert(unrelated, None);

        assert!(is_descendant_of(r, c1, &parent_map));
        assert!(is_descendant_of(r, gc1, &parent_map));
        assert!(!is_descendant_of(r, r, &parent_map));
        assert!(!is_descendant_of(c1, c2, &parent_map));
        assert!(!is_descendant_of(r, unrelated, &parent_map));

        let agents = vec![
            (gc1, Some(c1)),
            (c2, Some(r)),
            (r, None),
            (c1, Some(r)),
            (unrelated, None),
        ];
        let collected = collect_descendant_ids(r, &agents);
        assert_eq!(collected.len(), 3);
        assert!(collected.contains(&c1));
        assert!(collected.contains(&c2));
        assert!(collected.contains(&gc1));
        assert!(!collected.contains(&r));
        assert!(!collected.contains(&unrelated));

        // Corrupted cycle terminates safely
        let cyc_a = make_id(IdKind::Agent, 50);
        let cyc_b = make_id(IdKind::Agent, 51);
        let mut cyclic_map = BTreeMap::new();
        cyclic_map.insert(cyc_a, Some(cyc_b));
        cyclic_map.insert(cyc_b, Some(cyc_a));
        assert!(!is_descendant_of(r, cyc_a, &cyclic_map));
        let cyc_desc = collect_descendant_ids(cyc_a, &[(cyc_a, Some(cyc_b)), (cyc_b, Some(cyc_a))]);
        assert_eq!(cyc_desc, vec![cyc_b]);
    }

    proptest! {
        #[test]
        fn prop_cross_tenant_is_always_unauthorized(
            org_a in 1u128..100,
            org_b in 1u128..100,
            proj_a in 1u128..100,
            proj_b in 1u128..100,
            is_desc in any::<bool>(),
            all_proj in any::<bool>(),
            is_active in any::<bool>(),
            action_idx in 0usize..4,
        ) {
            prop_assume!(org_a != org_b || proj_a != proj_b);
            let caller_id = make_id(IdKind::Agent, 1);
            let target_id = make_id(IdKind::Agent, 2);
            let caller = sample_agent_view(
                caller_id,
                make_id(IdKind::Organization, org_a),
                make_id(IdKind::Project, proj_a),
                caller_id,
                None,
                0,
                true,
            );
            let target = sample_agent_view(
                target_id,
                make_id(IdKind::Organization, org_b),
                make_id(IdKind::Project, proj_b),
                caller_id,
                Some(caller_id),
                1,
                is_active,
            );
            let peers = PeerAgentsConfig {
                all_project_agents: all_proj,
                agent_ids: vec![target_id.encode()],
                agent_profile_ids: vec![],
            };
            let action = [
                InterAgentAction::List,
                InterAgentAction::Read,
                InterAgentAction::SendMessage,
                InterAgentAction::Stop,
            ][action_idx];

            prop_assert_eq!(
                classify_agent_relation(&caller, &target, Some(&peers), is_desc),
                AgentRelation::Unauthorized
            );
            prop_assert!(
                authorize_inter_agent_action(&caller, &target, Some(&peers), is_desc, action).is_err()
            );
        }

        #[test]
        fn prop_stop_only_allows_direct_child_or_descendant(
            same_id in any::<bool>(),
            is_direct_child in any::<bool>(),
            same_root in any::<bool>(),
            is_desc in any::<bool>(),
            all_peers in any::<bool>(),
        ) {
            let org = make_id(IdKind::Organization, 1);
            let proj = make_id(IdKind::Project, 1);
            let caller_id = make_id(IdKind::Agent, 10);
            let target_id = if same_id { caller_id } else { make_id(IdKind::Agent, 20) };
            let caller_root = make_id(IdKind::Agent, 10);
            let target_root = if same_root { caller_root } else { make_id(IdKind::Agent, 99) };
            let target_parent = if is_direct_child { Some(caller_id) } else { None };

            let caller = sample_agent_view(caller_id, org, proj, caller_root, None, 0, true);
            let target = sample_agent_view(target_id, org, proj, target_root, target_parent, 1, true);
            let peers = PeerAgentsConfig {
                all_project_agents: all_peers,
                agent_ids: vec![target_id.encode()],
                agent_profile_ids: vec![],
            };

            let res = authorize_inter_agent_action(
                &caller,
                &target,
                Some(&peers),
                is_desc,
                InterAgentAction::Stop,
            );
            match res {
                Ok(rel) => {
                    prop_assert!(matches!(rel, AgentRelation::DirectChild | AgentRelation::Descendant));
                    prop_assert!(!same_id);
                }
                Err(_) => {
                    let rel = classify_agent_relation(&caller, &target, Some(&peers), is_desc);
                    prop_assert!(!matches!(rel, AgentRelation::DirectChild | AgentRelation::Descendant));
                }
            }
        }

        #[test]
        fn prop_spawn_quota_never_exceeds_hard_bounds(
            caller_depth in 0u32..20,
            effective_max_depth in 0u32..20,
            active_children_total in 0u32..20,
            max_subagents in prop::option::of(0u32..20),
            active_children_for_key in 0u32..20,
            max_instances_for_key in prop::option::of(0u32..20),
            swarm_total_agents in 0u32..100,
            max_swarm_agents in 0u32..100,
        ) {
            let q = SpawnQuotaInput {
                caller_depth,
                effective_max_depth,
                active_children_total,
                max_subagents,
                active_children_for_key,
                max_instances_for_key,
                swarm_total_agents,
                max_swarm_agents,
            };
            if check_spawn_quota(&q).is_ok() {
                prop_assert!(caller_depth < MAX_SUBAGENT_DEPTH);
                prop_assert!(caller_depth < effective_max_depth);
                prop_assert!(swarm_total_agents < MAX_SWARM_AGENTS);
                prop_assert!(swarm_total_agents < max_swarm_agents);
                if let Some(m) = max_subagents {
                    prop_assert!(active_children_total < m);
                }
                if let Some(m) = max_instances_for_key {
                    prop_assert!(active_children_for_key < m);
                }
            }
        }

        #[test]
        fn prop_dag_topological_order_respects_all_edges_and_rejects_cycles(
            n in 1usize..8,
            edges in prop::collection::vec((0usize..8, 0usize..8), 0..20),
        ) {
            let names: Vec<String> = (0..n).map(|i| format!("n{i}")).collect();
            let mut deps: BTreeMap<String, Vec<String>> = names
                .iter()
                .map(|name| (name.clone(), Vec::new()))
                .collect();
            for (from, to) in edges {
                let u = from % n;
                let v = to % n;
                if let Some(list) = deps.get_mut(&names[u]) {
                    list.push(names[v].clone());
                }
            }

            if let Ok(order) = validate_swarm_dag(&deps) {
                prop_assert_eq!(order.len(), n);
                let pos: BTreeMap<&str, usize> = order
                    .iter()
                    .enumerate()
                    .map(|(idx, name)| (name.as_str(), idx))
                    .collect();
                for (agent, agent_deps) in &deps {
                    let agent_pos = *pos.get(agent.as_str()).unwrap();
                    for dep in agent_deps {
                        let dep_pos = *pos.get(dep.as_str()).unwrap();
                        prop_assert!(dep_pos < agent_pos);
                    }
                }
            }
        }
    }
}
