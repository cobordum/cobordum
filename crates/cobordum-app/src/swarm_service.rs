//! Declarative Multi-Agent Swarm Orchestration Service.
//!
//! Strict Hexagonal Purity: contains ZERO `std::env` or `std::fs` calls.
//! All external files and environment secret values are resolved by driving adapters
//! (CLI or HTTP) before calling `SwarmService::run_swarm`.

use crate::agent_runtime_service::{
    AgentRuntimeService, KIND_MODEL_PROVIDER, KIND_USAGE_RECORD, SwarmAgentLimits,
};
use crate::audit_service::AuditService;
use crate::context::AppDeps;
use crate::platform_service::PlatformService;
use crate::secret_skill_memory_service::SecretSkillMemoryService;
use cobordum_domain::agent_config::{
    ConfigSourceFormat, DEFAULT_SUBAGENT_DEPTH, MemoryStoreAccess, PeerAgentsConfig,
};
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::events::ContentBlock;
use cobordum_domain::execution::AgentState;
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext};
use cobordum_domain::sandbox_contract::{SandboxIsolationMode, TaintLevel};
use cobordum_domain::secret::{SecretKind, SecretOwnerKind};
use cobordum_domain::swarm::{CompiledSwarmManifest, SwarmProviderSpec, merge_sandbox_mode};
use cobordum_ports::model_provider::{ModelApiFormat, ModelApiVariant};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwarmAgentRunResult {
    pub key: String,
    pub agent_id: PublicId,
    pub profile_id: PublicId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    pub state: AgentState,
    pub final_response: String,
    pub invoked_tools: Vec<String>,
    pub triggered_guardrails: Vec<String>,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpawnedSubagentSummary {
    pub id: PublicId,
    pub parent_agent_id: PublicId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subagent_key: Option<String>,
    pub name: String,
    pub depth: u32,
    pub state: AgentState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_response: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwarmRunReport {
    pub swarm_name: String,
    pub effective_hash: String,
    pub entrypoint: String,
    pub execution_order: Vec<String>,
    pub agents: Vec<SwarmAgentRunResult>,
    pub spawned_subagents: Vec<SpawnedSubagentSummary>,
    pub entrypoint_response: String,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_latency_ms: u64,
}

#[derive(Clone)]
pub struct SwarmService {
    deps: Arc<AppDeps>,
    audit: AuditService,
    agent_runtime: AgentRuntimeService,
    secret_skill_memory: SecretSkillMemoryService,
    platform: PlatformService,
}

impl std::fmt::Debug for SwarmService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SwarmService").finish()
    }
}

impl SwarmService {
    pub fn new(
        deps: Arc<AppDeps>,
        audit: AuditService,
        agent_runtime: AgentRuntimeService,
        secret_skill_memory: SecretSkillMemoryService,
        platform: PlatformService,
    ) -> Self {
        Self {
            deps,
            audit,
            agent_runtime,
            secret_skill_memory,
            platform,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_swarm(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        compiled_swarm: &CompiledSwarmManifest,
        entrypoint_message: Option<&str>,
        secret_env_values: &BTreeMap<String, String>,
        sandbox_mode_override: Option<SandboxIsolationMode>,
    ) -> DomainResult<SwarmRunReport> {
        let swarm_start = Instant::now();
        let swarm_run_id = self.deps.ids.next_uuid();
        let run_short = &swarm_run_id.to_string()[..8];
        let swarm_limits = SwarmAgentLimits {
            swarm_run_id,
            max_total_agents: compiled_swarm.manifest.limits.max_total_agents,
            max_messages_per_agent: compiled_swarm.manifest.limits.max_messages_per_agent,
        };

        // 1. Authorization checks
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;

        // 2. Provision or reuse declared model providers (OrgManage required only when creating a new org provider)
        for (provider_name, provider_spec) in &compiled_swarm.manifest.providers {
            self.ensure_swarm_provider(
                ctx,
                org_id,
                provider_name,
                provider_spec,
                secret_env_values,
            )
            .await?;
        }

        // 3. Provision or reuse declared shared memory stores
        for ms in &compiled_swarm.manifest.memory_stores {
            if self
                .secret_skill_memory
                .get_memory_store_by_name(org_id, project_id, &ms.name)
                .await?
                .is_none()
            {
                self.secret_skill_memory
                    .create_memory_store(
                        ctx,
                        org_id,
                        project_id,
                        &ms.name,
                        ms.description.as_deref().unwrap_or(""),
                        MemoryStoreAccess::ReadWrite,
                    )
                    .await?;
            }
        }

        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Agent,
                "swarm.launched",
                Some(compiled_swarm.effective_hash.clone()),
                AuditOutcome::Allowed,
                Some("swarm_service"),
                serde_json::json!({
                    "swarm_run_id": swarm_run_id,
                    "swarm_name": compiled_swarm.manifest.name,
                    "entrypoint": compiled_swarm.entrypoint,
                    "execution_order": compiled_swarm.execution_order,
                    "agent_count": compiled_swarm.agents.len(),
                }),
            )
            .await;

        // 4. Pass 1: Pre-allocate AgentProfile IDs, create AgentConfigs & Profiles, AND pre-register
        //    ALL manifest root AgentRecords BEFORE running any turns (Round 2 H2 / H4).
        //    This guarantees:
        //      (a) All N manifest root agents count toward `limits.max_total_agents` & `MAX_SWARM_AGENTS`
        //          from the very first `spawn_agent` call, and
        //      (b) Forward/bidirectional `peers` & `all_peers` can immediately discover and message siblings.
        let mut preallocated_profiles: BTreeMap<String, PublicId> = BTreeMap::new();
        for key in &compiled_swarm.execution_order {
            preallocated_profiles.insert(key.clone(), PublicId::new(IdKind::AgentProfile));
        }

        let mut registered: BTreeMap<String, (PublicId, PublicId)> = BTreeMap::new();
        let mut launched_root_ids: Vec<PublicId> =
            Vec::with_capacity(compiled_swarm.execution_order.len());
        let max_depth_ceiling = compiled_swarm.manifest.limits.max_depth;

        for key in &compiled_swarm.execution_order {
            let compiled_agent = compiled_swarm.agents.get(key).ok_or_else(|| {
                DomainError::internal(format!("compiled swarm missing agent '{key}'"))
            })?;
            let profile_id = *preallocated_profiles.get(key).ok_or_else(|| {
                DomainError::internal(format!("missing preallocated profile id for '{key}'"))
            })?;

            let mut def = compiled_agent.compiled_config.definition.clone();

            // Enforce swarm limits.max_depth ceiling on any agent defining subagents.
            if def.subagents.as_ref().is_some_and(|s| !s.is_empty()) {
                let eff = def
                    .max_depth
                    .unwrap_or(DEFAULT_SUBAGENT_DEPTH)
                    .min(max_depth_ceiling);
                def.max_depth = Some(eff);
            }

            // H2: Strict cross-swarm isolation — NEVER set `all_project_agents = true`!
            // Wire ONLY sibling pre-allocated AgentProfile IDs from THIS swarm run into `agent_profile_ids`.
            if !compiled_agent.resolved_peers.is_empty() {
                let mut peer_profile_ids = Vec::with_capacity(compiled_agent.resolved_peers.len());
                for peer_key in &compiled_agent.resolved_peers {
                    if peer_key != key
                        && let Some(peer_profile_id) = preallocated_profiles.get(peer_key)
                    {
                        let encoded = peer_profile_id.encode();
                        if !peer_profile_ids.contains(&encoded) {
                            peer_profile_ids.push(encoded);
                        }
                    }
                }
                def.agents = Some(PeerAgentsConfig {
                    all_project_agents: false,
                    agent_ids: Vec::new(),
                    agent_profile_ids: peer_profile_ids,
                });
            }

            let cfg_src =
                serde_json::to_string(&def).map_err(|e| DomainError::internal(e.to_string()))?;
            let cfg_rec = self
                .agent_runtime
                .create_agent_config_internal(
                    org_id,
                    project_id,
                    &cfg_src,
                    ConfigSourceFormat::Json,
                )
                .await?;
            // M2: Namespace swarm profile names per run so repeated runs never collide.
            let namespaced_profile_name = format!(
                "swarm:{}:{}:{}",
                compiled_swarm.manifest.name, key, run_short
            );
            self.agent_runtime
                .create_agent_profile_with_id(
                    ctx,
                    org_id,
                    project_id,
                    profile_id,
                    &namespaced_profile_name,
                    compiled_agent.role.as_deref().unwrap_or(""),
                    cfg_rec.id,
                )
                .await?;

            // Round 2 H1: Upgrade-only sandbox mode merge — DualSandbox can NEVER be downgraded to Direct!
            let effective_sandbox =
                merge_sandbox_mode(sandbox_mode_override, compiled_agent.sandbox_mode);
            let agent_name = format!("{}:{}", compiled_swarm.manifest.name, key);
            let (agent_rec, _) = self
                .agent_runtime
                .launch_agent_with_swarm_limits(
                    ctx,
                    org_id,
                    project_id,
                    cfg_rec.id,
                    Some(profile_id),
                    Some(agent_name),
                    None,
                    effective_sandbox,
                    Some(swarm_limits),
                    false,
                )
                .await?;

            launched_root_ids.push(agent_rec.id);
            registered.insert(key.clone(), (agent_rec.id, profile_id));
        }

        // 5. Pass 2: Execute swarm agents in deterministic topological order with upstream taint propagation,
        //    hard timeout enforcement (cancelling all running agents on expiry), and post-settlement context refresh.
        let timeout_budget = Duration::from_secs(compiled_swarm.manifest.limits.timeout_seconds);
        let mut outputs_by_key: BTreeMap<String, String> = BTreeMap::new();
        let mut agent_results: Vec<SwarmAgentRunResult> =
            Vec::with_capacity(compiled_swarm.execution_order.len());

        for key in &compiled_swarm.execution_order {
            let elapsed = swarm_start.elapsed();
            if elapsed >= timeout_budget {
                self.agent_runtime
                    .cancel_swarm_agents(&launched_root_ids, Some(swarm_run_id), org_id, project_id)
                    .await;
                return Err(DomainError::new(
                    ErrorCode::ServiceUnavailable,
                    format!(
                        "swarm '{}' exceeded timeout of {}s",
                        compiled_swarm.manifest.name,
                        compiled_swarm.manifest.limits.timeout_seconds
                    ),
                ));
            }
            let remaining = timeout_budget.saturating_sub(elapsed);
            let compiled_agent = compiled_swarm.agents.get(key).ok_or_else(|| {
                DomainError::internal(format!("compiled swarm missing agent '{key}'"))
            })?;
            let (agent_id, profile_id) = *registered.get(key).ok_or_else(|| {
                DomainError::internal(format!("missing registered swarm agent '{key}'"))
            })?;

            // Round 2 C1: Fold monotonic high-water taint across all `depends_on` upstream agents!
            let mut upstream_taint = TaintLevel::Trusted;
            let mut prompt_parts: Vec<String> = Vec::new();
            if !compiled_agent.depends_on.is_empty() {
                let mut upstream_lines = Vec::new();
                for dep in &compiled_agent.depends_on {
                    if let Some(&(dep_agent_id, _)) = registered.get(dep)
                        && let Ok(dep_rec) =
                            self.agent_runtime.get_agent_internal(dep_agent_id).await
                    {
                        upstream_taint = upstream_taint.join(dep_rec.taint_level);
                    }
                    if let Some(dep_resp) = outputs_by_key.get(dep)
                        && !dep_resp.trim().is_empty()
                    {
                        upstream_lines.push(format!("- {dep}: {}", dep_resp.trim()));
                    }
                }
                if !upstream_lines.is_empty() {
                    prompt_parts.push(format!(
                        "[Upstream Swarm Context]\n{}",
                        upstream_lines.join("\n")
                    ));
                }
            }
            if let Some(init_msg) = &compiled_agent.initial_message
                && !init_msg.trim().is_empty()
            {
                prompt_parts.push(init_msg.trim().to_owned());
            }
            if key == &compiled_swarm.entrypoint
                && let Some(ep_msg) = entrypoint_message
                && !ep_msg.trim().is_empty()
            {
                prompt_parts.push(ep_msg.trim().to_owned());
            }

            let summary_opt = if !prompt_parts.is_empty() {
                let composed_prompt = prompt_parts.join("\n\n");
                let turn_fut = self.agent_runtime.enqueue_and_run_agent_turn(
                    agent_id,
                    vec![ContentBlock::Text {
                        text: composed_prompt,
                        metadata: None,
                    }],
                    Some(ctx.principal_id),
                    upstream_taint,
                    true,
                );
                match tokio::time::timeout(remaining, turn_fut).await {
                    Ok(res) => res?.1,
                    Err(_) => {
                        self.agent_runtime
                            .cancel_swarm_agents(
                                &launched_root_ids,
                                Some(swarm_run_id),
                                org_id,
                                project_id,
                            )
                            .await;
                        return Err(DomainError::new(
                            ErrorCode::ServiceUnavailable,
                            format!(
                                "swarm '{}' timed out during agent '{key}' execution ({}s)",
                                compiled_swarm.manifest.name,
                                compiled_swarm.manifest.limits.timeout_seconds
                            ),
                        ));
                    }
                }
            } else {
                None
            };

            // H5 / M3: Wait for fixed-point settlement across the entire swarm within remaining budget.
            let remaining_after = timeout_budget.saturating_sub(swarm_start.elapsed());
            self.agent_runtime
                .wait_for_agents_settled(
                    &launched_root_ids,
                    Some(swarm_run_id),
                    org_id,
                    project_id,
                    remaining_after,
                )
                .await?;

            // M3: Refresh post-settlement outputs so downstream `depends_on` stages always see latest responses.
            let refreshed = self.agent_runtime.get_agent_internal(agent_id).await?;
            let latest_post_settle = self
                .agent_runtime
                .get_agent_latest_response(refreshed.id)
                .await?
                .filter(|s| !s.is_empty());

            let (
                final_response,
                invoked_tools,
                triggered_guardrails,
                total_input_tokens,
                total_output_tokens,
                latency_ms,
            ) = if let Some(s) = summary_opt {
                (
                    latest_post_settle.unwrap_or(s.final_response),
                    s.invoked_tools,
                    s.triggered_guardrails,
                    s.total_input_tokens,
                    s.total_output_tokens,
                    s.latency_ms,
                )
            } else {
                (
                    latest_post_settle.unwrap_or_default(),
                    Vec::new(),
                    Vec::new(),
                    0,
                    0,
                    0,
                )
            };

            outputs_by_key.insert(key.clone(), final_response.clone());
            // Also refresh any sibling agent that may have answered async peer messages during this stage.
            for (sibling_key, &(sib_id, _)) in &registered {
                if sibling_key != key
                    && let Ok(Some(sib_resp)) =
                        self.agent_runtime.get_agent_latest_response(sib_id).await
                    && !sib_resp.is_empty()
                {
                    outputs_by_key.insert(sibling_key.clone(), sib_resp);
                }
            }

            agent_results.push(SwarmAgentRunResult {
                key: key.clone(),
                agent_id: refreshed.id,
                profile_id,
                role: compiled_agent.role.clone(),
                state: refreshed.state,
                final_response,
                invoked_tools,
                triggered_guardrails,
                total_input_tokens,
                total_output_tokens,
                latency_ms,
            });
        }

        // 6. H5: Final fixed-point settlement across all root agents and spawned subagents in this swarm.
        let remaining = timeout_budget.saturating_sub(swarm_start.elapsed());
        let settled_swarm_agents = self
            .agent_runtime
            .wait_for_agents_settled(
                &launched_root_ids,
                Some(swarm_run_id),
                org_id,
                project_id,
                remaining,
            )
            .await?;

        // Collect all agent IDs in this swarm (roots + spawned subagents) for M3 token aggregation.
        let mut all_swarm_agent_ids: BTreeSet<String> =
            launched_root_ids.iter().map(|id| id.encode()).collect();
        let launched_set: BTreeSet<PublicId> = launched_root_ids.iter().copied().collect();
        let mut spawned_subagents = Vec::new();
        for a in settled_swarm_agents {
            all_swarm_agent_ids.insert(a.id.encode());
            if launched_set.contains(&a.root_agent_id)
                && let Some(parent_id) = a.parent_agent_id
            {
                let latest_response = self
                    .agent_runtime
                    .get_agent_latest_response(a.id)
                    .await
                    .ok()
                    .flatten();
                spawned_subagents.push(SpawnedSubagentSummary {
                    id: a.id,
                    parent_agent_id: parent_id,
                    subagent_key: a.subagent_key,
                    name: a.name,
                    depth: a.depth,
                    state: a.state,
                    latest_response,
                });
            }
        }
        spawned_subagents.sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.name.cmp(&b.name)));

        // M3: Aggregate exact token usage across ALL root + peer + spawned subagent usage records.
        let usage_rows = self
            .deps
            .resources
            .list(
                KIND_USAGE_RECORD,
                Some(&org_id.encode()),
                Some(&project_id.encode()),
                None,
                false,
            )
            .await?;
        let mut tokens_by_agent: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        let mut total_input_tokens = 0u64;
        let mut total_output_tokens = 0u64;
        for row in usage_rows {
            let aid_opt = row.parent_id.as_deref().or_else(|| {
                row.payload
                    .get("agent_id")
                    .and_then(serde_json::Value::as_str)
            });
            if let Some(aid) = aid_opt
                && all_swarm_agent_ids.contains(aid)
            {
                let inp = row
                    .payload
                    .get("input_tokens_total")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let out = row
                    .payload
                    .get("output_tokens_total")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                total_input_tokens += inp;
                total_output_tokens += out;
                let entry = tokens_by_agent.entry(aid.to_owned()).or_insert((0, 0));
                entry.0 += inp;
                entry.1 += out;
            }
        }

        // M3: Refresh every agent's final_response and exact token counts after full settlement.
        for res in &mut agent_results {
            if let Ok(latest_rec) = self.agent_runtime.get_agent_internal(res.agent_id).await {
                res.state = latest_rec.state;
            }
            if let Ok(Some(resp)) = self
                .agent_runtime
                .get_agent_latest_response(res.agent_id)
                .await
                && !resp.is_empty()
            {
                res.final_response = resp;
            }
            if let Some(&(inp, out)) = tokens_by_agent.get(&res.agent_id.encode()) {
                res.total_input_tokens = inp;
                res.total_output_tokens = out;
            }
        }

        let entrypoint_response = agent_results
            .iter()
            .find(|r| r.key == compiled_swarm.entrypoint)
            .map(|r| r.final_response.clone())
            .unwrap_or_default();
        let total_latency_ms = swarm_start.elapsed().as_millis() as u64;

        let report = SwarmRunReport {
            swarm_name: compiled_swarm.manifest.name.clone(),
            effective_hash: compiled_swarm.effective_hash.clone(),
            entrypoint: compiled_swarm.entrypoint.clone(),
            execution_order: compiled_swarm.execution_order.clone(),
            agents: agent_results,
            spawned_subagents,
            entrypoint_response,
            total_input_tokens,
            total_output_tokens,
            total_latency_ms,
        };

        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Agent,
                "swarm.completed",
                Some(compiled_swarm.effective_hash.clone()),
                AuditOutcome::Succeeded,
                Some("swarm_service"),
                serde_json::json!({
                    "swarm_run_id": swarm_run_id,
                    "swarm_name": report.swarm_name,
                    "entrypoint": report.entrypoint,
                    "agent_count": report.agents.len(),
                    "subagent_count": report.spawned_subagents.len(),
                    "total_input_tokens": report.total_input_tokens,
                    "total_output_tokens": report.total_output_tokens,
                    "total_latency_ms": report.total_latency_ms,
                }),
            )
            .await;

        Ok(report)
    }

    async fn ensure_swarm_provider(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        provider_name: &str,
        spec: &SwarmProviderSpec,
        secret_env_values: &BTreeMap<String, String>,
    ) -> DomainResult<()> {
        if self
            .deps
            .resources
            .find_by_name(
                KIND_MODEL_PROVIDER,
                Some(&org_id.encode()),
                None,
                provider_name,
            )
            .await?
            .is_some()
        {
            return Ok(());
        }

        // Only require OrgManage when creating a new org-scoped model provider config.
        ctx.require_org(org_id, Action::OrgManage)?;

        // M2: Validate SSRF policy BEFORE creating any org secret!
        self.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(&spec.base_url, "model_provider")?;

        let api_format = parse_provider_api_format(&spec.api_format)?;
        let raw_auth_kind = spec.auth_kind.as_deref().unwrap_or("none");
        let auth_kind = match raw_auth_kind {
            "bearer" => "bearer_token",
            "api_key" => "api_key_header",
            "none" => "none",
            other => {
                return Err(DomainError::validation(format!(
                    "unsupported provider auth_kind '{other}'"
                )));
            }
        };

        let resolved_secret_val = spec
            .api_key_env
            .as_ref()
            .and_then(|env_var| secret_env_values.get(env_var))
            .filter(|v| !v.trim().is_empty());

        // M2: Refuse to create an authenticated provider without credentials.
        if raw_auth_kind != "none" && resolved_secret_val.is_none() {
            let env_hint = spec.api_key_env.as_deref().unwrap_or("<api_key_env>");
            return Err(DomainError::validation(format!(
                "provider '{provider_name}' requires auth_kind '{raw_auth_kind}' but no credential was provided (set environment variable '{env_hint}' or pre-register the provider)"
            )));
        }

        // M6: Only create & attach credential_secret_id when auth_kind != "none".
        let mut credential_secret_id = None;
        if raw_auth_kind != "none"
            && let (Some(env_var), Some(secret_val)) = (&spec.api_key_env, resolved_secret_val)
        {
            let mut payload = BTreeMap::new();
            payload.insert("value".to_owned(), secret_val.clone());
            let secret = self
                .secret_skill_memory
                .create_secret(
                    ctx,
                    org_id,
                    &format!("swarm-provider-{provider_name}"),
                    SecretKind::Generic,
                    SecretOwnerKind::Org,
                    None,
                    payload,
                    serde_json::json!({
                        "provider": provider_name,
                        "env_var": env_var,
                    }),
                )
                .await?;
            credential_secret_id = Some(secret.id);
        }

        self.platform
            .create_model_provider_config(
                ctx,
                org_id,
                provider_name,
                api_format,
                ModelApiVariant::Default,
                &spec.base_url,
                auth_kind,
                credential_secret_id,
            )
            .await?;

        Ok(())
    }
}

pub fn parse_provider_api_format(raw: &str) -> DomainResult<ModelApiFormat> {
    match raw.trim() {
        "ollama-native" => Ok(ModelApiFormat::OllamaNative),
        "openai-chat-completions" => Ok(ModelApiFormat::OpenaiChatCompletions),
        "openai-responses" => Ok(ModelApiFormat::OpenaiResponses),
        "anthropic-messages" => Ok(ModelApiFormat::AnthropicMessages),
        other => Err(DomainError::validation(format!(
            "unsupported api_format '{other}' (expected ollama-native, openai-chat-completions, openai-responses, or anthropic-messages)"
        ))),
    }
}
