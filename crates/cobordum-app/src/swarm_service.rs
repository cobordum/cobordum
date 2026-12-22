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
use crate::platform_service::{PlatformService, ProviderCredential};
use crate::secret_skill_memory_service::SecretSkillMemoryService;
use cobordum_domain::agent_config::{
    ConfigSourceFormat, DEFAULT_SUBAGENT_DEPTH, MemoryStoreAccess, PeerAgentsConfig,
};
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::events::{ContentBlock, ModelOutputStopReason};
use cobordum_domain::execution::{AgentActivityState, AgentState};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext};
use cobordum_domain::sandbox_contract::{SandboxIsolationMode, TaintLevel};
pub use cobordum_domain::swarm::SwarmRunOutcome;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<ModelOutputStopReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_state: Option<AgentActivityState>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_state: Option<AgentActivityState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<ModelOutputStopReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_response: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwarmRunReport {
    /// Absent on reports from older servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<SwarmRunOutcome>,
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
            self.secret_skill_memory
                .ensure_memory_store(
                    ctx,
                    org_id,
                    project_id,
                    &ms.name,
                    ms.description.as_deref().unwrap_or(""),
                    MemoryStoreAccess::ReadWrite,
                )
                .await?;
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
            // Distinct workflow keys can normalize to the same display text.
            // Retain a unique suffix for each profile even within one run.
            let namespaced_profile_name = format!(
                "swarm:{}:{}:{}",
                compiled_swarm.manifest.name,
                key,
                profile_id.uuid().simple()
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
            let agent_name = cobordum_domain::identity::generated_resource_name(
                &format!("{}:{}", compiled_swarm.manifest.name, key),
                profile_id,
            );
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
                    let &(dep_agent_id, _) = registered.get(dep).ok_or_else(|| {
                        DomainError::internal(format!(
                            "missing registered swarm dependency '{dep}'"
                        ))
                    })?;
                    let dep_rec = self.agent_runtime.get_agent_internal(dep_agent_id).await?;
                    let (dep_resp, outcome) =
                        self.agent_runtime.latest_turn_output(&dep_rec).await?;
                    if dep_rec.activity_state != AgentActivityState::Idle
                        || (dep_rec.turn_counter > 0
                            && outcome != Some(ModelOutputStopReason::EndTurn))
                    {
                        return Err(DomainError::new(
                            ErrorCode::StateTransitionConflict,
                            format!("swarm agent '{key}' requires completed dependency '{dep}'"),
                        ));
                    }
                    upstream_taint = upstream_taint.join(dep_rec.taint_level);
                    if !dep_resp.trim().is_empty() {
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

            // Read dependency outputs at the point of use and refresh each
            // report entry once after final settlement. This avoids rereading
            // every sibling's full history after every stage.
            let (invoked_tools, triggered_guardrails, latency_ms) = summary_opt
                .map(|s| (s.invoked_tools, s.triggered_guardrails, s.latency_ms))
                .unwrap_or_default();
            agent_results.push(SwarmAgentRunResult {
                key: key.clone(),
                agent_id,
                profile_id,
                role: compiled_agent.role.clone(),
                state: AgentState::Active,
                stop_reason: None,
                activity_state: None,
                final_response: String::new(),
                invoked_tools,
                triggered_guardrails,
                total_input_tokens: 0,
                total_output_tokens: 0,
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
        let mut outcome = SwarmRunOutcome::Completed;
        for a in settled_swarm_agents {
            all_swarm_agent_ids.insert(a.id.encode());
            if launched_set.contains(&a.root_agent_id)
                && let Some(parent_id) = a.parent_agent_id
            {
                let (response, reason) = self.agent_runtime.latest_turn_output(&a).await?;
                let status =
                    SwarmRunOutcome::classify(a.activity_state, a.turn_counter > 0, reason);
                outcome = outcome.max(status);
                spawned_subagents.push(SpawnedSubagentSummary {
                    id: a.id,
                    parent_agent_id: parent_id,
                    subagent_key: a.subagent_key,
                    name: a.name,
                    depth: a.depth,
                    state: a.state,
                    activity_state: Some(a.activity_state),
                    stop_reason: if status == SwarmRunOutcome::Paused {
                        None
                    } else {
                        reason
                    },
                    latest_response: (!response.is_empty()).then_some(response),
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
                total_input_tokens = total_input_tokens.saturating_add(inp);
                total_output_tokens = total_output_tokens.saturating_add(out);
                let entry = tokens_by_agent.entry(aid.to_owned()).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(inp);
                entry.1 = entry.1.saturating_add(out);
            }
        }

        // M3: Refresh every agent's final_response and exact token counts after full settlement.
        for res in &mut agent_results {
            let latest = self.agent_runtime.get_agent_internal(res.agent_id).await?;
            res.state = latest.state;
            res.activity_state = Some(latest.activity_state);
            (res.final_response, res.stop_reason) =
                self.agent_runtime.latest_turn_output(&latest).await?;
            let status = SwarmRunOutcome::classify(
                latest.activity_state,
                latest.turn_counter > 0,
                res.stop_reason,
            );
            outcome = outcome.max(status);
            if status == SwarmRunOutcome::Paused {
                res.stop_reason = None;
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
            outcome: Some(outcome),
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

        let (audit_action, audit_outcome) = match outcome {
            SwarmRunOutcome::Incomplete => ("swarm.incomplete", AuditOutcome::Failed),
            SwarmRunOutcome::Paused => ("swarm.paused", AuditOutcome::PendingApproval),
            SwarmRunOutcome::Completed => ("swarm.completed", AuditOutcome::Succeeded),
        };
        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Agent,
                audit_action,
                Some(compiled_swarm.effective_hash.clone()),
                audit_outcome,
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

        let credential = if raw_auth_kind == "none" {
            None
        } else {
            let variable = spec.api_key_env.as_deref();
            let (variable, value) = variable
                .and_then(|key| secret_env_values.get(key).map(|value| (key, value)))
                .filter(|(_, value)| !value.trim().is_empty())
                .ok_or_else(|| {
                    let hint = variable.unwrap_or("<api_key_env>");
                    DomainError::validation(format!(
                        "provider '{provider_name}' requires auth_kind '{raw_auth_kind}' but no credential was provided (set environment variable '{hint}' or pre-register the provider)"
                    ))
                })?;
            Some(ProviderCredential::Swarm {
                variable,
                value: value.clone(),
            })
        };
        self.platform
            .save_provider_with_credential(
                ctx,
                org_id,
                None,
                &serde_json::json!({
                    "name":provider_name, "api_format":api_format,
                    "api_variant":ModelApiVariant::Default, "base_url":spec.base_url,
                    "auth_kind":auth_kind,
                }),
                credential,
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
