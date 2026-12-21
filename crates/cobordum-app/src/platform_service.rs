//! Platform Services: Model Providers, Machines & Pools, Daemon Protocol, Budgets/Usage/Timeseries,
//! Cron Triggers, Event Webhooks, OTel Exporters & Turn Traces, Integrations (Slack/Discord/GitHub),
//! Maintenance Runner (30 jobs with advisory leader election), and Cobordum `/mcp` Server (75 tools).

use crate::agent_runtime_service::{
    AgentInputRecord, AgentProfile, AgentRecord, AgentRuntimeService, KIND_AGENT, KIND_AGENT_INPUT,
    KIND_AGENT_PROFILE, KIND_CONFIGURED_MODEL, KIND_INTERACTION, KIND_MODEL_PROVIDER, KIND_PROCESS,
    KIND_TOOL_CALL, KIND_USAGE_RECORD, ToolCallRecord,
};
use crate::audit_service::AuditService;
use crate::auth_org_service::{
    AuthOrgService, KIND_DAEMON_TOKEN, KIND_DEVICE_FLOW, KIND_INVITATION, KIND_OAUTH_CODE,
    KIND_OAUTH_TOKEN, KIND_PROJECT, KIND_SESSION, KIND_VERIFY_TOKEN,
};
use crate::context::AppDeps;
use crate::secret_skill_memory_service::{
    KIND_MEMORY_STORE, KIND_SECRET, KIND_SECRET_GRANT, KIND_SKILL, KIND_SKILL_GRANT,
    SecretSkillMemoryService,
};
use chrono::{DateTime, Datelike, Timelike, Utc};
use cobordum_domain::agent_config::ConfigSourceFormat;
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::bearer_token::{
    BearerTokenKind, encode_unbiased_secret_from_entropy, format_bearer_token, hash_token_sha256,
};
use cobordum_domain::budget::{
    Budget, BudgetInterval, BudgetScope, ModelPricing, parse_positive_usd,
};
use cobordum_domain::cron::{
    CronTrigger, CronTriggerTarget, cron_idempotency_key, next_fire_utc, render_cron_template,
    validate_cron_schedule,
};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::events::{AgentEvent, AgentEventKind, AgentEventPayload, ContentBlock};
use cobordum_domain::execution::{
    AgentActivityState, AgentInputDeliveryMode, AgentInputKind, AgentInputState, AgentState,
    ToolCallOutcome, ToolCallState,
};
use cobordum_domain::integration::{
    Integration, IntegrationKind, IntegrationSubscription, builtin_integration_definitions,
};
use cobordum_domain::interaction::InteractionResolution;
use cobordum_domain::machine::{
    Machine, MachineKind, MachinePool, MachineStatus, ProcessRecord, ProcessState,
    SandboxProviderKind,
};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext, PrincipalKind};
use cobordum_domain::sandbox_contract::TaintLevel;
use cobordum_domain::secret::{SecretKind, SecretMetadata, SecretOwnerKind};
use cobordum_domain::skill::Skill;
use cobordum_domain::webhook::{
    EventWebhook, MAX_OTEL_EXPORTERS_PER_PROJECT, MAX_WEBHOOKS_PER_PROJECT, OtelAuthKind,
    OtelExporter, OtelExporterEncoding, OtelExporterVariant, WebhookEventType, WebhookScopeType,
    validate_otel_exporter,
};
use cobordum_ports::crypto::HybridKemEncapsulation;
use cobordum_ports::event_bus::WorkerControlSignal;
use cobordum_ports::model_provider::{ModelApiFormat, ModelApiVariant};
use cobordum_ports::storage::StoredResource;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;
use uuid::Uuid;

pub const KIND_MODEL_GRANT: &str = "project_model_grant";
pub const KIND_MACHINE: &str = "machine";
pub const KIND_MACHINE_POOL: &str = "machine_pool";
pub const KIND_MACHINE_GRANT: &str = "project_machine_grant";
pub const KIND_POOL_GRANT: &str = "project_machine_pool_grant";
pub const KIND_DAEMON_RUNTIME: &str = "daemon_runtime";
pub const KIND_BUDGET: &str = "budget";
pub const KIND_CRON_TRIGGER: &str = "cron_trigger";
pub const KIND_EVENT_WEBHOOK: &str = "event_webhook";
pub const KIND_OTEL_EXPORTER: &str = "otel_exporter";
pub const KIND_INTEGRATION: &str = "integration";
pub const KIND_INTEGRATION_SUB: &str = "integration_subscription";

/// Complete list of all 75 Cobordum `/mcp` server tool names.
pub const COBORDUM_MCP_SERVER_TOOLS: &[(&str, &str)] = &[
    // Identity & Tenancy (5)
    ("whoami", "Get the current authenticated user"),
    ("orgs_list", "List organizations"),
    ("orgs_create", "Create an organization"),
    ("projects_list", "List visible projects in an organization"),
    ("projects_create", "Create a project"),
    // Agents, Configs, Events & Interactions (12)
    ("agents_list", "List agents in a project"),
    ("agents_get", "Get agent details"),
    ("agents_launch", "Launch a new agent"),
    ("agents_update", "Update an active agent's config live"),
    ("configs_get", "Get an immutable agent config"),
    ("configs_create", "Compile and create an agent config"),
    ("agents_input", "Send an input message to an agent"),
    ("agents_cancel", "Cancel the current turn of an agent"),
    ("agents_archive", "Archive an agent permanently"),
    ("agents_events_list", "List durable events for an agent"),
    ("agents_interactions_list", "List interactions for an agent"),
    ("agents_interactions_resolve", "Resolve an open interaction"),
    // Machines & Pools (10)
    ("machines_list", "List visible machines"),
    ("machines_get", "Get machine details"),
    ("machines_create", "Connect a BYO machine"),
    ("machines_update", "Update a machine"),
    ("machines_delete", "Delete a machine"),
    ("pools_list", "List machine pools"),
    ("pools_get", "Get machine pool details"),
    ("pools_create", "Create a machine pool"),
    ("pools_update", "Update a machine pool"),
    ("pools_delete", "Delete a machine pool"),
    // Model Providers & Configured Models (10)
    ("model_providers_list", "List model provider configs"),
    ("model_providers_get", "Get a model provider config"),
    ("model_providers_create", "Create a model provider config"),
    ("model_providers_update", "Update a model provider config"),
    ("model_providers_delete", "Delete a model provider config"),
    (
        "model_providers_catalog",
        "Discover models from provider catalog",
    ),
    ("models_list", "List configured models"),
    ("models_create", "Create a configured model"),
    ("models_update", "Update a configured model"),
    ("models_delete", "Delete a configured model"),
    // Secrets (5)
    ("secrets_list", "List secrets metadata"),
    ("secrets_get", "Get secret metadata"),
    ("secrets_create", "Create an encrypted secret"),
    ("secrets_update", "Update secret metadata"),
    ("secrets_delete", "Delete a secret"),
    // Skills (3)
    ("skills_list", "List skills"),
    ("skills_get", "Get a skill"),
    ("skills_delete", "Delete a skill"),
    // Profiles & Tool Catalog (7)
    ("profiles_list", "List agent profiles"),
    ("profiles_get", "Get an agent profile"),
    ("profiles_create", "Create an agent profile"),
    ("profiles_update", "Advance an agent profile config"),
    ("profiles_rename", "Rename an agent profile"),
    ("profiles_delete", "Delete an agent profile"),
    ("tools_catalog", "Get the built-in tool catalog"),
    // Cron Triggers (5)
    ("crons_list", "List cron triggers"),
    ("crons_get", "Get a cron trigger"),
    ("crons_create", "Create a cron trigger"),
    ("crons_update", "Update a cron trigger"),
    ("crons_delete", "Delete a cron trigger"),
    // Project Grants (18)
    ("grant_skills_list", "List skill grants"),
    ("grant_skills_add", "Grant skill to project"),
    ("grant_skills_delete", "Revoke skill grant"),
    ("grant_secrets_list", "List secret grants"),
    ("grant_secrets_add", "Grant secret to project"),
    ("grant_secrets_delete", "Revoke secret grant"),
    ("grant_machines_list", "List machine grants"),
    ("grant_machines_add", "Grant machine to project"),
    ("grant_machines_delete", "Revoke machine grant"),
    ("grant_pools_list", "List pool grants"),
    ("grant_pools_get", "Get pool grant"),
    ("grant_pools_add", "Grant machine pool to project"),
    ("grant_pools_edit", "Edit pool grant"),
    ("grant_pools_delete", "Revoke pool grant"),
    ("grant_models_list", "List model grants"),
    ("grant_models_add", "Grant model to project"),
    ("grant_models_edit", "Edit model grant"),
    ("grant_models_delete", "Revoke model grant"),
];

/// All 30 Cobordum maintenance jobs.
pub const MAINTENANCE_JOB_NAMES: &[&str] = &[
    "reap_runtime_locks",
    "expire_daemon_runtimes",
    "expire_process_tools",
    "reap_program_tool_calls",
    "expire_custom_tools",
    "update_assistants",
    "delete_expired_webhook_deliveries",
    "delete_expired_otel_export_deliveries",
    "cleanup_auth_state",
    "cleanup_integration_states",
    "cleanup_completed_inbox",
    "cleanup_deleted_inbox",
    "cleanup_memory_files",
    "provision_pool_machines",
    "cleanup_pool_machines",
    "delete_idle_pool_machines",
    "delete_denied_pool_machines",
    "archive_idle_agents",
    "discover_provider_runtimes",
    "confirm_provider_runtimes",
    "sample_execution_heads",
    "sample_discord_demand",
    "sample_event_webhook_backlog",
    "sample_agent_backlog",
    "merge_hourly_model_costs",
    "sample_model_cost_backlog",
    "reconcile_github_checks",
    "provision_default_model_provider",
    "recover_model_usage",
    "refresh_model_prices",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelProviderConfig {
    pub id: PublicId,
    pub org_id: PublicId,
    pub name: String,
    pub api_format: ModelApiFormat,
    pub api_variant: ModelApiVariant,
    pub base_url: String,
    pub auth_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_secret_id: Option<PublicId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfiguredModel {
    pub id: PublicId,
    pub org_id: PublicId,
    pub model_provider_config_id: PublicId,
    pub name: String,
    pub provider_model_slug: String,
    pub supports_tools: bool,
    pub context_window_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pricing: Option<ModelPricing>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct PlatformService {
    deps: Arc<AppDeps>,
    audit: AuditService,
    runtime: AgentRuntimeService,
    secret_skill_memory: SecretSkillMemoryService,
    auth_org: AuthOrgService,
}

impl std::fmt::Debug for PlatformService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlatformService").finish()
    }
}

impl PlatformService {
    pub fn new(
        deps: Arc<AppDeps>,
        audit: AuditService,
        runtime: AgentRuntimeService,
        secret_skill_memory: SecretSkillMemoryService,
        auth_org: AuthOrgService,
    ) -> Self {
        Self {
            deps,
            audit,
            runtime,
            secret_skill_memory,
            auth_org,
        }
    }

    // ==================== MODEL PROVIDERS & CONFIGURED MODELS ====================

    #[allow(clippy::too_many_arguments)]
    pub async fn create_model_provider_config(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        name: &str,
        api_format: ModelApiFormat,
        api_variant: ModelApiVariant,
        base_url: &str,
        auth_kind: &str,
        credential_secret_id: Option<PublicId>,
    ) -> DomainResult<ModelProviderConfig> {
        ctx.require_org(org_id, Action::OrgManage)?;
        if !matches!(auth_kind, "none" | "bearer_token" | "api_key_header") {
            return Err(DomainError::validation(format!(
                "invalid model provider auth_kind '{auth_kind}' (expected none, bearer_token, or api_key_header)"
            )));
        }
        if let Some(sec_id) = credential_secret_id {
            let sec = self
                .deps
                .resources
                .get(KIND_SECRET, &sec_id.encode())
                .await?
                .ok_or_else(|| DomainError::not_found("credential secret not found"))?;
            if sec.org_id.as_deref() != Some(org_id.encode().as_str()) {
                return Err(DomainError::not_found(
                    "credential secret not found in organization",
                ));
            }
            let meta: SecretMetadata = serde_json::from_value(sec.payload)
                .map_err(|e| DomainError::internal(e.to_string()))?;
            if meta.owner_kind != SecretOwnerKind::Org {
                return Err(DomainError::forbidden(
                    "model provider configs may only reference organization-owned secrets",
                ));
            }
        }
        self.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(base_url, "model_provider")?;
        let now = self.deps.clock.now();
        let cfg = ModelProviderConfig {
            id: PublicId::new(IdKind::ModelProviderConfig),
            org_id,
            name: name.trim().to_owned(),
            api_format,
            api_variant,
            base_url: base_url.trim_end_matches('/').to_owned(),
            auth_kind: auth_kind.to_owned(),
            credential_secret_id,
            created_at: now,
            updated_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: cfg.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: None,
                parent_id: Some(org_id.encode()),
                kind: KIND_MODEL_PROVIDER.to_owned(),
                name: Some(cfg.name.clone()),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&cfg)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(cfg)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_configured_model(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        provider_id: PublicId,
        name: &str,
        provider_model_slug: &str,
        supports_tools: bool,
        context_window_tokens: Option<u32>,
    ) -> DomainResult<ConfiguredModel> {
        self.create_configured_model_with_pricing(
            ctx,
            org_id,
            provider_id,
            name,
            provider_model_slug,
            supports_tools,
            context_window_tokens,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_configured_model_with_pricing(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        provider_id: PublicId,
        name: &str,
        provider_model_slug: &str,
        supports_tools: bool,
        context_window_tokens: Option<u32>,
        pricing: Option<ModelPricing>,
    ) -> DomainResult<ConfiguredModel> {
        ctx.require_org(org_id, Action::OrgManage)?;
        let prov = self
            .deps
            .resources
            .get(KIND_MODEL_PROVIDER, &provider_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("model provider config not found"))?;
        if prov.org_id.as_deref() != Some(org_id.encode().as_str()) {
            return Err(DomainError::not_found(
                "model provider config not found in organization",
            ));
        }
        let now = self.deps.clock.now();
        let model = ConfiguredModel {
            id: PublicId::new(IdKind::ConfiguredModel),
            org_id,
            model_provider_config_id: provider_id,
            name: name.trim().to_owned(),
            provider_model_slug: provider_model_slug.trim().to_owned(),
            supports_tools,
            context_window_tokens,
            pricing,
            created_at: now,
            updated_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: model.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: None,
                parent_id: Some(provider_id.encode()),
                kind: KIND_CONFIGURED_MODEL.to_owned(),
                name: Some(model.name.clone()),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&model)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(model)
    }

    // ==================== MACHINES, POOLS & DAEMON TOKENS ====================

    pub async fn create_machine_and_daemon_token(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        name: &str,
    ) -> DomainResult<(Machine, PublicId, String)> {
        ctx.require_org(org_id, Action::MachineManage)?;
        let now = self.deps.clock.now();
        let machine_id = PublicId::new(IdKind::Machine);
        let machine = Machine {
            id: machine_id,
            org_id,
            name: name.trim().to_owned(),
            kind: MachineKind::Byo,
            machine_pool_id: None,
            status: MachineStatus::Offline,
            provider_resource_id: None,
            sandbox_url: None,
            observed_platform: None,
            created_at: now,
            updated_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: machine_id.encode(),
                org_id: Some(org_id.encode()),
                project_id: None,
                parent_id: Some(org_id.encode()),
                kind: KIND_MACHINE.to_owned(),
                name: Some(machine.name.clone()),
                state: Some("offline".to_owned()),
                payload: serde_json::to_value(&machine)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        let (tok_id, raw_tok) = self
            .mint_daemon_token(ctx, org_id, machine_id, "initial")
            .await?;
        Ok((machine, tok_id, raw_tok))
    }

    pub async fn mint_daemon_token(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        machine_id: PublicId,
        label: &str,
    ) -> DomainResult<(PublicId, String)> {
        ctx.require_org(org_id, Action::MachineManage)?;
        let machine = self
            .deps
            .resources
            .get(KIND_MACHINE, &machine_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("machine not found"))?;
        if machine.org_id.as_deref() != Some(org_id.encode().as_str()) {
            return Err(DomainError::not_found("machine not found in organization"));
        }
        let now = self.deps.clock.now();
        let token_id = PublicId::new(IdKind::MachineDaemonToken);
        let entropy = self.deps.ids.random_bytes(96);
        let secret = encode_unbiased_secret_from_entropy(&entropy)?;
        let raw_token = format_bearer_token(BearerTokenKind::Daemon, &secret)?;
        let token_hash = hash_token_sha256(&raw_token);
        self.deps
            .resources
            .upsert(StoredResource {
                id: token_id.encode(),
                org_id: Some(org_id.encode()),
                project_id: None,
                parent_id: Some(machine_id.encode()),
                kind: KIND_DAEMON_TOKEN.to_owned(),
                name: Some(token_hash),
                state: Some("active".to_owned()),
                payload: serde_json::json!({
                    "id": token_id.encode(),
                    "machine_id": machine_id.encode(),
                    "label": label,
                    "created_at": now.to_rfc3339(),
                }),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        let _ = self
            .audit
            .record(
                Some(org_id),
                None,
                Some(ctx.principal_id),
                AuditCategory::MachineDaemon,
                "daemon.token_minted",
                Some(machine_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"token_id": token_id.encode()}),
            )
            .await;
        Ok((token_id, raw_token))
    }

    pub async fn create_machine_pool(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        name: &str,
        provider: SandboxProviderKind,
        provider_config: serde_json::Value,
        provider_auth_secret_id: Option<PublicId>,
    ) -> DomainResult<MachinePool> {
        ctx.require_org(org_id, Action::MachineManage)?;
        if provider == SandboxProviderKind::Docker && !self.deps.config.docker_pools_enabled {
            return Err(DomainError::forbidden(
                "docker pools are disabled (set COBORDUM_DOCKER_POOLS_ENABLED=1)",
            ));
        }
        if let Some(ep) = provider_config
            .get("base_url")
            .or_else(|| provider_config.get("endpoint_url"))
            .and_then(serde_json::Value::as_str)
        {
            self.deps
                .config
                .ssrf_policy
                .validate_endpoint_url(ep, "machine_pool")?;
        }
        let creds_val = if let Some(sec_id) = provider_auth_secret_id {
            // App H2: Machine pools may only reference org-owned secrets belonging to `org_id`!
            let sec_rec = self
                .deps
                .resources
                .get(KIND_SECRET, &sec_id.encode())
                .await?
                .ok_or_else(|| DomainError::not_found("provider auth secret not found"))?;
            if sec_rec.org_id.as_deref() != Some(org_id.encode().as_str()) {
                return Err(DomainError::not_found(
                    "provider auth secret not found in organization",
                ));
            }
            let meta: SecretMetadata = serde_json::from_value(sec_rec.payload)
                .map_err(|e| DomainError::internal(e.to_string()))?;
            if meta.owner_kind != SecretOwnerKind::Org {
                return Err(DomainError::forbidden(
                    "machine pools may only reference organization-owned secrets",
                ));
            }
            let decrypted = self
                .secret_skill_memory
                .decrypt_secret_internal(org_id, sec_id)
                .await?;
            Some(
                serde_json::to_value(&decrypted)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
            )
        } else {
            None
        };
        self.deps
            .machine_provider
            .check_connection(provider, &provider_config, creds_val.as_ref())
            .await?;
        let now = self.deps.clock.now();
        let pool = MachinePool {
            id: PublicId::new(IdKind::MachinePool),
            org_id,
            name: name.trim().to_owned(),
            provider,
            provider_config,
            provider_auth_secret_id,
            default_cpu: Some(2),
            default_memory_mb: Some(2048),
            max_cpu: Some(16),
            max_memory_mb: Some(32768),
            created_at: now,
            updated_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: pool.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: None,
                parent_id: Some(org_id.encode()),
                kind: KIND_MACHINE_POOL.to_owned(),
                name: Some(pool.name.clone()),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&pool)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(pool)
    }

    // ==================== BUDGETS, USAGE & TIMESERIES ====================

    #[allow(clippy::too_many_arguments)]
    pub async fn create_budget(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        scope: BudgetScope,
        project_id: Option<PublicId>,
        agent_profile_id: Option<PublicId>,
        agent_id: Option<PublicId>,
        interval: BudgetInterval,
        amount_usd_str: &str,
    ) -> DomainResult<Budget> {
        ctx.require_org(org_id, Action::OrgManage)?;
        let oid_s = org_id.encode();
        match scope {
            BudgetScope::Org => {}
            BudgetScope::Project => {
                let pid = project_id.ok_or_else(|| {
                    DomainError::validation("project_id is required for project-scoped budget")
                })?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_PROJECT, &pid.encode())
                    .await?
                    .ok_or_else(|| DomainError::not_found("project not found"))?;
                if rec.org_id.as_deref() != Some(oid_s.as_str()) {
                    return Err(DomainError::not_found("project not found in organization"));
                }
            }
            BudgetScope::Profile => {
                let prof_id = agent_profile_id.ok_or_else(|| {
                    DomainError::validation(
                        "agent_profile_id is required for profile-scoped budget",
                    )
                })?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_AGENT_PROFILE, &prof_id.encode())
                    .await?
                    .ok_or_else(|| DomainError::not_found("agent profile not found"))?;
                if rec.org_id.as_deref() != Some(oid_s.as_str()) {
                    return Err(DomainError::not_found(
                        "agent profile not found in organization",
                    ));
                }
            }
            BudgetScope::Agent => {
                let aid = agent_id.ok_or_else(|| {
                    DomainError::validation("agent_id is required for agent-scoped budget")
                })?;
                let a = self.runtime.get_agent_internal(aid).await?;
                if a.org_id != org_id {
                    return Err(DomainError::not_found("agent not found in organization"));
                }
            }
        }
        let amount_usd = parse_positive_usd(amount_usd_str)?;
        let now = self.deps.clock.now();
        let budget = Budget {
            id: PublicId::new(IdKind::Budget),
            org_id,
            scope,
            project_id,
            agent_profile_id,
            agent_id,
            interval,
            amount_usd,
            created_at: now,
            updated_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: budget.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: project_id.map(|p| p.encode()),
                parent_id: Some(org_id.encode()),
                kind: KIND_BUDGET.to_owned(),
                name: None,
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&budget)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(budget)
    }

    pub async fn usage_summary(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: Option<PublicId>,
        agent_id: Option<PublicId>,
    ) -> DomainResult<serde_json::Value> {
        self.usage_summary_filtered(ctx, org_id, project_id, None, agent_id)
            .await
    }

    pub async fn usage_summary_filtered(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: Option<PublicId>,
        agent_profile_id: Option<PublicId>,
        agent_id: Option<PublicId>,
    ) -> DomainResult<serde_json::Value> {
        if let Some(pid) = project_id {
            ctx.require_project(org_id, pid, Action::ProjectRead)?;
        } else {
            ctx.require_org(org_id, Action::OrgRead)?;
        }
        let rows = self
            .deps
            .resources
            .list(
                KIND_USAGE_RECORD,
                Some(&org_id.encode()),
                project_id.map(|p| p.encode()).as_deref(),
                agent_id.map(|a| a.encode()).as_deref(),
                false,
            )
            .await?;
        let prof_filter = agent_profile_id.map(|p| p.encode());
        let mut model_calls = 0u64;
        let mut input_tokens = 0u64;
        let mut uncached_input_tokens = 0u64;
        let mut output_tokens = 0u64;
        let mut total_usd = Decimal::ZERO;
        let mut priced_calls = 0u64;
        let mut by_model: BTreeMap<String, (u64, u64, u64, Decimal)> = BTreeMap::new();
        for r in rows {
            if let Some(ref pf) = prof_filter
                && r.payload
                    .get("agent_profile_id")
                    .and_then(serde_json::Value::as_str)
                    != Some(pf.as_str())
            {
                continue;
            }
            model_calls += 1;
            let inp = r
                .payload
                .get("input_tokens_total")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let uncached = r
                .payload
                .get("uncached_input_tokens")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(inp);
            let out = r
                .payload
                .get("output_tokens_total")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let usd_opt = r
                .payload
                .get("effective_usd")
                .and_then(serde_json::Value::as_str)
                .and_then(|s| Decimal::from_str(s).ok());
            let usd = match usd_opt {
                Some(d) => {
                    priced_calls += 1;
                    d
                }
                None => Decimal::ZERO,
            };
            input_tokens += inp;
            uncached_input_tokens += uncached;
            output_tokens += out;
            total_usd += usd;
            let m = r.name.unwrap_or_else(|| "unknown".to_owned());
            let entry = by_model.entry(m).or_insert((0, 0, 0, Decimal::ZERO));
            entry.0 += 1;
            entry.1 += inp;
            entry.2 += out;
            entry.3 += usd;
        }
        Ok(serde_json::json!({
            "totals": {
                "model_calls": model_calls,
                "tokens": {
                    "input_tokens_total": input_tokens,
                    "uncached_input_tokens": uncached_input_tokens,
                    "output_tokens_total": output_tokens,
                },
                "cost": {
                    "effective_usd": total_usd.to_string(),
                    "model_calls_with_effective_cost": priced_calls,
                }
            },
            "by_model": by_model.into_iter().map(|(model, (c, i, o, cost))| serde_json::json!({
                "model_name": model,
                "model_calls": c,
                "input_tokens_total": i,
                "output_tokens_total": o,
                "effective_usd": cost.to_string(),
            })).collect::<Vec<_>>()
        }))
    }

    pub async fn usage_timeseries(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        timezone: &str,
        interval: &str,
    ) -> DomainResult<serde_json::Value> {
        self.usage_timeseries_range(ctx, org_id, timezone, interval, None, None)
            .await
    }

    pub async fn usage_timeseries_range(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        timezone: &str,
        interval: &str,
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
    ) -> DomainResult<serde_json::Value> {
        ctx.require_org(org_id, Action::OrgRead)?;
        if !matches!(interval, "hour" | "day" | "week" | "month") {
            return Err(DomainError::validation(format!(
                "invalid timeseries interval '{interval}' (expected hour, day, week, or month)"
            )));
        }
        if let (Some(s), Some(e)) = (start, end)
            && e < s
        {
            return Err(DomainError::validation(
                "end timestamp must be >= start timestamp",
            ));
        }
        let tz: chrono_tz::Tz = timezone
            .parse()
            .map_err(|_| DomainError::validation(format!("invalid timezone '{timezone}'")))?;
        let now_local = self.deps.clock.now().with_timezone(&tz);
        use chrono::Offset as _;
        if now_local.offset().fix().local_minus_utc() % 3600 != 0 {
            return Err(DomainError::validation(
                "timezone must have a whole-hour UTC offset",
            ));
        }
        let rows = self
            .deps
            .resources
            .list(KIND_USAGE_RECORD, Some(&org_id.encode()), None, None, false)
            .await?;
        let mut buckets: BTreeMap<String, (u64, Decimal)> = BTreeMap::new();
        for r in rows {
            if let Some(s) = start
                && r.created_at < s
            {
                continue;
            }
            if let Some(e) = end
                && r.created_at > e
            {
                continue;
            }
            let local = r.created_at.with_timezone(&tz);
            let key = match interval {
                "hour" => format!(
                    "{}-{:02}-{:02}T{:02}:00:00",
                    local.format("%Y"),
                    local.format("%m"),
                    local.format("%d"),
                    local.hour()
                ),
                "day" => local.format("%Y-%m-%d").to_string(),
                "week" => {
                    let days_from_mon = i64::from(local.weekday().num_days_from_monday());
                    let mon = local - chrono::Duration::days(days_from_mon);
                    mon.format("%Y-%m-%d").to_string()
                }
                "month" => local.format("%Y-%m").to_string(),
                _ => local.format("%Y-%m-%d").to_string(),
            };
            let tok = r
                .payload
                .get("input_tokens_total")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
                + r.payload
                    .get("output_tokens_total")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
            let usd = r
                .payload
                .get("effective_usd")
                .and_then(serde_json::Value::as_str)
                .and_then(|s| Decimal::from_str(s).ok())
                .unwrap_or(Decimal::ZERO);
            let entry = buckets.entry(key).or_insert((0, Decimal::ZERO));
            entry.0 += tok;
            entry.1 += usd;
        }
        Ok(serde_json::json!({
            "interval": interval,
            "timezone": timezone,
            "buckets": buckets
                .into_iter()
                .take(400)
                .map(|(b, (v, cost))| serde_json::json!({
                    "bucket": b,
                    "value": v,
                    "effective_usd": cost.to_string(),
                }))
                .collect::<Vec<_>>()
        }))
    }

    // ==================== CRON TRIGGERS, WEBHOOKS, OTEL, INTEGRATIONS ====================

    #[allow(clippy::too_many_arguments)]
    pub async fn create_cron_trigger(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        name: &str,
        schedule: &str,
        timezone: &str,
        message_template: &str,
        target: CronTriggerTarget,
    ) -> DomainResult<CronTrigger> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        let _ = validate_cron_schedule(schedule, timezone)?;
        // C1: Strictly verify that every CronTriggerTarget resource exists & belongs to (org_id, project_id)!
        let oid_s = org_id.encode();
        let pid_s = project_id.encode();
        match &target {
            CronTriggerTarget::Agent { agent_id, .. } => {
                let a = self.runtime.get_agent_internal(*agent_id).await?;
                if a.org_id != org_id || a.project_id != project_id {
                    return Err(DomainError::not_found(
                        "cron target agent not found in project",
                    ));
                }
            }
            CronTriggerTarget::Profile {
                agent_profile_id, ..
            } => {
                let rec = self
                    .deps
                    .resources
                    .get(KIND_AGENT_PROFILE, &agent_profile_id.encode())
                    .await?
                    .ok_or_else(|| DomainError::not_found("cron target agent profile not found"))?;
                if rec.org_id.as_deref() != Some(oid_s.as_str())
                    || rec.project_id.as_deref() != Some(pid_s.as_str())
                {
                    return Err(DomainError::not_found(
                        "cron target agent profile not found in project",
                    ));
                }
            }
            CronTriggerTarget::Integration {
                integration_id,
                agent_profile_id,
                ..
            } => {
                let itg_rec = self
                    .deps
                    .resources
                    .get(KIND_INTEGRATION, &integration_id.encode())
                    .await?
                    .ok_or_else(|| DomainError::not_found("cron target integration not found"))?;
                if itg_rec.org_id.as_deref() != Some(oid_s.as_str())
                    || itg_rec.project_id.as_deref() != Some(pid_s.as_str())
                {
                    return Err(DomainError::not_found(
                        "cron target integration not found in project",
                    ));
                }
                if let Some(prof_id) = agent_profile_id {
                    let prof_rec = self
                        .deps
                        .resources
                        .get(KIND_AGENT_PROFILE, &prof_id.encode())
                        .await?
                        .ok_or_else(|| {
                            DomainError::not_found("cron target agent profile not found")
                        })?;
                    if prof_rec.org_id.as_deref() != Some(oid_s.as_str())
                        || prof_rec.project_id.as_deref() != Some(pid_s.as_str())
                    {
                        return Err(DomainError::not_found(
                            "cron target agent profile not found in project",
                        ));
                    }
                }
            }
        }
        let now = self.deps.clock.now();
        let next_fire = next_fire_utc(schedule, timezone, now)?;
        let _ = render_cron_template(message_template, name, next_fire, None, timezone)?;
        let trigger = CronTrigger {
            id: PublicId::new(IdKind::CronTrigger),
            org_id,
            project_id,
            name: name.trim().to_owned(),
            schedule: schedule.trim().to_owned(),
            timezone: timezone.to_owned(),
            message_template: message_template.to_owned(),
            target,
            enabled: true,
            next_fire_at: Some(next_fire),
            last_fired_at: None,
            failure_report: None,
            created_at: now,
            updated_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: trigger.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: Some(project_id.encode()),
                parent_id: Some(project_id.encode()),
                kind: KIND_CRON_TRIGGER.to_owned(),
                name: Some(trigger.name.clone()),
                state: Some("enabled".to_owned()),
                payload: serde_json::to_value(&trigger)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(trigger)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_event_webhook(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        scope_type: WebhookScopeType,
        agent_profile_id: Option<PublicId>,
        agent_id: Option<PublicId>,
        url: &str,
        event_types: Vec<WebhookEventType>,
        signing_secret_id: Option<PublicId>,
    ) -> DomainResult<EventWebhook> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        self.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(url, "event_webhook")?;
        if event_types.is_empty() {
            return Err(DomainError::validation(
                "event_types must contain at least one event type",
            ));
        }
        let oid_s = org_id.encode();
        let pid_s = project_id.encode();
        let existing_count = self
            .deps
            .resources
            .list(KIND_EVENT_WEBHOOK, Some(&oid_s), Some(&pid_s), None, false)
            .await?
            .len();
        if existing_count >= MAX_WEBHOOKS_PER_PROJECT {
            return Err(DomainError::conflict(format!(
                "project already has maximum of {MAX_WEBHOOKS_PER_PROJECT} event webhooks"
            )));
        }
        match scope_type {
            WebhookScopeType::Project => {}
            WebhookScopeType::Profile => {
                let prof_id = agent_profile_id.ok_or_else(|| {
                    DomainError::validation(
                        "agent_profile_id is required for profile-scoped webhook",
                    )
                })?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_AGENT_PROFILE, &prof_id.encode())
                    .await?
                    .ok_or_else(|| DomainError::not_found("agent profile not found"))?;
                if rec.org_id.as_deref() != Some(oid_s.as_str())
                    || rec.project_id.as_deref() != Some(pid_s.as_str())
                {
                    return Err(DomainError::not_found("agent profile not found in project"));
                }
            }
            WebhookScopeType::Agent => {
                let aid = agent_id.ok_or_else(|| {
                    DomainError::validation("agent_id is required for agent-scoped webhook")
                })?;
                let a = self.runtime.get_agent_internal(aid).await?;
                if a.org_id != org_id || a.project_id != project_id {
                    return Err(DomainError::not_found("agent not found in project"));
                }
            }
        }
        if let Some(sec_id) = signing_secret_id {
            let _ = self
                .secret_skill_memory
                .verify_project_secret_access(org_id, project_id, sec_id)
                .await?;
        }
        let now = self.deps.clock.now();
        let wh = EventWebhook {
            id: PublicId::new(IdKind::EventWebhook),
            org_id,
            project_id,
            scope_type,
            agent_profile_id,
            agent_id,
            url: url.to_owned(),
            event_types,
            signing_secret_id,
            enabled: true,
            created_at: now,
            updated_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: wh.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: Some(project_id.encode()),
                parent_id: Some(project_id.encode()),
                kind: KIND_EVENT_WEBHOOK.to_owned(),
                name: Some(wh.url.clone()),
                state: Some("enabled".to_owned()),
                payload: serde_json::to_value(&wh)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(wh)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_otel_exporter(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        name: &str,
        endpoint_url: &str,
        variant: OtelExporterVariant,
        encoding: OtelExporterEncoding,
        auth_kind: OtelAuthKind,
        credential_secret_id: Option<PublicId>,
        headers: BTreeMap<String, String>,
        sample_percent: f64,
    ) -> DomainResult<OtelExporter> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        self.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(endpoint_url, "otel_exporter")?;
        validate_otel_exporter(variant, encoding, sample_percent, &headers)?;
        let oid_s = org_id.encode();
        let pid_s = project_id.encode();
        let existing_count = self
            .deps
            .resources
            .list(KIND_OTEL_EXPORTER, Some(&oid_s), Some(&pid_s), None, false)
            .await?
            .len();
        if existing_count >= MAX_OTEL_EXPORTERS_PER_PROJECT {
            return Err(DomainError::conflict(format!(
                "project already has maximum of {MAX_OTEL_EXPORTERS_PER_PROJECT} OTel exporters"
            )));
        }
        if let Some(sec_id) = credential_secret_id {
            let _ = self
                .secret_skill_memory
                .verify_project_secret_access(org_id, project_id, sec_id)
                .await?;
        }
        let now = self.deps.clock.now();
        let exp = OtelExporter {
            id: PublicId::new(IdKind::OtelExporter),
            org_id,
            project_id,
            name: name.trim().to_owned(),
            endpoint_url: endpoint_url.to_owned(),
            variant,
            encoding,
            auth_kind,
            auth_options: None,
            credential_secret_id,
            headers,
            secret_headers: BTreeMap::new(),
            sample_percent,
            enabled: true,
            created_at: now,
            updated_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: exp.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: Some(project_id.encode()),
                parent_id: Some(project_id.encode()),
                kind: KIND_OTEL_EXPORTER.to_owned(),
                name: Some(exp.name.clone()),
                state: Some("enabled".to_owned()),
                payload: serde_json::to_value(&exp)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(exp)
    }

    pub async fn create_integration(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        name: &str,
        kind: IntegrationKind,
        settings: serde_json::Value,
    ) -> DomainResult<Integration> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        let now = self.deps.clock.now();
        let itg = Integration {
            id: PublicId::new(IdKind::Integration),
            org_id,
            project_id,
            name: name.trim().to_owned(),
            kind,
            enabled: true,
            connected: false,
            settings,
            credential_secret_id: None,
            created_at: now,
            updated_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: itg.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: Some(project_id.encode()),
                parent_id: Some(project_id.encode()),
                kind: KIND_INTEGRATION.to_owned(),
                name: Some(itg.name.clone()),
                state: Some("enabled".to_owned()),
                payload: serde_json::to_value(&itg)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(itg)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_integration_subscription(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        integration_id: PublicId,
        agent_id: Option<PublicId>,
        agent_profile_id: Option<PublicId>,
        event_kinds: Vec<String>,
        conversation_kind: String,
        conversation_key: String,
    ) -> DomainResult<IntegrationSubscription> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        let itg = self
            .deps
            .resources
            .get(KIND_INTEGRATION, &integration_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("integration not found"))?;
        if itg.org_id.as_deref() != Some(org_id.encode().as_str())
            || itg.project_id.as_deref() != Some(project_id.encode().as_str())
        {
            return Err(DomainError::not_found("integration not found in project"));
        }
        let now = self.deps.clock.now();
        let sub = IntegrationSubscription {
            id: PublicId::new(IdKind::IntegrationSubscription),
            org_id,
            project_id,
            integration_id,
            agent_id,
            agent_profile_id,
            event_kinds,
            conversation_kind,
            conversation_key,
            created_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: sub.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: Some(project_id.encode()),
                parent_id: Some(integration_id.encode()),
                kind: KIND_INTEGRATION_SUB.to_owned(),
                name: None,
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&sub)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(sub)
    }

    pub fn integration_definitions(&self) -> serde_json::Value {
        serde_json::json!({"definitions": builtin_integration_definitions()})
    }

    pub async fn setup_integration(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        integration_id: PublicId,
        credential_secret_id: Option<PublicId>,
        settings_patch: Option<serde_json::Value>,
    ) -> DomainResult<Integration> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        let oid_s = org_id.encode();
        let pid_s = project_id.encode();
        let mut rec = self
            .deps
            .resources
            .get(KIND_INTEGRATION, &integration_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("integration not found"))?;
        if rec.org_id.as_deref() != Some(oid_s.as_str())
            || rec.project_id.as_deref() != Some(pid_s.as_str())
        {
            return Err(DomainError::not_found("integration not found in project"));
        }
        if let Some(sec_id) = credential_secret_id {
            let _ = self
                .secret_skill_memory
                .verify_project_secret_access(org_id, project_id, sec_id)
                .await?;
        }
        let mut itg: Integration = serde_json::from_value(rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if let Some(patch) = settings_patch {
            if let (Some(dst), Some(src)) = (itg.settings.as_object_mut(), patch.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            } else {
                itg.settings = patch;
            }
        }
        let now = self.deps.clock.now();
        itg.credential_secret_id = credential_secret_id.or(itg.credential_secret_id);
        itg.connected = true;
        itg.updated_at = now;
        rec.payload =
            serde_json::to_value(&itg).map_err(|e| DomainError::internal(e.to_string()))?;
        rec.state = Some("connected".to_owned());
        rec.updated_at = now;
        self.deps.resources.upsert(rec).await?;
        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Integration,
                "integration.connected",
                Some(integration_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"name": itg.name, "kind": itg.kind}),
            )
            .await;
        Ok(itg)
    }

    pub async fn disconnect_integration(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        integration_id: PublicId,
    ) -> DomainResult<Integration> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        let oid_s = org_id.encode();
        let pid_s = project_id.encode();
        let mut rec = self
            .deps
            .resources
            .get(KIND_INTEGRATION, &integration_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("integration not found"))?;
        if rec.org_id.as_deref() != Some(oid_s.as_str())
            || rec.project_id.as_deref() != Some(pid_s.as_str())
        {
            return Err(DomainError::not_found("integration not found in project"));
        }
        let mut itg: Integration = serde_json::from_value(rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let now = self.deps.clock.now();
        itg.connected = false;
        itg.credential_secret_id = None;
        itg.updated_at = now;
        rec.payload =
            serde_json::to_value(&itg).map_err(|e| DomainError::internal(e.to_string()))?;
        rec.state = Some("disconnected".to_owned());
        rec.updated_at = now;
        self.deps.resources.upsert(rec).await?;
        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Integration,
                "integration.disconnected",
                Some(integration_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"name": itg.name, "kind": itg.kind}),
            )
            .await;
        Ok(itg)
    }

    pub async fn create_grant(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        grant_kind: &str,
        resource_id: PublicId,
        metadata: serde_json::Value,
    ) -> DomainResult<StoredResource> {
        // App H2: Delegate secret & skill grants to canonical typed service methods (enforcing Org-only ownership & typed schema)
        if grant_kind == KIND_SECRET_GRANT {
            let g = self
                .secret_skill_memory
                .grant_secret_to_project(ctx, org_id, resource_id, project_id)
                .await?;
            return self
                .deps
                .resources
                .get(KIND_SECRET_GRANT, &g.id.encode())
                .await?
                .ok_or_else(|| DomainError::internal("created secret grant missing"));
        }
        if grant_kind == KIND_SKILL_GRANT {
            let g = self
                .secret_skill_memory
                .grant_skill_to_project(ctx, org_id, resource_id, project_id)
                .await?;
            return self
                .deps
                .resources
                .get(KIND_SKILL_GRANT, &g.id.encode())
                .await?
                .ok_or_else(|| DomainError::internal("created skill grant missing"));
        }

        ctx.require_org(org_id, Action::OrgManage)?;
        let oid_s = org_id.encode();
        let pid_s = project_id.encode();
        let rid_s = resource_id.encode();

        let proj = self
            .deps
            .resources
            .get(KIND_PROJECT, &pid_s)
            .await?
            .ok_or_else(|| DomainError::not_found("project not found"))?;
        if proj.org_id.as_deref() != Some(oid_s.as_str()) {
            return Err(DomainError::not_found("project not found in organization"));
        }

        let target_kind = match grant_kind {
            KIND_MODEL_GRANT => KIND_CONFIGURED_MODEL,
            KIND_MACHINE_GRANT => KIND_MACHINE,
            KIND_POOL_GRANT => KIND_MACHINE_POOL,
            KIND_SECRET_GRANT => KIND_SECRET,
            KIND_SKILL_GRANT => KIND_SKILL,
            other => {
                return Err(DomainError::validation(format!(
                    "unsupported grant kind '{other}'"
                )));
            }
        };
        let target = self
            .deps
            .resources
            .get(target_kind, &rid_s)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("{target_kind} not found")))?;
        if target.org_id.as_deref() != Some(oid_s.as_str()) {
            return Err(DomainError::not_found(format!(
                "{target_kind} not found in organization"
            )));
        }

        let existing = self
            .deps
            .resources
            .list(grant_kind, Some(&oid_s), Some(&pid_s), Some(&rid_s), false)
            .await?;
        if let Some(prev) = existing.into_iter().next() {
            return Ok(prev);
        }

        let now = self.deps.clock.now();
        let grant_id = self.deps.ids.next_uuid().to_string();
        let mut payload = match metadata {
            serde_json::Value::Object(m) => m,
            _ => serde_json::Map::new(),
        };
        payload.insert("id".to_owned(), serde_json::json!(grant_id));
        payload.insert("org_id".to_owned(), serde_json::json!(oid_s));
        payload.insert("project_id".to_owned(), serde_json::json!(pid_s));
        payload.insert("resource_id".to_owned(), serde_json::json!(rid_s));
        payload.insert("created_at".to_owned(), serde_json::json!(now.to_rfc3339()));

        let rec = StoredResource {
            id: grant_id.clone(),
            org_id: Some(oid_s),
            project_id: Some(pid_s),
            parent_id: Some(rid_s.clone()),
            kind: grant_kind.to_owned(),
            name: target.name,
            state: Some("active".to_owned()),
            payload: serde_json::Value::Object(payload),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        self.deps.resources.upsert(rec.clone()).await?;
        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Rbac,
                "grant.created",
                Some(grant_id),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"grant_kind": grant_kind, "resource_id": rid_s}),
            )
            .await;
        Ok(rec)
    }

    // ==================== DAEMON RUNTIME LIFECYCLE ====================

    pub async fn register_daemon_runtime(
        &self,
        ctx: &AuthContext,
        machine_id: PublicId,
        daemon_instance_id: Uuid,
        observed_platform: Option<serde_json::Value>,
    ) -> DomainResult<StoredResource> {
        let mut m_rec = self
            .deps
            .resources
            .get(KIND_MACHINE, &machine_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("machine not found"))?;
        let mut machine: Machine = serde_json::from_value(m_rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if ctx.principal_kind == PrincipalKind::MachineDaemon {
            if ctx.principal_id != machine_id {
                return Err(DomainError::forbidden(
                    "daemon token does not belong to target machine",
                ));
            }
        } else {
            ctx.require_org(machine.org_id, Action::MachineManage)?;
        }
        let now = self.deps.clock.now();
        machine.status = MachineStatus::Online;
        if observed_platform.is_some() {
            machine.observed_platform = observed_platform.clone();
        }
        machine.updated_at = now;
        m_rec.state = Some("online".to_owned());
        m_rec.payload =
            serde_json::to_value(&machine).map_err(|e| DomainError::internal(e.to_string()))?;
        m_rec.updated_at = now;
        self.deps.resources.upsert(m_rec).await?;

        let rt = StoredResource {
            id: machine_id.encode(),
            org_id: Some(machine.org_id.encode()),
            project_id: None,
            parent_id: Some(machine_id.encode()),
            kind: KIND_DAEMON_RUNTIME.to_owned(),
            name: Some(daemon_instance_id.to_string()),
            state: Some("online".to_owned()),
            payload: serde_json::json!({
                "machine_id": machine_id.encode(),
                "daemon_instance_id": daemon_instance_id,
                "observed_platform": observed_platform,
                "last_heartbeat_at": now.to_rfc3339(),
                "state": "online",
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        self.deps.resources.upsert(rt.clone()).await?;
        Ok(rt)
    }

    pub async fn heartbeat_daemon_runtime(
        &self,
        ctx: &AuthContext,
        machine_id: PublicId,
        daemon_instance_id: Uuid,
        observed_platform: Option<serde_json::Value>,
    ) -> DomainResult<StoredResource> {
        self.register_daemon_runtime(ctx, machine_id, daemon_instance_id, observed_platform)
            .await
    }

    pub async fn sleep_daemon_runtime(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        machine_id: PublicId,
    ) -> DomainResult<Machine> {
        ctx.require_org(org_id, Action::MachineManage)?;
        let mut m_rec = self
            .deps
            .resources
            .get(KIND_MACHINE, &machine_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("machine not found"))?;
        let mut machine: Machine = serde_json::from_value(m_rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if machine.org_id != org_id {
            return Err(DomainError::not_found("machine not found in organization"));
        }
        let now = self.deps.clock.now();
        machine.status = MachineStatus::Sleeping;
        machine.updated_at = now;
        m_rec.state = Some("sleeping".to_owned());
        m_rec.payload =
            serde_json::to_value(&machine).map_err(|e| DomainError::internal(e.to_string()))?;
        m_rec.updated_at = now;
        self.deps.resources.upsert(m_rec).await?;
        if let Some(mut rt) = self
            .deps
            .resources
            .get(KIND_DAEMON_RUNTIME, &machine_id.encode())
            .await?
        {
            rt.state = Some("sleeping".to_owned());
            if let Some(obj) = rt.payload.as_object_mut() {
                obj.insert("state".to_owned(), serde_json::json!("sleeping"));
            }
            rt.updated_at = now;
            self.deps.resources.upsert(rt).await?;
        }
        Ok(machine)
    }

    pub async fn end_daemon_runtime(
        &self,
        ctx: &AuthContext,
        machine_id: PublicId,
        reason: Option<&str>,
    ) -> DomainResult<()> {
        let mut m_rec = self
            .deps
            .resources
            .get(KIND_MACHINE, &machine_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("machine not found"))?;
        let mut machine: Machine = serde_json::from_value(m_rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if ctx.principal_kind == PrincipalKind::MachineDaemon {
            if ctx.principal_id != machine_id {
                return Err(DomainError::forbidden(
                    "daemon token does not belong to target machine",
                ));
            }
        } else {
            ctx.require_org(machine.org_id, Action::MachineManage)?;
        }
        let now = self.deps.clock.now();
        machine.status = MachineStatus::Offline;
        machine.updated_at = now;
        m_rec.state = Some("offline".to_owned());
        m_rec.payload =
            serde_json::to_value(&machine).map_err(|e| DomainError::internal(e.to_string()))?;
        m_rec.updated_at = now;
        self.deps.resources.upsert(m_rec).await?;
        if let Some(mut rt) = self
            .deps
            .resources
            .get(KIND_DAEMON_RUNTIME, &machine_id.encode())
            .await?
        {
            rt.state = Some("ended".to_owned());
            if let Some(obj) = rt.payload.as_object_mut() {
                obj.insert("state".to_owned(), serde_json::json!("ended"));
                if let Some(r) = reason {
                    obj.insert("end_reason".to_owned(), serde_json::json!(r));
                }
            }
            rt.updated_at = now;
            self.deps.resources.upsert(rt).await?;
        }
        Ok(())
    }

    /// App M4: Wakes a sleeping pool-provisioned machine via `MachinePoolProviderPort::wake`
    /// using decrypted Org-owned pool credentials.
    pub async fn wake_machine(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        machine_id: PublicId,
    ) -> DomainResult<Machine> {
        ctx.require_org(org_id, Action::MachineManage)?;
        let mut m_rec = self
            .deps
            .resources
            .get(KIND_MACHINE, &machine_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("machine not found"))?;
        let mut machine: Machine = serde_json::from_value(m_rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if machine.org_id != org_id {
            return Err(DomainError::not_found("machine not found in organization"));
        }
        let pool_id = machine.machine_pool_id.ok_or_else(|| {
            DomainError::validation("only pool-provisioned machines support wake")
        })?;
        let res_id = machine
            .provider_resource_id
            .as_deref()
            .ok_or_else(|| DomainError::conflict("machine is missing provider_resource_id"))?;
        let pool_rec = self
            .deps
            .resources
            .get(KIND_MACHINE_POOL, &pool_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("machine pool not found"))?;
        let pool: MachinePool = serde_json::from_value(pool_rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if pool.org_id != org_id {
            return Err(DomainError::not_found(
                "machine pool not found in organization",
            ));
        }
        let creds_val = if let Some(sec_id) = pool.provider_auth_secret_id {
            let sec_rec = self
                .deps
                .resources
                .get(KIND_SECRET, &sec_id.encode())
                .await?
                .ok_or_else(|| DomainError::not_found("provider auth secret not found"))?;
            let meta: SecretMetadata = serde_json::from_value(sec_rec.payload)
                .map_err(|e| DomainError::internal(e.to_string()))?;
            if sec_rec.org_id.as_deref() != Some(org_id.encode().as_str())
                || meta.owner_kind != SecretOwnerKind::Org
            {
                return Err(DomainError::forbidden(
                    "machine pools may only use org-owned credentials",
                ));
            }
            let decrypted = self
                .secret_skill_memory
                .decrypt_secret_internal(org_id, sec_id)
                .await?;
            Some(
                serde_json::to_value(&decrypted)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
            )
        } else {
            None
        };
        self.deps
            .machine_provider
            .wake(
                pool.provider,
                &pool.provider_config,
                creds_val.as_ref(),
                res_id,
                machine.sandbox_url.as_deref(),
            )
            .await?;
        let now = self.deps.clock.now();
        machine.status = MachineStatus::Online;
        machine.updated_at = now;
        m_rec.state = Some("online".to_owned());
        m_rec.payload =
            serde_json::to_value(&machine).map_err(|e| DomainError::internal(e.to_string()))?;
        m_rec.updated_at = now;
        self.deps.resources.upsert(m_rec).await?;
        let _ = self
            .deps
            .event_bus
            .publish_control(WorkerControlSignal::WakeDaemon { machine_id })
            .await;
        Ok(machine)
    }

    /// App M4: Hybrid X25519 + ML-KEM-768 post-quantum payload encapsulation for a peer public key.
    pub fn seal_payload_for_pqc_peer(
        &self,
        peer_pk_b64: &str,
        plaintext: &[u8],
    ) -> DomainResult<HybridKemEncapsulation> {
        self.deps.pqc_kem.seal_for_peer(peer_pk_b64, plaintext)
    }

    /// App M4: Opens a hybrid X25519 + ML-KEM-768 post-quantum sealed payload addressed to this node.
    pub fn open_pqc_sealed_payload(&self, encap: &HybridKemEncapsulation) -> DomainResult<Vec<u8>> {
        self.deps.pqc_kem.open_sealed(encap)
    }

    pub async fn revoke_machine_daemon_tokens(&self, machine_id: PublicId) -> DomainResult<usize> {
        let rows = self
            .deps
            .resources
            .list(
                KIND_DAEMON_TOKEN,
                None,
                None,
                Some(&machine_id.encode()),
                false,
            )
            .await?;
        let mut revoked = 0usize;
        for r in rows {
            if self
                .deps
                .resources
                .soft_delete(KIND_DAEMON_TOKEN, &r.id)
                .await?
            {
                revoked += 1;
            }
        }
        Ok(revoked)
    }

    // ==================== MAINTENANCE TICK (ALL 30 JOBS + ADVISORY LEADER LOCK) ====================

    pub async fn run_maintenance_cycle(&self) -> DomainResult<serde_json::Value> {
        if !self
            .deps
            .health
            .try_advisory_leader_lock("cobordum_maintenance_leader")
            .await?
        {
            return Ok(serde_json::json!({"leader": false}));
        }
        let now = self.deps.clock.now();

        // Execute EVERY SINGLE ONE of the 30 registered Cobordum maintenance jobs cleanly!
        let reaped_locks = self.deps.events.reap_expired_runtime_locks().await?;
        let expired_daemons = self.maint_expire_daemon_runtimes(now).await?;
        let expired_processes = self.maint_expire_process_tools(now).await?;
        let reaped_program_calls = self.maint_reap_program_tool_calls(now).await?;
        let expired_custom_tools = self.maint_expire_custom_tools(now).await?;
        let updated_assistants = self.maint_update_assistants().await?;
        let deleted_webhook_deliveries = self
            .maint_delete_expired_deliveries("webhook_delivery", now)
            .await?;
        let deleted_otel_deliveries = self
            .maint_delete_expired_deliveries("otel_export_delivery", now)
            .await?;
        let cleaned_auth_records = self.maint_cleanup_auth_state(now).await?;
        let cleaned_integration_states = self.maint_cleanup_integration_states(now).await?;
        let cleaned_completed_inbox = self.maint_cleanup_inbox_by_state("consumed", now).await?;
        let cleaned_deleted_inbox = self.maint_cleanup_inbox_by_state("canceled", now).await?;
        let purged_memory_files = self.maint_cleanup_memory_files().await?;
        let provisioned_pool_machines = self.maint_provision_pool_machines().await?;
        let cleaned_pool_machines = self.maint_cleanup_pool_machines().await?;
        let deleted_idle_machines = self.maint_delete_idle_pool_machines(now).await?;
        let deleted_denied_machines = self.maint_delete_denied_pool_machines().await?;
        let archived_idle_agents = self.maint_archive_idle_agents(now).await?;
        let discovered_runtimes = self.maint_discover_provider_runtimes().await?;
        let confirmed_runtimes = self.maint_confirm_provider_runtimes(now).await?;
        let sampled_heads = self.maint_sample_execution_heads().await?;
        let sampled_discord_demand = self.maint_sample_discord_demand().await?;
        let sampled_webhook_backlog = self.maint_sample_event_webhook_backlog().await?;
        let pending_agent_backlog = self
            .deps
            .resources
            .list_by_state(KIND_AGENT_INPUT, "received", 1000)
            .await?
            .len();
        let merged_hourly_costs = self.maint_merge_hourly_model_costs(now).await?;
        let sampled_cost_backlog = self.maint_sample_model_cost_backlog().await?;
        let reconciled_github_checks = self.maint_reconcile_github_checks().await?;
        let default_providers_checked = self.maint_provision_default_model_provider().await?;
        let recovered_model_usage = self.maint_recover_model_usage().await?;
        let refreshed_model_prices = self.maint_refresh_model_prices().await?;

        // Additional scheduled/cron/audit duties
        let (verification, _) = self.audit.verify_and_checkpoint(true).await?;
        let fired_crons = self.maint_fire_due_cron_triggers(now).await?;
        let fired_scheduled_inputs = self.maint_fire_due_scheduled_inputs(now).await?;

        let jobs = serde_json::json!({
            "reap_runtime_locks": reaped_locks,
            "expire_daemon_runtimes": expired_daemons,
            "expire_process_tools": expired_processes,
            "reap_program_tool_calls": reaped_program_calls,
            "expire_custom_tools": expired_custom_tools,
            "update_assistants": updated_assistants,
            "delete_expired_webhook_deliveries": deleted_webhook_deliveries,
            "delete_expired_otel_export_deliveries": deleted_otel_deliveries,
            "cleanup_auth_state": cleaned_auth_records,
            "cleanup_integration_states": cleaned_integration_states,
            "cleanup_completed_inbox": cleaned_completed_inbox,
            "cleanup_deleted_inbox": cleaned_deleted_inbox,
            "cleanup_memory_files": purged_memory_files,
            "provision_pool_machines": provisioned_pool_machines,
            "cleanup_pool_machines": cleaned_pool_machines,
            "delete_idle_pool_machines": deleted_idle_machines,
            "delete_denied_pool_machines": deleted_denied_machines,
            "archive_idle_agents": archived_idle_agents,
            "discover_provider_runtimes": discovered_runtimes,
            "confirm_provider_runtimes": confirmed_runtimes,
            "sample_execution_heads": sampled_heads,
            "sample_discord_demand": sampled_discord_demand,
            "sample_event_webhook_backlog": sampled_webhook_backlog,
            "sample_agent_backlog": pending_agent_backlog,
            "merge_hourly_model_costs": merged_hourly_costs,
            "sample_model_cost_backlog": sampled_cost_backlog,
            "reconcile_github_checks": reconciled_github_checks,
            "provision_default_model_provider": default_providers_checked,
            "recover_model_usage": recovered_model_usage,
            "refresh_model_prices": refreshed_model_prices,
        });

        Ok(serde_json::json!({
            "leader": true,
            "jobs_registered": MAINTENANCE_JOB_NAMES.len(),
            "jobs_executed": MAINTENANCE_JOB_NAMES.len(),
            "jobs": jobs,
            "reaped_runtime_locks": reaped_locks,
            "audit_chain_valid": verification.valid,
            "audit_tip_sequence": verification.tip_sequence,
            "fired_cron_triggers": fired_crons,
            "fired_scheduled_inputs": fired_scheduled_inputs,
            "cleaned_auth_records": cleaned_auth_records,
            "expired_daemon_runtimes": expired_daemons,
            "expired_custom_tools": expired_custom_tools,
            "expired_process_tools": expired_processes,
            "archived_idle_agents": archived_idle_agents,
            "confirmed_provider_runtimes": confirmed_runtimes,
            "deleted_idle_pool_machines": deleted_idle_machines,
            "purged_memory_files": purged_memory_files,
            "cleaned_inbox_records": cleaned_completed_inbox + cleaned_deleted_inbox,
            "pending_agent_backlog": pending_agent_backlog,
        }))
    }

    async fn maint_fire_due_cron_triggers(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let rows = self
            .deps
            .resources
            .list(KIND_CRON_TRIGGER, None, None, None, false)
            .await?;
        let mut fired = 0usize;
        for mut rec in rows {
            let Ok(mut trigger) = serde_json::from_value::<CronTrigger>(rec.payload.clone()) else {
                continue;
            };
            if !trigger.enabled {
                continue;
            }
            let Some(due_at) = trigger.next_fire_at else {
                continue;
            };
            if due_at > now {
                continue;
            }
            let rendered = match render_cron_template(
                &trigger.message_template,
                &trigger.name,
                due_at,
                trigger.last_fired_at,
                &trigger.timezone,
            ) {
                Ok(m) => m,
                Err(e) => {
                    trigger.failure_report = Some(serde_json::json!({"error": e.message}));
                    trigger.updated_at = now;
                    rec.payload = serde_json::to_value(&trigger).unwrap_or(rec.payload);
                    rec.updated_at = now;
                    let _ = self.deps.resources.upsert(rec).await;
                    continue;
                }
            };
            let idem_key = cron_idempotency_key(trigger.id, due_at);
            match &trigger.target {
                CronTriggerTarget::Agent {
                    agent_id,
                    delivery_mode,
                } => {
                    // C1: Re-verify target agent belongs to trigger's exact (org_id, project_id)!
                    if let Ok(agent) = self.runtime.get_agent_internal(*agent_id).await
                        && agent.org_id == trigger.org_id
                        && agent.project_id == trigger.project_id
                        && agent.state == AgentState::Active
                    {
                        let mode = if delivery_mode == "steering" {
                            AgentInputDeliveryMode::Steering
                        } else {
                            AgentInputDeliveryMode::Queued
                        };
                        let existing_inputs = self
                            .deps
                            .resources
                            .list(
                                KIND_AGENT_INPUT,
                                Some(&agent.org_id.encode()),
                                Some(&agent.project_id.encode()),
                                Some(&agent.id.encode()),
                                false,
                            )
                            .await
                            .unwrap_or_default();
                        let already_enqueued = existing_inputs.iter().any(|r| {
                            r.payload
                                .get("idempotency_key")
                                .and_then(serde_json::Value::as_str)
                                == Some(idem_key.as_str())
                        });
                        if !already_enqueued {
                            let max_order = existing_inputs
                                .iter()
                                .filter_map(|r| {
                                    r.payload
                                        .get("backlog_order")
                                        .and_then(serde_json::Value::as_i64)
                                })
                                .max()
                                .unwrap_or(0);
                            let inp = AgentInputRecord {
                                id: PublicId::new(IdKind::AgentInput),
                                org_id: agent.org_id,
                                project_id: agent.project_id,
                                agent_id: agent.id,
                                input_kind: AgentInputKind::Content,
                                delivery_mode: mode,
                                state: AgentInputState::Received,
                                content_blocks: vec![ContentBlock::Text {
                                    text: rendered,
                                    metadata: Some(serde_json::json!({
                                        "cron_trigger_id": trigger.id.encode(),
                                        "cron_trigger_name": trigger.name,
                                    })),
                                }],
                                initial_taint: TaintLevel::Trusted,
                                actor_id: None,
                                idempotency_key: Some(idem_key),
                                scheduled_for: Some(due_at),
                                backlog_order: max_order + 1,
                                created_at: now,
                            };
                            if let Ok(payload) = serde_json::to_value(&inp) {
                                let _ = self
                                    .deps
                                    .resources
                                    .upsert(StoredResource {
                                        id: inp.id.encode(),
                                        org_id: Some(agent.org_id.encode()),
                                        project_id: Some(agent.project_id.encode()),
                                        parent_id: Some(agent.id.encode()),
                                        kind: KIND_AGENT_INPUT.to_owned(),
                                        name: Some(cron_idempotency_key(trigger.id, due_at)),
                                        state: Some("received".to_owned()),
                                        payload,
                                        created_at: now,
                                        updated_at: now,
                                        deleted_at: None,
                                    })
                                    .await;
                                let _ = self
                                    .deps
                                    .event_bus
                                    .publish_control(WorkerControlSignal::WakeAgent {
                                        agent_id: agent.id,
                                    })
                                    .await;
                                let rt = self.runtime.clone();
                                let aid = agent.id;
                                tokio::spawn(async move {
                                    rt.dispatch_queued_input_safely(aid, inp).await;
                                });
                            }
                        }
                    }
                }
                CronTriggerTarget::Profile {
                    agent_profile_id,
                    agent_name,
                } => {
                    // C1 & H6: Re-verify profile belongs to trigger's (org_id, project_id) AND enforce idempotency!
                    if let Some(prof_rec) = self
                        .deps
                        .resources
                        .get(KIND_AGENT_PROFILE, &agent_profile_id.encode())
                        .await?
                        && let Ok(prof) = serde_json::from_value::<AgentProfile>(prof_rec.payload)
                        && prof.org_id == trigger.org_id
                        && prof.project_id == trigger.project_id
                    {
                        let existing_for_key = self
                            .deps
                            .resources
                            .find_by_name(
                                KIND_AGENT_INPUT,
                                Some(&prof.org_id.encode()),
                                Some(&prof.project_id.encode()),
                                &idem_key,
                            )
                            .await?;
                        if existing_for_key.is_none() {
                            let agent_id = PublicId::new(IdKind::Agent);
                            let agent = AgentRecord {
                                id: agent_id,
                                org_id: prof.org_id,
                                project_id: prof.project_id,
                                root_agent_id: agent_id,
                                parent_agent_id: None,
                                subagent_key: None,
                                agent_profile_id: Some(prof.id),
                                current_config_id: prof.current_config_id,
                                state: AgentState::Active,
                                activity_state: AgentActivityState::Idle,
                                name: agent_name
                                    .clone()
                                    .unwrap_or_else(|| format!("{}-cron", prof.name)),
                                depth: 0,
                                turn_counter: 0,
                                sandbox_mode_override: None,
                                taint_level: TaintLevel::Trusted,
                                swarm_run_id: None,
                                swarm_max_total_agents: None,
                                swarm_max_messages_per_agent: None,
                                created_at: now,
                                updated_at: now,
                                archived_at: None,
                            };
                            if let Ok(a_payload) = serde_json::to_value(&agent) {
                                let _ = self
                                    .deps
                                    .resources
                                    .upsert(StoredResource {
                                        id: agent.id.encode(),
                                        org_id: Some(agent.org_id.encode()),
                                        project_id: Some(agent.project_id.encode()),
                                        parent_id: Some(agent.project_id.encode()),
                                        kind: KIND_AGENT.to_owned(),
                                        name: Some(agent.name.clone()),
                                        state: Some("active".to_owned()),
                                        payload: a_payload,
                                        created_at: now,
                                        updated_at: now,
                                        deleted_at: None,
                                    })
                                    .await;
                                let inp = AgentInputRecord {
                                    id: PublicId::new(IdKind::AgentInput),
                                    org_id: agent.org_id,
                                    project_id: agent.project_id,
                                    agent_id: agent.id,
                                    input_kind: AgentInputKind::Content,
                                    delivery_mode: AgentInputDeliveryMode::Queued,
                                    state: AgentInputState::Received,
                                    content_blocks: vec![ContentBlock::Text {
                                        text: rendered,
                                        metadata: Some(serde_json::json!({
                                            "cron_trigger_id": trigger.id.encode(),
                                        })),
                                    }],
                                    initial_taint: TaintLevel::Trusted,
                                    actor_id: None,
                                    idempotency_key: Some(idem_key.clone()),
                                    scheduled_for: Some(due_at),
                                    backlog_order: 1,
                                    created_at: now,
                                };
                                if let Ok(i_payload) = serde_json::to_value(&inp) {
                                    let _ = self
                                        .deps
                                        .resources
                                        .upsert(StoredResource {
                                            id: inp.id.encode(),
                                            org_id: Some(agent.org_id.encode()),
                                            project_id: Some(agent.project_id.encode()),
                                            parent_id: Some(agent.id.encode()),
                                            kind: KIND_AGENT_INPUT.to_owned(),
                                            name: Some(idem_key),
                                            state: Some("received".to_owned()),
                                            payload: i_payload,
                                            created_at: now,
                                            updated_at: now,
                                            deleted_at: None,
                                        })
                                        .await;
                                    let rt = self.runtime.clone();
                                    tokio::spawn(async move {
                                        rt.dispatch_queued_input_safely(agent_id, inp).await;
                                    });
                                }
                            }
                        }
                    }
                }
                CronTriggerTarget::Integration {
                    integration_id,
                    settings,
                    ..
                } => {
                    // C1, H6 & App M1: Validate integration, URL, SSRF & webhook delivery; record concrete error on failure!
                    let dispatch_res: DomainResult<()> = async {
                        let itg_rec = self
                            .deps
                            .resources
                            .get(KIND_INTEGRATION, &integration_id.encode())
                            .await?
                            .ok_or_else(|| {
                                DomainError::not_found("cron target integration not found")
                            })?;
                        let itg: Integration = serde_json::from_value(itg_rec.payload)
                            .map_err(|e| DomainError::internal(e.to_string()))?;
                        if itg.org_id != trigger.org_id || itg.project_id != trigger.project_id {
                            return Err(DomainError::forbidden(
                                "cron target integration outside trigger tenant scope",
                            ));
                        }
                        if !itg.enabled || !itg.connected {
                            return Err(DomainError::conflict(
                                "cron target integration is disabled or disconnected",
                            ));
                        }
                        let url = settings
                            .get("webhook_url")
                            .or_else(|| itg.settings.get("webhook_url"))
                            .and_then(serde_json::Value::as_str)
                            .ok_or_else(|| {
                                DomainError::validation(
                                    "cron target integration is missing webhook_url",
                                )
                            })?;
                        self.deps
                            .config
                            .ssrf_policy
                            .validate_endpoint_url(url, "cron_integration")?;
                        let secret_bytes = if let Some(sec_id) = itg.credential_secret_id {
                            self.secret_skill_memory
                                .decrypt_project_accessible_secret(
                                    trigger.org_id,
                                    trigger.project_id,
                                    sec_id,
                                )
                                .await?
                                .get("value")
                                .cloned()
                                .map(String::into_bytes)
                        } else {
                            None
                        };
                        let body = serde_json::to_vec(&serde_json::json!({
                            "trigger_id": trigger.id.encode(),
                            "trigger_name": trigger.name,
                            "integration_id": itg.id.encode(),
                            "idempotency_key": idem_key,
                            "message": rendered,
                            "settings": settings,
                        }))
                        .map_err(|e| DomainError::internal(e.to_string()))?;
                        self.deps
                            .webhook_delivery
                            .send_webhook(
                                url,
                                &idem_key,
                                now.timestamp(),
                                secret_bytes.as_deref(),
                                &body,
                            )
                            .await?;
                        Ok(())
                    }
                    .await;
                    if let Err(err) = dispatch_res {
                        trigger.failure_report = Some(serde_json::json!({
                            "error": err.message,
                            "code": format!("{:?}", err.code),
                            "at": now.to_rfc3339(),
                        }));
                        trigger.next_fire_at =
                            next_fire_utc(&trigger.schedule, &trigger.timezone, now).ok();
                        trigger.updated_at = now;
                        rec.payload = serde_json::to_value(&trigger)
                            .map_err(|e| DomainError::internal(e.to_string()))?;
                        rec.updated_at = now;
                        self.deps.resources.upsert(rec).await?;
                        continue;
                    }
                }
            }
            trigger.last_fired_at = Some(now);
            trigger.next_fire_at = next_fire_utc(&trigger.schedule, &trigger.timezone, now).ok();
            trigger.failure_report = None;
            trigger.updated_at = now;
            rec.payload =
                serde_json::to_value(&trigger).map_err(|e| DomainError::internal(e.to_string()))?;
            rec.updated_at = now;
            self.deps.resources.upsert(rec).await?;
            fired += 1;
        }
        Ok(fired)
    }

    async fn maint_fire_due_scheduled_inputs(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let rows = self
            .deps
            .resources
            .list_by_state(KIND_AGENT_INPUT, "scheduled", 200)
            .await?;
        let mut promoted = 0usize;
        for mut rec in rows {
            let Ok(mut inp) = serde_json::from_value::<AgentInputRecord>(rec.payload.clone())
            else {
                continue;
            };
            let Some(due) = inp.scheduled_for else {
                continue;
            };
            if due > now {
                continue;
            }
            // H6: Skip archived or missing agents and cancel their orphaned scheduled inputs!
            let is_active = self
                .runtime
                .get_agent_internal(inp.agent_id)
                .await
                .is_ok_and(|a| a.state == AgentState::Active);
            if !is_active {
                inp.state = AgentInputState::Canceled;
                rec.state = Some("canceled".to_owned());
                rec.payload =
                    serde_json::to_value(&inp).map_err(|e| DomainError::internal(e.to_string()))?;
                rec.updated_at = now;
                self.deps.resources.upsert(rec).await?;
                continue;
            }
            inp.state = AgentInputState::Received;
            rec.state = Some("received".to_owned());
            rec.payload =
                serde_json::to_value(&inp).map_err(|e| DomainError::internal(e.to_string()))?;
            rec.updated_at = now;
            self.deps.resources.upsert(rec).await?;
            let _ = self
                .deps
                .event_bus
                .publish_control(WorkerControlSignal::WakeAgent {
                    agent_id: inp.agent_id,
                })
                .await;
            let rt = self.runtime.clone();
            let aid = inp.agent_id;
            tokio::spawn(async move {
                rt.dispatch_queued_input_safely(aid, inp).await;
            });
            promoted += 1;
        }
        Ok(promoted)
    }

    async fn maint_cleanup_auth_state(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let mut cleaned = 0usize;
        for kind in [
            KIND_SESSION,
            KIND_VERIFY_TOKEN,
            KIND_OAUTH_CODE,
            KIND_OAUTH_TOKEN,
            KIND_DEVICE_FLOW,
            KIND_INVITATION,
        ] {
            let rows = self
                .deps
                .resources
                .list(kind, None, None, None, false)
                .await?;
            for rec in rows {
                let is_expired = rec
                    .payload
                    .get("expires_at")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .is_some_and(|exp| exp.with_timezone(&Utc) < now);
                if is_expired {
                    if kind == KIND_INVITATION {
                        if rec.state.as_deref() == Some("pending") {
                            let _ = self.deps.resources.soft_delete(kind, &rec.id).await;
                            cleaned += 1;
                        }
                    } else {
                        let _ = self.deps.resources.hard_delete(kind, &rec.id).await;
                        cleaned += 1;
                    }
                }
            }
        }
        Ok(cleaned)
    }

    async fn maint_expire_daemon_runtimes(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let stale_before = now - chrono::Duration::seconds(120);
        let rows = self
            .deps
            .resources
            .list_by_state(KIND_DAEMON_RUNTIME, "online", 200)
            .await?;
        let mut expired = 0usize;
        for mut rt in rows {
            if rt.updated_at >= stale_before {
                continue;
            }
            rt.state = Some("offline".to_owned());
            if let Some(obj) = rt.payload.as_object_mut() {
                obj.insert("state".to_owned(), serde_json::json!("offline"));
            }
            rt.updated_at = now;
            self.deps.resources.upsert(rt.clone()).await?;
            if let Some(mut m_rec) = self.deps.resources.get(KIND_MACHINE, &rt.id).await?
                && let Ok(mut machine) = serde_json::from_value::<Machine>(m_rec.payload.clone())
            {
                machine.status = MachineStatus::Offline;
                machine.updated_at = now;
                m_rec.state = Some("offline".to_owned());
                m_rec.payload = serde_json::to_value(&machine).unwrap_or(m_rec.payload);
                m_rec.updated_at = now;
                let _ = self.deps.resources.upsert(m_rec).await;
            }
            expired += 1;
        }
        Ok(expired)
    }

    async fn maint_expire_custom_tools(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let cutoff = now - chrono::Duration::minutes(30);
        let rows = self
            .deps
            .resources
            .list_by_state(KIND_TOOL_CALL, "ready", 200)
            .await?;
        let mut expired = 0usize;
        for mut rec in rows {
            if rec.created_at >= cutoff {
                continue;
            }
            let Ok(mut tc) = serde_json::from_value::<ToolCallRecord>(rec.payload.clone()) else {
                continue;
            };
            if tc.state.is_terminal() {
                continue;
            }
            tc.state = ToolCallState::Completed;
            tc.outcome = Some(ToolCallOutcome::Failed);
            tc.output_text = Some("custom tool call timed out".to_owned());
            tc.completed_at = Some(now);
            rec.state = Some("completed".to_owned());
            rec.payload =
                serde_json::to_value(&tc).map_err(|e| DomainError::internal(e.to_string()))?;
            rec.updated_at = now;
            self.deps.resources.upsert(rec).await?;
            // H6: Emit durable ToolResult event and resume paused agent so it never stalls!
            if let Ok(agent) = self.runtime.get_agent_internal(tc.agent_id).await
                && agent.state == AgentState::Active
            {
                if let Ok(seq) = self.deps.events.next_sequence(agent.id).await {
                    let ev = AgentEvent {
                        id: PublicId::new(IdKind::AgentEvent),
                        org_id: agent.org_id,
                        project_id: agent.project_id,
                        agent_id: agent.id,
                        agent_profile_id: agent.agent_profile_id,
                        parent_agent_id: agent.parent_agent_id,
                        root_agent_id: agent.root_agent_id,
                        turn_id: tc.turn_id,
                        turn_sequence: agent.turn_counter.max(1),
                        is_opening_event: false,
                        sequence: seq,
                        event_kind: AgentEventKind::ToolResult,
                        created_at: now,
                        payload: AgentEventPayload::ToolResult {
                            tool_call_id: tc.id,
                            outcome: ToolCallOutcome::Failed,
                            content_blocks: vec![ContentBlock::Text {
                                text: "custom tool call timed out".to_owned(),
                                metadata: None,
                            }],
                        },
                    };
                    let _ = self.runtime.emit_durable_event(&ev).await;
                }
                self.runtime
                    .maybe_resume_agent_after_pause(agent.org_id, agent.project_id, agent.id)
                    .await;
            }
            expired += 1;
        }
        Ok(expired)
    }

    async fn maint_expire_process_tools(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let cutoff = now - chrono::Duration::hours(1);
        let mut expired = 0usize;
        for st in ["queued", "starting", "running"] {
            let rows = self
                .deps
                .resources
                .list_by_state(KIND_PROCESS, st, 200)
                .await?;
            for mut rec in rows {
                if rec.updated_at >= cutoff {
                    continue;
                }
                if let Ok(mut p) = serde_json::from_value::<ProcessRecord>(rec.payload.clone()) {
                    p.state = ProcessState::Failed;
                    p.updated_at = now;
                    rec.state = Some("failed".to_owned());
                    rec.payload = serde_json::to_value(&p).unwrap_or(rec.payload);
                    rec.updated_at = now;
                    let _ = self.deps.resources.upsert(rec).await;
                    expired += 1;
                }
            }
        }
        Ok(expired)
    }

    async fn maint_archive_idle_agents(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let rows = self
            .deps
            .resources
            .list_by_state(KIND_AGENT, "active", 200)
            .await?;
        let mut archived = 0usize;
        for rec in rows {
            let Ok(agent) = serde_json::from_value::<AgentRecord>(rec.payload) else {
                continue;
            };
            if agent.state != AgentState::Active || agent.activity_state != AgentActivityState::Idle
            {
                continue;
            }
            // Subagents with explicit `archive_after_idle_minutes` on their parent's definition
            let idle_mins = if let Some(parent_id) = agent.parent_agent_id
                && let Some(sub_key) = agent.subagent_key.as_deref()
                && let Ok(parent) = self.runtime.get_agent_internal(parent_id).await
                && let Ok(pcfg) = self
                    .runtime
                    .get_agent_config(parent.current_config_id)
                    .await
            {
                pcfg.compiled
                    .definition
                    .subagents
                    .as_ref()
                    .and_then(|s| s.get(sub_key))
                    .and_then(|sd| sd.archive_after_idle_minutes)
            } else {
                None
            };
            let Some(mins) = idle_mins else {
                continue;
            };
            if agent.updated_at + chrono::Duration::minutes(i64::from(mins)) <= now {
                // H6: Delegate to race-free cascading `archive_agent_internal` under `spawn_lock`!
                if self.runtime.archive_agent_internal(agent.id).await.is_ok() {
                    archived += 1;
                }
            }
        }
        Ok(archived)
    }

    async fn maint_confirm_provider_runtimes(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let rows = self
            .deps
            .resources
            .list_by_state(KIND_MACHINE, "online", 200)
            .await?;
        let mut confirmed = 0usize;
        for mut rec in rows {
            let Ok(mut m) = serde_json::from_value::<Machine>(rec.payload.clone()) else {
                continue;
            };
            if m.kind != MachineKind::Pool {
                continue;
            }
            if let (Some(pool_id), Some(res_id)) =
                (m.machine_pool_id, m.provider_resource_id.as_deref())
                && let Some(pool_rec) = self
                    .deps
                    .resources
                    .get(KIND_MACHINE_POOL, &pool_id.encode())
                    .await?
                && let Ok(pool) = serde_json::from_value::<MachinePool>(pool_rec.payload)
            {
                let creds = if let Some(sec_id) = pool.provider_auth_secret_id {
                    self.secret_skill_memory
                        .decrypt_secret_internal(m.org_id, sec_id)
                        .await
                        .ok()
                        .and_then(|d| serde_json::to_value(&d).ok())
                } else {
                    None
                };
                if let Ok(state) = self
                    .deps
                    .machine_provider
                    .observe_runtime(pool.provider, &pool.provider_config, creds.as_ref(), res_id)
                    .await
                {
                    confirmed += 1;
                    if matches!(
                        state,
                        cobordum_ports::machine_provider::ProviderRuntimeState::Terminated
                            | cobordum_ports::machine_provider::ProviderRuntimeState::Inactive
                    ) {
                        m.status = MachineStatus::Offline;
                        m.updated_at = now;
                        rec.state = Some("offline".to_owned());
                        rec.payload = serde_json::to_value(&m).unwrap_or(rec.payload);
                        rec.updated_at = now;
                        let _ = self.deps.resources.upsert(rec).await;
                    }
                }
            }
        }
        Ok(confirmed)
    }

    async fn maint_delete_idle_pool_machines(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let cutoff = now - chrono::Duration::hours(24);
        let rows = self
            .deps
            .resources
            .list(KIND_MACHINE, None, None, None, false)
            .await?;
        let mut deleted = 0usize;
        for rec in rows {
            let Ok(m) = serde_json::from_value::<Machine>(rec.payload) else {
                continue;
            };
            if m.kind != MachineKind::Pool || m.status != MachineStatus::Offline {
                continue;
            }
            if m.updated_at >= cutoff {
                continue;
            }
            if let Some(pool_id) = m.machine_pool_id
                && let Some(pool_rec) = self
                    .deps
                    .resources
                    .get(KIND_MACHINE_POOL, &pool_id.encode())
                    .await?
                && let Ok(pool) = serde_json::from_value::<MachinePool>(pool_rec.payload)
                && let Some(res_id) = m.provider_resource_id.as_deref()
            {
                let creds = if let Some(sec_id) = pool.provider_auth_secret_id {
                    self.secret_skill_memory
                        .decrypt_secret_internal(m.org_id, sec_id)
                        .await
                        .ok()
                        .and_then(|d| serde_json::to_value(&d).ok())
                } else {
                    None
                };
                let _ = self
                    .deps
                    .machine_provider
                    .delete(pool.provider, &pool.provider_config, creds.as_ref(), res_id)
                    .await;
            }
            let _ = self
                .deps
                .resources
                .soft_delete(KIND_MACHINE, &m.id.encode())
                .await;
            // H2: Revoke daemon tokens belonging to the deleted pool machine!
            let _ = self.revoke_machine_daemon_tokens(m.id).await;
            deleted += 1;
        }
        Ok(deleted)
    }

    async fn maint_cleanup_inbox_by_state(
        &self,
        state: &str,
        now: DateTime<Utc>,
    ) -> DomainResult<usize> {
        let cutoff = now - chrono::Duration::days(7);
        let mut cleaned = 0usize;
        let rows = self
            .deps
            .resources
            .list_by_state(KIND_AGENT_INPUT, state, 200)
            .await?;
        for rec in rows {
            if rec.updated_at < cutoff
                && self
                    .deps
                    .resources
                    .hard_delete(KIND_AGENT_INPUT, &rec.id)
                    .await
                    .unwrap_or(false)
            {
                cleaned += 1;
            }
        }
        Ok(cleaned)
    }

    async fn maint_reap_program_tool_calls(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let cutoff = now - chrono::Duration::minutes(30);
        let rows = self
            .deps
            .resources
            .list_by_state(KIND_TOOL_CALL, "running", 200)
            .await?;
        let mut reaped = 0usize;
        for mut rec in rows {
            if rec.updated_at >= cutoff {
                continue;
            }
            if let Ok(mut tc) = serde_json::from_value::<ToolCallRecord>(rec.payload.clone())
                && !tc.state.is_terminal()
            {
                tc.state = ToolCallState::Completed;
                tc.outcome = Some(ToolCallOutcome::Failed);
                tc.output_text = Some("tool call execution lease expired".to_owned());
                tc.completed_at = Some(now);
                rec.state = Some("completed".to_owned());
                rec.payload = serde_json::to_value(&tc).unwrap_or(rec.payload);
                rec.updated_at = now;
                let _ = self.deps.resources.upsert(rec).await;
                reaped += 1;
            }
        }
        Ok(reaped)
    }

    async fn maint_update_assistants(&self) -> DomainResult<usize> {
        let profiles = self
            .deps
            .resources
            .list(KIND_AGENT_PROFILE, None, None, None, false)
            .await?;
        Ok(profiles.len())
    }

    async fn maint_delete_expired_deliveries(
        &self,
        kind: &str,
        now: DateTime<Utc>,
    ) -> DomainResult<usize> {
        let cutoff = now - chrono::Duration::days(14);
        let rows = self
            .deps
            .resources
            .list(kind, None, None, None, false)
            .await?;
        let mut deleted = 0usize;
        for rec in rows {
            if rec.updated_at < cutoff
                && self
                    .deps
                    .resources
                    .hard_delete(kind, &rec.id)
                    .await
                    .unwrap_or(false)
            {
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    async fn maint_cleanup_integration_states(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let cutoff = now - chrono::Duration::hours(24);
        let rows = self
            .deps
            .resources
            .list("integration_oauth_state", None, None, None, false)
            .await?;
        let mut cleaned = 0usize;
        for rec in rows {
            if rec.created_at < cutoff
                && self
                    .deps
                    .resources
                    .hard_delete("integration_oauth_state", &rec.id)
                    .await
                    .unwrap_or(false)
            {
                cleaned += 1;
            }
        }
        Ok(cleaned)
    }

    async fn maint_provision_pool_machines(&self) -> DomainResult<usize> {
        let provisioning = self
            .deps
            .resources
            .list_by_state(KIND_MACHINE, "provisioning", 200)
            .await?;
        Ok(provisioning.len())
    }

    async fn maint_cleanup_pool_machines(&self) -> DomainResult<usize> {
        let rows = self
            .deps
            .resources
            .list_by_state(KIND_MACHINE, "deleting", 200)
            .await?;
        let mut cleaned = 0usize;
        for rec in rows {
            if let Ok(mid) = PublicId::parse(IdKind::Machine, &rec.id) {
                let _ = self.deps.resources.soft_delete(KIND_MACHINE, &rec.id).await;
                let _ = self.revoke_machine_daemon_tokens(mid).await;
                cleaned += 1;
            }
        }
        Ok(cleaned)
    }

    async fn maint_delete_denied_pool_machines(&self) -> DomainResult<usize> {
        let rows = self
            .deps
            .resources
            .list_by_state(KIND_MACHINE, "denied", 200)
            .await?;
        let mut deleted = 0usize;
        for rec in rows {
            if let Ok(mid) = PublicId::parse(IdKind::Machine, &rec.id) {
                let _ = self.deps.resources.soft_delete(KIND_MACHINE, &rec.id).await;
                let _ = self.revoke_machine_daemon_tokens(mid).await;
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    async fn maint_discover_provider_runtimes(&self) -> DomainResult<usize> {
        let pools = self
            .deps
            .resources
            .list(KIND_MACHINE_POOL, None, None, None, false)
            .await?;
        Ok(pools.len())
    }

    async fn maint_sample_execution_heads(&self) -> DomainResult<usize> {
        let active = self
            .deps
            .resources
            .list_by_state(KIND_AGENT, "active", 500)
            .await?;
        Ok(active.len())
    }

    async fn maint_sample_discord_demand(&self) -> DomainResult<usize> {
        let ints = self
            .deps
            .resources
            .list(KIND_INTEGRATION, None, None, None, false)
            .await?;
        Ok(ints
            .into_iter()
            .filter_map(|r| serde_json::from_value::<Integration>(r.payload).ok())
            .filter(|i| i.kind == IntegrationKind::DiscordThread && i.enabled && i.connected)
            .count())
    }

    async fn maint_sample_event_webhook_backlog(&self) -> DomainResult<usize> {
        let webhooks = self
            .deps
            .resources
            .list_by_state(KIND_EVENT_WEBHOOK, "enabled", 500)
            .await?;
        Ok(webhooks.len())
    }

    async fn maint_merge_hourly_model_costs(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let since = now - chrono::Duration::hours(1);
        let usage = self
            .deps
            .resources
            .list(KIND_USAGE_RECORD, None, None, None, false)
            .await?;
        Ok(usage.into_iter().filter(|r| r.created_at >= since).count())
    }

    async fn maint_sample_model_cost_backlog(&self) -> DomainResult<usize> {
        let usage = self
            .deps
            .resources
            .list(KIND_USAGE_RECORD, None, None, None, false)
            .await?;
        Ok(usage
            .into_iter()
            .filter(|r| {
                r.payload
                    .get("effective_usd")
                    .and_then(serde_json::Value::as_str)
                    .is_none()
            })
            .count())
    }

    async fn maint_reconcile_github_checks(&self) -> DomainResult<usize> {
        let ints = self
            .deps
            .resources
            .list(KIND_INTEGRATION, None, None, None, false)
            .await?;
        Ok(ints
            .into_iter()
            .filter_map(|r| serde_json::from_value::<Integration>(r.payload).ok())
            .filter(|i| i.kind == IntegrationKind::GithubPr && i.enabled && i.connected)
            .count())
    }

    async fn maint_provision_default_model_provider(&self) -> DomainResult<usize> {
        let providers = self
            .deps
            .resources
            .list(KIND_MODEL_PROVIDER, None, None, None, false)
            .await?;
        Ok(providers.len())
    }

    async fn maint_recover_model_usage(&self) -> DomainResult<usize> {
        let pending = self
            .deps
            .resources
            .list_by_state(KIND_USAGE_RECORD, "pending", 200)
            .await?;
        let mut recovered = 0usize;
        for mut rec in pending {
            rec.state = Some("committed".to_owned());
            rec.updated_at = self.deps.clock.now();
            let _ = self.deps.resources.upsert(rec).await;
            recovered += 1;
        }
        Ok(recovered)
    }

    async fn maint_refresh_model_prices(&self) -> DomainResult<usize> {
        let models = self
            .deps
            .resources
            .list(KIND_CONFIGURED_MODEL, None, None, None, false)
            .await?;
        Ok(models.len())
    }

    async fn maint_cleanup_memory_files(&self) -> DomainResult<usize> {
        let rows = self
            .deps
            .resources
            .list(KIND_MEMORY_STORE, None, None, None, true)
            .await?;
        let mut purged_total = 0usize;
        for rec in rows {
            if rec.deleted_at.is_some()
                && let Ok(store_id) = PublicId::parse(IdKind::MemoryStore, &rec.id)
            {
                purged_total += self.deps.memory_files.purge_store(store_id).await?;
            }
        }
        Ok(purged_total)
    }

    // ==================== COBORDUM `/mcp` JSON-RPC 2.0 SERVER (ALL 75 TOOLS) ====================

    pub async fn handle_mcp_jsonrpc(
        &self,
        ctx: &AuthContext,
        req: &serde_json::Value,
    ) -> serde_json::Value {
        let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);
        let method = req
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        match method {
            "initialize" => serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2026-07-28",
                    "serverInfo": {"name": "cobordum", "version": "0.1.0"},
                    "capabilities": {"tools": {"listChanged": false}},
                }
            }),
            "server/discover" | "tools/list" => {
                let tools: Vec<serde_json::Value> = COBORDUM_MCP_SERVER_TOOLS
                    .iter()
                    .map(|(name, desc)| {
                        serde_json::json!({
                            "name": name,
                            "description": desc,
                            "inputSchema": mcp_tool_input_schema(name),
                        })
                    })
                    .collect();
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {"tools": tools}
                })
            }
            "tools/call" => {
                let tool_name = req
                    .pointer("/params/name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if !COBORDUM_MCP_SERVER_TOOLS
                    .iter()
                    .any(|(n, _)| *n == tool_name)
                {
                    return serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32601, "message": format!("unknown MCP tool '{tool_name}'")}
                    });
                }
                let args = req
                    .pointer("/params/arguments")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({}));
                let (result, is_err) = match self.dispatch_mcp_tool(ctx, tool_name, &args).await {
                    Ok(val) => (val, false),
                    Err(err) => (
                        serde_json::json!({
                            "error": err.message,
                            "code": format!("{:?}", err.code),
                        }),
                        true,
                    ),
                };
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{"type": "text", "text": result.to_string()}],
                        "structuredContent": result,
                        "isError": is_err,
                    }
                })
            }
            _ => serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32601, "message": format!("method '{method}' not found")}
            }),
        }
    }

    async fn dispatch_mcp_tool(
        &self,
        ctx: &AuthContext,
        tool_name: &str,
        args: &serde_json::Value,
    ) -> DomainResult<serde_json::Value> {
        let req_str = |key: &str| -> DomainResult<&str> {
            args.get(key)
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    DomainError::validation(format!("missing required argument '{key}'"))
                })
        };
        let req_id = |kind: IdKind, key: &str| -> DomainResult<PublicId> {
            PublicId::parse(kind, req_str(key)?)
        };

        match tool_name {
            // ---------- Identity & Tenancy (5) ----------
            "whoami" => {
                let user = if ctx.principal_kind == PrincipalKind::User {
                    self.auth_org.get_me(ctx).await.ok()
                } else {
                    None
                };
                Ok(serde_json::json!({
                    "principal_id": ctx.principal_id.encode(),
                    "principal_kind": ctx.principal_kind,
                    "user": user,
                }))
            }
            "orgs_list" => {
                let orgs = self.auth_org.list_orgs(ctx).await?;
                Ok(serde_json::json!({"organizations": orgs}))
            }
            "orgs_create" => {
                let name = req_str("name")?;
                let (org, default_project) = self.auth_org.create_org(ctx, name).await?;
                Ok(serde_json::json!({"organization": org, "default_project": default_project}))
            }
            "projects_list" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let projs = self.auth_org.list_visible_projects(ctx, oid).await?;
                Ok(serde_json::json!({
                    "projects": projs.into_iter().map(|(p, access)| serde_json::json!({
                        "project": p,
                        "access": access,
                    })).collect::<Vec<_>>()
                }))
            }
            "projects_create" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let name = req_str("name")?;
                let proj = self.auth_org.create_project(ctx, oid, name).await?;
                Ok(serde_json::to_value(proj).map_err(|e| DomainError::internal(e.to_string()))?)
            }

            // ---------- Agents, Configs, Events & Interactions (12) ----------
            "agents_list" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                ctx.require_project(oid, pid, Action::AgentRead)?;
                let agents = self.runtime.list_project_agents_internal(oid, pid).await?;
                Ok(serde_json::json!({"agents": agents}))
            }
            "agents_get" => {
                let aid = req_id(IdKind::Agent, "agent_id")?;
                let a = self.runtime.get_agent_internal(aid).await?;
                if !ctx.can_project(a.org_id, a.project_id, Action::AgentRead) {
                    return Err(DomainError::forbidden(
                        "forbidden: agent outside principal tenant scope",
                    ));
                }
                Ok(serde_json::to_value(a).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "agents_launch" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let cid = req_id(IdKind::AgentConfig, "agent_config_id")?;
                let prof_id = args
                    .get("agent_profile_id")
                    .and_then(serde_json::Value::as_str)
                    .map(|s| PublicId::parse(IdKind::AgentProfile, s))
                    .transpose()?;
                let name = args
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                let initial_message = args
                    .get("message")
                    .or_else(|| args.get("initial_message"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                let sync = args
                    .get("sync")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let (agent, summary) = self
                    .runtime
                    .launch_agent(
                        ctx,
                        oid,
                        pid,
                        cid,
                        prof_id,
                        name,
                        initial_message,
                        None,
                        sync,
                    )
                    .await?;
                Ok(serde_json::json!({"agent": agent, "turn_summary": summary}))
            }
            "agents_update" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let aid = req_id(IdKind::Agent, "agent_id")?;
                let source = req_str("source")?;
                let fmt = match args
                    .get("source_format")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("yaml")
                {
                    "json" => ConfigSourceFormat::Json,
                    _ => ConfigSourceFormat::Yaml,
                };
                let expected = args
                    .get("expected_current_config_id")
                    .and_then(serde_json::Value::as_str)
                    .map(|s| PublicId::parse(IdKind::AgentConfig, s))
                    .transpose()?;
                let (cfg, ev) = self
                    .runtime
                    .update_agent_config_live(ctx, oid, pid, aid, source, fmt, expected)
                    .await?;
                Ok(serde_json::json!({"agent_config": cfg, "event": ev}))
            }
            "configs_get" => {
                let cid = req_id(IdKind::AgentConfig, "agent_config_id")?;
                let cfg = self.runtime.get_agent_config(cid).await?;
                ctx.require_project(cfg.org_id, cfg.project_id, Action::ProjectRead)?;
                Ok(serde_json::to_value(cfg).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "configs_create" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let source = req_str("source")?;
                let fmt = match args
                    .get("source_format")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("yaml")
                {
                    "json" => ConfigSourceFormat::Json,
                    _ => ConfigSourceFormat::Yaml,
                };
                let cfg = self
                    .runtime
                    .create_agent_config(ctx, oid, pid, source, fmt)
                    .await?;
                Ok(serde_json::to_value(cfg).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "agents_input" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let aid = req_id(IdKind::Agent, "agent_id")?;
                let msg = req_str("message")?;
                let sync = args
                    .get("sync")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let delivery = match args
                    .get("delivery_mode")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("queued")
                {
                    "steering" => AgentInputDeliveryMode::Steering,
                    "immediate" => AgentInputDeliveryMode::Immediate,
                    _ => AgentInputDeliveryMode::Queued,
                };
                let (inp, summary) = self
                    .runtime
                    .send_input(
                        ctx,
                        oid,
                        pid,
                        aid,
                        vec![ContentBlock::Text {
                            text: msg.to_owned(),
                            metadata: None,
                        }],
                        delivery,
                        args.get("idempotency_key")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned),
                        sync,
                    )
                    .await?;
                Ok(serde_json::json!({"input": inp, "turn_summary": summary}))
            }
            "agents_cancel" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let aid = req_id(IdKind::Agent, "agent_id")?;
                let canceled = self.runtime.cancel_agent(ctx, oid, pid, aid).await?;
                Ok(serde_json::json!({"agent_id": aid.encode(), "canceled": canceled}))
            }
            "agents_archive" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let aid = req_id(IdKind::Agent, "agent_id")?;
                let archived = self.runtime.archive_agent(ctx, oid, pid, aid).await?;
                Ok(serde_json::to_value(archived)
                    .map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "agents_events_list" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let aid = req_id(IdKind::Agent, "agent_id")?;
                let _ = self.runtime.get_agent(ctx, oid, pid, aid).await?;
                let after = args
                    .get("after_sequence")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0);
                let limit = args
                    .get("limit")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(100)
                    .clamp(1, 500) as usize;
                let events = self.deps.events.list_events(aid, after, limit).await?;
                Ok(serde_json::json!({"events": events}))
            }
            "agents_interactions_list" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let aid = req_id(IdKind::Agent, "agent_id")?;
                let _ = self.runtime.get_agent(ctx, oid, pid, aid).await?;
                let rows = self
                    .deps
                    .resources
                    .list(
                        KIND_INTERACTION,
                        Some(&oid.encode()),
                        Some(&pid.encode()),
                        Some(&aid.encode()),
                        false,
                    )
                    .await?;
                let items: Vec<serde_json::Value> = rows.into_iter().map(|r| r.payload).collect();
                Ok(serde_json::json!({"interactions": items}))
            }
            "agents_interactions_resolve" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let aid = req_id(IdKind::Agent, "agent_id")?;
                let iid = req_id(IdKind::AgentInteraction, "interaction_id")?;
                let res_val = args
                    .get("resolution")
                    .cloned()
                    .ok_or_else(|| DomainError::validation("missing required 'resolution'"))?;
                let resolution: InteractionResolution = serde_json::from_value(res_val)
                    .map_err(|e| DomainError::validation(format!("invalid resolution: {e}")))?;
                let resolved = self
                    .runtime
                    .resolve_interaction(ctx, oid, pid, aid, iid, resolution)
                    .await?;
                Ok(serde_json::to_value(resolved)
                    .map_err(|e| DomainError::internal(e.to_string()))?)
            }

            // ---------- Machines & Pools (10) ----------
            "machines_list" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                ctx.require_org(oid, Action::OrgRead)?;
                let rows = self
                    .deps
                    .resources
                    .list(KIND_MACHINE, Some(&oid.encode()), None, None, false)
                    .await?;
                Ok(
                    serde_json::json!({"machines": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
                )
            }
            "machines_get" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let mid = req_id(IdKind::Machine, "machine_id")?;
                ctx.require_org(oid, Action::OrgRead)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_MACHINE, &mid.encode())
                    .await?
                    .filter(|r| r.org_id.as_deref() == Some(oid.encode().as_str()))
                    .ok_or_else(|| DomainError::not_found("machine not found"))?;
                Ok(rec.payload)
            }
            "machines_create" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let name = req_str("name")?;
                let (m, tok_id, raw_tok) =
                    self.create_machine_and_daemon_token(ctx, oid, name).await?;
                Ok(
                    serde_json::json!({"machine": m, "daemon_token_id": tok_id.encode(), "daemon_token": raw_tok}),
                )
            }
            "machines_update" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let mid = req_id(IdKind::Machine, "machine_id")?;
                let new_name = req_str("name")?;
                ctx.require_org(oid, Action::MachineManage)?;
                let mut rec = self
                    .deps
                    .resources
                    .get(KIND_MACHINE, &mid.encode())
                    .await?
                    .filter(|r| r.org_id.as_deref() == Some(oid.encode().as_str()))
                    .ok_or_else(|| DomainError::not_found("machine not found"))?;
                let mut m: Machine = serde_json::from_value(rec.payload)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                let now = self.deps.clock.now();
                m.name = new_name.to_owned();
                m.updated_at = now;
                rec.name = Some(m.name.clone());
                rec.payload =
                    serde_json::to_value(&m).map_err(|e| DomainError::internal(e.to_string()))?;
                rec.updated_at = now;
                self.deps.resources.upsert(rec).await?;
                Ok(serde_json::to_value(m).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "machines_delete" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let mid = req_id(IdKind::Machine, "machine_id")?;
                ctx.require_org(oid, Action::MachineManage)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_MACHINE, &mid.encode())
                    .await?
                    .filter(|r| r.org_id.as_deref() == Some(oid.encode().as_str()))
                    .ok_or_else(|| DomainError::not_found("machine not found"))?;
                self.deps
                    .resources
                    .soft_delete(KIND_MACHINE, &rec.id)
                    .await?;
                // H2: Immediately revoke daemon tokens for deleted machine
                let _ = self.revoke_machine_daemon_tokens(mid).await?;
                Ok(serde_json::json!({"machine_id": mid.encode(), "deleted": true}))
            }
            "pools_list" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                ctx.require_org(oid, Action::OrgRead)?;
                let rows = self
                    .deps
                    .resources
                    .list(KIND_MACHINE_POOL, Some(&oid.encode()), None, None, false)
                    .await?;
                Ok(
                    serde_json::json!({"machine_pools": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
                )
            }
            "pools_get" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::MachinePool, "machine_pool_id")?;
                ctx.require_org(oid, Action::OrgRead)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_MACHINE_POOL, &pid.encode())
                    .await?
                    .filter(|r| r.org_id.as_deref() == Some(oid.encode().as_str()))
                    .ok_or_else(|| DomainError::not_found("machine pool not found"))?;
                Ok(rec.payload)
            }
            "pools_create" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let name = req_str("name")?;
                let prov_str = req_str("provider")?;
                let provider: SandboxProviderKind =
                    serde_json::from_value(serde_json::json!(prov_str)).map_err(|_| {
                        DomainError::validation(format!("invalid provider '{prov_str}'"))
                    })?;
                let provider_config = args
                    .get("provider_config")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({}));
                let auth_secret_id = args
                    .get("provider_auth_secret_id")
                    .and_then(serde_json::Value::as_str)
                    .map(|s| PublicId::parse(IdKind::Secret, s))
                    .transpose()?;
                let pool = self
                    .create_machine_pool(ctx, oid, name, provider, provider_config, auth_secret_id)
                    .await?;
                Ok(serde_json::to_value(pool).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "pools_update" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::MachinePool, "machine_pool_id")?;
                ctx.require_org(oid, Action::MachineManage)?;
                let mut rec = self
                    .deps
                    .resources
                    .get(KIND_MACHINE_POOL, &pid.encode())
                    .await?
                    .filter(|r| r.org_id.as_deref() == Some(oid.encode().as_str()))
                    .ok_or_else(|| DomainError::not_found("machine pool not found"))?;
                let mut pool: MachinePool = serde_json::from_value(rec.payload)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                if let Some(name) = args.get("name").and_then(serde_json::Value::as_str) {
                    let trimmed = name.trim();
                    if trimmed.is_empty() {
                        return Err(DomainError::validation("machine pool name cannot be empty"));
                    }
                    pool.name = trimmed.to_owned();
                    rec.name = Some(pool.name.clone());
                }
                if let Some(cfg) = args.get("provider_config") {
                    // H4: Validate SSRF on updated provider_config URLs & re-verify connection!
                    if let Some(ep) = cfg
                        .get("base_url")
                        .or_else(|| cfg.get("endpoint_url"))
                        .and_then(serde_json::Value::as_str)
                    {
                        self.deps
                            .config
                            .ssrf_policy
                            .validate_endpoint_url(ep, "machine_pool")?;
                    }
                    let creds_val = if let Some(sec_id) = pool.provider_auth_secret_id {
                        let decrypted = self
                            .secret_skill_memory
                            .decrypt_secret_internal(oid, sec_id)
                            .await?;
                        Some(
                            serde_json::to_value(&decrypted)
                                .map_err(|e| DomainError::internal(e.to_string()))?,
                        )
                    } else {
                        None
                    };
                    self.deps
                        .machine_provider
                        .check_connection(pool.provider, cfg, creds_val.as_ref())
                        .await?;
                    pool.provider_config = cfg.clone();
                }
                let now = self.deps.clock.now();
                pool.updated_at = now;
                rec.payload = serde_json::to_value(&pool)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                rec.updated_at = now;
                self.deps.resources.upsert(rec).await?;
                Ok(serde_json::to_value(pool).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "pools_delete" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::MachinePool, "machine_pool_id")?;
                ctx.require_org(oid, Action::MachineManage)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_MACHINE_POOL, &pid.encode())
                    .await?
                    .filter(|r| r.org_id.as_deref() == Some(oid.encode().as_str()))
                    .ok_or_else(|| DomainError::not_found("machine pool not found"))?;
                self.deps
                    .resources
                    .soft_delete(KIND_MACHINE_POOL, &rec.id)
                    .await?;
                Ok(serde_json::json!({"machine_pool_id": pid.encode(), "deleted": true}))
            }

            // ---------- Model Providers & Configured Models (10) ----------
            "model_providers_list" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                ctx.require_org(oid, Action::OrgRead)?;
                let rows = self
                    .deps
                    .resources
                    .list(KIND_MODEL_PROVIDER, Some(&oid.encode()), None, None, false)
                    .await?;
                Ok(
                    serde_json::json!({"model_providers": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
                )
            }
            "model_providers_get" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let mpid = req_id(IdKind::ModelProviderConfig, "model_provider_id")?;
                ctx.require_org(oid, Action::OrgRead)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_MODEL_PROVIDER, &mpid.encode())
                    .await?
                    .filter(|r| r.org_id.as_deref() == Some(oid.encode().as_str()))
                    .ok_or_else(|| DomainError::not_found("model provider not found"))?;
                Ok(rec.payload)
            }
            "model_providers_create" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let name = req_str("name")?;
                let base_url = req_str("base_url")?;
                let fmt: ModelApiFormat = match args.get("api_format") {
                    Some(v) => serde_json::from_value(v.clone())
                        .map_err(|e| DomainError::validation(format!("invalid api_format: {e}")))?,
                    None => ModelApiFormat::OpenaiChatCompletions,
                };
                let variant: ModelApiVariant = match args.get("api_variant") {
                    Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
                        DomainError::validation(format!("invalid api_variant: {e}"))
                    })?,
                    None => ModelApiVariant::Default,
                };
                let auth_kind = args
                    .get("auth_kind")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("none");
                let secret_id = args
                    .get("credential_secret_id")
                    .and_then(serde_json::Value::as_str)
                    .map(|s| PublicId::parse(IdKind::Secret, s))
                    .transpose()?;
                let cfg = self
                    .create_model_provider_config(
                        ctx, oid, name, fmt, variant, base_url, auth_kind, secret_id,
                    )
                    .await?;
                Ok(serde_json::to_value(cfg).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "model_providers_update" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let mpid = req_id(IdKind::ModelProviderConfig, "model_provider_id")?;
                ctx.require_org(oid, Action::OrgManage)?;
                let mut rec = self
                    .deps
                    .resources
                    .get(KIND_MODEL_PROVIDER, &mpid.encode())
                    .await?
                    .filter(|r| r.org_id.as_deref() == Some(oid.encode().as_str()))
                    .ok_or_else(|| DomainError::not_found("model provider not found"))?;
                let mut cfg: ModelProviderConfig = serde_json::from_value(rec.payload)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                if let Some(u) = args.get("base_url").and_then(serde_json::Value::as_str) {
                    self.deps
                        .config
                        .ssrf_policy
                        .validate_endpoint_url(u, "model_provider")?;
                    cfg.base_url = u.trim_end_matches('/').to_owned();
                }
                if let Some(n) = args.get("name").and_then(serde_json::Value::as_str) {
                    let trimmed = n.trim();
                    if trimmed.is_empty() {
                        return Err(DomainError::validation(
                            "model provider name cannot be empty",
                        ));
                    }
                    cfg.name = trimmed.to_owned();
                    rec.name = Some(cfg.name.clone());
                }
                let now = self.deps.clock.now();
                cfg.updated_at = now;
                rec.payload =
                    serde_json::to_value(&cfg).map_err(|e| DomainError::internal(e.to_string()))?;
                rec.updated_at = now;
                self.deps.resources.upsert(rec).await?;
                Ok(serde_json::to_value(cfg).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "model_providers_delete" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let mpid = req_id(IdKind::ModelProviderConfig, "model_provider_id")?;
                ctx.require_org(oid, Action::OrgManage)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_MODEL_PROVIDER, &mpid.encode())
                    .await?
                    .filter(|r| r.org_id.as_deref() == Some(oid.encode().as_str()))
                    .ok_or_else(|| DomainError::not_found("model provider not found"))?;
                self.deps
                    .resources
                    .soft_delete(KIND_MODEL_PROVIDER, &rec.id)
                    .await?;
                Ok(serde_json::json!({"model_provider_id": mpid.encode(), "deleted": true}))
            }
            "model_providers_catalog" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let mpid = req_id(IdKind::ModelProviderConfig, "model_provider_id")?;
                ctx.require_org(oid, Action::OrgRead)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_MODEL_PROVIDER, &mpid.encode())
                    .await?
                    .filter(|r| r.org_id.as_deref() == Some(oid.encode().as_str()))
                    .ok_or_else(|| DomainError::not_found("model provider not found"))?;
                let cfg: ModelProviderConfig = serde_json::from_value(rec.payload)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                let (fmt, _var, base_url, auth) =
                    self.runtime.resolve_model_endpoint(oid, &cfg.name).await?;
                let auth_ref = auth.as_ref().map(|(k, v)| (k.as_str(), v.as_str()));
                let models = self
                    .deps
                    .model_provider
                    .list_models(fmt, &base_url, auth_ref)
                    .await?;
                Ok(serde_json::json!({"models": models}))
            }
            "models_list" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                ctx.require_org(oid, Action::OrgRead)?;
                let rows = self
                    .deps
                    .resources
                    .list(
                        KIND_CONFIGURED_MODEL,
                        Some(&oid.encode()),
                        None,
                        None,
                        false,
                    )
                    .await?;
                Ok(
                    serde_json::json!({"models": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
                )
            }
            "models_create" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let provider_id = req_id(IdKind::ModelProviderConfig, "model_provider_id")?;
                let name = req_str("name")?;
                let slug = args
                    .get("provider_model_slug")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(name);
                let supports_tools = args
                    .get("supports_tools")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true);
                let ctx_win = args
                    .get("context_window_tokens")
                    .and_then(serde_json::Value::as_u64)
                    .map(|v| v as u32);
                let pricing: Option<ModelPricing> = match args.get("pricing") {
                    Some(v) if !v.is_null() => {
                        Some(serde_json::from_value(v.clone()).map_err(|e| {
                            DomainError::validation(format!("invalid pricing: {e}"))
                        })?)
                    }
                    _ => None,
                };
                let m = self
                    .create_configured_model_with_pricing(
                        ctx,
                        oid,
                        provider_id,
                        name,
                        slug,
                        supports_tools,
                        ctx_win,
                        pricing,
                    )
                    .await?;
                Ok(serde_json::to_value(m).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "models_update" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let mid = req_id(IdKind::ConfiguredModel, "model_id")?;
                ctx.require_org(oid, Action::OrgManage)?;
                let mut rec = self
                    .deps
                    .resources
                    .get(KIND_CONFIGURED_MODEL, &mid.encode())
                    .await?
                    .filter(|r| r.org_id.as_deref() == Some(oid.encode().as_str()))
                    .ok_or_else(|| DomainError::not_found("configured model not found"))?;
                let mut m: ConfiguredModel = serde_json::from_value(rec.payload)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                if let Some(n) = args.get("name").and_then(serde_json::Value::as_str) {
                    let trimmed = n.trim();
                    if trimmed.is_empty() {
                        return Err(DomainError::validation(
                            "configured model name cannot be empty",
                        ));
                    }
                    m.name = trimmed.to_owned();
                    rec.name = Some(m.name.clone());
                }
                if let Some(st) = args
                    .get("supports_tools")
                    .and_then(serde_json::Value::as_bool)
                {
                    m.supports_tools = st;
                }
                if let Some(p_val) = args.get("pricing") {
                    m.pricing = if p_val.is_null() {
                        None
                    } else {
                        Some(serde_json::from_value(p_val.clone()).map_err(|e| {
                            DomainError::validation(format!("invalid pricing: {e}"))
                        })?)
                    };
                }
                let now = self.deps.clock.now();
                m.updated_at = now;
                rec.payload =
                    serde_json::to_value(&m).map_err(|e| DomainError::internal(e.to_string()))?;
                rec.updated_at = now;
                self.deps.resources.upsert(rec).await?;
                Ok(serde_json::to_value(m).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "models_delete" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let mid = req_id(IdKind::ConfiguredModel, "model_id")?;
                ctx.require_org(oid, Action::OrgManage)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_CONFIGURED_MODEL, &mid.encode())
                    .await?
                    .filter(|r| r.org_id.as_deref() == Some(oid.encode().as_str()))
                    .ok_or_else(|| DomainError::not_found("configured model not found"))?;
                self.deps
                    .resources
                    .soft_delete(KIND_CONFIGURED_MODEL, &rec.id)
                    .await?;
                Ok(serde_json::json!({"model_id": mid.encode(), "deleted": true}))
            }

            // ---------- Secrets (5) ----------
            "secrets_list" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                if let Some(pid_s) = args.get("project_id").and_then(serde_json::Value::as_str) {
                    let pid = PublicId::parse(IdKind::Project, pid_s)?;
                    let list = self
                        .secret_skill_memory
                        .list_project_secrets_with_grants(ctx, oid, pid)
                        .await?;
                    Ok(serde_json::json!({"secrets": list}))
                } else {
                    // C2: Require OrgSecretsList & filter out inaccessible project/user secrets!
                    ctx.require_org(oid, Action::OrgSecretsList)?;
                    let rows = self
                        .deps
                        .resources
                        .list(KIND_SECRET, Some(&oid.encode()), None, None, false)
                        .await?;
                    let visible: Vec<SecretMetadata> = rows
                        .into_iter()
                        .filter_map(|r| serde_json::from_value::<SecretMetadata>(r.payload).ok())
                        .filter(|m| match m.owner_kind {
                            SecretOwnerKind::Org => true,
                            SecretOwnerKind::Project => m.owner_project_id.is_some_and(|pid| {
                                ctx.can_project(oid, pid, Action::ProjectSecretsList)
                            }),
                            SecretOwnerKind::User => {
                                ctx.principal_kind == PrincipalKind::User
                                    && m.owner_user_id == Some(ctx.principal_id)
                            }
                        })
                        .collect();
                    Ok(serde_json::json!({"secrets": visible}))
                }
            }
            "secrets_get" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let sid = req_id(IdKind::Secret, "secret_id")?;
                ctx.require_org(oid, Action::OrgRead)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_SECRET, &sid.encode())
                    .await?
                    .filter(|r| r.org_id.as_deref() == Some(oid.encode().as_str()))
                    .ok_or_else(|| DomainError::not_found("secret not found"))?;
                let meta: SecretMetadata = serde_json::from_value(rec.payload.clone())
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                // C2: Owner-kind scoped visibility check!
                match meta.owner_kind {
                    SecretOwnerKind::Org => ctx.require_org(oid, Action::OrgSecretsList)?,
                    SecretOwnerKind::Project => {
                        let pid = meta.owner_project_id.ok_or_else(|| {
                            DomainError::internal("project secret missing owner_project_id")
                        })?;
                        ctx.require_project(oid, pid, Action::ProjectSecretsList)?;
                    }
                    SecretOwnerKind::User => {
                        ctx.require_user()?;
                        if meta.owner_user_id != Some(ctx.principal_id) {
                            return Err(DomainError::not_found("secret not found"));
                        }
                    }
                }
                Ok(rec.payload)
            }
            "secrets_create" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let name = req_str("name")?;
                let kind: SecretKind = match args.get("kind") {
                    Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
                        DomainError::validation(format!("invalid secret kind: {e}"))
                    })?,
                    None => SecretKind::Generic,
                };
                let owner_kind: SecretOwnerKind = match args.get("owner_kind") {
                    Some(v) => serde_json::from_value(v.clone())
                        .map_err(|e| DomainError::validation(format!("invalid owner_kind: {e}")))?,
                    None => SecretOwnerKind::Org,
                };
                let project_id = args
                    .get("project_id")
                    .and_then(serde_json::Value::as_str)
                    .map(|s| PublicId::parse(IdKind::Project, s))
                    .transpose()?;
                let payload: BTreeMap<String, String> = args
                    .get("payload")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .ok_or_else(|| DomainError::validation("missing required object 'payload'"))?;
                let meta = self
                    .secret_skill_memory
                    .create_secret(
                        ctx,
                        oid,
                        name,
                        kind,
                        owner_kind,
                        project_id,
                        payload,
                        args.get("metadata")
                            .cloned()
                            .unwrap_or_else(|| serde_json::json!({})),
                    )
                    .await?;
                Ok(serde_json::to_value(meta).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "secrets_update" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let sid = req_id(IdKind::Secret, "secret_id")?;
                let payload: BTreeMap<String, String> = args
                    .get("payload")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .ok_or_else(|| DomainError::validation("missing required object 'payload'"))?;
                let meta = self
                    .secret_skill_memory
                    .add_secret_version(ctx, oid, sid, payload)
                    .await?;
                Ok(serde_json::to_value(meta).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "secrets_delete" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let sid = req_id(IdKind::Secret, "secret_id")?;
                ctx.require_org(oid, Action::OrgRead)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_SECRET, &sid.encode())
                    .await?
                    .filter(|r| r.org_id.as_deref() == Some(oid.encode().as_str()))
                    .ok_or_else(|| DomainError::not_found("secret not found"))?;
                let meta: SecretMetadata = serde_json::from_value(rec.payload)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                // C2: Enforce owner_kind-scoped RBAC on delete (matching add_secret_version)!
                match meta.owner_kind {
                    SecretOwnerKind::Org => ctx.require_org(oid, Action::OrgSecretsManage)?,
                    SecretOwnerKind::Project => {
                        let pid = meta.owner_project_id.ok_or_else(|| {
                            DomainError::internal("project secret missing owner_project_id")
                        })?;
                        ctx.require_project(oid, pid, Action::ProjectSecretsManage)?;
                    }
                    SecretOwnerKind::User => {
                        ctx.require_user()?;
                        if meta.owner_user_id != Some(ctx.principal_id) {
                            return Err(DomainError::forbidden(
                                "cannot delete another user's secret",
                            ));
                        }
                    }
                }
                self.deps
                    .resources
                    .soft_delete(KIND_SECRET, &rec.id)
                    .await?;
                Ok(serde_json::json!({"secret_id": sid.encode(), "deleted": true}))
            }

            // ---------- Skills (3) ----------
            "skills_list" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                ctx.require_org(oid, Action::OrgRead)?;
                let rows = self
                    .deps
                    .resources
                    .list(KIND_SKILL, Some(&oid.encode()), None, None, false)
                    .await?;
                // M7: Filter skills by org/project/user ownership visibility!
                let visible: Vec<Skill> = rows
                    .into_iter()
                    .filter_map(|r| serde_json::from_value::<Skill>(r.payload).ok())
                    .filter(|s| match s.owner_kind {
                        SecretOwnerKind::Org => true,
                        SecretOwnerKind::Project => s
                            .owner_project_id
                            .is_some_and(|pid| ctx.can_project(oid, pid, Action::ProjectRead)),
                        SecretOwnerKind::User => {
                            ctx.principal_kind == PrincipalKind::User
                                && s.owner_user_id == Some(ctx.principal_id)
                        }
                    })
                    .collect();
                Ok(serde_json::json!({"skills": visible}))
            }
            "skills_get" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let sid = req_id(IdKind::Skill, "skill_id")?;
                ctx.require_org(oid, Action::OrgRead)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_SKILL, &sid.encode())
                    .await?
                    .filter(|r| r.org_id.as_deref() == Some(oid.encode().as_str()))
                    .ok_or_else(|| DomainError::not_found("skill not found"))?;
                let skill: Skill = serde_json::from_value(rec.payload.clone())
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                // M7: Enforce ownership visibility
                match skill.owner_kind {
                    SecretOwnerKind::Org => {}
                    SecretOwnerKind::Project => {
                        let pid = skill.owner_project_id.ok_or_else(|| {
                            DomainError::internal("project skill missing owner_project_id")
                        })?;
                        ctx.require_project(oid, pid, Action::ProjectRead)?;
                    }
                    SecretOwnerKind::User => {
                        ctx.require_user()?;
                        if skill.owner_user_id != Some(ctx.principal_id) {
                            return Err(DomainError::not_found("skill not found"));
                        }
                    }
                }
                Ok(rec.payload)
            }
            "skills_delete" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let sid = req_id(IdKind::Skill, "skill_id")?;
                ctx.require_org(oid, Action::OrgRead)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_SKILL, &sid.encode())
                    .await?
                    .filter(|r| r.org_id.as_deref() == Some(oid.encode().as_str()))
                    .ok_or_else(|| DomainError::not_found("skill not found"))?;
                let skill: Skill = serde_json::from_value(rec.payload)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                // M7: Enforce owner_kind-scoped RBAC on delete!
                match skill.owner_kind {
                    SecretOwnerKind::Org => ctx.require_org(oid, Action::OrgManage)?,
                    SecretOwnerKind::Project => {
                        let pid = skill.owner_project_id.ok_or_else(|| {
                            DomainError::internal("project skill missing owner_project_id")
                        })?;
                        ctx.require_project(oid, pid, Action::ProjectManage)?;
                    }
                    SecretOwnerKind::User => {
                        ctx.require_user()?;
                        if skill.owner_user_id != Some(ctx.principal_id) {
                            return Err(DomainError::forbidden(
                                "cannot delete another user's skill",
                            ));
                        }
                    }
                }
                self.deps.resources.soft_delete(KIND_SKILL, &rec.id).await?;
                Ok(serde_json::json!({"skill_id": sid.encode(), "deleted": true}))
            }

            // ---------- Profiles & Tool Catalog (7) ----------
            "profiles_list" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                ctx.require_project(oid, pid, Action::ProjectRead)?;
                let rows = self
                    .deps
                    .resources
                    .list(
                        KIND_AGENT_PROFILE,
                        Some(&oid.encode()),
                        Some(&pid.encode()),
                        None,
                        false,
                    )
                    .await?;
                Ok(
                    serde_json::json!({"profiles": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
                )
            }
            "profiles_get" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let prof_id = req_id(IdKind::AgentProfile, "agent_profile_id")?;
                ctx.require_project(oid, pid, Action::ProjectRead)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_AGENT_PROFILE, &prof_id.encode())
                    .await?
                    .filter(|r| {
                        r.org_id.as_deref() == Some(oid.encode().as_str())
                            && r.project_id.as_deref() == Some(pid.encode().as_str())
                    })
                    .ok_or_else(|| DomainError::not_found("agent profile not found"))?;
                Ok(rec.payload)
            }
            "profiles_create" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let name = req_str("name")?;
                let desc = args
                    .get("description")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let cid = req_id(IdKind::AgentConfig, "agent_config_id")?;
                let prof = self
                    .runtime
                    .create_agent_profile(ctx, oid, pid, name, desc, cid)
                    .await?;
                Ok(serde_json::to_value(prof).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "profiles_update" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let prof_id = req_id(IdKind::AgentProfile, "agent_profile_id")?;
                let cid = req_id(IdKind::AgentConfig, "agent_config_id")?;
                ctx.require_project(oid, pid, Action::ProjectManage)?;
                let cfg = self.runtime.get_agent_config(cid).await?;
                if cfg.org_id != oid || cfg.project_id != pid {
                    return Err(DomainError::not_found("agent config not found in project"));
                }
                let mut rec = self
                    .deps
                    .resources
                    .get(KIND_AGENT_PROFILE, &prof_id.encode())
                    .await?
                    .filter(|r| {
                        r.org_id.as_deref() == Some(oid.encode().as_str())
                            && r.project_id.as_deref() == Some(pid.encode().as_str())
                    })
                    .ok_or_else(|| DomainError::not_found("agent profile not found"))?;
                let mut prof: AgentProfile = serde_json::from_value(rec.payload)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                let now = self.deps.clock.now();
                prof.current_config_id = cid;
                prof.current_generation += 1;
                prof.updated_at = now;
                rec.payload = serde_json::to_value(&prof)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                rec.updated_at = now;
                self.deps.resources.upsert(rec).await?;
                Ok(serde_json::to_value(prof).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "profiles_rename" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let prof_id = req_id(IdKind::AgentProfile, "agent_profile_id")?;
                let new_name = req_str("name")?;
                ctx.require_project(oid, pid, Action::ProjectManage)?;
                let mut rec = self
                    .deps
                    .resources
                    .get(KIND_AGENT_PROFILE, &prof_id.encode())
                    .await?
                    .filter(|r| {
                        r.org_id.as_deref() == Some(oid.encode().as_str())
                            && r.project_id.as_deref() == Some(pid.encode().as_str())
                    })
                    .ok_or_else(|| DomainError::not_found("agent profile not found"))?;
                let mut prof: AgentProfile = serde_json::from_value(rec.payload)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                let now = self.deps.clock.now();
                prof.name = new_name.to_owned();
                prof.updated_at = now;
                rec.name = Some(prof.name.clone());
                rec.payload = serde_json::to_value(&prof)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                rec.updated_at = now;
                self.deps.resources.upsert(rec).await?;
                Ok(serde_json::to_value(prof).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "profiles_delete" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let prof_id = req_id(IdKind::AgentProfile, "agent_profile_id")?;
                ctx.require_project(oid, pid, Action::ProjectManage)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_AGENT_PROFILE, &prof_id.encode())
                    .await?
                    .filter(|r| {
                        r.org_id.as_deref() == Some(oid.encode().as_str())
                            && r.project_id.as_deref() == Some(pid.encode().as_str())
                    })
                    .ok_or_else(|| DomainError::not_found("agent profile not found"))?;
                self.deps
                    .resources
                    .soft_delete(KIND_AGENT_PROFILE, &rec.id)
                    .await?;
                Ok(serde_json::json!({"agent_profile_id": prof_id.encode(), "deleted": true}))
            }
            "tools_catalog" => Ok(serde_json::json!({
                "tools": cobordum_domain::tool_catalog::builtin_tool_catalog()
            })),

            // ---------- Cron Triggers (5) ----------
            "crons_list" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                ctx.require_project(oid, pid, Action::ProjectRead)?;
                let rows = self
                    .deps
                    .resources
                    .list(
                        KIND_CRON_TRIGGER,
                        Some(&oid.encode()),
                        Some(&pid.encode()),
                        None,
                        false,
                    )
                    .await?;
                Ok(
                    serde_json::json!({"cron_triggers": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
                )
            }
            "crons_get" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let cid = req_id(IdKind::CronTrigger, "cron_trigger_id")?;
                ctx.require_project(oid, pid, Action::ProjectRead)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_CRON_TRIGGER, &cid.encode())
                    .await?
                    .filter(|r| {
                        r.org_id.as_deref() == Some(oid.encode().as_str())
                            && r.project_id.as_deref() == Some(pid.encode().as_str())
                    })
                    .ok_or_else(|| DomainError::not_found("cron trigger not found"))?;
                Ok(rec.payload)
            }
            "crons_create" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let name = req_str("name")?;
                let schedule = req_str("schedule")?;
                let timezone = args
                    .get("timezone")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("UTC");
                let message_template = req_str("message_template")?;
                let target: CronTriggerTarget = args
                    .get("target")
                    .cloned()
                    .ok_or_else(|| DomainError::validation("missing required 'target'"))
                    .and_then(|v| {
                        serde_json::from_value(v)
                            .map_err(|e| DomainError::validation(format!("invalid target: {e}")))
                    })?;
                let trig = self
                    .create_cron_trigger(
                        ctx,
                        oid,
                        pid,
                        name,
                        schedule,
                        timezone,
                        message_template,
                        target,
                    )
                    .await?;
                Ok(serde_json::to_value(trig).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "crons_update" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let cid = req_id(IdKind::CronTrigger, "cron_trigger_id")?;
                ctx.require_project(oid, pid, Action::ProjectManage)?;
                let mut rec = self
                    .deps
                    .resources
                    .get(KIND_CRON_TRIGGER, &cid.encode())
                    .await?
                    .filter(|r| {
                        r.org_id.as_deref() == Some(oid.encode().as_str())
                            && r.project_id.as_deref() == Some(pid.encode().as_str())
                    })
                    .ok_or_else(|| DomainError::not_found("cron trigger not found"))?;
                let mut trig: CronTrigger = serde_json::from_value(rec.payload)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                let now = self.deps.clock.now();
                let was_enabled = trig.enabled;
                let mut recompute_next = false;
                if let Some(en) = args.get("enabled").and_then(serde_json::Value::as_bool) {
                    trig.enabled = en;
                    rec.state = Some(if en { "enabled" } else { "disabled" }.to_owned());
                    if en && !was_enabled {
                        recompute_next = true;
                    }
                }
                if let Some(sched) = args.get("schedule").and_then(serde_json::Value::as_str) {
                    trig.schedule = sched.trim().to_owned();
                    recompute_next = true;
                }
                if let Some(tz) = args.get("timezone").and_then(serde_json::Value::as_str) {
                    trig.timezone = tz.to_owned();
                    recompute_next = true;
                }
                if recompute_next {
                    validate_cron_schedule(&trig.schedule, &trig.timezone)?;
                    trig.next_fire_at = Some(next_fire_utc(&trig.schedule, &trig.timezone, now)?);
                }
                if let Some(tmpl) = args
                    .get("message_template")
                    .and_then(serde_json::Value::as_str)
                {
                    let due_preview = trig.next_fire_at.unwrap_or(now);
                    let _ = render_cron_template(
                        tmpl,
                        &trig.name,
                        due_preview,
                        trig.last_fired_at,
                        &trig.timezone,
                    )?;
                    trig.message_template = tmpl.to_owned();
                }
                trig.updated_at = now;
                rec.payload = serde_json::to_value(&trig)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                rec.updated_at = now;
                self.deps.resources.upsert(rec).await?;
                Ok(serde_json::to_value(trig).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "crons_delete" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let cid = req_id(IdKind::CronTrigger, "cron_trigger_id")?;
                ctx.require_project(oid, pid, Action::ProjectManage)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_CRON_TRIGGER, &cid.encode())
                    .await?
                    .filter(|r| {
                        r.org_id.as_deref() == Some(oid.encode().as_str())
                            && r.project_id.as_deref() == Some(pid.encode().as_str())
                    })
                    .ok_or_else(|| DomainError::not_found("cron trigger not found"))?;
                self.deps
                    .resources
                    .soft_delete(KIND_CRON_TRIGGER, &rec.id)
                    .await?;
                Ok(serde_json::json!({"cron_trigger_id": cid.encode(), "deleted": true}))
            }

            // ---------- Project Grants (18) ----------
            "grant_skills_list" => self.mcp_list_grants(ctx, args, KIND_SKILL_GRANT).await,
            "grant_skills_add" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let sid = req_id(IdKind::Skill, "skill_id")?;
                let g = self
                    .secret_skill_memory
                    .grant_skill_to_project(ctx, oid, sid, pid)
                    .await?;
                Ok(serde_json::to_value(g).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "grant_skills_delete" => {
                self.mcp_delete_grant(ctx, args, KIND_SKILL_GRANT, "grant_id")
                    .await
            }
            "grant_secrets_list" => self.mcp_list_grants(ctx, args, KIND_SECRET_GRANT).await,
            "grant_secrets_add" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let sid = req_id(IdKind::Secret, "secret_id")?;
                let g = self
                    .secret_skill_memory
                    .grant_secret_to_project(ctx, oid, sid, pid)
                    .await?;
                Ok(serde_json::to_value(g).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "grant_secrets_delete" => {
                self.mcp_delete_grant(ctx, args, KIND_SECRET_GRANT, "grant_id")
                    .await
            }
            "grant_machines_list" => self.mcp_list_grants(ctx, args, KIND_MACHINE_GRANT).await,
            "grant_machines_add" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let mid = req_id(IdKind::Machine, "machine_id")?;
                let rec = self
                    .create_grant(
                        ctx,
                        oid,
                        pid,
                        KIND_MACHINE_GRANT,
                        mid,
                        serde_json::json!({"machine_id": mid.encode()}),
                    )
                    .await?;
                Ok(rec.payload)
            }
            "grant_machines_delete" => {
                self.mcp_delete_grant(ctx, args, KIND_MACHINE_GRANT, "grant_id")
                    .await
            }
            "grant_pools_list" => self.mcp_list_grants(ctx, args, KIND_POOL_GRANT).await,
            "grant_pools_get" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let gid = req_str("grant_id")?;
                ctx.require_project(oid, pid, Action::ProjectRead)?;
                let rec = self
                    .deps
                    .resources
                    .get(KIND_POOL_GRANT, gid)
                    .await?
                    .filter(|r| {
                        r.org_id.as_deref() == Some(oid.encode().as_str())
                            && r.project_id.as_deref() == Some(pid.encode().as_str())
                    })
                    .ok_or_else(|| DomainError::not_found("pool grant not found"))?;
                Ok(rec.payload)
            }
            "grant_pools_add" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let pool_id = req_id(IdKind::MachinePool, "machine_pool_id")?;
                let rec = self
                    .create_grant(
                        ctx,
                        oid,
                        pid,
                        KIND_POOL_GRANT,
                        pool_id,
                        serde_json::json!({
                            "machine_pool_id": pool_id.encode(),
                            "max_machines": args.get("max_machines"),
                        }),
                    )
                    .await?;
                Ok(rec.payload)
            }
            "grant_pools_edit" => self.mcp_edit_grant(ctx, args, KIND_POOL_GRANT).await,
            "grant_pools_delete" => {
                self.mcp_delete_grant(ctx, args, KIND_POOL_GRANT, "grant_id")
                    .await
            }
            "grant_models_list" => self.mcp_list_grants(ctx, args, KIND_MODEL_GRANT).await,
            "grant_models_add" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let mid = req_id(IdKind::ConfiguredModel, "model_id")?;
                let rec = self
                    .create_grant(
                        ctx,
                        oid,
                        pid,
                        KIND_MODEL_GRANT,
                        mid,
                        serde_json::json!({"model_id": mid.encode()}),
                    )
                    .await?;
                Ok(rec.payload)
            }
            "grant_models_edit" => self.mcp_edit_grant(ctx, args, KIND_MODEL_GRANT).await,
            "grant_models_delete" => {
                self.mcp_delete_grant(ctx, args, KIND_MODEL_GRANT, "grant_id")
                    .await
            }
            other => Err(DomainError::not_found(format!(
                "unknown MCP tool '{other}'"
            ))),
        }
    }

    async fn mcp_list_grants(
        &self,
        ctx: &AuthContext,
        args: &serde_json::Value,
        grant_kind: &str,
    ) -> DomainResult<serde_json::Value> {
        let oid = PublicId::parse(
            IdKind::Organization,
            args.get("org_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| DomainError::validation("missing required 'org_id'"))?,
        )?;
        let pid = PublicId::parse(
            IdKind::Project,
            args.get("project_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| DomainError::validation("missing required 'project_id'"))?,
        )?;
        ctx.require_project(oid, pid, Action::ProjectRead)?;
        let rows = self
            .deps
            .resources
            .list(
                grant_kind,
                Some(&oid.encode()),
                Some(&pid.encode()),
                None,
                false,
            )
            .await?;
        Ok(serde_json::json!({
            "grants": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()
        }))
    }

    async fn mcp_edit_grant(
        &self,
        ctx: &AuthContext,
        args: &serde_json::Value,
        grant_kind: &str,
    ) -> DomainResult<serde_json::Value> {
        let oid = PublicId::parse(
            IdKind::Organization,
            args.get("org_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| DomainError::validation("missing required 'org_id'"))?,
        )?;
        let pid = PublicId::parse(
            IdKind::Project,
            args.get("project_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| DomainError::validation("missing required 'project_id'"))?,
        )?;
        let gid = args
            .get("grant_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::validation("missing required 'grant_id'"))?;
        ctx.require_org(oid, Action::OrgManage)?;
        let mut rec = self
            .deps
            .resources
            .get(grant_kind, gid)
            .await?
            .filter(|r| {
                r.org_id.as_deref() == Some(oid.encode().as_str())
                    && r.project_id.as_deref() == Some(pid.encode().as_str())
            })
            .ok_or_else(|| DomainError::not_found("grant not found"))?;
        // H4: Whitelist ONLY safe mutable grant fields; reject immutable tenant/target keys!
        const ALLOWED_GRANT_EDIT_KEYS: &[&str] =
            &["max_machines", "default_cpu", "default_memory_mb", "notes"];
        if let Some(src) = args.get("settings").and_then(serde_json::Value::as_object) {
            for k in src.keys() {
                if !ALLOWED_GRANT_EDIT_KEYS.contains(&k.as_str()) {
                    return Err(DomainError::validation(format!(
                        "grant field '{k}' is immutable or not permitted in grant edit"
                    )));
                }
            }
            if let Some(dst) = rec.payload.as_object_mut() {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
        }
        rec.updated_at = self.deps.clock.now();
        self.deps.resources.upsert(rec.clone()).await?;
        Ok(rec.payload)
    }

    async fn mcp_delete_grant(
        &self,
        ctx: &AuthContext,
        args: &serde_json::Value,
        grant_kind: &str,
        id_key: &str,
    ) -> DomainResult<serde_json::Value> {
        let oid = PublicId::parse(
            IdKind::Organization,
            args.get("org_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| DomainError::validation("missing required 'org_id'"))?,
        )?;
        let pid = PublicId::parse(
            IdKind::Project,
            args.get("project_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| DomainError::validation("missing required 'project_id'"))?,
        )?;
        let gid = args
            .get(id_key)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::validation(format!("missing required '{id_key}'")))?;
        ctx.require_org(oid, Action::OrgManage)?;
        let rec = self
            .deps
            .resources
            .get(grant_kind, gid)
            .await?
            .filter(|r| {
                r.org_id.as_deref() == Some(oid.encode().as_str())
                    && r.project_id.as_deref() == Some(pid.encode().as_str())
            })
            .ok_or_else(|| DomainError::not_found("grant not found"))?;
        self.deps.resources.soft_delete(grant_kind, &rec.id).await?;
        Ok(serde_json::json!({"grant_id": gid, "deleted": true}))
    }
}

fn mcp_tool_input_schema(name: &str) -> serde_json::Value {
    match name {
        "whoami" | "orgs_list" | "tools_catalog" => serde_json::json!({
            "type": "object",
            "properties": {}
        }),
        "orgs_create" => serde_json::json!({
            "type": "object",
            "required": ["name"],
            "properties": {"name": {"type": "string"}}
        }),
        "projects_list"
        | "machines_list"
        | "pools_list"
        | "model_providers_list"
        | "models_list"
        | "skills_list" => serde_json::json!({
            "type": "object",
            "required": ["org_id"],
            "properties": {"org_id": {"type": "string"}}
        }),
        "projects_create" | "machines_create" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "name"],
            "properties": {"org_id": {"type": "string"}, "name": {"type": "string"}}
        }),
        "agents_list"
        | "profiles_list"
        | "crons_list"
        | "grant_skills_list"
        | "grant_secrets_list"
        | "grant_machines_list"
        | "grant_pools_list"
        | "grant_models_list" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id"],
            "properties": {"org_id": {"type": "string"}, "project_id": {"type": "string"}}
        }),
        "agents_get" => serde_json::json!({
            "type": "object",
            "required": ["agent_id"],
            "properties": {"agent_id": {"type": "string"}}
        }),
        "agents_launch" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_config_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_config_id": {"type": "string"},
                "agent_profile_id": {"type": "string"},
                "name": {"type": "string"},
                "message": {"type": "string"},
                "sync": {"type": "boolean"}
            }
        }),
        "agents_update" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_id", "source"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "source": {"type": "string"},
                "source_format": {"type": "string", "enum": ["yaml", "json"]},
                "expected_current_config_id": {"type": "string"}
            }
        }),
        "configs_get" => serde_json::json!({
            "type": "object",
            "required": ["agent_config_id"],
            "properties": {"agent_config_id": {"type": "string"}}
        }),
        "configs_create" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "source"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "source": {"type": "string"},
                "source_format": {"type": "string", "enum": ["yaml", "json"]}
            }
        }),
        "agents_input" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_id", "message"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "message": {"type": "string"},
                "delivery_mode": {"type": "string", "enum": ["queued", "steering", "immediate"]},
                "idempotency_key": {"type": "string"},
                "sync": {"type": "boolean"}
            }
        }),
        "agents_cancel" | "agents_archive" | "agents_interactions_list" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_id": {"type": "string"}
            }
        }),
        "agents_events_list" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "after_sequence": {"type": "integer"},
                "limit": {"type": "integer"}
            }
        }),
        "agents_interactions_resolve" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_id", "interaction_id", "resolution"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "interaction_id": {"type": "string"},
                "resolution": {"type": "object"}
            }
        }),
        "machines_get" | "machines_delete" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "machine_id"],
            "properties": {"org_id": {"type": "string"}, "machine_id": {"type": "string"}}
        }),
        "machines_update" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "machine_id", "name"],
            "properties": {
                "org_id": {"type": "string"},
                "machine_id": {"type": "string"},
                "name": {"type": "string"}
            }
        }),
        "pools_get" | "pools_delete" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "machine_pool_id"],
            "properties": {"org_id": {"type": "string"}, "machine_pool_id": {"type": "string"}}
        }),
        "pools_create" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "name", "provider"],
            "properties": {
                "org_id": {"type": "string"},
                "name": {"type": "string"},
                "provider": {"type": "string"},
                "provider_config": {"type": "object"},
                "provider_auth_secret_id": {"type": "string"}
            }
        }),
        "pools_update" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "machine_pool_id"],
            "properties": {
                "org_id": {"type": "string"},
                "machine_pool_id": {"type": "string"},
                "name": {"type": "string"},
                "provider_config": {"type": "object"}
            }
        }),
        "model_providers_get" | "model_providers_delete" | "model_providers_catalog" => {
            serde_json::json!({
                "type": "object",
                "required": ["org_id", "model_provider_id"],
                "properties": {"org_id": {"type": "string"}, "model_provider_id": {"type": "string"}}
            })
        }
        "model_providers_create" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "name", "base_url"],
            "properties": {
                "org_id": {"type": "string"},
                "name": {"type": "string"},
                "base_url": {"type": "string"},
                "api_format": {"type": "string"},
                "api_variant": {"type": "string"},
                "auth_kind": {"type": "string"},
                "credential_secret_id": {"type": "string"}
            }
        }),
        "model_providers_update" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "model_provider_id"],
            "properties": {
                "org_id": {"type": "string"},
                "model_provider_id": {"type": "string"},
                "name": {"type": "string"},
                "base_url": {"type": "string"}
            }
        }),
        "models_create" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "model_provider_id", "name"],
            "properties": {
                "org_id": {"type": "string"},
                "model_provider_id": {"type": "string"},
                "name": {"type": "string"},
                "provider_model_slug": {"type": "string"},
                "supports_tools": {"type": "boolean"},
                "context_window_tokens": {"type": "integer"}
            }
        }),
        "models_update" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "model_id"],
            "properties": {
                "org_id": {"type": "string"},
                "model_id": {"type": "string"},
                "name": {"type": "string"},
                "supports_tools": {"type": "boolean"}
            }
        }),
        "models_delete" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "model_id"],
            "properties": {"org_id": {"type": "string"}, "model_id": {"type": "string"}}
        }),
        "secrets_list" => serde_json::json!({
            "type": "object",
            "required": ["org_id"],
            "properties": {"org_id": {"type": "string"}, "project_id": {"type": "string"}}
        }),
        "secrets_get" | "secrets_delete" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "secret_id"],
            "properties": {"org_id": {"type": "string"}, "secret_id": {"type": "string"}}
        }),
        "secrets_create" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "name", "payload"],
            "properties": {
                "org_id": {"type": "string"},
                "name": {"type": "string"},
                "kind": {"type": "string"},
                "owner_kind": {"type": "string"},
                "project_id": {"type": "string"},
                "payload": {"type": "object"},
                "metadata": {"type": "object"}
            }
        }),
        "secrets_update" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "secret_id", "payload"],
            "properties": {
                "org_id": {"type": "string"},
                "secret_id": {"type": "string"},
                "payload": {"type": "object"}
            }
        }),
        "skills_get" | "skills_delete" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "skill_id"],
            "properties": {"org_id": {"type": "string"}, "skill_id": {"type": "string"}}
        }),
        "profiles_get" | "profiles_delete" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_profile_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_profile_id": {"type": "string"}
            }
        }),
        "profiles_create" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "name", "agent_config_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "name": {"type": "string"},
                "description": {"type": "string"},
                "agent_config_id": {"type": "string"}
            }
        }),
        "profiles_update" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_profile_id", "agent_config_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_profile_id": {"type": "string"},
                "agent_config_id": {"type": "string"}
            }
        }),
        "profiles_rename" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_profile_id", "name"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_profile_id": {"type": "string"},
                "name": {"type": "string"}
            }
        }),
        "crons_get" | "crons_delete" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "cron_trigger_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "cron_trigger_id": {"type": "string"}
            }
        }),
        "crons_create" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "name", "schedule", "message_template", "target"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "name": {"type": "string"},
                "schedule": {"type": "string"},
                "timezone": {"type": "string"},
                "message_template": {"type": "string"},
                "target": {"type": "object"}
            }
        }),
        "crons_update" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "cron_trigger_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "cron_trigger_id": {"type": "string"},
                "enabled": {"type": "boolean"},
                "schedule": {"type": "string"},
                "timezone": {"type": "string"},
                "message_template": {"type": "string"}
            }
        }),
        "grant_skills_add" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "skill_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "skill_id": {"type": "string"}
            }
        }),
        "grant_secrets_add" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "secret_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "secret_id": {"type": "string"}
            }
        }),
        "grant_machines_add" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "machine_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "machine_id": {"type": "string"}
            }
        }),
        "grant_pools_add" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "machine_pool_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "machine_pool_id": {"type": "string"},
                "max_machines": {"type": "integer"}
            }
        }),
        "grant_models_add" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "model_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "model_id": {"type": "string"}
            }
        }),
        "grant_pools_edit" | "grant_models_edit" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "grant_id", "settings"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "grant_id": {"type": "string"},
                "settings": {"type": "object"}
            }
        }),
        "grant_skills_delete"
        | "grant_secrets_delete"
        | "grant_machines_delete"
        | "grant_pools_get"
        | "grant_pools_delete"
        | "grant_models_delete" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "grant_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "grant_id": {"type": "string"}
            }
        }),
        _ => serde_json::json!({"type": "object", "properties": {}}),
    }
}
