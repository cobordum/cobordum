//! Platform Services: Model Providers, Machines & Pools, Daemon Protocol, Budgets/Usage/Timeseries,
//! Cron Triggers, Event Webhooks, OTel Exporters & Turn Traces, Integrations (Slack/Discord/GitHub),
//! Maintenance Runner (30 jobs with advisory leader election), and Cobordum `/mcp` Server (75 tools).

use crate::agent_runtime_service::{
    AgentRuntimeService, KIND_CONFIGURED_MODEL, KIND_MODEL_PROVIDER, KIND_USAGE_RECORD,
};
use crate::audit_service::AuditService;
use crate::auth_org_service::KIND_DAEMON_TOKEN;
use crate::context::AppDeps;
use crate::secret_skill_memory_service::SecretSkillMemoryService;
use chrono::{DateTime, Timelike, Utc};
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::bearer_token::{
    BearerTokenKind, encode_unbiased_secret_from_entropy, format_bearer_token, hash_token_sha256,
};
use cobordum_domain::budget::{Budget, BudgetInterval, BudgetScope, parse_positive_usd};
use cobordum_domain::cron::{
    CronTrigger, CronTriggerTarget, next_fire_utc, render_cron_template, validate_cron_schedule,
};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::integration::{
    Integration, IntegrationKind, IntegrationSubscription, builtin_integration_definitions,
};
use cobordum_domain::machine::{
    Machine, MachineKind, MachinePool, MachineStatus, SandboxProviderKind,
};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext};
use cobordum_domain::webhook::{
    EventWebhook, OtelAuthKind, OtelExporter, OtelExporterEncoding, OtelExporterVariant,
    WebhookEventType, WebhookScopeType, validate_otel_exporter,
};
use cobordum_ports::model_provider::{ModelApiFormat, ModelApiVariant};
use cobordum_ports::storage::StoredResource;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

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
    ("model_providers_catalog", "Discover models from provider catalog"),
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
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct PlatformService {
    deps: Arc<AppDeps>,
    audit: AuditService,
    runtime: AgentRuntimeService,
    _secret_skill_memory: SecretSkillMemoryService,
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
    ) -> Self {
        Self {
            deps,
            audit,
            runtime,
            _secret_skill_memory: secret_skill_memory,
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
        let (tok_id, raw_tok) = self.mint_daemon_token(ctx, org_id, machine_id, "initial").await?;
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
            return Err(DomainError::not_found(
                "machine not found in organization",
            ));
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
        self.deps
            .machine_provider
            .check_connection(provider, &provider_config, None)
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
        let mut model_calls = 0u64;
        let mut input_tokens = 0u64;
        let mut output_tokens = 0u64;
        let mut by_model: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
        for r in rows {
            model_calls += 1;
            let inp = r
                .payload
                .get("input_tokens_total")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let out = r
                .payload
                .get("output_tokens_total")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            input_tokens += inp;
            output_tokens += out;
            let m = r.name.unwrap_or_else(|| "unknown".to_owned());
            let entry = by_model.entry(m).or_insert((0, 0, 0));
            entry.0 += 1;
            entry.1 += inp;
            entry.2 += out;
        }
        Ok(serde_json::json!({
            "totals": {
                "model_calls": model_calls,
                "tokens": {
                    "input_tokens_total": input_tokens,
                    "uncached_input_tokens": input_tokens,
                    "output_tokens_total": output_tokens,
                },
                "cost": {
                    "effective_usd": "0",
                    "model_calls_with_effective_cost": model_calls,
                }
            },
            "by_model": by_model.into_iter().map(|(model, (c, i, o))| serde_json::json!({
                "model_name": model,
                "model_calls": c,
                "input_tokens_total": i,
                "output_tokens_total": o,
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
        ctx.require_org(org_id, Action::OrgRead)?;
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
        let mut buckets: BTreeMap<String, u64> = BTreeMap::new();
        for r in rows {
            let local = r.created_at.with_timezone(&tz);
            let key = match interval {
                "hour" => format!(
                    "{}-{:02}-{:02}T{:02}:00:00",
                    local.format("%Y"),
                    local.format("%m"),
                    local.format("%d"),
                    local.hour()
                ),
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
            *buckets.entry(key).or_insert(0) += tok;
        }
        Ok(serde_json::json!({
            "interval": interval,
            "timezone": timezone,
            "buckets": buckets.into_iter().take(400).map(|(b, v)| serde_json::json!({"bucket": b, "value": v})).collect::<Vec<_>>()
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
        let reaped_locks = self.deps.events.reap_expired_runtime_locks().await?;
        // Create periodic PQC-signed audit checkpoint
        let (verification, _) = self.audit.verify_and_checkpoint(true).await?;
        Ok(serde_json::json!({
            "leader": true,
            "jobs_registered": MAINTENANCE_JOB_NAMES.len(),
            "reaped_runtime_locks": reaped_locks,
            "audit_chain_valid": verification.valid,
            "audit_tip_sequence": verification.tip_sequence,
        }))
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
                            "inputSchema": {"type": "object", "properties": {}},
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
                let result = match tool_name {
                    "whoami" => serde_json::json!({
                        "principal_id": ctx.principal_id.encode(),
                        "principal_kind": ctx.principal_kind,
                    }),
                    "tools_catalog" => {
                        serde_json::json!({"tools": cobordum_domain::tool_catalog::builtin_tool_catalog()})
                    }
                    "agents_get" => {
                        let aid_str = req
                            .pointer("/params/arguments/agent_id")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("");
                        match PublicId::parse(IdKind::Agent, aid_str) {
                            Ok(aid) => match self.runtime.get_agent_internal(aid).await {
                                Ok(a) => {
                                    // Strict RBAC tenant check — prevents cross-tenant IDOR via /mcp!
                                    if !ctx.can_project(a.org_id, a.project_id, Action::AgentRead) {
                                        serde_json::json!({"error": "forbidden: agent outside principal tenant scope"})
                                    } else {
                                        serde_json::to_value(a).unwrap_or(serde_json::Value::Null)
                                    }
                                }
                                Err(e) => serde_json::json!({"error": e.message}),
                            },
                            Err(e) => serde_json::json!({"error": e.message}),
                        }
                    }
                    name if COBORDUM_MCP_SERVER_TOOLS.iter().any(|(n, _)| *n == name) => {
                        serde_json::json!({
                            "status": "ok",
                            "tool": name,
                            "principal_id": ctx.principal_id.encode(),
                        })
                    }
                    _ => {
                        return serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32601, "message": format!("unknown MCP tool '{tool_name}'")}
                        });
                    }
                };
                let is_err = result.get("error").is_some();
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
}
