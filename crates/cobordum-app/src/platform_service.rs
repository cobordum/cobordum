//! Platform Services: Model Providers, Machines & Pools, Daemon Protocol, Budgets/Usage/Timeseries,
//! Cron Triggers, Event Webhooks, OTel Exporters & Turn Traces, Integrations (Slack/Discord/GitHub),
//! Maintenance Runner (30 jobs with advisory leader election), and Cobordum `/mcp` Server (75 tools).

mod catalog;
pub use catalog::tool_catalog;
mod budgets;
pub use budgets::BudgetAttachment;
pub(crate) use budgets::{decode_budget, stage_budgets, stage_creation_budgets};
pub(crate) mod usage;
pub use usage::{GroupBy, Metric, SeriesOptions, UsageFilter};
mod cron_maintenance;
pub(crate) mod crons;
pub(crate) use cron_maintenance::CRON_DELIVERY;
pub use cron_maintenance::CronRun;
pub use crons::{CronDraft, CronLastRun, CronPatch, CronSnapshot, CronTargetEdit};
mod daemon_runtime;
mod integrations;
mod outbound;
pub use daemon_runtime::DaemonUpdate;
pub(crate) use daemon_runtime::{active_runtime, installation_id};
pub(crate) use integrations::stage_subscriptions;
pub use integrations::{IntegrationCredential, SubscriptionAttachment, unpack_credentials};
pub use outbound::OtelExporterOptions;
mod machines;
pub use machines::{MachineRegistration, daemon_token_view, machine_detail, machine_summary};
mod machine_grants;
mod machine_tools;
pub use machine_grants::machine_grant_view;
mod machine_pools;
pub(crate) use machine_pools::provision_config;
mod machine_maintenance;
pub(crate) use machine_maintenance::{request_machine_deletion, retire_agent_machines};
mod model_policy;
mod model_providers;
pub(crate) use model_providers::check_header_value;
pub use model_providers::{ProviderAuthOptions, ProviderCredential, ProviderOptions};
mod state_rows;
pub(crate) use model_policy::validate_model_grant;
use state_rows::StateRows;

use crate::agent_runtime_service::{
    AgentInputRecord, AgentProfile, AgentRecord, AgentRuntimeService, KIND_AGENT, KIND_AGENT_INPUT,
    KIND_AGENT_PROFILE, KIND_CONFIGURED_MODEL, KIND_INTERACTION, KIND_MODEL_PROVIDER, KIND_PROCESS,
    KIND_TOOL_CALL, KIND_USAGE_RECORD,
};
use crate::audit_service::AuditService;
use crate::auth_org_service::{
    AuthOrgService, KIND_DAEMON_TOKEN, KIND_DEVICE_FLOW, KIND_INVITATION, KIND_OAUTH_CODE,
    KIND_OAUTH_TOKEN, KIND_PROJECT, KIND_SESSION, KIND_VERIFY_TOKEN,
};
use crate::context::AppDeps;
use crate::secret_skill_memory_service::{
    KIND_SECRET, KIND_SECRET_GRANT, KIND_SKILL_GRANT, SecretSkillMemoryService,
};
use chrono::{DateTime, Utc};
use cobordum_domain::agent_config::ConfigSourceFormat;
use cobordum_domain::audit::{
    AuditCategory, AuditChainVerification, AuditOutcome, AuditRecordInput,
};
use cobordum_domain::bearer_token::{
    BearerTokenKind, encode_unbiased_secret_from_entropy, format_bearer_token, hash_token_sha256,
};
use cobordum_domain::budget::ModelPricing;
use cobordum_domain::cron::{
    CronTrigger, CronTriggerTarget, cron_idempotency_key, next_fire_utc, render_cron_template,
};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::events::ContentBlock;
use cobordum_domain::execution::{
    AgentActivityState, AgentInputDeliveryMode, AgentInputKind, AgentInputState, AgentState,
    MAX_PENDING_AGENT_CONTENT_INPUTS,
};
use cobordum_domain::integration::{
    Integration, IntegrationKind, IntegrationSubscription, builtin_integration_definitions,
};
use cobordum_domain::interaction::InteractionResolution;
use cobordum_domain::machine::{
    Machine, MachineKind, MachinePool, MachineStatus, ProcessRecord, ProcessState,
    SandboxProviderKind,
};
use cobordum_domain::model_limits::{ModelLimits, ModelOptions};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext, PrincipalKind};
use cobordum_domain::sandbox_contract::TaintLevel;
use cobordum_domain::secret::{SecretKind, SecretMetadata, SecretOwnerKind};
use cobordum_domain::webhook::{
    EventWebhook, OtelAuthKind, OtelExporter, OtelExporterEncoding, OtelExporterVariant,
    WebhookEventType, WebhookScopeType,
};
use cobordum_ports::crypto::HybridKemEncapsulation;
use cobordum_ports::event_bus::WorkerControlSignal;
use cobordum_ports::model_provider::{ModelApiFormat, ModelApiVariant};
use cobordum_ports::storage::StoredResource;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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

mod mcp;
pub use mcp::{COBORDUM_MCP_SERVER_TOOLS, McpRequest};

/// How often due work repeats while machine providers are being contacted.
const DUE_WORK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Default)]
struct DueWork {
    reaped_locks: usize,
    expired_daemons: usize,
    expired_processes: usize,
    reaped_program_calls: usize,
    closed_abandoned_turns: usize,
    expired_custom_tools: usize,
    deleted_webhook_deliveries: usize,
    deleted_otel_deliveries: usize,
    fired_crons: usize,
    fired_scheduled_inputs: usize,
    /// Reported at the end of the cycle.
    trigger_error: Option<DomainError>,
}

impl DueWork {
    fn add(&mut self, more: Self) {
        self.reaped_locks += more.reaped_locks;
        self.expired_daemons += more.expired_daemons;
        self.expired_processes += more.expired_processes;
        self.reaped_program_calls += more.reaped_program_calls;
        self.closed_abandoned_turns += more.closed_abandoned_turns;
        self.expired_custom_tools += more.expired_custom_tools;
        self.deleted_webhook_deliveries += more.deleted_webhook_deliveries;
        self.deleted_otel_deliveries += more.deleted_otel_deliveries;
        self.fired_crons += more.fired_crons;
        self.fired_scheduled_inputs += more.fired_scheduled_inputs;
        self.trigger_error = more.trigger_error.or(self.trigger_error.take());
    }
}

struct MachineWork {
    provisioned: usize,
    cleaned: usize,
    deleted_idle: usize,
    protected: usize,
    deleted_denied: usize,
    confirmed: usize,
}

/// These registered jobs currently collect candidate counts. Keep their
/// observations visible without reporting that the named work ran.
const OBSERVED_ONLY_MAINTENANCE_JOBS: &[&str] = &[
    "update_assistants",
    "discover_provider_runtimes",
    "merge_hourly_model_costs",
    "reconcile_github_checks",
    "provision_default_model_provider",
    "refresh_model_prices",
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

/// Rows written before the ownership field was introduced were tenant-created.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelManagementKind {
    #[default]
    Tenant,
    Cluster,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelProviderConfig {
    pub id: PublicId,
    pub org_id: PublicId,
    #[serde(default)]
    pub management_kind: ModelManagementKind,
    pub name: String,
    pub api_format: ModelApiFormat,
    pub api_variant: ModelApiVariant,
    pub base_url: String,
    pub auth_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_secret_id: Option<PublicId>,
    #[serde(flatten)]
    pub options: ProviderOptions,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfiguredModel {
    pub id: PublicId,
    #[serde(default)]
    pub management_kind: ModelManagementKind,
    /// Absent on legacy rows until their first catalog write.
    #[serde(default)]
    pub current_revision_id: Option<PublicId>,
    #[serde(default)]
    pub revision_created_at: Option<DateTime<Utc>>,
    pub org_id: PublicId,
    pub model_provider_config_id: PublicId,
    pub name: String,
    pub provider_model_slug: String,
    pub supports_tools: bool,
    pub context_window_tokens: Option<u32>,
    #[serde(flatten)]
    pub options: ModelOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pricing: Option<ModelPricing>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl ConfiguredModel {
    pub fn limits(&self) -> ModelLimits {
        ModelLimits {
            supports_tools: Some(self.supports_tools),
            context_window_tokens: self.context_window_tokens,
            options: self.options.clone(),
        }
    }

    pub fn validate(&self) -> DomainResult<()> {
        if !(1..=64).contains(&self.name.chars().count())
            || self.name != self.name.trim()
            || self.name.chars().any(char::is_control)
            || self.provider_model_slug.is_empty()
            || self.provider_model_slug != self.provider_model_slug.trim()
            || self.provider_model_slug.chars().any(char::is_control)
        {
            return Err(DomainError::validation(
                "invalid model name or provider_model_slug",
            ));
        }
        if let Some(price) = &self.pricing {
            price.validate()?;
        }
        self.limits().validate()
    }
}

#[derive(Clone)]
pub struct PlatformService {
    deps: Arc<AppDeps>,
    audit: AuditService,
    runtime: AgentRuntimeService,
    secret_skill_memory: SecretSkillMemoryService,
    auth_org: AuthOrgService,
    /// Also holds the time of the last successful full audit verification.
    maintenance_lock: Arc<tokio::sync::Mutex<Option<DateTime<Utc>>>>,
    hung_status_checks: machine_maintenance::HungStatusChecks,
}

impl std::fmt::Debug for PlatformService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlatformService").finish()
    }
}

pub(crate) fn new_daemon_token(
    deps: &AppDeps,
    machine: &Machine,
    label: &str,
) -> DomainResult<(PublicId, String, StoredResource)> {
    let now = deps.clock.now();
    let token_id = PublicId::new(IdKind::MachineDaemonToken);
    let secret = encode_unbiased_secret_from_entropy(&deps.ids.random_bytes(96))?;
    let token = format_bearer_token(BearerTokenKind::Daemon, &secret)?;
    let row = StoredResource {
        id: token_id.encode(),
        org_id: Some(machine.org_id.encode()),
        project_id: None,
        parent_id: Some(machine.id.encode()),
        kind: KIND_DAEMON_TOKEN.to_owned(),
        name: Some(hash_token_sha256(&token)),
        state: Some("active".to_owned()),
        payload: serde_json::json!({"id":token_id,"org_id":machine.org_id,"machine_id":machine.id,
            "name":label,"metadata":{},"created_at":now,"last_used_at":null,"revoked_at":null,"revoke_reason":""}),
        created_at: now,
        updated_at: now,
        deleted_at: None,
    };
    Ok((token_id, token, row))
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
            maintenance_lock: Arc::new(tokio::sync::Mutex::new(None)),
            hung_status_checks: Default::default(),
        }
    }

    fn token_minted(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        machine_id: PublicId,
        token_id: PublicId,
    ) -> AuditRecordInput {
        self.audit.succeeded(
            Some(org_id),
            None,
            Some(ctx.principal_id),
            AuditCategory::MachineDaemon,
            "daemon.token_minted",
            Some(machine_id.encode()),
            serde_json::json!({"token_id": token_id.encode()}),
        )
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

        if matches!(grant_kind, KIND_MACHINE_GRANT | KIND_POOL_GRANT) {
            let expected = if grant_kind == KIND_MACHINE_GRANT {
                IdKind::Machine
            } else {
                IdKind::MachinePool
            };
            if resource_id.kind() != expected {
                return Err(DomainError::validation("wrong machine grant target"));
            }
            return self
                .grant_machine_access(ctx, org_id, project_id, resource_id, metadata)
                .await
                .map(|(grant, _)| grant);
        }
        ctx.require_org(org_id, Action::OrgManage)?;
        if grant_kind != KIND_MODEL_GRANT {
            return Err(DomainError::validation(format!(
                "unsupported grant kind '{grant_kind}'"
            )));
        }
        let mut payload = model_policy::grant_creation_fields(&metadata)?.clone();
        let oid_s = org_id.encode();
        let pid_s = project_id.encode();
        let rid_s = resource_id.encode();
        let mut tx = self.deps.resources.begin_resource_write().await?;
        tx.lock(KIND_PROJECT, &pid_s)
            .await?
            .filter(|r| r.org_id.as_ref() == Some(&oid_s))
            .ok_or_else(|| DomainError::not_found("project not found in organization"))?;
        let target = tx
            .lock(KIND_CONFIGURED_MODEL, &rid_s)
            .await?
            .filter(|r| r.org_id.as_ref() == Some(&oid_s))
            .ok_or_else(|| DomainError::not_found("configured model not found in organization"))?;
        let model: ConfiguredModel = serde_json::from_value(target.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let grant = validate_model_grant(&model, &metadata)?;
        let existing = tx
            .list(
                KIND_MODEL_GRANT,
                cobordum_ports::storage::ResourceFilter {
                    org_id: Some(&oid_s),
                    project_id: Some(&pid_s),
                    parent_id: Some(&rid_s),
                    ..Default::default()
                },
            )
            .await?;
        let state = if grant.enabled { "active" } else { "disabled" };
        if let [previous] = existing.as_slice()
            && previous.state.as_deref() == Some(state)
            && model_policy::same_grant_settings(&previous.payload, &metadata)
        {
            return Ok(previous.clone());
        }
        if !existing.is_empty() {
            return Err(DomainError::conflict(
                "model already granted with different settings, update the existing grant",
            ));
        }

        let now = self.deps.clock.now();
        let grant_id = PublicId::new(IdKind::ProjectModelGrant).encode();
        payload.insert("id".to_owned(), serde_json::json!(grant_id));
        payload.insert("org_id".to_owned(), serde_json::json!(oid_s));
        payload.insert("project_id".to_owned(), serde_json::json!(pid_s));
        payload.insert("resource_id".to_owned(), serde_json::json!(rid_s));
        payload.insert("configured_model_id".to_owned(), serde_json::json!(rid_s));
        payload.insert("created_at".to_owned(), serde_json::json!(now.to_rfc3339()));
        payload.insert("updated_at".to_owned(), serde_json::json!(now.to_rfc3339()));
        let rec = StoredResource {
            id: grant_id.clone(),
            org_id: Some(oid_s),
            project_id: Some(pid_s),
            parent_id: Some(rid_s.clone()),
            kind: KIND_MODEL_GRANT.to_owned(),
            name: target.name,
            state: Some(state.to_owned()),
            payload: serde_json::Value::Object(payload),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        tx.insert(&rec).await?;
        let entry = self.audit.succeeded(
            Some(org_id),
            Some(project_id),
            Some(ctx.principal_id),
            AuditCategory::Rbac,
            "grant.created",
            Some(grant_id),
            serde_json::json!({"grant_kind": grant_kind, "resource_id": rid_s}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok(rec)
    }

    // ==================== DAEMON RUNTIME LIFECYCLE ====================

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
        if !matches!(m_rec.state.as_deref(), Some("offline" | "sleeping"))
            || m_rec.org_id.as_ref() != Some(&org_id.encode())
        {
            return Err(DomainError::conflict(
                "only an offline or sleeping machine can be woken",
            ));
        }
        let prior = m_rec.clone();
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
                .decrypt_pool_credential(org_id, sec_id)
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
        // Provider startup is distinct from a registered daemon session.
        machine.status = MachineStatus::Offline;
        machine.updated_at = now;
        m_rec.state = Some("offline".to_owned());
        m_rec.payload = serde_json::json!(&machine);
        m_rec.updated_at = now;
        if !self
            .deps
            .resources
            .compare_and_write(vec![(Some(prior), m_rec)])
            .await?
        {
            let current = self
                .deps
                .resources
                .get(KIND_MACHINE, &machine_id.encode())
                .await?
                .filter(|r| {
                    r.org_id.as_ref() == Some(&org_id.encode())
                        && r.state.as_deref() == Some("online")
                })
                .ok_or_else(|| DomainError::conflict("machine changed while waking"))?;
            machine = serde_json::from_value(current.payload)
                .map_err(|e| DomainError::internal(e.to_string()))?;
        }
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

    // ==================== MAINTENANCE TICK AND ADVISORY LEADER LOCK ====================

    pub async fn run_maintenance_cycle(&self) -> DomainResult<serde_json::Value> {
        const LEADER: &str = "cobordum_maintenance_leader";
        // The database lease belongs to this instance. Avoid re-entering it
        // locally, and renew during long scans without a detached renewer.
        let Ok(mut fully_verified) = self.maintenance_lock.try_lock() else {
            return Ok(serde_json::json!({"leader": false}));
        };
        if !self.deps.health.try_advisory_leader_lock(LEADER).await? {
            return Ok(serde_json::json!({"leader": false}));
        }
        while_leading(
            std::time::Duration::from_secs(10),
            || self.deps.health.try_advisory_leader_lock(LEADER),
            self.run_maintenance_as_leader(&mut fully_verified),
        )
        .await
    }

    async fn run_maintenance_as_leader(
        &self,
        fully_verified: &mut Option<DateTime<Utc>>,
    ) -> DomainResult<serde_json::Value> {
        let mut due = self.maint_due_work().await?;
        let now = self.deps.clock.now();
        let resources = &*self.deps.resources;
        let observed_profiles = resources.count_live(KIND_AGENT_PROFILE, None).await?;
        let cleaned_auth_records = self.maint_cleanup_auth_state(now).await?;
        let cleaned_integration_states = self.maint_cleanup_integration_states(now).await?;
        let (cleaned_completed_inbox, cleaned_deleted_inbox) =
            self.maint_cleanup_inbox(now).await?;
        let purged_memory_files = self.deps.memory_files.purge_deleted_stores().await?;
        let machines = self
            .maint_machines_while_due_work_runs(now, &mut due)
            .await?;
        let archived_idle_agents = self.maint_archive_idle_agents(now).await?;
        let observed_pools = resources.count_live(KIND_MACHINE_POOL, None).await?;
        // A queue page is a work limit, never a bound on the reported backlog.
        let sampled_heads = resources.count_live(KIND_AGENT, Some("active")).await?;
        let (sampled_discord_demand, observed_github_integrations) =
            self.connected_integration_counts().await?;
        let sampled_webhook_backlog = resources
            .count_live("webhook_delivery", Some("pending"))
            .await?;
        let pending_agent_backlog = resources
            .count_live(KIND_AGENT_INPUT, Some("received"))
            .await?;
        let usage = resources
            .model_usage_counts(now - chrono::Duration::hours(1))
            .await?;
        let default_providers_checked = resources.count_live(KIND_MODEL_PROVIDER, None).await?;
        let recovered_model_usage =
            self.maint_recover_model_usage().await? + self.maint_expire_reservations(now).await?;
        let observed_models = resources.count_live(KIND_CONFIGURED_MODEL, None).await?;

        // A failing trigger must not prevent the audit.
        let purged_receipts = self.maint_purge_receipts(now).await;
        let (verification, audit_scope) = self.maint_verify_audit(now, fully_verified).await?;
        if let Some(error) = due.trigger_error {
            return Err(error);
        }
        let purged_receipts = purged_receipts?;

        let jobs = serde_json::json!({
            "reap_runtime_locks": due.reaped_locks,
            "expire_daemon_runtimes": due.expired_daemons,
            "expire_process_tools": due.expired_processes,
            "reap_program_tool_calls": due.reaped_program_calls,
            "expire_custom_tools": due.expired_custom_tools,
            "update_assistants": observed_profiles,
            "delete_expired_webhook_deliveries": due.deleted_webhook_deliveries,
            "delete_expired_otel_export_deliveries": due.deleted_otel_deliveries,
            "cleanup_auth_state": cleaned_auth_records,
            "cleanup_integration_states": cleaned_integration_states,
            "cleanup_completed_inbox": cleaned_completed_inbox,
            "cleanup_deleted_inbox": cleaned_deleted_inbox,
            "cleanup_memory_files": purged_memory_files,
            "provision_pool_machines": machines.provisioned,
            "cleanup_pool_machines": machines.cleaned,
            "delete_idle_pool_machines": machines.deleted_idle,
            "delete_denied_pool_machines": machines.deleted_denied,
            "archive_idle_agents": archived_idle_agents,
            "discover_provider_runtimes": observed_pools,
            "confirm_provider_runtimes": machines.confirmed,
            "sample_execution_heads": sampled_heads,
            "sample_discord_demand": sampled_discord_demand,
            "sample_event_webhook_backlog": sampled_webhook_backlog,
            "sample_agent_backlog": pending_agent_backlog,
            "merge_hourly_model_costs": usage.recent,
            "sample_model_cost_backlog": usage.unpriced,
            "reconcile_github_checks": observed_github_integrations,
            "provision_default_model_provider": default_providers_checked,
            "recover_model_usage": recovered_model_usage,
            "refresh_model_prices": observed_models,
        });

        Ok(serde_json::json!({
            "leader": true,
            "jobs_registered": MAINTENANCE_JOB_NAMES.len(),
            "jobs_executed": MAINTENANCE_JOB_NAMES.len() - OBSERVED_ONLY_MAINTENANCE_JOBS.len(),
            "jobs_observed_only": OBSERVED_ONLY_MAINTENANCE_JOBS,
            "jobs": jobs,
            "runtime_protection_deletions": machines.protected,
            "reaped_runtime_locks": due.reaped_locks,
            "closed_abandoned_turns": due.closed_abandoned_turns,
            "audit_chain_valid": verification.valid,
            "audit_tip_sequence": verification.tip_sequence,
            "audit_verification_scope": audit_scope,
            "audit_entries_checked": verification.entries_checked,
            "audit_fully_verified_at": *fully_verified,
            "purged_receipts": purged_receipts,
            "fired_cron_triggers": due.fired_crons,
            "fired_scheduled_inputs": due.fired_scheduled_inputs,
            "cleaned_auth_records": cleaned_auth_records,
            "expired_daemon_runtimes": due.expired_daemons,
            "expired_custom_tools": due.expired_custom_tools,
            "expired_process_tools": due.expired_processes,
            "archived_idle_agents": archived_idle_agents,
            "confirmed_provider_runtimes": machines.confirmed,
            "deleted_idle_pool_machines": machines.deleted_idle,
            "purged_memory_files": purged_memory_files,
            "cleaned_inbox_records": cleaned_completed_inbox + cleaned_deleted_inbox,
            "pending_agent_backlog": pending_agent_backlog,
        }))
    }

    /// Work with a deadline. It never waits for another service.
    async fn maint_due_work(&self) -> DomainResult<DueWork> {
        let now = self.deps.clock.now();
        let mut due = DueWork {
            reaped_locks: self.deps.events.reap_expired_runtime_locks().await?,
            expired_daemons: self.maint_expire_daemon_runtimes(now).await?,
            expired_processes: self.maint_expire_process_tools(now).await?,
            reaped_program_calls: self.maint_reap_program_tool_calls(now).await?,
            closed_abandoned_turns: self.maint_close_abandoned_turns().await?,
            expired_custom_tools: self.maint_expire_custom_tools(now).await?,
            deleted_webhook_deliveries: self
                .maint_service_deliveries("webhook_delivery", now)
                .await?,
            deleted_otel_deliveries: self
                .maint_service_deliveries("otel_export_delivery", now)
                .await?,
            ..DueWork::default()
        };
        let fired = async {
            self.maint_service_deliveries(CRON_DELIVERY, now).await?;
            due.fired_crons = self.maint_fire_due_cron_triggers(now).await?;
            due.fired_scheduled_inputs = self.maint_fire_due_scheduled_inputs(now).await?;
            Ok::<_, DomainError>(())
        }
        .await;
        due.trigger_error = fired.err();
        Ok(due)
    }

    /// One organization's machine provider can hang for minutes. Meanwhile,
    /// keep serving the due work of all organizations. Both run in this task,
    /// so losing the leader lease stops them together.
    async fn maint_machines_while_due_work_runs(
        &self,
        now: DateTime<Utc>,
        due: &mut DueWork,
    ) -> DomainResult<MachineWork> {
        let (finished, mut machines_done) = tokio::sync::oneshot::channel::<()>();
        let machines = async {
            let result = self.maint_machines(now).await;
            drop(finished);
            result
        };
        let due_work = async {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut machines_done => return,
                    () = tokio::time::sleep(DUE_WORK_INTERVAL) => {}
                }
                match self.maint_due_work().await {
                    Ok(more) => due.add(more),
                    Err(error) => tracing::error!(%error, "due work failed; retrying"),
                }
            }
        };
        tokio::join!(machines, due_work).0
    }

    async fn maint_machines(&self, now: DateTime<Utc>) -> DomainResult<MachineWork> {
        let provisioned = self.maint_provision_pool_machines().await?;
        self.maint_reclaim_interrupted_allocations(now).await?;
        let mut hanging = machine_maintenance::HangingPools::default();
        let cleaned = self
            .maint_remove_pool_machines("deleting", now, &mut hanging)
            .await?;
        let (deleted_idle, protected) = self
            .maint_delete_idle_pool_machines(now, &mut hanging)
            .await?;
        let deleted_denied = self
            .maint_remove_pool_machines("denied", now, &mut hanging)
            .await?;
        let confirmed = self
            .maint_confirm_provider_runtimes(now, &mut hanging)
            .await?;
        // Last, so that a machine whose deletion always hangs cannot keep
        // the rest of its pool waiting in every cycle.
        Ok(MachineWork {
            provisioned,
            cleaned: cleaned + self.maint_retry_failed_deletions("deleting", now).await?,
            deleted_idle,
            protected,
            deleted_denied: deleted_denied
                + self.maint_retry_failed_deletions("denied", now).await?,
            confirmed,
        })
    }

    async fn maint_fire_due_scheduled_inputs(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let mut rows = StateRows::new(self.deps.resources.as_ref(), KIND_AGENT_INPUT, "scheduled");
        let mut promoted = 0usize;
        while let Some(rec) = rows.next().await? {
            let Ok(input) = serde_json::from_value::<AgentInputRecord>(rec.payload) else {
                continue;
            };
            if input.scheduled_for.is_none_or(|due| due > now) {
                continue;
            }
            // A cancel, archive or another promoter can win after our scan.
            // Only dispatch the admitted input, with its fresh backlog order.
            if let Some(released) = self
                .deps
                .resources
                .release_scheduled_input(
                    &rec.id,
                    &input.agent_id.encode(),
                    now,
                    MAX_PENDING_AGENT_CONTENT_INPUTS,
                )
                .await?
            {
                let input = serde_json::from_value(released.payload)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                self.runtime.dispatch_async(input).await;
                promoted += 1;
            }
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
        self.runtime.purge_daemon_messages(now).await?;
        let stale_before =
            now - chrono::Duration::seconds(cobordum_domain::machine::DAEMON_LEASE_SECONDS);
        let mut rows = StateRows::new(self.deps.resources.as_ref(), KIND_DAEMON_RUNTIME, "online");
        let mut expired = 0usize;
        while let Some(rt) = rows.next().await? {
            if rt.updated_at >= stale_before {
                continue;
            }
            if let Some(machine) = self.deps.resources.get(KIND_MACHINE, &rt.id).await?
                && machine.org_id == rt.org_id
                && machine.state.as_deref() == Some("online")
            {
                if self.mark_machine_offline(&machine, Some(&rt), now).await? {
                    expired += 1;
                }
                continue;
            }
            // Superseded session or an orphaned pointer. Do not disturb
            // another active runtime on this machine.
            let mut offline = rt.clone();
            offline.state = Some("offline".to_owned());
            if let Some(fields) = offline.payload.as_object_mut() {
                fields.insert("state".into(), serde_json::json!("offline"));
            }
            offline.updated_at = now;
            if self
                .deps
                .resources
                .compare_and_write(vec![(Some(rt), offline)])
                .await?
            {
                expired += 1;
            }
        }
        Ok(expired)
    }

    async fn maint_expire_custom_tools(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let mut rows = StateRows::new(self.deps.resources.as_ref(), KIND_TOOL_CALL, "ready");
        let mut expired = 0usize;
        while let Some(rec) = rows.next().await? {
            if self.runtime.expire_custom_tool_if_due(rec, now).await? {
                expired += 1;
            }
        }
        Ok(expired)
    }

    async fn maint_expire_process_tools(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let cutoff = now - chrono::Duration::hours(1);
        let mut expired = 0usize;
        for st in ["queued", "starting", "running"] {
            let mut rows = StateRows::new(self.deps.resources.as_ref(), KIND_PROCESS, st);
            while let Some(mut rec) = rows.next().await? {
                if rec.updated_at >= cutoff {
                    continue;
                }
                if let Ok(p) = serde_json::from_value::<ProcessRecord>(rec.payload.clone())
                    && p.state.is_live()
                {
                    // A stale lease contains no evidence of an exit or kill.
                    let before = rec.clone();
                    rec.state = Some("unknown".to_owned());
                    rec.payload["state"] = serde_json::json!(ProcessState::Unknown);
                    rec.payload["updated_at"] = serde_json::json!(now);
                    rec.updated_at = now;
                    if self
                        .deps
                        .resources
                        .compare_and_write(vec![(Some(before), rec)])
                        .await?
                    {
                        expired += 1;
                    }
                }
            }
        }
        Ok(expired)
    }

    async fn maint_archive_idle_agents(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let mut rows = StateRows::new(self.deps.resources.as_ref(), KIND_AGENT, "active");
        let mut archived = 0usize;
        while let Some(rec) = rows.next().await? {
            let Ok(agent) = serde_json::from_value::<AgentRecord>(rec.payload) else {
                continue;
            };
            if agent.state != AgentState::Active || agent.activity_state != AgentActivityState::Idle
            {
                continue;
            }
            // Subagents with explicit `archive_after_idle_minutes` on their parent's definition
            let policy = if let Some(parent_id) = agent.parent_agent_id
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
                    .map(|mins| (parent.current_config_id, mins))
            } else {
                None
            };
            let Some((parent_config, mins)) = policy else {
                continue;
            };
            let cutoff = now - chrono::Duration::minutes(i64::from(mins));
            if agent.updated_at <= cutoff
                && self
                    .runtime
                    .archive_idle_subagent(agent, parent_config, cutoff, now)
                    .await?
            {
                archived += 1;
            }
        }
        Ok(archived)
    }

    async fn maint_cleanup_inbox(&self, now: DateTime<Utc>) -> DomainResult<(usize, usize)> {
        const PAGE: u16 = 200;
        let cutoff = now - chrono::Duration::days(7);
        let (mut completed, mut canceled) = (0, 0);
        let mut after = None;
        loop {
            let rows = self
                .deps
                .resources
                .expired_inputs(cutoff, after, PAGE)
                .await?;
            // A stale row may fail its retirement check. Always advance over
            // the entire observed page, including rows deleted by this pass.
            let last = rows.len() < usize::from(PAGE);
            after = rows.last().map(|r| (r.updated_at, r.id.clone()));
            for rec in rows {
                if self.deps.resources.retire_input(&rec, now).await? {
                    if rec.state.as_deref() == Some("canceled") {
                        canceled += 1;
                    } else {
                        completed += 1;
                    }
                }
            }
            if last {
                return Ok((completed, canceled));
            }
        }
    }

    async fn maint_reap_program_tool_calls(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let cutoff = now - chrono::Duration::minutes(30);
        let mut rows = StateRows::new(self.deps.resources.as_ref(), KIND_TOOL_CALL, "running");
        let mut reaped = 0usize;
        while let Some(rec) = rows.next().await? {
            if rec.updated_at >= cutoff {
                continue;
            }
            let Some(owner) = rec
                .parent_id
                .as_deref()
                .and_then(|id| PublicId::parse(IdKind::Agent, id).ok())
            else {
                continue;
            };
            if !self.deps.events.has_runtime_lock(owner).await?
                && self.runtime.interrupt_running_tool(rec).await?
            {
                reaped += 1;
            }
        }
        Ok(reaped)
    }

    async fn maint_close_abandoned_turns(&self) -> DomainResult<usize> {
        let mut rows = StateRows::new(self.deps.resources.as_ref(), KIND_AGENT, "active");
        let mut closed = 0usize;
        while let Some(row) = rows.next().await? {
            let Ok(id) = PublicId::parse(IdKind::Agent, &row.id) else {
                continue;
            };
            if row.payload["activity_state"] != "running"
                || self.deps.events.has_runtime_lock(id).await?
            {
                continue;
            }
            // Another worker can win the lease, and one bad row must not
            // block the jobs after this one.
            match self.runtime.close_abandoned_turn(id).await {
                Ok(done) => closed += usize::from(done),
                Err(error) => {
                    tracing::warn!(agent_id = %id, %error, "could not close abandoned turn");
                }
            }
        }
        Ok(closed)
    }

    async fn maint_service_deliveries(
        &self,
        kind: &str,
        now: DateTime<Utc>,
    ) -> DomainResult<usize> {
        let cutoff = now - chrono::Duration::days(14);
        let mut deleted = 0;
        for state in ["sending", "pending", "delivered", "failed", "canceled"] {
            let mut rows = StateRows::new(&*self.deps.resources, kind, state);
            while let Some(row) = rows.next().await? {
                if matches!(state, "sending" | "pending") {
                    if !self.runtime.try_start_delivery(row) {
                        break;
                    }
                } else if row.created_at >= cutoff {
                    // Ordered by creation time. No newer row can have expired.
                    break;
                } else if row.updated_at < cutoff
                    && self.deps.resources.hard_delete(kind, &row.id).await?
                {
                    deleted += 1;
                }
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
        let mut jobs = StateRows::new(
            self.deps.resources.as_ref(),
            crate::agent_runtime_service::KIND_INITIAL_MACHINES,
            "pending",
        );
        let mut count = 0;
        while let Some(job) = jobs.next().await? {
            count += self.runtime.process_initial_machines(job).await;
        }
        Ok(count)
    }

    async fn connected_integration_counts(&self) -> DomainResult<(usize, usize)> {
        let mut discord = 0;
        let mut github = 0;
        let records = self
            .deps
            .resources
            .list(KIND_INTEGRATION, None, None, None, false)
            .await?;
        for integration in records
            .into_iter()
            .filter_map(|row| serde_json::from_value::<Integration>(row.payload).ok())
            .filter(|i| i.enabled && i.connected)
        {
            match integration.kind {
                IntegrationKind::DiscordThread => discord += 1,
                IntegrationKind::GithubPr => github += 1,
                _ => {}
            }
        }
        Ok((discord, github))
    }

    /// A process that stopped during a model call leaves its reservation.
    /// Budgets ignore it once it has expired.
    async fn maint_expire_reservations(&self, now: DateTime<Utc>) -> DomainResult<usize> {
        let store = self.deps.resources.as_ref();
        let mut rows = StateRows::new(store, KIND_USAGE_RECORD, usage::USAGE_RESERVED);
        let mut expired = 0;
        while let Some(row) = rows.next().await? {
            // A late call may settle its record at this moment.
            if !usage::is_held(&row, now) && store.soft_delete_if_unchanged(&row, now).await? {
                expired += 1;
            }
        }
        Ok(expired)
    }

    async fn maint_recover_model_usage(&self) -> DomainResult<usize> {
        let mut pending =
            StateRows::new(self.deps.resources.as_ref(), KIND_USAGE_RECORD, "pending");
        let mut recovered = 0usize;
        while let Some(rec) = pending.next().await? {
            if self
                .deps
                .resources
                .transition_state(
                    KIND_USAGE_RECORD,
                    &rec.id,
                    "pending",
                    "committed",
                    self.deps.clock.now(),
                )
                .await?
            {
                recovered += 1;
            }
        }
        Ok(recovered)
    }

    /// Rows of finished work that no replay can use anymore. The limit keeps
    /// the first run after an upgrade from deleting a large backlog at once.
    async fn maint_purge_receipts(&self, now: DateTime<Utc>) -> DomainResult<u64> {
        const ROWS_PER_CYCLE: u32 = 1000;
        let cutoff = now - chrono::Duration::days(14);
        let store = &self.deps.resources;
        let handoffs = store
            .purge_execution_handoffs(cutoff, ROWS_PER_CYCLE)
            .await?;
        let reports = store.purge_process_reports(cutoff, ROWS_PER_CYCLE).await?;
        Ok(handoffs + reports)
    }

    /// Read the whole log at process start and once per hour, and only the
    /// entries after the signed checkpoint in between. A failure of either
    /// kind forces full verification until the chain is valid again.
    async fn maint_verify_audit(
        &self,
        now: DateTime<Utc>,
        fully_verified: &mut Option<DateTime<Utc>>,
    ) -> DomainResult<(AuditChainVerification, &'static str)> {
        let recent = fully_verified.is_some_and(|at| (now - at).abs() < chrono::Duration::hours(1));
        let (verification, scope) = if recent {
            (
                self.audit.verify_since_checkpoint().await?.0,
                "since_checkpoint",
            )
        } else {
            (self.audit.verify_and_checkpoint(true).await?.0, "full")
        };
        if !verification.valid {
            *fully_verified = None;
        } else if !recent {
            *fully_verified = Some(now);
        }
        Ok((verification, scope))
    }
}

/// Run the work until the lease is lost. The work goes on during a renewal: it
/// can hold the SQLite writer lock that the renewal waits for.
async fn while_leading<R: Future<Output = DomainResult<bool>>>(
    renew_every: std::time::Duration,
    renew: impl Fn() -> R,
    work: impl Future<Output = DomainResult<serde_json::Value>>,
) -> DomainResult<serde_json::Value> {
    let lease_lost = async {
        loop {
            tokio::time::sleep(renew_every).await;
            if !renew().await? {
                return Ok(serde_json::json!({"leader": false}));
            }
        }
    };
    tokio::select! {
        biased;
        result = lease_lost => result,
        result = work => result,
    }
}

#[cfg(test)]
mod lease_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn a_renewal_can_wait_for_a_lock_that_the_work_holds() {
        let every = Duration::from_millis(20);
        let writer = tokio::sync::Mutex::new(());
        let renew = || async {
            let lock = tokio::time::timeout(Duration::from_secs(2), writer.lock()).await;
            lock.map(|_| true)
                .map_err(|_| DomainError::internal("database is locked"))
        };
        let work = async {
            let _transaction = writer.lock().await;
            tokio::time::sleep(every * 5).await;
            Ok(serde_json::json!({"leader": true}))
        };
        let report = while_leading(every, renew, work).await.unwrap();
        assert_eq!(report["leader"], true);
        let stopped = while_leading(every, || async { Ok(false) }, std::future::pending()).await;
        assert_eq!(stopped.unwrap()["leader"], false);
    }
}
