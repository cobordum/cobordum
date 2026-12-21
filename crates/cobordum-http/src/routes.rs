//! Complete Axum HTTP Router implementing Cobordum's 211 OpenAPI routes, Auth/OIDC/OAuth routes,
//! `/mcp` server (75 tools), SSE streaming, Daemon WebSockets, Prometheus `/metrics`, `/healthz`,
//! `/readyz`, Tamper-Evident Audit API, Eval Suites API, Recursive Learning API, and PQC Public Keys.

use crate::auth_extract::AuthPrincipal;
use crate::daemon_ws::{
    GlobalDaemonWsDispatch, daemon_runtime_socket, global_daemon_ws_hub, is_durable_active_runtime,
    set_durable_active_runtime,
};
use crate::error::{ApiError, ApiResult};
use crate::sse::stream_agent_events;
use axum::body::Bytes;
use axum::extract::{MatchedPath, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use cobordum_app::Application;
use cobordum_app::agent_runtime_service::{
    AgentInputRecord, AgentProfile, KIND_AGENT, KIND_AGENT_INPUT, KIND_AGENT_PROFILE,
    KIND_ARTIFACT, KIND_CONFIGURED_MODEL, KIND_INTERACTION, KIND_MODEL_PROVIDER, KIND_PROCESS,
    KIND_TOOL_CALL,
};
use cobordum_app::auth_org_service::{
    KIND_ACTOR, KIND_INVITATION, KIND_ORG_API_KEY, KIND_ORG_MEMBER, KIND_PROJECT, KIND_USER,
};
use cobordum_app::eval_learning_service::{KIND_EVAL_RUN, KIND_EVAL_SUITE, KIND_LEARNING_CYCLE};
use cobordum_app::open_factory_service::{
    AutomationTriggerRequest, BenchmarkRunRequest, OpenFactoryRunRequest,
};
use cobordum_app::platform_service::{
    ConfiguredModel, KIND_BUDGET, KIND_CRON_TRIGGER, KIND_DAEMON_RUNTIME, KIND_EVENT_WEBHOOK,
    KIND_INTEGRATION, KIND_INTEGRATION_SUB, KIND_MACHINE, KIND_MACHINE_GRANT, KIND_MACHINE_POOL,
    KIND_MODEL_GRANT, KIND_OTEL_EXPORTER, KIND_POOL_GRANT, ModelProviderConfig,
};
use cobordum_app::secret_skill_memory_service::{
    KIND_MEMORY_STORE, KIND_SECRET, KIND_SECRET_GRANT, KIND_SKILL, KIND_SKILL_GRANT,
};
use cobordum_domain::agent_config::{
    ConfigSourceFormat, MemoryStoreAccess, ToolConfigEntry, compile_agent_config_definition,
};
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::bearer_token::hash_token_sha256;
use cobordum_domain::budget::{Budget, BudgetInterval, BudgetScope, parse_positive_usd};
use cobordum_domain::cron::{
    CronTrigger, CronTriggerTarget, next_fire_utc, render_cron_template, validate_cron_schedule,
};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::eval::EvalCase;
use cobordum_domain::events::{AgentEvent, AgentEventKind, AgentEventPayload, ContentBlock};
use cobordum_domain::execution::{AgentInputDeliveryMode, AgentInputState, ToolCallOutcome};
use cobordum_domain::identity::{Actor, OrgMembership, User};
use cobordum_domain::integration::{Integration, IntegrationKind, IntegrationSubscription};
use cobordum_domain::interaction::{
    AgentInteraction, AgentInteractionState, InteractionAnswer, InteractionResolution,
};
use cobordum_domain::learning::RecursiveLearningPolicy;
use cobordum_domain::machine::{
    Machine, MachinePool, MachineStatus, ProcessRecord, ProcessState, SandboxProviderKind,
};
use cobordum_domain::memory::{MemoryStore, validate_memory_store_name};
use cobordum_domain::open_factory::{OpenFactoryBundle, compile_open_factory};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext, OrgRole, PrincipalKind, ProjectRole};
use cobordum_domain::sandbox_contract::{SandboxIsolationMode, TaintLevel};
use cobordum_domain::secret::{
    MAX_SECRET_METADATA_BYTES, SecretKind, SecretMetadata, SecretOwnerKind,
};
use cobordum_domain::skill::{Skill, parse_skill_frontmatter};
use cobordum_domain::tool_catalog::builtin_tool_catalog;
use cobordum_domain::webhook::{
    EventWebhook, OtelAuthKind, OtelExporter, OtelExporterEncoding, OtelExporterVariant,
    WebhookEventType, WebhookScopeType, validate_otel_exporter,
};
use cobordum_ports::model_provider::{ModelApiFormat, ModelApiVariant};
use cobordum_ports::storage::StoredResource;
use hmac::{Hmac, KeyInit as _, Mac};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;
use subtle::ConstantTimeEq;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const OPENAPI_YAML: &str = include_str!("../../../api/openapi/openapi.yaml");
const KIND_MCP_OAUTH_FLOW: &str = "mcp_oauth_flow";
const KIND_DAEMON_INSTALLATION: &str = "daemon_installation";
const KIND_DAEMON_FAILURE: &str = "daemon_failure";
const KIND_DAEMON_PROCESS_ARTIFACT: &str = "daemon_process_artifact";
const KIND_INTEGRATION_INBOUND_DEDUP: &str = "integration_inbound_dedup";
const KIND_AUTH_OIDC_PROVIDER: &str = "auth_oidc_provider";

pub fn build_router(app: Application) -> Router {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let rt = app.agent_runtime.clone();
        handle.spawn(async move {
            rt.attach_daemon_dispatch(Arc::new(GlobalDaemonWsDispatch))
                .await;
        });
    }
    let v1 = Router::new()
        // ---- Identity, Me, PATs, Invitations ----
        .route("/me", get(get_me).delete(delete_me))
        .route("/personal-access-tokens", get(list_pats).post(create_pat))
        .route("/personal-access-tokens/{tokenID}/revoke", post(revoke_pat))
        .route("/invitations", get(list_my_invitations))
        .route("/invitations/{invitationID}/accept", post(accept_invitation))
        .route("/invitations/{invitationID}/decline", post(decline_invitation))
        // ---- Global Catalogs & PQC Public Keys ----
        .route("/tool-catalog", get(get_tool_catalog))
        .route("/mcp-servers", get(list_mcp_registry_servers))
        .route("/pqc/public-keys", get(get_pqc_public_keys))
        // ---- Organizations & Overview ----
        .route("/orgs", get(list_orgs).post(create_org))
        .route("/orgs/{orgID}", delete(delete_org))
        .route("/orgs/{orgID}/overview", get(get_org_overview))
        .route("/orgs/{orgID}/assistant-agents", post(create_assistant_agent))
        .route("/orgs/{orgID}/agents", get(list_org_agents))
        .route("/orgs/{orgID}/agent-profiles", get(list_org_profiles))
        .route("/orgs/{orgID}/memory-stores", get(list_org_memory_stores))
        .route("/orgs/{orgID}/otel-exporters", get(list_org_otel_exporters))
        .route("/orgs/{orgID}/integrations", get(list_org_integrations))
        // ---- Tamper-Evident Audit Log API ----
        .route("/orgs/{orgID}/audit-logs", get(list_org_audit_logs))
        .route("/orgs/{orgID}/audit-logs/verify", post(verify_org_audit_logs))
        // ---- Budgets & Usage ----
        .route("/orgs/{orgID}/budgets", get(list_budgets).post(create_budget))
        .route("/orgs/{orgID}/budgets/{budgetID}", get(get_budget).patch(patch_budget).delete(delete_budget))
        .route("/orgs/{orgID}/usage", get(get_org_usage))
        .route("/orgs/{orgID}/usage/timeseries", get(get_org_usage_timeseries))
        // ---- Members, API Keys, Invitations ----
        .route("/orgs/{orgID}/members", get(list_org_members))
        .route("/orgs/{orgID}/members/me", get(get_member_me).patch(patch_member_me))
        .route("/orgs/{orgID}/members/{userID}", patch(patch_org_member).delete(delete_org_member))
        .route("/orgs/{orgID}/members/{userID}/projects", get(list_member_projects))
        .route("/orgs/{orgID}/members/{userID}/projects/{projectID}", put(set_member_project_role).delete(remove_member_project_role))
        .route("/orgs/{orgID}/api-keys", get(list_org_api_keys).post(create_org_api_key))
        .route("/orgs/{orgID}/api-keys/{keyID}", get(get_org_api_key).patch(patch_org_api_key))
        .route("/orgs/{orgID}/api-keys/{keyID}/revoke", post(revoke_org_api_key))
        .route("/orgs/{orgID}/api-keys/{keyID}/projects", get(list_api_key_projects))
        .route("/orgs/{orgID}/api-keys/{keyID}/projects/{projectID}", put(set_api_key_project_role).delete(remove_api_key_project_role))
        .route("/orgs/{orgID}/invitations", get(list_org_invitations).post(create_org_invitation))
        .route("/orgs/{orgID}/invitations/{invitationID}", delete(delete_org_invitation))
        // ---- Projects ----
        .route("/orgs/{orgID}/projects", get(list_projects).post(create_project))
        .route("/orgs/{orgID}/projects/{projectID}", get(get_project).patch(patch_project).delete(delete_project))
        .route("/orgs/{orgID}/projects/{projectID}/usage", get(get_project_usage))
        .route("/orgs/{orgID}/projects/{projectID}/actors", get(list_actors).put(upsert_actor))
        .route("/orgs/{orgID}/projects/{projectID}/actors/{actorID}", get(get_actor))
        // ---- Secrets & Grants ----
        .route("/orgs/{orgID}/secrets", get(list_org_secrets).post(create_secret))
        .route("/orgs/{orgID}/secrets/mcp-oauth", post(start_mcp_oauth))
        .route("/orgs/{orgID}/secrets/{secretID}", get(get_secret).patch(patch_secret).delete(delete_secret))
        .route("/orgs/{orgID}/secrets/{secretID}/versions", post(add_secret_version))
        .route("/orgs/{orgID}/secrets/{secretID}/grants", get(list_secret_grants).post(create_secret_grant))
        .route("/orgs/{orgID}/secrets/{secretID}/grants/{grantID}", get(get_secret_grant).delete(delete_secret_grant))
        .route("/orgs/{orgID}/projects/{projectID}/secrets", get(list_project_secrets))
        .route("/orgs/{orgID}/projects/{projectID}/secrets/{secretID}", get(get_project_secret))
        // ---- Skills & Grants ----
        .route("/orgs/{orgID}/skills", get(list_org_skills).post(create_skill))
        .route("/orgs/{orgID}/skills/{skillID}", get(get_skill).post(update_skill).delete(delete_skill))
        .route("/orgs/{orgID}/skills/{skillID}/grants", get(list_skill_grants).post(create_skill_grant))
        .route("/orgs/{orgID}/skills/{skillID}/grants/{grantID}", get(get_skill_grant).delete(delete_skill_grant))
        .route("/orgs/{orgID}/projects/{projectID}/skills", get(list_project_skills))
        // ---- Virtual Memory Stores & Files ----
        .route("/orgs/{orgID}/projects/{projectID}/memory-stores", get(list_project_memory_stores).post(create_memory_store))
        .route("/orgs/{orgID}/projects/{projectID}/memory-stores/{memoryStoreID}", get(get_memory_store).patch(patch_memory_store).delete(delete_memory_store))
        .route("/orgs/{orgID}/projects/{projectID}/memory-stores/{memoryStoreID}/files", get(list_memory_files))
        .route("/orgs/{orgID}/projects/{projectID}/memory-stores/{memoryStoreID}/file", get(download_memory_file).put(write_memory_file).delete(delete_memory_file))
        // ---- Model Providers, Models & Grants ----
        .route("/orgs/{orgID}/model-provider-configs", get(list_model_providers).post(create_model_provider))
        .route("/orgs/{orgID}/model-provider-configs/{modelProviderConfigID}", get(get_model_provider).put(update_model_provider).delete(delete_model_provider))
        .route("/orgs/{orgID}/model-provider-configs/{modelProviderConfigID}/model-catalog", get(get_provider_model_catalog))
        .route("/orgs/{orgID}/model-provider-configs/{modelProviderConfigID}/models", get(list_configured_models).post(create_configured_model))
        .route("/orgs/{orgID}/model-provider-configs/{modelProviderConfigID}/models/{configuredModelID}", get(get_configured_model).put(update_configured_model).delete(delete_configured_model))
        .route("/orgs/{orgID}/projects/{projectID}/model-grants", get(list_model_grants).post(create_model_grant))
        .route("/orgs/{orgID}/projects/{projectID}/model-grants/{modelGrantID}", get(get_model_grant).patch(patch_model_grant).delete(delete_model_grant))
        // ---- Agent Configs & Profiles ----
        .route("/orgs/{orgID}/projects/{projectID}/agent-configs", post(create_agent_config))
        .route("/orgs/{orgID}/projects/{projectID}/agent-configs/tools", post(preview_agent_config_tools))
        .route("/orgs/{orgID}/projects/{projectID}/agent-configs/edit", post(batch_edit_agent_configs))
        .route("/orgs/{orgID}/projects/{projectID}/mcp-servers/tools", post(discover_mcp_server_tools))
        .route("/orgs/{orgID}/projects/{projectID}/agent-configs/{agentConfigID}", get(get_agent_config))
        .route("/orgs/{orgID}/projects/{projectID}/agent-configs/{agentConfigID}/generated-source", get(get_agent_config_generated_source))
        .route("/orgs/{orgID}/projects/{projectID}/agent-profiles", get(list_project_profiles).post(create_agent_profile))
        .route("/orgs/{orgID}/projects/{projectID}/agent-profiles/{agentProfileID}", get(get_agent_profile).patch(patch_agent_profile).delete(delete_agent_profile))
        .route("/orgs/{orgID}/projects/{projectID}/agent-profiles/{agentProfileID}/usage", get(get_profile_usage))
        .route("/orgs/{orgID}/projects/{projectID}/agent-profiles/{agentProfileID}/config", post(advance_profile_config))
        // ---- Agents, Turns, Events, SSE Stream, Inputs, Interactions, Tool Calls, Artifacts ----
        .route("/orgs/{orgID}/projects/{projectID}/agents", get(list_project_agents).post(launch_agent))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}", get(get_agent))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/usage", get(get_agent_usage))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/archive", post(archive_agent))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/config", post(update_agent_config_live))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/cancel", post(cancel_agent))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/inputs", post(create_agent_input))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/inputs/backlog", get(get_input_backlog))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/inputs/{inputID}/cancel", post(cancel_agent_input))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/inputs/{inputID}/move", post(move_agent_input))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/inputs/{inputID}/promote_to_steering", post(promote_input_steering))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/inputs/{inputID}/demote_to_queued", post(demote_input_queued))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/events", get(list_agent_events))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/events/stream", get(stream_agent_events))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/turns", get(list_agent_turns))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/turns/{turnID}/events", get(list_turn_events))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/turns/{turnID}/trace", get(get_turn_trace))
        .route("/orgs/{orgID}/projects/{projectID}/tool-calls", get(list_project_tool_calls))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/tool-calls", get(list_agent_tool_calls))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/tool-calls/{toolCallID}", get(get_tool_call))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/tool-calls/{toolCallID}/result", post(submit_tool_call_result))
        .route("/orgs/{orgID}/projects/{projectID}/interactions", get(list_project_interactions))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/interactions", get(list_agent_interactions))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/interactions/{interactionID}/resolve", post(resolve_interaction))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/artifacts/{artifactID}", get(get_artifact))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/artifacts/{artifactID}/content", get(get_artifact_content))
        // ---- Machines, Machine Pools, Grants & Daemon API ----
        .route("/orgs/{orgID}/machines", get(list_org_machines).post(create_machine))
        .route("/orgs/{orgID}/machines/connect", post(create_machine))
        .route("/orgs/{orgID}/machines/{machineID}", get(get_machine).patch(patch_machine).delete(delete_machine))
        .route("/orgs/{orgID}/machines/{machineID}/daemon-tokens", get(list_daemon_tokens).post(create_daemon_token))
        .route("/orgs/{orgID}/machines/{machineID}/daemon-tokens/{tokenID}/revoke", post(revoke_daemon_token))
        .route("/orgs/{orgID}/projects/{projectID}/machines", get(list_project_machines))
        .route("/orgs/{orgID}/projects/{projectID}/machine-grants", get(list_machine_grants).post(create_machine_grant))
        .route("/orgs/{orgID}/projects/{projectID}/machine-grants/{grantID}", get(get_machine_grant).delete(delete_machine_grant))
        .route("/orgs/{orgID}/machine-pools", get(list_machine_pools).post(create_machine_pool))
        .route("/orgs/{orgID}/machine-pools/check-connection", post(check_pool_connection))
        .route("/orgs/{orgID}/machine-pools/{poolID}", get(get_machine_pool).put(update_machine_pool).delete(delete_machine_pool))
        .route("/orgs/{orgID}/projects/{projectID}/machine-pool-grants", get(list_pool_grants).post(create_pool_grant))
        .route("/orgs/{orgID}/projects/{projectID}/machine-pool-grants/{poolGrantID}", get(get_pool_grant).patch(patch_pool_grant).delete(delete_pool_grant))
        .route("/daemon/bootstrap", post(daemon_bootstrap))
        .route("/daemon/failures", post(daemon_report_failure))
        .route("/daemon/runtimes", post(daemon_register_runtime))
        .route("/daemon/runtimes/{runtimeID}/socket", get(daemon_runtime_socket))
        .route("/daemon/runtimes/{runtimeID}/end", post(daemon_end_runtime))
        .route("/daemon/runtimes/{runtimeID}/sleep", post(daemon_sleep_runtime))
        .route("/daemon/processes/{processID}/git-credentials", post(daemon_git_credentials))
        .route("/daemon/skills/{skillID}/archive", get(daemon_skill_archive))
        .route("/daemon/processes/{processID}/file", get(daemon_download_file).post(daemon_upload_file))
        // ---- Cron Triggers, Event Webhooks, OTel Exporters, Integrations ----
        .route("/orgs/{orgID}/projects/{projectID}/cron-triggers", get(list_cron_triggers).post(create_cron_trigger))
        .route("/orgs/{orgID}/projects/{projectID}/cron-triggers/{cronTriggerID}", get(get_cron_trigger).patch(patch_cron_trigger).delete(delete_cron_trigger))
        .route("/orgs/{orgID}/projects/{projectID}/cron-triggers/{cronTriggerID}/run", post(run_cron_trigger))
        .route("/orgs/{orgID}/projects/{projectID}/event-webhooks", get(list_event_webhooks).post(create_event_webhook))
        .route("/orgs/{orgID}/projects/{projectID}/event-webhooks/{webhookID}", get(get_event_webhook).patch(patch_event_webhook).delete(delete_event_webhook))
        .route("/orgs/{orgID}/projects/{projectID}/otel-exporters", get(list_project_otel_exporters).post(create_otel_exporter))
        .route("/orgs/{orgID}/projects/{projectID}/otel-exporters/{exporterID}", get(get_otel_exporter).patch(patch_otel_exporter).delete(delete_otel_exporter))
        .route("/orgs/{orgID}/projects/{projectID}/integration-definitions", get(list_integration_definitions))
        .route("/orgs/{orgID}/projects/{projectID}/integrations", get(list_project_integrations).post(create_integration))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}", get(get_integration).put(update_integration).delete(delete_integration))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/subscriptions", get(list_integration_subscriptions).post(create_integration_subscription))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/subscriptions/{subscriptionID}", get(get_integration_subscription).delete(delete_integration_subscription))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/setup", post(setup_integration))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/disconnect", post(disconnect_integration))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/oauth/setup", post(setup_integration))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/slack-setup", post(setup_slack_integration))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/github-setup", post(setup_github_integration))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/github-setup/installations", post(setup_github_integration))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/github-repositories", get(list_github_repositories))
        // ---- Multi-Agent Swarms ----
        .route("/orgs/{orgID}/projects/{projectID}/swarms/validate", post(validate_swarm))
        .route("/orgs/{orgID}/projects/{projectID}/swarms/run", post(run_swarm))
        // ---- Open Factory Spec (OFS v0.2.0) ----
        .route("/orgs/{orgID}/projects/{projectID}/open-factory/validate", post(validate_open_factory))
        .route("/orgs/{orgID}/projects/{projectID}/open-factory/run", post(run_open_factory))
        .route("/orgs/{orgID}/projects/{projectID}/open-factory/benchmark", post(benchmark_open_factory))
        .route("/orgs/{orgID}/projects/{projectID}/open-factory/trigger", post(trigger_open_factory))
        // ---- Agent Behavior Eval Suites & Self-Recursive Learning APIs ----
        .route("/orgs/{orgID}/projects/{projectID}/eval-suites", get(list_eval_suites).post(create_eval_suite))
        .route("/orgs/{orgID}/projects/{projectID}/eval-suites/{suiteID}/runs", get(list_eval_runs).post(run_eval_suite))
        .route("/orgs/{orgID}/projects/{projectID}/eval-runs/{runID}", get(get_eval_run))
        .route("/orgs/{orgID}/projects/{projectID}/learning-cycles", get(list_learning_cycles).post(run_learning_cycle))
        .route("/orgs/{orgID}/projects/{projectID}/learning-cycles/{cycleID}", get(get_learning_cycle));

    let cors_layer = if app.deps.config.allow_insecure_dev_defaults {
        CorsLayer::permissive()
    } else if let Ok(origin) = HeaderValue::from_str(&app.deps.config.public_url) {
        CorsLayer::new()
            .allow_origin(AllowOrigin::exact(origin))
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers([
                header::AUTHORIZATION,
                header::CONTENT_TYPE,
                header::ACCEPT,
                HeaderName::from_static("x-csrf-token"),
                HeaderName::from_static("x-cobordum-csrf"),
                HeaderName::from_static("idempotency-key"),
                HeaderName::from_static("traceparent"),
            ])
            .allow_credentials(true)
    } else {
        CorsLayer::new()
    };

    Router::new()
        .nest("/api/v1", v1)
        // ---- Health, Readiness, OpenAPI, Installer (metrics served on dedicated internal :9090 router) ----
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/api/openapi.yaml", get(openapi_yaml))
        .route("/api/web-config", get(web_config))
        .route(
            "/install/cobordum-daemon.sh",
            get(cobordum_daemon_install_script),
        )
        // ---- MCP Server & Well-Known OIDC/OAuth Discovery ----
        .route("/mcp", post(mcp_endpoint))
        .route("/mcp/server-card", get(mcp_server_card))
        .route("/.well-known/openid-configuration", get(oidc_discovery))
        .route(
            "/.well-known/oauth-authorization-server",
            get(oidc_discovery),
        )
        .route("/.well-known/jwks.json", get(jwks_endpoint))
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(mcp_protected_resource),
        )
        .route(
            "/.well-known/oauth-client.json",
            get(mcp_oauth_client_metadata),
        )
        // ---- Public Auth, OIDC/OAuth2 PKCE, Device Flow, Password Reset & MCP OAuth Callback ----
        .route(
            "/oauth/authorize",
            get(oauth_authorize_get).post(oauth_authorize_post),
        )
        .route("/oauth/token", post(oauth_token))
        .route("/api/auth/signup", post(auth_signup))
        .route("/api/auth/email/verify", post(auth_verify_email))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/logout", post(auth_logout))
        .route(
            "/api/auth/password-reset/request",
            post(auth_password_reset_request),
        )
        .route(
            "/api/auth/password-reset/confirm",
            post(auth_password_reset_confirm),
        )
        .route("/api/auth/device/code", post(auth_device_code))
        .route("/api/auth/device/verify", post(auth_device_verify))
        .route("/api/auth/device/token", post(auth_device_token))
        .route("/api/auth/connectors", get(auth_connectors))
        .route("/api/auth/userinfo", get(auth_userinfo).post(auth_userinfo))
        .route("/api/mcp-oauth/callback", get(mcp_oauth_callback))
        // ---- Inbound Integration Webhooks ----
        .route("/api/integrations/slack/events", post(slack_events_webhook))
        .route(
            "/api/integrations/slack/actions",
            post(slack_actions_webhook),
        )
        .route(
            "/api/integrations/discord/{application_id}/interactions",
            post(discord_interactions_webhook),
        )
        .route(
            "/api/integrations/github/events",
            post(github_events_webhook),
        )
        .layer(middleware::from_fn_with_state(
            app.clone(),
            http_observability_middleware,
        ))
        .layer(RequestBodyLimitLayer::new(48 * 1024 * 1024))
        .layer(cors_layer)
        .layer(TraceLayer::new_for_http())
        .with_state(app)
}

/// Dedicated internal observability router (`/metrics`, `/healthz`, `/readyz`), bound to a separate
/// non-public port (default `:9090`) so Prometheus scrapes & kubelet probes are isolated from public
/// Ingress/Gateway traffic and never pollute API SLO request counters.
pub fn build_metrics_router(app: Application) -> Router {
    Router::new()
        .route("/metrics", get(prometheus_metrics))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(app)
}

/// Global HTTP observability middleware: propagates W3C `traceparent` and records Prometheus
/// request count + latency histograms for every matched route.
async fn http_observability_middleware(
    State(app): State<Application>,
    req: Request,
    next: Next,
) -> Response {
    let start = Instant::now();
    let method = req.method().as_str().to_owned();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_owned())
        .unwrap_or_else(|| req.uri().path().to_owned());
    let traceparent = req
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .filter(|s| s.len() >= 55 && s.starts_with("00-"))
        .map(str::to_owned)
        .unwrap_or_else(|| {
            let tid = Uuid::new_v4().simple().to_string();
            let sid = &Uuid::new_v4().simple().to_string()[..16];
            format!("00-{tid}-{sid}-01")
        });

    let span = tracing::info_span!(
        "http.request",
        http.method = %method,
        http.route = %route,
        traceparent = %traceparent,
    );
    let _enter = span.enter();
    let mut resp = next.run(req).await;
    let status = resp.status().as_u16();
    app.deps
        .metrics
        .record_http_request(&method, &route, status, start.elapsed().as_secs_f64());
    if let Ok(hv) = HeaderValue::from_str(&traceparent) {
        resp.headers_mut()
            .insert(HeaderName::from_static("traceparent"), hv);
    }
    resp
}

/// Enforces strict multi-tenant ownership on every fetched resource to prevent cross-tenant IDORs.
fn verify_scope(
    rec: &StoredResource,
    org_id: Option<&str>,
    project_id: Option<&str>,
    parent_id: Option<&str>,
    not_found_msg: &str,
) -> DomainResult<()> {
    if let Some(o) = org_id
        && rec.org_id.as_deref() != Some(o)
    {
        return Err(DomainError::not_found(not_found_msg));
    }
    if let Some(p) = project_id
        && rec.project_id.as_deref() != Some(p)
    {
        return Err(DomainError::not_found(not_found_msg));
    }
    if let Some(par) = parent_id
        && rec.parent_id.as_deref() != Some(par)
    {
        return Err(DomainError::not_found(not_found_msg));
    }
    Ok(())
}

/// Loads a resource, verifies its tenant scope, and merges safe mutable fields from a PATCH/PUT body.
async fn get_scoped_resource(
    app: &Application,
    kind: &str,
    id: &str,
    org_id: Option<&str>,
    project_id: Option<&str>,
    parent_id: Option<&str>,
    not_found_msg: &str,
) -> DomainResult<StoredResource> {
    let rec = app
        .deps
        .resources
        .get(kind, id)
        .await?
        .ok_or_else(|| DomainError::not_found(not_found_msg))?;
    verify_scope(&rec, org_id, project_id, parent_id, not_found_msg)?;
    Ok(rec)
}

/// Verifies that `secret_id` exists in `org_id` AND is strictly org-owned (`SecretOwnerKind::Org`),
/// preventing org-level resources from attaching project-private or user-owned secrets.
async fn verify_org_owned_secret(
    app: &Application,
    org_id: PublicId,
    secret_id: PublicId,
) -> DomainResult<SecretMetadata> {
    let rec = get_scoped_resource(
        app,
        KIND_SECRET,
        &secret_id.encode(),
        Some(&org_id.encode()),
        None,
        None,
        "org secret not found",
    )
    .await?;
    let meta: SecretMetadata =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if meta.owner_kind != SecretOwnerKind::Org {
        return Err(DomainError::not_found("org secret not found"));
    }
    Ok(meta)
}

async fn list_all_agent_events(
    app: &Application,
    agent_id: PublicId,
) -> DomainResult<Vec<AgentEvent>> {
    const PAGE_SIZE: usize = 500;
    let mut all = Vec::new();
    let mut after_seq = 0i64;
    loop {
        let page = app
            .deps
            .events
            .list_events(agent_id, after_seq, PAGE_SIZE)
            .await?;
        if page.is_empty() {
            break;
        }
        let Some(last) = page.last() else {
            break;
        };
        if last.sequence <= after_seq {
            break;
        }
        after_seq = last.sequence;
        let len = page.len();
        all.extend(page);
        if len < PAGE_SIZE {
            break;
        }
    }
    Ok(all)
}

fn build_ssrf_http_client(timeout_secs: u64) -> DomainResult<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .user_agent("cobordum-http/0.1")
        .build()
        .map_err(|e| DomainError::internal(format!("failed building HTTP client: {e}")))
}

fn token_rate_limit_prefix(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    hex::encode(&digest[..8])
}

/// Parses either `application/json` or `application/x-www-form-urlencoded` body into a JSON object.
fn parse_json_or_form_body(headers: &HeaderMap, body: &Bytes) -> DomainResult<serde_json::Value> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if body.is_empty() {
        return Ok(serde_json::json!({}));
    }
    let looks_json = ct.contains("application/json")
        || body
            .iter()
            .find(|b| !b.is_ascii_whitespace())
            .is_some_and(|b| *b == b'{');
    if looks_json {
        serde_json::from_slice(body)
            .map_err(|e| DomainError::validation(format!("invalid JSON body: {e}")))
    } else {
        let mut map = serde_json::Map::new();
        for (k, v) in url::form_urlencoded::parse(body) {
            map.insert(k.into_owned(), serde_json::Value::String(v.into_owned()));
        }
        Ok(serde_json::Value::Object(map))
    }
}

// ==================== SYSTEM / OBSERVABILITY / WELL-KNOWN HANDLERS ====================

async fn healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({"status": "ok"})),
    )
}

async fn readyz(State(app): State<Application>) -> impl IntoResponse {
    match app.deps.health.ping().await {
        Ok(()) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({
                "status": "ready",
                "sandbox_mode": app.deps.config.sandbox_mode,
                "pqc_signer": app.deps.pqc_signer.algorithm_name(),
                "pqc_kem": app.deps.pqc_kem.algorithm_name(),
            })),
        ),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({"status": "not_ready", "error": e.message})),
        ),
    }
}

async fn prometheus_metrics(State(app): State<Application>) -> impl IntoResponse {
    let body = app.deps.metrics.render_prometheus();
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}

async fn openapi_yaml() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/yaml")],
        OPENAPI_YAML,
    )
}

async fn web_config(State(app): State<Application>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "api_url": app.deps.config.public_api_url,
        "public_url": app.deps.config.public_url,
        "docker_pools_enabled": app.deps.config.docker_pools_enabled,
        "sandbox_mode": app.deps.config.sandbox_mode,
    }))
}

async fn cobordum_daemon_install_script(State(app): State<Application>) -> impl IntoResponse {
    let api_url = app.deps.config.public_api_url.replace('\'', "'\\''");
    let release_url = app.deps.config.daemon_release_url.replace('\'', "'\\''");
    let script = format!(
        r#"#!/bin/sh
set -eu

COBORDUM_API_URL="${{COBORDUM_API_URL:-{api_url}}}"
COBORDUM_RELEASE_BASE_URL="${{COBORDUM_RELEASE_BASE_URL:-{release_url}}}"
INSTALL_DIR="${{COBORDUM_INSTALL_DIR:-/usr/local/bin}}"
BIN_NAME="cobordum-daemon"

UNAME_S="$(uname -s)"
case "$UNAME_S" in
  Linux*)  OS="linux" ;;
  Darwin*) OS="darwin" ;;
  *)
    echo "Unsupported operating system: $UNAME_S" >&2
    exit 1
    ;;
esac

UNAME_M="$(uname -m)"
case "$UNAME_M" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $UNAME_M" >&2
    exit 1
    ;;
esac

ARTIFACT="${{BIN_NAME}}-${{OS}}-${{ARCH}}"
DOWNLOAD_URL="${{COBORDUM_RELEASE_BASE_URL%/}}/${{ARTIFACT}}"
CHECKSUM_URL="${{DOWNLOAD_URL}}.sha256"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

fetch() {{
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" "$1"
  else
    echo "Neither curl nor wget is installed" >&2
    exit 1
  fi
}}

echo "Downloading ${{ARTIFACT}} from ${{DOWNLOAD_URL}}..."
fetch "$DOWNLOAD_URL" "${{TMPDIR_WORK}}/${{ARTIFACT}}"
fetch "$CHECKSUM_URL" "${{TMPDIR_WORK}}/${{ARTIFACT}}.sha256"

EXPECTED_SHA="$(awk '{{print $1}}' "${{TMPDIR_WORK}}/${{ARTIFACT}}.sha256" | head -n 1)"
if [ -z "$EXPECTED_SHA" ]; then
  echo "Empty checksum file from ${{CHECKSUM_URL}}" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${{TMPDIR_WORK}}/${{ARTIFACT}}" | awk '{{print $1}}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${{TMPDIR_WORK}}/${{ARTIFACT}}" | awk '{{print $1}}')"
else
  echo "Neither sha256sum nor shasum is installed for checksum verification" >&2
  exit 1
fi

if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "Checksum verification failed for ${{ARTIFACT}} (expected ${{EXPECTED_SHA}}, got ${{ACTUAL_SHA}})" >&2
  exit 1
fi

chmod 0755 "${{TMPDIR_WORK}}/${{ARTIFACT}}"
TARGET_PATH="${{INSTALL_DIR%/}}/${{BIN_NAME}}"
if [ -w "$INSTALL_DIR" ]; then
  mv "${{TMPDIR_WORK}}/${{ARTIFACT}}" "$TARGET_PATH"
elif command -v sudo >/dev/null 2>&1; then
  sudo mv "${{TMPDIR_WORK}}/${{ARTIFACT}}" "$TARGET_PATH"
else
  echo "Cannot write to ${{INSTALL_DIR}} and sudo is unavailable" >&2
  exit 1
fi

echo "Installed ${{BIN_NAME}} to ${{TARGET_PATH}} (SHA-256 verified)"
exec "$TARGET_PATH" install --api-url "$COBORDUM_API_URL" "$@"
"#
    );
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        script,
    )
}

async fn mcp_endpoint(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Json(req): Json<serde_json::Value>,
) -> Json<serde_json::Value> {
    Json(app.platform.handle_mcp_jsonrpc(&ctx, &req).await)
}

async fn mcp_server_card(State(app): State<Application>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/mcp-server-card+json")],
        Json(serde_json::json!({
            "name": "cobordum",
            "version": "0.1.0",
            "endpoint": format!("{}/mcp", app.deps.config.public_url),
            "tools_count": cobordum_app::platform_service::COBORDUM_MCP_SERVER_TOOLS.len(),
        })),
    )
}

async fn oidc_discovery(State(app): State<Application>) -> Json<serde_json::Value> {
    let iss = &app.deps.config.public_url;
    Json(serde_json::json!({
        "issuer": iss,
        "userinfo_endpoint": format!("{iss}/api/auth/userinfo"),
        "jwks_uri": format!("{iss}/.well-known/jwks.json"),
        "authorization_endpoint": format!("{iss}/oauth/authorize"),
        "device_authorization_endpoint": format!("{iss}/api/auth/device/code"),
        "token_endpoint": format!("{iss}/oauth/token"),
        "response_types_supported": ["code"],
        "grant_types_supported": [
            "authorization_code",
            "urn:ietf:params:oauth:grant-type:device_code"
        ],
        "scopes_supported": ["openid", "email", "mcp"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "client_id_metadata_document_supported": true,
        "authorization_response_iss_parameter_supported": true,
    }))
}

fn extract_ed25519_jwk_x(public_key_bundle_b64: &str) -> Option<String> {
    let raw = B64.decode(public_key_bundle_b64.trim()).ok()?;
    let parsed: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let ed_b64 = parsed.get("ed25519_pk_b64")?.as_str()?;
    let ed_bytes = B64.decode(ed_b64.trim()).ok()?;
    if ed_bytes.len() != 32 {
        return None;
    }
    Some(B64URL.encode(ed_bytes))
}

async fn jwks_endpoint(State(app): State<Application>) -> Json<serde_json::Value> {
    let bundle_b64 = app.deps.pqc_signer.public_key_bundle_b64();
    let kid = app.deps.pqc_signer.key_id();
    let mut keys = Vec::new();
    if let Some(x) = extract_ed25519_jwk_x(&bundle_b64) {
        keys.push(serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": kid,
            "x": x,
        }));
    }
    Json(serde_json::json!({
        "keys": keys,
        "pqc_hybrid_signer": {
            "kid": kid,
            "alg": app.deps.pqc_signer.algorithm_name(),
            "public_key_bundle_b64": bundle_b64,
        }
    }))
}

async fn mcp_protected_resource(State(app): State<Application>) -> Json<serde_json::Value> {
    let iss = &app.deps.config.public_url;
    Json(serde_json::json!({
        "resource": format!("{iss}/mcp"),
        "authorization_servers": [iss],
        "bearer_methods_supported": ["header"],
        "resource_name": "Cobordum",
    }))
}

async fn mcp_oauth_client_metadata(State(app): State<Application>) -> Json<serde_json::Value> {
    let iss = &app.deps.config.public_url;
    Json(serde_json::json!({
        "client_id": format!("{iss}/.well-known/oauth-client.json"),
        "redirect_uris": [format!("{iss}/api/mcp-oauth/callback")],
        "token_endpoint_auth_method": "none",
    }))
}

async fn get_pqc_public_keys(State(app): State<Application>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "signature": {
            "key_id": app.deps.pqc_signer.key_id(),
            "algorithm": app.deps.pqc_signer.algorithm_name(),
            "public_key_bundle_b64": app.deps.pqc_signer.public_key_bundle_b64(),
        },
        "kem": {
            "algorithm": app.deps.pqc_kem.algorithm_name(),
            "public_encapsulation_key_b64": app.deps.pqc_kem.public_encapsulation_key_b64(),
        }
    }))
}

// ==================== AUTH, OAUTH2 PKCE, DEVICE FLOW & PASSWORD RESET ROUTES ====================

#[derive(Deserialize)]
struct SignupReq {
    email: String,
}

async fn auth_signup(
    State(app): State<Application>,
    Json(req): Json<SignupReq>,
) -> ApiResult<impl IntoResponse> {
    let key = format!("auth:signup:{}", req.email.trim().to_ascii_lowercase());
    let rl = app.deps.rate_limiter.check(&key, 5, 60, 5).await?;
    if !rl.allowed {
        return Err(ApiError(DomainError::rate_limited(
            "too many signup attempts; try again later",
            rl.retry_after_seconds,
        )));
    }
    let _ = app.auth_org.signup_request(&req.email).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({"status": "ok"})),
    ))
}

#[derive(Deserialize)]
struct VerifyEmailReq {
    token: String,
    password: String,
    #[serde(default)]
    display_name: String,
}

async fn auth_verify_email(
    State(app): State<Application>,
    Json(req): Json<VerifyEmailReq>,
) -> ApiResult<impl IntoResponse> {
    let rl_key = format!("auth:verify_email:{}", token_rate_limit_prefix(&req.token));
    let rl = app.deps.rate_limiter.check(&rl_key, 10, 60, 10).await?;
    if !rl.allowed {
        return Err(ApiError(DomainError::rate_limited(
            "too many email verification attempts",
            rl.retry_after_seconds,
        )));
    }
    let tokens = app
        .auth_org
        .verify_signup_and_create_user(&req.token, &req.password, &req.display_name)
        .await?;
    Ok(session_cookie_response(&app, tokens))
}

#[derive(Deserialize)]
struct LoginReq {
    email: String,
    password: String,
}

async fn auth_login(
    State(app): State<Application>,
    Json(req): Json<LoginReq>,
) -> ApiResult<impl IntoResponse> {
    let key = format!("auth:login:{}", req.email.trim().to_ascii_lowercase());
    let rl = app.deps.rate_limiter.check(&key, 10, 60, 10).await?;
    if !rl.allowed {
        return Err(ApiError(DomainError::rate_limited(
            "too many login attempts; try again later",
            rl.retry_after_seconds,
        )));
    }
    let tokens = app.auth_org.login(&req.email, &req.password).await?;
    Ok(session_cookie_response(&app, tokens))
}

#[derive(Deserialize)]
struct PasswordResetRequestReq {
    email: String,
}

async fn auth_password_reset_request(
    State(app): State<Application>,
    Json(req): Json<PasswordResetRequestReq>,
) -> ApiResult<impl IntoResponse> {
    let key = format!(
        "auth:pw_reset_req:{}",
        req.email.trim().to_ascii_lowercase()
    );
    let rl = app.deps.rate_limiter.check(&key, 5, 60, 5).await?;
    if !rl.allowed {
        return Err(ApiError(DomainError::rate_limited(
            "too many password reset requests; try again later",
            rl.retry_after_seconds,
        )));
    }
    let _ = app.auth_org.request_password_reset(&req.email).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({"status": "ok"})),
    ))
}

#[derive(Deserialize)]
struct PasswordResetConfirmReq {
    token: String,
    new_password: String,
}

async fn auth_password_reset_confirm(
    State(app): State<Application>,
    Json(req): Json<PasswordResetConfirmReq>,
) -> ApiResult<impl IntoResponse> {
    let key = format!(
        "auth:pw_reset_confirm:{}",
        token_rate_limit_prefix(&req.token)
    );
    let rl = app.deps.rate_limiter.check(&key, 10, 60, 10).await?;
    if !rl.allowed {
        return Err(ApiError(DomainError::rate_limited(
            "too many password reset confirmation attempts",
            rl.retry_after_seconds,
        )));
    }
    app.auth_org
        .confirm_password_reset(&req.token, &req.new_password)
        .await?;
    Ok((StatusCode::OK, Json(serde_json::json!({"status": "ok"}))))
}

#[derive(Deserialize)]
struct OAuthAuthorizeParams {
    #[serde(default = "default_code_response_type")]
    response_type: String,
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    #[serde(default = "default_s256")]
    code_challenge_method: String,
    #[serde(default = "default_oauth_scope")]
    scope: String,
    #[serde(default)]
    state: Option<String>,
}
fn default_code_response_type() -> String {
    "code".to_owned()
}
fn default_s256() -> String {
    "S256".to_owned()
}
fn default_oauth_scope() -> String {
    "openid email".to_owned()
}

fn url_origin_tuple(u: &url::Url) -> Option<(String, String, u16)> {
    let host = u.host_str()?.to_ascii_lowercase();
    let port = u.port_or_known_default()?;
    Some((u.scheme().to_ascii_lowercase(), host, port))
}

fn validate_oauth_redirect_uri(app: &Application, raw: &str) -> DomainResult<url::Url> {
    let parsed =
        url::Url::parse(raw).map_err(|_| DomainError::validation("invalid redirect_uri"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DomainError::validation(
            "redirect_uri must not contain userinfo credentials",
        ));
    }
    if parsed.fragment().is_some() {
        return Err(DomainError::validation(
            "redirect_uri must not contain a URI fragment",
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(DomainError::validation(
            "redirect_uri must have a valid host",
        ));
    };
    let host_lc = host.to_ascii_lowercase();

    // 1. Allow loopback RFC 8252 native/CLI callbacks (`http://127.0.0.1`, `http://localhost`, `http://[::1]`)
    if matches!(parsed.scheme(), "http" | "https")
        && matches!(
            host_lc.as_str(),
            "127.0.0.1" | "localhost" | "[::1]" | "::1"
        )
    {
        return Ok(parsed);
    }

    let Some(req_origin) = url_origin_tuple(&parsed) else {
        return Err(DomainError::validation("invalid redirect_uri origin"));
    };

    // 2. Allow same-origin matching `app.deps.config.public_url`
    if let Ok(pub_url) = url::Url::parse(&app.deps.config.public_url)
        && url_origin_tuple(&pub_url).as_ref() == Some(&req_origin)
        && (parsed.scheme() == "https" || app.deps.config.allow_insecure_dev_defaults)
    {
        return Ok(parsed);
    }

    // 3. Allow explicitly configured `https://` allowlist origins via COBORDUM_OAUTH_ALLOWED_REDIRECT_ORIGINS
    if parsed.scheme() == "https"
        && let Ok(raw_allow) = std::env::var("COBORDUM_OAUTH_ALLOWED_REDIRECT_ORIGINS")
    {
        for entry in raw_allow
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Ok(allowed_url) = url::Url::parse(entry)
                && allowed_url.scheme() == "https"
                && url_origin_tuple(&allowed_url).as_ref() == Some(&req_origin)
            {
                return Ok(parsed);
            }
        }
    }

    Err(DomainError::validation(
        "redirect_uri origin is not allowed (must be loopback, same-origin, or configured in COBORDUM_OAUTH_ALLOWED_REDIRECT_ORIGINS)",
    ))
}

/// `GET /oauth/authorize` validates OAuth2 PKCE parameters and returns a consent challenge.
/// It NEVER mints an authorization code on GET (preventing login/consent CSRF); clients MUST
/// submit explicit user approval via `POST /oauth/authorize` with `approve=true`.
async fn oauth_authorize_get(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Query(params): Query<OAuthAuthorizeParams>,
) -> ApiResult<Json<serde_json::Value>> {
    ctx.require_user()?;
    if params.response_type != "code" {
        return Err(ApiError(DomainError::validation(
            "only response_type=code is supported",
        )));
    }
    if params.client_id.trim().is_empty() {
        return Err(ApiError(DomainError::validation("client_id is required")));
    }
    if !params.code_challenge_method.eq_ignore_ascii_case("S256") {
        return Err(ApiError(DomainError::validation(
            "only PKCE code_challenge_method=S256 is supported",
        )));
    }
    if params.code_challenge.trim().is_empty() {
        return Err(ApiError(DomainError::validation(
            "code_challenge is required",
        )));
    }
    let redirect = validate_oauth_redirect_uri(&app, &params.redirect_uri)?;
    Ok(Json(serde_json::json!({
        "consent_required": true,
        "client_id": params.client_id,
        "redirect_uri": redirect.as_str(),
        "scope": params.scope,
        "state": params.state,
        "code_challenge_method": "S256",
    })))
}

async fn oauth_authorize_post(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    ctx.require_user()?;
    let body = parse_json_or_form_body(&headers, &raw_body)?;
    let approved = match body.get("approve") {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::String(s)) => {
            s.eq_ignore_ascii_case("true") || s == "1" || s.eq_ignore_ascii_case("yes")
        }
        _ => false,
    };
    if !approved {
        return Err(ApiError(DomainError::forbidden(
            "explicit user consent (approve=true) is required to issue an authorization code",
        )));
    }
    let params: OAuthAuthorizeParams = serde_json::from_value(body)
        .map_err(|e| DomainError::validation(format!("invalid authorize parameters: {e}")))?;
    if params.response_type != "code" {
        return Err(ApiError(DomainError::validation(
            "only response_type=code is supported",
        )));
    }
    if params.client_id.trim().is_empty() {
        return Err(ApiError(DomainError::validation("client_id is required")));
    }
    let mut redirect = validate_oauth_redirect_uri(&app, &params.redirect_uri)?;
    let code = app
        .auth_org
        .create_oauth_code(
            &ctx,
            &params.client_id,
            &params.redirect_uri,
            &params.code_challenge,
            &params.code_challenge_method,
            &params.scope,
        )
        .await?;
    let iss = app.deps.config.public_url.clone();
    {
        let mut qp = redirect.query_pairs_mut();
        qp.append_pair("code", &code);
        qp.append_pair("iss", &iss);
        if let Some(ref st) = params.state {
            qp.append_pair("state", st);
        }
    }
    Ok(Json(serde_json::json!({
        "code": code,
        "redirect_uri": redirect.as_str(),
        "state": params.state,
        "iss": iss,
    })))
}

async fn oauth_token(
    State(app): State<Application>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let body = parse_json_or_form_body(&headers, &raw_body)?;
    let grant_type = body
        .get("grant_type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if grant_type == "authorization_code" || (grant_type.is_empty() && body.get("code").is_some()) {
        let code = body
            .get("code")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::validation("code is required"))?;
        let client_id = body
            .get("client_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::validation("client_id is required"))?;
        let redirect_uri = body
            .get("redirect_uri")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::validation("redirect_uri is required"))?;
        let code_verifier = body
            .get("code_verifier")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::validation("code_verifier is required"))?;
        let resp = app
            .auth_org
            .exchange_oauth_code(code, client_id, redirect_uri, code_verifier)
            .await?;
        return Ok(Json(resp));
    }
    if grant_type == "urn:ietf:params:oauth:grant-type:device_code"
        || grant_type == "device_code"
        || (grant_type.is_empty() && body.get("device_code").is_some())
    {
        let device_code = body
            .get("device_code")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::validation("device_code is required"))?;
        let resp = app.auth_org.exchange_device_token(device_code).await?;
        return Ok(Json(resp));
    }
    Err(ApiError(DomainError::validation(
        "unsupported grant_type (expected authorization_code or urn:ietf:params:oauth:grant-type:device_code)",
    )))
}

async fn auth_device_code(
    State(app): State<Application>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let body = parse_json_or_form_body(&headers, &raw_body)?;
    let client_id = body
        .get("client_id")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("cobordum-cli");
    let scope = body
        .get("scope")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("openid email mcp");
    let rl_key = format!("auth:device_code:{client_id}");
    let rl = app.deps.rate_limiter.check(&rl_key, 30, 60, 30).await?;
    if !rl.allowed {
        return Err(ApiError(DomainError::rate_limited(
            "too many device code requests",
            rl.retry_after_seconds,
        )));
    }
    let flow = app.auth_org.create_device_flow(client_id, scope).await?;
    Ok(Json(flow))
}

#[derive(Deserialize)]
struct DeviceVerifyReq {
    user_code: String,
    #[serde(default = "default_true")]
    approve: bool,
}

async fn auth_device_verify(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Json(req): Json<DeviceVerifyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    app.auth_org
        .authorize_device_flow(&ctx, &req.user_code, req.approve)
        .await?;
    Ok(Json(serde_json::json!({
        "status": if req.approve { "authorized" } else { "denied" },
        "user_code": req.user_code.trim().to_ascii_uppercase(),
    })))
}

async fn auth_device_token(
    State(app): State<Application>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let body = parse_json_or_form_body(&headers, &raw_body)?;
    if body.get("grant_type").and_then(serde_json::Value::as_str) == Some("authorization_code") {
        return oauth_token(State(app), headers, raw_body).await;
    }
    let device_code = body
        .get("device_code")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| DomainError::validation("device_code is required"))?;
    let resp = app.auth_org.exchange_device_token(device_code).await?;
    Ok(Json(resp))
}

#[derive(Deserialize)]
struct McpOauthCallbackQuery {
    state: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

async fn mcp_oauth_callback(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Query(q): Query<McpOauthCallbackQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    ctx.require_user()?;
    let state_hash = hash_token_sha256(q.state.trim());
    let mut rec = app
        .deps
        .resources
        .find_by_name(KIND_MCP_OAUTH_FLOW, None, None, &state_hash)
        .await?
        .ok_or_else(|| DomainError::unauthorized("invalid or unknown MCP OAuth state"))?;

    if rec.parent_id.as_deref() != Some(&ctx.principal_id.encode()) {
        return Err(ApiError(DomainError::forbidden(
            "MCP OAuth flow belongs to another user",
        )));
    }

    if rec.state.as_deref() != Some("pending") {
        return Err(ApiError(DomainError::conflict(
            "MCP OAuth flow has already been finalized",
        )));
    }

    let now = app.deps.clock.now();
    if let Some(exp_s) = rec
        .payload
        .get("expires_at")
        .and_then(serde_json::Value::as_str)
        && let Ok(exp) = chrono::DateTime::parse_from_rfc3339(exp_s)
        && exp.with_timezone(&chrono::Utc) < now
    {
        rec.state = Some("expired".to_owned());
        rec.updated_at = now;
        let _ = app.deps.resources.upsert(rec).await;
        return Err(ApiError(DomainError::new(
            ErrorCode::Gone,
            "MCP OAuth flow has expired",
        )));
    }

    if let Some(err) = q.error.as_deref() {
        rec.state = Some("failed".to_owned());
        rec.updated_at = now;
        if let Some(obj) = rec.payload.as_object_mut() {
            obj.insert("error".to_owned(), serde_json::json!(err));
            if let Some(ref desc) = q.error_description {
                obj.insert("error_description".to_owned(), serde_json::json!(desc));
            }
        }
        let _ = app.deps.resources.upsert(rec).await;
        return Err(ApiError(DomainError::validation(format!(
            "MCP OAuth authorization failed: {err}"
        ))));
    }

    let code = q
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DomainError::validation("authorization code query parameter is required"))?;

    let stored_verifier = rec
        .payload
        .get("code_verifier")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let stored_challenge = rec
        .payload
        .get("code_challenge")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();

    if stored_verifier.is_empty() || stored_challenge.is_empty() {
        return Err(ApiError(DomainError::unauthorized(
            "corrupt PKCE state in MCP OAuth flow",
        )));
    }
    let computed_challenge = B64URL.encode(Sha256::digest(stored_verifier.as_bytes()));
    if computed_challenge.len() != stored_challenge.len()
        || !bool::from(
            computed_challenge
                .as_bytes()
                .ct_eq(stored_challenge.as_bytes()),
        )
    {
        return Err(ApiError(DomainError::unauthorized(
            "MCP OAuth PKCE code_verifier check failed",
        )));
    }

    let org_id_str = rec
        .org_id
        .as_deref()
        .ok_or_else(|| DomainError::internal("corrupt MCP OAuth flow org_id"))?;
    let oid = PublicId::parse(IdKind::Organization, org_id_str)?;

    let mcp_server_url = rec
        .payload
        .get("mcp_server_url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let secret_name = rec
        .payload
        .get("secret_name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("mcp-oauth-token")
        .to_owned();
    let redirect_uri = rec
        .payload
        .get("redirect_uri")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let client_id = rec
        .payload
        .get("client_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let token_endpoint = rec
        .payload
        .get("token_endpoint")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            DomainError::validation("MCP OAuth flow requires a configured token_endpoint")
        })?;
    let scopes: Vec<String> = rec
        .payload
        .get("scopes")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    // Perform real server-to-server authorization_code + PKCE code_verifier token exchange
    app.deps
        .config
        .ssrf_policy
        .validate_endpoint_url(&token_endpoint, "mcp_oauth_token_endpoint")?;
    let client = build_ssrf_http_client(15)?;
    let form_params = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri.as_str()),
        ("client_id", client_id.as_str()),
        ("code_verifier", stored_verifier.as_str()),
    ];
    let resp = client
        .post(&token_endpoint)
        .form(&form_params)
        .send()
        .await
        .map_err(|e| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("MCP OAuth token exchange failed: {e}"),
            )
        })?;
    if !resp.status().is_success() {
        return Err(ApiError(DomainError::new(
            ErrorCode::UpstreamUnavailable,
            format!("MCP OAuth token endpoint returned HTTP {}", resp.status()),
        )));
    }
    let tok_json: serde_json::Value = resp.json().await.map_err(|e| {
        DomainError::new(
            ErrorCode::UpstreamUnavailable,
            format!("invalid MCP OAuth token response: {e}"),
        )
    })?;
    let final_access_token = tok_json
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "MCP OAuth token endpoint did not return an access_token",
            )
        })?;
    let refresh_token = tok_json
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);
    let token_type = tok_json
        .get("token_type")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);

    let mut payload = BTreeMap::new();
    payload.insert("access_token".to_owned(), final_access_token);
    if !mcp_server_url.is_empty() {
        payload.insert("mcp_url".to_owned(), mcp_server_url.clone());
    }
    if !scopes.is_empty() {
        payload.insert("scopes".to_owned(), scopes.join(" "));
    }
    if let Some(tt) = token_type {
        payload.insert("token_type".to_owned(), tt);
    }
    if let Some(rt) = refresh_token
        && !client_id.is_empty()
        && !mcp_server_url.is_empty()
    {
        payload.insert("refresh_token".to_owned(), rt);
        payload.insert("token_endpoint".to_owned(), token_endpoint);
        payload.insert("client_id".to_owned(), client_id);
        payload.insert("resource".to_owned(), mcp_server_url.clone());
    }

    let secret = app
        .secret_skill_memory
        .create_secret(
            &ctx,
            oid,
            &secret_name,
            SecretKind::OauthTokenSet,
            SecretOwnerKind::User,
            None,
            payload,
            serde_json::json!({
                "mcp_server_url": mcp_server_url,
                "flow_id": rec.id,
            }),
        )
        .await?;

    rec.state = Some("completed".to_owned());
    rec.updated_at = now;
    if let Some(obj) = rec.payload.as_object_mut() {
        obj.insert(
            "secret_id".to_owned(),
            serde_json::json!(secret.id.encode()),
        );
        obj.insert(
            "completed_at".to_owned(),
            serde_json::json!(now.to_rfc3339()),
        );
        obj.remove("code_verifier");
    }
    let flow_id = rec.id.clone();
    app.deps.resources.upsert(rec).await?;

    Ok(Json(serde_json::json!({
        "status": "completed",
        "flow_id": flow_id,
        "secret": secret,
    })))
}

fn session_cookie_response(
    app: &Application,
    tokens: cobordum_app::auth_org_service::AuthSessionTokens,
) -> impl IntoResponse + use<> {
    let is_secure = !app.deps.config.allow_insecure_dev_defaults
        || app.deps.config.public_url.starts_with("https://");
    let secure_attr = if is_secure { "; Secure" } else { "" };
    let session_cookie_name = if is_secure {
        "__Host-cobordum_session"
    } else {
        "cobordum_session"
    };
    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(&format!(
        "{session_cookie_name}={}; HttpOnly; SameSite=Lax; Path=/{secure_attr}",
        tokens.session_token
    )) {
        headers.append(header::SET_COOKIE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&format!(
        "cobordum_csrf={}; SameSite=Lax; Path=/{secure_attr}",
        tokens.csrf_token
    )) {
        headers.append(header::SET_COOKIE, v);
    }
    (
        StatusCode::OK,
        headers,
        Json(serde_json::json!({
            "user": tokens.user,
            "csrf_token": tokens.csrf_token,
        })),
    )
}

async fn auth_logout(State(app): State<Application>, headers: HeaderMap) -> impl IntoResponse {
    if let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie_hdr.split(';') {
            let trimmed = part.trim();
            if let Some(tok) = trimmed
                .strip_prefix("__Host-cobordum_session=")
                .or_else(|| trimmed.strip_prefix("cobordum_session="))
            {
                let _ = app.auth_org.logout_session(tok.trim()).await;
            }
        }
    }
    let mut out_headers = HeaderMap::new();
    out_headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("cobordum_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"),
    );
    out_headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "__Host-cobordum_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
        ),
    );
    out_headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("cobordum_csrf=; SameSite=Lax; Path=/; Max-Age=0"),
    );
    (
        StatusCode::OK,
        out_headers,
        Json(serde_json::json!({"status": "ok"})),
    )
}

async fn auth_connectors(State(app): State<Application>) -> ApiResult<Json<serde_json::Value>> {
    let iss = &app.deps.config.public_url;
    let mut connectors = vec![
        serde_json::json!({
            "id": "email_password",
            "kind": "email_password",
            "display_name": "Email & Password",
            "enabled": true,
            "signup_enabled": app.deps.config.signup_enabled,
            "password_reset_enabled": app.deps.config.password_reset_enabled,
        }),
        serde_json::json!({
            "id": "oauth_pkce",
            "kind": "oauth2_pkce",
            "display_name": "OAuth 2.0 PKCE (S256)",
            "enabled": true,
            "authorization_endpoint": format!("{iss}/oauth/authorize"),
            "token_endpoint": format!("{iss}/oauth/token"),
            "code_challenge_methods": ["S256"],
        }),
        serde_json::json!({
            "id": "device_flow",
            "kind": "oauth2_device_flow",
            "display_name": "OAuth 2.0 Device Authorization Flow",
            "enabled": true,
            "device_authorization_endpoint": format!("{iss}/api/auth/device/code"),
            "verification_endpoint": format!("{iss}/api/auth/device/verify"),
            "token_endpoint": format!("{iss}/api/auth/device/token"),
        }),
    ];

    if let Ok(issuer) = std::env::var("COBORDUM_OIDC_ISSUER")
        && !issuer.trim().is_empty()
    {
        connectors.push(serde_json::json!({
            "id": "oidc_env",
            "kind": "oidc",
            "display_name": std::env::var("COBORDUM_OIDC_NAME").unwrap_or_else(|_| "OIDC SSO".to_owned()),
            "issuer": issuer.trim(),
            "enabled": true,
        }));
    }

    if let Ok(rows) = app
        .deps
        .resources
        .list(KIND_AUTH_OIDC_PROVIDER, None, None, None, false)
        .await
    {
        for rec in rows {
            if rec.state.as_deref() != Some("disabled") {
                connectors.push(serde_json::json!({
                    "id": rec.id,
                    "kind": "oidc",
                    "display_name": rec.name.unwrap_or_else(|| "OIDC Provider".to_owned()),
                    "issuer": rec.payload.get("issuer"),
                    "enabled": true,
                }));
            }
        }
    }

    Ok(Json(serde_json::json!({"connectors": connectors})))
}

async fn auth_userinfo(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
) -> ApiResult<Json<serde_json::Value>> {
    let u = app.auth_org.get_me(&ctx).await?;
    Ok(Json(serde_json::json!({
        "sub": u.id.encode(),
        "email": u.email,
        "email_verified": u.email_verified,
    })))
}

// ==================== IDENTITY / ORGS / PROJECTS / RBAC ====================

async fn get_me(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
) -> ApiResult<Json<serde_json::Value>> {
    let user = app.auth_org.get_me(&ctx).await?;
    Ok(Json(serde_json::json!({"user": user})))
}

async fn delete_me(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
) -> ApiResult<StatusCode> {
    app.auth_org.deactivate_me(&ctx).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CreatePatReq {
    name: String,
}

async fn list_pats(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
) -> ApiResult<Json<serde_json::Value>> {
    let tokens = app.auth_org.list_pats(&ctx).await?;
    Ok(Json(serde_json::json!({"tokens": tokens})))
}

async fn create_pat(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Json(req): Json<CreatePatReq>,
) -> ApiResult<impl IntoResponse> {
    let (pat, raw) = app.auth_org.create_pat(&ctx, &req.name).await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"personal_access_token": pat, "token": raw})),
    ))
}

async fn revoke_pat(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(token_id): Path<String>,
) -> ApiResult<StatusCode> {
    let id = PublicId::parse(IdKind::PersonalAccessToken, &token_id)?;
    app.auth_org.revoke_pat(&ctx, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_my_invitations(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
) -> ApiResult<Json<serde_json::Value>> {
    let u = app.auth_org.get_me(&ctx).await?;
    let all = app
        .deps
        .resources
        .list(KIND_INVITATION, None, None, None, false)
        .await?;
    let mine: Vec<serde_json::Value> = all
        .into_iter()
        .filter(|r| r.name.as_deref() == Some(u.email.as_str()))
        .map(|r| r.payload)
        .collect();
    Ok(Json(serde_json::json!({"invitations": mine})))
}

async fn accept_invitation(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(inv_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let id = PublicId::parse(IdKind::OrgInvitation, &inv_id)?;
    let status = app.auth_org.respond_invitation(&ctx, id, true).await?;
    Ok(Json(serde_json::json!({"status": status})))
}

async fn decline_invitation(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(inv_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let id = PublicId::parse(IdKind::OrgInvitation, &inv_id)?;
    let status = app.auth_org.respond_invitation(&ctx, id, false).await?;
    Ok(Json(serde_json::json!({"status": status})))
}

async fn get_tool_catalog() -> Json<serde_json::Value> {
    Json(serde_json::json!({"tools": builtin_tool_catalog()}))
}

#[derive(Deserialize)]
struct McpSearchQuery {
    q: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn list_mcp_registry_servers(
    State(app): State<Application>,
    Query(q): Query<McpSearchQuery>,
) -> Json<serde_json::Value> {
    let items =
        app.deps
            .mcp_registry
            .search(q.q.as_deref(), q.limit.unwrap_or(50), q.offset.unwrap_or(0));
    Json(serde_json::json!({"servers": items}))
}

#[derive(Deserialize)]
struct NameReq {
    name: String,
}

async fn list_orgs(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
) -> ApiResult<Json<serde_json::Value>> {
    let orgs = app.auth_org.list_orgs(&ctx).await?;
    Ok(Json(serde_json::json!({"organizations": orgs})))
}

async fn create_org(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Json(req): Json<NameReq>,
) -> ApiResult<impl IntoResponse> {
    let (org, project) = app.auth_org.create_org(&ctx, &req.name).await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"organization": org, "default_project": project})),
    ))
}

async fn delete_org(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    app.auth_org.delete_org(&ctx, oid).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_org_overview(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let projects = app.auth_org.list_visible_projects(&ctx, oid).await?;
    let agents = app
        .deps
        .resources
        .list(KIND_AGENT, Some(&oid.encode()), None, None, false)
        .await?;
    let visible_agents_count = agents
        .iter()
        .filter(|r| {
            r.project_id
                .as_deref()
                .and_then(|s| PublicId::parse(IdKind::Project, s).ok())
                .is_some_and(|pid| ctx.can_project(oid, pid, Action::AgentRead))
        })
        .count();
    Ok(Json(serde_json::json!({
        "org_id": oid.encode(),
        "projects_count": projects.len(),
        "agents_count": visible_agents_count,
        "projects": projects.into_iter().map(|(p, a)| serde_json::json!({"project": p, "access": a})).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize, Default)]
struct CreateAssistantAgentReq {
    project_id: Option<String>,
    config: Option<String>,
    name: Option<String>,
    message: Option<String>,
    sandbox_mode: Option<SandboxIsolationMode>,
    #[serde(default)]
    sync: bool,
}

const DEFAULT_ASSISTANT_CONFIG_YAML: &str = "version: v1\ninstruction: |\n  You are a helpful Cobordum workspace assistant.\nmodel:\n  provider_config: default\n  name: default\n";

async fn create_assistant_agent(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    body: Option<Json<CreateAssistantAgentReq>>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let pid = if let Some(ref p_str) = req.project_id {
        PublicId::parse(IdKind::Project, p_str)?
    } else {
        let visible = app.auth_org.list_visible_projects(&ctx, oid).await?;
        visible
            .into_iter()
            .next()
            .map(|(p, _)| p.id)
            .ok_or_else(|| DomainError::not_found("no accessible project found in organization"))?
    };
    ctx.require_project(oid, pid, Action::AgentOperate)?;

    let cid = if let Some(ref cfg_str) = req.config {
        let parsed = PublicId::parse(IdKind::AgentConfig, cfg_str)?;
        let cfg = app.agent_runtime.get_agent_config(parsed).await?;
        if cfg.org_id != oid || cfg.project_id != pid {
            return Err(ApiError(DomainError::not_found("agent config not found")));
        }
        parsed
    } else {
        let cfg = app
            .agent_runtime
            .create_agent_config_internal(
                oid,
                pid,
                DEFAULT_ASSISTANT_CONFIG_YAML,
                ConfigSourceFormat::Yaml,
            )
            .await?;
        cfg.id
    };

    let (agent, summary) = app
        .agent_runtime
        .launch_agent(
            &ctx,
            oid,
            pid,
            cid,
            None,
            Some(req.name.unwrap_or_else(|| "Assistant".to_owned())),
            req.message,
            req.sandbox_mode,
            req.sync,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"agent": agent, "turn_summary": summary})),
    ))
}

async fn list_org_agents(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rows = app
        .deps
        .resources
        .list(KIND_AGENT, Some(&oid.encode()), None, None, false)
        .await?;
    let visible: Vec<serde_json::Value> = rows
        .into_iter()
        .filter(|r| {
            r.project_id
                .as_deref()
                .and_then(|s| PublicId::parse(IdKind::Project, s).ok())
                .is_some_and(|pid| ctx.can_project(oid, pid, Action::AgentRead))
        })
        .map(|r| r.payload)
        .collect();
    Ok(Json(serde_json::json!({"agents": visible})))
}

async fn list_org_profiles(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rows = app
        .deps
        .resources
        .list(KIND_AGENT_PROFILE, Some(&oid.encode()), None, None, false)
        .await?;
    let visible: Vec<serde_json::Value> = rows
        .into_iter()
        .filter(|r| {
            r.project_id
                .as_deref()
                .and_then(|s| PublicId::parse(IdKind::Project, s).ok())
                .is_some_and(|pid| ctx.can_project(oid, pid, Action::ProjectRead))
        })
        .map(|r| r.payload)
        .collect();
    Ok(Json(serde_json::json!({"agent_profiles": visible})))
}

async fn list_org_memory_stores(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rows = app
        .deps
        .resources
        .list(KIND_MEMORY_STORE, Some(&oid.encode()), None, None, false)
        .await?;
    let visible: Vec<serde_json::Value> = rows
        .into_iter()
        .filter(|r| {
            r.project_id
                .as_deref()
                .and_then(|s| PublicId::parse(IdKind::Project, s).ok())
                .is_some_and(|pid| ctx.can_project(oid, pid, Action::ProjectRead))
        })
        .map(|r| r.payload)
        .collect();
    Ok(Json(serde_json::json!({"memory_stores": visible})))
}

async fn list_org_otel_exporters(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rows = app
        .deps
        .resources
        .list(KIND_OTEL_EXPORTER, Some(&oid.encode()), None, None, false)
        .await?;
    let visible: Vec<serde_json::Value> = rows
        .into_iter()
        .filter(|r| {
            r.project_id
                .as_deref()
                .and_then(|s| PublicId::parse(IdKind::Project, s).ok())
                .is_some_and(|pid| ctx.can_project(oid, pid, Action::ProjectRead))
        })
        .map(|r| r.payload)
        .collect();
    Ok(Json(serde_json::json!({"otel_exporters": visible})))
}

async fn list_org_integrations(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rows = app
        .deps
        .resources
        .list(KIND_INTEGRATION, Some(&oid.encode()), None, None, false)
        .await?;
    let visible: Vec<serde_json::Value> = rows
        .into_iter()
        .filter(|r| {
            r.project_id
                .as_deref()
                .and_then(|s| PublicId::parse(IdKind::Project, s).ok())
                .is_some_and(|pid| ctx.can_project(oid, pid, Action::ProjectRead))
        })
        .map(|r| r.payload)
        .collect();
    Ok(Json(serde_json::json!({"integrations": visible})))
}

// ==================== TAMPER-EVIDENT AUDIT LOG API ====================

#[derive(Deserialize)]
struct AuditQuery {
    after_sequence: Option<u64>,
    limit: Option<usize>,
}

async fn list_org_audit_logs(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let entries = app
        .audit
        .list(
            Some(oid),
            q.after_sequence.unwrap_or(0),
            q.limit.unwrap_or(200),
        )
        .await?;
    Ok(Json(serde_json::json!({"entries": entries})))
}

async fn verify_org_audit_logs(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let (verification, checkpoint) = app.audit.verify_and_checkpoint(true).await?;
    Ok(Json(serde_json::json!({
        "verification": verification,
        "checkpoint": checkpoint,
    })))
}

// ==================== PROJECTS / MEMBERS / API KEYS / INVITATIONS / ACTORS ====================

async fn list_projects(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let projects = app.auth_org.list_visible_projects(&ctx, oid).await?;
    Ok(Json(serde_json::json!({
        "projects": projects.into_iter().map(|(p, a)| serde_json::json!({"project": p, "access": a})).collect::<Vec<_>>()
    })))
}

async fn create_project(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<NameReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let proj = app.auth_org.create_project(&ctx, oid, &req.name).await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"project": proj})),
    ))
}

async fn get_project(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let proj = app.auth_org.get_project(&ctx, oid, pid).await?;
    Ok(Json(serde_json::json!({"project": proj})))
}

async fn patch_project(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<NameReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let proj = app
        .auth_org
        .rename_project(&ctx, oid, pid, &req.name)
        .await?;
    Ok(Json(serde_json::json!({"project": proj})))
}

async fn delete_project(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_PROJECT,
        &pid.encode(),
        Some(&oid.encode()),
        None,
        None,
        "project not found",
    )
    .await?;
    app.deps
        .resources
        .soft_delete(KIND_PROJECT, &pid.encode())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_org_members(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let members = app.auth_org.list_org_members(&ctx, oid).await?;
    Ok(Json(serde_json::json!({"members": members})))
}

#[derive(Deserialize, Default)]
struct PatchMemberMeReq {
    display_name: Option<String>,
}

async fn get_member_me(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let member_key = format!("{}:{}", oid.encode(), ctx.principal_id.encode());
    if let Some(rec) = app.deps.resources.get(KIND_ORG_MEMBER, &member_key).await?
        && let Ok(member) = serde_json::from_value::<OrgMembership>(rec.payload)
    {
        return Ok(Json(serde_json::json!({
            "org_id": oid.encode(),
            "user_id": member.user_id.encode(),
            "role": member.role,
            "email": member.email,
            "display_name": member.display_name,
            "member": member,
        })));
    }
    Ok(Json(serde_json::json!({
        "org_id": oid.encode(),
        "user_id": ctx.principal_id.encode(),
        "role": ctx.effective_org_role(oid),
    })))
}

async fn patch_member_me(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<PatchMemberMeReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_user()?;
    ctx.require_org(oid, Action::OrgRead)?;
    let uid_str = ctx.principal_id.encode();
    let now = app.deps.clock.now();

    let mut user_rec = app
        .deps
        .resources
        .get(KIND_USER, &uid_str)
        .await?
        .ok_or_else(|| DomainError::not_found("user not found"))?;
    let mut user: User = serde_json::from_value(user_rec.payload)
        .map_err(|e| DomainError::internal(e.to_string()))?;

    if let Some(ref raw_name) = req.display_name {
        let trimmed = raw_name.trim();
        if trimmed.is_empty() {
            return Err(ApiError(DomainError::validation(
                "display_name cannot be empty",
            )));
        }
        if trimmed.chars().count() > 128 {
            return Err(ApiError(DomainError::validation(
                "display_name exceeds 128 characters",
            )));
        }
        user.display_name = trimmed.to_owned();
        user.updated_at = now;
        user_rec.payload =
            serde_json::to_value(&user).map_err(|e| DomainError::internal(e.to_string()))?;
        user_rec.updated_at = now;
        app.deps.resources.upsert(user_rec).await?;
    }

    let member_key = format!("{}:{}", oid.encode(), uid_str);
    let mut member_rec = app
        .deps
        .resources
        .get(KIND_ORG_MEMBER, &member_key)
        .await?
        .ok_or_else(|| DomainError::not_found("organization membership not found"))?;
    let mut membership: OrgMembership = serde_json::from_value(member_rec.payload)
        .map_err(|e| DomainError::internal(e.to_string()))?;
    membership.display_name = user.display_name.clone();
    member_rec.payload =
        serde_json::to_value(&membership).map_err(|e| DomainError::internal(e.to_string()))?;
    member_rec.updated_at = now;
    app.deps.resources.upsert(member_rec).await?;

    let _ = app
        .audit
        .record(
            Some(oid),
            None,
            Some(ctx.principal_id),
            AuditCategory::Rbac,
            "member.profile_updated",
            Some(uid_str),
            AuditOutcome::Succeeded,
            Some("api"),
            serde_json::json!({"display_name": membership.display_name}),
        )
        .await;

    Ok(Json(serde_json::json!({
        "org_id": oid.encode(),
        "user_id": membership.user_id.encode(),
        "role": membership.role,
        "email": membership.email,
        "display_name": membership.display_name,
        "member": membership,
    })))
}

#[derive(Deserialize)]
struct RoleReq {
    role: OrgRole,
}

async fn patch_org_member(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, user_id)): Path<(String, String)>,
    Json(req): Json<RoleReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let uid = PublicId::parse(IdKind::User, &user_id)?;
    let m = app
        .auth_org
        .update_member_role(&ctx, oid, uid, req.role)
        .await?;
    Ok(Json(serde_json::json!({"member": m})))
}

async fn delete_org_member(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, user_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let uid = PublicId::parse(IdKind::User, &user_id)?;
    app.auth_org.remove_org_member(&ctx, oid, uid).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_member_projects(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, user_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let uid = PublicId::parse(IdKind::User, &user_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let assignments = app.auth_org.list_principal_projects(&ctx, oid, uid).await?;
    let projects: Vec<serde_json::Value> = assignments
        .into_iter()
        .map(|(pid, role)| {
            serde_json::json!({
                "project_id": pid.encode(),
                "role": role,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({"projects": projects})))
}

#[derive(Deserialize)]
struct ProjectRoleReq {
    role: ProjectRole,
}

async fn set_member_project_role(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, user_id, project_id)): Path<(String, String, String)>,
    Json(req): Json<ProjectRoleReq>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let uid = PublicId::parse(IdKind::User, &user_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    app.auth_org
        .set_project_role(&ctx, oid, pid, uid, req.role)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_member_project_role(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, user_id, project_id)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let uid = PublicId::parse(IdKind::User, &user_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    app.auth_org
        .remove_project_role(&ctx, oid, pid, uid)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CreateApiKeyReq {
    name: String,
    role: OrgRole,
}

async fn list_org_api_keys(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let rows = app
        .deps
        .resources
        .list(KIND_ORG_API_KEY, Some(&oid.encode()), None, None, false)
        .await?;
    Ok(Json(
        serde_json::json!({"api_keys": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_org_api_key(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<CreateApiKeyReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let (key, raw) = app
        .auth_org
        .create_org_api_key(&ctx, oid, &req.name, req.role)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"api_key": key, "token": raw})),
    ))
}

async fn get_org_api_key(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, key_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let rec = get_scoped_resource(
        &app,
        KIND_ORG_API_KEY,
        &key_id,
        Some(&oid.encode()),
        None,
        None,
        "API key not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"api_key": rec.payload})))
}

#[derive(Deserialize, Default)]
struct PatchApiKeyReq {
    name: Option<String>,
    role: Option<OrgRole>,
}

async fn patch_org_api_key(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, key_id)): Path<(String, String)>,
    body: Option<Json<PatchApiKeyReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let kid = PublicId::parse(IdKind::OrgApiKey, &key_id)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let updated = app
        .auth_org
        .update_org_api_key(&ctx, oid, kid, req.name, req.role)
        .await?;
    Ok(Json(serde_json::json!({"api_key": updated})))
}

async fn revoke_org_api_key(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, key_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let kid = PublicId::parse(IdKind::OrgApiKey, &key_id)?;
    app.auth_org.revoke_org_api_key(&ctx, oid, kid).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_api_key_projects(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, key_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let kid = PublicId::parse(IdKind::OrgApiKey, &key_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_ORG_API_KEY,
        &kid.encode(),
        Some(&oid.encode()),
        None,
        None,
        "API key not found",
    )
    .await?;
    let assignments = app.auth_org.list_principal_projects(&ctx, oid, kid).await?;
    let projects: Vec<serde_json::Value> = assignments
        .into_iter()
        .map(|(pid, role)| {
            serde_json::json!({
                "project_id": pid.encode(),
                "role": role,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({"projects": projects})))
}

async fn set_api_key_project_role(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, key_id, project_id)): Path<(String, String, String)>,
    Json(req): Json<ProjectRoleReq>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let kid = PublicId::parse(IdKind::OrgApiKey, &key_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    app.auth_org
        .set_project_role(&ctx, oid, pid, kid, req.role)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_api_key_project_role(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, key_id, project_id)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let kid = PublicId::parse(IdKind::OrgApiKey, &key_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    app.auth_org
        .remove_project_role(&ctx, oid, pid, kid)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CreateInviteReq {
    email: String,
    role: OrgRole,
}

async fn list_org_invitations(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let rows = app
        .deps
        .resources
        .list(KIND_INVITATION, Some(&oid.encode()), None, None, false)
        .await?;
    Ok(Json(
        serde_json::json!({"invitations": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_org_invitation(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<CreateInviteReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let inv = app
        .auth_org
        .create_invitation(&ctx, oid, &req.email, req.role)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"invitation": inv})),
    ))
}

async fn delete_org_invitation(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, inv_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_INVITATION,
        &inv_id,
        Some(&oid.encode()),
        None,
        None,
        "invitation not found",
    )
    .await?;
    app.deps
        .resources
        .soft_delete(KIND_INVITATION, &inv_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct UpsertActorReq {
    #[serde(default = "default_actor_kind")]
    kind: String,
    external_id: Option<String>,
    display_name: String,
    #[serde(default)]
    metadata: serde_json::Value,
}
fn default_actor_kind() -> String {
    "external".to_owned()
}

async fn list_actors(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_ACTOR,
            Some(&oid.encode()),
            Some(&pid.encode()),
            None,
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"actors": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn upsert_actor(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<UpsertActorReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let a = app
        .auth_org
        .upsert_actor(
            &ctx,
            oid,
            pid,
            &req.kind,
            req.external_id,
            &req.display_name,
            req.metadata,
        )
        .await?;
    Ok(Json(serde_json::json!({"actor": a})))
}

async fn get_actor(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, actor_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_ACTOR,
        &actor_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "actor not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"actor": rec.payload})))
}

// ==================== SECRETS, SKILLS, MEMORY STORES ====================

#[derive(Deserialize)]
struct CreateSecretReq {
    name: String,
    #[serde(default = "default_secret_kind")]
    kind: SecretKind,
    #[serde(default = "default_owner_kind")]
    owner_kind: SecretOwnerKind,
    owner_project_id: Option<String>,
    payload: BTreeMap<String, String>,
    #[serde(default)]
    metadata: serde_json::Value,
}
fn default_secret_kind() -> SecretKind {
    SecretKind::Generic
}
fn default_owner_kind() -> SecretOwnerKind {
    SecretOwnerKind::Org
}

async fn list_org_secrets(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgSecretsList)?;
    let rows = app
        .deps
        .resources
        .list(KIND_SECRET, Some(&oid.encode()), None, None, false)
        .await?;
    let visible: Vec<serde_json::Value> = rows
        .into_iter()
        .filter(|r| {
            serde_json::from_value::<SecretMetadata>(r.payload.clone())
                .ok()
                .is_none_or(|meta| {
                    meta.owner_kind != SecretOwnerKind::User
                        || meta.owner_user_id == Some(ctx.principal_id)
                })
        })
        .map(|r| r.payload)
        .collect();
    Ok(Json(serde_json::json!({"secrets": visible})))
}

async fn create_secret(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<CreateSecretReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let owner_pid = req
        .owner_project_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::Project, s))
        .transpose()?;
    let meta = app
        .secret_skill_memory
        .create_secret(
            &ctx,
            oid,
            &req.name,
            req.kind,
            req.owner_kind,
            owner_pid,
            req.payload,
            req.metadata,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"secret": meta})),
    ))
}

#[derive(Deserialize)]
struct StartMcpOauthReq {
    mcp_server_url: String,
    secret_name: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    authorization_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
}

async fn start_mcp_oauth(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<StartMcpOauthReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_user()?;
    ctx.require_org(oid, Action::OrgRead)?;

    let secret_name = req.secret_name.trim();
    if secret_name.is_empty() {
        return Err(ApiError(DomainError::validation(
            "secret_name cannot be empty",
        )));
    }
    app.deps
        .config
        .ssrf_policy
        .validate_endpoint_url(&req.mcp_server_url, "mcp_oauth")?;
    if let Some(ref auth_ep) = req.authorization_endpoint {
        app.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(auth_ep, "mcp_oauth_authorize")?;
    }
    let resolved_token_endpoint = if let Some(ref tok_ep) = req.token_endpoint {
        app.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(tok_ep, "mcp_oauth_token")?;
        tok_ep.clone()
    } else {
        let mut parsed = url::Url::parse(&req.mcp_server_url)
            .map_err(|_| DomainError::validation("invalid mcp_server_url"))?;
        parsed.set_path("/token");
        parsed.set_query(None);
        let derived = parsed.to_string();
        app.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(&derived, "mcp_oauth_token")?;
        derived
    };

    let now = app.deps.clock.now();
    let expires_at = now + chrono::Duration::minutes(10);
    let flow_id = PublicId::new(IdKind::McpOauthFlow);
    let state_nonce = hex::encode(app.deps.ids.random_bytes(24));
    let state_hash = hash_token_sha256(&state_nonce);
    let code_verifier = B64URL.encode(app.deps.ids.random_bytes(32));
    let code_challenge = B64URL.encode(Sha256::digest(code_verifier.as_bytes()));

    let iss = &app.deps.config.public_url;
    let redirect_uri = format!("{iss}/api/mcp-oauth/callback");
    let client_id = req
        .client_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{iss}/.well-known/oauth-client.json"));

    let base_auth_url = if let Some(ref auth_ep) = req.authorization_endpoint {
        auth_ep.clone()
    } else {
        let mut parsed = url::Url::parse(&req.mcp_server_url)
            .map_err(|_| DomainError::validation("invalid mcp_server_url"))?;
        parsed.set_path("/authorize");
        parsed.set_query(None);
        parsed.to_string()
    };
    let mut auth_url = url::Url::parse(&base_auth_url)
        .map_err(|_| DomainError::validation("invalid authorization_endpoint"))?;
    {
        let mut qp = auth_url.query_pairs_mut();
        qp.append_pair("response_type", "code");
        qp.append_pair("client_id", &client_id);
        qp.append_pair("redirect_uri", &redirect_uri);
        qp.append_pair("state", &state_nonce);
        qp.append_pair("code_challenge", &code_challenge);
        qp.append_pair("code_challenge_method", "S256");
        if !req.scopes.is_empty() {
            qp.append_pair("scope", &req.scopes.join(" "));
        }
    }

    app.deps
        .resources
        .upsert(StoredResource {
            id: flow_id.encode(),
            org_id: Some(oid.encode()),
            project_id: None,
            parent_id: Some(ctx.principal_id.encode()),
            kind: KIND_MCP_OAUTH_FLOW.to_owned(),
            name: Some(state_hash),
            state: Some("pending".to_owned()),
            payload: serde_json::json!({
                "flow_id": flow_id.encode(),
                "org_id": oid.encode(),
                "user_id": ctx.principal_id.encode(),
                "mcp_server_url": req.mcp_server_url,
                "secret_name": secret_name,
                "scopes": req.scopes,
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "token_endpoint": resolved_token_endpoint,
                "code_verifier": code_verifier,
                "code_challenge": code_challenge,
                "expires_at": expires_at.to_rfc3339(),
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;

    let _ = app
        .audit
        .record(
            Some(oid),
            None,
            Some(ctx.principal_id),
            AuditCategory::Secret,
            "secret.mcp_oauth_started",
            Some(flow_id.encode()),
            AuditOutcome::Succeeded,
            Some("api"),
            serde_json::json!({"mcp_server_url": req.mcp_server_url, "secret_name": secret_name}),
        )
        .await;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "flow_id": flow_id.encode(),
            "state": state_nonce,
            "authorization_url": auth_url.as_str(),
            "redirect_uri": redirect_uri,
            "expires_at": expires_at.to_rfc3339(),
        })),
    ))
}

#[derive(Deserialize, Default)]
struct PatchSecretReq {
    name: Option<String>,
    metadata: Option<serde_json::Value>,
}

fn require_secret_manage_rbac(
    ctx: &AuthContext,
    org_id: PublicId,
    meta: &SecretMetadata,
) -> DomainResult<()> {
    match meta.owner_kind {
        SecretOwnerKind::Org => ctx.require_org(org_id, Action::OrgSecretsManage),
        SecretOwnerKind::Project => {
            let pid = meta.owner_project_id.ok_or_else(|| {
                DomainError::internal("project-owned secret missing owner_project_id")
            })?;
            ctx.require_project(org_id, pid, Action::ProjectSecretsManage)
        }
        SecretOwnerKind::User => {
            ctx.require_user()?;
            ctx.require_org(org_id, Action::OrgRead)?;
            if meta.owner_user_id != Some(ctx.principal_id) {
                return Err(DomainError::forbidden(
                    "cannot manage another user's personal secret",
                ));
            }
            Ok(())
        }
    }
}

async fn get_secret(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, secret_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgSecretsList)?;
    let rec = get_scoped_resource(
        &app,
        KIND_SECRET,
        &secret_id,
        Some(&oid.encode()),
        None,
        None,
        "secret not found",
    )
    .await?;
    let meta: SecretMetadata = serde_json::from_value(rec.payload.clone())
        .map_err(|e| DomainError::internal(e.to_string()))?;
    if meta.owner_kind == SecretOwnerKind::User && meta.owner_user_id != Some(ctx.principal_id) {
        return Err(ApiError(DomainError::not_found("secret not found")));
    }
    Ok(Json(serde_json::json!({"secret": rec.payload})))
}

async fn patch_secret(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, secret_id)): Path<(String, String)>,
    body: Option<Json<PatchSecretReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut rec = get_scoped_resource(
        &app,
        KIND_SECRET,
        &secret_id,
        Some(&oid.encode()),
        None,
        None,
        "secret not found",
    )
    .await?;
    let mut meta: SecretMetadata =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    require_secret_manage_rbac(&ctx, oid, &meta)?;
    if let Some(ref name) = req.name {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(ApiError(DomainError::validation(
                "secret name cannot be empty",
            )));
        }
        meta.name = trimmed.to_owned();
        rec.name = Some(meta.name.clone());
    }
    if let Some(metadata) = req.metadata {
        let encoded =
            serde_json::to_vec(&metadata).map_err(|e| DomainError::validation(e.to_string()))?;
        if encoded.len() > MAX_SECRET_METADATA_BYTES {
            return Err(ApiError(DomainError::validation(format!(
                "secret metadata exceeds maximum size of {MAX_SECRET_METADATA_BYTES} bytes"
            ))));
        }
        meta.metadata = metadata;
    }
    let now = app.deps.clock.now();
    meta.updated_at = now;
    rec.payload = serde_json::to_value(&meta).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = now;
    app.deps.resources.upsert(rec).await?;
    Ok(Json(serde_json::json!({"secret": meta})))
}

async fn delete_secret(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, secret_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_SECRET,
        &secret_id,
        Some(&oid.encode()),
        None,
        None,
        "secret not found",
    )
    .await?;
    let meta: SecretMetadata =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    require_secret_manage_rbac(&ctx, oid, &meta)?;
    app.deps
        .resources
        .soft_delete(KIND_SECRET, &secret_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct AddSecretVersionReq {
    payload: BTreeMap<String, String>,
}

async fn add_secret_version(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, secret_id)): Path<(String, String)>,
    Json(req): Json<AddSecretVersionReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let sid = PublicId::parse(IdKind::Secret, &secret_id)?;
    let meta = app
        .secret_skill_memory
        .add_secret_version(&ctx, oid, sid, req.payload)
        .await?;
    Ok(Json(
        serde_json::json!({"secret": meta, "status": "rotated"}),
    ))
}

#[derive(Deserialize)]
struct ProjectGrantReq {
    project_id: String,
}

async fn list_secret_grants(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, secret_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgSecretsList)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_SECRET_GRANT,
            Some(&oid.encode()),
            None,
            Some(&secret_id),
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"grants": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_secret_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, secret_id)): Path<(String, String)>,
    Json(req): Json<ProjectGrantReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let sid = PublicId::parse(IdKind::Secret, &secret_id)?;
    let pid = PublicId::parse(IdKind::Project, &req.project_id)?;
    let g = app
        .secret_skill_memory
        .grant_secret_to_project(&ctx, oid, sid, pid)
        .await?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({"grant": g}))))
}

async fn get_secret_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, secret_id, grant_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgSecretsList)?;
    let rec = get_scoped_resource(
        &app,
        KIND_SECRET_GRANT,
        &grant_id,
        Some(&oid.encode()),
        None,
        Some(&secret_id),
        "grant not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"grant": rec.payload})))
}

async fn delete_secret_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, secret_id, grant_id)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgSecretsManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_SECRET_GRANT,
        &grant_id,
        Some(&oid.encode()),
        None,
        Some(&secret_id),
        "grant not found",
    )
    .await?;
    app.deps
        .resources
        .hard_delete(KIND_SECRET_GRANT, &grant_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_project_secrets(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectSecretsList)?;
    let secrets = app
        .secret_skill_memory
        .list_project_secrets_with_grants(&ctx, oid, pid)
        .await?;
    Ok(Json(serde_json::json!({"secrets": secrets})))
}

async fn get_project_secret(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, secret_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let sid = PublicId::parse(IdKind::Secret, &secret_id)?;
    ctx.require_project(oid, pid, Action::ProjectSecretsList)?;
    let secret = app
        .secret_skill_memory
        .get_project_secret_with_grants(&ctx, oid, pid, sid)
        .await?;
    Ok(Json(serde_json::json!({"secret": secret})))
}

#[derive(Deserialize)]
struct CreateSkillReq {
    skill_md: String,
    #[serde(default = "default_owner_kind")]
    owner_kind: SecretOwnerKind,
    owner_project_id: Option<String>,
}

async fn list_org_skills(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rows = app
        .deps
        .resources
        .list(KIND_SKILL, Some(&oid.encode()), None, None, false)
        .await?;
    let visible: Vec<serde_json::Value> = rows
        .into_iter()
        .filter(|r| {
            serde_json::from_value::<Skill>(r.payload.clone())
                .ok()
                .is_none_or(|skill| {
                    skill.owner_kind != SecretOwnerKind::User
                        || skill.owner_user_id == Some(ctx.principal_id)
                })
        })
        .map(|r| r.payload)
        .collect();
    Ok(Json(serde_json::json!({"skills": visible})))
}

async fn create_skill(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<CreateSkillReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = req
        .owner_project_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::Project, s))
        .transpose()?;
    let skill = app
        .secret_skill_memory
        .create_or_update_skill(
            &ctx,
            oid,
            req.owner_kind,
            pid,
            &req.skill_md,
            Bytes::from(req.skill_md.clone()),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"skill": skill})),
    ))
}

async fn get_skill(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, skill_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_SKILL,
        &skill_id,
        Some(&oid.encode()),
        None,
        None,
        "skill not found",
    )
    .await?;
    let skill: Skill = serde_json::from_value(rec.payload.clone())
        .map_err(|e| DomainError::internal(e.to_string()))?;
    if skill.owner_kind == SecretOwnerKind::User && skill.owner_user_id != Some(ctx.principal_id) {
        return Err(ApiError(DomainError::not_found("skill not found")));
    }
    Ok(Json(serde_json::json!({"skill": rec.payload})))
}

async fn update_skill(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, skill_id)): Path<(String, String)>,
    Json(req): Json<CreateSkillReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let sid = PublicId::parse(IdKind::Skill, &skill_id)?;
    let rec = get_scoped_resource(
        &app,
        KIND_SKILL,
        &sid.encode(),
        Some(&oid.encode()),
        None,
        None,
        "skill not found",
    )
    .await?;
    let existing: Skill =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if existing.owner_kind == SecretOwnerKind::User
        && existing.owner_user_id != Some(ctx.principal_id)
    {
        return Err(ApiError(DomainError::forbidden(
            "cannot update another user's skill",
        )));
    }
    let (parsed_name, _) = parse_skill_frontmatter(&req.skill_md)?;
    if parsed_name != existing.name {
        return Err(ApiError(DomainError::validation(format!(
            "SKILL.md frontmatter name '{}' does not match existing skill name '{}'",
            parsed_name, existing.name
        ))));
    }
    let updated = app
        .secret_skill_memory
        .create_or_update_skill(
            &ctx,
            oid,
            existing.owner_kind,
            existing.owner_project_id,
            &req.skill_md,
            Bytes::from(req.skill_md.clone()),
        )
        .await?;
    Ok((StatusCode::OK, Json(serde_json::json!({"skill": updated}))))
}

async fn delete_skill(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, skill_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_SKILL,
        &skill_id,
        Some(&oid.encode()),
        None,
        None,
        "skill not found",
    )
    .await?;
    let skill: Skill =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    match skill.owner_kind {
        SecretOwnerKind::Org => ctx.require_org(oid, Action::OrgManage)?,
        SecretOwnerKind::Project => {
            let pid = skill.owner_project_id.ok_or_else(|| {
                DomainError::internal("project-owned skill missing owner_project_id")
            })?;
            ctx.require_project(oid, pid, Action::ProjectManage)?;
        }
        SecretOwnerKind::User => {
            ctx.require_user()?;
            if skill.owner_user_id != Some(ctx.principal_id) {
                return Err(ApiError(DomainError::forbidden(
                    "cannot delete another user's personal skill",
                )));
            }
        }
    }
    app.deps
        .resources
        .soft_delete(KIND_SKILL, &skill_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_skill_grants(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, skill_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_SKILL_GRANT,
            Some(&oid.encode()),
            None,
            Some(&skill_id),
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"grants": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_skill_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, skill_id)): Path<(String, String)>,
    Json(req): Json<ProjectGrantReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let sid = PublicId::parse(IdKind::Skill, &skill_id)?;
    let pid = PublicId::parse(IdKind::Project, &req.project_id)?;
    let g = app
        .secret_skill_memory
        .grant_skill_to_project(&ctx, oid, sid, pid)
        .await?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({"grant": g}))))
}

async fn get_skill_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, skill_id, grant_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_SKILL_GRANT,
        &grant_id,
        Some(&oid.encode()),
        None,
        Some(&skill_id),
        "skill grant not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"grant": rec.payload})))
}

async fn delete_skill_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, skill_id, grant_id)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_SKILL_GRANT,
        &grant_id,
        Some(&oid.encode()),
        None,
        Some(&skill_id),
        "skill grant not found",
    )
    .await?;
    app.deps
        .resources
        .hard_delete(KIND_SKILL_GRANT, &grant_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_project_skills(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let pid_str = pid.encode();
    let grants = app
        .deps
        .resources
        .list(
            KIND_SKILL_GRANT,
            Some(&oid.encode()),
            Some(&pid_str),
            None,
            false,
        )
        .await?;
    let granted_skill_ids: std::collections::BTreeSet<String> =
        grants.into_iter().filter_map(|g| g.parent_id).collect();
    let rows = app
        .deps
        .resources
        .list(KIND_SKILL, Some(&oid.encode()), None, None, false)
        .await?;
    let visible: Vec<serde_json::Value> = rows
        .into_iter()
        .filter(|r| {
            r.project_id.as_deref() == Some(pid_str.as_str()) || granted_skill_ids.contains(&r.id)
        })
        .map(|r| r.payload)
        .collect();
    Ok(Json(serde_json::json!({"skills": visible})))
}

// ---- Memory Stores ----

#[derive(Deserialize)]
struct CreateMemoryStoreReq {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_mem_access")]
    agent_access: MemoryStoreAccess,
}
fn default_mem_access() -> MemoryStoreAccess {
    MemoryStoreAccess::ReadWrite
}

async fn list_project_memory_stores(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_MEMORY_STORE,
            Some(&oid.encode()),
            Some(&pid.encode()),
            None,
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"memory_stores": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_memory_store(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<CreateMemoryStoreReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let ms = app
        .secret_skill_memory
        .create_memory_store(
            &ctx,
            oid,
            pid,
            &req.name,
            &req.description,
            req.agent_access,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"memory_store": ms})),
    ))
}

async fn get_memory_store(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, store_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_MEMORY_STORE,
        &store_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "memory store not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"memory_store": rec.payload})))
}

#[derive(Deserialize, Default)]
struct PatchMemoryStoreReq {
    name: Option<String>,
    description: Option<String>,
    agent_access: Option<MemoryStoreAccess>,
}

async fn patch_memory_store(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, store_id)): Path<(String, String, String)>,
    body: Option<Json<PatchMemoryStoreReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut rec = get_scoped_resource(
        &app,
        KIND_MEMORY_STORE,
        &store_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "memory store not found",
    )
    .await?;
    let mut ms: MemoryStore =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if let Some(ref name) = req.name {
        validate_memory_store_name(name)?;
        ms.name = name.clone();
        rec.name = Some(ms.name.clone());
    }
    if let Some(desc) = req.description {
        ms.description = desc;
    }
    if let Some(access) = req.agent_access {
        ms.agent_access = access;
    }
    let now = app.deps.clock.now();
    ms.updated_at = now;
    rec.payload = serde_json::to_value(&ms).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = now;
    app.deps.resources.upsert(rec).await?;
    Ok(Json(serde_json::json!({"memory_store": ms})))
}

async fn delete_memory_store(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, store_id)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let sid = PublicId::parse(IdKind::MemoryStore, &store_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_MEMORY_STORE,
        &sid.encode(),
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "memory store not found",
    )
    .await?;
    app.deps
        .resources
        .soft_delete(KIND_MEMORY_STORE, &sid.encode())
        .await?;
    let _ = app.deps.memory_files.purge_store(sid).await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct MemoryFileQuery {
    path: Option<String>,
    expected_digest: Option<String>,
}

async fn list_memory_files(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, store_id)): Path<(String, String, String)>,
    Query(q): Query<MemoryFileQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let sid = PublicId::parse(IdKind::MemoryStore, &store_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let _ = get_scoped_resource(
        &app,
        KIND_MEMORY_STORE,
        &sid.encode(),
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "memory store not found",
    )
    .await?;
    let files = app
        .secret_skill_memory
        .list_memory_files(sid, q.path.as_deref())
        .await?;
    Ok(Json(serde_json::json!({"files": files})))
}

async fn download_memory_file(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, store_id)): Path<(String, String, String)>,
    Query(q): Query<MemoryFileQuery>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let sid = PublicId::parse(IdKind::MemoryStore, &store_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let _ = get_scoped_resource(
        &app,
        KIND_MEMORY_STORE,
        &sid.encode(),
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "memory store not found",
    )
    .await?;
    let path = q
        .path
        .as_deref()
        .ok_or_else(|| DomainError::validation("path query parameter is required"))?;
    let (bytes, digest) = app.secret_skill_memory.read_memory_file(sid, path).await?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(v) = HeaderValue::from_str(&digest) {
        headers.insert("x-cobordum-file-digest", v.clone());
        headers.insert(header::ETAG, v);
    }
    Ok((StatusCode::OK, headers, bytes))
}

async fn write_memory_file(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, store_id)): Path<(String, String, String)>,
    Query(q): Query<MemoryFileQuery>,
    body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let sid = PublicId::parse(IdKind::MemoryStore, &store_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_MEMORY_STORE,
        &sid.encode(),
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "memory store not found",
    )
    .await?;
    let path = q
        .path
        .as_deref()
        .ok_or_else(|| DomainError::validation("path query parameter is required"))?;
    let (saved_path, digest) = app
        .secret_skill_memory
        .write_memory_file_cas(sid, path, body, q.expected_digest.as_deref(), false)
        .await?;
    Ok(Json(
        serde_json::json!({"path": saved_path, "digest": digest}),
    ))
}

async fn delete_memory_file(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, store_id)): Path<(String, String, String)>,
    Query(q): Query<MemoryFileQuery>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let sid = PublicId::parse(IdKind::MemoryStore, &store_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_MEMORY_STORE,
        &sid.encode(),
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "memory store not found",
    )
    .await?;
    let path = q
        .path
        .as_deref()
        .ok_or_else(|| DomainError::validation("path query parameter is required"))?;
    app.secret_skill_memory
        .delete_memory_file_cas(sid, path, q.expected_digest.as_deref())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ==================== MODEL PROVIDERS & CONFIGURED MODELS ====================

#[derive(Deserialize)]
struct CreateModelProviderReq {
    name: String,
    api_format: ModelApiFormat,
    #[serde(default)]
    api_variant: ModelApiVariant,
    base_url: String,
    #[serde(default = "default_auth_kind")]
    auth_kind: String,
    credential_secret_id: Option<String>,
}
fn default_auth_kind() -> String {
    "none".to_owned()
}

async fn list_model_providers(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rows = app
        .deps
        .resources
        .list(KIND_MODEL_PROVIDER, Some(&oid.encode()), None, None, false)
        .await?;
    Ok(Json(
        serde_json::json!({"model_provider_configs": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_model_provider(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<CreateModelProviderReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let sec_id = req
        .credential_secret_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::Secret, s))
        .transpose()?;
    let cfg = app
        .platform
        .create_model_provider_config(
            &ctx,
            oid,
            &req.name,
            req.api_format,
            req.api_variant,
            &req.base_url,
            &req.auth_kind,
            sec_id,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"model_provider_config": cfg})),
    ))
}

async fn get_model_provider(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_MODEL_PROVIDER,
        &mpc_id,
        Some(&oid.encode()),
        None,
        None,
        "model provider config not found",
    )
    .await?;
    Ok(Json(
        serde_json::json!({"model_provider_config": rec.payload}),
    ))
}

#[derive(Deserialize, Default)]
struct PatchModelProviderReq {
    name: Option<String>,
    api_format: Option<ModelApiFormat>,
    api_variant: Option<ModelApiVariant>,
    base_url: Option<String>,
    auth_kind: Option<String>,
    credential_secret_id: Option<String>,
}

async fn update_model_provider(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id)): Path<(String, String)>,
    body: Option<Json<PatchModelProviderReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut rec = get_scoped_resource(
        &app,
        KIND_MODEL_PROVIDER,
        &mpc_id,
        Some(&oid.encode()),
        None,
        None,
        "model provider config not found",
    )
    .await?;
    let mut cfg: ModelProviderConfig =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if let Some(ref name) = req.name {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(ApiError(DomainError::validation(
                "model provider name cannot be empty",
            )));
        }
        cfg.name = trimmed.to_owned();
        rec.name = Some(cfg.name.clone());
    }
    if let Some(fmt) = req.api_format {
        cfg.api_format = fmt;
    }
    if let Some(var) = req.api_variant {
        cfg.api_variant = var;
    }
    if let Some(ref url) = req.base_url {
        app.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(url, "model_provider")?;
        cfg.base_url = url.trim_end_matches('/').to_owned();
    }
    if let Some(auth_kind) = req.auth_kind {
        if !matches!(
            auth_kind.as_str(),
            "none" | "bearer_token" | "api_key_header"
        ) {
            return Err(ApiError(DomainError::validation(format!(
                "invalid model provider auth_kind '{auth_kind}' (expected none, bearer_token, or api_key_header)"
            ))));
        }
        cfg.auth_kind = auth_kind;
    }
    if let Some(ref sec_s) = req.credential_secret_id {
        let sec_id = PublicId::parse(IdKind::Secret, sec_s)?;
        let _ = verify_org_owned_secret(&app, oid, sec_id).await?;
        cfg.credential_secret_id = Some(sec_id);
    }
    let now = app.deps.clock.now();
    cfg.updated_at = now;
    rec.payload = serde_json::to_value(&cfg).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = now;
    app.deps.resources.upsert(rec).await?;
    Ok(Json(serde_json::json!({"model_provider_config": cfg})))
}

async fn delete_model_provider(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_MODEL_PROVIDER,
        &mpc_id,
        Some(&oid.encode()),
        None,
        None,
        "model provider config not found",
    )
    .await?;
    app.deps
        .resources
        .soft_delete(KIND_MODEL_PROVIDER, &mpc_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_provider_model_catalog(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_MODEL_PROVIDER,
        &mpc_id,
        Some(&oid.encode()),
        None,
        None,
        "model provider config not found",
    )
    .await?;
    let fmt: ModelApiFormat = rec
        .payload
        .get("api_format")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or(ModelApiFormat::OllamaNative);
    let base_url = rec
        .payload
        .get("base_url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(&app.deps.config.ollama_base_url);
    let auth_kind = rec
        .payload
        .get("auth_kind")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("none");

    let resolved_auth: Option<(String, String)> = if !auth_kind.eq_ignore_ascii_case("none")
        && let Some(sec_s) = rec
            .payload
            .get("credential_secret_id")
            .and_then(serde_json::Value::as_str)
    {
        let sec_id = PublicId::parse(IdKind::Secret, sec_s)?;
        let _ = verify_org_owned_secret(&app, oid, sec_id).await?;
        let decrypted = app
            .secret_skill_memory
            .decrypt_secret_internal(oid, sec_id)
            .await?;
        let token = decrypted
            .get("value")
            .or_else(|| decrypted.get("api_key"))
            .or_else(|| decrypted.get("access_token"))
            .or_else(|| decrypted.get("token"))
            .or_else(|| decrypted.values().next())
            .cloned();
        token.map(|t| {
            if matches!(fmt, ModelApiFormat::AnthropicMessages)
                || auth_kind.eq_ignore_ascii_case("api_key_header")
                || auth_kind.eq_ignore_ascii_case("x-api-key")
                || auth_kind.eq_ignore_ascii_case("api_key")
            {
                ("x-api-key".to_owned(), t)
            } else if t.starts_with("Bearer ") || t.starts_with("Basic ") {
                ("Authorization".to_owned(), t)
            } else {
                ("Authorization".to_owned(), format!("Bearer {t}"))
            }
        })
    } else {
        None
    };

    let auth_ref = resolved_auth
        .as_ref()
        .map(|(k, v)| (k.as_str(), v.as_str()));
    let models = app
        .deps
        .model_provider
        .list_models(fmt, base_url, auth_ref)
        .await?;
    Ok(Json(serde_json::json!({"models": models})))
}

#[derive(Deserialize)]
struct CreateConfiguredModelReq {
    name: String,
    provider_model_slug: String,
    #[serde(default = "default_true")]
    supports_tools: bool,
    context_window_tokens: Option<u32>,
}
fn default_true() -> bool {
    true
}

async fn list_configured_models(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_CONFIGURED_MODEL,
            Some(&oid.encode()),
            None,
            Some(&mpc_id),
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"models": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_configured_model(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id)): Path<(String, String)>,
    Json(req): Json<CreateConfiguredModelReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::ModelProviderConfig, &mpc_id)?;
    let m = app
        .platform
        .create_configured_model(
            &ctx,
            oid,
            pid,
            &req.name,
            &req.provider_model_slug,
            req.supports_tools,
            req.context_window_tokens,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"configured_model": m})),
    ))
}

async fn get_configured_model(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id, mdl_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_CONFIGURED_MODEL,
        &mdl_id,
        Some(&oid.encode()),
        None,
        Some(&mpc_id),
        "configured model not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"configured_model": rec.payload})))
}

#[derive(Deserialize, Default)]
struct PatchConfiguredModelReq {
    name: Option<String>,
    provider_model_slug: Option<String>,
    supports_tools: Option<bool>,
    context_window_tokens: Option<u32>,
}

async fn update_configured_model(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id, mdl_id)): Path<(String, String, String)>,
    body: Option<Json<PatchConfiguredModelReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut rec = get_scoped_resource(
        &app,
        KIND_CONFIGURED_MODEL,
        &mdl_id,
        Some(&oid.encode()),
        None,
        Some(&mpc_id),
        "configured model not found",
    )
    .await?;
    let mut model: ConfiguredModel =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if let Some(ref name) = req.name {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(ApiError(DomainError::validation(
                "configured model name cannot be empty",
            )));
        }
        model.name = trimmed.to_owned();
        rec.name = Some(model.name.clone());
    }
    if let Some(ref slug) = req.provider_model_slug {
        let trimmed = slug.trim();
        if trimmed.is_empty() {
            return Err(ApiError(DomainError::validation(
                "provider_model_slug cannot be empty",
            )));
        }
        model.provider_model_slug = trimmed.to_owned();
    }
    if let Some(st) = req.supports_tools {
        model.supports_tools = st;
    }
    if let Some(cw) = req.context_window_tokens {
        model.context_window_tokens = Some(cw);
    }
    let now = app.deps.clock.now();
    model.updated_at = now;
    rec.payload = serde_json::to_value(&model).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = now;
    app.deps.resources.upsert(rec).await?;
    Ok(Json(serde_json::json!({"configured_model": model})))
}

async fn delete_configured_model(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id, mdl_id)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_CONFIGURED_MODEL,
        &mdl_id,
        Some(&oid.encode()),
        None,
        Some(&mpc_id),
        "configured model not found",
    )
    .await?;
    app.deps
        .resources
        .soft_delete(KIND_CONFIGURED_MODEL, &mdl_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_model_grants(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_MODEL_GRANT,
            Some(&oid.encode()),
            Some(&pid.encode()),
            None,
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"model_grants": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

#[derive(Deserialize)]
struct CreateModelGrantReq {
    configured_model_id: String,
    #[serde(default = "default_true")]
    enabled: bool,
    max_tokens_per_turn: Option<u32>,
    notes: Option<String>,
}

async fn create_model_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<CreateModelGrantReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let mid = PublicId::parse(IdKind::ConfiguredModel, &req.configured_model_id)?;
    let rec = app
        .platform
        .create_grant(
            &ctx,
            oid,
            pid,
            KIND_MODEL_GRANT,
            mid,
            serde_json::json!({
                "configured_model_id": mid.encode(),
                "enabled": req.enabled,
                "max_tokens_per_turn": req.max_tokens_per_turn,
                "notes": req.notes,
            }),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"model_grant": rec.payload})),
    ))
}

async fn get_model_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, grant_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_MODEL_GRANT,
        &grant_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "model grant not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"model_grant": rec.payload})))
}

#[derive(Deserialize, Default)]
struct PatchModelGrantReq {
    enabled: Option<bool>,
    max_tokens_per_turn: Option<u32>,
    notes: Option<String>,
}

async fn patch_model_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, grant_id)): Path<(String, String, String)>,
    body: Option<Json<PatchModelGrantReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut rec = get_scoped_resource(
        &app,
        KIND_MODEL_GRANT,
        &grant_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "model grant not found",
    )
    .await?;
    let now = app.deps.clock.now();
    if let Some(obj) = rec.payload.as_object_mut() {
        if let Some(en) = req.enabled {
            obj.insert("enabled".to_owned(), serde_json::json!(en));
            rec.state = Some(if en { "active" } else { "disabled" }.to_owned());
        }
        if let Some(mt) = req.max_tokens_per_turn {
            obj.insert("max_tokens_per_turn".to_owned(), serde_json::json!(mt));
        }
        if let Some(notes) = req.notes {
            obj.insert("notes".to_owned(), serde_json::json!(notes));
        }
        obj.insert("updated_at".to_owned(), serde_json::json!(now.to_rfc3339()));
    }
    rec.updated_at = now;
    let out = rec.payload.clone();
    app.deps.resources.upsert(rec).await?;
    Ok(Json(serde_json::json!({"model_grant": out})))
}

async fn delete_model_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, grant_id)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_MODEL_GRANT,
        &grant_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "model grant not found",
    )
    .await?;
    app.deps
        .resources
        .hard_delete(KIND_MODEL_GRANT, &grant_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ==================== AGENT CONFIGS, PROFILES, AGENTS, TURNS, EVENTS, INTERACTIONS ====================

#[derive(Deserialize)]
struct CreateAgentConfigReq {
    source: serde_json::Value,
    #[serde(default = "default_yaml_fmt")]
    source_format: ConfigSourceFormat,
}
fn default_yaml_fmt() -> ConfigSourceFormat {
    ConfigSourceFormat::Yaml
}

async fn create_agent_config(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<CreateAgentConfigReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let source_str = match req.source {
        serde_json::Value::String(s) => s,
        other => {
            serde_json::to_string(&other).map_err(|e| DomainError::validation(e.to_string()))?
        }
    };
    let cfg = app
        .agent_runtime
        .create_agent_config(&ctx, oid, pid, &source_str, req.source_format)
        .await?;
    Ok((StatusCode::CREATED, Json(cfg)))
}

async fn preview_agent_config_tools(
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<CreateAgentConfigReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let source_str = match req.source {
        serde_json::Value::String(s) => s,
        other => {
            serde_json::to_string(&other).map_err(|e| DomainError::validation(e.to_string()))?
        }
    };
    let compiled =
        cobordum_domain::agent_config::compile_agent_config(&source_str, req.source_format)?;
    Ok(Json(serde_json::json!({"tools": compiled.effective_tools})))
}

#[derive(Deserialize)]
struct BatchEditAgentConfigsReq {
    edits: Vec<AgentConfigEditItem>,
}

#[derive(Deserialize)]
struct AgentConfigEditItem {
    config_id: String,
    #[serde(default)]
    instruction_append: Option<String>,
    #[serde(default)]
    instruction_replace: Option<String>,
    #[serde(default)]
    model_name: Option<String>,
    #[serde(default)]
    provider_config: Option<String>,
    #[serde(default)]
    enable_tools: Vec<String>,
    #[serde(default)]
    disable_tools: Vec<String>,
}

async fn batch_edit_agent_configs(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<BatchEditAgentConfigsReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    if req.edits.is_empty() {
        return Err(ApiError(DomainError::validation(
            "edits must contain at least one edit item",
        )));
    }
    if req.edits.len() > 100 {
        return Err(ApiError(DomainError::validation(
            "batch edit cannot exceed 100 agent configs per request",
        )));
    }

    let mut results = Vec::with_capacity(req.edits.len());
    for item in req.edits {
        let src_cid = PublicId::parse(IdKind::AgentConfig, &item.config_id)?;
        let src_cfg = app.agent_runtime.get_agent_config(src_cid).await?;
        if src_cfg.org_id != oid || src_cfg.project_id != pid {
            return Err(ApiError(DomainError::not_found(format!(
                "agent config '{}' not found in project",
                src_cid.encode()
            ))));
        }
        let mut def = src_cfg.compiled.definition.clone();
        if let Some(replace) = item.instruction_replace {
            def.instruction = replace;
        }
        if let Some(append) = item.instruction_append {
            let trimmed = append.trim();
            if !trimmed.is_empty() {
                if !def.instruction.is_empty() {
                    def.instruction.push_str("\n\n");
                }
                def.instruction.push_str(trimmed);
            }
        }
        if let Some(model_name) = item.model_name {
            def.model.name = model_name;
        }
        if let Some(provider_config) = item.provider_config {
            def.model.provider_config = provider_config;
        }
        if !item.enable_tools.is_empty() || !item.disable_tools.is_empty() {
            let tools_map = def.tools.get_or_insert_with(BTreeMap::new);
            for t in item.enable_tools {
                tools_map
                    .entry(t)
                    .and_modify(|e| e.enabled = Some(true))
                    .or_insert_with(|| ToolConfigEntry {
                        tool_type: cobordum_domain::agent_config::ConfigToolType::BuiltIn,
                        enabled: Some(true),
                        permission: None,
                        deferred: false,
                        code_mode: None,
                        description: None,
                        input_schema: None,
                        timeout_seconds: None,
                    });
            }
            for t in item.disable_tools {
                tools_map
                    .entry(t)
                    .and_modify(|e| e.enabled = Some(false))
                    .or_insert_with(|| ToolConfigEntry {
                        tool_type: cobordum_domain::agent_config::ConfigToolType::BuiltIn,
                        enabled: Some(false),
                        permission: None,
                        deferred: false,
                        code_mode: None,
                        description: None,
                        input_schema: None,
                        timeout_seconds: None,
                    });
            }
        }
        // Validate & compile updated definition before serializing and persisting
        let _compiled = compile_agent_config_definition(def.clone())?;
        let new_source = match src_cfg.source_format {
            ConfigSourceFormat::Yaml => serde_yaml::to_string(&def)
                .map_err(|e| DomainError::internal(format!("YAML serialize error: {e}")))?,
            ConfigSourceFormat::Json => serde_json::to_string_pretty(&def)
                .map_err(|e| DomainError::internal(format!("JSON serialize error: {e}")))?,
        };
        let new_cfg = app
            .agent_runtime
            .create_agent_config(&ctx, oid, pid, &new_source, src_cfg.source_format)
            .await?;
        results.push(serde_json::json!({
            "source_config_id": src_cid.encode(),
            "new_config_id": new_cfg.id.encode(),
            "effective_definition_hash": new_cfg.effective_definition_hash,
        }));
    }
    Ok(Json(serde_json::json!({"results": results})))
}

#[derive(Deserialize)]
struct DiscoverMcpReq {
    url: String,
    #[serde(default)]
    auth_secret_id: Option<String>,
    #[serde(default)]
    auth_header: Option<String>,
}

async fn discover_mcp_server_tools(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<DiscoverMcpReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    app.deps
        .config
        .ssrf_policy
        .validate_endpoint_url(&req.url, "mcp_server")?;

    let resolved_auth: Option<String> = if let Some(ref sec_str) = req.auth_secret_id {
        ctx.require_project(oid, pid, Action::ProjectManage)?;
        let sec_id = PublicId::parse(IdKind::Secret, sec_str)?;
        let decrypted = app
            .secret_skill_memory
            .decrypt_project_accessible_secret(oid, pid, sec_id)
            .await?;
        let token = decrypted
            .get("access_token")
            .or_else(|| decrypted.get("value"))
            .or_else(|| decrypted.get("token"))
            .or_else(|| decrypted.values().next())
            .ok_or_else(|| DomainError::validation("auth secret has no usable token value"))?;
        if token.starts_with("Bearer ") || token.starts_with("Basic ") {
            Some(token.clone())
        } else {
            Some(format!("Bearer {token}"))
        }
    } else {
        req.auth_header.clone()
    };

    let tools = app
        .deps
        .mcp_client
        .discover_tools(&req.url, resolved_auth.as_deref())
        .await?;
    Ok(Json(serde_json::json!({"tools": tools})))
}

async fn get_agent_config(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, config_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let cid = PublicId::parse(IdKind::AgentConfig, &config_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let cfg = app.agent_runtime.get_agent_config(cid).await?;
    if cfg.org_id != oid || cfg.project_id != pid {
        return Err(ApiError(DomainError::not_found("agent config not found")));
    }
    Ok(Json(
        serde_json::to_value(cfg).map_err(|e| DomainError::internal(e.to_string()))?,
    ))
}

async fn get_agent_config_generated_source(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, config_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let cid = PublicId::parse(IdKind::AgentConfig, &config_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let cfg = app.agent_runtime.get_agent_config(cid).await?;
    if cfg.org_id != oid || cfg.project_id != pid {
        return Err(ApiError(DomainError::not_found("agent config not found")));
    }
    let canonical_yaml = serde_yaml::to_string(&cfg.compiled.definition)
        .map_err(|e| DomainError::internal(format!("YAML serialize error: {e}")))?;
    let canonical_json = serde_json::to_string_pretty(&cfg.compiled.definition)
        .map_err(|e| DomainError::internal(format!("JSON serialize error: {e}")))?;
    let generated_source = match cfg.source_format {
        ConfigSourceFormat::Yaml => canonical_yaml.clone(),
        ConfigSourceFormat::Json => canonical_json.clone(),
    };
    Ok(Json(serde_json::json!({
        "generated_source": generated_source,
        "source": generated_source,
        "canonical_yaml": canonical_yaml,
        "canonical_json": canonical_json,
        "source_format": cfg.source_format,
        "effective_tools": cfg.compiled.effective_tools,
        "effective_definition_hash": cfg.effective_definition_hash,
    })))
}

#[derive(Deserialize)]
struct CreateProfileReq {
    name: String,
    #[serde(default)]
    description: String,
    config: String,
}

async fn list_project_profiles(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rows = app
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
    Ok(Json(
        serde_json::json!({"agent_profiles": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_agent_profile(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<CreateProfileReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let cid = PublicId::parse(IdKind::AgentConfig, &req.config)?;
    let prof = app
        .agent_runtime
        .create_agent_profile(&ctx, oid, pid, &req.name, &req.description, cid)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"agent_profile": prof})),
    ))
}

async fn get_agent_profile(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, prof_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_AGENT_PROFILE,
        &prof_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "agent profile not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"agent_profile": rec.payload})))
}

#[derive(Deserialize, Default)]
struct PatchAgentProfileReq {
    name: Option<String>,
    description: Option<String>,
}

async fn patch_agent_profile(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, prof_id)): Path<(String, String, String)>,
    body: Option<Json<PatchAgentProfileReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut rec = get_scoped_resource(
        &app,
        KIND_AGENT_PROFILE,
        &prof_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "agent profile not found",
    )
    .await?;
    let mut profile: AgentProfile =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if let Some(ref name) = req.name {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(ApiError(DomainError::validation(
                "agent profile name cannot be empty",
            )));
        }
        profile.name = trimmed.to_owned();
        rec.name = Some(profile.name.clone());
    }
    if let Some(desc) = req.description {
        profile.description = desc;
    }
    let now = app.deps.clock.now();
    profile.updated_at = now;
    rec.payload =
        serde_json::to_value(&profile).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = now;
    app.deps.resources.upsert(rec).await?;
    Ok(Json(serde_json::json!({"agent_profile": profile})))
}

async fn delete_agent_profile(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, prof_id)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_AGENT_PROFILE,
        &prof_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "agent profile not found",
    )
    .await?;
    app.deps
        .resources
        .soft_delete(KIND_AGENT_PROFILE, &prof_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_profile_usage(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, prof_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let prf = PublicId::parse(IdKind::AgentProfile, &prof_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let _ = get_scoped_resource(
        &app,
        KIND_AGENT_PROFILE,
        &prf.encode(),
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "agent profile not found",
    )
    .await?;
    let usage = app
        .platform
        .usage_summary_filtered(&ctx, oid, Some(pid), Some(prf), None)
        .await?;
    Ok(Json(usage))
}

#[derive(Deserialize)]
struct AdvanceProfileConfigReq {
    expected_current_config_id: String,
    config: String,
}

async fn advance_profile_config(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, prof_id)): Path<(String, String, String)>,
    Json(req): Json<AdvanceProfileConfigReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let prf = PublicId::parse(IdKind::AgentProfile, &prof_id)?;
    let exp = PublicId::parse(IdKind::AgentConfig, &req.expected_current_config_id)?;
    let new_cfg = PublicId::parse(IdKind::AgentConfig, &req.config)?;
    let prof = app
        .agent_runtime
        .advance_profile_config(&ctx, oid, pid, prf, exp, new_cfg)
        .await?;
    Ok(Json(serde_json::json!({"agent_profile": prof})))
}

// ---- Agents ----

#[derive(Deserialize)]
struct LaunchAgentReq {
    config: String,
    profile_id: Option<String>,
    name: Option<String>,
    message: Option<String>,
    sandbox_mode: Option<SandboxIsolationMode>,
    #[serde(default)]
    sync: bool,
}

async fn list_project_agents(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_AGENT,
            Some(&oid.encode()),
            Some(&pid.encode()),
            None,
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"agents": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn launch_agent(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<LaunchAgentReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let cid = PublicId::parse(IdKind::AgentConfig, &req.config)?;
    let prf = req
        .profile_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::AgentProfile, s))
        .transpose()?;
    let (agent, summary) = app
        .agent_runtime
        .launch_agent(
            &ctx,
            oid,
            pid,
            cid,
            prf,
            req.name,
            req.message,
            req.sandbox_mode,
            req.sync,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"agent": agent, "turn_summary": summary})),
    ))
}

async fn get_agent(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    let a = app.agent_runtime.get_agent(&ctx, oid, pid, aid).await?;
    Ok(Json(serde_json::json!({"agent": a})))
}

async fn get_agent_usage(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    let usage = app
        .platform
        .usage_summary(&ctx, oid, Some(pid), Some(aid))
        .await?;
    Ok(Json(usage))
}

async fn archive_agent(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    let a = app.agent_runtime.archive_agent(&ctx, oid, pid, aid).await?;
    Ok(Json(serde_json::json!({"agent": a})))
}

#[derive(Deserialize)]
struct UpdateLiveConfigReq {
    source: serde_json::Value,
    #[serde(default = "default_yaml_fmt")]
    source_format: ConfigSourceFormat,
    expected_current_config_id: Option<String>,
}

async fn update_agent_config_live(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id)): Path<(String, String, String)>,
    Json(req): Json<UpdateLiveConfigReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    let exp = req
        .expected_current_config_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::AgentConfig, s))
        .transpose()?;
    let source_str = match req.source {
        serde_json::Value::String(s) => s,
        other => {
            serde_json::to_string(&other).map_err(|e| DomainError::validation(e.to_string()))?
        }
    };
    let (cfg, ev) = app
        .agent_runtime
        .update_agent_config_live(&ctx, oid, pid, aid, &source_str, req.source_format, exp)
        .await?;
    Ok(Json(serde_json::json!({
        "agent_config": cfg,
        "event_id": ev.id.encode(),
    })))
}

async fn cancel_agent(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    let affected = app.agent_runtime.cancel_agent(&ctx, oid, pid, aid).await?;
    Ok(Json(serde_json::json!({"affected": affected})))
}

#[derive(Deserialize)]
struct CreateInputReq {
    #[serde(default)]
    content_blocks: Vec<ContentBlock>,
    message: Option<String>,
    #[serde(default = "default_delivery")]
    delivery_mode: AgentInputDeliveryMode,
    #[serde(default)]
    sync: bool,
}
fn default_delivery() -> AgentInputDeliveryMode {
    AgentInputDeliveryMode::Queued
}

async fn create_agent_input(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id)): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(req): Json<CreateInputReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    let mut blocks = req.content_blocks;
    if blocks.is_empty()
        && let Some(msg) = req.message
    {
        blocks.push(ContentBlock::Text {
            text: msg,
            metadata: None,
        });
    }
    let idem = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let (input, summary) = app
        .agent_runtime
        .send_input(
            &ctx,
            oid,
            pid,
            aid,
            blocks,
            req.delivery_mode,
            idem,
            req.sync,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"agent_input": input, "turn_summary": summary})),
    ))
}

async fn get_input_backlog(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_AGENT_INPUT,
            Some(&oid.encode()),
            Some(&pid.encode()),
            Some(&agent_id),
            false,
        )
        .await?;
    let mut parsed: Vec<AgentInputRecord> = rows
        .into_iter()
        .filter_map(|r| serde_json::from_value::<AgentInputRecord>(r.payload).ok())
        .collect();
    parsed.sort_by_key(|i| {
        (
            i.delivery_mode != AgentInputDeliveryMode::Steering,
            i.backlog_order,
            i.created_at,
        )
    });
    Ok(Json(serde_json::json!({"inputs": parsed})))
}

async fn cancel_agent_input(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id, input_id)): Path<(String, String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    let _ = get_scoped_resource(
        &app,
        KIND_AGENT_INPUT,
        &input_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        Some(&agent_id),
        "agent input not found",
    )
    .await?;
    app.deps
        .resources
        .soft_delete(KIND_AGENT_INPUT, &input_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
struct MoveAgentInputReq {
    position: Option<i64>,
    priority: Option<i64>,
    backlog_order: Option<i64>,
    before_input_id: Option<String>,
    after_input_id: Option<String>,
}

async fn move_agent_input(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id, input_id)): Path<(String, String, String, String)>,
    body: Option<Json<MoveAgentInputReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut rec = get_scoped_resource(
        &app,
        KIND_AGENT_INPUT,
        &input_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        Some(&agent_id),
        "agent input not found",
    )
    .await?;
    let mut inp: AgentInputRecord = serde_json::from_value(rec.payload.clone())
        .map_err(|e| DomainError::internal(e.to_string()))?;
    if inp.state != AgentInputState::Received {
        return Err(ApiError(DomainError::new(
            ErrorCode::StateTransitionConflict,
            "only received inputs in backlog can be reordered",
        )));
    }
    let mut target_order = req.backlog_order.or(req.priority).or(req.position);
    if let Some(ref before_id) = req.before_input_id {
        let _ = PublicId::parse(IdKind::AgentInput, before_id)?;
        let before_rec = get_scoped_resource(
            &app,
            KIND_AGENT_INPUT,
            before_id,
            Some(&oid.encode()),
            Some(&pid.encode()),
            Some(&agent_id),
            "target before_input_id not found",
        )
        .await?;
        let before_inp: AgentInputRecord = serde_json::from_value(before_rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if target_order.is_none() {
            target_order = Some(before_inp.backlog_order.saturating_sub(1));
        }
    }
    if let Some(ref after_id) = req.after_input_id {
        let _ = PublicId::parse(IdKind::AgentInput, after_id)?;
        let after_rec = get_scoped_resource(
            &app,
            KIND_AGENT_INPUT,
            after_id,
            Some(&oid.encode()),
            Some(&pid.encode()),
            Some(&agent_id),
            "target after_input_id not found",
        )
        .await?;
        let after_inp: AgentInputRecord = serde_json::from_value(after_rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if target_order.is_none() {
            target_order = Some(after_inp.backlog_order.saturating_add(1));
        }
    }
    inp.backlog_order = target_order.unwrap_or(0);
    let now = app.deps.clock.now();
    rec.payload = serde_json::to_value(&inp).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = now;
    app.deps.resources.upsert(rec).await?;
    Ok(Json(
        serde_json::json!({"agent_input": inp, "status": "moved"}),
    ))
}

async fn promote_input_steering(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id, input_id)): Path<(String, String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    let mut rec = get_scoped_resource(
        &app,
        KIND_AGENT_INPUT,
        &input_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        Some(&agent_id),
        "agent input not found",
    )
    .await?;
    let mut inp: AgentInputRecord = serde_json::from_value(rec.payload.clone())
        .map_err(|e| DomainError::internal(e.to_string()))?;
    if inp.state != AgentInputState::Received {
        return Err(ApiError(DomainError::new(
            ErrorCode::StateTransitionConflict,
            "only received inputs can be promoted to steering",
        )));
    }
    inp.delivery_mode = AgentInputDeliveryMode::Steering;
    rec.payload = serde_json::to_value(&inp).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = app.deps.clock.now();
    app.deps.resources.upsert(rec).await?;
    Ok(Json(
        serde_json::json!({"input_id": input_id, "delivery_mode": "steering", "agent_input": inp}),
    ))
}

async fn demote_input_queued(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id, input_id)): Path<(String, String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    let mut rec = get_scoped_resource(
        &app,
        KIND_AGENT_INPUT,
        &input_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        Some(&agent_id),
        "agent input not found",
    )
    .await?;
    let mut inp: AgentInputRecord = serde_json::from_value(rec.payload.clone())
        .map_err(|e| DomainError::internal(e.to_string()))?;
    if inp.state != AgentInputState::Received {
        return Err(ApiError(DomainError::new(
            ErrorCode::StateTransitionConflict,
            "only received inputs can be demoted to queued",
        )));
    }
    inp.delivery_mode = AgentInputDeliveryMode::Queued;
    rec.payload = serde_json::to_value(&inp).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = app.deps.clock.now();
    app.deps.resources.upsert(rec).await?;
    Ok(Json(
        serde_json::json!({"input_id": input_id, "delivery_mode": "queued", "agent_input": inp}),
    ))
}

#[derive(Deserialize)]
struct ListEventsQuery {
    after_sequence: Option<i64>,
    limit: Option<usize>,
}

async fn list_agent_events(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id)): Path<(String, String, String)>,
    Query(q): Query<ListEventsQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    let _ = app.agent_runtime.get_agent(&ctx, oid, pid, aid).await?;
    let events = app
        .deps
        .events
        .list_events(aid, q.after_sequence.unwrap_or(0), q.limit.unwrap_or(200))
        .await?;
    Ok(Json(serde_json::json!({"events": events})))
}

async fn list_agent_turns(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    let _ = app.agent_runtime.get_agent(&ctx, oid, pid, aid).await?;
    let events = list_all_agent_events(&app, aid).await?;
    let mut seen: BTreeMap<
        String,
        (
            i64,
            chrono::DateTime<chrono::Utc>,
            chrono::DateTime<chrono::Utc>,
            usize,
        ),
    > = BTreeMap::new();
    for ev in events {
        let tid_s = ev.turn_id.encode();
        seen.entry(tid_s)
            .and_modify(|e| {
                if ev.created_at > e.2 {
                    e.2 = ev.created_at;
                }
                e.3 += 1;
            })
            .or_insert((ev.turn_sequence, ev.created_at, ev.created_at, 1));
    }
    let mut turns: Vec<serde_json::Value> = seen
        .into_iter()
        .map(|(id, (seq, started_at, ended_at, event_count))| {
            serde_json::json!({
                "id": id,
                "turn_sequence": seq,
                "started_at": started_at,
                "ended_at": ended_at,
                "event_count": event_count,
            })
        })
        .collect();
    turns.sort_by_key(|v| {
        v.get("turn_sequence")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0)
    });
    Ok(Json(serde_json::json!({"turns": turns})))
}

async fn list_turn_events(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id, turn_id)): Path<(String, String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    let tid = PublicId::parse(IdKind::AgentTurn, &turn_id)?;
    let _ = app.agent_runtime.get_agent(&ctx, oid, pid, aid).await?;
    let events = app.deps.events.list_turn_events(aid, tid).await?;
    Ok(Json(serde_json::json!({"events": events})))
}

fn otlp_str_attr(key: &str, val: impl Into<String>) -> serde_json::Value {
    serde_json::json!({ "key": key, "value": { "stringValue": val.into() } })
}

fn otlp_int_attr(key: &str, val: i64) -> serde_json::Value {
    serde_json::json!({ "key": key, "value": { "intValue": val.to_string() } })
}

async fn get_turn_trace(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id, turn_id)): Path<(String, String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    let tid = PublicId::parse(IdKind::AgentTurn, &turn_id)?;
    let _ = app.agent_runtime.get_agent(&ctx, oid, pid, aid).await?;
    let events = app.deps.events.list_turn_events(aid, tid).await?;

    let trace_id = hex::encode(tid.uuid().as_bytes());
    let root_span_id = hex::encode(&tid.uuid().as_bytes()[..8]);

    // Map tool_call_id -> tool_name from ModelOutput content blocks so ToolResult spans carry `tool.name`.
    let mut tool_names_by_id: BTreeMap<String, String> = BTreeMap::new();
    for ev in &events {
        if let AgentEventPayload::ModelOutput { content_blocks, .. } = &ev.payload {
            for blk in content_blocks {
                if let ContentBlock::ToolCall {
                    tool_call_id, name, ..
                } = blk
                {
                    tool_names_by_id.insert(tool_call_id.encode(), name.clone());
                }
            }
        }
    }

    let mut spans = Vec::with_capacity(events.len() + 1);
    if let (Some(first), Some(last)) = (events.first(), events.last()) {
        let start_ns = first.created_at.timestamp_nanos_opt().unwrap_or(0);
        let end_ns = last
            .created_at
            .timestamp_nanos_opt()
            .unwrap_or(start_ns)
            .max(start_ns);
        spans.push(serde_json::json!({
            "traceId": trace_id,
            "spanId": root_span_id,
            "name": "cobordum.agent.turn",
            "kind": 1,
            "startTimeUnixNano": start_ns.to_string(),
            "endTimeUnixNano": end_ns.to_string(),
            "attributes": [
                otlp_str_attr("cobordum.org.id", oid.encode()),
                otlp_str_attr("cobordum.project.id", pid.encode()),
                otlp_str_attr("cobordum.agent.id", aid.encode()),
                otlp_str_attr("cobordum.turn.id", tid.encode()),
                otlp_int_attr("cobordum.turn.sequence", first.turn_sequence),
            ],
        }));
    }

    for (idx, ev) in events.iter().enumerate() {
        let start_ns = ev.created_at.timestamp_nanos_opt().unwrap_or(0);
        let end_ns = events
            .get(idx + 1)
            .and_then(|next| next.created_at.timestamp_nanos_opt())
            .unwrap_or(start_ns)
            .max(start_ns);
        let mut attrs = vec![
            otlp_str_attr("cobordum.event.id", ev.id.encode()),
            otlp_str_attr("cobordum.event.kind", format!("{:?}", ev.event_kind)),
            otlp_int_attr("cobordum.event.sequence", ev.sequence),
            otlp_str_attr("cobordum.agent.id", ev.agent_id.encode()),
        ];

        let span_name = match &ev.payload {
            AgentEventPayload::AgentInput {
                agent_input_id,
                input_kind,
                ..
            } => {
                attrs.push(otlp_str_attr("cobordum.input.id", agent_input_id.encode()));
                attrs.push(otlp_str_attr(
                    "cobordum.input.kind",
                    format!("{input_kind:?}"),
                ));
                "agent.input".to_owned()
            }
            AgentEventPayload::ModelOutput {
                stop_reason,
                content_blocks,
                usage,
                ..
            } => {
                attrs.push(otlp_str_attr("gen_ai.operation.name", "chat"));
                attrs.push(otlp_str_attr(
                    "gen_ai.response.finish_reason",
                    format!("{stop_reason:?}"),
                ));
                if let Some(u) = usage {
                    attrs.push(otlp_int_attr(
                        "gen_ai.usage.input_tokens",
                        i64::try_from(u.input_tokens_total).unwrap_or(i64::MAX),
                    ));
                    attrs.push(otlp_int_attr(
                        "gen_ai.usage.output_tokens",
                        i64::try_from(u.output_tokens_total).unwrap_or(i64::MAX),
                    ));
                    if let Some(cr) = u.cache_read_input_tokens {
                        attrs.push(otlp_int_attr(
                            "gen_ai.usage.cache_read_input_tokens",
                            i64::try_from(cr).unwrap_or(i64::MAX),
                        ));
                    }
                    if let Some(cw) = u.cache_write_input_tokens {
                        attrs.push(otlp_int_attr(
                            "gen_ai.usage.cache_creation_input_tokens",
                            i64::try_from(cw).unwrap_or(i64::MAX),
                        ));
                    }
                }
                let called_tools: Vec<&str> = content_blocks
                    .iter()
                    .filter_map(|b| match b {
                        ContentBlock::ToolCall { name, .. } => Some(name.as_str()),
                        _ => None,
                    })
                    .collect();
                if let Some(first_tool) = called_tools.first() {
                    attrs.push(otlp_str_attr("tool.name", *first_tool));
                }
                "gen_ai.chat".to_owned()
            }
            AgentEventPayload::ToolResult {
                tool_call_id,
                outcome,
                ..
            } => {
                let tc_enc = tool_call_id.encode();
                attrs.push(otlp_str_attr("tool.call_id", tc_enc.clone()));
                attrs.push(otlp_str_attr("tool.outcome", format!("{outcome:?}")));
                if let Some(tname) = tool_names_by_id.get(&tc_enc) {
                    attrs.push(otlp_str_attr("tool.name", tname.clone()));
                }
                "tool.execute".to_owned()
            }
            AgentEventPayload::ContextCheckpoint {
                summarized_through_event_sequence,
                ..
            } => {
                attrs.push(otlp_int_attr(
                    "cobordum.checkpoint.through_sequence",
                    *summarized_through_event_sequence,
                ));
                "context.checkpoint".to_owned()
            }
        };

        spans.push(serde_json::json!({
            "traceId": trace_id,
            "spanId": hex::encode(&ev.id.uuid().as_bytes()[..8]),
            "parentSpanId": root_span_id,
            "name": span_name,
            "kind": match ev.event_kind {
                AgentEventKind::ModelOutput => 3, // CLIENT
                _ => 1, // INTERNAL
            },
            "startTimeUnixNano": start_ns.to_string(),
            "endTimeUnixNano": end_ns.to_string(),
            "attributes": attrs,
        }));
    }

    Ok(Json(serde_json::json!({
        "resourceSpans": [{
            "resource": {"attributes": [
                otlp_str_attr("service.name", "cobordum"),
                otlp_str_attr("service.version", env!("CARGO_PKG_VERSION")),
            ]},
            "scopeSpans": [{
                "scope": {"name": "cobordum.agent.runtime"},
                "spans": spans,
            }]
        }]
    })))
}

async fn list_project_tool_calls(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_TOOL_CALL,
            Some(&oid.encode()),
            Some(&pid.encode()),
            None,
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"tool_calls": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn list_agent_tool_calls(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_TOOL_CALL,
            Some(&oid.encode()),
            Some(&pid.encode()),
            Some(&agent_id),
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"tool_calls": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn get_tool_call(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id, tc_id)): Path<(String, String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_TOOL_CALL,
        &tc_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        Some(&agent_id),
        "tool call not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"tool_call": rec.payload})))
}

#[derive(Deserialize)]
struct SubmitToolResultReq {
    outcome: ToolCallOutcome,
    content_blocks: Vec<ContentBlock>,
}

async fn submit_tool_call_result(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id, tc_id)): Path<(String, String, String, String)>,
    Json(req): Json<SubmitToolResultReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    let tid = PublicId::parse(IdKind::ToolCall, &tc_id)?;
    let tc = app
        .agent_runtime
        .submit_custom_tool_result(&ctx, oid, pid, aid, tid, req.outcome, req.content_blocks)
        .await?;
    Ok(Json(serde_json::json!({"tool_call": tc})))
}

async fn list_project_interactions(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentRead)?;
    let _ = get_scoped_resource(
        &app,
        KIND_PROJECT,
        &pid.encode(),
        Some(&oid.encode()),
        None,
        None,
        "project not found",
    )
    .await?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_INTERACTION,
            Some(&oid.encode()),
            Some(&pid.encode()),
            None,
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"interactions": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn list_agent_interactions(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    let _ = app.agent_runtime.get_agent(&ctx, oid, pid, aid).await?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_INTERACTION,
            Some(&oid.encode()),
            Some(&pid.encode()),
            Some(&agent_id),
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"interactions": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn resolve_interaction(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id, int_id)): Path<(String, String, String, String)>,
    Json(req): Json<InteractionResolution>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    let iid = PublicId::parse(IdKind::AgentInteraction, &int_id)?;
    let resolved = app
        .agent_runtime
        .resolve_interaction(&ctx, oid, pid, aid, iid, req)
        .await?;
    Ok(Json(serde_json::json!({"interaction": resolved})))
}

async fn get_artifact(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id, art_id)): Path<(String, String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_ARTIFACT,
        &art_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        Some(&agent_id),
        "artifact not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"artifact": rec.payload})))
}

async fn get_artifact_content(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id, art_id)): Path<(String, String, String, String)>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentRead)?;
    let _ = get_scoped_resource(
        &app,
        KIND_ARTIFACT,
        &art_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        Some(&agent_id),
        "artifact not found",
    )
    .await?;
    let (bytes, digest) = app
        .deps
        .blobs
        .get_blob(&format!("artifacts/{art_id}"))
        .await?
        .ok_or_else(|| DomainError::not_found("artifact content not found"))?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&digest) {
        headers.insert(header::ETAG, v);
    }
    Ok((StatusCode::OK, headers, bytes))
}

// ==================== MACHINES, POOLS & DAEMON ENDPOINTS ====================

async fn list_org_machines(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rows = app
        .deps
        .resources
        .list(KIND_MACHINE, Some(&oid.encode()), None, None, false)
        .await?;
    Ok(Json(
        serde_json::json!({"machines": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_machine(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<NameReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let (machine, token_id, raw_token) = app
        .platform
        .create_machine_and_daemon_token(&ctx, oid, &req.name)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "machine": machine,
            "daemon_token_id": token_id.encode(),
            "daemon_token": raw_token,
        })),
    ))
}

async fn get_machine(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, machine_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_MACHINE,
        &machine_id,
        Some(&oid.encode()),
        None,
        None,
        "machine not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"machine": rec.payload})))
}

#[derive(Deserialize, Default)]
struct PatchMachineReq {
    name: Option<String>,
    observed_platform: Option<serde_json::Value>,
}

async fn patch_machine(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, machine_id)): Path<(String, String)>,
    body: Option<Json<PatchMachineReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::MachineManage)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut rec = get_scoped_resource(
        &app,
        KIND_MACHINE,
        &machine_id,
        Some(&oid.encode()),
        None,
        None,
        "machine not found",
    )
    .await?;
    let mut machine: Machine =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if let Some(ref name) = req.name {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(ApiError(DomainError::validation(
                "machine name cannot be empty",
            )));
        }
        machine.name = trimmed.to_owned();
        rec.name = Some(machine.name.clone());
    }
    if let Some(plat) = req.observed_platform {
        machine.observed_platform = Some(plat);
    }
    let now = app.deps.clock.now();
    machine.updated_at = now;
    rec.payload =
        serde_json::to_value(&machine).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = now;
    app.deps.resources.upsert(rec).await?;
    Ok(Json(serde_json::json!({"machine": machine})))
}

async fn delete_machine(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, machine_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::MachineManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_MACHINE,
        &machine_id,
        Some(&oid.encode()),
        None,
        None,
        "machine not found",
    )
    .await?;
    app.deps
        .resources
        .soft_delete(KIND_MACHINE, &machine_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_daemon_tokens(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, machine_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::MachineManage)?;
    let rows = app
        .deps
        .resources
        .list(
            cobordum_app::auth_org_service::KIND_DAEMON_TOKEN,
            Some(&oid.encode()),
            None,
            Some(&machine_id),
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"tokens": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_daemon_token(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, machine_id)): Path<(String, String)>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let mid = PublicId::parse(IdKind::Machine, &machine_id)?;
    let (tid, raw) = app
        .platform
        .mint_daemon_token(&ctx, oid, mid, "api")
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"id": tid.encode(), "token": raw})),
    ))
}

async fn revoke_daemon_token(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, machine_id, token_id)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::MachineManage)?;
    let _ = get_scoped_resource(
        &app,
        cobordum_app::auth_org_service::KIND_DAEMON_TOKEN,
        &token_id,
        Some(&oid.encode()),
        None,
        Some(&machine_id),
        "daemon token not found",
    )
    .await?;
    app.deps
        .resources
        .soft_delete(cobordum_app::auth_org_service::KIND_DAEMON_TOKEN, &token_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_project_machines(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let grants = app
        .deps
        .resources
        .list(
            KIND_MACHINE_GRANT,
            Some(&oid.encode()),
            Some(&pid.encode()),
            None,
            false,
        )
        .await?;
    let granted_ids: std::collections::BTreeSet<String> = grants
        .into_iter()
        .filter_map(|g| {
            g.payload
                .get("machine_id")
                .or_else(|| g.payload.get("resource_id"))
                .or_else(|| g.payload.pointer("/spec/machine_id"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .or(g.parent_id)
        })
        .collect();
    let rows = app
        .deps
        .resources
        .list(KIND_MACHINE, Some(&oid.encode()), None, None, false)
        .await?;
    let visible: Vec<serde_json::Value> = rows
        .into_iter()
        .filter(|r| granted_ids.contains(&r.id))
        .map(|r| r.payload)
        .collect();
    Ok(Json(serde_json::json!({"machines": visible})))
}

async fn list_machine_grants(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_MACHINE_GRANT,
            Some(&oid.encode()),
            Some(&pid.encode()),
            None,
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"machine_grants": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

#[derive(Deserialize)]
struct CreateMachineGrantReq {
    machine_id: String,
    notes: Option<String>,
}

async fn create_machine_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<CreateMachineGrantReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let mid = PublicId::parse(IdKind::Machine, &req.machine_id)?;
    let rec = app
        .platform
        .create_grant(
            &ctx,
            oid,
            pid,
            KIND_MACHINE_GRANT,
            mid,
            serde_json::json!({
                "machine_id": mid.encode(),
                "notes": req.notes,
            }),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"machine_grant": rec.payload})),
    ))
}

async fn get_machine_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, grant_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_MACHINE_GRANT,
        &grant_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "machine grant not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"machine_grant": rec.payload})))
}

async fn delete_machine_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, grant_id)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_MACHINE_GRANT,
        &grant_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "machine grant not found",
    )
    .await?;
    app.deps
        .resources
        .hard_delete(KIND_MACHINE_GRANT, &grant_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CreatePoolReq {
    name: String,
    provider: SandboxProviderKind,
    #[serde(default)]
    provider_config: serde_json::Value,
    provider_auth_secret_id: Option<String>,
}

async fn list_machine_pools(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rows = app
        .deps
        .resources
        .list(KIND_MACHINE_POOL, Some(&oid.encode()), None, None, false)
        .await?;
    Ok(Json(
        serde_json::json!({"machine_pools": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_machine_pool(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<CreatePoolReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let sec = req
        .provider_auth_secret_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::Secret, s))
        .transpose()?;
    let pool = app
        .platform
        .create_machine_pool(&ctx, oid, &req.name, req.provider, req.provider_config, sec)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"machine_pool": pool})),
    ))
}

async fn check_pool_connection(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<CreatePoolReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::MachineManage)?;
    if req.provider == SandboxProviderKind::Docker && !app.deps.config.docker_pools_enabled {
        return Err(ApiError(DomainError::forbidden(
            "docker pools are disabled (set COBORDUM_DOCKER_POOLS_ENABLED=1)",
        )));
    }
    if let Some(ep) = req
        .provider_config
        .get("base_url")
        .or_else(|| req.provider_config.get("endpoint_url"))
        .and_then(serde_json::Value::as_str)
    {
        app.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(ep, "machine_pool")?;
    }
    let creds_val = if let Some(ref sec_s) = req.provider_auth_secret_id {
        let sec_id = PublicId::parse(IdKind::Secret, sec_s)?;
        let _ = verify_org_owned_secret(&app, oid, sec_id).await?;
        let decrypted = app
            .secret_skill_memory
            .decrypt_secret_internal(oid, sec_id)
            .await?;
        Some(serde_json::to_value(&decrypted).map_err(|e| DomainError::internal(e.to_string()))?)
    } else {
        None
    };
    app.deps
        .machine_provider
        .check_connection(req.provider, &req.provider_config, creds_val.as_ref())
        .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}

async fn get_machine_pool(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, pool_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_MACHINE_POOL,
        &pool_id,
        Some(&oid.encode()),
        None,
        None,
        "machine pool not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"machine_pool": rec.payload})))
}

#[derive(Deserialize, Default)]
struct PatchMachinePoolReq {
    name: Option<String>,
    provider: Option<SandboxProviderKind>,
    provider_config: Option<serde_json::Value>,
    provider_auth_secret_id: Option<String>,
    default_cpu: Option<u32>,
    default_memory_mb: Option<u32>,
    max_cpu: Option<u32>,
    max_memory_mb: Option<u32>,
}

async fn update_machine_pool(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, pool_id)): Path<(String, String)>,
    body: Option<Json<PatchMachinePoolReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::MachineManage)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut rec = get_scoped_resource(
        &app,
        KIND_MACHINE_POOL,
        &pool_id,
        Some(&oid.encode()),
        None,
        None,
        "machine pool not found",
    )
    .await?;
    let mut pool: MachinePool =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if let Some(ref name) = req.name {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(ApiError(DomainError::validation(
                "machine pool name cannot be empty",
            )));
        }
        pool.name = trimmed.to_owned();
        rec.name = Some(pool.name.clone());
    }
    if let Some(prov) = req.provider {
        pool.provider = prov;
    }
    if pool.provider == SandboxProviderKind::Docker && !app.deps.config.docker_pools_enabled {
        return Err(ApiError(DomainError::forbidden(
            "docker pools are disabled (set COBORDUM_DOCKER_POOLS_ENABLED=1)",
        )));
    }
    if let Some(cfg) = req.provider_config {
        if let Some(ep) = cfg
            .get("base_url")
            .or_else(|| cfg.get("endpoint_url"))
            .and_then(serde_json::Value::as_str)
        {
            app.deps
                .config
                .ssrf_policy
                .validate_endpoint_url(ep, "machine_pool")?;
        }
        pool.provider_config = cfg;
    }
    if let Some(ref sec_s) = req.provider_auth_secret_id {
        let sec_id = PublicId::parse(IdKind::Secret, sec_s)?;
        let _ = verify_org_owned_secret(&app, oid, sec_id).await?;
        pool.provider_auth_secret_id = Some(sec_id);
    }
    if let Some(v) = req.default_cpu {
        pool.default_cpu = Some(v);
    }
    if let Some(v) = req.default_memory_mb {
        pool.default_memory_mb = Some(v);
    }
    if let Some(v) = req.max_cpu {
        pool.max_cpu = Some(v);
    }
    if let Some(v) = req.max_memory_mb {
        pool.max_memory_mb = Some(v);
    }
    let now = app.deps.clock.now();
    pool.updated_at = now;
    rec.payload = serde_json::to_value(&pool).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = now;
    app.deps.resources.upsert(rec).await?;
    Ok(Json(serde_json::json!({"machine_pool": pool})))
}

async fn delete_machine_pool(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, pool_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::MachineManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_MACHINE_POOL,
        &pool_id,
        Some(&oid.encode()),
        None,
        None,
        "machine pool not found",
    )
    .await?;
    app.deps
        .resources
        .soft_delete(KIND_MACHINE_POOL, &pool_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_pool_grants(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_POOL_GRANT,
            Some(&oid.encode()),
            Some(&pid.encode()),
            None,
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"machine_pool_grants": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

#[derive(Deserialize)]
struct CreatePoolGrantReq {
    machine_pool_id: String,
    #[serde(default = "default_true")]
    enabled: bool,
    max_machines: Option<u32>,
    max_cpu: Option<u32>,
    max_memory_mb: Option<u32>,
    notes: Option<String>,
}

async fn create_pool_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<CreatePoolGrantReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let pool_id = PublicId::parse(IdKind::MachinePool, &req.machine_pool_id)?;
    let rec = app
        .platform
        .create_grant(
            &ctx,
            oid,
            pid,
            KIND_POOL_GRANT,
            pool_id,
            serde_json::json!({
                "machine_pool_id": pool_id.encode(),
                "enabled": req.enabled,
                "max_machines": req.max_machines,
                "max_cpu": req.max_cpu,
                "max_memory_mb": req.max_memory_mb,
                "notes": req.notes,
            }),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"machine_pool_grant": rec.payload})),
    ))
}

async fn get_pool_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, grant_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_POOL_GRANT,
        &grant_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "pool grant not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"machine_pool_grant": rec.payload})))
}

#[derive(Deserialize, Default)]
struct PatchPoolGrantReq {
    enabled: Option<bool>,
    max_machines: Option<u32>,
    max_cpu: Option<u32>,
    max_memory_mb: Option<u32>,
    notes: Option<String>,
}

async fn patch_pool_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, grant_id)): Path<(String, String, String)>,
    body: Option<Json<PatchPoolGrantReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut rec = get_scoped_resource(
        &app,
        KIND_POOL_GRANT,
        &grant_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "pool grant not found",
    )
    .await?;
    let now = app.deps.clock.now();
    if let Some(obj) = rec.payload.as_object_mut() {
        if let Some(en) = req.enabled {
            obj.insert("enabled".to_owned(), serde_json::json!(en));
            rec.state = Some(if en { "active" } else { "disabled" }.to_owned());
        }
        if let Some(v) = req.max_machines {
            obj.insert("max_machines".to_owned(), serde_json::json!(v));
        }
        if let Some(v) = req.max_cpu {
            obj.insert("max_cpu".to_owned(), serde_json::json!(v));
        }
        if let Some(v) = req.max_memory_mb {
            obj.insert("max_memory_mb".to_owned(), serde_json::json!(v));
        }
        if let Some(notes) = req.notes {
            obj.insert("notes".to_owned(), serde_json::json!(notes));
        }
        obj.insert("updated_at".to_owned(), serde_json::json!(now.to_rfc3339()));
    }
    rec.updated_at = now;
    let out = rec.payload.clone();
    app.deps.resources.upsert(rec).await?;
    Ok(Json(serde_json::json!({"machine_pool_grant": out})))
}

async fn delete_pool_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, grant_id)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_POOL_GRANT,
        &grant_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "pool grant not found",
    )
    .await?;
    app.deps
        .resources
        .hard_delete(KIND_POOL_GRANT, &grant_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn daemon_bootstrap(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
) -> ApiResult<Json<serde_json::Value>> {
    ctx.require_machine_daemon()?;
    let machine_id_s = ctx.principal_id.encode();
    let machine_rec = app
        .deps
        .resources
        .get(KIND_MACHINE, &machine_id_s)
        .await?
        .ok_or_else(|| DomainError::not_found("machine not found"))?;
    let org_id = machine_rec
        .org_id
        .as_deref()
        .and_then(|s| PublicId::parse(IdKind::Organization, s).ok());

    let inst_id = PublicId::new(IdKind::Installation);
    let now = app.deps.clock.now();
    app.deps
        .resources
        .upsert(StoredResource {
            id: inst_id.encode(),
            org_id: machine_rec.org_id.clone(),
            project_id: None,
            parent_id: Some(machine_id_s.clone()),
            kind: KIND_DAEMON_INSTALLATION.to_owned(),
            name: machine_rec.name.clone(),
            state: Some("active".to_owned()),
            payload: serde_json::json!({
                "installation_id": inst_id.encode(),
                "machine_id": machine_id_s,
                "bootstrapped_at": now.to_rfc3339(),
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;

    let _ = app
        .audit
        .record(
            org_id,
            None,
            Some(ctx.principal_id),
            AuditCategory::MachineDaemon,
            "daemon.bootstrapped",
            Some(inst_id.encode()),
            AuditOutcome::Succeeded,
            Some("api"),
            serde_json::json!({"machine_id": machine_id_s}),
        )
        .await;

    let ws_base = app
        .deps
        .config
        .public_api_url
        .trim_end_matches('/')
        .replacen("https://", "wss://", 1)
        .replacen("http://", "ws://", 1);

    Ok(Json(serde_json::json!({
        "installation_id": inst_id.encode(),
        "machine_id": machine_id_s,
        "pqc_public_keys": {
            "signature": {
                "key_id": app.deps.pqc_signer.key_id(),
                "algorithm": app.deps.pqc_signer.algorithm_name(),
                "public_key_bundle_b64": app.deps.pqc_signer.public_key_bundle_b64(),
            },
            "kem": {
                "algorithm": app.deps.pqc_kem.algorithm_name(),
                "public_encapsulation_key_b64": app.deps.pqc_kem.public_encapsulation_key_b64(),
            },
        },
        "heartbeat_interval_seconds": 10,
        "ws_url_template": format!("{ws_base}/daemon/runtimes/{{runtime_id}}/socket"),
    })))
}

#[derive(Deserialize)]
struct DaemonFailureReq {
    runtime_id: Option<String>,
    machine_id: Option<String>,
    code: String,
    message: String,
    #[serde(default)]
    details: serde_json::Value,
}

async fn daemon_report_failure(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Json(req): Json<DaemonFailureReq>,
) -> ApiResult<StatusCode> {
    ctx.require_machine_daemon()?;
    if req.code.trim().is_empty() || req.message.trim().is_empty() {
        return Err(ApiError(DomainError::validation(
            "failure code and message are required",
        )));
    }
    let caller_machine_s = ctx.principal_id.encode();
    if let Some(ref mid) = req.machine_id
        && mid != &caller_machine_s
    {
        return Err(ApiError(DomainError::forbidden(
            "cannot report failure for another machine",
        )));
    }
    if let Some(ref rt_id) = req.runtime_id {
        let _ = get_scoped_resource(
            &app,
            KIND_DAEMON_RUNTIME,
            rt_id,
            None,
            None,
            Some(&caller_machine_s),
            "daemon runtime not found",
        )
        .await?;
    }
    let machine_org = app
        .deps
        .resources
        .get(KIND_MACHINE, &caller_machine_s)
        .await?
        .and_then(|m| m.org_id);
    let org_id = machine_org
        .as_deref()
        .and_then(|s| PublicId::parse(IdKind::Organization, s).ok());

    let failure_id = app.deps.ids.next_uuid().to_string();
    let now = app.deps.clock.now();
    app.deps
        .resources
        .upsert(StoredResource {
            id: failure_id.clone(),
            org_id: machine_org,
            project_id: None,
            parent_id: Some(caller_machine_s.clone()),
            kind: KIND_DAEMON_FAILURE.to_owned(),
            name: Some(req.code.trim().to_owned()),
            state: Some("recorded".to_owned()),
            payload: serde_json::json!({
                "id": failure_id,
                "machine_id": caller_machine_s,
                "runtime_id": req.runtime_id,
                "code": req.code.trim(),
                "message": req.message.trim(),
                "details": req.details,
                "recorded_at": now.to_rfc3339(),
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;

    let _ = app
        .audit
        .record(
            org_id,
            None,
            Some(ctx.principal_id),
            AuditCategory::MachineDaemon,
            "daemon.failure_reported",
            Some(failure_id),
            AuditOutcome::Failed,
            Some("api"),
            serde_json::json!({
                "runtime_id": req.runtime_id,
                "code": req.code.trim(),
                "message": req.message.trim(),
            }),
        )
        .await;

    Ok(StatusCode::NO_CONTENT)
}

async fn daemon_register_runtime(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<Json<serde_json::Value>> {
    ctx.require_machine_daemon()?;
    let instance_id = body
        .get("daemon_instance_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .unwrap_or_else(|| app.deps.ids.next_uuid());
    let observed_platform = body.get("observed_platform").cloned();
    // Mark machine online and persist machine-keyed runtime state
    let _ = app
        .platform
        .register_daemon_runtime(
            &ctx,
            ctx.principal_id,
            instance_id,
            observed_platform.clone(),
        )
        .await?;

    let rt_id = PublicId::new(IdKind::DaemonRuntime);
    // Persist active_runtime_id on the machine-keyed KIND_DAEMON_RUNTIME record so stale runtimes
    // ending on another replica or before WS reconnect cannot clobber a newer healthy runtime.
    set_durable_active_runtime(&app, ctx.principal_id, rt_id).await;
    let now = app.deps.clock.now();
    let mut payload = body;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("runtime_id".to_owned(), serde_json::json!(rt_id.encode()));
        obj.insert(
            "machine_id".to_owned(),
            serde_json::json!(ctx.principal_id.encode()),
        );
        obj.insert(
            "daemon_instance_id".to_owned(),
            serde_json::json!(instance_id),
        );
        obj.insert("state".to_owned(), serde_json::json!("online"));
        obj.insert(
            "last_heartbeat_at".to_owned(),
            serde_json::json!(now.to_rfc3339()),
        );
    }
    app.deps
        .resources
        .upsert(StoredResource {
            id: rt_id.encode(),
            org_id: None,
            project_id: None,
            parent_id: Some(ctx.principal_id.encode()),
            kind: KIND_DAEMON_RUNTIME.to_owned(),
            name: Some(instance_id.to_string()),
            state: Some("online".to_owned()),
            payload,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
    Ok(Json(serde_json::json!({
        "runtime": {
            "id": rt_id.encode(),
            "next_heartbeat_after_ms": 10_000,
        },
        "reconciliation": {},
    })))
}

async fn daemon_end_runtime(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(rt_id): Path<String>,
) -> ApiResult<StatusCode> {
    ctx.require_machine_daemon()?;
    let parsed_rt = PublicId::parse(IdKind::DaemonRuntime, &rt_id)?;
    let _ = get_scoped_resource(
        &app,
        KIND_DAEMON_RUNTIME,
        &parsed_rt.encode(),
        None,
        None,
        Some(&ctx.principal_id.encode()),
        "daemon runtime not found",
    )
    .await?;
    let hub = global_daemon_ws_hub();
    let _was_active = hub.unregister(parsed_rt, ctx.principal_id);
    if is_durable_active_runtime(&app, ctx.principal_id, parsed_rt).await {
        let _ = app
            .platform
            .end_daemon_runtime(&ctx, ctx.principal_id, Some("graceful_end"))
            .await;
    }
    app.deps
        .resources
        .soft_delete(KIND_DAEMON_RUNTIME, &parsed_rt.encode())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn daemon_sleep_runtime(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(rt_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    ctx.require_machine_daemon()?;
    let parsed_rt = PublicId::parse(IdKind::DaemonRuntime, &rt_id)?;
    let machine_id_s = ctx.principal_id.encode();
    let mut rt_rec = get_scoped_resource(
        &app,
        KIND_DAEMON_RUNTIME,
        &parsed_rt.encode(),
        None,
        None,
        Some(&machine_id_s),
        "daemon runtime not found",
    )
    .await?;

    // Check active processes bound to this machine before approving sleep
    let all_procs = app
        .deps
        .resources
        .list(KIND_PROCESS, None, None, None, false)
        .await?;
    let active_processes = all_procs
        .into_iter()
        .filter_map(|r| serde_json::from_value::<ProcessRecord>(r.payload).ok())
        .filter(|p| {
            p.machine_id == ctx.principal_id
                && matches!(
                    p.state,
                    ProcessState::Queued | ProcessState::Starting | ProcessState::Running
                )
        })
        .count();
    if active_processes > 0 {
        return Ok(Json(serde_json::json!({
            "sleep_approved": false,
            "state": "online",
            "active_processes": active_processes,
        })));
    }

    let now = app.deps.clock.now();
    let mut m_rec = app
        .deps
        .resources
        .get(KIND_MACHINE, &machine_id_s)
        .await?
        .ok_or_else(|| DomainError::not_found("machine not found"))?;
    let mut machine: Machine =
        serde_json::from_value(m_rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    machine.status = MachineStatus::Sleeping;
    machine.updated_at = now;
    m_rec.state = Some("sleeping".to_owned());
    m_rec.payload =
        serde_json::to_value(&machine).map_err(|e| DomainError::internal(e.to_string()))?;
    m_rec.updated_at = now;
    app.deps.resources.upsert(m_rec).await?;

    rt_rec.state = Some("sleeping".to_owned());
    rt_rec.updated_at = now;
    if let Some(obj) = rt_rec.payload.as_object_mut() {
        obj.insert("state".to_owned(), serde_json::json!("sleeping"));
        obj.insert("slept_at".to_owned(), serde_json::json!(now.to_rfc3339()));
    }
    app.deps.resources.upsert(rt_rec).await?;

    if let Some(mut mach_rt) = app
        .deps
        .resources
        .get(KIND_DAEMON_RUNTIME, &machine_id_s)
        .await?
    {
        mach_rt.state = Some("sleeping".to_owned());
        mach_rt.updated_at = now;
        if let Some(obj) = mach_rt.payload.as_object_mut() {
            obj.insert("state".to_owned(), serde_json::json!("sleeping"));
        }
        app.deps.resources.upsert(mach_rt).await?;
    }

    let _ = app
        .audit
        .record(
            Some(machine.org_id),
            None,
            Some(ctx.principal_id),
            AuditCategory::MachineDaemon,
            "daemon.runtime_slept",
            Some(parsed_rt.encode()),
            AuditOutcome::Succeeded,
            Some("api"),
            serde_json::json!({"machine_id": machine_id_s}),
        )
        .await;

    Ok(Json(serde_json::json!({
        "sleep_approved": true,
        "state": "sleeping",
    })))
}

async fn daemon_git_credentials(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(proc_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    ctx.require_machine_daemon()?;
    let pid = PublicId::parse(IdKind::Process, &proc_id)?;
    let proc_rec = app
        .deps
        .resources
        .get(KIND_PROCESS, &pid.encode())
        .await?
        .ok_or_else(|| DomainError::not_found("process not found"))?;
    let proc: ProcessRecord = serde_json::from_value(proc_rec.payload)
        .map_err(|e| DomainError::internal(e.to_string()))?;
    if proc.machine_id != ctx.principal_id {
        return Err(ApiError(DomainError::forbidden(
            "process belongs to another machine",
        )));
    }

    let agent = app.agent_runtime.get_agent_internal(proc.agent_id).await?;
    let cfg = app
        .agent_runtime
        .get_agent_config(agent.current_config_id)
        .await?;
    // Strictly require explicit `git_credentials` config block on the agent config
    let Some(git_cfg) = cfg.compiled.definition.git_credentials.as_ref() else {
        return Err(ApiError(DomainError::forbidden(
            "agent config does not grant git credentials",
        )));
    };
    let read_only = git_cfg.read_only;

    let oid_s = proc.org_id.encode();
    let proj_s = proc.project_id.encode();

    // Resolve ONLY the explicitly named connected GitHub integration in the agent's project
    let integrations = app
        .deps
        .resources
        .list(KIND_INTEGRATION, Some(&oid_s), Some(&proj_s), None, false)
        .await?;
    let mut resolved_token: Option<(String, String)> = None;

    for rec in integrations {
        let Ok(itg) = serde_json::from_value::<Integration>(rec.payload) else {
            continue;
        };
        if !itg.enabled || !itg.connected || itg.kind != IntegrationKind::GithubPr {
            continue;
        }
        if itg.name != git_cfg.integration && itg.id.encode() != git_cfg.integration {
            continue;
        }
        if let Some(sec_id) = itg.credential_secret_id
            && let Ok(decrypted) = app
                .secret_skill_memory
                .decrypt_project_accessible_secret(proc.org_id, proc.project_id, sec_id)
                .await
            && let Some(tok) = decrypted
                .get("installation_token")
                .or_else(|| decrypted.get("access_token"))
                .or_else(|| decrypted.get("token"))
                .or_else(|| decrypted.get("value"))
                .filter(|s| !s.trim().is_empty())
        {
            resolved_token = Some(("x-access-token".to_owned(), tok.clone()));
            break;
        }
    }

    let Some((username, password)) = resolved_token else {
        return Err(ApiError(DomainError::forbidden(
            "named GitHub integration has no accessible git credentials",
        )));
    };

    let _ = app
        .audit
        .record(
            Some(proc.org_id),
            Some(proc.project_id),
            Some(ctx.principal_id),
            AuditCategory::MachineDaemon,
            "daemon.git_credentials_issued",
            Some(pid.encode()),
            AuditOutcome::Succeeded,
            Some("api"),
            serde_json::json!({
                "agent_id": proc.agent_id.encode(),
                "integration": git_cfg.integration,
                "read_only": read_only,
            }),
        )
        .await;

    Ok(Json(serde_json::json!({
        "username": username,
        "password": password,
        "read_only": read_only,
    })))
}

#[derive(Deserialize, Default)]
struct SkillArchiveQuery {
    token: Option<String>,
    expires_at: Option<i64>,
    machine_id: Option<String>,
    revision_id: Option<String>,
}

async fn daemon_skill_archive(
    State(app): State<Application>,
    auth_res: Result<AuthPrincipal, ApiError>,
    Path(skill_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<SkillArchiveQuery>,
) -> ApiResult<impl IntoResponse> {
    let sid = PublicId::parse(IdKind::Skill, &skill_id)?;
    let rec = app
        .deps
        .resources
        .get(KIND_SKILL, &sid.encode())
        .await?
        .ok_or_else(|| DomainError::not_found("skill not found"))?;
    let skill: Skill =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;

    let rev_id = if let Some(ref rev_s) = q.revision_id {
        PublicId::parse(IdKind::SkillRevision, rev_s)?
    } else {
        skill.current_revision_id
    };

    let raw_token = q.token.as_deref().or_else(|| {
        headers
            .get("x-skill-download-token")
            .and_then(|v| v.to_str().ok())
    });

    // Support HMAC-signed `?token=...&expires_at=...` (or `?token=<hex>:<expires_at>`) verification
    let mut authorized = false;
    if let Some(tok) = raw_token {
        let (tok_hex, exp_opt) = if let Some((h, e_s)) = tok.split_once(':') {
            (h, e_s.parse::<i64>().ok().or(q.expires_at))
        } else {
            (tok, q.expires_at)
        };
        let Some(exp) = exp_opt else {
            return Err(ApiError(DomainError::unauthorized(
                "missing expires_at for skill download token",
            )));
        };
        let machine_id = if let Ok(ref auth) = auth_res {
            auth.0.require_machine_daemon()?;
            auth.0.principal_id
        } else if let Some(ref mid_s) = q.machine_id {
            PublicId::parse(IdKind::Machine, mid_s)?
        } else {
            return Err(ApiError(DomainError::unauthorized(
                "machine_id or machine daemon auth required with skill download token",
            )));
        };
        app.secret_skill_memory
            .verify_skill_download_token(sid, rev_id, machine_id, tok_hex, exp)?;
        authorized = true;
    }

    // Fallback: authenticated daemon machine org + project grant check
    if !authorized {
        let AuthPrincipal(ctx) = auth_res?;
        ctx.require_machine_daemon()?;
        let machine_id_s = ctx.principal_id.encode();
        let machine_rec = app
            .deps
            .resources
            .get(KIND_MACHINE, &machine_id_s)
            .await?
            .ok_or_else(|| DomainError::not_found("machine not found"))?;
        let machine_org_id = machine_rec
            .org_id
            .as_deref()
            .ok_or_else(|| DomainError::forbidden("machine has no organization scope"))?;
        if skill.org_id.encode() != machine_org_id {
            return Err(ApiError(DomainError::not_found("skill not found")));
        }

        // Verify machine is granted to a project that owns or has a grant for this skill
        let mach_grants = app
            .deps
            .resources
            .list(KIND_MACHINE_GRANT, Some(machine_org_id), None, None, false)
            .await?;
        let machine_project_ids: std::collections::BTreeSet<String> = mach_grants
            .into_iter()
            .filter(|g| {
                g.parent_id.as_deref() == Some(machine_id_s.as_str())
                    || g.payload
                        .get("machine_id")
                        .and_then(serde_json::Value::as_str)
                        == Some(machine_id_s.as_str())
                    || g.payload
                        .pointer("/spec/machine_id")
                        .and_then(serde_json::Value::as_str)
                        == Some(machine_id_s.as_str())
            })
            .filter_map(|g| g.project_id)
            .collect();

        let skill_grants = app
            .deps
            .resources
            .list(
                KIND_SKILL_GRANT,
                Some(machine_org_id),
                None,
                Some(&sid.encode()),
                false,
            )
            .await?;
        let skill_project_ids: std::collections::BTreeSet<String> = skill_grants
            .into_iter()
            .filter_map(|g| g.project_id)
            .collect();

        let has_project_grant = match skill.owner_kind {
            SecretOwnerKind::Project => skill
                .owner_project_id
                .map(|p| machine_project_ids.contains(&p.encode()))
                .unwrap_or(false),
            SecretOwnerKind::Org | SecretOwnerKind::User => {
                !machine_project_ids.is_disjoint(&skill_project_ids)
            }
        };
        if !has_project_grant {
            return Err(ApiError(DomainError::forbidden(
                "skill is not granted to any project accessible by this machine",
            )));
        }
    }

    let blob_key = format!("skills/{}/{}", skill.id.encode(), rev_id.encode());
    let blob = match app.deps.blobs.get_blob(&blob_key).await? {
        Some(b) => Some(b),
        None => app.deps.blobs.get_blob(&skill.archive_digest).await?,
    };
    let (bytes, digest) =
        blob.ok_or_else(|| DomainError::not_found("skill archive blob not found"))?;
    let content_type = if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        "application/gzip"
    } else {
        "application/octet-stream"
    };
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(&digest) {
        resp_headers.insert(header::ETAG, v.clone());
        resp_headers.insert(HeaderName::from_static("x-cobordum-archive-digest"), v);
    }
    Ok((StatusCode::OK, resp_headers, bytes))
}

#[derive(Deserialize, Default)]
struct DaemonFileQuery {
    filename: Option<String>,
    artifact_id: Option<String>,
}

async fn daemon_upload_file(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(proc_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<DaemonFileQuery>,
    body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    ctx.require_machine_daemon()?;
    let pid = PublicId::parse(IdKind::Process, &proc_id)?;
    let proc_rec = app
        .deps
        .resources
        .get(KIND_PROCESS, &pid.encode())
        .await?
        .ok_or_else(|| DomainError::not_found("process not found"))?;
    let proc: ProcessRecord = serde_json::from_value(proc_rec.payload)
        .map_err(|e| DomainError::internal(e.to_string()))?;
    if proc.machine_id != ctx.principal_id {
        return Err(ApiError(DomainError::forbidden(
            "process belongs to another machine",
        )));
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("application/octet-stream");
    let filename = q.filename.or_else(|| {
        headers
            .get("x-cobordum-filename")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    });
    let art = app
        .agent_runtime
        .store_artifact(
            proc.org_id,
            proc.project_id,
            proc.agent_id,
            content_type,
            filename,
            body,
        )
        .await?;
    let now = app.deps.clock.now();
    app.deps
        .resources
        .upsert(StoredResource {
            id: pid.encode(),
            org_id: Some(proc.org_id.encode()),
            project_id: Some(proc.project_id.encode()),
            parent_id: Some(ctx.principal_id.encode()),
            kind: KIND_DAEMON_PROCESS_ARTIFACT.to_owned(),
            name: Some(art.id.encode()),
            state: Some("active".to_owned()),
            payload: serde_json::json!({
                "process_id": pid.encode(),
                "artifact_id": art.id.encode(),
                "content_type": art.content_type,
                "digest": art.digest,
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
    Ok(Json(serde_json::json!({
        "artifact_id": art.id.encode(),
        "path": format!("/artifacts/{}", art.id.encode()),
        "digest": art.digest,
        "size_bytes": art.size_bytes,
    })))
}

async fn daemon_download_file(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(proc_id): Path<String>,
    Query(q): Query<DaemonFileQuery>,
) -> ApiResult<impl IntoResponse> {
    ctx.require_machine_daemon()?;
    let pid = PublicId::parse(IdKind::Process, &proc_id)?;
    let proc_rec = app
        .deps
        .resources
        .get(KIND_PROCESS, &pid.encode())
        .await?
        .ok_or_else(|| DomainError::not_found("process not found"))?;
    let proc: ProcessRecord = serde_json::from_value(proc_rec.payload)
        .map_err(|e| DomainError::internal(e.to_string()))?;
    if proc.machine_id != ctx.principal_id {
        return Err(ApiError(DomainError::forbidden(
            "process belongs to another machine",
        )));
    }
    let art_id = if let Some(ref aid_s) = q.artifact_id {
        let parsed = PublicId::parse(IdKind::Artifact, aid_s)?;
        let _ = get_scoped_resource(
            &app,
            KIND_ARTIFACT,
            &parsed.encode(),
            Some(&proc.org_id.encode()),
            Some(&proc.project_id.encode()),
            Some(&proc.agent_id.encode()),
            "artifact not found",
        )
        .await?;
        parsed
    } else {
        let map_rec = app
            .deps
            .resources
            .get(KIND_DAEMON_PROCESS_ARTIFACT, &pid.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("file not found"))?;
        let aid_s = map_rec
            .payload
            .get("artifact_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::not_found("file not found"))?;
        PublicId::parse(IdKind::Artifact, aid_s)?
    };
    let (bytes, digest) = app
        .deps
        .blobs
        .get_blob(&format!("artifacts/{}", art_id.encode()))
        .await?
        .ok_or_else(|| DomainError::not_found("file not found"))?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&digest) {
        headers.insert("x-cobordum-file-digest", v.clone());
        headers.insert(header::ETAG, v);
    }
    Ok((StatusCode::OK, headers, bytes))
}

// ==================== BUDGETS, USAGE, CRON, WEBHOOKS, OTEL, INTEGRATIONS ====================

#[derive(Deserialize)]
struct CreateBudgetReq {
    scope: BudgetScope,
    project_id: Option<String>,
    agent_profile_id: Option<String>,
    agent_id: Option<String>,
    interval: BudgetInterval,
    amount_usd: String,
}

async fn list_budgets(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let rows = app
        .deps
        .resources
        .list(KIND_BUDGET, Some(&oid.encode()), None, None, false)
        .await?;
    Ok(Json(
        serde_json::json!({"budgets": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_budget(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<CreateBudgetReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = req
        .project_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::Project, s))
        .transpose()?;
    let prf = req
        .agent_profile_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::AgentProfile, s))
        .transpose()?;
    let aid = req
        .agent_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::Agent, s))
        .transpose()?;
    let b = app
        .platform
        .create_budget(
            &ctx,
            oid,
            req.scope,
            pid,
            prf,
            aid,
            req.interval,
            &req.amount_usd,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({"budget": b}))))
}

async fn get_budget(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, budget_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let rec = get_scoped_resource(
        &app,
        KIND_BUDGET,
        &budget_id,
        Some(&oid.encode()),
        None,
        None,
        "budget not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"budget": rec.payload})))
}

#[derive(Deserialize, Default)]
struct PatchBudgetReq {
    amount_usd: Option<String>,
    interval: Option<BudgetInterval>,
}

async fn patch_budget(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, budget_id)): Path<(String, String)>,
    body: Option<Json<PatchBudgetReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut rec = get_scoped_resource(
        &app,
        KIND_BUDGET,
        &budget_id,
        Some(&oid.encode()),
        None,
        None,
        "budget not found",
    )
    .await?;
    let mut budget: Budget =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if let Some(ref amt_s) = req.amount_usd {
        budget.amount_usd = parse_positive_usd(amt_s)?;
    }
    if let Some(iv) = req.interval {
        budget.interval = iv;
    }
    let now = app.deps.clock.now();
    budget.updated_at = now;
    rec.payload =
        serde_json::to_value(&budget).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = now;
    app.deps.resources.upsert(rec).await?;
    Ok(Json(serde_json::json!({"budget": budget})))
}

async fn delete_budget(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, budget_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_BUDGET,
        &budget_id,
        Some(&oid.encode()),
        None,
        None,
        "budget not found",
    )
    .await?;
    app.deps
        .resources
        .soft_delete(KIND_BUDGET, &budget_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_org_usage(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    Ok(Json(
        app.platform.usage_summary(&ctx, oid, None, None).await?,
    ))
}

#[derive(Deserialize)]
struct TimeseriesQuery {
    timezone: Option<String>,
    interval: Option<String>,
    start: Option<chrono::DateTime<chrono::Utc>>,
    end: Option<chrono::DateTime<chrono::Utc>>,
}

async fn get_org_usage_timeseries(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Query(q): Query<TimeseriesQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let tz = q.timezone.as_deref().unwrap_or("UTC");
    let iv = q.interval.as_deref().unwrap_or("day");
    Ok(Json(
        app.platform
            .usage_timeseries_range(&ctx, oid, tz, iv, q.start, q.end)
            .await?,
    ))
}

async fn get_project_usage(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    Ok(Json(
        app.platform
            .usage_summary(&ctx, oid, Some(pid), None)
            .await?,
    ))
}

#[derive(Deserialize)]
struct CreateCronReq {
    name: String,
    schedule: String,
    #[serde(default = "default_utc")]
    timezone: String,
    message_template: String,
    target: CronTriggerTarget,
}
fn default_utc() -> String {
    "UTC".to_owned()
}

async fn list_cron_triggers(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rows = app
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
    Ok(Json(
        serde_json::json!({"cron_triggers": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_cron_trigger(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<CreateCronReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let ct = app
        .platform
        .create_cron_trigger(
            &ctx,
            oid,
            pid,
            &req.name,
            &req.schedule,
            &req.timezone,
            &req.message_template,
            req.target,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"cron_trigger": ct})),
    ))
}

async fn get_cron_trigger(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, cid)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_CRON_TRIGGER,
        &cid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "cron trigger not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"cron_trigger": rec.payload})))
}

#[derive(Deserialize, Default)]
struct PatchCronTriggerReq {
    name: Option<String>,
    schedule: Option<String>,
    timezone: Option<String>,
    message_template: Option<String>,
    enabled: Option<bool>,
}

async fn patch_cron_trigger(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, cid)): Path<(String, String, String)>,
    body: Option<Json<PatchCronTriggerReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut rec = get_scoped_resource(
        &app,
        KIND_CRON_TRIGGER,
        &cid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "cron trigger not found",
    )
    .await?;
    let mut trigger: CronTrigger =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if let Some(ref name) = req.name {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(ApiError(DomainError::validation(
                "cron trigger name cannot be empty",
            )));
        }
        trigger.name = trimmed.to_owned();
        rec.name = Some(trigger.name.clone());
    }
    if let Some(ref sched) = req.schedule {
        trigger.schedule = sched.trim().to_owned();
    }
    if let Some(ref tz) = req.timezone {
        trigger.timezone = tz.trim().to_owned();
    }
    if let Some(tmpl) = req.message_template {
        trigger.message_template = tmpl;
    }
    if let Some(en) = req.enabled {
        trigger.enabled = en;
    }
    let _ = validate_cron_schedule(&trigger.schedule, &trigger.timezone)?;
    let now = app.deps.clock.now();
    let next_fire = next_fire_utc(&trigger.schedule, &trigger.timezone, now)?;
    let _ = render_cron_template(
        &trigger.message_template,
        &trigger.name,
        next_fire,
        trigger.last_fired_at,
        &trigger.timezone,
    )?;
    trigger.next_fire_at = if trigger.enabled {
        Some(next_fire)
    } else {
        None
    };
    trigger.updated_at = now;
    rec.state = Some(
        if trigger.enabled {
            "enabled"
        } else {
            "disabled"
        }
        .to_owned(),
    );
    rec.payload =
        serde_json::to_value(&trigger).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = now;
    app.deps.resources.upsert(rec).await?;
    Ok(Json(serde_json::json!({"cron_trigger": trigger})))
}

async fn delete_cron_trigger(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, cid)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_CRON_TRIGGER,
        &cid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "cron trigger not found",
    )
    .await?;
    app.deps
        .resources
        .soft_delete(KIND_CRON_TRIGGER, &cid)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn run_cron_trigger(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, cid)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    let mut rec = get_scoped_resource(
        &app,
        KIND_CRON_TRIGGER,
        &cid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "cron trigger not found",
    )
    .await?;
    let mut trigger: CronTrigger = serde_json::from_value(rec.payload.clone())
        .map_err(|e| DomainError::internal(e.to_string()))?;
    let now = app.deps.clock.now();
    let rendered = render_cron_template(
        &trigger.message_template,
        &trigger.name,
        now,
        trigger.last_fired_at,
        &trigger.timezone,
    )?;
    let next_fire = next_fire_utc(&trigger.schedule, &trigger.timezone, now)?;

    let response_json = match trigger.target.clone() {
        CronTriggerTarget::Agent {
            agent_id,
            delivery_mode,
        } => {
            let mode = if delivery_mode.eq_ignore_ascii_case("steering") {
                AgentInputDeliveryMode::Steering
            } else {
                AgentInputDeliveryMode::Queued
            };
            let (inp, _) = app
                .agent_runtime
                .send_input(
                    &ctx,
                    oid,
                    pid,
                    agent_id,
                    vec![ContentBlock::Text {
                        text: rendered,
                        metadata: None,
                    }],
                    mode,
                    Some(format!("cron:{}:{}", trigger.id.encode(), now.timestamp())),
                    false,
                )
                .await?;
            serde_json::json!({
                "cron_trigger_id": cid,
                "status": "fired",
                "agent_id": agent_id.encode(),
                "agent_input_id": inp.id.encode(),
                "last_fired_at": now.to_rfc3339(),
                "next_fire_at": next_fire.to_rfc3339(),
            })
        }
        CronTriggerTarget::Profile {
            agent_profile_id,
            agent_name,
        } => {
            let prf_rec = get_scoped_resource(
                &app,
                KIND_AGENT_PROFILE,
                &agent_profile_id.encode(),
                Some(&oid.encode()),
                Some(&pid.encode()),
                None,
                "agent profile not found",
            )
            .await?;
            let profile: AgentProfile = serde_json::from_value(prf_rec.payload)
                .map_err(|e| DomainError::internal(e.to_string()))?;
            let (agent, _) = app
                .agent_runtime
                .launch_agent(
                    &ctx,
                    oid,
                    pid,
                    profile.current_config_id,
                    Some(profile.id),
                    Some(agent_name.unwrap_or_else(|| format!("{}-cron", trigger.name))),
                    Some(rendered),
                    None,
                    false,
                )
                .await?;
            serde_json::json!({
                "cron_trigger_id": cid,
                "status": "fired",
                "agent_id": agent.id.encode(),
                "last_fired_at": now.to_rfc3339(),
                "next_fire_at": next_fire.to_rfc3339(),
            })
        }
        CronTriggerTarget::Integration {
            integration_id,
            agent_profile_id,
            settings,
        } => {
            let itg_rec = get_scoped_resource(
                &app,
                KIND_INTEGRATION,
                &integration_id.encode(),
                Some(&oid.encode()),
                Some(&pid.encode()),
                None,
                "integration not found",
            )
            .await?;
            let itg: Integration = serde_json::from_value(itg_rec.payload)
                .map_err(|e| DomainError::internal(e.to_string()))?;
            if !itg.enabled || !itg.connected {
                return Err(ApiError(DomainError::conflict(
                    "target integration is not connected",
                )));
            }
            let mut webhook_url = itg
                .settings
                .get("webhook_url")
                .or_else(|| itg.settings.get("endpoint_url"))
                .or_else(|| settings.get("webhook_url"))
                .or_else(|| settings.get("endpoint_url"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let mut signing_secret: Option<Vec<u8>> = None;
            if let Some(sec_id) = itg.credential_secret_id
                && let Ok(decrypted) = app
                    .secret_skill_memory
                    .decrypt_project_accessible_secret(oid, pid, sec_id)
                    .await
            {
                if webhook_url.is_none() {
                    webhook_url = decrypted
                        .get("webhook_url")
                        .or_else(|| decrypted.get("endpoint_url"))
                        .cloned();
                }
                signing_secret = decrypted
                    .get("signing_secret")
                    .or_else(|| decrypted.get("webhook_secret"))
                    .map(|s| s.as_bytes().to_vec());
            }
            let target_url = webhook_url.ok_or_else(|| {
                DomainError::validation(
                    "connected integration has no outbound webhook_url configured",
                )
            })?;
            app.deps
                .config
                .ssrf_policy
                .validate_endpoint_url(&target_url, "integration_cron")?;
            let delivery_id = format!("cron_{}_{}", trigger.id.encode(), now.timestamp());
            let body_val = serde_json::json!({
                "event": "cron.triggered",
                "cron_trigger_id": trigger.id.encode(),
                "cron_trigger_name": trigger.name,
                "integration_id": integration_id.encode(),
                "agent_profile_id": agent_profile_id.map(|p| p.encode()),
                "settings": settings,
                "message": rendered,
                "fired_at": now.to_rfc3339(),
            });
            let body_bytes =
                serde_json::to_vec(&body_val).map_err(|e| DomainError::internal(e.to_string()))?;
            let status_code = app
                .deps
                .webhook_delivery
                .send_webhook(
                    &target_url,
                    &delivery_id,
                    now.timestamp(),
                    signing_secret.as_deref(),
                    &body_bytes,
                )
                .await?;
            serde_json::json!({
                "cron_trigger_id": cid,
                "status": "fired",
                "integration_id": integration_id.encode(),
                "delivery_id": delivery_id,
                "delivery_http_status": status_code,
                "rendered_message": rendered,
                "last_fired_at": now.to_rfc3339(),
                "next_fire_at": next_fire.to_rfc3339(),
            })
        }
    };

    // Durably persist last_fired_at & recomputed next_fire_at across all 3 target branches
    trigger.last_fired_at = Some(now);
    trigger.next_fire_at = if trigger.enabled {
        Some(next_fire)
    } else {
        None
    };
    trigger.failure_report = None;
    trigger.updated_at = now;
    rec.payload =
        serde_json::to_value(&trigger).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = now;
    app.deps.resources.upsert(rec).await?;

    Ok(Json(response_json))
}

#[derive(Deserialize)]
struct CreateWebhookReq {
    scope_type: WebhookScopeType,
    agent_profile_id: Option<String>,
    agent_id: Option<String>,
    url: String,
    event_types: Vec<WebhookEventType>,
    signing_secret_id: Option<String>,
}

async fn list_event_webhooks(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_EVENT_WEBHOOK,
            Some(&oid.encode()),
            Some(&pid.encode()),
            None,
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"event_webhooks": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_event_webhook(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<CreateWebhookReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let prf = req
        .agent_profile_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::AgentProfile, s))
        .transpose()?;
    let aid = req
        .agent_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::Agent, s))
        .transpose()?;
    let sec = req
        .signing_secret_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::Secret, s))
        .transpose()?;
    let wh = app
        .platform
        .create_event_webhook(
            &ctx,
            oid,
            pid,
            req.scope_type,
            prf,
            aid,
            &req.url,
            req.event_types,
            sec,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"event_webhook": wh})),
    ))
}

async fn get_event_webhook(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, wid)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_EVENT_WEBHOOK,
        &wid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "event webhook not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"event_webhook": rec.payload})))
}

#[derive(Deserialize, Default)]
struct PatchEventWebhookReq {
    url: Option<String>,
    event_types: Option<Vec<WebhookEventType>>,
    signing_secret_id: Option<String>,
    enabled: Option<bool>,
}

async fn patch_event_webhook(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, wid)): Path<(String, String, String)>,
    body: Option<Json<PatchEventWebhookReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut rec = get_scoped_resource(
        &app,
        KIND_EVENT_WEBHOOK,
        &wid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "event webhook not found",
    )
    .await?;
    let mut wh: EventWebhook =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if let Some(ref url) = req.url {
        app.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(url, "event_webhook")?;
        wh.url = url.clone();
        rec.name = Some(wh.url.clone());
    }
    if let Some(ets) = req.event_types {
        if ets.is_empty() {
            return Err(ApiError(DomainError::validation(
                "event_types must contain at least one event type",
            )));
        }
        wh.event_types = ets;
    }
    if let Some(ref sec_s) = req.signing_secret_id {
        let sec_id = PublicId::parse(IdKind::Secret, sec_s)?;
        let _ = app
            .secret_skill_memory
            .verify_project_secret_access(oid, pid, sec_id)
            .await?;
        wh.signing_secret_id = Some(sec_id);
    }
    if let Some(en) = req.enabled {
        wh.enabled = en;
        rec.state = Some(if en { "enabled" } else { "disabled" }.to_owned());
    }
    let now = app.deps.clock.now();
    wh.updated_at = now;
    rec.payload = serde_json::to_value(&wh).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = now;
    app.deps.resources.upsert(rec).await?;
    Ok(Json(serde_json::json!({"event_webhook": wh})))
}

async fn delete_event_webhook(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, wid)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_EVENT_WEBHOOK,
        &wid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "event webhook not found",
    )
    .await?;
    app.deps
        .resources
        .soft_delete(KIND_EVENT_WEBHOOK, &wid)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CreateOtelReq {
    name: String,
    endpoint_url: String,
    #[serde(default)]
    variant: OtelExporterVariant,
    #[serde(default)]
    encoding: OtelExporterEncoding,
    #[serde(default)]
    auth_kind: OtelAuthKind,
    credential_secret_id: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default = "default_sample_pct")]
    sample_percent: f64,
}
fn default_sample_pct() -> f64 {
    100.0
}

async fn list_project_otel_exporters(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_OTEL_EXPORTER,
            Some(&oid.encode()),
            Some(&pid.encode()),
            None,
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"otel_exporters": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_otel_exporter(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<CreateOtelReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let sec = req
        .credential_secret_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::Secret, s))
        .transpose()?;
    let exp = app
        .platform
        .create_otel_exporter(
            &ctx,
            oid,
            pid,
            &req.name,
            &req.endpoint_url,
            req.variant,
            req.encoding,
            req.auth_kind,
            sec,
            req.headers,
            req.sample_percent,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"otel_exporter": exp})),
    ))
}

async fn get_otel_exporter(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, eid)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_OTEL_EXPORTER,
        &eid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "OTel exporter not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"otel_exporter": rec.payload})))
}

#[derive(Deserialize, Default)]
struct PatchOtelExporterReq {
    name: Option<String>,
    endpoint_url: Option<String>,
    variant: Option<OtelExporterVariant>,
    encoding: Option<OtelExporterEncoding>,
    auth_kind: Option<OtelAuthKind>,
    credential_secret_id: Option<String>,
    headers: Option<BTreeMap<String, String>>,
    sample_percent: Option<f64>,
    enabled: Option<bool>,
}

async fn patch_otel_exporter(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, eid)): Path<(String, String, String)>,
    body: Option<Json<PatchOtelExporterReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut rec = get_scoped_resource(
        &app,
        KIND_OTEL_EXPORTER,
        &eid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "OTel exporter not found",
    )
    .await?;
    let mut exp: OtelExporter =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if let Some(ref name) = req.name {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(ApiError(DomainError::validation(
                "OTel exporter name cannot be empty",
            )));
        }
        exp.name = trimmed.to_owned();
        rec.name = Some(exp.name.clone());
    }
    if let Some(ref url) = req.endpoint_url {
        app.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(url, "otel_exporter")?;
        exp.endpoint_url = url.clone();
    }
    if let Some(v) = req.variant {
        exp.variant = v;
    }
    if let Some(enc) = req.encoding {
        exp.encoding = enc;
    }
    if let Some(ak) = req.auth_kind {
        exp.auth_kind = ak;
    }
    if let Some(ref sec_s) = req.credential_secret_id {
        let sec_id = PublicId::parse(IdKind::Secret, sec_s)?;
        let _ = app
            .secret_skill_memory
            .verify_project_secret_access(oid, pid, sec_id)
            .await?;
        exp.credential_secret_id = Some(sec_id);
    }
    if let Some(hdrs) = req.headers {
        exp.headers = hdrs;
    }
    if let Some(sp) = req.sample_percent {
        exp.sample_percent = sp;
    }
    if let Some(en) = req.enabled {
        exp.enabled = en;
        rec.state = Some(if en { "enabled" } else { "disabled" }.to_owned());
    }
    validate_otel_exporter(exp.variant, exp.encoding, exp.sample_percent, &exp.headers)?;
    let now = app.deps.clock.now();
    exp.updated_at = now;
    rec.payload = serde_json::to_value(&exp).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = now;
    app.deps.resources.upsert(rec).await?;
    Ok(Json(serde_json::json!({"otel_exporter": exp})))
}

async fn delete_otel_exporter(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, eid)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_OTEL_EXPORTER,
        &eid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "OTel exporter not found",
    )
    .await?;
    app.deps
        .resources
        .soft_delete(KIND_OTEL_EXPORTER, &eid)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CreateIntegrationReq {
    name: String,
    kind: IntegrationKind,
    #[serde(default)]
    settings: serde_json::Value,
}

async fn list_integration_definitions(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    Ok(Json(app.platform.integration_definitions()))
}

async fn list_project_integrations(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_INTEGRATION,
            Some(&oid.encode()),
            Some(&pid.encode()),
            None,
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"integrations": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<CreateIntegrationReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let itg = app
        .platform
        .create_integration(&ctx, oid, pid, &req.name, req.kind, req.settings)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"integration": itg})),
    ))
}

async fn get_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_INTEGRATION,
        &iid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "integration not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"integration": rec.payload})))
}

#[derive(Deserialize, Default)]
struct PatchIntegrationReq {
    name: Option<String>,
    enabled: Option<bool>,
    settings: Option<serde_json::Value>,
    credential_secret_id: Option<String>,
}

fn validate_integration_settings_urls(
    app: &Application,
    settings: &serde_json::Value,
) -> DomainResult<()> {
    for key in ["webhook_url", "endpoint_url", "api_base_url"] {
        if let Some(url) = settings.get(key).and_then(serde_json::Value::as_str)
            && !url.trim().is_empty()
        {
            app.deps
                .config
                .ssrf_policy
                .validate_endpoint_url(url, "integration")?;
        }
    }
    Ok(())
}

async fn update_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
    body: Option<Json<PatchIntegrationReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut rec = get_scoped_resource(
        &app,
        KIND_INTEGRATION,
        &iid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "integration not found",
    )
    .await?;
    let mut itg: Integration =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if let Some(ref name) = req.name {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(ApiError(DomainError::validation(
                "integration name cannot be empty",
            )));
        }
        itg.name = trimmed.to_owned();
        rec.name = Some(itg.name.clone());
    }
    if let Some(en) = req.enabled {
        itg.enabled = en;
    }
    if let Some(settings) = req.settings {
        validate_integration_settings_urls(&app, &settings)?;
        if let (Some(dst), Some(src)) = (itg.settings.as_object_mut(), settings.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        } else {
            itg.settings = settings;
        }
    }
    if let Some(ref sec_s) = req.credential_secret_id {
        let sec_id = PublicId::parse(IdKind::Secret, sec_s)?;
        let _ = app
            .secret_skill_memory
            .verify_project_secret_access(oid, pid, sec_id)
            .await?;
        itg.credential_secret_id = Some(sec_id);
    }
    let now = app.deps.clock.now();
    itg.updated_at = now;
    rec.payload = serde_json::to_value(&itg).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = now;
    app.deps.resources.upsert(rec).await?;
    Ok(Json(serde_json::json!({"integration": itg})))
}

async fn delete_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_INTEGRATION,
        &iid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "integration not found",
    )
    .await?;
    app.deps
        .resources
        .soft_delete(KIND_INTEGRATION, &iid)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CreateIntSubReq {
    agent_id: Option<String>,
    agent_profile_id: Option<String>,
    event_kinds: Vec<String>,
    conversation_kind: String,
    conversation_key: String,
}

async fn list_integration_subscriptions(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_INTEGRATION_SUB,
            Some(&oid.encode()),
            Some(&pid.encode()),
            Some(&iid),
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"subscriptions": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_integration_subscription(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
    Json(req): Json<CreateIntSubReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let int_id = PublicId::parse(IdKind::Integration, &iid)?;
    let aid = req
        .agent_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::Agent, s))
        .transpose()?;
    let prf = req
        .agent_profile_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::AgentProfile, s))
        .transpose()?;
    let sub = app
        .platform
        .create_integration_subscription(
            &ctx,
            oid,
            pid,
            int_id,
            aid,
            prf,
            req.event_kinds,
            req.conversation_kind,
            req.conversation_key,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"subscription": sub})),
    ))
}

async fn get_integration_subscription(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid, sid)): Path<(String, String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_INTEGRATION_SUB,
        &sid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        Some(&iid),
        "subscription not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"subscription": rec.payload})))
}

async fn delete_integration_subscription(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid, sid)): Path<(String, String, String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_INTEGRATION_SUB,
        &sid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        Some(&iid),
        "subscription not found",
    )
    .await?;
    app.deps
        .resources
        .hard_delete(KIND_INTEGRATION_SUB, &sid)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
struct SetupIntegrationReq {
    credential_secret_id: Option<String>,
    #[serde(default)]
    credentials: Option<BTreeMap<String, String>>,
    #[serde(default)]
    settings: Option<serde_json::Value>,
    #[serde(default)]
    kind: Option<IntegrationKind>,
    #[serde(default)]
    installation_id: Option<serde_json::Value>,
    #[serde(default)]
    repositories: Option<Vec<serde_json::Value>>,
}

async fn setup_integration_inner(
    app: Application,
    ctx: AuthContext,
    org_id: String,
    project_id: String,
    iid: String,
    expected_kind: Option<IntegrationKind>,
    req: SetupIntegrationReq,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let int_id = PublicId::parse(IdKind::Integration, &iid)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;

    let rec = get_scoped_resource(
        &app,
        KIND_INTEGRATION,
        &int_id.encode(),
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "integration not found",
    )
    .await?;
    let existing: Integration =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;

    if let Some(exp) = expected_kind
        && existing.kind != exp
    {
        return Err(ApiError(DomainError::validation(format!(
            "integration kind mismatch: expected '{:?}', found '{:?}'",
            exp, existing.kind
        ))));
    }
    if let Some(req_kind) = req.kind
        && req_kind != existing.kind
    {
        return Err(ApiError(DomainError::validation(format!(
            "requested kind '{req_kind:?}' does not match integration kind '{:?}'",
            existing.kind
        ))));
    }

    let mut sec_id = req
        .credential_secret_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::Secret, s))
        .transpose()?;
    if let Some(sid) = sec_id {
        let _ = app
            .secret_skill_memory
            .verify_project_secret_access(oid, pid, sid)
            .await?;
    }

    if sec_id.is_none()
        && let Some(creds) = req.credentials
        && !creds.is_empty()
    {
        let sec_kind = match existing.kind {
            IntegrationKind::SlackThread
                if creds.contains_key("access_token")
                    && creds.contains_key("client_id")
                    && creds.contains_key("client_secret")
                    && creds.contains_key("signing_secret") =>
            {
                SecretKind::SlackAppCredentials
            }
            IntegrationKind::GithubPr
                if creds.contains_key("app_id")
                    && creds.contains_key("private_key")
                    && creds.contains_key("webhook_secret") =>
            {
                SecretKind::GithubAppCredentials
            }
            _ if creds.contains_key("access_token") => SecretKind::OauthTokenSet,
            _ => SecretKind::Generic,
        };
        let payload = if sec_kind == SecretKind::Generic
            && !(creds.len() == 1 && creds.contains_key("value"))
        {
            let mut wrapped = BTreeMap::new();
            wrapped.insert(
                "value".to_owned(),
                serde_json::to_string(&creds).map_err(|e| DomainError::internal(e.to_string()))?,
            );
            wrapped
        } else {
            creds
        };
        let created_sec = app
            .secret_skill_memory
            .create_secret(
                &ctx,
                oid,
                &format!("integration-{}", existing.name),
                sec_kind,
                SecretOwnerKind::Project,
                Some(pid),
                payload,
                serde_json::json!({"integration_id": int_id.encode()}),
            )
            .await?;
        sec_id = Some(created_sec.id);
    }

    let mut patch_map = match req.settings {
        Some(serde_json::Value::Object(m)) => m,
        Some(_) => {
            return Err(ApiError(DomainError::validation(
                "settings must be a JSON object",
            )));
        }
        None => serde_json::Map::new(),
    };
    if let Some(inst_id) = req.installation_id {
        patch_map.insert("installation_id".to_owned(), inst_id);
    }
    if let Some(repos) = req.repositories {
        patch_map.insert("repositories".to_owned(), serde_json::Value::Array(repos));
    }
    if ctx.principal_kind == PrincipalKind::User {
        patch_map.insert(
            "configured_by_user_id".to_owned(),
            serde_json::json!(ctx.principal_id.encode()),
        );
    }
    let settings_patch = serde_json::Value::Object(patch_map);
    validate_integration_settings_urls(&app, &settings_patch)?;

    let updated = app
        .platform
        .setup_integration(&ctx, oid, pid, int_id, sec_id, Some(settings_patch))
        .await?;
    Ok(Json(serde_json::json!({
        "integration": updated,
        "integration_id": int_id.encode(),
        "connected": updated.connected,
        "status": "configured",
    })))
}

async fn setup_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
    body: Option<Json<SetupIntegrationReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    setup_integration_inner(
        app,
        ctx,
        org_id,
        project_id,
        iid,
        None,
        body.map(|b| b.0).unwrap_or_default(),
    )
    .await
}

async fn setup_slack_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
    body: Option<Json<SetupIntegrationReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    setup_integration_inner(
        app,
        ctx,
        org_id,
        project_id,
        iid,
        Some(IntegrationKind::SlackThread),
        body.map(|b| b.0).unwrap_or_default(),
    )
    .await
}

async fn setup_github_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
    body: Option<Json<SetupIntegrationReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    setup_integration_inner(
        app,
        ctx,
        org_id,
        project_id,
        iid,
        Some(IntegrationKind::GithubPr),
        body.map(|b| b.0).unwrap_or_default(),
    )
    .await
}

async fn disconnect_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let int_id = PublicId::parse(IdKind::Integration, &iid)?;
    let updated = app
        .platform
        .disconnect_integration(&ctx, oid, pid, int_id)
        .await?;
    Ok(Json(serde_json::json!({
        "integration": updated,
        "integration_id": int_id.encode(),
        "connected": updated.connected,
    })))
}

async fn list_github_repositories(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let int_id = PublicId::parse(IdKind::Integration, &iid)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;

    let rec = get_scoped_resource(
        &app,
        KIND_INTEGRATION,
        &int_id.encode(),
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "integration not found",
    )
    .await?;
    let itg: Integration =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if itg.kind != IntegrationKind::GithubPr {
        return Err(ApiError(DomainError::validation(
            "integration is not a GitHub integration",
        )));
    }
    if !itg.connected {
        return Err(ApiError(DomainError::conflict(
            "GitHub integration is not connected",
        )));
    }

    // If an installation/access token is present in the integration's encrypted secret, query GitHub API
    if let Some(sec_id) = itg.credential_secret_id
        && let Ok(decrypted) = app
            .secret_skill_memory
            .decrypt_project_accessible_secret(oid, pid, sec_id)
            .await
        && let Some(token) = decrypted
            .get("installation_token")
            .or_else(|| decrypted.get("access_token"))
            .or_else(|| decrypted.get("token"))
            .filter(|s| !s.trim().is_empty())
    {
        let api_base = itg
            .settings
            .get("api_base_url")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("https://api.github.com")
            .trim_end_matches('/');
        let url = format!("{api_base}/installation/repositories");
        app.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(&url, "github_api")?;
        let client = build_ssrf_http_client(15)?;
        let resp = client
            .get(&url)
            .header(header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| {
                DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    format!("GitHub API request failed: {e}"),
                )
            })?;
        if !resp.status().is_success() {
            return Err(ApiError(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("GitHub API returned HTTP {}", resp.status()),
            )));
        }
        let body: serde_json::Value = resp.json().await.map_err(|e| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("invalid GitHub API response: {e}"),
            )
        })?;
        let repos = body
            .get("repositories")
            .cloned()
            .unwrap_or_else(|| serde_json::json!([]));
        return Ok(Json(serde_json::json!({
            "integration_id": int_id.encode(),
            "repositories": repos,
        })));
    }

    // Fallback to persisted granted repositories on connected integration
    if let Some(repos) = itg
        .settings
        .get("repositories")
        .and_then(serde_json::Value::as_array)
    {
        return Ok(Json(serde_json::json!({
            "integration_id": int_id.encode(),
            "repositories": repos,
        })));
    }

    Err(ApiError(DomainError::conflict(
        "GitHub integration has no installation token or granted repositories configured",
    )))
}

fn verify_slack_hmac(
    headers: &HeaderMap,
    body: &[u8],
    secret: &str,
    now_unix: i64,
) -> DomainResult<()> {
    let ts_str = headers
        .get("x-slack-request-timestamp")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| DomainError::unauthorized("missing X-Slack-Request-Timestamp"))?;
    let ts: i64 = ts_str
        .parse()
        .map_err(|_| DomainError::unauthorized("invalid X-Slack-Request-Timestamp"))?;
    if (now_unix - ts).abs() > 300 {
        return Err(DomainError::unauthorized(
            "Slack webhook timestamp skew exceeded 5 minutes",
        ));
    }
    let sig_hdr = headers
        .get("x-slack-signature")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("v0="))
        .ok_or_else(|| DomainError::unauthorized("missing or malformed X-Slack-Signature"))?;
    let provided = hex::decode(sig_hdr)
        .map_err(|_| DomainError::unauthorized("invalid hex in X-Slack-Signature"))?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| DomainError::internal("invalid HMAC key"))?;
    mac.update(format!("v0:{ts_str}:").as_bytes());
    mac.update(body);
    let expected = mac.finalize().into_bytes();
    if !bool::from(expected.as_slice().ct_eq(&provided)) {
        return Err(DomainError::unauthorized("invalid Slack webhook signature"));
    }
    Ok(())
}

fn verify_github_hmac(headers: &HeaderMap, body: &[u8], secret: &str) -> DomainResult<()> {
    let sig_hdr = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("sha256="))
        .ok_or_else(|| DomainError::unauthorized("missing or malformed X-Hub-Signature-256"))?;
    let provided = hex::decode(sig_hdr)
        .map_err(|_| DomainError::unauthorized("invalid hex in X-Hub-Signature-256"))?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| DomainError::internal("invalid HMAC key"))?;
    mac.update(body);
    let expected = mac.finalize().into_bytes();
    if !bool::from(expected.as_slice().ct_eq(&provided)) {
        return Err(DomainError::unauthorized(
            "invalid GitHub webhook signature",
        ));
    }
    Ok(())
}

fn verify_discord_ed25519(
    headers: &HeaderMap,
    body: &[u8],
    pub_hex: &str,
    now_unix: i64,
) -> DomainResult<()> {
    let sig_hex = headers
        .get("x-signature-ed25519")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| DomainError::unauthorized("missing X-Signature-Ed25519"))?;
    let ts = headers
        .get("x-signature-timestamp")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| DomainError::unauthorized("missing X-Signature-Timestamp"))?;
    let ts_secs: i64 = ts
        .parse()
        .map_err(|_| DomainError::unauthorized("invalid X-Signature-Timestamp"))?;
    if (now_unix - ts_secs).abs() > 300 {
        return Err(DomainError::unauthorized(
            "Discord webhook timestamp skew exceeded 5 minutes",
        ));
    }
    let pk_bytes: [u8; 32] = hex::decode(pub_hex.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| DomainError::internal("invalid Discord Ed25519 public key hex"))?;
    let sig_bytes: [u8; 64] = hex::decode(sig_hex.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| DomainError::unauthorized("invalid Discord Ed25519 signature hex"))?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| DomainError::internal("invalid Discord Ed25519 public key"))?;
    let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    let mut msg = Vec::with_capacity(ts.len() + body.len());
    msg.extend_from_slice(ts.as_bytes());
    msg.extend_from_slice(body);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| DomainError::unauthorized("invalid Discord interaction signature"))
}

async fn load_connected_integrations(
    app: &Application,
    kind: IntegrationKind,
) -> DomainResult<Vec<Integration>> {
    let rows = app
        .deps
        .resources
        .list(KIND_INTEGRATION, None, None, None, false)
        .await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| serde_json::from_value::<Integration>(r.payload).ok())
        .filter(|itg| itg.enabled && itg.connected && itg.kind == kind)
        .collect())
}

async fn resolve_integration_secret_field(
    app: &Application,
    itg: &Integration,
    field_names: &[&str],
) -> Option<String> {
    if let Some(sec_id) = itg.credential_secret_id
        && let Ok(decrypted) = app
            .secret_skill_memory
            .decrypt_project_accessible_secret(itg.org_id, itg.project_id, sec_id)
            .await
    {
        for name in field_names {
            if let Some(val) = decrypted.get(*name).filter(|s| !s.trim().is_empty()) {
                return Some(val.clone());
            }
        }
        // Handle generic JSON-wrapped credentials stored by setup_integration
        if let Some(raw) = decrypted.get("value")
            && let Ok(parsed) = serde_json::from_str::<BTreeMap<String, String>>(raw)
        {
            for name in field_names {
                if let Some(val) = parsed.get(*name).filter(|s| !s.trim().is_empty()) {
                    return Some(val.clone());
                }
            }
        }
    }
    for name in field_names {
        if let Some(val) = itg
            .settings
            .get(*name)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            return Some(val.to_owned());
        }
    }
    None
}

fn has_per_integration_secret(itg: &Integration, field_names: &[&str]) -> bool {
    if itg.credential_secret_id.is_some() {
        return true;
    }
    field_names.iter().any(|name| {
        itg.settings
            .get(*name)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    })
}

/// Fail-closed decision parser: returns `Some(true)` ONLY for explicit approval tokens,
/// `Some(false)` for explicit denial tokens, and `None` for empty/ambiguous strings.
fn parse_explicit_approval_decision(raw: &str) -> Option<bool> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let first_tok = lower.split(':').next().unwrap_or("");
    match first_tok {
        "approve" | "approved" | "allow" | "allowed" | "yes" => Some(true),
        "deny" | "denied" | "reject" | "rejected" | "no" => Some(false),
        _ => None,
    }
}

async fn dispatch_inbound_integration_event(
    app: &Application,
    integrations: &[Integration],
    event_kind: &str,
    conversation_keys: &[String],
    delivery_id: &str,
    text: &str,
) -> DomainResult<usize> {
    if text.trim().is_empty() {
        return Ok(0);
    }
    let mut dispatched = 0usize;
    let now = app.deps.clock.now();

    for itg in integrations {
        let subs = app
            .deps
            .resources
            .list(
                KIND_INTEGRATION_SUB,
                Some(&itg.org_id.encode()),
                Some(&itg.project_id.encode()),
                Some(&itg.id.encode()),
                false,
            )
            .await?;
        for srec in subs {
            let Ok(sub) = serde_json::from_value::<IntegrationSubscription>(srec.payload) else {
                continue;
            };
            let kind_matches = sub.event_kinds.is_empty()
                || sub
                    .event_kinds
                    .iter()
                    .any(|k| k == "*" || k.eq_ignore_ascii_case(event_kind));
            if !kind_matches {
                continue;
            }
            let conv_matches = sub.conversation_key.is_empty()
                || sub.conversation_key == "*"
                || conversation_keys
                    .iter()
                    .any(|ck| ck == &sub.conversation_key);
            if !conv_matches {
                continue;
            }
            let Some(agent_id) = sub.agent_id else {
                continue;
            };

            // Strict idempotency dedup by (integration_id, agent_id, delivery_id)
            let dedup_key = hash_token_sha256(&format!(
                "{}:{}:{}",
                itg.id.encode(),
                agent_id.encode(),
                delivery_id
            ));
            if app
                .deps
                .resources
                .get(KIND_INTEGRATION_INBOUND_DEDUP, &dedup_key)
                .await?
                .is_some()
            {
                continue;
            }

            let blocks = vec![ContentBlock::Text {
                text: text.to_owned(),
                metadata: Some(serde_json::json!({
                    "integration_id": itg.id.encode(),
                    "integration_kind": itg.kind,
                    "event_kind": event_kind,
                    "delivery_id": delivery_id,
                })),
            }];
            if app
                .agent_runtime
                .enqueue_and_run_agent_turn(agent_id, blocks, None, TaintLevel::Untrusted, false)
                .await
                .is_ok()
            {
                let _ = app
                    .deps
                    .resources
                    .upsert(StoredResource {
                        id: dedup_key,
                        org_id: Some(itg.org_id.encode()),
                        project_id: Some(itg.project_id.encode()),
                        parent_id: Some(itg.id.encode()),
                        kind: KIND_INTEGRATION_INBOUND_DEDUP.to_owned(),
                        name: Some(delivery_id.to_owned()),
                        state: Some("dispatched".to_owned()),
                        payload: serde_json::json!({
                            "agent_id": agent_id.encode(),
                            "delivery_id": delivery_id,
                            "event_kind": event_kind,
                        }),
                        created_at: now,
                        updated_at: now,
                        deleted_at: None,
                    })
                    .await;
                let _ = app
                    .audit
                    .record(
                        Some(itg.org_id),
                        Some(itg.project_id),
                        None,
                        AuditCategory::Integration,
                        "integration.inbound_dispatched",
                        Some(agent_id.encode()),
                        AuditOutcome::Succeeded,
                        Some("webhook"),
                        serde_json::json!({
                            "integration_id": itg.id.encode(),
                            "event_kind": event_kind,
                            "delivery_id": delivery_id,
                        }),
                    )
                    .await;
                dispatched += 1;
            }
        }
    }
    Ok(dispatched)
}

async fn try_resolve_interaction_from_webhook(
    app: &Application,
    integrations: &[Integration],
    interaction_id: PublicId,
    decision_raw: &str,
    external_user_id: Option<&str>,
    reason: Option<String>,
) -> DomainResult<Option<bool>> {
    let Some(approved) = parse_explicit_approval_decision(decision_raw) else {
        return Ok(None);
    };
    let Some(int_rec) = app
        .deps
        .resources
        .get(KIND_INTERACTION, &interaction_id.encode())
        .await?
    else {
        return Ok(None);
    };
    let interaction: AgentInteraction = serde_json::from_value(int_rec.payload)
        .map_err(|e| DomainError::internal(e.to_string()))?;
    if interaction.state != AgentInteractionState::Open {
        return Ok(None);
    }
    let Some(matching_itg) = integrations.iter().find(|itg| {
        int_rec.org_id.as_deref() == Some(itg.org_id.encode().as_str())
            && itg.project_id == interaction.project_id
    }) else {
        return Ok(None);
    };

    let ext_uid = external_user_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DomainError::forbidden(
                "external webhook user identity is required to resolve interactions",
            )
        })?;

    // Authorize external approver via EITHER:
    // 1. A project `Actor` record mapping `external_id == ext_uid` -> `metadata.cobordum_user_id`, OR
    // 2. Explicit membership in `integration.settings.allowed_approver_ids` backed by `configured_by_user_id`.
    let mut resolved_operator_uid: Option<PublicId> = None;

    let actor_rows = app
        .deps
        .resources
        .list(
            KIND_ACTOR,
            Some(&matching_itg.org_id.encode()),
            Some(&matching_itg.project_id.encode()),
            None,
            false,
        )
        .await?;
    for arec in actor_rows {
        if let Ok(actor) = serde_json::from_value::<Actor>(arec.payload)
            && actor.external_id.as_deref() == Some(ext_uid)
            && let Some(uid_s) = actor
                .metadata
                .get("cobordum_user_id")
                .and_then(serde_json::Value::as_str)
            && let Ok(uid) = PublicId::parse(IdKind::User, uid_s)
        {
            resolved_operator_uid = Some(uid);
            break;
        }
    }

    if resolved_operator_uid.is_none() {
        let is_allowlisted = matching_itg
            .settings
            .get("allowed_approver_ids")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(ext_uid)));
        if is_allowlisted
            && let Some(uid_str) = matching_itg
                .settings
                .get("configured_by_user_id")
                .and_then(serde_json::Value::as_str)
            && let Ok(uid) = PublicId::parse(IdKind::User, uid_str)
        {
            resolved_operator_uid = Some(uid);
        }
    }

    let Some(uid) = resolved_operator_uid else {
        return Err(DomainError::forbidden(
            "external webhook user is not an authorized interaction approver",
        ));
    };

    let operator_ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, uid, false)
        .await?;

    let resolution = InteractionResolution {
        answers: vec![InteractionAnswer {
            option_indices: vec![if approved { 0 } else { 1 }],
            text: if approved { None } else { reason },
        }],
    };
    let _ = app
        .agent_runtime
        .resolve_interaction(
            &operator_ctx,
            matching_itg.org_id,
            matching_itg.project_id,
            interaction.agent_id,
            interaction_id,
            resolution,
        )
        .await?;
    Ok(Some(approved))
}

async fn authenticate_slack_webhook(
    app: &Application,
    headers: &HeaderMap,
    raw_body: &[u8],
) -> DomainResult<Vec<Integration>> {
    let now_unix = app.deps.clock.now().timestamp();
    let connected = load_connected_integrations(app, IntegrationKind::SlackThread).await?;
    let mut matched = Vec::new();
    let mut without_secret = Vec::new();
    let mut any_integration_secret = false;

    for itg in &connected {
        if has_per_integration_secret(itg, &["signing_secret"]) {
            any_integration_secret = true;
            if let Some(secret) =
                resolve_integration_secret_field(app, itg, &["signing_secret"]).await
                && verify_slack_hmac(headers, raw_body, &secret, now_unix).is_ok()
            {
                matched.push(itg.clone());
            }
        } else {
            without_secret.push(itg.clone());
        }
    }
    if !matched.is_empty() {
        return Ok(matched);
    }

    // Global env secret fallback applies ONLY to integrations without a per-integration secret!
    if let Ok(secret) = std::env::var("SLACK_SIGNING_SECRET")
        && !secret.is_empty()
    {
        verify_slack_hmac(headers, raw_body, &secret, now_unix)?;
        return Ok(without_secret);
    }

    if any_integration_secret {
        return Err(DomainError::unauthorized(
            "invalid Slack webhook signature for configured integration",
        ));
    }
    if !app.deps.config.allow_insecure_dev_defaults {
        return Err(DomainError::unauthorized(
            "SLACK_SIGNING_SECRET is not configured",
        ));
    }
    Ok(without_secret)
}

async fn slack_events_webhook(
    State(app): State<Application>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let matched_integrations = authenticate_slack_webhook(&app, &headers, &raw_body).await?;
    let body: serde_json::Value = serde_json::from_slice(&raw_body)
        .map_err(|e| DomainError::validation(format!("invalid JSON body: {e}")))?;
    if body.get("type").and_then(serde_json::Value::as_str) == Some("url_verification")
        && let Some(challenge) = body.get("challenge").and_then(serde_json::Value::as_str)
    {
        return Ok(Json(serde_json::json!({"challenge": challenge})));
    }

    let mut dispatched = 0usize;
    if let Some(ev) = body.get("event") {
        let ev_type = ev
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("message");
        let channel = ev
            .get("channel")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let thread_ts = ev
            .get("thread_ts")
            .or_else(|| ev.get("ts"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let msg_ts = ev
            .get("ts")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty());
        let text = ev
            .get("text")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        // Dedup key: prefer top-level/event `event_id`, then per-message `ts` (NEVER `thread_ts`), then SHA-256 of raw body
        let event_id = body
            .get("event_id")
            .or_else(|| ev.get("event_id"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| msg_ts.map(|ts| format!("slack:{channel}:{ts}")))
            .unwrap_or_else(|| format!("slack:sha256:{}", hex::encode(Sha256::digest(&raw_body))));
        let mapped_kind = match ev_type {
            "app_mention" | "message" => "message",
            other => other,
        };
        let mut conv_keys = Vec::new();
        if !channel.is_empty() {
            conv_keys.push(channel.to_owned());
            if !thread_ts.is_empty() {
                conv_keys.push(format!("{channel}:{thread_ts}"));
            }
        }
        let formatted = if let Some(user) = ev.get("user").and_then(serde_json::Value::as_str) {
            format!("[Slack {channel} by {user}]: {text}")
        } else {
            format!("[Slack {channel}]: {text}")
        };
        dispatched = dispatch_inbound_integration_event(
            &app,
            &matched_integrations,
            mapped_kind,
            &conv_keys,
            &event_id,
            &formatted,
        )
        .await?;
    }

    Ok(Json(
        serde_json::json!({"ok": true, "dispatched": dispatched}),
    ))
}

async fn slack_actions_webhook(
    State(app): State<Application>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let matched_integrations = authenticate_slack_webhook(&app, &headers, &raw_body).await?;
    let parsed_raw = parse_json_or_form_body(&headers, &raw_body)?;
    let body = if let Some(payload_str) = parsed_raw
        .get("payload")
        .and_then(serde_json::Value::as_str)
    {
        serde_json::from_str::<serde_json::Value>(payload_str)
            .map_err(|e| DomainError::validation(format!("invalid Slack payload JSON: {e}")))?
    } else {
        parsed_raw
    };

    // Check for interactive approval action referencing an AgentInteraction (`int_...`)
    let first_action = body
        .get("actions")
        .and_then(serde_json::Value::as_array)
        .and_then(|a| a.first());
    let action_id = first_action
        .and_then(|a| a.get("action_id"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let action_value = first_action
        .and_then(|a| a.get("value"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");

    let parsed_val_json = serde_json::from_str::<serde_json::Value>(action_value).ok();
    let candidate_int_id = body
        .get("interaction_id")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            parsed_val_json
                .as_ref()
                .and_then(|v| v.get("interaction_id"))
                .and_then(serde_json::Value::as_str)
        })
        .or_else(|| action_id.split(':').find(|p| p.starts_with("int_")))
        .or_else(|| action_value.starts_with("int_").then_some(action_value));

    if let Some(int_str) = candidate_int_id
        && let Ok(int_id) = PublicId::parse(IdKind::AgentInteraction, int_str)
    {
        let decision_str = parsed_val_json
            .as_ref()
            .and_then(|v| v.get("decision"))
            .and_then(serde_json::Value::as_str)
            .or_else(|| body.get("decision").and_then(serde_json::Value::as_str))
            .unwrap_or(action_id);
        let external_user_id = body
            .pointer("/user/id")
            .or_else(|| body.get("user_id"))
            .and_then(serde_json::Value::as_str);
        let reason = parsed_val_json
            .as_ref()
            .and_then(|v| v.get("reason"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let resolved = try_resolve_interaction_from_webhook(
            &app,
            &matched_integrations,
            int_id,
            decision_str,
            external_user_id,
            reason,
        )
        .await?;
        return Ok(Json(serde_json::json!({
            "ok": true,
            "interaction_resolved": resolved.is_some(),
            "interaction_id": int_id.encode(),
            "approved": resolved,
        })));
    }

    let channel = body
        .pointer("/channel/id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let trigger_id = body
        .get("trigger_id")
        .or_else(|| body.get("action_ts"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            format!(
                "slack_action:sha256:{}",
                hex::encode(Sha256::digest(&raw_body))
            )
        });
    let conv_keys = if channel.is_empty() {
        Vec::new()
    } else {
        vec![channel.to_owned()]
    };
    let text = if !action_value.is_empty() {
        format!("[Slack action {action_id}]: {action_value}")
    } else if !action_id.is_empty() {
        format!("[Slack action]: {action_id}")
    } else {
        String::new()
    };
    let dispatched = dispatch_inbound_integration_event(
        &app,
        &matched_integrations,
        "message",
        &conv_keys,
        &trigger_id,
        &text,
    )
    .await?;

    Ok(Json(
        serde_json::json!({"ok": true, "dispatched": dispatched}),
    ))
}

async fn discord_interactions_webhook(
    State(app): State<Application>,
    Path(app_id): Path<String>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let now_unix = app.deps.clock.now().timestamp();
    // Strictly filter Discord integrations by matching `application_id == app_id`!
    let connected: Vec<Integration> =
        load_connected_integrations(&app, IntegrationKind::DiscordThread)
            .await?
            .into_iter()
            .filter(|itg| {
                itg.settings
                    .get("application_id")
                    .and_then(serde_json::Value::as_str)
                    == Some(app_id.as_str())
            })
            .collect();

    let mut matched = Vec::new();
    let mut without_key = Vec::new();
    let mut any_integration_key = false;

    for itg in &connected {
        if has_per_integration_secret(itg, &["public_key", "discord_public_key"]) {
            any_integration_key = true;
            if let Some(pub_hex) =
                resolve_integration_secret_field(&app, itg, &["public_key", "discord_public_key"])
                    .await
                && verify_discord_ed25519(&headers, &raw_body, &pub_hex, now_unix).is_ok()
            {
                matched.push(itg.clone());
            }
        } else {
            without_key.push(itg.clone());
        }
    }

    if matched.is_empty() {
        // Global env public key fallback applies ONLY to matching-app integrations without a per-integration key
        if let Ok(pub_hex) = std::env::var("DISCORD_PUBLIC_KEY")
            && !pub_hex.is_empty()
        {
            verify_discord_ed25519(&headers, &raw_body, &pub_hex, now_unix)?;
            matched = without_key;
        } else if any_integration_key {
            return Err(ApiError(DomainError::unauthorized(
                "invalid Discord interaction signature",
            )));
        } else if !app.deps.config.allow_insecure_dev_defaults {
            return Err(ApiError(DomainError::unauthorized(
                "DISCORD_PUBLIC_KEY is not configured",
            )));
        } else {
            matched = without_key;
        }
    }

    let body: serde_json::Value = serde_json::from_slice(&raw_body)
        .map_err(|e| DomainError::validation(format!("invalid JSON body: {e}")))?;
    if body.get("type").and_then(serde_json::Value::as_u64) == Some(1) {
        return Ok(Json(serde_json::json!({"type": 1})));
    }

    let custom_id = body
        .pointer("/data/custom_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let candidate_int_id = body
        .pointer("/data/interaction_id")
        .and_then(serde_json::Value::as_str)
        .or_else(|| custom_id.split(':').find(|p| p.starts_with("int_")));

    if let Some(int_str) = candidate_int_id
        && let Ok(int_id) = PublicId::parse(IdKind::AgentInteraction, int_str)
    {
        let decision_str = body
            .pointer("/data/decision")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(custom_id);
        let external_user_id = body
            .pointer("/member/user/id")
            .or_else(|| body.pointer("/user/id"))
            .and_then(serde_json::Value::as_str);
        let resolved = try_resolve_interaction_from_webhook(
            &app,
            &matched,
            int_id,
            decision_str,
            external_user_id,
            None,
        )
        .await?;
        let msg = match resolved {
            Some(true) => "Interaction approved.",
            Some(false) => "Interaction denied.",
            None => "Interaction was not modified.",
        };
        return Ok(Json(serde_json::json!({
            "type": 4,
            "data": {
                "content": msg,
                "allowed_mentions": {"parse": []}
            }
        })));
    }

    let delivery_id = body
        .get("id")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("discord:sha256:{}", hex::encode(Sha256::digest(&raw_body))));
    let channel_id = body
        .get("channel_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let conv_keys = if channel_id.is_empty() {
        Vec::new()
    } else {
        vec![channel_id.to_owned()]
    };
    let text = body
        .pointer("/data/options/0/value")
        .or_else(|| body.pointer("/data/content"))
        .or_else(|| body.pointer("/message/content"))
        .or_else(|| body.pointer("/data/name"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let formatted = if !text.is_empty() {
        format!("[Discord {channel_id}]: {text}")
    } else {
        String::new()
    };
    let _ = dispatch_inbound_integration_event(
        &app,
        &matched,
        "message",
        &conv_keys,
        &delivery_id,
        &formatted,
    )
    .await?;

    Ok(Json(serde_json::json!({
        "type": 4,
        "data": {"content": "Acknowledged", "allowed_mentions": {"parse": []}}
    })))
}

async fn github_events_webhook(
    State(app): State<Application>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let connected = load_connected_integrations(&app, IntegrationKind::GithubPr).await?;
    let mut matched = Vec::new();
    let mut without_secret = Vec::new();
    let mut any_integration_secret = false;

    for itg in &connected {
        if has_per_integration_secret(itg, &["webhook_secret", "signing_secret"]) {
            any_integration_secret = true;
            if let Some(secret) =
                resolve_integration_secret_field(&app, itg, &["webhook_secret", "signing_secret"])
                    .await
                && verify_github_hmac(&headers, &raw_body, &secret).is_ok()
            {
                matched.push(itg.clone());
            }
        } else {
            without_secret.push(itg.clone());
        }
    }

    if matched.is_empty() {
        // Global env secret fallback applies ONLY to integrations without a per-integration secret
        if let Ok(secret) = std::env::var("GITHUB_WEBHOOK_SECRET")
            && !secret.is_empty()
        {
            verify_github_hmac(&headers, &raw_body, &secret)?;
            matched = without_secret;
        } else if any_integration_secret {
            return Err(ApiError(DomainError::unauthorized(
                "invalid GitHub webhook signature",
            )));
        } else if !app.deps.config.allow_insecure_dev_defaults {
            return Err(ApiError(DomainError::unauthorized(
                "GITHUB_WEBHOOK_SECRET is not configured",
            )));
        } else {
            matched = without_secret;
        }
    }

    let body: serde_json::Value = serde_json::from_slice(&raw_body)
        .map_err(|e| DomainError::validation(format!("invalid JSON body: {e}")))?;
    let gh_event = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown");
    let delivery_id = headers
        .get("x-github-delivery")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("gh:{}", hex::encode(&Sha256::digest(&raw_body)[..8])));

    let mapped_kind = match gh_event {
        "issue_comment" => "discussion_comment",
        "pull_request_review_comment" => "review_comment",
        "push" | "pull_request" => "commit",
        other => other,
    };

    let repo = body
        .pointer("/repository/full_name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let pr_number = body
        .pointer("/pull_request/number")
        .or_else(|| body.pointer("/issue/number"))
        .and_then(serde_json::Value::as_i64);
    let mut conv_keys = Vec::new();
    if !repo.is_empty() {
        conv_keys.push(repo.to_owned());
        if let Some(num) = pr_number {
            conv_keys.push(format!("{repo}#{num}"));
            conv_keys.push(format!("{repo}/pull/{num}"));
        }
    }

    let comment_body = body
        .pointer("/comment/body")
        .or_else(|| body.pointer("/pull_request/title"))
        .or_else(|| body.pointer("/head_commit/message"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let sender = body
        .pointer("/sender/login")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("github");
    let text = if !comment_body.is_empty() {
        format!("[GitHub {gh_event} on {repo} by {sender}]: {comment_body}")
    } else if !repo.is_empty() {
        format!("[GitHub {gh_event} on {repo} by {sender}]")
    } else {
        String::new()
    };

    let dispatched = dispatch_inbound_integration_event(
        &app,
        &matched,
        mapped_kind,
        &conv_keys,
        &delivery_id,
        &text,
    )
    .await?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "event": gh_event,
        "delivery_id": delivery_id,
        "dispatched": dispatched,
    })))
}

// ==================== EVAL SUITES & SELF-RECURSIVE LEARNING API ====================

#[derive(Deserialize)]
struct CreateEvalSuiteReq {
    name: String,
    #[serde(default)]
    description: String,
    target_agent_config_id: String,
    cases: Vec<EvalCase>,
    #[serde(default = "default_pass_threshold")]
    pass_threshold_pct: u8,
}
fn default_pass_threshold() -> u8 {
    100
}

async fn list_eval_suites(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_EVAL_SUITE,
            Some(&oid.encode()),
            Some(&pid.encode()),
            None,
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"eval_suites": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn create_eval_suite(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<CreateEvalSuiteReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let cid = PublicId::parse(IdKind::AgentConfig, &req.target_agent_config_id)?;
    let suite = app
        .eval_learning
        .create_eval_suite(
            &ctx,
            oid,
            pid,
            req.name,
            req.description,
            cid,
            req.cases,
            req.pass_threshold_pct,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"eval_suite": suite})),
    ))
}

#[derive(Deserialize, Default)]
struct RunEvalReq {
    override_config_id: Option<String>,
    sandbox_mode: Option<SandboxIsolationMode>,
}

async fn list_eval_runs(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, suite_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_EVAL_RUN,
            Some(&oid.encode()),
            Some(&pid.encode()),
            Some(&suite_id),
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"eval_runs": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn run_eval_suite(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, suite_id)): Path<(String, String, String)>,
    body: Option<Json<RunEvalReq>>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    let sid = Uuid::parse_str(&suite_id)
        .map_err(|_| ApiError(DomainError::validation("invalid eval suite UUID")))?;
    let _ = get_scoped_resource(
        &app,
        KIND_EVAL_SUITE,
        &sid.to_string(),
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "eval suite not found",
    )
    .await?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let override_cid = req
        .override_config_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::AgentConfig, s))
        .transpose()?;
    let run = app
        .eval_learning
        .run_eval_suite(&ctx, sid, override_cid, req.sandbox_mode)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"eval_run": run})),
    ))
}

async fn get_eval_run(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, run_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_EVAL_RUN,
        &run_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "eval run not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"eval_run": rec.payload})))
}

#[derive(Deserialize)]
struct RunLearningCycleReq {
    eval_suite_id: Uuid,
    #[serde(default)]
    policy: RecursiveLearningPolicy,
    sandbox_mode: Option<SandboxIsolationMode>,
}

async fn list_learning_cycles(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rows = app
        .deps
        .resources
        .list(
            KIND_LEARNING_CYCLE,
            Some(&oid.encode()),
            Some(&pid.encode()),
            None,
            false,
        )
        .await?;
    Ok(Json(
        serde_json::json!({"learning_cycles": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()}),
    ))
}

async fn run_learning_cycle(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<RunLearningCycleReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_EVAL_SUITE,
        &req.eval_suite_id.to_string(),
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "eval suite not found",
    )
    .await?;
    let cycle = app
        .eval_learning
        .run_recursive_learning_cycle(&ctx, req.eval_suite_id, req.policy, req.sandbox_mode)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"learning_cycle": cycle})),
    ))
}

async fn get_learning_cycle(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, cycle_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let rec = get_scoped_resource(
        &app,
        KIND_LEARNING_CYCLE,
        &cycle_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "learning cycle not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"learning_cycle": rec.payload})))
}

// ==================== MULTI-AGENT SWARMS API ====================

#[derive(Deserialize)]
struct ValidateSwarmReq {
    source: serde_json::Value,
    #[serde(default = "default_yaml_fmt")]
    source_format: ConfigSourceFormat,
    #[serde(default)]
    external_configs: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct RunSwarmReq {
    source: serde_json::Value,
    #[serde(default = "default_yaml_fmt")]
    source_format: ConfigSourceFormat,
    #[serde(default)]
    external_configs: BTreeMap<String, String>,
    message: Option<String>,
    sandbox_mode: Option<SandboxIsolationMode>,
}

fn compile_swarm_from_http(
    source: serde_json::Value,
    source_format: ConfigSourceFormat,
    external_configs: BTreeMap<String, String>,
) -> DomainResult<cobordum_domain::swarm::CompiledSwarmManifest> {
    let (source_str, effective_format) = match source {
        serde_json::Value::String(s) => (s, source_format),
        other => (
            serde_json::to_string(&other).map_err(|e| DomainError::validation(e.to_string()))?,
            ConfigSourceFormat::Json,
        ),
    };
    let manifest = cobordum_domain::swarm::parse_swarm_manifest(&source_str, effective_format)?;
    let resolved: BTreeMap<String, (String, ConfigSourceFormat)> = external_configs
        .into_iter()
        .map(|(k, v)| {
            let fmt = if k.to_ascii_lowercase().ends_with(".json") {
                ConfigSourceFormat::Json
            } else {
                ConfigSourceFormat::Yaml
            };
            (k, (v, fmt))
        })
        .collect();
    cobordum_domain::swarm::compile_swarm_manifest(manifest, &resolved)
}

async fn validate_swarm(
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<ValidateSwarmReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let compiled = compile_swarm_from_http(req.source, req.source_format, req.external_configs)?;
    let agents: BTreeMap<String, _> = compiled
        .agents
        .iter()
        .map(|(k, a)| (k.clone(), &a.compiled_config.effective_tools))
        .collect();
    Ok(Json(serde_json::json!({
        "valid": true,
        "swarm_name": compiled.manifest.name,
        "effective_hash": compiled.effective_hash,
        "entrypoint": compiled.entrypoint,
        "execution_order": compiled.execution_order,
        "agents": agents,
    })))
}

async fn run_swarm(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<RunSwarmReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    // H7: Authorize BEFORE checking project existence or compiling to eliminate cross-tenant oracles.
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_PROJECT,
        &pid.encode(),
        Some(&oid.encode()),
        None,
        None,
        "project not found",
    )
    .await?;
    let compiled = compile_swarm_from_http(req.source, req.source_format, req.external_configs)?;
    // HTTP API never reads arbitrary host env vars from user-supplied manifests.
    let secret_env_values = BTreeMap::new();
    let report = app
        .swarm
        .run_swarm(
            &ctx,
            oid,
            pid,
            &compiled,
            req.message.as_deref(),
            &secret_env_values,
            req.sandbox_mode,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "report": report })),
    ))
}

// ==================== OPEN FACTORY SPEC (OFS v0.2.0) API ====================

#[derive(Deserialize)]
struct ValidateOpenFactoryReq {
    bundle: OpenFactoryBundle,
}

#[derive(Deserialize)]
struct RunOpenFactoryReq {
    bundle: OpenFactoryBundle,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    stage: Option<String>,
    #[serde(default)]
    automation: Option<String>,
    #[serde(default)]
    worker: Option<String>,
    #[serde(default)]
    gate_answers: BTreeMap<String, String>,
    #[serde(default)]
    run_scorers: bool,
    #[serde(default)]
    max_transitions: Option<u32>,
    #[serde(default)]
    provider_config: Option<String>,
    #[serde(default)]
    sandbox_mode: Option<SandboxIsolationMode>,
    #[serde(default)]
    hook_context_commands: Vec<String>,
}

#[derive(Deserialize)]
struct BenchmarkOpenFactoryReq {
    bundle: OpenFactoryBundle,
    suite: String,
    #[serde(default)]
    provider_config: Option<String>,
    #[serde(default)]
    sandbox_mode: Option<SandboxIsolationMode>,
    #[serde(default)]
    max_transitions: Option<u32>,
    #[serde(default)]
    gate_answers: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TriggerOpenFactoryReq {
    bundle: OpenFactoryBundle,
    provider: String,
    event: String,
    #[serde(default)]
    payload: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    webhook_name: Option<String>,
    #[serde(default)]
    auth_token: Option<String>,
    #[serde(default)]
    signature_header: Option<String>,
    #[serde(default)]
    raw_body: Option<String>,
    #[serde(default)]
    provider_config: Option<String>,
    #[serde(default)]
    sandbox_mode: Option<SandboxIsolationMode>,
    #[serde(default)]
    run_scorers: bool,
    #[serde(default)]
    max_transitions: Option<u32>,
    #[serde(default)]
    gate_answers: BTreeMap<String, String>,
}

async fn validate_open_factory(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<ValidateOpenFactoryReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    // H7: Authorize BEFORE checking project existence or compiling bundle to eliminate cross-tenant oracles.
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    let _ = get_scoped_resource(
        &app,
        KIND_PROJECT,
        &pid.encode(),
        Some(&oid.encode()),
        None,
        None,
        "project not found",
    )
    .await?;
    let compiled = compile_open_factory(&req.bundle)?;
    Ok(Json(serde_json::json!({
        "valid": true,
        "schema_version": compiled.schema_version,
        "factory_name": compiled.manifest.name,
        "effective_hash": compiled.effective_hash,
        "foreman_worker": compiled.foreman_worker,
        "workers": compiled.workers.keys().collect::<Vec<_>>(),
        "has_blueprint": compiled.blueprint.is_some(),
        "stages": compiled
            .blueprint
            .as_ref()
            .map(|b| b.all_stage_names.iter().collect::<Vec<_>>())
            .unwrap_or_default(),
        "automations": compiled.automations.keys().collect::<Vec<_>>(),
        "scorers": compiled.scorers.keys().collect::<Vec<_>>(),
        "benchmarks": compiled.benchmarks.keys().collect::<Vec<_>>(),
        "webhooks": compiled.webhooks.keys().collect::<Vec<_>>(),
    })))
}

async fn run_open_factory(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<RunOpenFactoryReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    // H7: Authorize BEFORE checking project existence or compiling bundle (anti-oracle).
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_PROJECT,
        &pid.encode(),
        Some(&oid.encode()),
        None,
        None,
        "project not found",
    )
    .await?;
    let compiled = compile_open_factory(&req.bundle)?;
    let report = app
        .open_factory
        .run_factory(
            &ctx,
            oid,
            pid,
            &compiled,
            &req.bundle,
            OpenFactoryRunRequest {
                message: req.message,
                stage: req.stage,
                automation: req.automation,
                worker: req.worker,
                gate_answers: req.gate_answers,
                run_scorers: req.run_scorers,
                max_transitions: req.max_transitions,
                provider_config: req.provider_config,
                sandbox_mode: req.sandbox_mode,
                hook_context_commands: req.hook_context_commands,
                initial_taint: None,
            },
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "report": report })),
    ))
}

async fn benchmark_open_factory(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<BenchmarkOpenFactoryReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    // H7: Authorize BEFORE checking project existence or compiling bundle (anti-oracle).
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_PROJECT,
        &pid.encode(),
        Some(&oid.encode()),
        None,
        None,
        "project not found",
    )
    .await?;
    let compiled = compile_open_factory(&req.bundle)?;
    let report = app
        .open_factory
        .run_benchmark(
            &ctx,
            oid,
            pid,
            &compiled,
            &req.bundle,
            BenchmarkRunRequest {
                suite: req.suite,
                provider_config: req.provider_config,
                sandbox_mode: req.sandbox_mode,
                max_transitions: req.max_transitions,
                gate_answers: req.gate_answers,
            },
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "report": report })),
    ))
}

async fn trigger_open_factory(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<TriggerOpenFactoryReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    // H7: Authorize BEFORE checking project existence or compiling bundle (anti-oracle).
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_PROJECT,
        &pid.encode(),
        Some(&oid.encode()),
        None,
        None,
        "project not found",
    )
    .await?;
    let compiled = compile_open_factory(&req.bundle)?;
    // HTTP API NEVER reads host env vars or accepts raw webhook secret overrides.
    let report = app
        .open_factory
        .trigger_automations(
            &ctx,
            oid,
            pid,
            &compiled,
            &req.bundle,
            AutomationTriggerRequest {
                provider: req.provider,
                event: req.event,
                payload: req.payload,
                webhook_name: req.webhook_name,
                auth_token: req.auth_token,
                signature_header: req.signature_header,
                raw_body: req.raw_body,
                webhook_secret_override: None,
                provider_config: req.provider_config,
                sandbox_mode: req.sandbox_mode,
                run_scorers: req.run_scorers,
                max_transitions: req.max_transitions,
                gate_answers: req.gate_answers,
            },
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "report": report })),
    ))
}
