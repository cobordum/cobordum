//! Complete Axum HTTP Router implementing Cobordum's versioned OpenAPI operations, Auth/OIDC/OAuth routes,
//! `/mcp` server (75 tools), SSE streaming, Daemon WebSockets, Prometheus `/metrics`, `/healthz`,
//! `/readyz`, Tamper-Evident Audit API, Eval Suites API, Recursive Learning API, and PQC Public Keys.

mod agent_configs;
mod agent_edits;
mod agent_lists;
mod agents;
mod artifacts;
use self::artifacts::*;
mod timeline;
use self::timeline::*;
mod crons;
use self::crons::*;
mod controls;
use self::agent_configs::*;
use self::agent_edits::*;
use self::agent_lists::*;
use self::agents::*;
use self::controls::*;
mod identity;
mod mcp;
mod oidc;
use self::mcp::{mcp_endpoint, mcp_server_card};
mod mcp_client;
use self::mcp_client::*;
mod integrations;
use self::integrations::*;
mod outbound;
use self::outbound::*;
mod inbound;
use self::identity::*;
use self::inbound::*;
mod execution;
mod factory;
use self::factory::*;
mod models;
use self::execution::*;
mod daemon;
mod page;
use self::daemon::*;
mod machines;
use self::machines::*;
mod usage;
use self::usage::*;

use self::models::*;
use self::page::{Page, list_response, with_alias};
mod skills;
use self::skills::*;
mod owned;
use self::owned::*;
mod secrets;
use self::secrets::*;
mod memory;
use self::memory::*;
use crate::auth_extract::{AuthPrincipal, DaemonTokenId};
use crate::daemon_ws::{GlobalDaemonWsDispatch, daemon_runtime_socket, global_daemon_ws_hub};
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
    KIND_CONFIGURED_MODEL, KIND_DAEMON_PROCESS_ARTIFACT, KIND_INTERACTION, KIND_MODEL_PROVIDER,
    KIND_PROCESS, KIND_TOOL_CALL,
};
use cobordum_app::auth_org_service::{KIND_ACTOR, KIND_PROJECT};

use cobordum_app::open_factory_service::{
    AutomationTriggerRequest, BenchmarkRunRequest, OpenFactoryRunRequest,
};
use cobordum_app::platform_service::{
    ConfiguredModel, DaemonUpdate, KIND_DAEMON_RUNTIME, KIND_EVENT_WEBHOOK, KIND_INTEGRATION,
    KIND_INTEGRATION_SUB, KIND_MACHINE, KIND_MACHINE_GRANT, KIND_MACHINE_POOL, KIND_MODEL_GRANT,
    KIND_OTEL_EXPORTER, KIND_POOL_GRANT, ModelProviderConfig,
};
use cobordum_app::secret_skill_memory_service::KIND_SKILL;
use cobordum_domain::agent_config::{
    ConfigSourceFormat, ToolConfigEntry, compile_agent_config_definition,
};
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::bearer_token::hash_token_sha256;
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::eval::EvalCase;
use cobordum_domain::events::{AgentEvent, ContentBlock};
use cobordum_domain::execution::{AgentInputDeliveryMode, AgentInputState, ToolCallOutcome};
use cobordum_domain::identity::normalize_email;
use cobordum_domain::integration::{Integration, IntegrationKind, IntegrationSubscription};
use cobordum_domain::interaction::{
    AgentInteraction, AgentInteractionState, InteractionAnswer, InteractionResolution,
};
use cobordum_domain::learning::RecursiveLearningPolicy;
use cobordum_domain::machine::{
    DAEMON_MAX_FILE_DOWNLOAD_BYTES, DAEMON_MAX_FILE_UPLOAD_BYTES, ProcessRecord,
};
use cobordum_domain::memory::MAX_MEMORY_FILE_BYTES;
use cobordum_domain::open_factory::{OpenFactoryBundle, compile_open_factory};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext, PrincipalKind};
use cobordum_domain::sandbox_contract::SandboxIsolationMode;
use cobordum_domain::secret::{SecretKind, SecretOwnerKind};
use cobordum_domain::skill::Skill;
use cobordum_domain::webhook::{
    EventWebhook, OtelAuthKind, OtelExporter, OtelExporterEncoding, OtelExporterVariant,
    WebhookEventType, WebhookScopeType,
};
use cobordum_ports::storage::{BacklogEdit, PendingInputs, StoredResource};
use hmac::{Hmac, KeyInit as _, Mac};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const MAX_REQUEST_BODY_BYTES: usize = 48 * 1024 * 1024;
const OPENAPI_YAML: &str = include_str!("../../../api/openapi/openapi.yaml");

const KIND_DAEMON_FAILURE: &str = "daemon_failure";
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
        .route("/orgs/{orgID}/secrets/{secretID}/grants", get(list_resource_grants).post(create_resource_grant))
        .route("/orgs/{orgID}/secrets/{secretID}/grants/{grantID}", get(get_resource_grant).delete(delete_resource_grant))
        .route("/orgs/{orgID}/projects/{projectID}/secrets", get(list_project_secrets))
        .route("/orgs/{orgID}/projects/{projectID}/secrets/{secretID}", get(get_project_secret))
        // ---- Skills & Grants ----
        .route("/orgs/{orgID}/skills", get(list_org_skills).post(create_skill).layer(axum::extract::DefaultBodyLimit::max(SKILL_BODY_LIMIT)))
        .route("/orgs/{orgID}/skills/{skillID}", get(get_skill).post(update_skill).delete(delete_skill).layer(axum::extract::DefaultBodyLimit::max(SKILL_BODY_LIMIT)))
        .route("/orgs/{orgID}/skills/{skillID}/grants", get(list_resource_grants).post(create_resource_grant))
        .route("/orgs/{orgID}/skills/{skillID}/grants/{grantID}", get(get_resource_grant).delete(delete_resource_grant))
        .route("/orgs/{orgID}/projects/{projectID}/skills", get(list_project_skills))
        // ---- Virtual Memory Stores & Files ----
        .route("/orgs/{orgID}/projects/{projectID}/memory-stores", get(list_project_memory_stores).post(create_memory_store))
        .route("/orgs/{orgID}/projects/{projectID}/memory-stores/{memoryStoreID}", get(get_memory_store).patch(patch_memory_store).delete(delete_memory_store))
        .route("/orgs/{orgID}/projects/{projectID}/memory-stores/{memoryStoreID}/files", get(list_memory_files))
        .route("/orgs/{orgID}/projects/{projectID}/memory-stores/{memoryStoreID}/file", get(download_memory_file).put(write_memory_file).delete(delete_memory_file).layer(axum::extract::DefaultBodyLimit::max(MAX_MEMORY_FILE_BYTES)))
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
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/tool-calls/{toolCallID}/result", post(submit_tool_call_result).layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES)))
        .route("/orgs/{orgID}/projects/{projectID}/interactions", get(list_project_interactions))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/interactions", get(list_agent_interactions))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/interactions/{interactionID}/resolve", post(resolve_interaction))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/artifacts/{artifactID}", get(get_artifact))
        .route("/orgs/{orgID}/projects/{projectID}/agents/{agentID}/artifacts/{artifactID}/content", get(get_artifact_content))
        // ---- Machines, Machine Pools, Grants & Daemon API ----
        .route("/orgs/{orgID}/machines", get(list_org_machines).post(create_machine))
        .route("/orgs/{orgID}/machines/connect", post(connect_machine))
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
        .route("/daemon/processes/{processID}/file", get(daemon_download_file).post(daemon_upload_file).layer(axum::extract::DefaultBodyLimit::max(DAEMON_MAX_FILE_UPLOAD_BYTES)))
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
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/oauth/setup", post(unavailable_provider_setup))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/slack-setup", post(setup_slack_integration))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/github-setup", post(setup_github_integration))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/github-setup/installations", post(unavailable_provider_setup))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/github-repositories", get(list_github_repositories))
        // ---- Multi-Agent Swarms ----
        .route("/orgs/{orgID}/projects/{projectID}/swarms/validate", post(validate_swarm))
        .route("/orgs/{orgID}/projects/{projectID}/swarms/run", post(run_swarm))
        // ---- Open Factory Spec (OFS v0.2.0) ----
        .route("/orgs/{orgID}/projects/{projectID}/open-factory/validate", post(validate_open_factory).layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES)))
        .route("/orgs/{orgID}/projects/{projectID}/open-factory/run", post(run_open_factory).layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES)))
        .route("/orgs/{orgID}/projects/{projectID}/open-factory/runs", get(list_open_factory_runs))
        .route("/orgs/{orgID}/projects/{projectID}/open-factory/runs/{runID}", get(get_open_factory_run))
        .route("/orgs/{orgID}/projects/{projectID}/open-factory/runs/{runID}/resume", post(resume_open_factory).layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES)))
        .route("/orgs/{orgID}/projects/{projectID}/open-factory/benchmark", post(benchmark_open_factory).layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES)))
        .route("/orgs/{orgID}/projects/{projectID}/open-factory/trigger", post(trigger_open_factory).layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES)))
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
                HeaderName::from_static("mcp-protocol-version"),
                HeaderName::from_static("mcp-method"),
                HeaderName::from_static("mcp-name"),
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
        .route("/api/auth/oidc/start", get(oidc::start))
        .route("/api/auth/oidc/callback", get(oidc::callback))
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
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY_BYTES))
        .layer(middleware::map_response(crate::error::v1_rejection))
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

fn caller_trace(headers: &HeaderMap) -> Option<cobordum_domain::webhook::TraceParent> {
    let mut values = headers.get_all("traceparent").iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    cobordum_domain::webhook::TraceParent::parse(value)
}

/// Metric series are never freed. A client chooses both the method and the
/// path, so only values from a fixed set may become labels.
fn metric_method(method: &Method) -> &'static str {
    match method.as_str() {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "OPTIONS" => "OPTIONS",
        _ => "OTHER",
    }
}

/// Global HTTP observability middleware: propagates W3C `traceparent` and records Prometheus
/// request count + latency histograms per matched route. Unknown paths share one label.
async fn http_observability_middleware(
    State(app): State<Application>,
    req: Request,
    next: Next,
) -> Response {
    let start = Instant::now();
    let method = metric_method(req.method());
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |m| m.as_str().to_owned());
    let traceparent = caller_trace(req.headers())
        .map(|parent| parent.to_string())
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
    let mut resp = tracing::Instrument::instrument(next.run(req), span).await;
    let status = resp.status().as_u16();
    app.deps
        .metrics
        .record_http_request(method, &route, status, start.elapsed().as_secs_f64());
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

/// Load a resource only if its tenant and parent match the requested scope.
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

fn token_rate_limit_prefix(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    hex::encode(&digest[..8])
}

fn has_media_type(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case(expected))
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

DEFAULT_API_URL='{api_url}'
DEFAULT_RELEASE_BASE_URL='{release_url}'
COBORDUM_API_URL="${{COBORDUM_API_URL:-$DEFAULT_API_URL}}"
COBORDUM_RELEASE_BASE_URL="${{COBORDUM_RELEASE_BASE_URL:-$DEFAULT_RELEASE_BASE_URL}}"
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
mkdir -p "$INSTALL_DIR" 2>/dev/null || true
if [ -w "$INSTALL_DIR" ]; then
  mv "${{TMPDIR_WORK}}/${{ARTIFACT}}" "$TARGET_PATH"
elif command -v sudo >/dev/null 2>&1; then
  sudo mkdir -p "$INSTALL_DIR"
  sudo mv "${{TMPDIR_WORK}}/${{ARTIFACT}}" "$TARGET_PATH"
else
  echo "Cannot write to ${{INSTALL_DIR}} and sudo is unavailable" >&2
  exit 1
fi

echo "Installed ${{BIN_NAME}} to ${{TARGET_PATH}} (SHA-256 verified)"
# Keep the shell alive until install returns so the EXIT trap removes the checksum.
"$TARGET_PATH" --api-url "$COBORDUM_API_URL" install "$@"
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

/// The longest OAuth client ID or scope list accepted before a caller signs in.
const MAX_ANONYMOUS_FIELD_BYTES: usize = 2048;

/// Consume one attempt from a bucket. Key identity buckets by the normalized
/// value the service uses, or a respelling of one account gets a fresh limit.
async fn limit_attempts(
    app: &Application,
    key: &str,
    per_minute: u64,
    message: &str,
) -> DomainResult<()> {
    let decision = app
        .deps
        .rate_limiter
        .check(key, per_minute, 60, per_minute)
        .await?;
    if decision.allowed {
        Ok(())
    } else {
        Err(DomainError::rate_limited(
            message,
            decision.retry_after_seconds,
        ))
    }
}

#[derive(Deserialize)]
struct SignupReq {
    email: String,
}

async fn auth_signup(
    State(app): State<Application>,
    Json(req): Json<SignupReq>,
) -> ApiResult<impl IntoResponse> {
    let message = "too many signup attempts; try again later";
    let email = normalize_email(&req.email)?;
    limit_attempts(&app, &format!("auth:signup:{email}"), 5, message).await?;
    // A caller can rotate the address, and each accepted request sends mail.
    limit_attempts(&app, "auth:signup", 600, message).await?;
    let _ = app.auth_org.signup_request(&email).await?;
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
    let email = normalize_email(&req.email)?;
    limit_attempts(
        &app,
        &format!("auth:login:{email}"),
        10,
        "too many login attempts; try again later",
    )
    .await?;
    let tokens = app.auth_org.login(&email, &req.password).await?;
    Ok(session_cookie_response(&app, tokens))
}

#[derive(Deserialize)]
struct PasswordResetRequestReq {
    email: String,
}

/// Bound the resets still running after their responses.
static PASSWORD_RESETS: Semaphore = Semaphore::const_new(64);

/// Only a registered address stores a token and waits for the mail provider.
/// Do that work after the response, so that neither its status nor its
/// latency reveals whether the account exists.
async fn auth_password_reset_request(
    State(app): State<Application>,
    Json(req): Json<PasswordResetRequestReq>,
) -> ApiResult<impl IntoResponse> {
    let email = normalize_email(&req.email)?;
    limit_attempts(
        &app,
        &format!("auth:pw_reset_req:{email}"),
        5,
        "too many password reset requests; try again later",
    )
    .await?;
    if !app.deps.config.password_reset_enabled {
        return Err(DomainError::forbidden("password reset is disabled").into());
    }
    let permit = PASSWORD_RESETS
        .try_acquire()
        .map_err(|_| DomainError::rate_limited("password reset is busy; try again later", 5))?;
    tokio::spawn(async move {
        let _permit = permit;
        if let Err(err) = app.auth_org.request_password_reset(&email).await {
            tracing::error!(%err, "password reset request failed");
        }
    });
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
    cobordum_app::auth_org_service::OAuthScope::parse(&params.scope)?;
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
    if client_id.len().max(scope.len()) > MAX_ANONYMOUS_FIELD_BYTES {
        return Err(DomainError::validation("client_id or scope is too long").into());
    }
    let message = "too many device code requests";
    limit_attempts(&app, &format!("auth:device_code:{client_id}"), 30, message).await?;
    // A caller can rotate the client ID, and each request stores a row.
    limit_attempts(&app, "auth:device_code", 1200, message).await?;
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

/// The name and attributes of a cookie that no other origin can set over HTTPS.
fn cookie_name(app: &Application, name: &str) -> (String, &'static str) {
    if !app.deps.config.allow_insecure_dev_defaults
        || app.deps.config.public_url.starts_with("https://")
    {
        (format!("__Host-{name}"), "; Secure")
    } else {
        (name.to_owned(), "")
    }
}

fn session_cookies(
    app: &Application,
    tokens: &cobordum_app::auth_org_service::AuthSessionTokens,
) -> HeaderMap {
    let (name, secure) = cookie_name(app, "cobordum_session");
    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(&format!(
        "{name}={}; HttpOnly; SameSite=Lax; Path=/{secure}",
        tokens.session_token
    )) {
        headers.append(header::SET_COOKIE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&format!(
        "cobordum_csrf={}; SameSite=Lax; Path=/{secure}",
        tokens.csrf_token
    )) {
        headers.append(header::SET_COOKIE, v);
    }
    headers
}

fn session_cookie_response(
    app: &Application,
    tokens: cobordum_app::auth_org_service::AuthSessionTokens,
) -> impl IntoResponse + use<> {
    (
        StatusCode::OK,
        session_cookies(app, &tokens),
        Json(serde_json::json!({
            "user": tokens.user,
            "csrf_token": tokens.csrf_token,
        })),
    )
}

async fn auth_logout(
    State(app): State<Application>,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    if let Some(session) = crate::auth_extract::session_cookie(&app, &headers) {
        let csrf = headers.get("x-cobordum-csrf").and_then(|h| h.to_str().ok());
        match app.auth_org.authenticate_session(session, csrf, true).await {
            Ok(_) => app.auth_org.logout_session(session).await?,
            Err(err) if err.code == ErrorCode::Unauthorized => {} // Already logged out.
            Err(err) => return Err(ApiError(err)),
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
    Ok((
        StatusCode::OK,
        out_headers,
        Json(serde_json::json!({"status": "ok"})),
    ))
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

    if let Some(oidc) = &app.deps.config.oidc {
        let mut connector = serde_json::json!({
            "id": "oidc_env",
            "kind": "oidc",
            "display_name": oidc.name,
            "issuer": oidc.issuer,
            "enabled": true,
        });
        if oidc.sign_in.is_some() {
            connector["sign_in_url"] = serde_json::json!(format!("{iss}/api/auth/oidc/start"));
        }
        connectors.push(connector);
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
    scope: Option<axum::Extension<cobordum_app::auth_org_service::OAuthScope>>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = app.auth_org.get_me(&ctx).await?;
    let mut claims = serde_json::json!({"sub": user.id.encode()});
    if scope.is_none_or(|s| s.email) {
        claims["email"] = user.email.into();
        claims["email_verified"] = user.email_verified.into();
    }
    Ok(Json(claims))
}

async fn get_tool_catalog() -> Json<&'static serde_json::Value> {
    Json(cobordum_app::platform_service::tool_catalog())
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

/// A verification rehashes the installation's log from its first entry.
static AUDIT_VERIFICATION: Semaphore = Semaphore::const_new(1);

async fn verify_org_audit_logs(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    limit_attempts(
        &app,
        &format!("audit:verify:{oid}"),
        6,
        "too many audit verifications; try again later",
    )
    .await?;
    // One user can manage many organizations, so also run one at a time.
    let _permit = AUDIT_VERIFICATION
        .acquire()
        .await
        .map_err(|e| DomainError::internal(e.to_string()))?;
    let (verification, checkpoint) = app.audit.verify_and_checkpoint(true).await?;
    Ok(Json(serde_json::json!({
        "verification": verification,
        "checkpoint": checkpoint,
    })))
}

fn default_true() -> bool {
    true
}

// ==================== AGENT CONFIGS, PROFILES, AGENTS, TURNS, EVENTS, INTERACTIONS ====================

fn default_yaml_fmt() -> ConfigSourceFormat {
    ConfigSourceFormat::Yaml
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInputReq {
    actor: Option<cobordum_domain::identity::ExternalActorParams>,
    #[serde(default)]
    content_blocks: Vec<ContentBlock>,
    message: Option<String>,
    #[serde(default = "default_delivery")]
    delivery_mode: AgentInputDeliveryMode,
    #[serde(default)]
    sync: bool,
    scheduled_for: Option<chrono::DateTime<chrono::Utc>>,
    cancel_open_interactions: Option<bool>,
}
fn default_delivery() -> AgentInputDeliveryMode {
    AgentInputDeliveryMode::Queued
}

fn idempotency_key(headers: &HeaderMap) -> DomainResult<Option<&str>> {
    let invalid = || DomainError::validation("invalid Idempotency-Key");
    let mut keys = headers.get_all("idempotency-key").iter();
    let Some(value) = keys.next() else {
        return Ok(None);
    };
    if keys.next().is_some() {
        return Err(invalid());
    }
    let key = value.to_str().map_err(|_| invalid())?;
    cobordum_domain::execution::validate_idempotency_key(key)?;
    Ok(Some(key))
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
    if !req.content_blocks.is_empty() && req.message.is_some() {
        return Err(DomainError::validation("provide either message or content_blocks").into());
    }
    let mut blocks = req.content_blocks;
    if blocks.is_empty()
        && let Some(msg) = req.message
    {
        blocks.push(ContentBlock::Text {
            text: msg,
            metadata: None,
        });
    }
    if req.delivery_mode == AgentInputDeliveryMode::Immediate {
        return Err(DomainError::validation("delivery_mode must be queued or steering").into());
    }
    if req.cancel_open_interactions.is_some()
        && (req.delivery_mode != AgentInputDeliveryMode::Steering || req.scheduled_for.is_some())
    {
        return Err(DomainError::validation(
            "cancel_open_interactions requires unscheduled steering delivery",
        )
        .into());
    }
    let idem = idempotency_key(&headers)?.map(str::to_owned);
    let (input, summary, created) = app
        .agent_runtime
        .submit_input(
            &ctx,
            oid,
            pid,
            aid,
            cobordum_app::agent_runtime_service::InputSubmission {
                trace_parent: caller_trace(&headers),
                blocks,
                delivery_mode: req.delivery_mode,
                idempotency_key: idem,
                execute_synchronously: req.sync,
                scheduled_for: req.scheduled_for,
                cancel_open_interactions: req.cancel_open_interactions.unwrap_or(false),
                actor: req.actor,
            },
        )
        .await?;
    Ok((
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(serde_json::json!({"agent_input": input_response(&input)?, "turn_summary": summary})),
    ))
}

// Keep legacy fields for current CLI clients while exposing the documented wire names.
fn input_response(input: &AgentInputRecord) -> DomainResult<serde_json::Value> {
    let mut response =
        serde_json::to_value(input).map_err(|e| DomainError::internal(e.to_string()))?;
    response["queued_at"] = serde_json::json!(input.created_at);
    if let Some(key) = &input.idempotency_key {
        response["input_idempotency_key"] = serde_json::json!(key);
    }
    Ok(response)
}

async fn get_input_backlog(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id)): Path<(String, String, String)>,
    Query(page): Query<Page>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    ctx.require_project(oid, pid, Action::AgentRead)?;
    let _ = get_scoped_resource(
        &app,
        KIND_AGENT,
        &agent_id,
        Some(&org_id),
        Some(&project_id),
        None,
        "agent not found",
    )
    .await?;
    let rows = app
        .deps
        .resources
        .pending_inputs(oid, pid, aid, PendingInputs::ReceivedAndScheduled)
        .await?;
    let parsed: Vec<AgentInputRecord> = rows
        .into_iter()
        .map(|r| {
            serde_json::from_value(r.payload).map_err(|e| DomainError::internal(e.to_string()))
        })
        .collect::<DomainResult<_>>()?;
    let (parsed, next_cursor) = page.take(
        &format!("backlog/{agent_id}"),
        parsed,
        |i| {
            if i.state == AgentInputState::Scheduled {
                (2, 0, i.scheduled_for.unwrap_or(i.created_at), i.id.encode())
            } else {
                (
                    u8::from(i.delivery_mode != AgentInputDeliveryMode::Steering),
                    i.backlog_order,
                    i.created_at,
                    i.id.encode(),
                )
            }
        },
        false,
    )?;
    let inputs = parsed
        .iter()
        .map(input_response)
        .collect::<DomainResult<Vec<_>>>()?;
    Ok(Json(
        serde_json::json!({"inputs": inputs, "data": inputs, "next_cursor": next_cursor}),
    ))
}

async fn cancel_agent_input(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id, input_id)): Path<(String, String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    let rec = get_scoped_resource(
        &app,
        KIND_AGENT_INPUT,
        &input_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        Some(&agent_id),
        "agent input not found",
    )
    .await?;
    // Without its answer, a paused turn could never continue.
    if rec.payload["input_kind"] != "content" {
        return Err(DomainError::conflict(
            "only content inputs can be canceled; cancel the agent to abandon a paused turn",
        )
        .into());
    }
    // Race the same claim as the worker. A terminal row must survive for idempotent retries.
    // A scheduled row may be released between our read and the first compare-and-swap.
    let now = app.deps.clock.now();
    let resources = &app.deps.resources;
    let canceled = (rec.state.as_deref() == Some("scheduled")
        && resources
            .transition_state(KIND_AGENT_INPUT, &input_id, "scheduled", "canceled", now)
            .await?)
        || resources
            .transition_state(KIND_AGENT_INPUT, &input_id, "received", "canceled", now)
            .await?;
    if !canceled {
        return Err(DomainError::conflict("input is no longer waiting").into());
    }
    Ok(Json(serde_json::json!({"ok": true})))
}

async fn update_waiting_input(
    app: &Application,
    ctx: &AuthContext,
    (org_id, project_id, agent_id, input_id): (String, String, String, String),
    edit: BacklogEdit,
    cancel_open_interactions: bool,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    let iid = PublicId::parse(IdKind::AgentInput, &input_id)?;
    let input = if edit == BacklogEdit::Promote {
        app.agent_runtime
            .promote_queued_input(ctx, oid, pid, aid, iid, cancel_open_interactions)
            .await?
    } else {
        let rec = app
            .deps
            .resources
            .edit_waiting_input(
                oid,
                pid,
                aid,
                iid,
                edit,
                Vec::new(),
                &mut [],
                app.deps.clock.now(),
            )
            .await?;
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?
    };
    let mut result = serde_json::json!({"ok": true, "agent_input": input_response(&input)?});
    if matches!(edit, BacklogEdit::Promote | BacklogEdit::Demote) {
        result["input_id"] = input_id.into();
        result["delivery_mode"] = serde_json::json!(input.delivery_mode);
    } else {
        result["status"] = "moved".into();
    }
    Ok(Json(result))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MovePosition {
    Named(String),
    Rank(i64),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoveAgentInputReq {
    position: Option<MovePosition>,
    anchor_input_id: Option<String>,
    // Earlier clients supplied exactly one of these aliases.
    priority: Option<i64>,
    backlog_order: Option<i64>,
    before_input_id: Option<String>,
    after_input_id: Option<String>,
}

impl MoveAgentInputReq {
    fn edit(self) -> DomainResult<BacklogEdit> {
        let invalid = || {
            DomainError::validation(
                "specify one position, with anchor_input_id only for before or after",
            )
        };
        let parse_anchor = |id: &str| PublicId::parse(IdKind::AgentInput, id);
        let mut choices = Vec::new();
        if let Some(position) = self.position {
            choices.push(match (position, self.anchor_input_id.as_deref()) {
                (MovePosition::Rank(rank), None) => BacklogEdit::Rank(rank),
                (MovePosition::Named(name), None) if name == "front" => BacklogEdit::Front,
                (MovePosition::Named(name), None) if name == "back" => BacklogEdit::Back,
                (MovePosition::Named(name), Some(id)) if name == "before" => {
                    BacklogEdit::Before(parse_anchor(id)?)
                }
                (MovePosition::Named(name), Some(id)) if name == "after" => {
                    BacklogEdit::After(parse_anchor(id)?)
                }
                _ => return Err(invalid()),
            });
        } else if self.anchor_input_id.is_some() {
            return Err(invalid());
        }
        choices.extend(self.priority.map(BacklogEdit::Rank));
        choices.extend(self.backlog_order.map(BacklogEdit::Rank));
        if let Some(id) = self.before_input_id {
            choices.push(BacklogEdit::Before(parse_anchor(&id)?));
        }
        if let Some(id) = self.after_input_id {
            choices.push(BacklogEdit::After(parse_anchor(&id)?));
        }
        match choices.as_slice() {
            [choice] => Ok(*choice),
            _ => Err(invalid()),
        }
    }
}

async fn move_agent_input(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String, String)>,
    Json(req): Json<MoveAgentInputReq>,
) -> ApiResult<Json<serde_json::Value>> {
    update_waiting_input(&app, &ctx, path, req.edit()?, false).await
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct PromoteAgentInputReq {
    #[serde(default)]
    cancel_open_interactions: bool,
}

async fn promote_input_steering(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String, String)>,
    body: Option<Json<PromoteAgentInputReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let cancel = body.is_some_and(|req| req.cancel_open_interactions);
    update_waiting_input(&app, &ctx, path, BacklogEdit::Promote, cancel).await
}

async fn demote_input_queued(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    update_waiting_input(&app, &ctx, path, BacklogEdit::Demote, false).await
}
