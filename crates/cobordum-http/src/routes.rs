//! Complete Axum HTTP Router implementing Cobordum's 211 OpenAPI routes, Auth/OIDC/OAuth routes,
//! `/mcp` server (75 tools), SSE streaming, Daemon WebSockets, Prometheus `/metrics`, `/healthz`,
//! `/readyz`, Tamper-Evident Audit API, Eval Suites API, Recursive Learning API, and PQC Public Keys.

use crate::auth_extract::AuthPrincipal;
use crate::daemon_ws::daemon_runtime_socket;
use crate::error::{ApiError, ApiResult};
use crate::sse::stream_agent_events;
use axum::body::Bytes;
use axum::extract::{MatchedPath, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use cobordum_app::Application;
use cobordum_app::agent_runtime_service::{
    AgentInputRecord, AgentProfile, KIND_AGENT, KIND_AGENT_INPUT, KIND_AGENT_PROFILE,
    KIND_ARTIFACT, KIND_CONFIGURED_MODEL, KIND_INTERACTION, KIND_MODEL_PROVIDER, KIND_TOOL_CALL,
};
use cobordum_app::auth_org_service::{
    KIND_ACTOR, KIND_INVITATION, KIND_ORG_API_KEY, KIND_PROJECT,
};
use cobordum_app::eval_learning_service::{KIND_EVAL_RUN, KIND_EVAL_SUITE, KIND_LEARNING_CYCLE};
use cobordum_app::platform_service::{
    KIND_BUDGET, KIND_CRON_TRIGGER, KIND_DAEMON_RUNTIME, KIND_EVENT_WEBHOOK, KIND_INTEGRATION,
    KIND_INTEGRATION_SUB, KIND_MACHINE, KIND_MACHINE_GRANT, KIND_MACHINE_POOL, KIND_MODEL_GRANT,
    KIND_OTEL_EXPORTER, KIND_POOL_GRANT,
};
use cobordum_app::secret_skill_memory_service::{
    KIND_MEMORY_STORE, KIND_SECRET, KIND_SECRET_GRANT, KIND_SKILL, KIND_SKILL_GRANT,
};
use cobordum_domain::agent_config::{ConfigSourceFormat, MemoryStoreAccess};
use cobordum_domain::budget::{BudgetInterval, BudgetScope};
use cobordum_domain::cron::{CronTrigger, CronTriggerTarget, render_cron_template};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::eval::EvalCase;
use cobordum_domain::events::ContentBlock;
use cobordum_domain::execution::{AgentInputDeliveryMode, ToolCallOutcome};
use cobordum_domain::integration::IntegrationKind;
use cobordum_domain::interaction::InteractionResolution;
use cobordum_domain::learning::RecursiveLearningPolicy;
use cobordum_domain::machine::SandboxProviderKind;
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, OrgRole, ProjectRole};
use cobordum_domain::sandbox_contract::SandboxIsolationMode;
use cobordum_domain::secret::{SecretKind, SecretOwnerKind};
use cobordum_domain::tool_catalog::builtin_tool_catalog;
use cobordum_domain::webhook::{
    OtelAuthKind, OtelExporterEncoding, OtelExporterVariant, WebhookEventType, WebhookScopeType,
};
use cobordum_ports::model_provider::{ModelApiFormat, ModelApiVariant};
use cobordum_ports::storage::StoredResource;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::time::Instant;
use subtle::ConstantTimeEq;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const OPENAPI_YAML: &str = include_str!("../../../api/openapi/openapi.yaml");

pub fn build_router(app: Application) -> Router {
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
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/slack-setup", post(setup_integration))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/github-setup", post(setup_integration))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/github-setup/installations", post(setup_integration))
        .route("/orgs/{orgID}/projects/{projectID}/integrations/{integrationID}/github-repositories", get(list_github_repositories))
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
        .route("/install/cobordum-daemon.sh", get(cobordum_daemon_install_script))
        // ---- MCP Server & Well-Known OIDC/OAuth Discovery ----
        .route("/mcp", post(mcp_endpoint))
        .route("/mcp/server-card", get(mcp_server_card))
        .route("/.well-known/openid-configuration", get(oidc_discovery))
        .route("/.well-known/oauth-authorization-server", get(oidc_discovery))
        .route("/.well-known/jwks.json", get(jwks_endpoint))
        .route("/.well-known/oauth-protected-resource/mcp", get(mcp_protected_resource))
        .route("/.well-known/oauth-client.json", get(mcp_oauth_client_metadata))
        // ---- Public Auth Routes ----
        .route("/api/auth/signup", post(auth_signup))
        .route("/api/auth/email/verify", post(auth_verify_email))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/logout", post(auth_logout))
        .route("/api/auth/connectors", get(auth_connectors))
        .route("/api/auth/userinfo", get(auth_userinfo).post(auth_userinfo))
        // ---- Inbound Integration Webhooks ----
        .route("/api/integrations/slack/events", post(slack_events_webhook))
        .route("/api/integrations/slack/actions", post(slack_actions_webhook))
        .route("/api/integrations/discord/{application_id}/interactions", post(discord_interactions_webhook))
        .route("/api/integrations/github/events", post(github_events_webhook))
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

#[allow(clippy::too_many_arguments)]
async fn patch_scoped_resource(
    app: &Application,
    kind: &str,
    id: &str,
    org_id: Option<&str>,
    project_id: Option<&str>,
    parent_id: Option<&str>,
    patch_body: serde_json::Value,
    not_found_msg: &str,
) -> DomainResult<serde_json::Value> {
    let mut rec =
        get_scoped_resource(app, kind, id, org_id, project_id, parent_id, not_found_msg).await?;
    let immutable = [
        "id",
        "org_id",
        "project_id",
        "created_at",
        "secret_hash",
        "token_hash",
        "password_hash",
        "encrypted_payload",
    ];
    if let (Some(dst), Some(src)) = (rec.payload.as_object_mut(), patch_body.as_object()) {
        for (k, v) in src {
            if !immutable.contains(&k.as_str()) {
                dst.insert(k.clone(), v.clone());
            }
        }
        let now = app.deps.clock.now();
        dst.insert("updated_at".to_owned(), serde_json::json!(now));
        if let Some(new_name) = dst.get("name").and_then(serde_json::Value::as_str) {
            rec.name = Some(new_name.to_owned());
        }
        rec.updated_at = now;
    }
    let out = rec.payload.clone();
    app.deps.resources.upsert(rec).await?;
    Ok(out)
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
    let script = format!(
        "#!/bin/sh\nset -eu\nexport COBORDUM_API_URL='{}'\nexport COBORDUM_DAEMON_RELEASE_URL='{}'\necho 'Install cobordum-daemon pointing to $COBORDUM_API_URL'\n",
        app.deps.config.public_api_url, app.deps.config.daemon_release_url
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
        "token_endpoint": format!("{iss}/api/auth/device/token"),
        "scopes_supported": ["openid", "email"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "client_id_metadata_document_supported": true,
        "authorization_response_iss_parameter_supported": true,
    }))
}

async fn jwks_endpoint(State(app): State<Application>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "keys": [],
        "pqc_hybrid_signer": {
            "kid": app.deps.pqc_signer.key_id(),
            "alg": app.deps.pqc_signer.algorithm_name(),
            "public_key_bundle_b64": app.deps.pqc_signer.public_key_bundle_b64(),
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

// ==================== AUTH ROUTES ====================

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
    Ok((StatusCode::ACCEPTED, Json(serde_json::json!({"status": "ok"}))))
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
    let rl = app
        .deps
        .rate_limiter
        .check("auth:verify_email", 10, 60, 10)
        .await?;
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

fn session_cookie_response(
    app: &Application,
    tokens: cobordum_app::auth_org_service::AuthSessionTokens,
) -> impl IntoResponse + use<> {
    let secure_attr = if !app.deps.config.allow_insecure_dev_defaults
        || app.deps.config.public_url.starts_with("https://")
    {
        "; Secure"
    } else {
        ""
    };
    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(&format!(
        "cobordum_session={}; HttpOnly; SameSite=Lax; Path=/{secure_attr}",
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
    if let Some(cookie_hdr) = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
    {
        for part in cookie_hdr.split(';') {
            let trimmed = part.trim();
            if let Some(tok) = trimmed
                .strip_prefix("cobordum_session=")
                .or_else(|| trimmed.strip_prefix("__Host-cobordum_session="))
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
    (StatusCode::OK, out_headers, Json(serde_json::json!({"status": "ok"})))
}

async fn auth_connectors() -> Json<serde_json::Value> {
    Json(serde_json::json!({"connectors": []}))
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
    let items = app
        .deps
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

async fn create_assistant_agent(
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    Ok(Json(serde_json::json!({"status": "ok"})))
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
        .list(Some(oid), q.after_sequence.unwrap_or(0), q.limit.unwrap_or(200))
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
    Ok((StatusCode::CREATED, Json(serde_json::json!({"project": proj}))))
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
    ctx.require_org(oid, Action::OrgManage)?;
    let mut proj = app.auth_org.get_project(&ctx, oid, pid).await?;
    proj.name = req.name;
    proj.updated_at = app.deps.clock.now();
    app.deps
        .resources
        .upsert(cobordum_ports::storage::StoredResource {
            id: pid.encode(),
            org_id: Some(oid.encode()),
            project_id: Some(pid.encode()),
            parent_id: Some(oid.encode()),
            kind: cobordum_app::auth_org_service::KIND_PROJECT.to_owned(),
            name: Some(proj.name.clone()),
            state: Some("active".to_owned()),
            payload: serde_json::to_value(&proj).map_err(|e| DomainError::internal(e.to_string()))?,
            created_at: proj.created_at,
            updated_at: proj.updated_at,
            deleted_at: None,
        })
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

async fn get_member_me(
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgRead)?;
    Ok(Json(serde_json::json!({
        "org_id": oid.encode(),
        "user_id": ctx.principal_id.encode(),
        "role": ctx.effective_org_role(oid),
    })))
}

async fn patch_member_me(
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    get_member_me(AuthPrincipal(ctx), Path(org_id)).await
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
    let m = app.auth_org.update_member_role(&ctx, oid, uid, req.role).await?;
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
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, _user_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    Ok(Json(serde_json::json!({"projects": []})))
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
    app.auth_org.set_project_role(&ctx, oid, pid, uid, req.role).await?;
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
    app.auth_org.remove_project_role(&ctx, oid, pid, uid).await?;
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
    Ok(Json(serde_json::json!({"api_keys": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    ctx.require_org(oid, Action::OrgManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_ORG_API_KEY,
        &key_id,
        Some(&oid.encode()),
        None,
        None,
        "API key not found",
    )
    .await?;
    app.deps.resources.soft_delete(KIND_ORG_API_KEY, &key_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_api_key_projects(
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, _key_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    Ok(Json(serde_json::json!({"projects": []})))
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
    app.auth_org.set_project_role(&ctx, oid, pid, kid, req.role).await?;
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
    app.auth_org.remove_project_role(&ctx, oid, pid, kid).await?;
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
    Ok(Json(serde_json::json!({"invitations": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    Ok((StatusCode::CREATED, Json(serde_json::json!({"invitation": inv}))))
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
    app.deps.resources.soft_delete(KIND_INVITATION, &inv_id).await?;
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
        .list(KIND_ACTOR, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    Ok(Json(serde_json::json!({"actors": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
        .upsert_actor(&ctx, oid, pid, &req.kind, req.external_id, &req.display_name, req.metadata)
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
    Ok(Json(serde_json::json!({"secrets": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    Ok((StatusCode::CREATED, Json(serde_json::json!({"secret": meta}))))
}

async fn start_mcp_oauth(
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_user()?;
    ctx.require_org(oid, Action::OrgRead)?;
    let flow_id = PublicId::new(IdKind::McpOauthFlow);
    Ok(Json(serde_json::json!({"flow_id": flow_id.encode()})))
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
    Ok(Json(serde_json::json!({"secret": rec.payload})))
}

async fn patch_secret(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, secret_id)): Path<(String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgSecretsManage)?;
    let updated = patch_scoped_resource(
        &app,
        KIND_SECRET,
        &secret_id,
        Some(&oid.encode()),
        None,
        None,
        body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({})),
        "secret not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"secret": updated})))
}

async fn delete_secret(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, secret_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgSecretsManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_SECRET,
        &secret_id,
        Some(&oid.encode()),
        None,
        None,
        "secret not found",
    )
    .await?;
    app.deps.resources.soft_delete(KIND_SECRET, &secret_id).await?;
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
    Ok(Json(serde_json::json!({"secret": meta, "status": "rotated"})))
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
        .list(KIND_SECRET_GRANT, Some(&oid.encode()), None, Some(&secret_id), false)
        .await?;
    Ok(Json(serde_json::json!({"grants": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    app.deps.resources.hard_delete(KIND_SECRET_GRANT, &grant_id).await?;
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
    let rows = app
        .deps
        .resources
        .list(KIND_SECRET, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    Ok(Json(serde_json::json!({"secrets": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
}

async fn get_project_secret(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, secret_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectSecretsList)?;
    let rec = get_scoped_resource(
        &app,
        KIND_SECRET,
        &secret_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        "secret not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"secret": rec.payload})))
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
    Ok(Json(serde_json::json!({"skills": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    Ok((StatusCode::CREATED, Json(serde_json::json!({"skill": skill}))))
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
    Ok(Json(serde_json::json!({"skill": rec.payload})))
}

async fn update_skill(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, _skill_id)): Path<(String, String)>,
    Json(req): Json<CreateSkillReq>,
) -> ApiResult<impl IntoResponse> {
    create_skill(State(app), AuthPrincipal(ctx), Path(org_id), Json(req)).await
}

async fn delete_skill(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, skill_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let _ = get_scoped_resource(
        &app,
        KIND_SKILL,
        &skill_id,
        Some(&oid.encode()),
        None,
        None,
        "skill not found",
    )
    .await?;
    app.deps.resources.soft_delete(KIND_SKILL, &skill_id).await?;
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
        .list(KIND_SKILL_GRANT, Some(&oid.encode()), None, Some(&skill_id), false)
        .await?;
    Ok(Json(serde_json::json!({"grants": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    app.deps.resources.hard_delete(KIND_SKILL_GRANT, &grant_id).await?;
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
        .list(KIND_SKILL_GRANT, Some(&oid.encode()), Some(&pid_str), None, false)
        .await?;
    let granted_skill_ids: std::collections::BTreeSet<String> = grants
        .into_iter()
        .filter_map(|g| g.parent_id)
        .collect();
    let rows = app
        .deps
        .resources
        .list(KIND_SKILL, Some(&oid.encode()), None, None, false)
        .await?;
    let visible: Vec<serde_json::Value> = rows
        .into_iter()
        .filter(|r| {
            r.project_id.as_deref() == Some(pid_str.as_str())
                || granted_skill_ids.contains(&r.id)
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
        .list(KIND_MEMORY_STORE, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    Ok(Json(serde_json::json!({"memory_stores": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
        .create_memory_store(&ctx, oid, pid, &req.name, &req.description, req.agent_access)
        .await?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({"memory_store": ms}))))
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

async fn patch_memory_store(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, store_id)): Path<(String, String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let updated = patch_scoped_resource(
        &app,
        KIND_MEMORY_STORE,
        &store_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({})),
        "memory store not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"memory_store": updated})))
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
    app.deps.resources.soft_delete(KIND_MEMORY_STORE, &sid.encode()).await?;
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
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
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
    Ok(Json(serde_json::json!({"path": saved_path, "digest": digest})))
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
    Ok(Json(serde_json::json!({"model_provider_configs": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    Ok((StatusCode::CREATED, Json(serde_json::json!({"model_provider_config": cfg}))))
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
    Ok(Json(serde_json::json!({"model_provider_config": rec.payload})))
}

async fn update_model_provider(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id)): Path<(String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let patch = body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({}));
    if let Some(url) = patch.get("base_url").and_then(serde_json::Value::as_str) {
        app.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(url, "model provider")?;
    }
    let updated = patch_scoped_resource(
        &app,
        KIND_MODEL_PROVIDER,
        &mpc_id,
        Some(&oid.encode()),
        None,
        None,
        patch,
        "model provider config not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"model_provider_config": updated})))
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
    app.deps.resources.soft_delete(KIND_MODEL_PROVIDER, &mpc_id).await?;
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
    let models = app.deps.model_provider.list_models(fmt, base_url, None).await?;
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
        .list(KIND_CONFIGURED_MODEL, Some(&oid.encode()), None, Some(&mpc_id), false)
        .await?;
    Ok(Json(serde_json::json!({"models": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    Ok((StatusCode::CREATED, Json(serde_json::json!({"configured_model": m}))))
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

async fn update_configured_model(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, mpc_id, mdl_id)): Path<(String, String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let updated = patch_scoped_resource(
        &app,
        KIND_CONFIGURED_MODEL,
        &mdl_id,
        Some(&oid.encode()),
        None,
        Some(&mpc_id),
        body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({})),
        "configured model not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"configured_model": updated})))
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
    app.deps.resources.soft_delete(KIND_CONFIGURED_MODEL, &mdl_id).await?;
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
        .list(KIND_MODEL_GRANT, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    Ok(Json(serde_json::json!({"model_grants": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
}

async fn create_model_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<impl IntoResponse> {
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
    let gid = PublicId::new(IdKind::ProjectModelGrant);
    let now = app.deps.clock.now();
    let payload = serde_json::json!({"id": gid.encode(), "org_id": oid.encode(), "project_id": pid.encode(), "spec": body});
    app.deps
        .resources
        .upsert(cobordum_ports::storage::StoredResource {
            id: gid.encode(),
            org_id: Some(oid.encode()),
            project_id: Some(pid.encode()),
            parent_id: Some(pid.encode()),
            kind: KIND_MODEL_GRANT.to_owned(),
            name: None,
            state: Some("active".to_owned()),
            payload: payload.clone(),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({"model_grant": payload}))))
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

async fn patch_model_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, grant_id)): Path<(String, String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let updated = patch_scoped_resource(
        &app,
        KIND_MODEL_GRANT,
        &grant_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({})),
        "model grant not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"model_grant": updated})))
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
    app.deps.resources.hard_delete(KIND_MODEL_GRANT, &grant_id).await?;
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
        other => serde_json::to_string(&other).map_err(|e| DomainError::validation(e.to_string()))?,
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
        other => serde_json::to_string(&other).map_err(|e| DomainError::validation(e.to_string()))?,
    };
    let compiled = cobordum_domain::agent_config::compile_agent_config(&source_str, req.source_format)?;
    Ok(Json(serde_json::json!({"tools": compiled.effective_tools})))
}

async fn batch_edit_agent_configs(
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(_req): Json<serde_json::Value>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    Ok(Json(serde_json::json!({"results": []})))
}

#[derive(Deserialize)]
struct DiscoverMcpReq {
    url: String,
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
    let tools = app.deps.mcp_client.discover_tools(&req.url, None).await?;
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
    Ok(Json(serde_json::to_value(cfg).map_err(|e| DomainError::internal(e.to_string()))?))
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
    Ok(Json(serde_json::json!({
        "source": cfg.source,
        "source_format": cfg.source_format,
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
        .list(KIND_AGENT_PROFILE, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    Ok(Json(serde_json::json!({"agent_profiles": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    Ok((StatusCode::CREATED, Json(serde_json::json!({"agent_profile": prof}))))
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

async fn patch_agent_profile(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, prof_id)): Path<(String, String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let updated = patch_scoped_resource(
        &app,
        KIND_AGENT_PROFILE,
        &prof_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({})),
        "agent profile not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"agent_profile": updated})))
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
    app.deps.resources.soft_delete(KIND_AGENT_PROFILE, &prof_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_profile_usage(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, _prof_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let usage = app.platform.usage_summary(&ctx, oid, Some(pid), None).await?;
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
        .list(KIND_AGENT, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    Ok(Json(serde_json::json!({"agents": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
        .launch_agent(&ctx, oid, pid, cid, prf, req.name, req.message, req.sandbox_mode, req.sync)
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
    let usage = app.platform.usage_summary(&ctx, oid, Some(pid), Some(aid)).await?;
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
        other => serde_json::to_string(&other).map_err(|e| DomainError::validation(e.to_string()))?,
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
        .send_input(&ctx, oid, pid, aid, blocks, req.delivery_mode, idem, req.sync)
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
        .list(KIND_AGENT_INPUT, Some(&oid.encode()), Some(&pid.encode()), Some(&agent_id), false)
        .await?;
    Ok(Json(serde_json::json!({"inputs": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    app.deps.resources.soft_delete(KIND_AGENT_INPUT, &input_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn move_agent_input(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id, input_id)): Path<(String, String, String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::AgentOperate)?;
    let updated = patch_scoped_resource(
        &app,
        KIND_AGENT_INPUT,
        &input_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        Some(&agent_id),
        body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({})),
        "agent input not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"agent_input": updated, "status": "moved"})))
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
    inp.delivery_mode = AgentInputDeliveryMode::Steering;
    rec.payload = serde_json::to_value(&inp).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = app.deps.clock.now();
    app.deps.resources.upsert(rec).await?;
    Ok(Json(serde_json::json!({"input_id": input_id, "delivery_mode": "steering", "agent_input": inp})))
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
    inp.delivery_mode = AgentInputDeliveryMode::Queued;
    rec.payload = serde_json::to_value(&inp).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.updated_at = app.deps.clock.now();
    app.deps.resources.upsert(rec).await?;
    Ok(Json(serde_json::json!({"input_id": input_id, "delivery_mode": "queued", "agent_input": inp})))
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
    let events = app.deps.events.list_events(aid, 0, 500).await?;
    let mut seen = BTreeMap::new();
    for ev in events {
        seen.entry(ev.turn_id.encode()).or_insert_with(|| {
            serde_json::json!({
                "id": ev.turn_id.encode(),
                "turn_sequence": ev.turn_sequence,
                "started_at": ev.created_at,
            })
        });
    }
    Ok(Json(serde_json::json!({"turns": seen.into_values().collect::<Vec<_>>()})))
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
    Ok(Json(serde_json::json!({
        "resourceSpans": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "cobordum"}}]},
            "scopeSpans": [{
                "scope": {"name": "cobordum"},
                "spans": events.iter().map(|ev| serde_json::json!({
                    "traceId": hex::encode(tid.uuid().as_bytes()),
                    "spanId": hex::encode(&ev.id.uuid().as_bytes()[..8]),
                    "name": format!("{:?}", ev.event_kind),
                    "startTimeUnixNano": ev.created_at.timestamp_nanos_opt().unwrap_or(0).to_string(),
                })).collect::<Vec<_>>()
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
        .list(KIND_TOOL_CALL, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    Ok(Json(serde_json::json!({"tool_calls": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
        .list(KIND_TOOL_CALL, Some(&oid.encode()), Some(&pid.encode()), Some(&agent_id), false)
        .await?;
    Ok(Json(serde_json::json!({"tool_calls": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
        .list(KIND_INTERACTION, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    Ok(Json(serde_json::json!({"interactions": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
        .list(KIND_INTERACTION, Some(&oid.encode()), Some(&pid.encode()), Some(&agent_id), false)
        .await?;
    Ok(Json(serde_json::json!({"interactions": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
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
    Ok(Json(serde_json::json!({"machines": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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

async fn patch_machine(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, machine_id)): Path<(String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::MachineManage)?;
    let updated = patch_scoped_resource(
        &app,
        KIND_MACHINE,
        &machine_id,
        Some(&oid.encode()),
        None,
        None,
        body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({})),
        "machine not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"machine": updated})))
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
    app.deps.resources.soft_delete(KIND_MACHINE, &machine_id).await?;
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
    Ok(Json(serde_json::json!({"tokens": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
}

async fn create_daemon_token(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, machine_id)): Path<(String, String)>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let mid = PublicId::parse(IdKind::Machine, &machine_id)?;
    let (tid, raw) = app.platform.mint_daemon_token(&ctx, oid, mid, "api").await?;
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
        .list(KIND_MACHINE_GRANT, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    let granted_ids: std::collections::BTreeSet<String> = grants
        .into_iter()
        .filter_map(|g| {
            g.payload
                .pointer("/spec/machine_id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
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
        .list(KIND_MACHINE_GRANT, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    Ok(Json(serde_json::json!({"machine_grants": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
}

async fn create_machine_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<impl IntoResponse> {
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
    if let Some(mid) = body.get("machine_id").and_then(serde_json::Value::as_str) {
        let _ = get_scoped_resource(
            &app,
            KIND_MACHINE,
            mid,
            Some(&oid.encode()),
            None,
            None,
            "machine not found",
        )
        .await?;
    }
    let gid = PublicId::new(IdKind::ProjectMachineGrant);
    let now = app.deps.clock.now();
    let payload = serde_json::json!({"id": gid.encode(), "org_id": oid.encode(), "project_id": pid.encode(), "spec": body});
    app.deps
        .resources
        .upsert(cobordum_ports::storage::StoredResource {
            id: gid.encode(),
            org_id: Some(oid.encode()),
            project_id: Some(pid.encode()),
            parent_id: Some(pid.encode()),
            kind: KIND_MACHINE_GRANT.to_owned(),
            name: None,
            state: Some("active".to_owned()),
            payload: payload.clone(),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({"machine_grant": payload}))))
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
    app.deps.resources.hard_delete(KIND_MACHINE_GRANT, &grant_id).await?;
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
    Ok(Json(serde_json::json!({"machine_pools": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    Ok((StatusCode::CREATED, Json(serde_json::json!({"machine_pool": pool}))))
}

async fn check_pool_connection(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<CreatePoolReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::MachineManage)?;
    app.deps
        .machine_provider
        .check_connection(req.provider, &req.provider_config, None)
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

async fn update_machine_pool(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, pool_id)): Path<(String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::MachineManage)?;
    let updated = patch_scoped_resource(
        &app,
        KIND_MACHINE_POOL,
        &pool_id,
        Some(&oid.encode()),
        None,
        None,
        body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({})),
        "machine pool not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"machine_pool": updated})))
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
    app.deps.resources.soft_delete(KIND_MACHINE_POOL, &pool_id).await?;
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
        .list(KIND_POOL_GRANT, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    Ok(Json(serde_json::json!({"machine_pool_grants": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
}

async fn create_pool_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<impl IntoResponse> {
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
    if let Some(pool_id) = body.get("machine_pool_id").and_then(serde_json::Value::as_str) {
        let _ = get_scoped_resource(
            &app,
            KIND_MACHINE_POOL,
            pool_id,
            Some(&oid.encode()),
            None,
            None,
            "machine pool not found",
        )
        .await?;
    }
    let gid = PublicId::new(IdKind::ProjectMachinePoolGrant);
    let now = app.deps.clock.now();
    let payload = serde_json::json!({"id": gid.encode(), "org_id": oid.encode(), "project_id": pid.encode(), "spec": body});
    app.deps
        .resources
        .upsert(cobordum_ports::storage::StoredResource {
            id: gid.encode(),
            org_id: Some(oid.encode()),
            project_id: Some(pid.encode()),
            parent_id: Some(pid.encode()),
            kind: KIND_POOL_GRANT.to_owned(),
            name: None,
            state: Some("active".to_owned()),
            payload: payload.clone(),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({"machine_pool_grant": payload}))))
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

async fn patch_pool_grant(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, grant_id)): Path<(String, String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let updated = patch_scoped_resource(
        &app,
        KIND_POOL_GRANT,
        &grant_id,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({})),
        "pool grant not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"machine_pool_grant": updated})))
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
    app.deps.resources.hard_delete(KIND_POOL_GRANT, &grant_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn daemon_bootstrap(AuthPrincipal(ctx): AuthPrincipal) -> ApiResult<Json<serde_json::Value>> {
    ctx.require_machine_daemon()?;
    Ok(Json(serde_json::json!({
        "installation_id": PublicId::new(IdKind::Installation).encode(),
        "machine_id": ctx.principal_id.encode(),
    })))
}

async fn daemon_report_failure(AuthPrincipal(ctx): AuthPrincipal) -> ApiResult<StatusCode> {
    ctx.require_machine_daemon()?;
    Ok(StatusCode::NO_CONTENT)
}

async fn daemon_register_runtime(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<Json<serde_json::Value>> {
    ctx.require_machine_daemon()?;
    let rt_id = PublicId::new(IdKind::DaemonRuntime);
    let now = app.deps.clock.now();
    app.deps
        .resources
        .upsert(cobordum_ports::storage::StoredResource {
            id: rt_id.encode(),
            org_id: None,
            project_id: None,
            parent_id: Some(ctx.principal_id.encode()),
            kind: KIND_DAEMON_RUNTIME.to_owned(),
            name: None,
            state: Some("active".to_owned()),
            payload: body,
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
    let _ = get_scoped_resource(
        &app,
        KIND_DAEMON_RUNTIME,
        &rt_id,
        None,
        None,
        Some(&ctx.principal_id.encode()),
        "daemon runtime not found",
    )
    .await?;
    app.deps.resources.soft_delete(KIND_DAEMON_RUNTIME, &rt_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn daemon_sleep_runtime(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(rt_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    ctx.require_machine_daemon()?;
    let _ = get_scoped_resource(
        &app,
        KIND_DAEMON_RUNTIME,
        &rt_id,
        None,
        None,
        Some(&ctx.principal_id.encode()),
        "daemon runtime not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"sleep_approved": true})))
}

async fn daemon_git_credentials(
    AuthPrincipal(ctx): AuthPrincipal,
    Path(_proc_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    ctx.require_machine_daemon()?;
    Ok(Json(serde_json::json!({"username": "x-access-token", "password": ""})))
}

async fn daemon_skill_archive(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(skill_id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    ctx.require_machine_daemon()?;
    let machine = app
        .deps
        .resources
        .get(KIND_MACHINE, &ctx.principal_id.encode())
        .await?
        .ok_or_else(|| DomainError::not_found("machine not found"))?;
    let machine_org_id = machine
        .org_id
        .as_deref()
        .ok_or_else(|| DomainError::forbidden("machine has no organization scope"))?;
    let rec = get_scoped_resource(
        &app,
        KIND_SKILL,
        &skill_id,
        Some(machine_org_id),
        None,
        None,
        "skill not found",
    )
    .await?;
    let body = rec
        .payload
        .get("skill_md")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        body,
    ))
}

async fn daemon_upload_file(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(proc_id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    ctx.require_machine_daemon()?;
    let key = format!("daemon-upload/{}/{proc_id}", ctx.principal_id.encode());
    let digest = app.deps.blobs.put_blob(&key, body).await?;
    Ok(Json(serde_json::json!({"path": format!("/artifacts/{proc_id}"), "digest": digest})))
}

async fn daemon_download_file(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(proc_id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    ctx.require_machine_daemon()?;
    let key = format!("daemon-upload/{}/{proc_id}", ctx.principal_id.encode());
    let (bytes, digest) = app
        .deps
        .blobs
        .get_blob(&key)
        .await?
        .ok_or_else(|| DomainError::not_found("file not found"))?;
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    if let Ok(v) = HeaderValue::from_str(&digest) {
        headers.insert("x-cobordum-file-digest", v);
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
    Ok(Json(serde_json::json!({"budgets": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
}

async fn create_budget(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<CreateBudgetReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = req.project_id.as_deref().map(|s| PublicId::parse(IdKind::Project, s)).transpose()?;
    let prf = req.agent_profile_id.as_deref().map(|s| PublicId::parse(IdKind::AgentProfile, s)).transpose()?;
    let aid = req.agent_id.as_deref().map(|s| PublicId::parse(IdKind::Agent, s)).transpose()?;
    let b = app
        .platform
        .create_budget(&ctx, oid, req.scope, pid, prf, aid, req.interval, &req.amount_usd)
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

async fn patch_budget(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, budget_id)): Path<(String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_org(oid, Action::OrgManage)?;
    let updated = patch_scoped_resource(
        &app,
        KIND_BUDGET,
        &budget_id,
        Some(&oid.encode()),
        None,
        None,
        body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({})),
        "budget not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"budget": updated})))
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
    app.deps.resources.soft_delete(KIND_BUDGET, &budget_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_org_usage(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    Ok(Json(app.platform.usage_summary(&ctx, oid, None, None).await?))
}

#[derive(Deserialize)]
struct TimeseriesQuery {
    timezone: Option<String>,
    interval: Option<String>,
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
    Ok(Json(app.platform.usage_timeseries(&ctx, oid, tz, iv).await?))
}

async fn get_project_usage(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    Ok(Json(app.platform.usage_summary(&ctx, oid, Some(pid), None).await?))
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
        .list(KIND_CRON_TRIGGER, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    Ok(Json(serde_json::json!({"cron_triggers": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    Ok((StatusCode::CREATED, Json(serde_json::json!({"cron_trigger": ct}))))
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

async fn patch_cron_trigger(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, cid)): Path<(String, String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let updated = patch_scoped_resource(
        &app,
        KIND_CRON_TRIGGER,
        &cid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({})),
        "cron trigger not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"cron_trigger": updated})))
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
    app.deps.resources.soft_delete(KIND_CRON_TRIGGER, &cid).await?;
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
    let trigger: CronTrigger = serde_json::from_value(rec.payload)
        .map_err(|e| DomainError::internal(e.to_string()))?;
    let now = app.deps.clock.now();
    let rendered = render_cron_template(
        &trigger.message_template,
        &trigger.name,
        now,
        trigger.last_fired_at,
        &trigger.timezone,
    )?;
    match trigger.target {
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
            Ok(Json(serde_json::json!({
                "cron_trigger_id": cid,
                "status": "fired",
                "agent_id": agent_id.encode(),
                "agent_input_id": inp.id.encode(),
            })))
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
            Ok(Json(serde_json::json!({
                "cron_trigger_id": cid,
                "status": "fired",
                "agent_id": agent.id.encode(),
            })))
        }
        CronTriggerTarget::Integration {
            integration_id,
            ..
        } => Ok(Json(serde_json::json!({
            "cron_trigger_id": cid,
            "status": "fired",
            "integration_id": integration_id.encode(),
            "rendered_message": rendered,
        }))),
    }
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
        .list(KIND_EVENT_WEBHOOK, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    Ok(Json(serde_json::json!({"event_webhooks": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
}

async fn create_event_webhook(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<CreateWebhookReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let prf = req.agent_profile_id.as_deref().map(|s| PublicId::parse(IdKind::AgentProfile, s)).transpose()?;
    let aid = req.agent_id.as_deref().map(|s| PublicId::parse(IdKind::Agent, s)).transpose()?;
    let sec = req.signing_secret_id.as_deref().map(|s| PublicId::parse(IdKind::Secret, s)).transpose()?;
    let wh = app
        .platform
        .create_event_webhook(&ctx, oid, pid, req.scope_type, prf, aid, &req.url, req.event_types, sec)
        .await?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({"event_webhook": wh}))))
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

async fn patch_event_webhook(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, wid)): Path<(String, String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let patch = body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({}));
    if let Some(url) = patch.get("url").and_then(serde_json::Value::as_str) {
        app.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(url, "webhook")?;
    }
    let updated = patch_scoped_resource(
        &app,
        KIND_EVENT_WEBHOOK,
        &wid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        patch,
        "event webhook not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"event_webhook": updated})))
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
    app.deps.resources.soft_delete(KIND_EVENT_WEBHOOK, &wid).await?;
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
        .list(KIND_OTEL_EXPORTER, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    Ok(Json(serde_json::json!({"otel_exporters": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
}

async fn create_otel_exporter(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<CreateOtelReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let sec = req.credential_secret_id.as_deref().map(|s| PublicId::parse(IdKind::Secret, s)).transpose()?;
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
    Ok((StatusCode::CREATED, Json(serde_json::json!({"otel_exporter": exp}))))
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

async fn patch_otel_exporter(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, eid)): Path<(String, String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let patch = body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({}));
    if let Some(url) = patch.get("endpoint_url").and_then(serde_json::Value::as_str) {
        app.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(url, "OTel exporter")?;
    }
    let updated = patch_scoped_resource(
        &app,
        KIND_OTEL_EXPORTER,
        &eid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        patch,
        "OTel exporter not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"otel_exporter": updated})))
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
    app.deps.resources.soft_delete(KIND_OTEL_EXPORTER, &eid).await?;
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
        .list(KIND_INTEGRATION, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    Ok(Json(serde_json::json!({"integrations": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    Ok((StatusCode::CREATED, Json(serde_json::json!({"integration": itg}))))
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

async fn update_integration(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
    body: Option<Json<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let updated = patch_scoped_resource(
        &app,
        KIND_INTEGRATION,
        &iid,
        Some(&oid.encode()),
        Some(&pid.encode()),
        None,
        body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({})),
        "integration not found",
    )
    .await?;
    Ok(Json(serde_json::json!({"integration": updated})))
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
    app.deps.resources.soft_delete(KIND_INTEGRATION, &iid).await?;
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
        .list(KIND_INTEGRATION_SUB, Some(&oid.encode()), Some(&pid.encode()), Some(&iid), false)
        .await?;
    Ok(Json(serde_json::json!({"subscriptions": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    let aid = req.agent_id.as_deref().map(|s| PublicId::parse(IdKind::Agent, s)).transpose()?;
    let prf = req.agent_profile_id.as_deref().map(|s| PublicId::parse(IdKind::AgentProfile, s)).transpose()?;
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
    Ok((StatusCode::CREATED, Json(serde_json::json!({"subscription": sub}))))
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
    app.deps.resources.hard_delete(KIND_INTEGRATION_SUB, &sid).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn setup_integration(
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    Ok(Json(serde_json::json!({"integration_id": iid, "status": "configured"})))
}

async fn disconnect_integration(
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, iid)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    Ok(Json(serde_json::json!({"integration_id": iid, "connected": false})))
}

async fn list_github_repositories(
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, _iid)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    Ok(Json(serde_json::json!({"repositories": []})))
}

fn verify_slack_hmac(headers: &HeaderMap, body: &[u8], secret: &str) -> DomainResult<()> {
    let ts_str = headers
        .get("x-slack-request-timestamp")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| DomainError::unauthorized("missing X-Slack-Request-Timestamp"))?;
    let ts: i64 = ts_str
        .parse()
        .map_err(|_| DomainError::unauthorized("invalid X-Slack-Request-Timestamp"))?;
    let now = chrono::Utc::now().timestamp();
    if (now - ts).abs() > 300 {
        return Err(DomainError::unauthorized("Slack webhook timestamp skew exceeded 5 minutes"));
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

async fn slack_events_webhook(
    State(app): State<Application>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    if let Ok(secret) = std::env::var("SLACK_SIGNING_SECRET")
        && !secret.is_empty()
    {
        verify_slack_hmac(&headers, &raw_body, &secret)?;
    } else if !app.deps.config.allow_insecure_dev_defaults {
        return Err(ApiError(DomainError::unauthorized(
            "SLACK_SIGNING_SECRET is not configured",
        )));
    }
    let body: serde_json::Value = serde_json::from_slice(&raw_body)
        .map_err(|e| DomainError::validation(format!("invalid JSON body: {e}")))?;
    if body.get("type").and_then(serde_json::Value::as_str) == Some("url_verification")
        && let Some(challenge) = body.get("challenge").and_then(serde_json::Value::as_str)
    {
        return Ok(Json(serde_json::json!({"challenge": challenge})));
    }
    Ok(Json(serde_json::json!({"ok": true})))
}

async fn slack_actions_webhook(
    State(app): State<Application>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    if let Ok(secret) = std::env::var("SLACK_SIGNING_SECRET")
        && !secret.is_empty()
    {
        verify_slack_hmac(&headers, &raw_body, &secret)?;
    } else if !app.deps.config.allow_insecure_dev_defaults {
        return Err(ApiError(DomainError::unauthorized(
            "SLACK_SIGNING_SECRET is not configured",
        )));
    }
    Ok(Json(serde_json::json!({"ok": true})))
}

async fn discord_interactions_webhook(
    State(app): State<Application>,
    Path(_app_id): Path<String>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    if let Ok(pub_hex) = std::env::var("DISCORD_PUBLIC_KEY")
        && !pub_hex.is_empty()
    {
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
        if (app.deps.clock.now().timestamp() - ts_secs).abs() > 300 {
            return Err(ApiError(DomainError::unauthorized(
                "Discord webhook timestamp skew exceeded 5 minutes",
            )));
        }
        let pk_bytes: [u8; 32] = hex::decode(&pub_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| DomainError::internal("invalid DISCORD_PUBLIC_KEY hex"))?;
        let sig_bytes: [u8; 64] = hex::decode(sig_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| DomainError::unauthorized("invalid Discord Ed25519 signature hex"))?;
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|_| DomainError::internal("invalid Discord Ed25519 public key"))?;
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        let mut msg = Vec::with_capacity(ts.len() + raw_body.len());
        msg.extend_from_slice(ts.as_bytes());
        msg.extend_from_slice(&raw_body);
        vk.verify_strict(&msg, &sig)
            .map_err(|_| DomainError::unauthorized("invalid Discord interaction signature"))?;
    } else if !app.deps.config.allow_insecure_dev_defaults {
        return Err(ApiError(DomainError::unauthorized(
            "DISCORD_PUBLIC_KEY is not configured",
        )));
    }
    let body: serde_json::Value = serde_json::from_slice(&raw_body)
        .map_err(|e| DomainError::validation(format!("invalid JSON body: {e}")))?;
    if body.get("type").and_then(serde_json::Value::as_u64) == Some(1) {
        return Ok(Json(serde_json::json!({"type": 1})));
    }
    Ok(Json(serde_json::json!({"type": 4, "data": {"content": "Acknowledged", "allowed_mentions": {"parse": []}}})))
}

async fn github_events_webhook(
    State(app): State<Application>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    if let Ok(secret) = std::env::var("GITHUB_WEBHOOK_SECRET")
        && !secret.is_empty()
    {
        let sig_hdr = headers
            .get("x-hub-signature-256")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("sha256="))
            .ok_or_else(|| DomainError::unauthorized("missing or malformed X-Hub-Signature-256"))?;
        let provided = hex::decode(sig_hdr)
            .map_err(|_| DomainError::unauthorized("invalid hex in X-Hub-Signature-256"))?;
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
            .map_err(|_| DomainError::internal("invalid HMAC key"))?;
        mac.update(&raw_body);
        let expected = mac.finalize().into_bytes();
        if !bool::from(expected.as_slice().ct_eq(&provided)) {
            return Err(ApiError(DomainError::unauthorized(
                "invalid GitHub webhook signature",
            )));
        }
    } else if !app.deps.config.allow_insecure_dev_defaults {
        return Err(ApiError(DomainError::unauthorized(
            "GITHUB_WEBHOOK_SECRET is not configured",
        )));
    }
    Ok(Json(serde_json::json!({"ok": true})))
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
        .list(KIND_EVAL_SUITE, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    Ok(Json(serde_json::json!({"eval_suites": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    Ok((StatusCode::CREATED, Json(serde_json::json!({"eval_suite": suite}))))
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
        .list(KIND_EVAL_RUN, Some(&oid.encode()), Some(&pid.encode()), Some(&suite_id), false)
        .await?;
    Ok(Json(serde_json::json!({"eval_runs": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    Ok((StatusCode::CREATED, Json(serde_json::json!({"eval_run": run}))))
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
        .list(KIND_LEARNING_CYCLE, Some(&oid.encode()), Some(&pid.encode()), None, false)
        .await?;
    Ok(Json(serde_json::json!({"learning_cycles": rows.into_iter().map(|r| r.payload).collect::<Vec<_>>()})))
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
    Ok((StatusCode::CREATED, Json(serde_json::json!({"learning_cycle": cycle}))))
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
