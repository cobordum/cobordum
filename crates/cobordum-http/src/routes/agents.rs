//! HTTP envelopes for launches, managed assistants and agent lifecycle.
use super::agent_configs::{ConfigRequest, config_value, scope, source};
use super::agent_lists::agent_value;
use super::*;
use cobordum_app::agent_runtime_service::{AgentRecord, KIND_ASSISTANT, LaunchSubmission};
use cobordum_app::platform_service::{BudgetAttachment, SubscriptionAttachment};
use cobordum_domain::agent_config::AgentConfigRecord;
use cobordum_domain::identity::ExternalActorParams;
use cobordum_domain::machine::MachineKind;
use serde_json::{Value, json, value::RawValue};

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateAssistantAgentReq {
    model_id: Option<String>,
    project_id: Option<String>,
    config: Option<String>,
    name: Option<String>,
    message: Option<String>,
    sandbox_mode: Option<SandboxIsolationMode>,
    #[serde(default)]
    sync: bool,
}

const DEFAULT_ASSISTANT_CONFIG_YAML: &str = "version: v1\ninstruction: |\n  You are a helpful Cobordum workspace assistant.\nmodel:\n  provider_config: default\n  name: default\n";

pub(super) async fn create_assistant_agent(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    body: Option<Json<CreateAssistantAgentReq>>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    if let Some(id) = &req.model_id {
        let project_id = req
            .project_id
            .as_deref()
            .ok_or_else(|| DomainError::validation("project_id is required"))?;
        if req.config.is_some()
            || req.name.is_some()
            || req.message.is_some()
            || req.sandbox_mode.is_some()
            || req.sync
        {
            return Err(ApiError(DomainError::validation(
                "managed assistants accept only model_id and project_id",
            )));
        }
        let agent = app
            .agent_runtime
            .member_assistant(
                &ctx,
                oid,
                PublicId::parse(IdKind::Project, project_id)?,
                PublicId::parse(IdKind::ConfiguredModel, id)?,
            )
            .await?;
        return Ok((
            StatusCode::OK,
            Json(json!({"agent_id":agent.id,"project_id":agent.project_id})),
        ));
    }

    // Compatibility for older clients that launched an ordinary, unmanaged
    // assistant by name or config. These never acquire a member binding.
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
    let name = cobordum_domain::identity::agent_name(req.name.as_deref().unwrap_or("Assistant"))?;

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
            Some(name),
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InitialInput {
    content_blocks: Vec<ContentBlock>,
    actor: Option<ExternalActorParams>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LaunchAgentReq {
    config: Option<String>,
    #[serde(alias = "profile_id")]
    profile: Option<String>,
    config_source: Option<ConfigRequest>,
    name: Option<String>,
    message: Option<String>,
    initial_input: Option<InitialInput>,
    #[serde(default)]
    tools: BTreeMap<String, ToolConfigEntry>,
    #[serde(default)]
    interaction_handlers: BTreeMap<String, Value>,
    #[serde(default)]
    subscriptions: Vec<SubscriptionAttachment>,
    #[serde(default)]
    budgets: Vec<BudgetAttachment>,
    sandbox_mode: Option<SandboxIsolationMode>,
    #[serde(default)]
    sync: bool,
}

impl LaunchAgentReq {
    fn submission(self, headers: &HeaderMap) -> DomainResult<LaunchSubmission> {
        let (initial_input, actor) = match (self.initial_input, self.message) {
            (Some(_), Some(_)) => {
                return Err(DomainError::validation(
                    "provide only one of message or initial_input",
                ));
            }
            (Some(input), None) => (Some(input.content_blocks), input.actor),
            (None, body) => (
                body.map(|text| {
                    vec![ContentBlock::Text {
                        text,
                        metadata: None,
                    }]
                }),
                None,
            ),
        };
        Ok(LaunchSubmission {
            trace_parent: caller_trace(headers),
            config: self
                .config
                .as_deref()
                .map(|id| PublicId::parse(IdKind::AgentConfig, id))
                .transpose()?,
            profile: self
                .profile
                .as_deref()
                .map(|id| PublicId::parse(IdKind::AgentProfile, id))
                .transpose()?,
            config_source: self.config_source.map(ConfigRequest::parse).transpose()?,
            initial_input,
            actor,
            name: self.name,
            sandbox_mode: self.sandbox_mode,
            sync: self.sync,
            tools: self.tools,
            interaction_handlers: self.interaction_handlers,
            subscriptions: self.subscriptions,
            budgets: self.budgets,
        })
    }
}

/// Machine grants are resolved dynamically. The same agent/machine pair
/// therefore has a stable binding ID even across repeated projections.
async fn machine_bindings(
    app: &Application,
    ctx: &AuthContext,
    agent: &AgentRecord,
    cfg: &AgentConfigRecord,
) -> DomainResult<Vec<Value>> {
    let machines = app.agent_runtime.attached_machines(ctx, agent, cfg).await?;
    let sources = cfg
        .compiled
        .definition
        .machine_sources
        .as_deref()
        .unwrap_or_default();
    let mut bindings = Vec::new();
    for machine in machines {
        let pool = if let Some(id) = machine.machine_pool_id {
            app.deps
                .resources
                .get(KIND_MACHINE_POOL, &id.encode())
                .await?
                .filter(|row| row.org_id.as_ref() == Some(&agent.org_id.encode()))
                .and_then(|row| row.name)
        } else {
            None
        };
        let Some(source) = sources.iter().find(|source| {
            source.machine_name.as_ref() == Some(&machine.name)
                || pool
                    .as_ref()
                    .is_some_and(|p| source.machine_pool_name.as_ref() == Some(p))
        }) else {
            continue;
        };
        let id = PublicId::from_uuid(
            IdKind::AgentMachineBinding,
            Uuid::new_v5(&agent.id.uuid(), machine.id.uuid().as_bytes()),
        )?;
        bindings.push(json!({
            "id":id, "project_id":agent.project_id,"agent_id":agent.id,"machine_id":machine.id,
            "binding_kind":if machine.kind==MachineKind::Byo {"explicit"} else {"pool"},
            "state":"attached","description":source.description.as_deref().unwrap_or_default(),
            "cwd":source.cwd.as_deref().unwrap_or_default(),"env_overlay":source.env_overlay,
            "secret_env_overlay":source.secret_env_overlay,
            "created_at":agent.created_at.max(machine.created_at),"updated_at":agent.updated_at.max(machine.updated_at)
        }));
    }
    Ok(bindings)
}

pub(super) async fn launch_agent(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<LaunchAgentReq>,
) -> ApiResult<impl IntoResponse> {
    let (org, project) = scope(&path)?;
    let result = app
        .agent_runtime
        .launch_with_input(
            &ctx,
            org,
            project,
            req.submission(&headers)?,
            idempotency_key(&headers)?,
        )
        .await?;
    let Some(config) = &result.config else {
        return Ok((StatusCode::OK, Json(json!({"agent":result.agent}))));
    };
    let mut response = json!({
        "agent":result.agent, "turn_summary":result.summary,
        "agent_config":config_value(&app,config,true).await?,
        "machine_bindings":machine_bindings(&app,&ctx,&result.agent,config).await?
    });
    if let Some(input) = &result.input {
        response["agent_input"] = input_response(input)?;
    }
    Ok((StatusCode::CREATED, Json(response)))
}

pub(super) fn agent_path(
    (o, p, a): (String, String, String),
) -> DomainResult<(PublicId, PublicId, PublicId)> {
    let (org, project) = scope(&(o, p))?;
    Ok((org, project, PublicId::parse(IdKind::Agent, &a)?))
}

pub(super) async fn get_agent(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String)>,
) -> ApiResult<Json<Value>> {
    let (org, project, id) = agent_path(path)?;
    let agent = app.agent_runtime.get_agent(&ctx, org, project, id).await?;
    let cfg = app
        .agent_runtime
        .project_config(&ctx, org, project, agent.current_config_id)
        .await?;
    let managed = app
        .deps
        .resources
        .get(KIND_ASSISTANT, &id.encode())
        .await?
        .is_some_and(|r| {
            r.org_id.as_ref() == Some(&org.encode())
                && r.project_id.as_ref() == Some(&project.encode())
        });
    let machines = app
        .agent_runtime
        .attached_machines(&ctx, &agent, &cfg)
        .await?;
    Ok(Json(json!({
        "agent":agent_value(&app,&ctx,&agent,&cfg).await?,
        "managed":managed,"machine_ids":machines.iter().map(|m|m.id).collect::<Vec<_>>(),
        "failed_machine_requests":app.agent_runtime.failed_machine_requests(&ctx,&agent).await?,
        "mcp_connections":[]
    })))
}

pub(super) async fn archive_agent(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String)>,
) -> ApiResult<Json<Value>> {
    let (org, project, id) = agent_path(path)?;
    let agent = app
        .agent_runtime
        .archive_agent(&ctx, org, project, id)
        .await?;
    Ok(Json(json!({"agent":agent})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LiveConfigRequest {
    expected_current_config_id: Option<String>,
    source: Box<RawValue>,
    #[serde(default = "default_yaml_fmt")]
    source_format: ConfigSourceFormat,
}

pub(super) async fn update_agent_config_live(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(req): Json<LiveConfigRequest>,
) -> ApiResult<Json<Value>> {
    let (org, project, id) = agent_path(path)?;
    let expected = req
        .expected_current_config_id
        .as_deref()
        .map(|id| PublicId::parse(IdKind::AgentConfig, id))
        .transpose()?;
    let source = source(&req.source, req.source_format)?;
    let change = app
        .agent_runtime
        .change_agent_config(
            &ctx,
            org,
            project,
            id,
            (source, expected),
            idempotency_key(&headers)?,
        )
        .await?;
    Ok(Json(json!({
        "agent_config":config_value(&app,&change.config,true).await?,
        "agent_input": input_response(&change.input)?,
        "event_id":change.event.id,
    })))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct CancelRequest {
    actor: Option<ExternalActorParams>,
}

pub(super) async fn cancel_agent(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String)>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let (org, project, id) = agent_path(path)?;
    let req: CancelRequest = if body.is_empty() {
        CancelRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| DomainError::validation(format!("invalid cancellation request: {e}")))?
    };
    let canceled = app
        .agent_runtime
        .cancel_agent_as(&ctx, org, project, id, req.actor)
        .await?;
    let mut result = json!({"affected":canceled.affected(),"runtime_cancel_requested":canceled.runtime_cancel_requested,"event":canceled.event});
    if let Some(event) = &canceled.event {
        result["event"]["agent_profile_id"] = json!(event.agent_profile_id);
        result["event"]["parent_agent_id"] = json!(event.parent_agent_id);
        if let cobordum_domain::events::AgentEventPayload::AgentInput {
            actor_id: Some(actor),
            ..
        } = event.payload
        {
            result["actor_id"] = json!(actor);
        }
    }
    Ok(Json(result))
}
