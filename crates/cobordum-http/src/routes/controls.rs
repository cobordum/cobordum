//! Project queues contain outstanding work; agent histories also include
//! terminal rows. Visibility and all filters are applied before pagination.
use super::agent_configs::scope;
use super::*;
use axum::extract::RawQuery;
use chrono::{DateTime, Utc};
use cobordum_app::agent_runtime_service::{AgentRecord, ToolCallRecord};
use cobordum_domain::execution::{AgentState, ToolCallCaller, ToolCallState, ToolCallType};
use cobordum_domain::identity::ExternalActorParams;
use cobordum_domain::interaction::AgentInteractionKind;
use cobordum_domain::swarm::collect_descendant_ids;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[derive(Default, Serialize)]
struct Filters {
    profile: Option<PublicId>,
    descendants: bool,
    kind: Option<AgentInteractionKind>,
    interaction_state: Option<AgentInteractionState>,
    tool_type: Option<ToolCallType>,
    tool_state: Option<ToolCallState>,
    parent: Option<PublicId>,
    names: BTreeSet<String>,
    #[serde(skip)]
    limit: Option<usize>,
    #[serde(skip)]
    cursor: Option<String>,
}

fn field<T: DeserializeOwned>(key: &str, value: &str) -> DomainResult<T> {
    serde_json::from_value(json!(value))
        .map_err(|_| DomainError::validation(format!("invalid {key} filter")))
}

impl Filters {
    // OpenAPI's exploded array uses repeated names parameters. Serde's
    // normal query map loses repeated keys, so parse these pairs directly.
    fn parse(raw: Option<String>, project: bool, tools: bool) -> DomainResult<Self> {
        let mut f = Self::default();
        let mut singles = BTreeSet::new();
        let mut count = 0;
        for (key, value) in
            url::form_urlencoded::parse(raw.as_deref().unwrap_or_default().as_bytes())
        {
            let key = key.as_ref();
            if key != "names" && !singles.insert(key.to_owned()) {
                return Err(DomainError::validation("duplicate control filter"));
            }
            match key {
                "limit" => {
                    f.limit = Some(
                        value
                            .parse()
                            .map_err(|_| DomainError::validation("invalid limit"))?,
                    )
                }
                "cursor" => f.cursor = Some(value.into_owned()),
                "agent_profile_id" if project => {
                    f.profile = Some(PublicId::parse(IdKind::AgentProfile, &value)?)
                }
                "include_subagents" if !project => {
                    f.descendants = value
                        .parse()
                        .map_err(|_| DomainError::validation("invalid include_subagents"))?
                }
                "type" if tools => f.tool_type = Some(field(key, &value)?),
                "state" if tools => {
                    let state = field(key, &value)?;
                    if project && state == ToolCallState::Completed {
                        return Err(DomainError::validation(
                            "the project queue contains only unfinished tool calls",
                        ));
                    }
                    f.tool_state = Some(state);
                }
                "names" if project && tools => {
                    count += 1;
                    if count > 100 || !(1..=64).contains(&value.chars().count()) {
                        return Err(DomainError::validation(
                            "expected up to 100 names of 1 to 64 characters",
                        ));
                    }
                    f.names.insert(value.into_owned());
                }
                "parent_tool_call_id" if tools && !project => {
                    f.parent = Some(PublicId::parse(IdKind::ToolCall, &value)?)
                }
                "interaction_kind" if !tools && project => f.kind = Some(field(key, &value)?),
                "state" if !tools && !project => f.interaction_state = Some(field(key, &value)?),
                _ => return Err(DomainError::validation("unsupported control filter")),
            }
        }
        Ok(f)
    }

    fn accepts(&self, row: &StoredResource, project: bool) -> bool {
        let v = &row.payload;
        if row.kind == KIND_TOOL_CALL {
            let Ok(state) = ToolCallState::deserialize(&v["state"]) else {
                return false;
            };
            let Ok(kind) = ToolCallType::deserialize(&v["tool_type"]) else {
                return false;
            };
            (!project || !state.is_terminal())
                && self.tool_state.is_none_or(|s| s == state)
                && self.tool_type.is_none_or(|ty| ty == kind)
                && (self.names.is_empty()
                    || v["name"].as_str().is_some_and(|n| self.names.contains(n)))
                && self.parent.is_none_or(|id| {
                    v["caller"] == "program" && v["parent_tool_call_id"] == id.encode()
                })
        } else {
            let Ok(state) = AgentInteractionState::deserialize(&v["state"]) else {
                return false;
            };
            let Ok(kind) = AgentInteractionKind::deserialize(&v["interaction_kind"]) else {
                return false;
            };
            (!project || state == AgentInteractionState::Open)
                && self.interaction_state.is_none_or(|s| s == state)
                && self.kind.is_none_or(|k| k == kind)
        }
    }
}

async fn owners(
    app: &Application,
    ctx: &AuthContext,
    org: PublicId,
    project: PublicId,
    root: Option<PublicId>,
    filters: &Filters,
) -> DomainResult<BTreeMap<String, AgentRecord>> {
    ctx.require_project(org, project, Action::AgentRead)?;
    get_scoped_resource(
        app,
        KIND_PROJECT,
        &project.encode(),
        Some(&org.encode()),
        None,
        None,
        "project not found",
    )
    .await?;
    if let Some(id) = root {
        let agent = app.agent_runtime.get_agent(ctx, org, project, id).await?;
        if !filters.descendants {
            return Ok(BTreeMap::from([(id.encode(), agent)]));
        }
    }
    let agents = agent_lists::agents(app, ctx, org, Some(project)).await?;
    let visible = root.map(|id| {
        let tree = agents
            .iter()
            .map(|a| (a.id, a.parent_agent_id))
            .collect::<Vec<_>>();
        let mut ids = BTreeSet::from([id]);
        ids.extend(collect_descendant_ids(id, &tree));
        ids
    });
    Ok(agents
        .into_iter()
        .filter(|a| {
            a.id.kind() == IdKind::Agent
                && visible
                    .as_ref()
                    .map_or(a.state == AgentState::Active, |ids| ids.contains(&a.id))
                && filters
                    .profile
                    .is_none_or(|id| a.agent_profile_id == Some(id))
        })
        .map(|a| (a.id.encode(), a))
        .collect())
}

fn belongs(row: &StoredResource, org: PublicId, project: PublicId, agent: &str) -> bool {
    let v = &row.payload;
    let kind = if row.kind == KIND_TOOL_CALL {
        IdKind::ToolCall
    } else {
        IdKind::AgentInteraction
    };
    row.org_id.as_deref() == Some(&org.encode())
        && row.project_id.as_deref() == Some(&project.encode())
        && row.parent_id.as_deref() == Some(agent)
        && row.state.as_deref() == v["state"].as_str()
        && PublicId::parse(kind, &row.id).is_ok()
        && v["id"] == row.id
        && v["agent_id"] == agent
        && v["project_id"] == project.encode()
        && (v["org_id"] == org.encode()
            || (row.kind == KIND_INTERACTION && v.get("org_id").is_none()))
        && typed_id(&v["turn_id"], IdKind::AgentTurn).is_some()
        && (row.kind == KIND_TOOL_CALL || typed_id(&v["tool_call_id"], IdKind::ToolCall).is_some())
}

fn typed_id(value: &Value, kind: IdKind) -> Option<PublicId> {
    PublicId::parse(kind, value.as_str()?).ok()
}

fn tool_value(app: &Application, row: &StoredResource, now: DateTime<Utc>) -> DomainResult<Value> {
    let tc = ToolCallRecord::deserialize(&row.payload)
        .map_err(|_| DomainError::internal("invalid stored tool call"))?;
    let input = app
        .agent_runtime
        .visible_tool_arguments(&tc.input, tc.taint);
    let mut public = json!({
        "id":tc.id,"org_id":tc.org_id,"project_id":tc.project_id,
        "agent_id":tc.agent_id,"turn_id":tc.turn_id,"provider_call_id":tc.provider_call_id,
        "caller":tc.caller,"name":tc.name,"input":input,"type":tc.tool_type,
        "tool_type":tc.tool_type,"state":tc.state,"created_at":tc.created_at,
    });
    if input != tc.input || !input.is_object() {
        public["input_redacted"] = true.into();
        if !input.is_object() {
            public["input"] = json!({"redacted": true});
        }
    }
    if tc.caller == ToolCallCaller::Program
        && let Some(id) = typed_id(&row.payload["parent_tool_call_id"], IdKind::ToolCall)
    {
        public["parent_tool_call_id"] = json!(id);
    }
    if let Some(outcome) = tc.outcome {
        public["outcome"] = json!(outcome);
    }
    if let Some(end) = tc.completed_at {
        public["completed_at"] = json!(end);
    }
    if tc.tool_type == ToolCallType::Custom {
        let deadline = DateTime::<Utc>::deserialize(&row.payload["timeout_at"]).ok();
        // Pre-upgrade ready rows stored only the time at which they expire.
        if let Some(seconds) = row.payload["timeout_seconds"]
            .as_u64()
            .or_else(|| {
                let seconds = (deadline? - row.updated_at).num_seconds();
                u64::try_from(seconds).ok()
            })
            .filter(|s| *s <= 86400)
        {
            public["timeout_seconds"] = seconds.into();
        }
        if tc.state == ToolCallState::Ready
            && let Some(deadline) = deadline
        {
            public["expires_in_ms"] = (deadline - now).num_milliseconds().max(0).into();
        }
    }
    Ok(public)
}

// Never forward a provider's opaque receipt, callback payload, or credentials.
// A dashboard-only form has no delivery destination. A blueprint gate has a
// separate immutable run ID, and must be answered via the run resume route.
fn destination(v: &Value) -> Option<Value> {
    if let Some(run) = typed_id(&v["open_factory_run_id"], IdKind::OpenFactoryRun) {
        return Some(json!({"open_factory_run_id": run}));
    }
    let kind = IntegrationKind::deserialize(&v["integration_kind"]).ok()?;
    kind.conversation_key(&v["conversation"]).ok()?;
    Some(json!({
        "integration_kind":kind, "handler_key":v["handler_key"].as_str()?,
        "integration_id":typed_id(&v["integration_id"], IdKind::Integration)?,
        "integration_target_id":typed_id(&v["integration_target_id"], IdKind::IntegrationTarget)?,
        "conversation":v["conversation"],
    }))
}

fn interaction_value(
    org: PublicId,
    form: &AgentInteraction,
    owner: Option<&AgentRecord>,
    canceled_by: Option<PublicId>,
) -> DomainResult<Value> {
    let mut public =
        serde_json::to_value(form).map_err(|e| DomainError::internal(e.to_string()))?;
    public["org_id"] = json!(org);
    let obj = public
        .as_object_mut()
        .ok_or_else(|| DomainError::internal("invalid form"))?;
    obj.remove("destination");
    if let Some(dest) = form.destination.as_ref().and_then(destination) {
        obj.insert("destination".into(), dest);
    }
    if form.state != AgentInteractionState::Resolved
        || form
            .resolved_by_actor_id
            .is_none_or(|id| id.kind() != IdKind::Actor)
    {
        obj.remove("resolved_by_actor_id");
    }
    if form.state == AgentInteractionState::Canceled
        && let Some(id) = canceled_by
    {
        public["resolved_by_input_id"] = json!(id);
    }
    if let Some(agent) = owner {
        public["agent_name"] = json!(agent.name);
        if let Some(key) = &agent.subagent_key {
            public["subagent_key"] = json!(key);
        }
    }
    if form.interaction_kind == AgentInteractionKind::Permission
        && let Some(tool) = form.request.context.iter().find(|c| c.label == "Tool")
    {
        public["tool_name"] = json!(tool.value);
    }
    Ok(public)
}

async fn list(
    app: &Application,
    ctx: &AuthContext,
    path: (String, String),
    root: Option<String>,
    kind: &str,
    raw: Option<String>,
) -> ApiResult<Json<Value>> {
    let (org, project) = scope(&path)?;
    let root = root
        .as_deref()
        .map(|s| PublicId::parse(IdKind::Agent, s))
        .transpose()?;
    let tools = kind == KIND_TOOL_CALL;
    let filters = Filters::parse(raw, root.is_none(), tools)?;
    let owners = owners(app, ctx, org, project, root, &filters).await?;
    let parent = root.filter(|_| !filters.descendants).map(|id| id.encode());
    let mut rows = app
        .deps
        .resources
        .list(
            kind,
            Some(&org.encode()),
            Some(&project.encode()),
            parent.as_deref(),
            false,
        )
        .await?;
    rows.retain(|row| {
        row.parent_id.as_ref().is_some_and(|id| {
            owners.contains_key(id)
                && belongs(row, org, project, id)
                && filters.accepts(row, root.is_none())
        })
    });
    let fingerprint = json!([kind, org, project, root, filters]).to_string();
    let (rows, cursor) = Page::from_query(filters.limit, filters.cursor).take(
        &fingerprint,
        rows,
        |r| (r.created_at, r.id.clone()),
        false,
    )?;
    let mut data = Vec::with_capacity(rows.len());
    let now = app.deps.clock.now();
    for row in rows {
        if tools {
            data.push(tool_value(app, &row, now)?);
        } else {
            let form = AgentInteraction::deserialize(&row.payload)
                .map_err(|_| DomainError::internal("invalid stored interaction"))?;
            data.push(interaction_value(
                org,
                &form,
                owners.get(&form.agent_id.encode()),
                typed_id(&row.payload["resolved_by_input_id"], IdKind::AgentInput),
            )?);
        }
    }
    let key = if tools { "tool_calls" } else { "interactions" };
    Ok(Json(json!({"data":data, "next_cursor":cursor, (key):data})))
}

pub(super) async fn list_project_tool_calls(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<Value>> {
    list(&app, &ctx, path, None, KIND_TOOL_CALL, raw).await
}

pub(super) async fn list_agent_tool_calls(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((o, p, a)): Path<(String, String, String)>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<Value>> {
    list(&app, &ctx, (o, p), Some(a), KIND_TOOL_CALL, raw).await
}

pub(super) async fn list_project_interactions(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<Value>> {
    list(&app, &ctx, path, None, KIND_INTERACTION, raw).await
}

pub(super) async fn list_agent_interactions(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((o, p, a)): Path<(String, String, String)>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<Value>> {
    list(&app, &ctx, (o, p), Some(a), KIND_INTERACTION, raw).await
}

pub(super) async fn get_tool_call(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((o, p, a, t)): Path<(String, String, String, String)>,
) -> ApiResult<Json<Value>> {
    let (org, project) = scope(&(o, p))?;
    let agent = PublicId::parse(IdKind::Agent, &a)?;
    let id = PublicId::parse(IdKind::ToolCall, &t)?;
    app.agent_runtime
        .get_agent(&ctx, org, project, agent)
        .await?;
    let row = get_scoped_resource(
        &app,
        KIND_TOOL_CALL,
        &id.encode(),
        Some(&org.encode()),
        Some(&project.encode()),
        Some(&agent.encode()),
        "tool call not found",
    )
    .await?;
    if !belongs(&row, org, project, &agent.encode()) {
        return Err(DomainError::not_found("tool call not found").into());
    }
    let mut call = tool_value(&app, &row, app.deps.clock.now())?;
    call["tool_call"] = call.clone();
    Ok(Json(call))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    outcome: ToolCallOutcome,
    content_blocks: Vec<Value>,
}

fn submitted_block(block: Value) -> DomainResult<ContentBlock> {
    let fields = match block["type"].as_str() {
        Some("text") => &["type", "text", "metadata"][..],
        Some("structured_data") => &["type", "value", "exclude_from_model_context", "metadata"][..],
        Some("media" | "media_ref") => {
            return Err(DomainError::new(
                ErrorCode::UnsupportedMediaType,
                "tool result media is not supported",
            ));
        }
        _ => return Err(DomainError::validation("expected text or structured_data")),
    };
    if block
        .as_object()
        .is_none_or(|obj| obj.keys().any(|k| !fields.contains(&k.as_str())))
    {
        return Err(DomainError::validation("unexpected tool result field"));
    }
    if let Some(metadata) = block.get("metadata")
        && metadata.as_object().is_none_or(|m| {
            m.len() > 16
                || m.iter().any(|(k, v)| {
                    !(1..=64).contains(&k.chars().count())
                        || v.as_str().is_none_or(|s| s.chars().count() > 512)
                })
        })
    {
        return Err(DomainError::validation("invalid tool result metadata"));
    }
    serde_json::from_value(block)
        .map_err(|_| DomainError::validation("invalid tool result content block"))
}

pub(super) async fn submit_tool_call_result(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((o, p, a, t)): Path<(String, String, String, String)>,
    Json(body): Json<Value>,
) -> ApiResult<impl IntoResponse> {
    let (org, project) = scope(&(o, p))?;
    let agent = PublicId::parse(IdKind::Agent, &a)?;
    let id = PublicId::parse(IdKind::ToolCall, &t)?;
    let req: Submit = serde_json::from_value(body)
        .map_err(|_| DomainError::validation("invalid tool result request"))?;
    let blocks = req
        .content_blocks
        .into_iter()
        .map(submitted_block)
        .collect::<DomainResult<_>>()?;
    let (row, result) = app
        .agent_runtime
        .submit_custom_tool_result_with_event(&ctx, org, project, agent, id, req.outcome, blocks)
        .await?;
    let call = tool_value(&app, &row, app.deps.clock.now())?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"tool_call":call,"tool_result":result})),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Resolve {
    answers: Vec<InteractionAnswer>,
    actor: Option<ExternalActorParams>,
}

pub(super) async fn resolve_interaction(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((o, p, a, i)): Path<(String, String, String, String)>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (org, project) = scope(&(o, p))?;
    let agent = PublicId::parse(IdKind::Agent, &a)?;
    let id = PublicId::parse(IdKind::AgentInteraction, &i)?;
    let req: Resolve = serde_json::from_value(body)
        .map_err(|_| DomainError::validation("invalid interaction resolution"))?;
    let form = app
        .agent_runtime
        .resolve_interaction_as(
            &ctx,
            org,
            project,
            agent,
            id,
            InteractionResolution {
                answers: req.answers,
            },
            req.actor,
        )
        .await?;
    let mut value = interaction_value(org, &form, None, None)?;
    value["interaction"] = value.clone();
    Ok(Json(value))
}
