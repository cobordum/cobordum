//! Preserve source text separately from the normalized definition and render
//! effective tool defaults without mutating immutable configuration records.
use super::*;
use cobordum_app::agent_runtime_service::{ConfigSource, ProfileDraft, ProfilePatch};
use cobordum_app::platform_service::BudgetAttachment;
use cobordum_domain::agent_config::AgentConfigRecord;
use serde_json::{Value, json, value::RawValue};

pub(super) fn scope((o, p): &(String, String)) -> DomainResult<(PublicId, PublicId)> {
    Ok((
        PublicId::parse(IdKind::Organization, o)?,
        PublicId::parse(IdKind::Project, p)?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ConfigRequest {
    source: Box<RawValue>,
    #[serde(default = "default_yaml_fmt")]
    source_format: ConfigSourceFormat,
}

pub(super) fn source(
    raw: &RawValue,
    source_format: ConfigSourceFormat,
) -> DomainResult<ConfigSource> {
    let source = match raw.get().as_bytes().first() {
        Some(b'"') => serde_json::from_str::<String>(raw.get())
            .map_err(|e| DomainError::validation(e.to_string()))?,
        Some(b'{') if source_format == ConfigSourceFormat::Json => raw.get().to_owned(),
        _ => {
            return Err(DomainError::validation(
                "source must be text or a JSON object with source_format json",
            ));
        }
    };
    Ok(ConfigSource {
        source,
        source_format,
    })
}

impl ConfigRequest {
    pub(super) fn parse(self) -> DomainResult<ConfigSource> {
        source(&self.source, self.source_format)
    }
}

pub(super) async fn model_value(
    app: &Application,
    cfg: &AgentConfigRecord,
    details: bool,
) -> DomainResult<Value> {
    let requested = &cfg.compiled.definition.model;
    let mut value = json!({"provider_config": requested.provider_config,"name":requested.name});
    let Some(model_id) = cfg.configured_model_id else {
        return Ok(value);
    };
    if details {
        value["configured_model_id"] = json!(model_id);
    }
    let org = cfg.org_id.encode();
    let Some(row) = app
        .deps
        .resources
        .get(KIND_CONFIGURED_MODEL, &model_id.encode())
        .await?
        .filter(|r| {
            r.org_id.as_ref() == Some(&org) && r.payload["id"] == r.id && r.payload["org_id"] == org
        })
    else {
        return Ok(value);
    };
    let model: ConfiguredModel =
        serde_json::from_value(row.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    let Some(provider) = app
        .deps
        .resources
        .get(
            KIND_MODEL_PROVIDER,
            &model.model_provider_config_id.encode(),
        )
        .await?
        .filter(|r| {
            r.org_id.as_ref() == Some(&org)
                && r.payload["id"] == r.id
                && r.payload["org_id"] == org
                && r.name.is_some()
        })
    else {
        return Ok(value);
    };
    value["provider_config"] = json!(provider.name);
    value["name"] = json!(model.name);
    if !details {
        return Ok(value);
    }
    let grants = app
        .deps
        .resources
        .list(
            KIND_MODEL_GRANT,
            Some(&org),
            Some(&cfg.project_id.encode()),
            Some(&model_id.encode()),
            false,
        )
        .await?;
    let Some(limits) = grants
        .iter()
        .filter(|g| g.state.as_deref() == Some("active"))
        .find_map(|g| model.effective_grant_limits(&g.payload).ok())
    else {
        return Ok(value);
    };
    let opts = limits.options;
    if let Some(revision) = model.current_revision_id {
        value["current_revision_id"] = json!(revision);
    }
    if let Some(context) = requested
        .context_window_tokens
        .or(limits.context_window_tokens)
    {
        value["context_window_tokens"] = json!(context);
    }
    value["provider_model_slug"] = json!(model.provider_model_slug);
    value["api_format"] = provider.payload["api_format"].clone();
    value["api_variant"] = provider.payload["api_variant"].clone();
    value["max_output_tokens"] = json!(opts.max_output_tokens);
    value["default_max_output_tokens"] = json!(
        requested
            .default_max_output_tokens
            .or(opts.default_max_output_tokens)
            .or(opts.max_output_tokens)
    );
    value["default_cache_retention"] = json!(
        requested
            .cache_retention
            .or(opts.default_cache_retention)
            .unwrap_or_default()
    );
    value["supports_tools"] = json!(limits.supports_tools.unwrap_or(false));
    value["supports_reasoning"] = json!(opts.supports_reasoning.unwrap_or(false));
    value["default_reasoning_effort"] = json!(opts.default_reasoning_effort.unwrap_or_default());
    value["supported_reasoning_efforts"] = json!(opts.supported_reasoning_efforts);
    value["input_modalities"] = json!(opts.input_modalities);
    value["output_modalities"] = json!(opts.output_modalities);
    Ok(value)
}

pub(super) async fn config_value(
    app: &Application,
    cfg: &AgentConfigRecord,
    full: bool,
) -> DomainResult<Value> {
    let mut value = json!({
        "id":cfg.id, "org_id":cfg.org_id, "project_id":cfg.project_id,
        "source":cfg.source, "source_format":cfg.source_format,
        "effective_definition_hash":cfg.effective_definition_hash,
        "model":model_value(app,cfg,true).await?,
        "instruction_hash":hex::encode(Sha256::digest(cfg.compiled.definition.instruction.as_bytes())),
        "created_at":cfg.created_at
    });
    if full {
        // Preserve the CLI's earlier Rust record as an additional field.
        value["compiled"] = json!(cfg.compiled);
        let mut compiled = json!(cfg.compiled.definition);
        if let Some(id) = cfg.configured_model_id {
            value["configured_model_id"] = json!(id);
            compiled["model"]["configured_model_id"] = json!(id);
        }
        let mut tools = serde_json::Map::new();
        for (name, tool) in &cfg.compiled.effective_tools {
            let mut item = json!(tool);
            item["enabled"] = json!(tool.enabled.unwrap_or(true));
            item["permission"] = json!(tool.permission.clone().unwrap_or_default());
            tools.insert(name.clone(), item);
        }
        compiled["tools"] = Value::Object(tools);
        value["compiled_definition"] = compiled;
    }
    Ok(value)
}

fn created_status(created: bool) -> StatusCode {
    if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    }
}

pub(super) async fn create_agent_config(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
    Json(req): Json<ConfigRequest>,
) -> ApiResult<impl IntoResponse> {
    let (org, project) = scope(&path)?;
    let source = req.parse()?;
    let (cfg, created) = app
        .agent_runtime
        .save_config(&ctx, org, project, &source.source, source.source_format)
        .await?;
    Ok((
        created_status(created),
        Json(config_value(&app, &cfg, true).await?),
    ))
}

pub(super) async fn preview_agent_config_tools(
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
    Json(req): Json<ConfigRequest>,
) -> ApiResult<Json<Value>> {
    let (org, project) = scope(&path)?;
    ctx.require_project(org, project, Action::ProjectRead)?;
    let source = req.parse()?;
    let mut definition: Value = match source.source_format {
        ConfigSourceFormat::Yaml => serde_yaml::from_str(&source.source)
            .map_err(|e| DomainError::validation(e.to_string()))?,
        ConfigSourceFormat::Json => serde_json::from_str(&source.source)
            .map_err(|e| DomainError::validation(e.to_string()))?,
    };
    let object = definition
        .as_object_mut()
        .ok_or_else(|| DomainError::validation("expected a configuration object"))?;
    object.retain(|key, _| {
        matches!(
            key.as_str(),
            "agents"
                | "git_credentials"
                | "interaction_handlers"
                | "machine_sources"
                | "mcp"
                | "memory_stores"
                | "skills"
                | "subagents"
                | "tools"
        )
    });
    if let Some(tools) = object.get_mut("tools").and_then(Value::as_object_mut) {
        tools.retain(|name, _| !name.starts_with("int__"));
    }
    // Compilation of tool-related fields is shared with config creation.
    // Preview has no model or instruction dependency.
    definition["instruction"] = json!("preview");
    definition["model"] = json!({"name":"preview","provider_config":"preview"});
    let compiled = compile_agent_config_definition(
        serde_json::from_value(definition).map_err(|e| DomainError::validation(e.to_string()))?,
    )?;
    let tools: Vec<_> = compiled
        .effective_tools
        .iter()
        .map(|(name, t)| {
            json!({
                "type": t.tool_type, "name":name, "enabled": t.enabled.unwrap_or(true),
                "permission":t.permission.clone().unwrap_or_default()
            })
        })
        .collect();
    Ok(Json(
        json!({"tools":tools,"effective_tools":compiled.effective_tools}),
    ))
}

async fn requested_config(
    app: &Application,
    ctx: &AuthContext,
    (o, p, c): (String, String, String),
) -> DomainResult<AgentConfigRecord> {
    let (org, project) = scope(&(o, p))?;
    app.agent_runtime
        .project_config(ctx, org, project, PublicId::parse(IdKind::AgentConfig, &c)?)
        .await
}

pub(super) async fn get_agent_config(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String)>,
) -> ApiResult<Json<Value>> {
    let cfg = requested_config(&app, &ctx, path).await?;
    Ok(Json(config_value(&app, &cfg, true).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GeneratedQuery {
    #[serde(default = "default_yaml_fmt")]
    source_format: ConfigSourceFormat,
}

pub(super) async fn get_agent_config_generated_source(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String)>,
    Query(query): Query<GeneratedQuery>,
) -> ApiResult<Json<Value>> {
    let cfg = requested_config(&app, &ctx, path).await?;
    let definition = &cfg.compiled.definition;
    let canonical_yaml =
        ConfigSource::from_definition(definition, ConfigSourceFormat::Yaml)?.source;
    let canonical_json = serde_json::to_string_pretty(definition)
        .map_err(|e| DomainError::internal(e.to_string()))?;
    let source = match query.source_format {
        ConfigSourceFormat::Yaml => &canonical_yaml,
        ConfigSourceFormat::Json => &canonical_json,
    };
    Ok(Json(
        json!({"source":source,"source_format":query.source_format,
        "generated_source":source,"canonical_yaml":canonical_yaml,"canonical_json":canonical_json,
        "effective_tools":cfg.compiled.effective_tools,"effective_definition_hash":cfg.effective_definition_hash}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateProfileReq {
    name: String,
    #[serde(default)]
    description: String,
    config: String,
    #[serde(default)]
    budgets: Vec<BudgetAttachment>,
}

pub(super) async fn profile_value(
    app: &Application,
    ctx: &AuthContext,
    profile: &AgentProfile,
    full: bool,
) -> DomainResult<Value> {
    let cfg = app
        .agent_runtime
        .project_config(
            ctx,
            profile.org_id,
            profile.project_id,
            profile.current_config_id,
        )
        .await?;
    let mut result = json!(profile);
    if full {
        result["agent_profile"] = json!(profile);
    }
    result["current_config"] = config_value(app, &cfg, full).await?;
    Ok(result)
}

pub(super) async fn create_agent_profile(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<CreateProfileReq>,
) -> ApiResult<impl IntoResponse> {
    let (org, project) = scope(&path)?;
    let draft = ProfileDraft {
        name: req.name,
        description: req.description,
        config: PublicId::parse(IdKind::AgentConfig, &req.config)?,
        budgets: req.budgets,
    };
    let (profile, created) = app
        .agent_runtime
        .save_profile(&ctx, org, project, draft, idempotency_key(&headers)?)
        .await?;
    Ok((
        created_status(created),
        Json(profile_value(&app, &ctx, &profile, true).await?),
    ))
}

fn profile_path(
    (o, p, id): (String, String, String),
) -> DomainResult<(PublicId, PublicId, PublicId)> {
    let (org, project) = scope(&(o, p))?;
    Ok((org, project, PublicId::parse(IdKind::AgentProfile, &id)?))
}

pub(super) async fn get_agent_profile(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String)>,
) -> ApiResult<Json<Value>> {
    let (org, project, id) = profile_path(path)?;
    let profile = app
        .agent_runtime
        .project_profile(&ctx, org, project, id)
        .await?;
    Ok(Json(profile_value(&app, &ctx, &profile, true).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PatchProfileReq {
    name: Option<String>,
    description: Option<String>,
}

pub(super) async fn patch_agent_profile(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String)>,
    Json(req): Json<PatchProfileReq>,
) -> ApiResult<Json<Value>> {
    let (org, project, id) = profile_path(path)?;
    let patch = ProfilePatch {
        name: req.name,
        description: req.description,
    };
    let profile = app
        .agent_runtime
        .patch_profile(&ctx, org, project, id, patch)
        .await?;
    Ok(Json(profile_value(&app, &ctx, &profile, true).await?))
}

pub(super) async fn delete_agent_profile(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let (org, project, id) = profile_path(path)?;
    app.agent_runtime
        .delete_profile(&ctx, org, project, id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AdvanceProfileConfigReq {
    expected_current_config_id: String,
    config: String,
}

pub(super) async fn advance_profile_config(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(req): Json<AdvanceProfileConfigReq>,
) -> ApiResult<Json<Value>> {
    let (org, project, id) = profile_path(path)?;
    let expected = PublicId::parse(IdKind::AgentConfig, &req.expected_current_config_id)?;
    let new = PublicId::parse(IdKind::AgentConfig, &req.config)?;
    let profile = app
        .agent_runtime
        .change_profile_config(
            &ctx,
            org,
            project,
            id,
            (Some(expected), new),
            idempotency_key(&headers)?,
        )
        .await?;
    Ok(Json(profile_value(&app, &ctx, &profile, true).await?))
}
