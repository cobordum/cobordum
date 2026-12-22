//! The targeted API edits a profile or live instance. The earlier detached
//! config API remains available for clients creating independent revisions.
use super::agent_configs::scope;
use super::*;
use cobordum_app::agent_runtime_service::EditBatch;

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum EditRequest {
    Targeted(EditBatch),
    Detached(BatchEditAgentConfigsReq),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BatchEditAgentConfigsReq {
    edits: Vec<AgentConfigEditItem>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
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

pub(super) async fn batch_edit_agent_configs(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<EditRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let (oid, pid) = scope(&(org_id, project_id))?;
    ctx.require_project(oid, pid, Action::ProjectManage)?;
    let req = match req {
        EditRequest::Targeted(batch) => {
            let data = app
                .agent_runtime
                .edit_agent_configs(&ctx, oid, pid, batch, idempotency_key(&headers)?)
                .await?;
            return Ok(Json(serde_json::json!({"data":data})));
        }
        EditRequest::Detached(req) => req,
    };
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
