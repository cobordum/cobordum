//! Management tools available through the JSON-RPC endpoint. Server-side
//! commands share the HTTP application services and their write transactions.
use super::*;
use cobordum_domain::events::EventWindow;
use serde::de::DeserializeOwned;
use serde_json::Value;

mod protocol;
pub use protocol::McpRequest;
mod schema;
use schema::mcp_tool_input_schema;

/// Only absence selects the default. A present field of the wrong type
/// must not change the requested scope, execution mode or precondition.
fn optional<T: DeserializeOwned>(args: &Value, key: &str) -> DomainResult<Option<T>> {
    args.get(key)
        .map(|value| {
            T::deserialize(value)
                .map_err(|_| DomainError::validation(format!("invalid argument '{key}'")))
        })
        .transpose()
}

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
    (
        "secrets_update",
        "Replace the value of a secret with a new version",
    ),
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

impl PlatformService {
    async fn dispatch_mcp_tool(
        &self,
        ctx: &AuthContext,
        tool_name: &str,
        args: &serde_json::Value,
    ) -> DomainResult<serde_json::Value> {
        if !args.is_object() {
            return Err(DomainError::validation("tool arguments must be an object"));
        }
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

        let opt_id = |kind, key: &str| args.get(key).map(|_| req_id(kind, key)).transpose();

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
                let prof_id = opt_id(IdKind::AgentProfile, "agent_profile_id")?;
                let name = optional(args, "name")?;
                if args.get("message").is_some() && args.get("initial_message").is_some() {
                    return Err(DomainError::validation(
                        "choose either message or initial_message",
                    ));
                }
                let initial_message =
                    optional(args, "message")?.or(optional(args, "initial_message")?);
                let sync = optional(args, "sync")?.unwrap_or(false);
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
                let fmt = optional(args, "source_format")?.unwrap_or(ConfigSourceFormat::Yaml);
                let expected = opt_id(IdKind::AgentConfig, "expected_current_config_id")?;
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
                let fmt = optional(args, "source_format")?.unwrap_or(ConfigSourceFormat::Yaml);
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
                let sync = optional(args, "sync")?.unwrap_or(false);
                let delivery =
                    optional(args, "delivery_mode")?.unwrap_or(AgentInputDeliveryMode::Queued);
                let key: Option<String> = optional(args, "idempotency_key")?;
                if let Some(key) = &key {
                    cobordum_domain::execution::validate_idempotency_key(key)?;
                }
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
                        key,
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
                let window = EventWindow::new(
                    optional(args, "after_sequence")?,
                    optional(args, "before_sequence")?,
                    optional(args, "limit")?,
                )?;
                let page = self
                    .runtime
                    .event_page(ctx, oid, pid, aid, None, window)
                    .await?;
                Ok(serde_json::json!({
                    "events": page.data,
                    "next_after_sequence": page.next_after_sequence,
                    "next_before_sequence": page.next_before_sequence,
                    "has_more": page.has_more,
                }))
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
            "machines_list" | "machines_get" | "machines_create" | "machines_update"
            | "machines_delete" | "pools_list" | "pools_get" | "pools_create" | "pools_update"
            | "pools_delete" => self.machine_tool(ctx, tool_name, args).await,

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
            "model_providers_create" | "model_providers_update" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let mut fields = args.as_object().cloned().ok_or_else(|| {
                    DomainError::validation("model provider settings must be an object")
                })?;
                fields.remove("org_id");
                let provider = if tool_name == "model_providers_update" {
                    fields.remove("model_provider_id");
                    Some(req_id(IdKind::ModelProviderConfig, "model_provider_id")?)
                } else {
                    if !fields.contains_key("preset") {
                        fields.entry("api_format").or_insert_with(|| {
                            serde_json::json!(ModelApiFormat::OpenaiChatCompletions)
                        });
                    }
                    None
                };
                let cfg = self
                    .save_provider(ctx, oid, provider, &serde_json::Value::Object(fields))
                    .await?;
                serde_json::to_value(cfg).map_err(|e| DomainError::internal(e.to_string()))
            }
            "model_providers_delete" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let mpid = req_id(IdKind::ModelProviderConfig, "model_provider_id")?;
                self.delete_model_provider(ctx, oid, mpid).await?;
                Ok(serde_json::json!({"model_provider_id": mpid.encode(), "deleted": true}))
            }
            "model_providers_catalog" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::ModelProviderConfig, "model_provider_id")?;
                let models = self.discover_models(ctx, oid, pid).await?;
                Ok(serde_json::json!({"models":models}))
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
                let mut fields = args.clone();
                if let Some(obj) = fields.as_object_mut() {
                    obj.remove("org_id");
                    obj.remove("model_provider_id");
                    obj.entry("provider_model_slug")
                        .or_insert(serde_json::json!(req_str("name")?));
                }
                let m = self
                    .create_configured_model_from_fields(ctx, oid, provider_id, &fields)
                    .await?;
                Ok(serde_json::to_value(m).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "models_update" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let mid = req_id(IdKind::ConfiguredModel, "model_id")?;
                let mut patch = args.clone();
                if let Some(obj) = patch.as_object_mut() {
                    obj.remove("org_id");
                    obj.remove("model_id");
                }
                let m = self
                    .patch_configured_model(ctx, oid, None, mid, &patch)
                    .await?;
                Ok(serde_json::to_value(m).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "models_delete" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let mid = req_id(IdKind::ConfiguredModel, "model_id")?;
                self.delete_configured_model(ctx, oid, None, mid).await?;
                Ok(serde_json::json!({"model_id": mid.encode(), "deleted": true}))
            }

            // ---------- Secrets (5) ----------
            "secrets_list" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                if let Some(pid) = opt_id(IdKind::Project, "project_id")? {
                    let list = self
                        .secret_skill_memory
                        .list_project_secrets_with_grants(ctx, oid, pid)
                        .await?;
                    Ok(serde_json::json!({"secrets": list}))
                } else {
                    let visible = self
                        .secret_skill_memory
                        .list_owned_secrets(ctx, oid, None)
                        .await?;
                    Ok(serde_json::json!({"secrets": visible}))
                }
            }
            "secrets_get" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let sid = req_id(IdKind::Secret, "secret_id")?;
                let meta = self
                    .secret_skill_memory
                    .get_owned_secret(ctx, oid, sid)
                    .await?;
                Ok(serde_json::json!(meta))
            }
            "secrets_create" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let name = req_str("name")?;
                let kind = optional(args, "kind")?.unwrap_or(SecretKind::Generic);
                let owner_kind = optional(args, "owner_kind")?.unwrap_or(SecretOwnerKind::Org);
                let project_id = opt_id(IdKind::Project, "project_id")?;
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
                self.secret_skill_memory
                    .delete_secret(ctx, oid, sid)
                    .await?;
                Ok(serde_json::json!({"secret_id": sid.encode(), "deleted": true}))
            }

            // ---------- Skills (3) ----------
            "skills_list" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let visible = self.secret_skill_memory.list_owned_skills(ctx, oid).await?;
                Ok(serde_json::json!({"skills": visible}))
            }
            "skills_get" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let sid = req_id(IdKind::Skill, "skill_id")?;
                let skill = self
                    .secret_skill_memory
                    .get_owned_skill(ctx, oid, sid)
                    .await?;
                Ok(serde_json::json!(skill))
            }
            "skills_delete" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let sid = req_id(IdKind::Skill, "skill_id")?;
                self.secret_skill_memory.delete_skill(ctx, oid, sid).await?;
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
                let desc = optional::<String>(args, "description")?.unwrap_or_default();
                let cid = req_id(IdKind::AgentConfig, "agent_config_id")?;
                let prof = self
                    .runtime
                    .create_agent_profile(ctx, oid, pid, name, &desc, cid)
                    .await?;
                Ok(serde_json::to_value(prof).map_err(|e| DomainError::internal(e.to_string()))?)
            }
            "profiles_update" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let prof_id = req_id(IdKind::AgentProfile, "agent_profile_id")?;
                let cid = req_id(IdKind::AgentConfig, "agent_config_id")?;
                let expected = args
                    .get("expected_current_config_id")
                    .map(|_| req_id(IdKind::AgentConfig, "expected_current_config_id"))
                    .transpose()?;
                let prof = self
                    .runtime
                    .change_profile_config(ctx, oid, pid, prof_id, (expected, cid), None)
                    .await?;
                Ok(serde_json::json!(prof))
            }
            "profiles_rename" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let id = req_id(IdKind::AgentProfile, "agent_profile_id")?;
                let patch = crate::agent_runtime_service::ProfilePatch {
                    name: Some(req_str("name")?.to_owned()),
                    description: None,
                };
                let profile = self.runtime.patch_profile(ctx, oid, pid, id, patch).await?;
                Ok(serde_json::json!(profile))
            }
            "profiles_delete" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let id = req_id(IdKind::AgentProfile, "agent_profile_id")?;
                self.runtime.delete_profile(ctx, oid, pid, id).await?;
                Ok(serde_json::json!({"agent_profile_id": id, "deleted": true}))
            }
            "tools_catalog" => Ok(tool_catalog().clone()),

            // ---------- Cron Triggers (5) ----------
            "crons_list" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let crons = self
                    .list_crons(ctx, oid, pid)
                    .await?
                    .into_iter()
                    .map(|row| row.trigger)
                    .collect::<Vec<_>>();
                Ok(serde_json::json!({"cron_triggers": crons}))
            }
            "crons_get" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let cid = req_id(IdKind::CronTrigger, "cron_trigger_id")?;
                Ok(serde_json::json!(
                    self.get_cron(ctx, oid, pid, cid).await?.trigger
                ))
            }
            "crons_create" | "crons_update" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let mut body = args.clone();
                let fields = body
                    .as_object_mut()
                    .ok_or_else(|| DomainError::validation("invalid cron arguments"))?;
                fields.remove("org_id");
                fields.remove("project_id");
                let invalid =
                    |e: serde_json::Error| DomainError::validation(format!("invalid trigger: {e}"));
                let trigger = if tool_name == "crons_create" {
                    let draft = serde_json::from_value(body).map_err(invalid)?;
                    self.save_cron(ctx, oid, pid, draft, None).await?.0
                } else {
                    let cid = req_id(IdKind::CronTrigger, "cron_trigger_id")?;
                    fields.remove("cron_trigger_id");
                    let patch = serde_json::from_value(body).map_err(invalid)?;
                    self.update_cron(ctx, oid, pid, cid, patch).await?
                };
                Ok(serde_json::json!(trigger.trigger))
            }
            "crons_delete" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let cid = req_id(IdKind::CronTrigger, "cron_trigger_id")?;
                self.delete_cron(ctx, oid, pid, cid).await?;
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
            "grant_secrets_delete" | "grant_skills_delete" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let kind = if tool_name == "grant_secrets_delete" {
                    IdKind::SecretGrant
                } else {
                    IdKind::SkillGrant
                };
                let gid = req_id(kind, "grant_id")?;
                self.secret_skill_memory
                    .revoke_grant(ctx, oid, pid, gid)
                    .await?;
                Ok(serde_json::json!({"grant_id": gid, "deleted": true}))
            }
            "grant_machines_list"
            | "grant_machines_add"
            | "grant_machines_delete"
            | "grant_pools_list"
            | "grant_pools_get"
            | "grant_pools_add"
            | "grant_pools_edit"
            | "grant_pools_delete" => self.machine_tool(ctx, tool_name, args).await,
            "grant_models_list" => self.mcp_list_grants(ctx, args, KIND_MODEL_GRANT).await,
            "grant_models_add" => {
                model_policy::check_mcp_grant_arguments(tool_name, args)?;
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
                        args.get("settings")
                            .cloned()
                            .unwrap_or_else(|| serde_json::json!({})),
                    )
                    .await?;
                Ok(rec.payload)
            }
            "grant_models_edit" => {
                model_policy::check_mcp_grant_arguments(tool_name, args)?;
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let settings = args
                    .get("settings")
                    .ok_or_else(|| DomainError::validation("missing model grant settings"))?;
                Ok(self
                    .update_model_grant(ctx, oid, pid, req_str("grant_id")?, settings)
                    .await?
                    .payload)
            }
            "grant_models_delete" => {
                let oid = req_id(IdKind::Organization, "org_id")?;
                let pid = req_id(IdKind::Project, "project_id")?;
                let gid = req_str("grant_id")?;
                self.revoke_model_grant(ctx, oid, pid, gid).await?;
                Ok(serde_json::json!({"grant_id": gid, "deleted": true}))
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
}
