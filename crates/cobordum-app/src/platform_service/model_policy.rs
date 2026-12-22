//! Shared validation for HTTP, MCP and live model policy lookup.
use super::{
    ConfiguredModel, KIND_CONFIGURED_MODEL, KIND_MODEL_GRANT, KIND_MODEL_PROVIDER,
    ModelManagementKind, PlatformService,
};
use cobordum_domain::audit::{AuditCategory, AuditRecordInput};
use cobordum_domain::budget::ModelPricing;
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::model_limits::ModelLimits;
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext};
use cobordum_ports::storage::{ResourceFilter, StoredResource};
use serde::Deserialize;
use serde_json::{Value, json};

const KIND_MODEL_REVISION: &str = "configured_model_revision";

const PRICE_PATTERN: &str = r"^(0|[1-9][0-9]*)(\.[0-9]{1,15})?$";

/// Define the fields once for MCP discovery and both mutation transports.
/// Serde and the domain policy check the types, ranges and cross-field rules.
fn policy_fields(grant: bool, update: bool) -> serde_json::Map<String, Value> {
    let count = json!({"type":"integer","minimum":1,"maximum":i32::MAX});
    let strings = json!({"type":"array","items":{"type":"string"}});
    let mut fields = serde_json::Map::from_iter([
        (
            "context_window_tokens".into(),
            json!({"type":"integer","minimum":2,"maximum":i32::MAX}),
        ),
        ("max_output_tokens".into(), count.clone()),
        ("default_max_output_tokens".into(), count.clone()),
        (
            "default_cache_retention".into(),
            json!({"type":"string","enum":["none","short","long"]}),
        ),
        ("supports_tools".into(), json!({"type":"boolean"})),
        ("supports_reasoning".into(), json!({"type":"boolean"})),
        (
            "default_reasoning_effort".into(),
            json!({"type":"string","minLength":1}),
        ),
        ("supported_reasoning_efforts".into(), strings.clone()),
        ("input_modalities".into(), strings.clone()),
        ("output_modalities".into(), strings),
    ]);
    if grant {
        fields.insert("enabled".into(), json!({"type":"boolean"}));
        fields.insert("notes".into(), json!({"type":"string"}));
        fields.insert("max_tokens_per_turn".into(), count);
    } else {
        fields.insert(
            "name".into(),
            json!({"type":"string","minLength":1,"maxLength":64}),
        );
        fields.insert(
            "provider_model_slug".into(),
            json!({"type":"string","minLength":1}),
        );
        fields.insert("api_variant_options".into(), json!({"type":"object"}));
        let price = json!({"type":"string","pattern":PRICE_PATTERN,"maxLength":31});
        fields.insert("pricing".into(),json!({
            "type":"object","additionalProperties":false,"required":["input_mtok","output_mtok"],
            "properties":{"input_mtok":price,"output_mtok":price,"cache_read_mtok":price,"cache_write_mtok":price}
        }));
    }
    if update {
        for (key, schema) in &mut fields {
            if (grant && key != "enabled")
                || matches!(
                    key.as_str(),
                    "max_output_tokens"
                        | "default_max_output_tokens"
                        | "pricing"
                        | "default_reasoning_effort"
                )
            {
                *schema = json!({"anyOf":[schema,{"type":"null"}]});
            }
        }
    }
    fields
}

pub(super) fn mcp_schema(name: &str) -> Value {
    let grant = name.starts_with("grant_");
    let update = matches!(name, "models_update" | "grant_models_edit");
    let mut required = match name {
        "models_create" => vec!["org_id", "model_provider_id", "name"],
        "models_update" => vec!["org_id", "model_id"],
        "grant_models_add" => vec!["org_id", "project_id", "model_id"],
        _ => vec!["org_id", "project_id", "grant_id"],
    };
    let mut properties = policy_fields(grant, update);
    if grant {
        let settings = json!({"type":"object","additionalProperties":false,"minProperties":usize::from(update),"properties":properties});
        properties.clear();
        properties.insert("settings".into(), settings);
    }
    for id in required.iter().filter(|s| s.ends_with("_id")) {
        properties.insert((*id).into(), json!({"type":"string"}));
    }
    if grant && update {
        required.push("settings");
    }
    json!({"type":"object","additionalProperties":false,"required":required,"properties":properties,
        "minProperties":required.len()+usize::from(update && !grant)})
}

/// MCP puts overrides under "settings". Silently discarding misplaced
/// limits or "enabled": false would create a more permissive grant.
pub(super) fn check_mcp_grant_arguments(name: &str, args: &Value) -> DomainResult<()> {
    let fields = args
        .as_object()
        .ok_or_else(|| DomainError::validation("model grant arguments must be an object"))?;
    let schema = mcp_schema(name);
    if let Some(key) = fields
        .keys()
        .find(|k| schema["properties"].get(*k).is_none())
    {
        return Err(DomainError::validation(format!(
            "unknown model grant argument '{key}', place grant overrides under settings"
        )));
    }
    Ok(())
}

fn checked_fields(
    value: &Value,
    grant: bool,
    update: bool,
) -> DomainResult<&serde_json::Map<String, Value>> {
    let obj = value
        .as_object()
        .filter(|v| !update || !v.is_empty())
        .ok_or_else(|| {
            DomainError::validation("expected a policy object with at least one field for updates")
        })?;
    let allowed = policy_fields(grant, update);
    for (key, field) in obj {
        if allowed
            .get(key)
            .is_none_or(|schema| field.is_null() && schema.get("anyOf").is_none())
        {
            return Err(DomainError::validation(format!(
                "unknown or invalid policy field '{key}'"
            )));
        }
        if key == "pricing" && !field.is_null() {
            let prices = field
                .as_object()
                .ok_or_else(|| DomainError::validation("pricing must be an object"))?;
            static PATTERN: std::sync::LazyLock<Result<regex::Regex, regex::Error>> =
                std::sync::LazyLock::new(|| regex::Regex::new(PRICE_PATTERN));
            let pattern = PATTERN
                .as_ref()
                .map_err(|e| DomainError::internal(e.to_string()))?;
            for (name, price) in prices {
                if allowed["pricing"]
                    .get("properties")
                    .or_else(|| allowed["pricing"].pointer("/anyOf/0/properties"))
                    .and_then(|props| props.get(name))
                    .is_none()
                    || price.as_str().is_none_or(|s| {
                        s.len() > 31
                            || !pattern.is_match(s)
                            || rust_decimal::Decimal::from_str_exact(s).is_err()
                    })
                {
                    return Err(DomainError::validation(format!(
                        "invalid exact decimal price '{name}'"
                    )));
                }
            }
        }
    }
    Ok(obj)
}

pub(super) fn grant_creation_fields(
    metadata: &Value,
) -> DomainResult<&serde_json::Map<String, Value>> {
    checked_fields(metadata, true, false)
}

/// Retries may reuse an identical grant. Compare the explicit overrides,
/// not just today's effective limits, which can change with the model.
pub(super) fn same_grant_settings(prior: &Value, requested: &Value) -> bool {
    policy_fields(true, false).keys().all(|key| {
        if key == "enabled" {
            prior.get(key).unwrap_or(&Value::Bool(true))
                == requested.get(key).unwrap_or(&Value::Bool(true))
        } else {
            prior.get(key) == requested.get(key)
        }
    })
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub(crate) struct ModelGrant {
    pub enabled: bool,
    pub max_tokens_per_turn: Option<u32>,
    pub notes: Option<String>,
    #[serde(flatten)]
    pub limits: ModelLimits,
}

impl Default for ModelGrant {
    fn default() -> Self {
        Self {
            enabled: true,
            max_tokens_per_turn: None,
            notes: None,
            limits: ModelLimits::default(),
        }
    }
}

pub(crate) fn validate_model_grant(
    model: &ConfiguredModel,
    payload: &serde_json::Value,
) -> DomainResult<ModelGrant> {
    let mut grant: ModelGrant = serde_json::from_value(payload.clone())
        .map_err(|e| DomainError::validation(format!("invalid model grant: {e}")))?;
    if grant
        .max_tokens_per_turn
        .is_some_and(|limit| !(1..=i32::MAX as u32).contains(&limit))
    {
        return Err(DomainError::validation(
            "max_tokens_per_turn must be in 1..=2147483647",
        ));
    }
    grant.limits = model.limits().for_project(&grant.limits)?;
    Ok(grant)
}

impl ConfiguredModel {
    pub fn effective_grant_limits(&self, payload: &Value) -> DomainResult<ModelLimits> {
        validate_model_grant(self, payload).map(|g| g.limits)
    }
}

impl ModelManagementKind {
    pub(super) fn require_tenant(row: &StoredResource) -> DomainResult<()> {
        if row
            .payload
            .get("management_kind")
            .is_some_and(|kind| kind != "tenant")
        {
            return Err(DomainError::conflict(
                "cluster-managed model resources cannot be changed",
            ));
        }
        Ok(())
    }
}

impl PlatformService {
    pub async fn delete_model_provider(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        provider: PublicId,
    ) -> DomainResult<()> {
        ctx.require_org(org, Action::OrgManage)?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        // Model creation locks this same provider before validating its children.
        let row = tx
            .lock(KIND_MODEL_PROVIDER, &provider.encode())
            .await?
            .filter(|r| r.org_id.as_deref() == Some(&org.encode()))
            .ok_or_else(|| DomainError::not_found("model provider not found"))?;
        ModelManagementKind::require_tenant(&row)?;
        if !tx
            .list(
                KIND_CONFIGURED_MODEL,
                ResourceFilter {
                    org_id: row.org_id.as_deref(),
                    parent_id: Some(&row.id),
                    ..Default::default()
                },
            )
            .await?
            .is_empty()
        {
            return Err(DomainError::conflict(
                "model provider still has configured models",
            ));
        }
        tx.remove(&row, self.deps.clock.now()).await?;
        tx.commit().await
    }

    pub async fn delete_configured_model(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        provider: Option<PublicId>,
        model: PublicId,
    ) -> DomainResult<()> {
        ctx.require_org(org, Action::OrgManage)?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        // Grant creation and updates serialize with this check on the model.
        let row = tx
            .lock(KIND_CONFIGURED_MODEL, &model.encode())
            .await?
            .filter(|r| {
                r.org_id.as_deref() == Some(&org.encode())
                    && provider.is_none_or(|id| r.parent_id.as_deref() == Some(&id.encode()))
            })
            .ok_or_else(|| DomainError::not_found("configured model not found"))?;
        ModelManagementKind::require_tenant(&row)?;
        if tx
            .list(
                KIND_MODEL_GRANT,
                ResourceFilter {
                    org_id: row.org_id.as_deref(),
                    parent_id: Some(&row.id),
                    ..Default::default()
                },
            )
            .await?
            .iter()
            .any(|grant| grant.state.as_deref() != Some("disabled"))
        {
            return Err(DomainError::conflict(
                "configured model still has active project grants",
            ));
        }
        tx.remove(&row, self.deps.clock.now()).await?;
        tx.commit().await
    }

    pub async fn create_configured_model_from_fields(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        provider_id: PublicId,
        fields: &Value,
    ) -> DomainResult<ConfiguredModel> {
        ctx.require_org(org, Action::OrgManage)?;
        checked_fields(fields, false, false)?;
        #[derive(Deserialize)]
        struct Create {
            name: String,
            provider_model_slug: String,
            #[serde(flatten)]
            limits: ModelLimits,
            pricing: Option<ModelPricing>,
        }
        let request: Create = serde_json::from_value(fields.clone())
            .map_err(|e| DomainError::validation(format!("invalid configured model: {e}")))?;
        self.create_configured_model_with_limits(
            ctx,
            org,
            provider_id,
            &request.name,
            &request.provider_model_slug,
            request.limits,
            request.pricing,
        )
        .await
    }

    /// Revoke one live grant, whether its key is a public ID or a legacy UUID.
    /// A disabled grant can outlive its model, so lock the project and grant
    /// directly. A concurrent revocation must observe that the grant is gone.
    pub async fn revoke_model_grant(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        grant_id: &str,
    ) -> DomainResult<()> {
        ctx.require_org(org, Action::OrgManage)?;
        let (mut tx, _) = self
            .auth_org
            .project_write(ctx, org, project, Action::ProjectAccessManage)
            .await?;
        let row = tx
            .lock(KIND_MODEL_GRANT, grant_id)
            .await?
            .filter(|r| {
                r.org_id.as_deref() == Some(&org.encode())
                    && r.project_id.as_deref() == Some(&project.encode())
            })
            .ok_or_else(|| DomainError::not_found("model grant not found"))?;
        tx.remove(&row, self.deps.clock.now()).await?;
        let entry = self.model_grant_entry(ctx, "grant.revoked", &row, org, project);
        self.audit.commit_with_audit(tx, vec![entry]).await
    }

    fn model_grant_entry(
        &self,
        ctx: &AuthContext,
        action: &str,
        grant: &StoredResource,
        org: PublicId,
        project: PublicId,
    ) -> AuditRecordInput {
        self.audit.succeeded(
            Some(org),
            Some(project),
            Some(ctx.principal_id),
            AuditCategory::Rbac,
            action,
            Some(grant.id.clone()),
            serde_json::json!({"grant_kind": KIND_MODEL_GRANT, "resource_id": grant.parent_id,
                "state": grant.state}),
        )
    }

    /// Apply only mutable policy fields and preserve the organization, project and parent model.
    pub async fn update_model_grant(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        grant_id: &str,
        patch: &serde_json::Value,
    ) -> DomainResult<StoredResource> {
        ctx.require_org(org, Action::OrgManage)?;
        let in_project = |r: &StoredResource| {
            r.org_id.as_deref() == Some(&org.encode())
                && r.project_id.as_deref() == Some(&project.encode())
        };
        let missing = || DomainError::not_found("model grant not found");
        let known = self
            .deps
            .resources
            .get(KIND_MODEL_GRANT, grant_id)
            .await?
            .filter(in_project)
            .ok_or_else(missing)?;
        let model_id = known
            .parent_id
            .as_deref()
            .ok_or_else(|| DomainError::internal("model grant has no target"))?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let target = tx.lock(KIND_CONFIGURED_MODEL, model_id).await?;
        let mut rec = tx
            .lock(KIND_MODEL_GRANT, grant_id)
            .await?
            .filter(in_project)
            .filter(|r| r.parent_id == known.parent_id)
            .ok_or_else(missing)?;
        let target = target
            .filter(|m| m.org_id == rec.org_id)
            .ok_or_else(|| DomainError::not_found("configured model not found"))?;
        let model: ConfiguredModel = serde_json::from_value(target.payload.clone())
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let original = rec.clone();
        for (key, value) in checked_fields(patch, true, true)? {
            if value.is_null() && key != "enabled" {
                rec.payload
                    .as_object_mut()
                    .ok_or_else(|| DomainError::internal("invalid model grant payload"))?
                    .remove(key);
            } else {
                rec.payload[key] = value.clone();
            }
        }
        let grant = validate_model_grant(&model, &rec.payload)?;
        rec.state = Some(if grant.enabled { "active" } else { "disabled" }.into());
        rec.updated_at = self.deps.clock.now();
        rec.payload["updated_at"] = serde_json::json!(rec.updated_at);
        tx.replace(&original, &rec).await?;
        let entry = self.model_grant_entry(ctx, "grant.updated", &rec, org, project);
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok(rec)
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
        self.create_configured_model_with_pricing(
            ctx,
            org_id,
            provider_id,
            name,
            provider_model_slug,
            supports_tools,
            context_window_tokens,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_configured_model_with_pricing(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        provider_id: PublicId,
        name: &str,
        provider_model_slug: &str,
        supports_tools: bool,
        context_window_tokens: Option<u32>,
        pricing: Option<ModelPricing>,
    ) -> DomainResult<ConfiguredModel> {
        let limits = ModelLimits {
            supports_tools: Some(supports_tools),
            context_window_tokens,
            ..Default::default()
        };
        self.create_configured_model_with_limits(
            ctx,
            org_id,
            provider_id,
            name,
            provider_model_slug,
            limits,
            pricing,
        )
        .await
    }

    pub async fn patch_configured_model(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        provider_id: Option<PublicId>,
        model_id: PublicId,
        patch: &Value,
    ) -> DomainResult<ConfiguredModel> {
        ctx.require_org(org, Action::OrgManage)?;
        let rec = self
            .deps
            .resources
            .get(KIND_CONFIGURED_MODEL, &model_id.encode())
            .await?
            .filter(|r| {
                r.org_id.as_deref() == Some(&org.encode())
                    && provider_id.is_none_or(|pid| r.parent_id.as_deref() == Some(&pid.encode()))
            })
            .ok_or_else(|| DomainError::not_found("configured model not found"))?;
        ModelManagementKind::require_tenant(&rec)?;
        let mut payload = rec.payload.clone();
        for (key, value) in checked_fields(patch, false, true)? {
            payload[key] = value.clone();
        }
        let model: ConfiguredModel = serde_json::from_value(payload)
            .map_err(|e| DomainError::validation(format!("invalid model patch: {e}")))?;
        if model.org_id != org
            || model.id != model_id
            || rec.parent_id.as_deref() != Some(&model.model_provider_config_id.encode())
        {
            return Err(DomainError::internal("configured model scope mismatch"));
        }
        self.persist_model(model, Some(rec)).await
    }

    /// The catalog row points to an append-only revision. A rename changes only
    /// the display name. Legacy rows acquire their first revision on mutation.
    async fn persist_model(
        &self,
        mut model: ConfiguredModel,
        prior: Option<StoredResource>,
    ) -> DomainResult<ConfiguredModel> {
        model.validate()?;
        let provider = self
            .deps
            .resources
            .get(
                KIND_MODEL_PROVIDER,
                &model.model_provider_config_id.encode(),
            )
            .await?
            .filter(|r| {
                r.org_id.as_deref() == Some(&model.org_id.encode())
                    && r.state.as_deref() == Some("active")
            })
            .ok_or_else(|| DomainError::not_found("model provider config not found"))?;
        let models = self
            .deps
            .resources
            .list(
                KIND_CONFIGURED_MODEL,
                Some(&model.org_id.encode()),
                None,
                Some(&provider.id),
                false,
            )
            .await?;
        if models.iter().find(|r| r.id == model.id.encode()) != prior.as_ref() {
            return Err(DomainError::conflict("model changed during validation"));
        }
        for other in &models {
            if other.id == model.id.encode() {
                continue;
            }
            let name = other.name.as_deref();
            let slug = other
                .payload
                .get("provider_model_slug")
                .and_then(Value::as_str);
            if name == Some(&model.name)
                || name == Some(&model.provider_model_slug)
                || slug == Some(&model.name)
            {
                return Err(DomainError::conflict(
                    "configured model name is already in use",
                ));
            }
        }
        let previous: Option<ConfiguredModel> = prior
            .as_ref()
            .map(|r| serde_json::from_value(r.payload.clone()))
            .transpose()
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let new_revision = previous.as_ref().is_none_or(|old| {
            old.current_revision_id.is_none()
                || old.provider_model_slug != model.provider_model_slug
                || old.limits() != model.limits()
                || old.pricing != model.pricing
        });
        let now = self.deps.clock.now();
        model.updated_at = now;
        let snapshot = if new_revision {
            let id = PublicId::new(IdKind::ConfiguredModelRevision);
            model.current_revision_id = Some(id);
            model.revision_created_at = Some(now);
            Some(StoredResource {
                id: id.encode(),
                org_id: Some(model.org_id.encode()),
                project_id: None,
                parent_id: Some(model.id.encode()),
                kind: KIND_MODEL_REVISION.to_owned(),
                name: None,
                state: Some("committed".to_owned()),
                payload: json!({"id": id, "configured_model_id": model.id,
                    "provider_model_slug": model.provider_model_slug, "limits": model.limits(),
                    "pricing": model.pricing, "created_at": now}),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
        } else {
            None
        };
        let row = StoredResource {
            id: model.id.encode(),
            org_id: Some(model.org_id.encode()),
            project_id: None,
            parent_id: Some(provider.id.clone()),
            kind: KIND_CONFIGURED_MODEL.to_owned(),
            name: Some(model.name.clone()),
            state: Some("active".to_owned()),
            payload: serde_json::to_value(&model)
                .map_err(|e| DomainError::internal(e.to_string()))?,
            created_at: model.created_at,
            updated_at: now,
            deleted_at: None,
        };
        self.deps
            .resources
            .save_catalog_entry(&provider, &models, &row, snapshot.as_ref())
            .await?;
        Ok(model)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_configured_model_with_limits(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        provider_id: PublicId,
        name: &str,
        provider_model_slug: &str,
        limits: ModelLimits,
        pricing: Option<ModelPricing>,
    ) -> DomainResult<ConfiguredModel> {
        ctx.require_org(org_id, Action::OrgManage)?;
        let now = self.deps.clock.now();
        let model = ConfiguredModel {
            id: PublicId::new(IdKind::ConfiguredModel),
            management_kind: ModelManagementKind::Tenant,
            current_revision_id: None,
            revision_created_at: None,
            org_id,
            model_provider_config_id: provider_id,
            name: name.to_owned(),
            provider_model_slug: provider_model_slug.to_owned(),
            supports_tools: limits.supports_tools.unwrap_or(true),
            context_window_tokens: limits.context_window_tokens,
            options: limits.options,
            pricing,
            created_at: now,
            updated_at: now,
        };
        self.persist_model(model, None).await
    }
}
