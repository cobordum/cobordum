//! Provider configuration is validated once for HTTP, MCP and local CLI writes.
//! The provider, not a caller-supplied header, selects the credential scheme.
use super::{
    KIND_MODEL_PROVIDER, KIND_SECRET, ModelManagementKind, ModelProviderConfig, PlatformService,
};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::identity::{generated_resource_name, validate_provider_name};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext};
use cobordum_domain::secret::{SecretKind, SecretMetadata, SecretOwnerKind};
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_ports::model_provider::{DiscoveredModel, ModelApiFormat, ModelApiVariant};
use cobordum_ports::storage::{ResourceFilter, StoredResource};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// A credential supplied by a local caller. Keep the value out of the
/// serializable provider fields, including when a write fails.
pub enum ProviderCredential<'a> {
    Cli {
        variable: &'a str,
        value: String,
        /// The row used to choose the authentication scheme and endpoint.
        /// Absent for a new provider.
        expected: Option<&'a StoredResource>,
    },
    Swarm {
        variable: &'a str,
        value: String,
    },
}

impl std::fmt::Debug for ProviderCredential<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProviderCredential([REDACTED])")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderAuthOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProviderOptions {
    pub endpoint_path: Option<String>,
    pub request_timeout_ms: u32,
    pub idle_timeout_ms: u32,
    pub auth_options: ProviderAuthOptions,
    pub fallback_credential_secret_ids: Vec<PublicId>,
    pub headers: BTreeMap<String, String>,
    pub secret_headers: BTreeMap<String, PublicId>,
}

impl Default for ProviderOptions {
    fn default() -> Self {
        Self {
            endpoint_path: None,
            request_timeout_ms: 3_600_000,
            idle_timeout_ms: 300_000,
            auth_options: ProviderAuthOptions::default(),
            fallback_credential_secret_ids: Vec::new(),
            headers: BTreeMap::new(),
            secret_headers: BTreeMap::new(),
        }
    }
}

fn check_header(names: &mut BTreeSet<String>, name: &str) -> DomainResult<()> {
    let name = name.to_ascii_lowercase();
    if name.is_empty()
        || name.len() > 256
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_|\x60~".contains(&c))
        || matches!(
            name.as_str(),
            "host"
                | "connection"
                | "content-length"
                | "transfer-encoding"
                | "te"
                | "trailer"
                | "upgrade"
                | "proxy-authorization"
                | "proxy-connection"
                | "content-type"
                | "content-encoding"
                | "accept-encoding"
                | "anthropic-version"
                | "http-referer"
                | "x-openrouter-title"
                | "x-openrouter-categories"
        )
        || !names.insert(name)
    {
        return Err(DomainError::validation(
            "reserved, invalid or duplicate provider header",
        ));
    }
    Ok(())
}

pub(crate) fn check_header_value(value: &str) -> DomainResult<()> {
    if value.len() > 8192 || !value.bytes().all(|b| b == b'\t' || (32..=126).contains(&b)) {
        return Err(DomainError::validation("invalid provider header value"));
    }
    Ok(())
}

impl ModelProviderConfig {
    pub fn endpoint_path(&self) -> &str {
        self.options
            .endpoint_path
            .as_deref()
            .unwrap_or(match self.api_format {
                ModelApiFormat::OpenaiChatCompletions => "/chat/completions",
                ModelApiFormat::OpenaiResponses => "/responses",
                ModelApiFormat::AnthropicMessages => "/messages",
                ModelApiFormat::OllamaNative => "/api/chat",
            })
    }

    pub(crate) fn header_name(&self) -> Option<&str> {
        match self.auth_kind.as_str() {
            "bearer_token" => Some("Authorization"),
            "api_key_header" => Some(
                self.options
                    .auth_options
                    .header_name
                    .as_deref()
                    .unwrap_or("x-api-key"),
            ),
            _ => None,
        }
    }

    fn secrets(&self) -> BTreeSet<PublicId> {
        self.credential_secret_id
            .into_iter()
            .chain(self.options.fallback_credential_secret_ids.iter().copied())
            .chain(self.options.secret_headers.values().copied())
            .collect()
    }

    pub(crate) fn validate(&self, policy: &SsrfPolicy) -> DomainResult<()> {
        if self.id.kind() != IdKind::ModelProviderConfig
            || self.org_id.kind() != IdKind::Organization
        {
            return Err(DomainError::validation("invalid provider identity"));
        }
        validate_provider_name(&self.name)?;
        let url = policy.validate_endpoint_url(&self.base_url, "model_provider")?;
        if url.query().is_some()
            || !self.endpoint_path().starts_with('/')
            || self.endpoint_path().starts_with("//")
            || self.endpoint_path().contains(['?', '#', '\\'])
            || self
                .endpoint_path()
                .split('/')
                .any(|p| matches!(p, "." | ".."))
            || self.endpoint_path().chars().any(char::is_control)
        {
            return Err(DomainError::validation(
                "provider requires a base URL and a path under that URL",
            ));
        }
        policy.validate_endpoint_url(
            &format!("{}{}", self.base_url, self.endpoint_path()),
            "model_provider",
        )?;
        let options = &self.options;
        if [options.request_timeout_ms, options.idle_timeout_ms]
            .into_iter()
            .any(|n| !(1..=i32::MAX as u32).contains(&n))
        {
            return Err(DomainError::validation(
                "provider timeouts must be in 1..=2147483647 ms",
            ));
        }
        if !matches!(
            self.auth_kind.as_str(),
            "none" | "api_key_header" | "bearer_token"
        ) {
            return Err(DomainError::validation(
                "unsupported model provider auth_kind",
            ));
        }
        if self.auth_kind != "api_key_header" && options.auth_options.header_name.is_some() {
            return Err(DomainError::validation(
                "header_name requires api_key_header",
            ));
        }
        let fallback = &options.fallback_credential_secret_ids;
        if (self.auth_kind == "none" && !fallback.is_empty())
            || fallback.len() > 10
            || fallback.iter().collect::<BTreeSet<_>>().len() != fallback.len()
            || self
                .credential_secret_id
                .is_some_and(|id| fallback.contains(&id))
            || self.secrets().iter().any(|id| id.kind() != IdKind::Secret)
        {
            return Err(DomainError::validation(
                "invalid or duplicate provider credential references",
            ));
        }
        let mut names = BTreeSet::new();
        if let Some(name) = self.header_name() {
            check_header(&mut names, name)?;
        }
        for (name, value) in &options.headers {
            check_header(&mut names, name)?;
            check_header_value(value)?;
        }
        for name in options.secret_headers.keys() {
            check_header(&mut names, name)?;
        }
        Ok(())
    }
}

const PRESET_FIELDS: &[&str] = &[
    "api_format",
    "api_variant",
    "auth_kind",
    "auth_options",
    "base_url",
    "endpoint_path",
];

fn provider_fields(fields: &Value, updating: bool) -> DomainResult<serde_json::Map<String, Value>> {
    let mut changes = fields
        .as_object()
        .filter(|o| !o.is_empty())
        .cloned()
        .ok_or_else(|| DomainError::validation("provider settings are required"))?;
    if let Some(preset) = changes.remove("preset") {
        if updating
            || PRESET_FIELDS
                .iter()
                .any(|field| changes.contains_key(*field))
        {
            return Err(DomainError::validation(
                "use a preset only at creation and without endpoint or authentication overrides",
            ));
        }
        let (protocol, variant, base, auth) = match preset.as_str() {
            Some("openai") => (
                "openai-responses",
                "default",
                "https://api.openai.com/v1",
                "bearer_token",
            ),
            Some("openrouter") => (
                "openai-chat-completions",
                "openrouter",
                "https://openrouter.ai/api/v1",
                "bearer_token",
            ),
            Some("anthropic") => (
                "anthropic-messages",
                "default",
                "https://api.anthropic.com/v1",
                "api_key_header",
            ),
            _ => return Err(DomainError::validation("unsupported provider preset")),
        };
        if !changes
            .get("credential_secret_id")
            .is_some_and(Value::is_string)
        {
            return Err(DomainError::validation(
                "a provider preset requires credential_secret_id",
            ));
        }
        for (k, v) in [
            ("api_format", protocol),
            ("api_variant", variant),
            ("base_url", base),
            ("auth_kind", auth),
        ] {
            changes.insert(k.to_owned(), Value::String(v.to_owned()));
        }
    }
    Ok(changes)
}

impl PlatformService {
    #[allow(clippy::too_many_arguments)]
    pub async fn create_model_provider_config(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        name: &str,
        api_format: ModelApiFormat,
        api_variant: ModelApiVariant,
        base_url: &str,
        auth_kind: &str,
        credential_secret_id: Option<PublicId>,
    ) -> DomainResult<ModelProviderConfig> {
        self.save_provider(
            ctx,
            org,
            None,
            &json!({
                "name":name,"api_format":api_format,"api_variant":api_variant,"base_url":base_url,
                "auth_kind":auth_kind,"credential_secret_id":credential_secret_id
            }),
        )
        .await
    }

    /// Build and validate a replacement from the locked current row.
    /// Organization-first locking serializes credential deletion and unique
    /// names, even on a previously empty catalog.
    pub async fn save_provider(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        provider: Option<PublicId>,
        fields: &Value,
    ) -> DomainResult<ModelProviderConfig> {
        self.save_provider_with_credential(ctx, org, provider, fields, None)
            .await
    }

    /// Link a newly supplied credential and its encrypted version in the same
    /// transaction as the provider. Existing credentials may have other users.
    pub async fn save_provider_with_credential(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        provider: Option<PublicId>,
        fields: &Value,
        credential: Option<ProviderCredential<'_>>,
    ) -> DomainResult<ModelProviderConfig> {
        ctx.require_org(org, Action::OrgManage)?;
        let changes = provider_fields(fields, provider.is_some())?;
        if credential.is_some() {
            ctx.require_org(org, Action::OrgSecretsManage)?;
            if changes.contains_key("credential_secret_id") {
                return Err(DomainError::validation(
                    "choose one provider credential source",
                ));
            }
        }
        let org_id = org.encode();
        let (mut tx, _) = self.auth_org.org_write(ctx, org, Action::OrgManage).await?;
        let now = self.deps.clock.now();
        let prior = if let Some(provider_id) = provider {
            let row = tx
                .lock(KIND_MODEL_PROVIDER, &provider_id.encode())
                .await?
                .filter(|r| r.org_id.as_ref() == Some(&org_id))
                .ok_or_else(|| DomainError::not_found("model provider not found"))?;
            ModelManagementKind::require_tenant(&row)?;
            Some(row)
        } else {
            None
        };
        let mut payload=prior.as_ref().map(|r|r.payload.clone()).unwrap_or_else(||json!({
            "id":PublicId::new(IdKind::ModelProviderConfig),"org_id":org,"api_variant":"default",
            "auth_kind":"none","created_at":now,"updated_at":now
        }));
        for (key, value) in &changes {
            if !matches!(
                key.as_str(),
                "name"
                    | "base_url"
                    | "api_format"
                    | "api_variant"
                    | "auth_kind"
                    | "credential_secret_id"
                    | "endpoint_path"
                    | "request_timeout_ms"
                    | "idle_timeout_ms"
                    | "auth_options"
                    | "fallback_credential_secret_ids"
                    | "headers"
                    | "secret_headers"
            ) {
                return Err(DomainError::validation(format!(
                    "unsupported provider field '{key}'"
                )));
            }
            payload[key] = value.clone();
        }
        let mut cfg: ModelProviderConfig = serde_json::from_value(payload)
            .map_err(|e| DomainError::validation(format!("invalid provider settings: {e}")))?;
        cfg.updated_at = now;
        if cfg.org_id != org || provider.is_some_and(|pid| pid != cfg.id) {
            return Err(DomainError::internal(
                "configured provider identity mismatch",
            ));
        }
        cfg.base_url = cfg.base_url.trim_end_matches('/').to_owned();
        let prepared = if let Some(credential) = credential {
            if cfg.auth_kind == "none" {
                return Err(DomainError::validation(
                    "provider authentication is disabled",
                ));
            }
            let (origin, variable, value, expected) = match credential {
                ProviderCredential::Cli {
                    variable,
                    value,
                    expected,
                } => ("cli", variable, value, expected),
                ProviderCredential::Swarm { variable, value } => ("swarm", variable, value, None),
            };
            if prior.as_ref() != expected {
                return Err(DomainError::conflict(
                    "provider changed during credential setup",
                ));
            }
            let label = generated_resource_name(&format!("{origin}-provider-{}", cfg.name), cfg.id);
            let secret = self.secret_skill_memory.prepare_secret(
                ctx,
                org,
                &label,
                SecretKind::Generic,
                SecretOwnerKind::Org,
                None,
                BTreeMap::from([("value".to_owned(), value)]),
                json!({"provider":cfg.name,"env_var":variable}),
            )?;
            cfg.credential_secret_id = Some(secret.meta.id);
            Some(secret)
        } else {
            None
        };
        cfg.validate(&self.deps.config.ssrf_policy)?;
        let id = cfg.id.encode();
        if tx
            .list(
                KIND_MODEL_PROVIDER,
                ResourceFilter {
                    org_id: Some(&org_id),
                    name: Some(&cfg.name),
                    ..Default::default()
                },
            )
            .await?
            .iter()
            .any(|rec| rec.id != id)
        {
            return Err(DomainError::conflict(
                "model provider name is already in use",
            ));
        }
        if let Some(secret) = &prepared {
            secret.stage(&mut *tx).await?;
        }
        for sid in cfg.secrets() {
            let resource = tx
                .lock(KIND_SECRET, &sid.encode())
                .await?
                .filter(|r| r.org_id.as_ref() == Some(&org_id))
                .ok_or_else(|| {
                    DomainError::not_found("credential secret not found in organization")
                })?;
            let meta: SecretMetadata = serde_json::from_value(resource.payload)
                .map_err(|e| DomainError::internal(e.to_string()))?;
            if meta.owner_kind != SecretOwnerKind::Org || meta.org_id != org || meta.id != sid {
                return Err(DomainError::not_found(
                    "credential secret not found in organization",
                ));
            }
            if meta.kind != SecretKind::Generic {
                return Err(DomainError::validation(
                    "model provider credentials require generic secrets",
                ));
            }
        }
        let row = StoredResource {
            id,
            org_id: Some(org_id.clone()),
            project_id: None,
            parent_id: Some(org_id),
            kind: KIND_MODEL_PROVIDER.to_owned(),
            name: Some(cfg.name.clone()),
            state: Some("active".to_owned()),
            payload: serde_json::to_value(&cfg)
                .map_err(|e| DomainError::internal(e.to_string()))?,
            created_at: cfg.created_at,
            updated_at: cfg.updated_at,
            deleted_at: None,
        };
        if let Some(original) = prior {
            tx.replace(&original, &row).await?;
        } else {
            tx.insert(&row).await?;
        }
        tx.commit().await?;
        if let Some(secret) = prepared {
            self.secret_skill_memory
                .audit_created_secret(ctx, &secret.meta)
                .await;
        }
        Ok(cfg)
    }

    pub async fn discover_models(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: PublicId,
    ) -> DomainResult<Vec<DiscoveredModel>> {
        ctx.require_org(org, Action::OrgRead)?;
        let record = self
            .deps
            .resources
            .get(KIND_MODEL_PROVIDER, &id.encode())
            .await?
            .filter(|r| r.org_id.as_deref() == Some(&org.encode()))
            .ok_or_else(|| DomainError::not_found("model provider not found"))?;
        let provider = ModelProviderConfig::from_row(org, record)?;
        let connection = self.runtime.provider_connection(&provider).await?;
        self.deps.model_provider.list_models_for(&connection).await
    }
}

impl ModelProviderConfig {
    pub fn from_row(org: PublicId, row: StoredResource) -> DomainResult<Self> {
        if row.kind != KIND_MODEL_PROVIDER
            || row.state.as_deref() != Some("active")
            || row.deleted_at.is_some()
            || row.org_id.as_deref() != Some(&org.encode())
        {
            return Err(DomainError::not_found("model provider not found"));
        }
        let provider: Self = serde_json::from_value(row.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if provider.org_id != org || provider.id.encode() != row.id {
            return Err(DomainError::internal("model provider identity mismatch"));
        }
        Ok(provider)
    }
}

pub(super) fn mcp_schema(name: &str) -> Value {
    let mut schema = json!({
        "type":"object","additionalProperties":false,
        "properties":{
            "org_id":{"type":"string"},"base_url":{"type":"string"},
            "name":{"type":"string","minLength":1,"maxLength":64,
                    "pattern":r"^\S(?:[\s\S]*\S)?$",
                    "not":{"pattern":r"[\u0000-\u001f\u007f-\u009f]"}},
            "api_format":{"type":"string"},"api_variant":{"type":"string"},
            "auth_kind":{"enum":["none","api_key_header","bearer_token"]},
            "endpoint_path":{"type":["string","null"]},
            "request_timeout_ms":{"type":"integer","minimum":1,"maximum":2147483647},
            "idle_timeout_ms":{"type":"integer","minimum":1,"maximum":2147483647},
            "credential_secret_id":{"type":["string","null"]},
            "auth_options":{"type":"object","properties":{"header_name":{"type":"string"}},"additionalProperties":false},
            "fallback_credential_secret_ids":{"type":"array","maxItems":10,"uniqueItems":true,"items":{"type":"string"}},
            "headers":{"type":"object","additionalProperties":{"type":"string"}},
            "secret_headers":{"type":"object","additionalProperties":{"type":"string"}}
        }
    });
    if name == "model_providers_create" {
        schema["required"] = json!(["org_id", "name"]);
        schema["properties"]["preset"] = json!({"enum":["openai","anthropic","openrouter"]});
        schema["oneOf"] = json!([{"required":["base_url"],"not":{"required":["preset"]}},{"required":["preset","credential_secret_id"],"not":{"anyOf":PRESET_FIELDS.iter().map(|field|json!({"required":[field]})).collect::<Vec<_>>()}}]);
    } else {
        schema["required"] = json!(["org_id", "model_provider_id"]);
        schema["properties"]["model_provider_id"] = json!({"type":"string"});
    }
    schema
}
