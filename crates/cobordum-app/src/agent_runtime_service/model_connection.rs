//! Resolve credentials only for the provider snapshot selected at admission.
//! Neither headers nor credential values belong in persisted model requests.
use super::{AgentRuntimeService, KIND_MODEL_PROVIDER, model_accounting::SelectedModel};
use crate::platform_service::{ModelProviderConfig, ProviderOptions, check_header_value};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::public_id::PublicId;
use cobordum_ports::model_provider::{
    ModelApiFormat, ModelApiVariant, ModelConnection, ModelTransport,
};
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort, StoredResource};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

pub(super) fn is_local_alias(name: &str) -> bool {
    name.eq_ignore_ascii_case("ollama") || name.eq_ignore_ascii_case("local-ollama")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct FactoryProviderTarget {
    pub(crate) name: String,
    digest: String,
}

impl FactoryProviderTarget {
    fn check(&self, digest: &str) -> DomainResult<()> {
        if self.digest != digest {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "factory provider destination changed. Restore the original provider before continuing.",
            ));
        }
        Ok(())
    }
}

impl AgentRuntimeService {
    // Pin only the provider identity and request destination. Secrets, headers,
    // model grants, pricing and transport settings stay live at dispatch.
    fn provider_target(&self, cfg: Option<&ModelProviderConfig>) -> DomainResult<String> {
        let destination = match cfg {
            Some(provider) => (
                Some(provider.id),
                provider.base_url.as_str(),
                provider.endpoint_path(),
                provider.api_format,
                provider.api_variant,
            ),
            None => (
                None,
                self.deps.config.ollama_base_url.trim_end_matches('/'),
                "/api/chat",
                ModelApiFormat::OllamaNative,
                ModelApiVariant::Default,
            ),
        };
        let bytes =
            serde_json::to_vec(&destination).map_err(|e| DomainError::internal(e.to_string()))?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }

    pub(crate) async fn factory_provider_target(
        &self,
        org: PublicId,
        name: &str,
    ) -> DomainResult<FactoryProviderTarget> {
        let provider = self
            .named_provider(org, name)
            .await?
            .map(|row| ModelProviderConfig::from_row(org, row))
            .transpose()?;
        if provider.is_none() && !is_local_alias(name) {
            return Err(DomainError::not_found("model provider config not found"));
        }
        Ok(FactoryProviderTarget {
            name: name.to_owned(),
            digest: self.provider_target(provider.as_ref())?,
        })
    }

    pub(crate) async fn check_factory_provider(
        &self,
        org: PublicId,
        expected: &FactoryProviderTarget,
    ) -> DomainResult<()> {
        let current = self.factory_provider_target(org, &expected.name).await?;
        expected.check(&current.digest)
    }

    /// The project write holds the same organization lock as provider edits.
    /// A change during preflight must leave a gate or worker answer open.
    pub(crate) async fn check_locked_factory_provider(
        &self,
        tx: &mut dyn ResourceWritePort,
        org: PublicId,
        expected: &FactoryProviderTarget,
    ) -> DomainResult<()> {
        let local = is_local_alias(&expected.name);
        let mut providers = tx
            .list(
                KIND_MODEL_PROVIDER,
                ResourceFilter {
                    org_id: Some(&org.encode()),
                    name: (!local).then_some(expected.name.as_str()),
                    ..Default::default()
                },
            )
            .await?;
        let row = if local {
            Self::registered_local_provider(&expected.name, providers)?
        } else {
            providers.pop()
        };
        let provider = row
            .map(|r| ModelProviderConfig::from_row(org, r))
            .transpose()?;
        expected.check(&self.provider_target(provider.as_ref())?)
    }

    /// Validate the same provider snapshot that will be used to connect. A
    /// catalog change after a successful resume preflight must not redirect
    /// the work, including a queued worker response or auxiliary model call.
    pub(super) fn check_selected_target(
        &self,
        expected: &FactoryProviderTarget,
        model: &SelectedModel,
    ) -> DomainResult<()> {
        expected.check(&self.provider_target(model.provider.as_ref())?)
    }

    pub(super) async fn named_provider(
        &self,
        org: PublicId,
        name: &str,
    ) -> DomainResult<Option<StoredResource>> {
        let store = &self.deps.resources;
        let org_id = org.encode();
        if !is_local_alias(name) {
            return store
                .find_by_name(KIND_MODEL_PROVIDER, Some(&org_id), None, name)
                .await;
        }
        // Both built-in spellings target the same default endpoint. Once
        // registered, use an exact catalog name only. A case variant or
        // another spelling must neither bypass a grant nor change endpoints.
        let providers = store
            .list(KIND_MODEL_PROVIDER, Some(&org_id), None, None, true)
            .await?;
        Self::registered_local_provider(name, providers)
    }

    fn registered_local_provider(
        name: &str,
        providers: Vec<StoredResource>,
    ) -> DomainResult<Option<StoredResource>> {
        let mut reserved = false;
        for row in providers {
            if row.deleted_at.is_none() && row.name.as_deref() == Some(name) {
                return Ok(Some(row));
            }
            if row.name.as_deref().is_some_and(is_local_alias) {
                reserved = true;
            }
        }
        if reserved {
            return Err(DomainError::not_found(
                "use the exact registered local model provider name",
            ));
        }
        Ok(None)
    }

    async fn provider_secret(&self, org_id: PublicId, id: PublicId) -> DomainResult<String> {
        let fields = self
            .secret_skill_memory
            .decrypt_org_credential(org_id, id)
            .await?;
        let raw = ["value", "api_key", "access_token", "token"]
            .into_iter()
            .find_map(|k| fields.get(k))
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                DomainError::validation("model provider credential has no usable value")
            })?;
        check_header_value(raw)?;
        Ok(raw.clone())
    }

    pub(crate) async fn provider_connection(
        &self,
        cfg: &ModelProviderConfig,
    ) -> DomainResult<ModelConnection> {
        cfg.validate(&self.deps.config.ssrf_policy)?;
        // Existing clients provision the row first and attach a secret later.
        // An incomplete configuration must never make an anonymous request.
        if cfg.auth_kind != "none" && cfg.credential_secret_id.is_none() {
            return Err(DomainError::validation(
                "authenticated providers require credential_secret_id",
            ));
        }
        let defaults = ProviderOptions::default();
        let options = &cfg.options;
        let mut transport = ModelTransport {
            request_timeout_ms: (options.request_timeout_ms != defaults.request_timeout_ms)
                .then_some(options.request_timeout_ms),
            idle_timeout_ms: (options.idle_timeout_ms != defaults.idle_timeout_ms)
                .then_some(options.idle_timeout_ms),
            fallback_auth_header_values: Vec::new(),
        };
        let mut headers: Vec<_> = options
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (name, secret_id) in &options.secret_headers {
            headers.push((
                name.clone(),
                self.provider_secret(cfg.org_id, *secret_id).await?,
            ));
        }
        let auth = if let (Some(key), Some(id)) = (cfg.header_name(), cfg.credential_secret_id) {
            let format = |raw: String| -> DomainResult<String> {
                let value = if cfg.auth_kind == "bearer_token"
                    && !raw
                        .get(..7)
                        .is_some_and(|p| p.eq_ignore_ascii_case("Bearer "))
                {
                    format!("Bearer {raw}")
                } else {
                    raw
                };
                check_header_value(&value)?;
                Ok(value)
            };
            let primary = format(self.provider_secret(cfg.org_id, id).await?)?;
            for fallback in &options.fallback_credential_secret_ids {
                transport
                    .fallback_auth_header_values
                    .push(format(self.provider_secret(cfg.org_id, *fallback).await?)?);
            }
            Some((key.to_owned(), primary))
        } else {
            None
        };
        Ok(ModelConnection {
            api_format: cfg.api_format,
            api_variant: cfg.api_variant,
            base_url: cfg.base_url.clone(),
            endpoint_path: options.endpoint_path.clone(),
            auth,
            headers,
            transport,
        })
    }

    fn local_connection(&self, provider: &str) -> DomainResult<ModelConnection> {
        if !is_local_alias(provider) {
            return Err(DomainError::not_found(format!(
                "model provider config '{provider}' not found"
            )));
        }
        Ok(ModelConnection {
            api_format: ModelApiFormat::OllamaNative,
            api_variant: ModelApiVariant::Default,
            base_url: self.deps.config.ollama_base_url.clone(),
            endpoint_path: None,
            auth: None,
            headers: Vec::new(),
            transport: ModelTransport::default(),
        })
    }

    pub(super) async fn selected_connection(
        &self,
        model: &SelectedModel,
        provider: &str,
    ) -> DomainResult<ModelConnection> {
        match &model.provider {
            Some(cfg) => self.provider_connection(cfg).await,
            None => self.local_connection(provider),
        }
    }

    /// Compatibility projection for callers displaying the primary endpoint.
    /// Dispatch and discovery use the complete connection, including timeouts.
    pub async fn resolve_model_endpoint(
        &self,
        org_id: PublicId,
        provider_config_name: &str,
    ) -> DomainResult<(
        ModelApiFormat,
        ModelApiVariant,
        String,
        Option<(String, String)>,
    )> {
        let conn = if let Some(row) = self.named_provider(org_id, provider_config_name).await? {
            self.provider_connection(&ModelProviderConfig::from_row(org_id, row)?)
                .await?
        } else {
            self.local_connection(provider_config_name)?
        };
        Ok((conn.api_format, conn.api_variant, conn.base_url, conn.auth))
    }
}
