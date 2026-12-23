//! Model selection and spend admission for normal turns, evaluation and factories.
use super::{
    AgentRecord, AgentRuntimeService, KIND_CONFIGURED_MODEL, KIND_MODEL_PROVIDER, KIND_USAGE_RECORD,
};
use crate::platform_service::usage::{Ledger, USAGE_RESERVED, earliest_window};
use crate::platform_service::{
    ConfiguredModel, KIND_BUDGET, KIND_MODEL_GRANT, ModelProviderConfig, validate_model_grant,
};
use chrono::{DateTime, Utc};
use cobordum_domain::agent_config::{CacheRetention, CompiledAgentConfig};
use cobordum_domain::budget::{
    Budget, ModelPricing, check_budget_enforcement, check_budget_reservation,
};
use cobordum_domain::compaction::estimate_text_tokens;
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::events::ModelUsage;
use cobordum_domain::model_limits::{ModelLimits, RequestBudget};
use cobordum_domain::public_id::PublicId;
use cobordum_ports::model_provider::{
    DEFAULT_REQUEST_TIMEOUT_MS, ModelApiFormat, ModelChatMessage, ModelInvokeRequest,
    ModelInvokeResponse,
};
use cobordum_ports::storage::StoredResource;
use rust_decimal::Decimal;

/// Policy and price are snapshotted together before dispatch. A concurrent
/// change applies to the next dispatch and cannot reprice a completed call.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct SelectedModel {
    pub(super) provider: Option<ModelProviderConfig>,
    pub(super) configured_model_id: Option<PublicId>,
    revision_id: Option<PublicId>,
    pub(super) provider_slug: String,
    pub(super) limits: ModelLimits,
    max_tokens_per_turn: Option<u32>,
    pricing: Option<ModelPricing>,
}

/// One admitted attempt. Its usage belongs to the budget windows in which it
/// started, and settling it replaces what it reserved.
#[derive(Debug)]
pub(super) struct Dispatch {
    root_profile: Option<PublicId>,
    started_at: DateTime<Utc>,
    reservation: Option<String>,
}

pub(super) fn check_config_limits(
    limits: &ModelLimits,
    compiled: &CompiledAgentConfig,
) -> DomainResult<()> {
    let has_tools = compiled
        .effective_tools
        .values()
        .any(|t| t.enabled != Some(false))
        || compiled
            .definition
            .mcp
            .iter()
            .flat_map(|m| m.values())
            .any(|s| s.has_enabled_tools(false) || s.has_enabled_tools(true));
    let model = &compiled.definition.model;
    for (requested, allowed, field) in [
        (
            model.context_window_tokens,
            limits.context_window_tokens,
            "context_window_tokens",
        ),
        (
            model.default_max_output_tokens,
            limits.options.max_output_tokens,
            "default_max_output_tokens",
        ),
    ] {
        if let (Some(requested), Some(allowed)) = (requested, allowed)
            && requested > allowed
        {
            return Err(DomainError::validation(format!(
                "{field} exceeds the current model grant"
            )));
        }
    }
    let reasoning = compiled
        .definition
        .model
        .reasoning
        .as_ref()
        .map(|r| r.effort.as_str());
    limits.check_capabilities(has_tools, reasoning)
}

impl SelectedModel {
    pub(super) fn apply_options(
        &self,
        req: &mut ModelInvokeRequest,
        agent_id: PublicId,
        cache: Option<CacheRetention>,
        context: Option<u32>,
    ) {
        req.options.context_window_tokens = context.or(self.limits.context_window_tokens);
        req.options.cache_retention = cache
            .or(self.limits.options.default_cache_retention)
            .unwrap_or_default();
        req.options.conversation_key = self
            .configured_model_id
            .filter(|_| req.options.cache_retention != CacheRetention::None)
            .map(|_| agent_id.encode());
        req.options.variant = self.limits.options.api_variant_options.clone();
    }

    pub(super) fn request_budget(
        &self,
        req: &ModelInvokeRequest,
        tokens_used: u64,
    ) -> DomainResult<RequestBudget> {
        self.limits
            .check_capabilities(!req.tools.is_empty(), req.reasoning_effort.as_deref())?;
        let preferred = self
            .limits
            .output_allowance(req.max_output_tokens)
            .or_else(|| (req.api_format == ModelApiFormat::AnthropicMessages).then_some(64_000));
        RequestBudget::new(
            req.options.context_window_tokens,
            self.max_tokens_per_turn,
            tokens_used,
            preferred,
        )
    }
}

pub(super) fn estimate_request_tokens(request: &ModelInvokeRequest) -> DomainResult<u64> {
    let payload = serde_json::to_string(&(&request.messages, &request.tools))
        .map_err(|e| DomainError::internal(e.to_string()))?;
    Ok(estimate_text_tokens(&request.system_instruction)
        .saturating_add(estimate_text_tokens(&payload)))
}

impl AgentRuntimeService {
    /// A provider without a configured catalog keeps the original raw-name
    /// workflow for local manifests. Once managed, a missing or deleted model
    /// never becomes an unmanaged fallback, including after the last deletion.
    pub(super) async fn select_model(
        &self,
        org: PublicId,
        project: PublicId,
        provider: &str,
        name: &str,
        binding: Option<PublicId>,
    ) -> DomainResult<SelectedModel> {
        let org_id = org.encode();
        let store = &self.deps.resources;
        let unavailable = || DomainError::forbidden("model is not available in this project");
        // Resolve existing configurations by immutable model and provider IDs.
        // A later rename or name reuse must not retarget a pinned agent.
        let (provider_row, models) = if let Some(model_id) = binding {
            let model = store
                .get(KIND_CONFIGURED_MODEL, &model_id.encode())
                .await?
                .filter(|m| m.org_id.as_deref() == Some(&org_id))
                .ok_or_else(unavailable)?;
            let provider_id = model.parent_id.as_deref().ok_or_else(unavailable)?;
            let row = store
                .get(KIND_MODEL_PROVIDER, provider_id)
                .await?
                .ok_or_else(unavailable)?;
            (Some(row), vec![model])
        } else if let Some(record) = self.named_provider(org, provider).await? {
            let models = store
                .list(
                    KIND_CONFIGURED_MODEL,
                    Some(&org_id),
                    None,
                    Some(&record.id),
                    true,
                )
                .await?;
            (Some(record), models)
        } else {
            (None, Vec::new())
        };
        let config = provider_row
            .map(|r| ModelProviderConfig::from_row(org, r))
            .transpose()?;
        if models.is_empty() {
            let local = super::model_connection::is_local_alias(provider)
                && config
                    .as_ref()
                    .is_none_or(|r| r.api_format == ModelApiFormat::OllamaNative);
            return Ok(SelectedModel {
                provider: config,
                configured_model_id: None,
                revision_id: None,
                provider_slug: name.to_owned(),
                limits: ModelLimits::default(),
                max_tokens_per_turn: None,
                pricing: local.then_some(ModelPricing {
                    input_mtok: Decimal::ZERO,
                    output_mtok: Decimal::ZERO,
                    cache_read_mtok: None,
                    cache_write_mtok: None,
                }),
            });
        }
        let mut matches = models.into_iter().filter(|row| {
            row.deleted_at.is_none()
                && row.state.as_deref() == Some("active")
                && (binding.is_some()
                    || row.name.as_deref() == Some(name)
                    || row.payload["provider_model_slug"] == name)
        });
        let row = matches.next().ok_or_else(unavailable)?;
        if matches.next().is_some() {
            return Err(DomainError::conflict(
                "ambiguous model name or provider slug",
            ));
        }
        let model: ConfiguredModel = serde_json::from_value(row.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        model.validate()?;
        if model.org_id != org
            || model.id.encode() != row.id
            || config
                .as_ref()
                .is_none_or(|c| c.id != model.model_provider_config_id)
        {
            return Err(unavailable());
        }
        let grants = store
            .list(
                KIND_MODEL_GRANT,
                Some(&org_id),
                Some(&project.encode()),
                Some(&row.id),
                false,
            )
            .await?;
        let [grant] = grants.as_slice() else {
            return Err(unavailable());
        };
        let settings = validate_model_grant(&model, &grant.payload)?;
        if !settings.enabled || grant.state.as_deref() != Some("active") {
            return Err(unavailable());
        }
        Ok(SelectedModel {
            provider: config,
            configured_model_id: Some(model.id),
            revision_id: model.current_revision_id,
            provider_slug: model.provider_model_slug,
            limits: settings.limits,
            max_tokens_per_turn: settings.max_tokens_per_turn,
            pricing: model.pricing,
        })
    }

    pub(super) async fn select_for_agent(
        &self,
        org: PublicId,
        project: PublicId,
        compiled: &CompiledAgentConfig,
        binding: Option<PublicId>,
    ) -> DomainResult<SelectedModel> {
        let model = &compiled.definition.model;
        let selection = self
            .select_model(org, project, &model.provider_config, &model.name, binding)
            .await?;
        check_config_limits(&selection.limits, compiled)?;
        Ok(selection)
    }

    pub(crate) async fn resolve_agent_model_binding(
        &self,
        org: PublicId,
        project: PublicId,
        compiled: &CompiledAgentConfig,
    ) -> DomainResult<Option<PublicId>> {
        self.select_for_agent(org, project, compiled, None)
            .await
            .map(|model| model.configured_model_id)
    }

    pub(crate) async fn invoke_metered(
        &self,
        agent_id: PublicId,
        provider_config: &str,
        name: &str,
        instruction: String,
        content: String,
        limit: u32,
    ) -> DomainResult<ModelInvokeResponse> {
        let agent = self.get_agent_internal(agent_id).await?;
        let cfg = self.get_agent_config(agent.current_config_id).await?;
        let configured = &cfg.compiled.definition.model;
        let same = configured.provider_config == provider_config && configured.name == name;
        let binding = cfg.configured_model_id.filter(|_| same);
        let context = configured.context_window_tokens.filter(|_| same);
        let selected = self
            .select_model(
                agent.org_id,
                agent.project_id,
                provider_config,
                name,
                binding,
            )
            .await?;
        if let Some(target) = &agent.factory_provider_target {
            self.check_selected_target(target, &selected)?;
        }
        let connection = self.selected_connection(&selected, provider_config).await?;
        let mut req = connection.request(selected.provider_slug.clone(), instruction);
        req.messages = vec![ModelChatMessage::User { content }];
        req.max_output_tokens = Some(limit);
        let granted = selected.limits.context_window_tokens;
        selected.apply_options(&mut req, agent_id, None, granted.or(context));
        req.reasoning_effort
            .clone_from(&selected.limits.options.default_reasoning_effort);
        let input = estimate_request_tokens(&req)?;
        let output = selected.request_budget(&req, 0)?.fit(input)?;
        // Ollama reloads a model whose window changes. Keep the agent's own
        // unless this request needs more of what was granted.
        if let (Some(own), Some(most)) = (context, granted)
            && own < most
        {
            req.options.context_window_tokens = Some(own);
            if selected.request_budget(&req, 0)?.fit(input).ok() != Some(output) {
                req.options.context_window_tokens = granted;
            }
        }
        req.max_output_tokens = output;
        let scope = self
            .authorize_model_dispatch(&agent, &selected, provider_config, name, binding, &mut req)
            .await?;
        let dispatch = self.begin_dispatch(&agent, &selected, scope, &req).await?;
        let start = std::time::Instant::now();
        let result = self.deps.model_provider.invoke(req).await;
        // A completed call is charged even if its answer is invalid.
        let billed = match &result {
            Ok(response) => Some(&response.usage),
            Err(error) => error.billed_usage.as_deref(),
        };
        let (input, output) =
            billed.map_or((0, 0), |u| (u.input_tokens_total, u.output_tokens_total));
        self.deps.metrics.record_model_call(
            provider_config,
            name,
            input,
            output,
            start.elapsed().as_secs_f64(),
            result.is_ok(),
        );
        if let Some(usage) = billed {
            self.record_usage(&agent, provider_config, name, usage, &selected, dispatch)
                .await?;
        } else {
            self.release_dispatch(dispatch).await;
        }
        result
    }

    /// Preparing history, discovering tools and waiting to retry may take
    /// time. A call still being prepared has not yet been admitted. Recheck
    /// policy before every attempt and use the latest committed spend.
    pub(super) async fn authorize_model_dispatch(
        &self,
        agent: &AgentRecord,
        selected: &SelectedModel,
        provider: &str,
        name: &str,
        binding: Option<PublicId>,
        req: &mut ModelInvokeRequest,
    ) -> DomainResult<Option<PublicId>> {
        let live = self
            .select_model(agent.org_id, agent.project_id, provider, name, binding)
            .await?;
        if &live != selected {
            return Err(DomainError::conflict(
                "model policy changed before dispatch",
            ));
        }
        // Secret rotation can change credentials without a provider
        // revision. Never replay resolved old values.
        let connection = self.selected_connection(&live, provider).await?;
        (req.auth_header_name, req.auth_header_value) = connection.auth.unzip();
        req.extra_headers = connection.headers;
        req.options.transport = connection.transport;
        self.admit_model(agent, &live).await
    }

    /// The last step before the provider call. If a budget asks for it, hold
    /// the highest cost of the call. The decision and the reservation share a
    /// transaction that locks those budgets, so overlapping calls cannot
    /// spend the same remainder.
    pub(super) async fn begin_dispatch(
        &self,
        agent: &AgentRecord,
        selected: &SelectedModel,
        root_profile: Option<PublicId>,
        req: &ModelInvokeRequest,
    ) -> DomainResult<Dispatch> {
        let mut dispatch = Dispatch {
            root_profile,
            started_at: self.deps.clock.now(),
            reservation: None,
        };
        let Some(pricing) = selected.pricing.as_ref().filter(|p| !p.is_zero()) else {
            return Ok(dispatch);
        };
        let mut ids: Vec<_> = self
            .applicable_budgets(agent, root_profile)
            .await?
            .into_iter()
            .filter(|b| b.reserve_estimated_cost)
            .map(|b| b.id.encode())
            .collect();
        if ids.is_empty() {
            return Ok(dispatch);
        }
        let output = req.max_output_tokens.ok_or_else(|| {
            DomainError::validation(
                "a budget with reserve_estimated_cost needs an output limit; set max_output_tokens on the model or default_max_output_tokens on the agent",
            )
        })?;
        let estimate = pricing.highest_usd(estimate_request_tokens(req)?, u64::from(output));
        // Every call locks in the same order.
        ids.sort();
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let mut budgets = Vec::new();
        for id in ids {
            if let Some(row) = tx.lock(KIND_BUDGET, &id).await? {
                let budget = crate::platform_service::decode_budget(&row)?;
                if budget.reserve_estimated_cost {
                    budgets.push(budget);
                }
            }
        }
        if budgets.is_empty() {
            return Ok(dispatch);
        }
        // Waiting for the locks can cross into another budget window.
        let now = self.deps.clock.now();
        dispatch.started_at = now;
        let since = earliest_window(&budgets, now);
        let ledger = Ledger::load_locked(&mut *tx, agent.org_id, since, now).await?;
        let held: Vec<_> = budgets
            .into_iter()
            .map(|b| {
                let held = ledger.held(&b, now);
                (b, held)
            })
            .collect();
        check_budget_reservation(&held, estimate)?;
        let timeout = req
            .options
            .transport
            .request_timeout_ms
            .unwrap_or(DEFAULT_REQUEST_TIMEOUT_MS);
        // Each fallback credential can start another request.
        let attempts = 1 + req.options.transport.fallback_auth_header_values.len() as i64;
        let until = now
            + chrono::Duration::milliseconds(i64::from(timeout) * attempts)
            + chrono::Duration::minutes(1);
        let id = self.deps.ids.next_uuid().to_string();
        tx.insert(&StoredResource {
            id: id.clone(),
            org_id: Some(agent.org_id.encode()),
            project_id: Some(agent.project_id.encode()),
            parent_id: Some(agent.id.encode()),
            kind: KIND_USAGE_RECORD.to_owned(),
            name: None,
            state: Some(USAGE_RESERVED.to_owned()),
            payload: serde_json::json!({
                "agent_id": agent.id,
                "root_agent_id": agent.root_agent_id,
                "root_agent_profile_id": root_profile,
                "effective_usd": estimate.to_string(),
                "reserved_until": until.to_rfc3339(),
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
        tx.commit().await?;
        dispatch.reservation = Some(id);
        Ok(dispatch)
    }

    /// The call reported no usage. A reservation that cannot be deleted now
    /// expires on its own, so never replace the outcome of the call.
    pub(super) async fn release_dispatch(&self, dispatch: Dispatch) {
        if let Some(id) = dispatch.reservation
            && let Err(error) = self
                .deps
                .resources
                .hard_delete(KIND_USAGE_RECORD, &id)
                .await
        {
            tracing::warn!(%error, "could not release a budget reservation");
        }
    }

    pub(super) async fn record_usage(
        &self,
        agent: &AgentRecord,
        provider_config_name: &str,
        model_name: &str,
        usage: &ModelUsage,
        selected: &SelectedModel,
        dispatch: Dispatch,
    ) -> DomainResult<()> {
        let Dispatch {
            root_profile,
            started_at,
            reservation,
        } = dispatch;
        let now = self.deps.clock.now();
        let norm = usage.clone().normalize();
        let effective_usd = selected.pricing.as_ref().map(|p| p.calculate_usd(&norm));
        self.deps
            .resources
            .upsert(StoredResource {
                id: reservation.unwrap_or_else(|| self.deps.ids.next_uuid().to_string()),
                org_id: Some(agent.org_id.encode()),
                project_id: Some(agent.project_id.encode()),
                parent_id: Some(agent.id.encode()),
                kind: KIND_USAGE_RECORD.to_owned(),
                name: Some(model_name.to_owned()),
                state: Some("committed".to_owned()),
                payload: serde_json::json!({
                    "agent_id": agent.id,
                    "agent_profile_id": agent.agent_profile_id,
                    "root_agent_id": agent.root_agent_id,
                    "root_agent_profile_id": root_profile,
                    "provider_config": selected.provider.as_ref().map(|p|p.name.as_str()).unwrap_or(provider_config_name),
                    "model_provider_config_id":selected.provider.as_ref().map(|p|p.id),
                    "reasoning_output_tokens":norm.reasoning_output_tokens,
                    "model_name": model_name,
                    "configured_model_id": selected.configured_model_id,
                    "configured_model_revision_id": selected.revision_id,
                    "provider_model_slug": selected.provider_slug,
                    "input_tokens_total": norm.input_tokens_total,
                    "uncached_input_tokens": norm.uncached_input_tokens,
                    "output_tokens_total": norm.output_tokens_total,
                    "cache_read_input_tokens": norm.cache_read_input_tokens,
                    "cache_write_input_tokens": norm.cache_write_input_tokens,
                    "effective_usd": effective_usd.map(|d| d.to_string()),
                    "provider_reported_usd": norm.reported_usd.map(|d| d.to_string()),
                    "timestamp": started_at.to_rfc3339(),
                }),
                created_at: started_at,
                updated_at: now,
                deleted_at: None,
            })
            .await
    }

    /// Check existing spend, including descendants. Calls already in flight
    /// are permitted to finish under the public API budget contract. Budgets
    /// that reserve estimated costs also count them, in `begin_dispatch`.
    pub(super) async fn admit_model(
        &self,
        agent: &AgentRecord,
        selected: &SelectedModel,
    ) -> DomainResult<Option<PublicId>> {
        if let Some(target) = &agent.factory_provider_target {
            self.check_selected_target(target, selected)?;
        }
        let root_profile = if agent.root_agent_id == agent.id {
            agent.agent_profile_id
        } else {
            let root = self.get_agent_internal(agent.root_agent_id).await?;
            if root.project_id != agent.project_id || root.org_id != agent.org_id {
                return Err(DomainError::internal("agent tree is inconsistent"));
            }
            root.agent_profile_id
        };
        // An edit can commit while the ledger is loading. Reject only if the
        // same limits were still in force afterwards. An admission needs no
        // second look: recorded spend only grows, so it was also within the
        // limits when they were read. Every retry checks the newer limits and
        // the last one ends in its rejection, so edits cannot bypass them.
        const MAX_RETRIES: usize = 2;
        let mut budgets = self.applicable_budgets(agent, root_profile).await?;
        let mut retries = 0;
        loop {
            if budgets.is_empty() || selected.pricing.as_ref().is_some_and(ModelPricing::is_zero) {
                return Ok(root_profile);
            }
            let now = self.deps.clock.now();
            let ledger = Ledger::for_budgets(&self.deps, agent.org_id, &budgets, now).await?;
            let applicable: Vec<_> = budgets
                .iter()
                .map(|b| (b.clone(), ledger.spend(b, now)))
                .collect();
            let Err(rejection) =
                check_budget_enforcement(&applicable, false, selected.pricing.is_some())
            else {
                return Ok(root_profile);
            };
            let current = self.applicable_budgets(agent, root_profile).await?;
            if current == budgets || retries == MAX_RETRIES {
                return Err(rejection);
            }
            budgets = current;
            retries += 1;
        }
    }

    async fn applicable_budgets(
        &self,
        agent: &AgentRecord,
        root_profile: Option<PublicId>,
    ) -> DomainResult<Vec<Budget>> {
        let org = agent.org_id.encode();
        let store = &self.deps.resources;
        let budget_rows = store
            .list(KIND_BUDGET, Some(&org), None, None, false)
            .await?;
        let mut budgets = Vec::new();
        for row in budget_rows {
            let b = crate::platform_service::decode_budget(&row)?;
            if b.org_id != agent.org_id {
                return Err(DomainError::internal("inconsistent budget scope"));
            }
            if b.covers_turn(
                agent.project_id,
                agent.root_agent_id,
                root_profile,
                agent.id,
            ) {
                budgets.push(b);
            }
        }
        Ok(budgets)
    }
}
