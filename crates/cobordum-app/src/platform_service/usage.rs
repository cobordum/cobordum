//! Accounting and reporting read the same committed calls. Project visibility
//! is applied before aggregation, ranking, or selecting the time window.
mod series;
mod targets;

use super::{
    KIND_AGENT, KIND_AGENT_PROFILE, KIND_CONFIGURED_MODEL, KIND_MODEL_PROVIDER, KIND_PROJECT,
    PlatformService,
};
use crate::context::AppDeps;
use chrono::{DateTime, Utc};
use cobordum_domain::budget::Budget;
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext};
use cobordum_domain::swarm::collect_descendant_ids;
use cobordum_domain::usage::validate_window;
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort, StoredResource};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
pub use series::{GroupBy, Metric, SeriesOptions};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default, Clone)]
pub struct UsageFilter {
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub include_projects: Vec<PublicId>,
    pub exclude_projects: Vec<PublicId>,
    pub profiles: Vec<PublicId>,
    pub agent: Option<PublicId>,
    pub include_subagents: bool,
}

#[derive(Default, Debug, Clone, Copy, Serialize)]
struct Tokens {
    input_tokens_total: u64,
    uncached_input_tokens: u64,
    cache_read_input_tokens: u64,
    cache_write_input_tokens: u64,
    output_tokens_total: u64,
    reasoning_output_tokens: u64,
}

impl Tokens {
    fn from_record(data: &Value) -> Self {
        let read = data["cache_read_input_tokens"].as_u64().unwrap_or_default();
        let write = data["cache_write_input_tokens"]
            .as_u64()
            .unwrap_or_default();
        let uncached = data["uncached_input_tokens"].as_u64();
        let input = data["input_tokens_total"].as_u64().unwrap_or_else(|| {
            read.saturating_add(write)
                .saturating_add(uncached.unwrap_or_default())
        });
        let reasoning = data["reasoning_output_tokens"].as_u64().unwrap_or_default();
        Self {
            input_tokens_total: input,
            uncached_input_tokens: uncached
                .unwrap_or_else(|| input.saturating_sub(read).saturating_sub(write)),
            cache_read_input_tokens: read,
            cache_write_input_tokens: write,
            output_tokens_total: data["output_tokens_total"].as_u64().unwrap_or(reasoning),
            reasoning_output_tokens: reasoning,
        }
    }
    fn add(&mut self, delta: &Self) {
        self.input_tokens_total = self
            .input_tokens_total
            .saturating_add(delta.input_tokens_total);
        self.uncached_input_tokens = self
            .uncached_input_tokens
            .saturating_add(delta.uncached_input_tokens);
        self.cache_read_input_tokens = self
            .cache_read_input_tokens
            .saturating_add(delta.cache_read_input_tokens);
        self.cache_write_input_tokens = self
            .cache_write_input_tokens
            .saturating_add(delta.cache_write_input_tokens);
        self.output_tokens_total = self
            .output_tokens_total
            .saturating_add(delta.output_tokens_total);
        self.reasoning_output_tokens = self
            .reasoning_output_tokens
            .saturating_add(delta.reasoning_output_tokens);
    }
}

#[derive(Default, Serialize)]
struct Costs {
    provider_reported_usd: Decimal,
    model_calls_with_reported_cost: u64,
    effective_usd: Decimal,
    model_calls_with_effective_cost: u64,
}

#[derive(Default, Serialize)]
struct Totals {
    model_calls: u64,
    tokens: Tokens,
    cost: Costs,
}
impl Totals {
    fn add(&mut self, call: &Call) {
        self.tokens.add(&call.tokens);
        self.model_calls += 1;
        if let Some(price) = call.effective {
            self.cost.effective_usd = self.cost.effective_usd.saturating_add(price);
            self.cost.model_calls_with_effective_cost += 1;
        }
        if let Some(price) = call.reported {
            self.cost.provider_reported_usd = self.cost.provider_reported_usd.saturating_add(price);
            self.cost.model_calls_with_reported_cost += 1;
        }
    }
}

#[derive(Debug, Default, Clone, PartialOrd, Ord, PartialEq, Eq, Serialize)]
struct Model {
    model_provider_config_name: String,
    name: String,
    provider_model_slug: String,
    configured_model_id: Option<PublicId>,
    model_provider_config_id: Option<PublicId>,
}

#[derive(Debug)]
struct Call {
    started: DateTime<Utc>,
    project: PublicId,
    agent: PublicId,
    root: PublicId,
    profile: Option<PublicId>,
    model: Model,
    tokens: Tokens,
    effective: Option<Decimal>,
    reported: Option<Decimal>,
}

fn invalid() -> DomainError {
    DomainError::internal("inconsistent usage record")
}

fn optional_id(kind: IdKind, value: &Value) -> DomainResult<Option<PublicId>> {
    if value.is_null() {
        return Ok(None);
    }
    PublicId::parse(kind, value.as_str().ok_or_else(invalid)?)
        .map(Some)
        .map_err(|_| invalid())
}

fn decimal(value: &Value) -> DomainResult<Option<Decimal>> {
    if value.is_null() {
        return Ok(None);
    }
    let usd =
        Decimal::from_str_exact(value.as_str().ok_or_else(invalid)?).map_err(|_| invalid())?;
    if usd < Decimal::ZERO {
        return Err(invalid());
    }
    Ok(Some(usd))
}

/// State of a usage record while its call is in progress. Its cost is an
/// estimate, so it takes part only in budget reservations.
pub(crate) const USAGE_RESERVED: &str = "reserved";

/// A process that dies cannot settle its reservation, so each one expires.
pub(crate) fn is_held(row: &StoredResource, now: DateTime<Utc>) -> bool {
    row.payload["reserved_until"]
        .as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .is_some_and(|until| until > now)
}

/// Without a window start (None, which sorts first) every call counts.
pub(crate) fn earliest_window<'a>(
    budgets: impl IntoIterator<Item = &'a Budget>,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    budgets
        .into_iter()
        .map(|b| b.interval.window_start_utc(now))
        .min()
        .flatten()
}

fn lacks_root(rows: &[StoredResource]) -> bool {
    rows.iter()
        .any(|r| r.payload.get("root_agent_id").is_none())
}

#[derive(Debug)]
pub(crate) struct Ledger {
    calls: Vec<Call>,
    /// Calls in progress at their highest possible cost.
    reserved: Vec<Call>,
}
impl Ledger {
    /// Reads calls that started at or after `since`, or all of them. Usage
    /// never expires, so pass a bound whenever the result has one.
    pub(crate) async fn load(
        deps: &AppDeps,
        org: PublicId,
        projects: Option<&BTreeMap<PublicId, String>>,
        since: Option<DateTime<Utc>>,
    ) -> DomainResult<Self> {
        let org_id = org.encode();
        let rows = deps.resources.usage_since(org, since).await?;
        // Legacy records contain only the immediate agent. Load the historical
        // tree once, and only if a relevant row predates root attribution.
        let agents = if lacks_root(&rows) {
            deps.resources
                .list(KIND_AGENT, Some(&org_id), None, None, true)
                .await?
        } else {
            Vec::new()
        };
        Self::from_rows(rows, agents, projects, deps.clock.now())
    }

    /// Read committed and reserved spend after the locks held by `tx`. An
    /// old record of a deleted child counts for that child alone.
    pub(crate) async fn load_locked(
        tx: &mut dyn ResourceWritePort,
        org: PublicId,
        since: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> DomainResult<Self> {
        let org_id = org.encode();
        let rows = tx.usage_since(org, since).await?;
        let agents = if lacks_root(&rows) {
            let filter = ResourceFilter {
                org_id: Some(&org_id),
                ..Default::default()
            };
            tx.list(KIND_AGENT, filter).await?
        } else {
            Vec::new()
        };
        Self::from_rows(rows, agents, None, now)
    }

    fn from_rows(
        rows: Vec<StoredResource>,
        agents: Vec<StoredResource>,
        projects: Option<&BTreeMap<PublicId, String>>,
        now: DateTime<Utc>,
    ) -> DomainResult<Self> {
        let legacy: BTreeMap<_, _> = agents.into_iter().map(|r| (r.id, r.payload)).collect();
        let mut calls = Vec::new();
        let mut reserved = Vec::new();
        for row in rows {
            let calls = match row.state.as_deref() {
                Some("committed") => &mut calls,
                Some(USAGE_RESERVED) if is_held(&row, now) => &mut reserved,
                _ => continue,
            };
            let project = PublicId::parse(
                IdKind::Project,
                row.project_id.as_deref().ok_or_else(invalid)?,
            )
            .map_err(|_| invalid())?;
            if projects.is_some_and(|p| !p.contains_key(&project)) {
                continue;
            }
            let data = &row.payload;
            let agent_id = row.parent_id.as_deref().ok_or_else(invalid)?;
            let agent = PublicId::parse(IdKind::Agent, agent_id).map_err(|_| invalid())?;
            let mut root = optional_id(IdKind::Agent, &data["root_agent_id"])?;
            if root.is_none()
                && let Some(parent) = legacy.get(agent_id)
            {
                root = optional_id(IdKind::Agent, &parent["root_agent_id"])?;
            }
            let root = root.unwrap_or(agent);
            let mut profile = optional_id(IdKind::AgentProfile, &data["root_agent_profile_id"])?;
            if !data
                .as_object()
                .is_some_and(|map| map.contains_key("root_agent_profile_id"))
            {
                if root == agent {
                    profile = optional_id(IdKind::AgentProfile, &data["agent_profile_id"])?;
                }
                if profile.is_none()
                    && let Some(top) = legacy.get(&root.encode())
                {
                    profile = optional_id(IdKind::AgentProfile, &top["agent_profile_id"])?;
                }
            }
            let name = data["model_name"]
                .as_str()
                .or(row.name.as_deref())
                .unwrap_or("unknown");
            let model = Model {
                model_provider_config_name: data["provider_config"]
                    .as_str()
                    .unwrap_or("unknown")
                    .to_owned(),
                name: name.to_owned(),
                provider_model_slug: data["provider_model_slug"]
                    .as_str()
                    .unwrap_or(name)
                    .to_owned(),
                configured_model_id: optional_id(
                    IdKind::ConfiguredModel,
                    &data["configured_model_id"],
                )?,
                model_provider_config_id: optional_id(
                    IdKind::ModelProviderConfig,
                    &data["model_provider_config_id"],
                )?,
            };
            let reported = decimal(&data["provider_reported_usd"])?;
            calls.push(Call {
                started: row.created_at,
                project,
                agent,
                root,
                profile,
                model,
                tokens: Tokens::from_record(data),
                effective: decimal(&data["effective_usd"])?.or(reported),
                reported,
            });
        }
        Ok(Self { calls, reserved })
    }

    /// Load what `spend` needs for these budgets at this same `now`. A lifetime
    /// budget has no window start (None, which sorts first) and requires the
    /// organization's entire history.
    pub(crate) async fn for_budgets(
        deps: &AppDeps,
        org: PublicId,
        budgets: impl IntoIterator<Item = &Budget>,
        now: DateTime<Utc>,
    ) -> DomainResult<Self> {
        Self::load(deps, org, None, earliest_window(budgets, now)).await
    }

    /// What is spent or may still be spent. Another replica's clock can be
    /// ahead, so a call that seems to start later counts as well.
    pub(crate) fn held(&self, budget: &Budget, now: DateTime<Utc>) -> Decimal {
        let start = budget.interval.window_start_utc(now);
        self.calls
            .iter()
            .chain(&self.reserved)
            .filter(|c| {
                start.is_none_or(|s| c.started >= s)
                    && budget.covers_turn(c.project, c.root, c.profile, c.agent)
            })
            .filter_map(|c| c.effective)
            .fold(Decimal::ZERO, |total, price| total.saturating_add(price))
    }

    pub(crate) fn spend(&self, budget: &Budget, now: DateTime<Utc>) -> Decimal {
        let start = budget.interval.window_start_utc(now);
        self.calls
            .iter()
            .filter(|c| {
                start.is_none_or(|s| c.started >= s)
                    && c.started <= now
                    && budget.covers_turn(c.project, c.root, c.profile, c.agent)
            })
            .filter_map(|c| c.effective)
            .fold(Decimal::ZERO, |total, price| total.saturating_add(price))
    }
}

struct Report {
    ledger: Ledger,
    profiles: BTreeMap<PublicId, (String, String)>,
}

impl PlatformService {
    async fn usage_rows(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        filter: &UsageFilter,
    ) -> DomainResult<Report> {
        ctx.require_org(org, Action::OrgRead)?;
        validate_window(filter.since, filter.until)?;
        if !filter.include_projects.is_empty() && !filter.exclude_projects.is_empty() {
            return Err(DomainError::validation(
                "project inclusion and exclusion cannot be combined",
            ));
        }
        let oid = org.encode();
        let mut projects = BTreeMap::new();
        for row in self
            .deps
            .resources
            .list(KIND_PROJECT, Some(&oid), None, None, false)
            .await?
        {
            let id = PublicId::parse(IdKind::Project, &row.id)?;
            if ctx.can_project(org, id, Action::ProjectRead)
                && (filter.include_projects.is_empty() || filter.include_projects.contains(&id))
                && !filter.exclude_projects.contains(&id)
            {
                projects.insert(id, row.name.unwrap_or(row.id));
            }
        }
        if filter
            .include_projects
            .iter()
            .any(|id| !projects.contains_key(id))
        {
            return Err(DomainError::not_found("usage project not found"));
        }
        let mut profiles = BTreeMap::new();
        for row in self
            .deps
            .resources
            .list(KIND_AGENT_PROFILE, Some(&oid), None, None, true)
            .await?
        {
            let Some(pid) = row.project_id else { continue };
            let pid = PublicId::parse(IdKind::Project, &pid)?;
            if let Some(project) = projects.get(&pid) {
                profiles.insert(
                    PublicId::parse(IdKind::AgentProfile, &row.id)?,
                    (row.name.unwrap_or(row.id), project.clone()),
                );
            }
        }
        if filter.profiles.iter().any(|id| !profiles.contains_key(id)) {
            return Err(DomainError::not_found("usage profile not found"));
        }
        let mut agents = BTreeSet::new();
        if let Some(agent) = filter.agent {
            let target = self
                .deps
                .resources
                .get(KIND_AGENT, &agent.encode())
                .await?
                .filter(|r| r.org_id.as_ref() == Some(&oid))
                .ok_or_else(|| DomainError::not_found("usage agent not found"))?;
            let project = target.project_id.as_deref().ok_or_else(invalid)?;
            if !projects.contains_key(&PublicId::parse(IdKind::Project, project)?) {
                return Err(DomainError::not_found("usage agent not found"));
            }
            agents.insert(agent);
            if filter.include_subagents {
                let mut tree = Vec::new();
                for row in self
                    .deps
                    .resources
                    .list(KIND_AGENT, Some(&oid), Some(project), None, true)
                    .await?
                {
                    let id = PublicId::parse(IdKind::Agent, &row.id)?;
                    let parent = row
                        .parent_id
                        .as_deref()
                        .map(|s| PublicId::parse(IdKind::Agent, s))
                        .transpose()?;
                    tree.push((id, parent));
                }
                agents.extend(collect_descendant_ids(agent, &tree));
            }
        }
        let mut ledger = Ledger::load(&self.deps, org, Some(&projects), filter.since).await?;
        let until = filter.until.unwrap_or_else(|| self.deps.clock.now());
        ledger.calls.retain(|call| {
            filter.since.is_none_or(|s| call.started >= s)
                && if filter.until.is_some() {
                    call.started < until
                } else {
                    call.started <= until
                }
                && (agents.is_empty() || agents.contains(&call.agent))
                && (filter.profiles.is_empty()
                    || ((filter.include_subagents || call.agent == call.root)
                        && call.profile.is_some_and(|p| filter.profiles.contains(&p))))
        });
        if ledger
            .calls
            .iter()
            .any(|c| c.model.configured_model_id.is_some())
        {
            let models: BTreeMap<_, _> = self
                .deps
                .resources
                .list(KIND_CONFIGURED_MODEL, Some(&oid), None, None, true)
                .await?
                .into_iter()
                .map(|r| (r.id, (r.name, r.parent_id)))
                .collect();
            let providers: BTreeMap<_, _> = self
                .deps
                .resources
                .list(KIND_MODEL_PROVIDER, Some(&oid), None, None, true)
                .await?
                .into_iter()
                .filter_map(|r| Some((r.id, r.name?)))
                .collect();
            for c in &mut ledger.calls {
                if let Some(id) = c.model.configured_model_id
                    && let Some((name, provider)) = models.get(&id.encode())
                {
                    if let Some(name) = name {
                        c.model.name.clone_from(name);
                    }
                    if let Some(provider) = provider {
                        c.model.model_provider_config_id =
                            Some(PublicId::parse(IdKind::ModelProviderConfig, provider)?);
                        if let Some(name) = providers.get(provider) {
                            c.model.model_provider_config_name.clone_from(name);
                        }
                    }
                }
            }
        }
        Ok(Report { ledger, profiles })
    }

    pub async fn usage_summary(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: Option<PublicId>,
        agent: Option<PublicId>,
    ) -> DomainResult<Value> {
        self.usage_summary_filtered(ctx, org, project, None, agent)
            .await
    }

    pub async fn usage_summary_filtered(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: Option<PublicId>,
        profile: Option<PublicId>,
        agent: Option<PublicId>,
    ) -> DomainResult<Value> {
        self.usage_report(
            ctx,
            org,
            &UsageFilter {
                include_projects: project.into_iter().collect(),
                profiles: profile.into_iter().collect(),
                agent,
                ..Default::default()
            },
        )
        .await
    }

    pub async fn usage_report(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        filter: &UsageFilter,
    ) -> DomainResult<Value> {
        let report = self.usage_rows(ctx, org, filter).await?;
        let mut totals = Totals::default();
        let mut models: BTreeMap<&Model, Totals> = BTreeMap::new();
        for call in &report.ledger.calls {
            totals.add(call);
            models.entry(&call.model).or_default().add(call);
        }
        let rows:Vec<_>=models.into_iter().map(|(model,t)|json!({
            "model":model,"model_calls":t.model_calls,"cost":t.cost,"tokens":t.tokens,
            "model_name":model.name,"input_tokens_total":t.tokens.input_tokens_total,
            "output_tokens_total":t.tokens.output_tokens_total,"effective_usd":t.cost.effective_usd
        })).collect();
        Ok(json!({"totals":totals,"by_model":rows}))
    }
}
