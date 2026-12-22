//! Serialize budget creation and amount changes on the organization. An
//! empty result from a duplicate check is only useful while that lock is held.
use super::{
    KIND_AGENT, KIND_AGENT_PROFILE, KIND_BUDGET, KIND_PROJECT, PlatformService, usage::Ledger,
};
use chrono::{DateTime, Utc};
use cobordum_domain::budget::{Budget, BudgetInterval, BudgetScope, parse_positive_usd};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext};
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort, StoredResource};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetAttachment {
    pub interval: BudgetInterval,
    pub amount_usd: String,
    #[serde(default)]
    pub reserve_estimated_cost: bool,
}

/// Attach to a new agent or profile. The caller locks the organization
/// and project before inserting the target, and commits only after this
/// function returns successfully. Replays bypass attachment entirely.
pub(crate) async fn stage_budgets(
    tx: &mut dyn ResourceWritePort,
    ctx: &AuthContext,
    org: PublicId,
    project: PublicId,
    target: PublicId,
    budgets: &[BudgetAttachment],
    now: DateTime<Utc>,
) -> DomainResult<()> {
    if budgets.is_empty() {
        return Ok(());
    }
    ctx.require_org(org, Action::OrgManage)?;
    let scope = match target.kind() {
        IdKind::Agent => BudgetScope::Agent,
        IdKind::AgentProfile => BudgetScope::Profile,
        _ => return Err(DomainError::validation("invalid agent budget target")),
    };
    attach(tx, org, Some(project), (scope, Some(target)), budgets, now).await
}

/// Creating an organization also creates its owner. The new role cannot
/// be present in the caller's pre-creation authentication context.
pub(crate) async fn stage_creation_budgets(
    tx: &mut dyn ResourceWritePort,
    org: PublicId,
    project: Option<PublicId>,
    budgets: &[BudgetAttachment],
    now: DateTime<Utc>,
) -> DomainResult<()> {
    let scope = if project.is_some() {
        BudgetScope::Project
    } else {
        BudgetScope::Org
    };
    attach(tx, org, project, (scope, None), budgets, now).await
}

async fn attach(
    tx: &mut dyn ResourceWritePort,
    org_id: PublicId,
    project_id: Option<PublicId>,
    (scope, target): (BudgetScope, Option<PublicId>),
    budgets: &[BudgetAttachment],
    now: DateTime<Utc>,
) -> DomainResult<()> {
    if budgets.len() > 4 {
        return Err(DomainError::validation(
            "at most four budgets can be attached",
        ));
    }
    for spec in budgets {
        let budget = Budget {
            id: PublicId::new(IdKind::Budget),
            org_id,
            project_id,
            scope,
            agent_id: target.filter(|id| id.kind() == IdKind::Agent),
            agent_profile_id: target.filter(|id| id.kind() == IdKind::AgentProfile),
            interval: spec.interval,
            amount_usd: parse_positive_usd(&spec.amount_usd)?,
            reserve_estimated_cost: spec.reserve_estimated_cost,
            created_at: now,
            updated_at: now,
        };
        save(tx, None, &budget).await?;
    }
    Ok(())
}

fn missing() -> DomainError {
    DomainError::not_found("budget not found in organization")
}

pub(crate) fn decode_budget(row: &StoredResource) -> DomainResult<Budget> {
    let budget: Budget = serde_json::from_value(row.payload.clone())
        .map_err(|e| DomainError::internal(e.to_string()))?;
    if row.kind != KIND_BUDGET
        || row.id != budget.id.encode()
        || budget.id.kind() != IdKind::Budget
        || budget.org_id.kind() != IdKind::Organization
        || row.org_id.as_deref() != Some(&budget.org_id.encode())
        || row.project_id != budget.project_id.map(PublicId::encode)
        || budget.validate_scope().is_err()
        || budget.amount_usd <= Decimal::ZERO
    {
        return Err(DomainError::internal("inconsistent stored budget"));
    }
    Ok(budget)
}

async fn validate_target(
    tx: &mut dyn ResourceWritePort,
    budget: &Budget,
    creating: bool,
) -> DomainResult<()> {
    budget.validate_scope()?;
    let Some(project) = budget.project_id else {
        return Ok(());
    };
    let org = budget.org_id.encode();
    let pid = project.encode();
    tx.lock(KIND_PROJECT, &pid)
        .await?
        .filter(|r| r.org_id.as_ref() == Some(&org))
        .ok_or_else(|| DomainError::not_found("budget project not found"))?;
    let target = budget
        .agent_id
        .map(|id| (KIND_AGENT, id))
        .or_else(|| budget.agent_profile_id.map(|id| (KIND_AGENT_PROFILE, id)));
    if let Some((kind, id)) = target {
        let record = tx
            .lock(kind, &id.encode())
            .await?
            .filter(|r| r.project_id.as_ref() == Some(&pid) && r.org_id.as_ref() == Some(&org))
            .ok_or_else(|| DomainError::not_found("budget target not found in project"))?;
        if creating
            && kind == KIND_AGENT
            && (record.parent_id.is_some() || record.payload["root_agent_id"] != record.id)
        {
            return Err(DomainError::validation(
                "an agent budget must reference a top-level agent",
            ));
        }
    }
    Ok(())
}

async fn save(
    tx: &mut dyn ResourceWritePort,
    prior: Option<&StoredResource>,
    budget: &Budget,
) -> DomainResult<()> {
    let org = budget.org_id.encode();
    validate_target(tx, budget, prior.is_none()).await?;
    let siblings = tx
        .list(
            KIND_BUDGET,
            ResourceFilter {
                org_id: Some(&org),
                ..Default::default()
            },
        )
        .await?;
    for row in siblings {
        if row.id != budget.id.encode() && decode_budget(&row)?.same_window(budget) {
            return Err(DomainError::conflict(
                "budget already exists for that scope and interval",
            ));
        }
    }
    let record = StoredResource {
        id: budget.id.encode(),
        org_id: Some(org.clone()),
        project_id: budget.project_id.map(PublicId::encode),
        parent_id: Some(org),
        kind: KIND_BUDGET.to_owned(),
        name: None,
        state: Some("active".to_owned()),
        payload: serde_json::to_value(budget).map_err(|e| DomainError::internal(e.to_string()))?,
        created_at: budget.created_at,
        updated_at: budget.updated_at,
        deleted_at: None,
    };
    if let Some(prior) = prior {
        tx.replace(prior, &record).await
    } else {
        tx.insert(&record).await
    }
}

impl PlatformService {
    async fn budget_write(
        &self,
        ctx: &AuthContext,
        org: PublicId,
    ) -> DomainResult<Box<dyn ResourceWritePort>> {
        Ok(self
            .auth_org
            .org_write(ctx, org, Action::OrgManage)
            .await?
            .0)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_budget(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        scope: BudgetScope,
        project_id: Option<PublicId>,
        agent_profile_id: Option<PublicId>,
        agent_id: Option<PublicId>,
        interval: BudgetInterval,
        amount_usd_str: &str,
        reserve_estimated_cost: bool,
    ) -> DomainResult<Budget> {
        let amount_usd = parse_positive_usd(amount_usd_str)?;
        // Flat clients used to omit the project on individual targets. Use
        // this read only as a hint. save() locks and rechecks the full scope
        // in organization, project, target order before accepting the write.
        ctx.require_org(org_id, Action::OrgManage)?;
        let legacy_target = match (scope, project_id, agent_profile_id, agent_id) {
            (BudgetScope::Profile, None, Some(profile), None) => {
                Some((KIND_AGENT_PROFILE, profile))
            }
            (BudgetScope::Agent, None, None, Some(agent)) => Some((KIND_AGENT, agent)),
            _ => None,
        };
        let project_id = if let Some((kind, target)) = legacy_target {
            let project = self
                .deps
                .resources
                .get(kind, &target.encode())
                .await?
                .filter(|row| row.org_id.as_deref() == Some(&org_id.encode()))
                .and_then(|row| row.project_id)
                .ok_or_else(|| DomainError::not_found("budget target not found"))?;
            Some(PublicId::parse(IdKind::Project, &project)?)
        } else {
            project_id
        };
        let mut tx = self.budget_write(ctx, org_id).await?;
        let now = self.deps.clock.now();
        let budget = Budget {
            id: PublicId::new(IdKind::Budget),
            org_id,
            scope,
            project_id,
            agent_profile_id,
            agent_id,
            interval,
            amount_usd,
            reserve_estimated_cost,
            created_at: now,
            updated_at: now,
        };
        save(&mut *tx, None, &budget).await?;
        tx.commit().await?;
        Ok(budget)
    }

    pub async fn update_budget(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: PublicId,
        amount: Option<&str>,
        reserve_estimated_cost: Option<bool>,
    ) -> DomainResult<Budget> {
        if amount.is_none() && reserve_estimated_cost.is_none() {
            return Err(DomainError::validation(
                "set amount_usd or reserve_estimated_cost",
            ));
        }
        let amount = amount.map(parse_positive_usd).transpose()?;
        let mut tx = self.budget_write(ctx, org).await?;
        let current = tx
            .lock(KIND_BUDGET, &id.encode())
            .await?
            .filter(|r| r.org_id.as_deref() == Some(&org.encode()))
            .ok_or_else(missing)?;
        let mut budget = decode_budget(&current)?;
        budget.amount_usd = amount.unwrap_or(budget.amount_usd);
        budget.reserve_estimated_cost =
            reserve_estimated_cost.unwrap_or(budget.reserve_estimated_cost);
        budget.updated_at = self.deps.clock.now().max(budget.updated_at);
        save(&mut *tx, Some(&current), &budget).await?;
        tx.commit().await?;
        Ok(budget)
    }

    pub async fn delete_budget(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: PublicId,
    ) -> DomainResult<()> {
        let mut tx = self.budget_write(ctx, org).await?;
        let current = tx
            .lock(KIND_BUDGET, &id.encode())
            .await?
            .filter(|r| r.org_id.as_deref() == Some(&org.encode()))
            .ok_or_else(missing)?;
        tx.remove(&current, self.deps.clock.now()).await?;
        tx.commit().await
    }

    pub async fn budgets_with_usage(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: Option<PublicId>,
    ) -> DomainResult<Vec<(Budget, Decimal)>> {
        ctx.require_org(org, Action::OrgManage)?;
        let oid = org.encode();
        let rows = if let Some(id) = id {
            vec![
                self.deps
                    .resources
                    .get(KIND_BUDGET, &id.encode())
                    .await?
                    .filter(|r| r.org_id.as_ref() == Some(&oid))
                    .ok_or_else(missing)?,
            ]
        } else {
            self.deps
                .resources
                .list(KIND_BUDGET, Some(&oid), None, None, false)
                .await?
        };
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let budgets = rows
            .iter()
            .map(decode_budget)
            .collect::<DomainResult<Vec<_>>>()?;
        let now = self.deps.clock.now();
        let ledger = Ledger::for_budgets(&self.deps, org, &budgets, now).await?;
        Ok(budgets
            .into_iter()
            .map(|budget| {
                let spent = ledger.spend(&budget, now);
                (budget, spent)
            })
            .collect())
    }
}
