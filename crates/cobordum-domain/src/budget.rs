use crate::error::{DomainError, DomainResult, ErrorCode};
use crate::events::ModelUsage;
use crate::public_id::PublicId;
use chrono::{DateTime, Datelike, TimeZone, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetScope {
    Org,
    Project,
    Profile,
    Agent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetInterval {
    Day,
    Week,
    Month,
    Lifetime,
}

impl BudgetInterval {
    /// Returns the UTC start boundary of the current interval window.
    pub fn window_start_utc(self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        match self {
            Self::Day => Utc
                .with_ymd_and_hms(now.year(), now.month(), now.day(), 0, 0, 0)
                .single(),
            Self::Week => {
                let days_from_mon = i64::from(now.weekday().num_days_from_monday());
                let mon = now - chrono::Duration::days(days_from_mon);
                Utc.with_ymd_and_hms(mon.year(), mon.month(), mon.day(), 0, 0, 0)
                    .single()
            }
            Self::Month => Utc
                .with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0)
                .single(),
            Self::Lifetime => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Budget {
    pub id: PublicId,
    pub org_id: PublicId,
    pub scope: BudgetScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<PublicId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_profile_id: Option<PublicId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<PublicId>,
    pub interval: BudgetInterval,
    pub amount_usd: Decimal,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelPricing {
    pub input_mtok: Decimal,
    pub output_mtok: Decimal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_mtok: Option<Decimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_mtok: Option<Decimal>,
}

impl ModelPricing {
    pub fn is_zero(&self) -> bool {
        self.input_mtok.is_zero()
            && self.output_mtok.is_zero()
            && self.cache_read_mtok.is_none_or(|d| d.is_zero())
            && self.cache_write_mtok.is_none_or(|d| d.is_zero())
    }

    pub fn calculate_usd(&self, usage: &ModelUsage) -> Decimal {
        let million = Decimal::from(1_000_000u64);
        let uncached = usage
            .uncached_input_tokens
            .unwrap_or(usage.input_tokens_total);
        let input_cost = Decimal::from(uncached) * self.input_mtok / million;
        let output_cost = Decimal::from(usage.output_tokens_total) * self.output_mtok / million;
        let cr_cost = match (usage.cache_read_input_tokens, self.cache_read_mtok) {
            (Some(t), Some(p)) => Decimal::from(t) * p / million,
            _ => Decimal::ZERO,
        };
        let cw_cost = match (usage.cache_write_input_tokens, self.cache_write_mtok) {
            (Some(t), Some(p)) => Decimal::from(t) * p / million,
            _ => Decimal::ZERO,
        };
        input_cost + output_cost + cr_cost + cw_cost
    }
}

pub fn parse_positive_usd(raw: &str) -> DomainResult<Decimal> {
    let val = Decimal::from_str(raw.trim())
        .map_err(|_| DomainError::validation("amount_usd must be a valid decimal string"))?;
    if val <= Decimal::ZERO {
        return Err(DomainError::validation("amount_usd must be greater than 0"));
    }
    Ok(val)
}

/// Checks applicable budgets in broadest-scope-first order (`Org > Project > Profile > Agent`).
pub fn check_budget_enforcement(
    applicable_budgets: &[(Budget, Decimal)],
    model_is_zero_priced: bool,
    model_is_priceable: bool,
) -> DomainResult<()> {
    if applicable_budgets.is_empty() || model_is_zero_priced {
        return Ok(());
    }
    if !model_is_priceable {
        return Err(DomainError::new(
            ErrorCode::BudgetModelUnpriced,
            "model has no pricing configured while an active budget applies",
        ));
    }
    let mut sorted: Vec<&(Budget, Decimal)> = applicable_budgets.iter().collect();
    sorted.sort_by_key(|(b, _)| b.scope);
    for (budget, spent) in sorted {
        if *spent >= budget.amount_usd {
            return Err(DomainError::new(
                ErrorCode::BudgetReached,
                format!(
                    "{:?} {:?} budget reached (${spent} / ${})",
                    budget.scope, budget.interval, budget.amount_usd
                ),
            ));
        }
    }
    Ok(())
}
