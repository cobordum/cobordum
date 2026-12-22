use crate::error::{DomainError, DomainResult, ErrorCode};
use crate::events::ModelUsage;
use crate::public_id::{IdKind, PublicId};
use chrono::{DateTime, Datelike, TimeZone, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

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
    /// Hold the estimated cost of each call until its real cost is known.
    #[serde(default)]
    pub reserve_estimated_cost: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// The same scope predicate is used for admission, historical consumption
/// and displayed spend. A child belongs to its top-level agent's budget.
impl Budget {
    pub fn validate_scope(&self) -> DomainResult<()> {
        let project = self.project_id.is_some_and(|p| p.kind() == IdKind::Project);
        let valid = match self.scope {
            BudgetScope::Org => {
                self.project_id.is_none()
                    && self.agent_profile_id.is_none()
                    && self.agent_id.is_none()
            }
            BudgetScope::Project => {
                project && self.agent_profile_id.is_none() && self.agent_id.is_none()
            }
            BudgetScope::Profile => {
                project
                    && self
                        .agent_profile_id
                        .is_some_and(|p| p.kind() == IdKind::AgentProfile)
                    && self.agent_id.is_none()
            }
            BudgetScope::Agent => {
                project
                    && self.agent_id.is_some_and(|p| p.kind() == IdKind::Agent)
                    && self.agent_profile_id.is_none()
            }
        };
        if !valid {
            return Err(DomainError::validation(
                "budget scope requires its exact project and target IDs",
            ));
        }
        Ok(())
    }

    pub fn covers(&self, project: PublicId, root: PublicId, profile: Option<PublicId>) -> bool {
        if self.project_id.is_some_and(|pid| pid != project) {
            return false;
        }
        match self.scope {
            BudgetScope::Org => true,
            BudgetScope::Project => self.project_id == Some(project),
            BudgetScope::Profile => {
                self.agent_profile_id.is_some() && self.agent_profile_id == profile
            }
            BudgetScope::Agent => self.agent_id == Some(root),
        }
    }

    /// Old releases also admitted a budget directly on a child. Keep it
    /// effective for that child, without charging siblings or ancestors.
    /// Budgets on roots always include all their descendants.
    pub fn covers_turn(
        &self,
        project: PublicId,
        root: PublicId,
        profile: Option<PublicId>,
        agent: PublicId,
    ) -> bool {
        self.covers(project, root, profile)
            || (self.scope == BudgetScope::Agent
                && self.project_id == Some(project)
                && self.agent_id == Some(agent))
    }

    pub fn same_window(&self, other: &Self) -> bool {
        self.org_id == other.org_id
            && self.scope == other.scope
            && self.project_id == other.project_id
            && self.agent_profile_id == other.agent_profile_id
            && self.agent_id == other.agent_id
            && self.interval == other.interval
    }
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

    pub fn validate(&self) -> DomainResult<()> {
        for price in [
            Some(self.input_mtok),
            Some(self.output_mtok),
            self.cache_read_mtok,
            self.cache_write_mtok,
        ]
        .into_iter()
        .flatten()
        {
            if price < Decimal::ZERO || price.scale() > 15 {
                return Err(DomainError::validation(
                    "model prices must be nonnegative with at most 15 decimal places",
                ));
            }
        }
        Ok(())
    }

    pub fn calculate_usd(&self, usage: &ModelUsage) -> Decimal {
        let read = usage.cache_read_input_tokens.unwrap_or(0);
        let write = usage.cache_write_input_tokens.unwrap_or(0);
        let uncached = usage.uncached_input_tokens.unwrap_or_else(|| {
            usage
                .input_tokens_total
                .saturating_sub(read)
                .saturating_sub(write)
        });
        // Convert token counts to millions before multiplying so intermediate
        // products do not overflow at otherwise representable prices.
        [
            (uncached, self.input_mtok),
            (usage.output_tokens_total, self.output_mtok),
            (read, self.cache_read_mtok.unwrap_or(self.input_mtok)),
            (write, self.cache_write_mtok.unwrap_or(self.input_mtok)),
        ]
        .into_iter()
        .fold(Decimal::ZERO, |sum, (tokens, rate)| {
            let millions = Decimal::from_i128_with_scale(i128::from(tokens), 6);
            sum.saturating_add(millions.saturating_mul(rate))
        })
    }

    /// The most a call can cost: no cached input is cheaper than assumed and
    /// the model uses its whole output allowance.
    pub fn highest_usd(&self, input_tokens: u64, output_tokens: u64) -> Decimal {
        let input = self
            .input_mtok
            .max(self.cache_read_mtok.unwrap_or_default())
            .max(self.cache_write_mtok.unwrap_or_default());
        [(input_tokens, input), (output_tokens, self.output_mtok)]
            .into_iter()
            .fold(Decimal::ZERO, |sum, (tokens, rate)| {
                let millions = Decimal::from_i128_with_scale(i128::from(tokens), 6);
                sum.saturating_add(millions.saturating_mul(rate))
            })
    }
}

/// Decide whether a call fits next to the spend and the calls in progress of
/// every budget, broadest scope first.
pub fn check_budget_reservation(held: &[(Budget, Decimal)], estimate: Decimal) -> DomainResult<()> {
    let mut sorted: Vec<&(Budget, Decimal)> = held.iter().collect();
    sorted.sort_by_key(|(b, _)| b.scope);
    for (budget, held) in sorted {
        if held.saturating_add(estimate) > budget.amount_usd {
            return Err(DomainError::new(
                ErrorCode::BudgetReached,
                format!(
                    "{:?} {:?} budget cannot cover this call: it may cost ${estimate}, and ${held} of ${} is spent or reserved by calls in progress",
                    budget.scope, budget.interval, budget.amount_usd
                ),
            ));
        }
    }
    Ok(())
}

pub fn parse_positive_usd(raw: &str) -> DomainResult<Decimal> {
    let (integral, fraction) = raw
        .split_once('.')
        .map_or((raw, None), |(a, b)| (a, Some(b)));
    if !(1..=15).contains(&integral.len())
        || (integral.len() > 1 && integral.starts_with('0'))
        || !integral.bytes().all(|c| c.is_ascii_digit())
        || fraction
            .is_some_and(|s| !(1..=15).contains(&s.len()) || !s.bytes().all(|c| c.is_ascii_digit()))
    {
        return Err(DomainError::validation(
            "amount_usd must have at most 15 digits before and after the decimal point",
        ));
    }
    let val = Decimal::from_str_exact(raw)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_are_positive_exact_decimals_without_rounding_or_exponents() {
        for value in ["1", "0.01", "0.000000000000001", "999999999999999"] {
            assert!(parse_positive_usd(value).is_ok(), "{value}");
        }
        for value in [
            "-1",
            "1e3",
            "1.",
            ".1",
            "01.0",
            "1_000",
            "0.00",
            "0.0000000000000001",
            " 1",
            "+1",
            "999999999999999.999999999999999",
        ] {
            assert!(parse_positive_usd(value).is_err(), "{value}");
        }
    }

    #[test]
    fn omitted_cache_rates_inherit_input_and_zero_is_explicit() {
        let mut rates = ModelPricing {
            input_mtok: Decimal::ONE,
            output_mtok: Decimal::from(2),
            cache_read_mtok: None,
            cache_write_mtok: None,
        };
        let usage = ModelUsage {
            input_tokens_total: 1_000_000,
            cache_read_input_tokens: Some(600_000),
            cache_write_input_tokens: Some(400_000),
            ..Default::default()
        };
        assert_eq!(rates.calculate_usd(&usage), Decimal::ONE);
        assert_eq!(
            rates.calculate_usd(&usage.clone().normalize()),
            Decimal::ONE
        );
        rates.cache_read_mtok = Some(Decimal::ZERO);
        assert_eq!(rates.calculate_usd(&usage), Decimal::new(4, 1));
        rates.cache_write_mtok = Some(Decimal::new(-1, 0));
        assert!(rates.validate().is_err());
    }

    #[test]
    fn no_split_of_the_input_costs_more_than_the_highest_estimate() {
        let price = |tenths: i64| Decimal::new(tenths, 1);
        for (read, write) in [
            (None, None),
            (Some(price(1)), Some(price(13))),
            (Some(price(20)), None),
            (Some(Decimal::ZERO), Some(Decimal::ZERO)),
        ] {
            let rates = ModelPricing {
                input_mtok: price(10),
                output_mtok: price(50),
                cache_read_mtok: read,
                cache_write_mtok: write,
            };
            for cached in [0, 400, 1000] {
                for written in [0, 1000 - cached] {
                    let usage = ModelUsage {
                        input_tokens_total: 1000,
                        output_tokens_total: 200,
                        cache_read_input_tokens: Some(cached),
                        cache_write_input_tokens: Some(written),
                        ..Default::default()
                    };
                    assert!(rates.calculate_usd(&usage) <= rates.highest_usd(1000, 200));
                }
            }
        }
    }

    #[test]
    fn a_call_may_use_exactly_what_is_left_of_every_budget() {
        let now = Utc::now();
        let budget = |scope, dollars: i64| Budget {
            id: PublicId::new(IdKind::Budget),
            org_id: PublicId::new(IdKind::Organization),
            scope,
            project_id: None,
            agent_profile_id: None,
            agent_id: None,
            interval: BudgetInterval::Day,
            amount_usd: Decimal::from(dollars),
            reserve_estimated_cost: true,
            created_at: now,
            updated_at: now,
        };
        let held = [
            (budget(BudgetScope::Agent, 5), Decimal::from(3)),
            (budget(BudgetScope::Org, 10), Decimal::from(7)),
        ];
        assert!(check_budget_reservation(&held, Decimal::from(2)).is_ok());
        let agent = check_budget_reservation(&held, Decimal::new(201, 2)).unwrap_err();
        assert_eq!(agent.code, ErrorCode::BudgetReached);
        assert!(agent.message.starts_with("Agent"), "{agent}");
        let org = check_budget_reservation(&held, Decimal::from(4)).unwrap_err();
        assert!(org.message.starts_with("Org"), "{org}");
    }
}
