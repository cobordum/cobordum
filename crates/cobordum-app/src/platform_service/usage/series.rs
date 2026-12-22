use super::*;
use chrono::Duration;
use cobordum_domain::usage::{BucketPlan, Interval, hour_at};
use rust_decimal::prelude::ToPrimitive;

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Metric {
    #[default]
    SumTokens,
    SumInputTokens,
    SumOutputTokens,
    SumCost,
    CountModelCalls,
}

impl Metric {
    fn value(self, call: &Call) -> Decimal {
        match self {
            Self::CountModelCalls => Decimal::ONE,
            Self::SumTokens => {
                Decimal::from(call.tokens.input_tokens_total)
                    + Decimal::from(call.tokens.output_tokens_total)
            }
            Self::SumInputTokens => call.tokens.input_tokens_total.into(),
            Self::SumOutputTokens => call.tokens.output_tokens_total.into(),
            Self::SumCost => call.effective.unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupBy {
    Model,
    Profile,
}

#[derive(Debug, Default, Clone)]
pub struct SeriesOptions {
    pub interval: Option<Interval>,
    pub timezone: Option<String>,
    pub metric: Metric,
    pub group_by: Option<GroupBy>,
    pub group_limit: Option<usize>,
}

#[derive(Debug, Clone, PartialOrd, Ord, PartialEq, Eq)]
enum Group {
    All,
    Model(Option<PublicId>, String, String),
    Profile(PublicId),
    NoProfile,
    Other,
}

impl Group {
    fn of(call: &Call, by: Option<GroupBy>) -> Self {
        match by {
            None => Self::All,
            Some(GroupBy::Profile) => call.profile.map_or(Self::NoProfile, Self::Profile),
            Some(GroupBy::Model) => Self::Model(
                call.model.configured_model_id,
                call.model.model_provider_config_name.clone(),
                call.model.name.clone(),
            ),
        }
    }
    fn describe(&self, report: &Report) -> Value {
        match self {
            Self::All => json!({"kind":"all"}),
            Self::NoProfile => json!({"kind":"no_profile"}),
            Self::Other => json!({"kind":"other"}),
            Self::Profile(id) => {
                let mut obj = json!({"kind":"profile","id":id});
                if let Some((name, project)) = report.profiles.get(id) {
                    obj["name"] = json!(name);
                    obj["project_name"] = json!(project);
                }
                obj
            }
            Self::Model(id, provider, name) => {
                let mut obj =
                    json!({"kind":"model","name":name,"model_provider_config_name":provider});
                if let Some(id) = id {
                    obj["id"] = json!(id);
                }
                obj
            }
        }
    }
}

impl PlatformService {
    pub async fn usage_timeseries(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        timezone: &str,
        interval: &str,
    ) -> DomainResult<Value> {
        self.usage_timeseries_range(ctx, org, timezone, interval, None, None)
            .await
    }

    pub async fn usage_timeseries_range(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        timezone: &str,
        interval: &str,
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
    ) -> DomainResult<Value> {
        let interval: Interval = serde_json::from_value(json!(interval))
            .map_err(|_| DomainError::validation("invalid usage interval"))?;
        let filter = UsageFilter {
            since: start,
            until: end,
            ..Default::default()
        };
        let opts = SeriesOptions {
            interval: Some(interval),
            timezone: Some(timezone.to_owned()),
            ..Default::default()
        };
        self.usage_series(ctx, org, &filter, &opts).await
    }

    pub async fn usage_series(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        filter: &UsageFilter,
        opts: &SeriesOptions,
    ) -> DomainResult<Value> {
        let limit = opts.group_limit.unwrap_or(8);
        if !(1..=20).contains(&limit) {
            return Err(DomainError::validation("group_limit must be in 1..=20"));
        }
        let timezone = opts.timezone.as_deref().unwrap_or("UTC");
        let tz = timezone
            .parse::<chrono_tz::Tz>()
            .map_err(|_| DomainError::validation("invalid usage timezone"))?;
        let until = match filter.until {
            Some(t) => t,
            None => hour_at(self.deps.clock.now())?
                .checked_add_signed(Duration::hours(1))
                .ok_or_else(invalid)?,
        };
        let report = self
            .usage_rows(
                ctx,
                org,
                &UsageFilter {
                    until: Some(until),
                    ..filter.clone()
                },
            )
            .await?;
        let calls = &report.ledger.calls;
        let since = match filter.since {
            Some(t) => t,
            None => match calls.iter().map(|c| c.started).min() {
                Some(first) => hour_at(first)?,
                None => until
                    .checked_sub_signed(Duration::hours(1))
                    .ok_or_else(invalid)?,
            },
        };
        let plan = BucketPlan::new(since, until, tz, opts.interval)?;
        let mut totals = Totals::default();
        let mut active = BTreeSet::new();
        // Rank first, then allocate dense series only for the selected
        // groups. Memory for the matrix is bounded by 21 x 400 decimals.
        let mut ranking: BTreeMap<Group, Decimal> = BTreeMap::new();
        for call in calls {
            totals.add(call);
            if call.root == call.agent {
                active.insert(call.agent);
            }
            let sum = ranking.entry(Group::of(call, opts.group_by)).or_default();
            *sum = sum.saturating_add(opts.metric.value(call));
        }
        let mut ranked: Vec<_> = ranking.into_iter().collect();
        ranked.sort_by(|(ka, a), (kb, b)| b.cmp(a).then_with(|| ka.cmp(kb)));
        if ranked.is_empty() && opts.group_by.is_none() {
            ranked.push((Group::All, Decimal::ZERO));
        }
        let mut indexes = BTreeMap::new();
        for (i, (key, _)) in ranked.iter().take(limit).enumerate() {
            indexes.insert(key.clone(), i);
        }
        if ranked.len() > limit {
            let other = ranked
                .drain(limit..)
                .fold(Decimal::ZERO, |total, (_, value)| {
                    total.saturating_add(value)
                });
            ranked.push((Group::Other, other));
        }
        let mut values = vec![vec![Decimal::ZERO; plan.starts.len()]; ranked.len()];
        let mut hourly = Vec::new();
        hourly.resize_with(plan.starts.len(), Totals::default);
        for call in calls {
            let index = plan.index(call.started).ok_or_else(invalid)?;
            let group = indexes
                .get(&Group::of(call, opts.group_by))
                .copied()
                .unwrap_or(limit);
            let item = &mut values[group][index];
            *item = item.saturating_add(opts.metric.value(call));
            hourly[index].add(call);
        }
        let mut series = Vec::new();
        for ((key, total), row) in ranked.into_iter().zip(values) {
            let mut field = key.describe(&report);
            field["total"] = json!(total.to_f64().ok_or_else(invalid)?);
            field["values"] = json!(
                row.into_iter()
                    .map(|v| v.to_f64().ok_or_else(invalid))
                    .collect::<DomainResult<Vec<_>>>()?
            );
            series.push(field);
        }
        // Retain the original bucket view for existing CLI consumers.
        let buckets:Vec<_>=plan.starts.iter().zip(hourly).map(|(start,t)|json!({
            "bucket":start.to_rfc3339(),
            "value":t.tokens.input_tokens_total.saturating_add(t.tokens.output_tokens_total),
            "effective_usd":t.cost.effective_usd
        })).collect();
        let mut out = json!({
            "metric":opts.metric,"interval":plan.interval,"timezone":timezone,
            "bucket_starts":plan.starts,"until":until,"totals":totals,
            "active_agents":active.len(),"series":series,"buckets":buckets
        });
        if let Some(by) = opts.group_by {
            out["group_by"] = json!(by);
        }
        Ok(out)
    }
}
