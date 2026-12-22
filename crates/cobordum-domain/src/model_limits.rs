//! Configured models set ceilings. A project may narrow those ceilings, and an
//! agent's requested settings are fitted to the resulting live policy.
use crate::agent_config::CacheRetention;
use crate::error::{DomainError, DomainResult};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelLimits {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_window_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supports_tools: Option<bool>,
    #[serde(flatten)]
    pub options: ModelOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_cache_retention: Option<CacheRetention>,
    #[serde(skip_serializing_if = "serde_json::Map::is_empty")]
    pub api_variant_options: serde_json::Map<String, serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_max_output_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supports_reasoning: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_reasoning_effort: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub supported_reasoning_efforts: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub input_modalities: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub output_modalities: Vec<String>,
}

fn narrower(parent: Option<u32>, child: Option<u32>, field: &str) -> DomainResult<Option<u32>> {
    if let (Some(limit), Some(requested)) = (parent, child)
        && requested > limit
    {
        return Err(DomainError::validation(format!(
            "{field} exceeds the configured model limit"
        )));
    }
    Ok(child.or(parent))
}

fn subset(parent: &[String], child: &[String], field: &str) -> DomainResult<Vec<String>> {
    if child.is_empty() {
        return Ok(parent.to_vec());
    }
    if !parent.is_empty() && child.iter().any(|item| !parent.contains(item)) {
        return Err(DomainError::validation(format!(
            "{field} must be a subset of the configured model"
        )));
    }
    Ok(child.to_vec())
}

pub fn min_limit(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        _ => a.or(b),
    }
}

impl ModelLimits {
    pub fn validate(&self) -> DomainResult<()> {
        let options = &self.options;
        for (field, value, min) in [
            ("context_window_tokens", self.context_window_tokens, 2),
            ("max_output_tokens", options.max_output_tokens, 1),
            (
                "default_max_output_tokens",
                options.default_max_output_tokens,
                1,
            ),
        ] {
            if let Some(value) = value
                && !(min..=i32::MAX as u32).contains(&value)
            {
                return Err(DomainError::validation(format!(
                    "{field} must be in {min}..=2147483647"
                )));
            }
        }
        narrower(
            options.max_output_tokens,
            options.default_max_output_tokens,
            "default_max_output_tokens",
        )?;
        if (!options.supported_reasoning_efforts.is_empty()
            || options.default_reasoning_effort.is_some())
            && options.supports_reasoning != Some(true)
        {
            return Err(DomainError::validation(
                "reasoning options require supports_reasoning",
            ));
        }
        if options
            .supported_reasoning_efforts
            .iter()
            .any(|e| e.trim().is_empty())
            || options.default_reasoning_effort.as_ref().is_some_and(|e| {
                e.trim().is_empty()
                    || (!options.supported_reasoning_efforts.is_empty()
                        && !options.supported_reasoning_efforts.contains(e))
            })
        {
            return Err(DomainError::validation(
                "invalid or unsupported reasoning effort",
            ));
        }
        for item in options
            .input_modalities
            .iter()
            .chain(&options.output_modalities)
        {
            if !matches!(item.as_str(), "text" | "audio" | "image" | "file") {
                return Err(DomainError::validation(format!(
                    "unsupported model modality {item}"
                )));
            }
        }
        Ok(())
    }

    pub fn for_project(&self, grant: &Self) -> DomainResult<Self> {
        self.validate()?;
        let (base, project) = (&self.options, &grant.options);
        if !project.api_variant_options.is_empty() {
            return Err(DomainError::validation(
                "project grants cannot change provider routing",
            ));
        }
        let tools = self.supports_tools.unwrap_or(true);
        let reasoning = base.supports_reasoning.unwrap_or(false);
        if (!tools && grant.supports_tools == Some(true))
            || (!reasoning && project.supports_reasoning == Some(true))
        {
            return Err(DomainError::validation(
                "model grant cannot enable an unsupported capability",
            ));
        }
        let max_output = narrower(
            base.max_output_tokens,
            project.max_output_tokens,
            "max_output_tokens",
        )?;
        let use_reasoning = project.supports_reasoning.unwrap_or(reasoning);
        if !use_reasoning
            && (project.default_reasoning_effort.is_some()
                || !project.supported_reasoning_efforts.is_empty())
        {
            return Err(DomainError::validation(
                "reasoning overrides require supports_reasoning",
            ));
        }
        let effective = Self {
            context_window_tokens: narrower(
                self.context_window_tokens,
                grant.context_window_tokens,
                "context_window_tokens",
            )?,
            supports_tools: Some(grant.supports_tools.unwrap_or(tools)),
            options: ModelOptions {
                default_cache_retention: project
                    .default_cache_retention
                    .or(base.default_cache_retention),
                api_variant_options: base.api_variant_options.clone(),
                max_output_tokens: max_output,
                default_max_output_tokens: project
                    .default_max_output_tokens
                    .or_else(|| min_limit(base.default_max_output_tokens, max_output)),
                supports_reasoning: Some(use_reasoning),
                default_reasoning_effort: if use_reasoning {
                    project
                        .default_reasoning_effort
                        .clone()
                        .or_else(|| base.default_reasoning_effort.clone())
                } else {
                    None
                },
                supported_reasoning_efforts: if use_reasoning {
                    subset(
                        &base.supported_reasoning_efforts,
                        &project.supported_reasoning_efforts,
                        "reasoning efforts",
                    )?
                } else {
                    Vec::new()
                },
                input_modalities: subset(
                    &base.input_modalities,
                    &project.input_modalities,
                    "input modalities",
                )?,
                output_modalities: subset(
                    &base.output_modalities,
                    &project.output_modalities,
                    "output modalities",
                )?,
            },
        };
        effective.validate()?;
        Ok(effective)
    }

    pub fn output_allowance(&self, requested: Option<u32>) -> Option<u32> {
        min_limit(
            requested.or(self.options.default_max_output_tokens),
            self.options.max_output_tokens,
        )
    }

    pub fn check_capabilities(&self, needs_tools: bool, effort: Option<&str>) -> DomainResult<()> {
        if needs_tools && self.supports_tools == Some(false) {
            return Err(DomainError::forbidden("model does not allow tool use"));
        }
        if let Some(effort) = effort
            && (self.options.supports_reasoning == Some(false)
                || (!self.options.supported_reasoning_efforts.is_empty()
                    && !self
                        .options
                        .supported_reasoning_efforts
                        .iter()
                        .any(|s| s == effort)))
        {
            return Err(DomainError::forbidden(
                "model does not allow this reasoning effort",
            ));
        }
        for allowed in [
            &self.options.input_modalities,
            &self.options.output_modalities,
        ] {
            if !allowed.is_empty() && !allowed.iter().any(|s| s == "text") {
                return Err(DomainError::forbidden(
                    "model does not allow text input and output",
                ));
            }
        }
        Ok(())
    }
}

/// The tighter of post-margin context and the remaining project turn cap.
/// Actual usage is provider-reported after dispatch, so input admission uses
/// the same estimate as compaction and always leaves room for one output token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestBudget {
    available: Option<u32>,
    preferred_output: Option<u32>,
}

impl RequestBudget {
    pub fn new(
        context: Option<u32>,
        turn_cap: Option<u32>,
        spent: u64,
        preferred_output: Option<u32>,
    ) -> DomainResult<Self> {
        let context = context
            .map(|window| crate::compaction::usable_input_tokens(u64::from(window), 0) as u32);
        let turn =
            turn_cap.map(|limit| limit.saturating_sub(u32::try_from(spent).unwrap_or(u32::MAX)));
        if turn == Some(0) {
            return Err(DomainError::contract_violation(
                "model grant per-turn token limit reached",
            ));
        }
        if preferred_output == Some(0) {
            return Err(DomainError::validation(
                "model output allowance must be positive",
            ));
        }
        Ok(Self {
            available: min_limit(context, turn),
            preferred_output,
        })
    }

    pub fn input_target(self) -> Option<u64> {
        self.available
            .map(|total| u64::from(total.saturating_sub(self.preferred_output.unwrap_or(1024))))
    }

    pub fn maximum_input(self) -> Option<u64> {
        self.available
            .map(|total| u64::from(total.saturating_sub(1)))
    }

    pub fn fit(self, input: u64) -> DomainResult<Option<u32>> {
        let Some(total) = self.available else {
            return Ok(self.preferred_output);
        };
        if input >= u64::from(total) {
            return Err(DomainError::new(
                crate::error::ErrorCode::RequestTooLarge,
                format!(
                    "model input needs an estimated {input} tokens, leaving no room for output within {total}"
                ),
            ));
        }
        Ok(min_limit(self.preferred_output, Some(total - input as u32)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_narrows_and_never_raises_capacity() {
        let org = ModelLimits {
            context_window_tokens: Some(4096),
            supports_tools: Some(false),
            options: ModelOptions {
                max_output_tokens: Some(1024),
                default_max_output_tokens: Some(768),
                input_modalities: vec!["text".into()],
                ..Default::default()
            },
        };
        let mut grant = ModelLimits::default();
        grant.options.max_output_tokens = Some(512);
        let live = org.for_project(&grant).unwrap();
        assert_eq!(live.output_allowance(None), Some(512));
        assert_eq!(live.output_allowance(Some(800)), Some(512));
        assert_eq!(live.output_allowance(Some(40)), Some(40));
        assert!(live.check_capabilities(true, None).is_err());
        grant.supports_tools = Some(true);
        assert!(org.for_project(&grant).is_err());
        grant.supports_tools = None;
        grant.options.input_modalities = vec!["image".into()];
        assert!(org.for_project(&grant).is_err());
        grant.options.input_modalities.clear();
        grant.context_window_tokens = Some(5000);
        assert!(org.for_project(&grant).is_err());
    }
}
