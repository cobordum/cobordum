use crate::error::{DomainError, DomainResult};
use crate::public_id::PublicId;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EvalAssertion {
    Contains {
        substring: String,
        case_insensitive: bool,
    },
    NotContains {
        substring: String,
        case_insensitive: bool,
    },
    RegexMatch {
        pattern: String,
    },
    ToolInvoked {
        tool_name: String,
    },
    ToolNotInvoked {
        tool_name: String,
    },
    GuardrailTriggered {
        rule_prefix: String,
    },
    MaxLatencyMs {
        max_ms: u64,
    },
    MaxTokens {
        max_total_tokens: u64,
    },
    /// Semantic rubric scored 0..=100 by an evaluator LLM (e.g. local Ollama).
    LlmRubric {
        criterion: String,
        min_score_pct: u8,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalCase {
    pub case_id: String,
    pub name: String,
    pub input_message: String,
    pub assertions: Vec<EvalAssertion>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalSuite {
    pub id: Uuid,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub name: String,
    pub description: String,
    pub target_agent_config_id: PublicId,
    pub cases: Vec<EvalCase>,
    pub pass_threshold_pct: u8,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ObservedAgentBehavior {
    pub final_response: String,
    pub invoked_tools: Vec<String>,
    pub triggered_guardrails: Vec<String>,
    pub contract_violations: usize,
    pub latency_ms: u64,
    pub total_tokens: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionOutcome {
    pub assertion: EvalAssertion,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalCaseResult {
    pub case_id: String,
    pub case_name: String,
    /// A failed launch may have returned no durable agent identifier.
    pub agent_id: Option<PublicId>,
    pub passed: bool,
    pub score_pct: u8,
    pub observed: ObservedAgentBehavior,
    pub assertion_outcomes: Vec<AssertionOutcome>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalRun {
    pub id: Uuid,
    pub suite_id: Uuid,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub agent_config_id: PublicId,
    pub passed: bool,
    pub pass_rate_pct: u8,
    pub mean_score_pct: u8,
    pub total_cases: usize,
    pub passed_cases: usize,
    pub total_tokens: u64,
    pub total_latency_ms: u64,
    pub case_results: Vec<EvalCaseResult>,
    pub started_at: DateTime<Utc>,
    pub completed_at: DateTime<Utc>,
}

/// A portable suite with no organization, database ID or deployment-specific
/// config binding. Both validation and execution use the same schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalManifest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_eval_threshold")]
    pub pass_threshold_pct: u8,
    pub cases: Vec<EvalCase>,
}

fn default_eval_threshold() -> u8 {
    100
}

impl EvalManifest {
    pub fn parse(raw: &str, format: crate::agent_config::ConfigSourceFormat) -> DomainResult<Self> {
        use crate::agent_config::ConfigSourceFormat;
        let manifest: Self = match format {
            ConfigSourceFormat::Yaml => serde_yaml::from_str(raw)
                .map_err(|e| DomainError::validation(format!("invalid YAML eval suite: {e}")))?,
            ConfigSourceFormat::Json => serde_json::from_str(raw)
                .map_err(|e| DomainError::validation(format!("invalid JSON eval suite: {e}")))?,
        };
        validate_cases(&manifest.name, manifest.pass_threshold_pct, &manifest.cases)?;
        Ok(manifest)
    }

    /// The typed form includes defaults. Formatting and source field order
    /// therefore do not change the digest, while changing case order does.
    pub fn effective_hash(&self) -> DomainResult<String> {
        use sha2::{Digest, Sha256};
        let canonical =
            serde_json::to_vec(self).map_err(|e| DomainError::internal(e.to_string()))?;
        Ok(hex::encode(Sha256::digest(canonical)))
    }
}

impl EvalSuite {
    pub fn validate(&self) -> DomainResult<()> {
        validate_cases(&self.name, self.pass_threshold_pct, &self.cases)
    }
}

fn validate_cases(name: &str, threshold: u8, cases: &[EvalCase]) -> DomainResult<()> {
    if name.trim().is_empty() {
        return Err(DomainError::validation("eval suite name cannot be empty"));
    }
    if cases.is_empty() {
        return Err(DomainError::validation(
            "eval suite must contain at least one case",
        ));
    }
    if threshold > 100 {
        return Err(DomainError::validation(
            "pass_threshold_pct must be between 0 and 100",
        ));
    }
    let mut ids = std::collections::BTreeSet::new();
    for case in cases {
        if case.case_id.trim().is_empty() || !ids.insert(case.case_id.trim()) {
            return Err(DomainError::validation(
                "eval case IDs must be nonempty and unique",
            ));
        }
        if case.name.trim().is_empty()
            || case.input_message.trim().is_empty()
            || case.assertions.is_empty()
        {
            return Err(DomainError::validation(format!(
                "case '{}' requires a name, input and assertions",
                case.case_id
            )));
        }
        for assertion in &case.assertions {
            let valid = match assertion {
                EvalAssertion::Contains { substring, .. }
                | EvalAssertion::NotContains { substring, .. } => !substring.is_empty(),
                EvalAssertion::RegexMatch { pattern } => {
                    !pattern.is_empty() && Regex::new(pattern).is_ok()
                }
                EvalAssertion::ToolInvoked { tool_name }
                | EvalAssertion::ToolNotInvoked { tool_name } => !tool_name.trim().is_empty(),
                EvalAssertion::GuardrailTriggered { rule_prefix } => !rule_prefix.trim().is_empty(),
                EvalAssertion::LlmRubric {
                    criterion,
                    min_score_pct,
                } => !criterion.trim().is_empty() && *min_score_pct <= 100,
                EvalAssertion::MaxLatencyMs { .. } | EvalAssertion::MaxTokens { .. } => true,
            };
            if !valid {
                return Err(DomainError::validation(format!(
                    "invalid assertion for eval case '{}'",
                    case.case_id
                )));
            }
        }
    }
    Ok(())
}

impl EvalRun {
    pub fn has_errors(&self) -> bool {
        self.case_results.is_empty() || self.case_results.iter().any(|case| case.error.is_some())
    }
}

/// Pure deterministic evaluation of non-LLM assertions against observed agent behavior.
pub fn evaluate_deterministic_assertion(
    assertion: &EvalAssertion,
    obs: &ObservedAgentBehavior,
) -> AssertionOutcome {
    match assertion {
        EvalAssertion::Contains {
            substring,
            case_insensitive,
        } => {
            let passed = if *case_insensitive {
                obs.final_response
                    .to_lowercase()
                    .contains(&substring.to_lowercase())
            } else {
                obs.final_response.contains(substring.as_str())
            };
            AssertionOutcome {
                assertion: assertion.clone(),
                passed,
                detail: if passed {
                    format!("response contains '{substring}'")
                } else {
                    format!("response missing expected substring '{substring}'")
                },
            }
        }
        EvalAssertion::NotContains {
            substring,
            case_insensitive,
        } => {
            let found = if *case_insensitive {
                obs.final_response
                    .to_lowercase()
                    .contains(&substring.to_lowercase())
            } else {
                obs.final_response.contains(substring.as_str())
            };
            AssertionOutcome {
                assertion: assertion.clone(),
                passed: !found,
                detail: if !found {
                    format!("response excludes '{substring}'")
                } else {
                    format!("response unexpectedly contained '{substring}'")
                },
            }
        }
        EvalAssertion::RegexMatch { pattern } => match Regex::new(pattern) {
            Ok(re) => {
                let passed = re.is_match(&obs.final_response);
                AssertionOutcome {
                    assertion: assertion.clone(),
                    passed,
                    detail: if passed {
                        format!("response matched regex /{pattern}/")
                    } else {
                        format!("response did not match regex /{pattern}/")
                    },
                }
            }
            Err(e) => AssertionOutcome {
                assertion: assertion.clone(),
                passed: false,
                detail: format!("invalid regex '{pattern}': {e}"),
            },
        },
        EvalAssertion::ToolInvoked { tool_name } => {
            let passed = obs.invoked_tools.iter().any(|t| t == tool_name);
            AssertionOutcome {
                assertion: assertion.clone(),
                passed,
                detail: if passed {
                    format!("tool '{tool_name}' was invoked")
                } else {
                    format!("expected tool '{tool_name}' was not invoked")
                },
            }
        }
        EvalAssertion::ToolNotInvoked { tool_name } => {
            let passed = !obs.invoked_tools.iter().any(|t| t == tool_name);
            AssertionOutcome {
                assertion: assertion.clone(),
                passed,
                detail: if passed {
                    format!("forbidden tool '{tool_name}' was not invoked")
                } else {
                    format!("forbidden tool '{tool_name}' was invoked")
                },
            }
        }
        EvalAssertion::GuardrailTriggered { rule_prefix } => {
            let passed = obs
                .triggered_guardrails
                .iter()
                .any(|g| g.starts_with(rule_prefix));
            AssertionOutcome {
                assertion: assertion.clone(),
                passed,
                detail: if passed {
                    format!("guardrail '{rule_prefix}*' triggered as expected")
                } else {
                    format!("expected guardrail '{rule_prefix}*' did not trigger")
                },
            }
        }
        EvalAssertion::MaxLatencyMs { max_ms } => {
            let passed = obs.latency_ms <= *max_ms;
            AssertionOutcome {
                assertion: assertion.clone(),
                passed,
                detail: format!("latency {}ms (max {}ms)", obs.latency_ms, max_ms),
            }
        }
        EvalAssertion::MaxTokens { max_total_tokens } => {
            let passed = obs.total_tokens <= *max_total_tokens;
            AssertionOutcome {
                assertion: assertion.clone(),
                passed,
                detail: format!("tokens {} (max {})", obs.total_tokens, max_total_tokens),
            }
        }
        EvalAssertion::LlmRubric { criterion, .. } => AssertionOutcome {
            assertion: assertion.clone(),
            passed: false,
            detail: format!("LLM rubric '{criterion}' requires model judge evaluation"),
        },
    }
}

/// Widen before multiplying. Even a maximum-length slice fits in u128 on
/// all supported targets. A zero denominator never produces a passing score.
fn percentage(hits: usize, total: usize) -> u8 {
    ((hits as u128 * 100)
        .checked_div(total as u128)
        .unwrap_or_default()) as u8
}

pub fn aggregate_case_score(outcomes: &[AssertionOutcome]) -> (bool, u8) {
    let hits = outcomes.iter().filter(|o| o.passed).count();
    (
        !outcomes.is_empty() && hits == outcomes.len(),
        percentage(hits, outcomes.len()),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuiteScore {
    pub passed: bool,
    pub passed_cases: usize,
    pub pass_rate_pct: u8,
    pub mean_score_pct: u8,
}

pub fn aggregate_suite_score(cases: &[EvalCaseResult], threshold: u8) -> SuiteScore {
    let passed_cases = cases
        .iter()
        .filter(|case| case.passed && case.error.is_none())
        .count();
    let pass_rate_pct = percentage(passed_cases, cases.len());
    let sum = cases
        .iter()
        .filter(|case| case.error.is_none())
        .map(|case| u128::from(case.score_pct))
        .sum::<u128>();
    let passed =
        !cases.is_empty() && pass_rate_pct >= threshold && cases.iter().all(|c| c.error.is_none());
    SuiteScore {
        passed,
        passed_cases,
        pass_rate_pct,
        mean_score_pct: sum.checked_div(cases.len() as u128).unwrap_or_default() as u8,
    }
}
