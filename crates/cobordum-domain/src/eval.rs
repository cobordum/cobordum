use crate::error::{DomainError, DomainResult};
use crate::public_id::PublicId;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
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
    /// Semantic rubric scored 0.0..=1.0 by an evaluator LLM (e.g. local Ollama).
    LlmRubric {
        criterion: String,
        min_score_pct: u8,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    pub agent_id: PublicId,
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

impl EvalSuite {
    pub fn validate(&self) -> DomainResult<()> {
        if self.name.trim().is_empty() {
            return Err(DomainError::validation("eval suite name cannot be empty"));
        }
        if self.cases.is_empty() {
            return Err(DomainError::validation(
                "eval suite must contain at least one case",
            ));
        }
        if self.pass_threshold_pct > 100 {
            return Err(DomainError::validation(
                "pass_threshold_pct must be between 0 and 100",
            ));
        }
        Ok(())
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

pub fn aggregate_case_score(outcomes: &[AssertionOutcome]) -> (bool, u8) {
    if outcomes.is_empty() {
        return (true, 100);
    }
    let passed_count = outcomes.iter().filter(|o| o.passed).count();
    let score_pct = ((passed_count * 100) / outcomes.len()) as u8;
    (passed_count == outcomes.len(), score_pct)
}
