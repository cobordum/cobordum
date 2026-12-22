use crate::error::{DomainError, DomainResult};
use crate::public_id::PublicId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentInteractionKind {
    Permission,
    Question,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentInteractionState {
    Open,
    Resolved,
    Canceled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InteractionContextItem {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InteractionOption {
    pub label: String,
    #[serde(default)]
    pub allows_text: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InteractionQuestion {
    pub prompt: String,
    #[serde(default)]
    pub multiple: bool,
    pub options: Vec<InteractionOption>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InteractionForm {
    pub title: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<InteractionContextItem>,
    pub questions: Vec<InteractionQuestion>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InteractionAnswer {
    pub option_indices: Vec<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InteractionResolution {
    pub answers: Vec<InteractionAnswer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInteraction {
    pub id: PublicId,
    pub project_id: PublicId,
    pub agent_id: PublicId,
    pub turn_id: PublicId,
    pub tool_call_id: PublicId,
    pub interaction_kind: AgentInteractionKind,
    pub state: AgentInteractionState,
    pub request: InteractionForm,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<InteractionResolution>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_by_actor_id: Option<PublicId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<DateTime<Utc>>,
}

impl InteractionForm {
    /// Standard Cobordum permission approval form: index 0 = Allow, index 1 = Deny (with optional text).
    pub fn permission_form(tool_name: &str, args_preview: &str, reason: Option<&str>) -> Self {
        let mut context = vec![
            InteractionContextItem {
                label: "Tool".to_owned(),
                value: tool_name.to_owned(),
            },
            InteractionContextItem {
                label: "Input".to_owned(),
                value: args_preview.to_owned(),
            },
        ];
        if let Some(r) = reason {
            context.push(InteractionContextItem {
                label: "Policy".to_owned(),
                value: r.to_owned(),
            });
        }
        Self {
            title: format!("Approve tool call: {tool_name}"),
            context,
            questions: vec![InteractionQuestion {
                prompt: format!("Allow the agent to run `{tool_name}`?"),
                multiple: false,
                options: vec![
                    InteractionOption {
                        label: "Allow".to_owned(),
                        allows_text: false,
                    },
                    InteractionOption {
                        label: "Deny".to_owned(),
                        allows_text: true,
                    },
                ],
            }],
        }
    }

    /// The form for an `ask_question` call. Every question also gets a
    /// free-text option. The error tells the model which shape to send.
    pub fn question_form(input: &serde_json::Value) -> DomainResult<Self> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Choice {
            Label(String),
            Option { label: String },
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Question {
            Prompt(String),
            Full {
                prompt: String,
                #[serde(default)]
                multiple: bool,
                #[serde(default)]
                options: Vec<Choice>,
            },
        }
        let invalid = || {
            DomainError::validation(
                "invalid questions: send {\"questions\": [{\"prompt\": \"...\", \"multiple\": false, \"options\": [{\"label\": \"...\"}]}]} with nonempty texts",
            )
        };
        let questions: Vec<Question> =
            Deserialize::deserialize(&input["questions"]).map_err(|_| invalid())?;
        let questions = questions
            .into_iter()
            .map(|question| {
                let (prompt, multiple, options) = match question {
                    Question::Prompt(prompt) => (prompt, false, Vec::new()),
                    Question::Full {
                        prompt,
                        multiple,
                        options,
                    } => (prompt, multiple, options),
                };
                let mut options: Vec<_> = options
                    .into_iter()
                    .map(|choice| match choice {
                        Choice::Label(label) | Choice::Option { label } => InteractionOption {
                            label,
                            allows_text: false,
                        },
                    })
                    .collect();
                options.push(InteractionOption {
                    label: "Other".to_owned(),
                    allows_text: true,
                });
                InteractionQuestion {
                    prompt,
                    multiple,
                    options,
                }
            })
            .collect();
        let form = Self {
            title: "Agent question".to_owned(),
            context: Vec::new(),
            questions,
        };
        form.validate().map_err(|_| invalid())?;
        Ok(form)
    }

    /// Strict validation of interaction form structure, options, and size limits.
    pub fn validate(&self) -> DomainResult<()> {
        if self.title.trim().is_empty() {
            return Err(DomainError::validation("interaction title cannot be empty"));
        }
        for c in &self.context {
            if c.label.trim().is_empty() || c.value.trim().is_empty() {
                return Err(DomainError::validation(
                    "interaction context label and value cannot be empty",
                ));
            }
        }
        if self.questions.is_empty() {
            return Err(DomainError::validation(
                "interaction form must have at least one question",
            ));
        }
        for q in &self.questions {
            if q.prompt.trim().is_empty() {
                return Err(DomainError::validation("question prompt cannot be empty"));
            }
            if q.options.is_empty() {
                return Err(DomainError::validation(
                    "each question must have at least one option",
                ));
            }
            for opt in &q.options {
                if opt.label.trim().is_empty() {
                    return Err(DomainError::validation("option label cannot be empty"));
                }
            }
        }
        Ok(())
    }

    /// Strict resolution normalization (positional 1:1, sorted unique indices, allows_text check).
    pub fn normalize_resolution(
        &self,
        res: &InteractionResolution,
    ) -> DomainResult<InteractionResolution> {
        self.validate()?;
        if res.answers.len() != self.questions.len() {
            return Err(DomainError::validation(format!(
                "expected {} answers, got {}",
                self.questions.len(),
                res.answers.len()
            )));
        }
        let mut normalized = Vec::with_capacity(res.answers.len());
        for (q, a) in self.questions.iter().zip(&res.answers) {
            if a.option_indices.is_empty() {
                return Err(DomainError::validation(
                    "each answer must select at least one option",
                ));
            }
            if !q.multiple && a.option_indices.len() != 1 {
                return Err(DomainError::validation(
                    "single-choice question accepts exactly one option index",
                ));
            }
            let mut sorted = BTreeSet::new();
            let mut text_allowed = false;
            for &idx in &a.option_indices {
                let Some(opt) = q.options.get(idx) else {
                    return Err(DomainError::validation(format!(
                        "option index {idx} out of bounds"
                    )));
                };
                if !sorted.insert(idx) {
                    return Err(DomainError::validation(format!(
                        "duplicate option index {idx}"
                    )));
                }
                if opt.allows_text {
                    text_allowed = true;
                }
            }
            let trimmed_text = a
                .text
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if trimmed_text.is_some() && !text_allowed {
                return Err(DomainError::validation(
                    "free-text response is not allowed for the selected option(s)",
                ));
            }
            normalized.push(InteractionAnswer {
                option_indices: sorted.into_iter().collect(),
                text: trimmed_text,
            });
        }
        Ok(InteractionResolution {
            answers: normalized,
        })
    }
}

/// Returns true iff a permission interaction resolution selected Allow (option index 0).
pub fn is_permission_approved(res: &InteractionResolution) -> bool {
    res.answers.first().is_some_and(|a| a.option_indices == [0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn question_forms_keep_every_question_and_choice_or_fail() {
        use serde_json::json;
        let full =
            json!({"questions":[{"prompt":"Where?","options":[{"label":"A"},{"label":"B"}]}]});
        let form = InteractionForm::question_form(&full).unwrap();
        let labels: Vec<_> = form.questions[0]
            .options
            .iter()
            .map(|o| &*o.label)
            .collect();
        assert_eq!(labels, ["A", "B", "Other"]);
        let short = json!({"questions":["Why?",{"prompt":"Where?","options":["A","B"]}]});
        let short = InteractionForm::question_form(&short).unwrap();
        assert_eq!(short.questions[0].prompt, "Why?");
        assert_eq!(short.questions[1], form.questions[0]);
        for questions in [
            json!(null),
            json!([]),
            json!([""]),
            json!([{"question":"Where?","options":["A"]}]),
            json!([{"prompt":"Where?","options":[{"label":""}]}]),
            json!([{"prompt":"Where?","options":[{"value":"A"}]}]),
        ] {
            let error = InteractionForm::question_form(&json!({"questions":questions}));
            assert!(error.unwrap_err().message.contains("prompt"));
        }
    }

    #[test]
    fn permission_form_validation_and_normalization() {
        let form = InteractionForm::permission_form("run_command", "{}", None);
        // Allow with text rejected
        let bad = InteractionResolution {
            answers: vec![InteractionAnswer {
                option_indices: vec![0],
                text: Some("extra".to_owned()),
            }],
        };
        assert!(form.normalize_resolution(&bad).is_err());

        // Deny with text accepted
        let deny = InteractionResolution {
            answers: vec![InteractionAnswer {
                option_indices: vec![1],
                text: Some("  not safe  ".to_owned()),
            }],
        };
        let norm = form.normalize_resolution(&deny).unwrap();
        assert!(!is_permission_approved(&norm));
        assert_eq!(norm.answers[0].text.as_deref(), Some("not safe"));
    }
}
