//! One contract for the compiled declaration, interaction choices, command
//! line answers, and decisions restored after a gate. A single descriptive
//! output permits free text. Alternatives always require a declared label.
use crate::error::{DomainError, DomainResult};
use crate::interaction::{InteractionOption, InteractionQuestion};
use std::collections::BTreeSet;

#[derive(Debug, PartialEq, Eq)]
pub struct GateOutputs<'a> {
    labels: Vec<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct GateAnswer<'a> {
    pub value: &'a str,
    pub option_index: usize,
    pub free_text: bool,
}

impl<'a> GateOutputs<'a> {
    pub fn parse(outputs: &'a str) -> DomainResult<Self> {
        Self::checked(outputs.split('|').map(str::trim))
    }

    fn checked(labels: impl Iterator<Item = &'a str>) -> DomainResult<Self> {
        let mut distinct = BTreeSet::new();
        let mut values = Vec::new();
        for label in labels {
            if label.is_empty() || !distinct.insert(label.to_ascii_lowercase()) {
                return Err(DomainError::validation(
                    "gate output labels must be nonempty and distinct",
                ));
            }
            values.push(label);
        }
        if values.is_empty() {
            return Err(DomainError::validation("gate requires a declared output"));
        }
        Ok(Self { labels: values })
    }

    pub fn first(&self) -> &'a str {
        self.labels[0]
    }

    pub fn options(&self) -> Vec<InteractionOption> {
        let mut result: Vec<_> = self
            .labels
            .iter()
            .map(|value| InteractionOption {
                label: (*value).to_owned(),
                allows_text: false,
            })
            .collect();
        if self.labels.len() == 1 {
            let alternative = if self.first().eq_ignore_ascii_case("Other") {
                "Free text"
            } else {
                "Other"
            };
            result.push(InteractionOption {
                label: alternative.into(),
                allows_text: true,
            });
        }
        result
    }

    /// Older forms also appended an Other text field to closed choices.
    /// Read their original indices while keeping the closed-choice rule.
    pub fn from_question(question: &'a InteractionQuestion) -> DomainResult<Self> {
        let options = &question.options;
        let has_text = options.last().is_some_and(|o| o.allows_text);
        let labels = &options[..options.len() - usize::from(has_text)];
        if question.multiple
            || labels.iter().any(|o| o.allows_text)
            || (labels.len() == 1 && !has_text)
        {
            return Err(DomainError::validation("invalid gate question"));
        }
        Self::checked(labels.iter().map(|o| o.label.as_str()))
    }

    pub fn select(&self, answer: &'a str) -> DomainResult<GateAnswer<'a>> {
        let answer = answer.trim();
        if answer.is_empty() {
            return Err(DomainError::validation(
                "a nonempty gate answer is required",
            ));
        }
        if let Some(option_index) = self
            .labels
            .iter()
            .position(|label| label.eq_ignore_ascii_case(answer))
        {
            return Ok(GateAnswer {
                value: self.labels[option_index],
                option_index,
                free_text: false,
            });
        }
        if self.labels.len() == 1 {
            return Ok(GateAnswer {
                value: answer,
                option_index: 1,
                free_text: true,
            });
        }
        Err(DomainError::validation(
            "choose one of the declared gate outputs",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn closed_choices_are_unambiguous_and_legacy_forms_keep_the_same_decision() -> DomainResult<()>
    {
        for outputs in ["", "|", "a|", "| a", "a||b", "YES | yes", "a |  | b"] {
            assert!(GateOutputs::parse(outputs).is_err());
        }
        let outputs = GateOutputs::parse(" yes | NO ")?;
        let mut question = InteractionQuestion {
            prompt: "Continue?".into(),
            multiple: false,
            options: outputs.options(),
        };
        assert_eq!(GateOutputs::from_question(&question)?, outputs);
        question.options.push(InteractionOption {
            label: "Other".into(),
            allows_text: true,
        });
        let legacy = GateOutputs::from_question(&question)?;
        assert_eq!(legacy, outputs);
        assert!(legacy.select("other").is_err());
        assert_eq!(
            legacy.select(" no ")?,
            GateAnswer {
                value: "NO",
                option_index: 1,
                free_text: false
            }
        );
        question.options.swap(0, 2);
        assert!(GateOutputs::from_question(&question).is_err());
        Ok(())
    }
}
