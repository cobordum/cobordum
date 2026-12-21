use crate::error::{DomainError, DomainResult};
use crate::execution::{ToolCallCaller, ToolCallState};
use serde::{Deserialize, Serialize};

/// Exact 3 Cobordum tool permission modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolPermissionMode {
    AlwaysAllow,
    AlwaysAsk,
    AlwaysDeny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolPermission {
    pub mode: ToolPermissionMode,
    #[serde(default = "empty_object")]
    pub parameters: serde_json::Value,
}

fn empty_object() -> serde_json::Value {
    serde_json::json!({})
}

impl Default for ToolPermission {
    fn default() -> Self {
        Self {
            mode: ToolPermissionMode::AlwaysAllow,
            parameters: empty_object(),
        }
    }
}

impl ToolPermission {
    pub fn validate(&self, tool_name: &str) -> DomainResult<()> {
        if tool_name == "tool_search" && self.mode != ToolPermissionMode::AlwaysAllow {
            return Err(DomainError::validation(
                "tool_search only supports always_allow permission mode",
            ));
        }
        let Some(obj) = self.parameters.as_object() else {
            return Err(DomainError::validation(
                "permission parameters must be a JSON object",
            ));
        };
        if !obj.is_empty() {
            return Err(DomainError::validation(
                "permission parameters must be empty for current permission modes",
            ));
        }
        Ok(())
    }

    /// Evaluates initial authorization state uniformly across `model` and `program` callers.
    pub fn evaluate_transition(&self, _caller: ToolCallCaller) -> ToolCallState {
        match self.mode {
            ToolPermissionMode::AlwaysAllow => ToolCallState::Ready,
            ToolPermissionMode::AlwaysAsk => ToolCallState::AwaitingPermission,
            ToolPermissionMode::AlwaysDeny => ToolCallState::Completed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uniform_across_model_and_program_callers() {
        for mode in [
            ToolPermissionMode::AlwaysAllow,
            ToolPermissionMode::AlwaysAsk,
            ToolPermissionMode::AlwaysDeny,
        ] {
            let p = ToolPermission {
                mode,
                parameters: serde_json::json!({}),
            };
            assert_eq!(
                p.evaluate_transition(ToolCallCaller::Model),
                p.evaluate_transition(ToolCallCaller::Program)
            );
        }
        assert!(
            ToolPermission {
                mode: ToolPermissionMode::AlwaysDeny,
                parameters: serde_json::json!({})
            }
            .validate("tool_search")
            .is_err()
        );
    }
}
