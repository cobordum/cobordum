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

impl ToolPermissionMode {
    pub const ALL: [Self; 3] = [Self::AlwaysAllow, Self::AlwaysAsk, Self::AlwaysDeny];
    pub const DEFAULT: Self = Self::AlwaysAllow;
    pub const MCP_DEFAULT: Self = Self::AlwaysAsk;

    /// A disabled call or a blocking guardrail ends in denial. Approval
    /// requirements can strengthen an allow decision, never weaken a denial.
    pub const fn initial_state(
        self,
        _caller: ToolCallCaller,
        allowed: bool,
        require_approval: bool,
    ) -> ToolCallState {
        if !allowed || matches!(self, Self::AlwaysDeny) {
            ToolCallState::Completed
        } else if require_approval || matches!(self, Self::AlwaysAsk) {
            ToolCallState::AwaitingPermission
        } else {
            ToolCallState::Ready
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
            mode: ToolPermissionMode::DEFAULT,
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
    pub fn evaluate_transition(&self, caller: ToolCallCaller) -> ToolCallState {
        self.mode.initial_state(caller, true, false)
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
