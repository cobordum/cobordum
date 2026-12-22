//! Optional Cobordum worker declarations share the agent permission schema.
//! They cannot introduce host, machine, network or integration capabilities.
use super::*;
use crate::agent_config::{ConfigToolType, ToolConfigEntry};

impl CompiledWorker {
    pub fn cobordum_tools(&self) -> DomainResult<Option<BTreeMap<String, ToolConfigEntry>>> {
        let Some(value) = self
            .extensions
            .get("x-cobordum")
            .and_then(|v| v.get("tools"))
        else {
            return Ok(None);
        };
        let invalid = |reason: &str| {
            DomainError::validation(format!("worker {} x-cobordum.tools: {reason}", self.name))
        };
        let tools: BTreeMap<String, ToolConfigEntry> =
            serde_json::from_value(value.clone()).map_err(|e| invalid(&e.to_string()))?;
        for (name, entry) in &tools {
            entry
                .validate_declaration(name)
                .map_err(|e| invalid(&e.message))?;
            if entry.deferred || entry.code_mode.is_some() {
                return Err(invalid("deferred tools and code mode are unsupported"));
            }
            if entry.tool_type == ConfigToolType::BuiltIn {
                let allowed = matches!(
                    name.as_str(),
                    "ask_question"
                        | "get_current_time"
                        | "storage_write"
                        | "storage_read"
                        | "storage_list"
                        | "storage_search"
                ) || (name == "skill" && !self.effective_skills.is_empty());
                if !allowed {
                    return Err(invalid(&format!("unsupported built-in '{name}'")));
                }
            }
        }
        Ok(Some(tools))
    }
}
