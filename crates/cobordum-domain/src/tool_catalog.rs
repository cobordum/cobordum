use crate::permission::ToolPermissionMode;
use crate::sandbox_contract::Capability;
use serde::{Deserialize, Serialize};

pub const MACHINE_TOOL_NAMES: [&str; 10] = [
    "run_command",
    "write_process",
    "read_process",
    "stop_process",
    "watch_process",
    "list_processes",
    "list_machines",
    "inspect_machine",
    "storage_upload",
    "storage_download",
];

pub const MACHINE_POOL_TOOL_NAMES: [&str; 2] = ["create_machine", "delete_machine"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCatalogEntry {
    pub name: &'static str,
    pub description: &'static str,
    pub implicit: bool,
    pub code_mode: bool,
    pub default_permission: ToolPermissionMode,
    pub capability: Capability,
    pub input_schema: serde_json::Value,
}

/// Complete catalog of all 33 Cobordum static built-in tools.
pub fn builtin_tool_catalog() -> Vec<ToolCatalogEntry> {
    vec![
        entry(
            "run_command",
            "Execute a shell command on an attached machine. Its standard input stays open, so give commands their input files or redirect from /dev/null.",
            true,
            false,
            Capability::ShellExec,
            serde_json::json!({
                "type": "object", "required": ["command"],
                "properties": {
                    "command": {"type": "string"},
                    "machine_id": {"type": "string"},
                    "shell": {"type": "string", "enum": ["default","sh","bash","zsh","pwsh","powershell","cmd"]},
                    "cwd": {"type": "string"},
                    "wait_ms": {"type": "integer", "minimum": 0, "maximum": 30000},
                    "io_mode": {"type": "string", "enum": ["pipe"]}
                }
            }),
        ),
        entry(
            "write_process",
            "Write UTF-8 data to the standard input of a running daemon process.",
            true,
            false,
            Capability::ProcessControl,
            serde_json::json!({
                "type": "object", "required": ["process_id", "data"],
                "properties": {"process_id": {"type": "string"}, "data": {"type": "string"}}
            }),
        ),
        entry(
            "read_process",
            "Read output bytes from a running or exited process.",
            true,
            false,
            Capability::ProcessControl,
            serde_json::json!({
                "type": "object", "required": ["process_id"],
                "properties": {"process_id": {"type": "string"}, "offset_byte": {"type": "integer", "minimum": 0}, "wait_ms": {"type": "integer", "minimum": 0, "maximum": 30000}}
            }),
        ),
        entry(
            "watch_process",
            "Watch process output matching a regex pattern.",
            true,
            false,
            Capability::ProcessControl,
            serde_json::json!({
                "type": "object", "required": ["process_id"],
                "properties": {"process_id": {"type": "string"}, "pattern": {"type": "string"}, "timeout_seconds": {"type": "integer", "minimum": 0, "maximum": 3600}, "offset_byte": {"type": "integer", "minimum": 0}}
            }),
        ),
        entry(
            "stop_process",
            "Interrupt or terminate a running process.",
            true,
            false,
            Capability::ProcessControl,
            serde_json::json!({
                "type": "object", "required": ["process_id", "mode"],
                "properties": {"process_id": {"type": "string"}, "mode": {"type": "string", "enum": ["interrupt","terminate"]}}
            }),
        ),
        entry(
            "list_processes",
            "List processes started by this agent.",
            true,
            false,
            Capability::ProcessControl,
            serde_json::json!({"type": "object", "properties": {}}),
        ),
        entry(
            "create_machine",
            "Provision a new sandbox machine from an attached pool.",
            true,
            false,
            Capability::MachineLifecycle,
            serde_json::json!({
                "type": "object", "properties": {"machine_pool_id": {"type": "string"}, "cpu": {"type": "integer"}, "memory_mb": {"type": "integer"}}
            }),
        ),
        entry(
            "delete_machine",
            "Delete a pool-provisioned machine.",
            true,
            false,
            Capability::MachineLifecycle,
            serde_json::json!({
                "type": "object", "required": ["machine_id"], "properties": {"machine_id": {"type": "string"}}
            }),
        ),
        entry(
            "list_machines",
            "List machines attached to this agent.",
            true,
            false,
            Capability::MachineLifecycle,
            serde_json::json!({
                "type": "object", "properties": {"offset": {"type": "integer"}, "limit": {"type": "integer"}}
            }),
        ),
        entry(
            "inspect_machine",
            "Inspect metadata and status of an attached machine.",
            true,
            false,
            Capability::MachineLifecycle,
            serde_json::json!({
                "type": "object", "properties": {"machine_id": {"type": "string"}}
            }),
        ),
        entry(
            "list_github_repositories",
            "List GitHub repositories granted to this agent.",
            true,
            false,
            Capability::IntegrationRead,
            serde_json::json!({
                "type": "object", "properties": {"offset": {"type": "integer"}, "limit": {"type": "integer"}}
            }),
        ),
        entry(
            "ask_question",
            "Ask a human operator one or more structured questions.",
            false,
            false,
            Capability::HumanInteraction,
            serde_json::json!({
                "type": "object", "required": ["questions"],
                "properties": {"questions": {"type": "array", "minItems": 1, "items": {
                    "type": "object", "required": ["prompt"],
                    "properties": {
                        "prompt": {"type": "string"},
                        "multiple": {"type": "boolean", "description": "Allow more than one choice."},
                        "options": {"type": "array", "description": "Suggested answers. A free-text answer is always possible.", "items": {
                            "type": "object", "required": ["label"], "properties": {"label": {"type": "string"}}
                        }}
                    }
                }}}
            }),
        ),
        entry(
            "web_search",
            "Search the web for up-to-date information.",
            false,
            true,
            Capability::WebRead,
            serde_json::json!({
                "type": "object", "required": ["query"],
                "properties": {"query": {"type": "string"}, "num_results": {"type": "integer", "minimum": 1, "maximum": 20}, "recency": {"type": "string"}, "domains": {"type": "array"}}
            }),
        ),
        entry(
            "web_fetch",
            "Fetch and extract readable content from an HTTP/HTTPS URL.",
            false,
            true,
            Capability::WebRead,
            serde_json::json!({
                "type": "object", "required": ["url"],
                "properties": {"url": {"type": "string"}, "format": {"type": "string", "enum": ["markdown","text"]}, "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 120}}
            }),
        ),
        entry(
            "storage_list",
            "List files in /memory or /artifacts.",
            true,
            true,
            Capability::MemoryRead,
            serde_json::json!({
                "type": "object", "required": ["pattern"], "properties": {"pattern": {"type": "string"}, "offset": {"type": "integer"}, "limit": {"type": "integer"}}
            }),
        ),
        entry(
            "storage_read",
            "Read lines or characters from /memory or /artifacts.",
            true,
            true,
            Capability::MemoryRead,
            serde_json::json!({
                "type": "object", "required": ["path"], "properties": {"path": {"type": "string"}, "offset_line": {"type": "integer"}, "limit_lines": {"type": "integer"}, "offset_char": {"type": "integer"}, "limit_chars": {"type": "integer"}}
            }),
        ),
        entry(
            "storage_write",
            "Write or script-edit a file in a writable /memory store.",
            true,
            false,
            Capability::MemoryWrite,
            serde_json::json!({
                "type": "object", "required": ["path"], "properties": {"path": {"type": "string"}, "content": {"type": "string"}, "script": {"type": "string"}, "append": {"type": "boolean"}, "force": {"type": "boolean"}}
            }),
        ),
        entry(
            "storage_search",
            "Search /memory or /artifacts using regex patterns.",
            true,
            true,
            Capability::MemoryRead,
            serde_json::json!({
                "type": "object", "required": ["path", "args"], "properties": {
                    "path": {"type": "string", "description": "/memory, /memory/<store>, one file or directory in a store, /artifacts, or /artifacts/<id>."},
                    "args": {"type": "array", "description": "The regex pattern. Add \"-i\" to ignore case."},
                    "limit": {"type": "integer"},
                    "offset_line": {"type": "integer", "description": "First line to search in every file."}
                }
            }),
        ),
        entry(
            "storage_upload",
            "Unavailable until the daemon implements scoped file uploads.",
            true,
            false,
            Capability::FileTransfer,
            serde_json::json!({
                "type": "object", "required": ["path", "source"], "properties": {"path": {"type": "string"}, "source": {"type": "string"}, "machine_id": {"type": "string"}, "force": {"type": "boolean"}, "view": {"type": "boolean"}}
            }),
        ),
        entry(
            "storage_download",
            "Unavailable until the daemon implements scoped file downloads.",
            true,
            false,
            Capability::FileTransfer,
            serde_json::json!({
                "type": "object", "required": ["path", "destination"], "properties": {"path": {"type": "string"}, "destination": {"type": "string"}, "machine_id": {"type": "string"}}
            }),
        ),
        entry(
            "skill",
            "Load a skill's SKILL.md instructions and sync supporting files.",
            true,
            false,
            Capability::MemoryRead,
            serde_json::json!({
                "type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}
            }),
        ),
        entry(
            "spawn_agent",
            "Spawn a subagent with a fresh context for a task.",
            true,
            false,
            Capability::SubagentControl,
            serde_json::json!({
                "type": "object", "required": ["agent", "task"], "properties": {"agent": {"type": "string"}, "task": {"type": "string"}, "name": {"type": "string"}}
            }),
        ),
        entry(
            "read_agent",
            "Read turns and events from a subagent or peer agent.",
            true,
            false,
            Capability::SubagentControl,
            serde_json::json!({
                "type": "object", "required": ["agent_id"], "properties": {"agent_id": {"type": "string"}, "turn_id": {"type": "string"}, "limit": {"type": "integer"}, "wait_ms": {"type": "integer", "minimum": 0, "maximum": 30000}}
            }),
        ),
        entry(
            "send_agent_message",
            "Send a message to a subagent or peer agent.",
            true,
            false,
            Capability::SubagentControl,
            serde_json::json!({
                "type": "object", "required": ["agent_id", "message"], "properties": {"agent_id": {"type": "string"}, "message": {"type": "string"}}
            }),
        ),
        entry(
            "stop_agent",
            "Cancel or archive a subagent.",
            true,
            false,
            Capability::SubagentControl,
            serde_json::json!({
                "type": "object", "required": ["agent_id"], "properties": {"agent_id": {"type": "string"}, "archive": {"type": "boolean"}}
            }),
        ),
        entry(
            "list_agents",
            "List subagents and peer agents visible to this agent.",
            true,
            false,
            Capability::SubagentControl,
            serde_json::json!({
                "type": "object", "properties": {"relation": {"type": "string", "enum": ["all","subagent","peer"]}, "cursor": {"type": "string"}, "limit": {"type": "integer"}}
            }),
        ),
        entry(
            "tool_search",
            "Search deferred tools by regular expression.",
            true,
            false,
            Capability::MemoryRead,
            serde_json::json!({
                "type": "object", "required": ["pattern"], "properties": {"pattern": {"type": "string"}, "max_results": {"type": "integer", "minimum": 1, "maximum": 50}}
            }),
        ),
        entry(
            "get_current_time",
            "Get the current UTC timestamp, unix seconds, and weekday.",
            false,
            false,
            Capability::TimeRead,
            serde_json::json!({
                "type": "object", "properties": {}
            }),
        ),
        entry(
            "list_scheduled_messages",
            "List reminders and recurring schedules this agent created.",
            false,
            false,
            Capability::ScheduleManage,
            serde_json::json!({
                "type": "object", "properties": {}, "additionalProperties": false
            }),
        ),
        entry(
            "create_scheduled_message",
            "Choose timestamp (RFC3339), delay_seconds or cron for this agent. Only cron accepts a timezone.",
            false,
            false,
            Capability::ScheduleManage,
            serde_json::json!({
                "type": "object", "required": ["message"], "additionalProperties": false,
                "properties": {
                    "message": {"type": "string", "minLength":1},
                    "timestamp": {"type": "string","format":"date-time"},
                    "delay_seconds": {"type": "integer","minimum":1,"maximum":crate::cron::MAX_SELF_DELAY_SECONDS},
                    "cron": {"type": "string","maxLength":256}, "timezone": {"type": "string","maxLength":64}
                },
                "oneOf":[{"required":["timestamp"]},{"required":["delay_seconds"]},{"required":["cron"]}],
                "dependentRequired":{"timezone":["cron"]}
            }),
        ),
        entry(
            "delete_scheduled_message",
            "Cancel a pending reminder or recurring schedule this agent created.",
            false,
            false,
            Capability::ScheduleManage,
            serde_json::json!({
                "type": "object", "required": ["id"], "additionalProperties": false, "properties": {"id": {"type": "string"}}
            }),
        ),
        entry(
            "list_interaction_handlers",
            "List eligible human interaction routing handlers.",
            false,
            false,
            Capability::HumanInteraction,
            serde_json::json!({
                "type": "object", "properties": {"offset": {"type": "integer"}, "limit": {"type": "integer"}}
            }),
        ),
        entry(
            "set_interaction_handler",
            "Set the active human interaction routing handler.",
            false,
            false,
            Capability::HumanInteraction,
            serde_json::json!({
                "type": "object", "properties": {"handler": {"type": ["string", "null"]}, "args": {"type": "object"}, "auto_select": {"type": "boolean"}}
            }),
        ),
    ]
}

fn entry(
    name: &'static str,
    description: &'static str,
    implicit: bool,
    code_mode: bool,
    capability: Capability,
    input_schema: serde_json::Value,
) -> ToolCatalogEntry {
    ToolCatalogEntry {
        name,
        description,
        implicit,
        code_mode,
        default_permission: ToolPermissionMode::DEFAULT,
        capability,
        input_schema,
    }
}

/// Reuse immutable schemas across turns, lookups and catalog requests.
pub fn builtin_tools() -> &'static [ToolCatalogEntry] {
    static BUILTINS: std::sync::LazyLock<Vec<ToolCatalogEntry>> =
        std::sync::LazyLock::new(builtin_tool_catalog);
    &BUILTINS
}

pub fn builtin_tool(name: &str) -> Option<&'static ToolCatalogEntry> {
    builtin_tools().iter().find(|t| t.name == name)
}

/// A metric label for any tool name. The model chooses names and metric series
/// are never freed, so only names from the catalog are used as they are.
pub fn tool_metric_label(name: &str) -> &'static str {
    if name.starts_with("mcp__") {
        return "mcp";
    }
    if name.starts_with("int__") {
        return "integration";
    }
    builtin_tool(name).map_or("other", |tool| tool.name)
}

/// Maps any tool name (built-in, MCP, integration, or custom) to its Dual-Sandbox Capability.
pub fn capability_for_tool(name: &str) -> Capability {
    if name.starts_with("mcp__") {
        return Capability::McpCall;
    }
    if let Some(rest) = name.strip_prefix("int__") {
        if rest.ends_with("__read") || rest.ends_with("__list_attached_pull_requests") {
            return Capability::IntegrationRead;
        }
        return Capability::IntegrationWrite;
    }
    builtin_tool(name).map_or(Capability::CustomToolCall, |t| t.capability)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn metric_labels_come_only_from_the_catalog() {
        for (name, label) in [
            ("web_fetch", "web_fetch"),
            ("mcp__server__any", "mcp"),
            ("int__slack__read", "integration"),
            ("t_8213", "other"),
        ] {
            assert_eq!(tool_metric_label(name), label);
        }
    }

    #[test]
    fn contains_all_33_builtin_tools() {
        let cat = builtin_tool_catalog();
        assert_eq!(cat.len(), 33);
        let read_agent = cat.iter().find(|t| t.name == "read_agent").unwrap();
        assert_eq!(
            read_agent.input_schema["properties"]["wait_ms"],
            serde_json::json!({"type": "integer", "minimum": 0, "maximum": 30000})
        );
    }
}
