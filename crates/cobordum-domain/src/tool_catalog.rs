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
            "Execute a shell command on an attached machine.",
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
                    "io_mode": {"type": "string", "enum": ["pipe","pty"]}
                }
            }),
        ),
        entry(
            "write_process",
            "Write input data to a running PTY process.",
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
                "properties": {"process_id": {"type": "string"}, "offset_byte": {"type": "integer", "minimum": 0}, "wait_ms": {"type": "integer", "minimum": 1, "maximum": 30000}}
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
                "properties": {"questions": {"type": "array", "minItems": 1}}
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
                "type": "object", "required": ["path", "args"], "properties": {"path": {"type": "string"}, "args": {"type": "array"}, "limit": {"type": "integer"}, "offset_line": {"type": "integer"}}
            }),
        ),
        entry(
            "storage_upload",
            "Upload a file from a machine into /artifacts or /memory.",
            true,
            false,
            Capability::FileTransfer,
            serde_json::json!({
                "type": "object", "required": ["path", "source"], "properties": {"path": {"type": "string"}, "source": {"type": "string"}, "machine_id": {"type": "string"}, "force": {"type": "boolean"}, "view": {"type": "boolean"}}
            }),
        ),
        entry(
            "storage_download",
            "Download a file from /artifacts or /memory onto a machine.",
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
            "List this agent's scheduled messages and cron schedules.",
            false,
            false,
            Capability::ScheduleManage,
            serde_json::json!({
                "type": "object", "properties": {}
            }),
        ),
        entry(
            "create_scheduled_message",
            "Schedule a one-time or recurring cron message for this agent.",
            false,
            false,
            Capability::ScheduleManage,
            serde_json::json!({
                "type": "object", "required": ["message"], "properties": {"message": {"type": "string"}, "timestamp": {"type": "string"}, "delay_seconds": {"type": "integer"}, "cron": {"type": "string"}, "timezone": {"type": "string"}}
            }),
        ),
        entry(
            "delete_scheduled_message",
            "Delete a scheduled message or cron schedule.",
            false,
            false,
            Capability::ScheduleManage,
            serde_json::json!({
                "type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}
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
        default_permission: ToolPermissionMode::AlwaysAllow,
        capability,
        input_schema,
    }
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
    builtin_tool_catalog()
        .into_iter()
        .find(|t| t.name == name)
        .map_or(Capability::CustomToolCall, |t| t.capability)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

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
