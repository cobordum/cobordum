//! Compare opening selection, JSON token estimates and MCP discovery with
//! independent expressions from model_history.smt2.
use super::row;
use cobordum_domain::{
    agent_config::{McpServerConfig, McpToolOverride},
    compaction::{estimate_text_tokens, protected_opening_sequence},
    events::{AgentEvent, AgentEventKind, AgentEventPayload},
    execution::{AgentInputKind, ToolCallOutcome},
    public_id::{IdKind, PublicId},
};
use std::collections::BTreeMap;

fn history_event(agent: PublicId, sequence: i64, kind: &str) -> AgentEvent {
    let mut event = AgentEvent {
        id: PublicId::new(IdKind::AgentEvent),
        org_id: PublicId::new(IdKind::Organization),
        project_id: PublicId::new(IdKind::Project),
        agent_id: agent,
        agent_profile_id: None,
        parent_agent_id: None,
        root_agent_id: agent,
        turn_id: PublicId::new(IdKind::AgentTurn),
        turn_sequence: sequence,
        is_opening_event: matches!(kind, "Prompt" | "Response"),
        sequence,
        event_kind: AgentEventKind::AgentInput,
        created_at: chrono::Utc::now(),
        payload: AgentEventPayload::AgentInput {
            agent_input_id: PublicId::new(IdKind::AgentInput),
            input_kind: match kind {
                "Response" => AgentInputKind::InteractionResponse,
                "Control" => AgentInputKind::Control,
                "Edit" => AgentInputKind::ConfigChange,
                _ => AgentInputKind::Content,
            },
            actor_id: None,
            input_idempotency_key: None,
            control_type: None,
            interaction_id: None,
            agent_config_id: None,
            content_blocks: vec![],
        },
    };
    if kind == "Result" {
        event.event_kind = AgentEventKind::ToolResult;
        event.payload = AgentEventPayload::ToolResult {
            tool_call_id: PublicId::new(IdKind::ToolCall),
            outcome: ToolCallOutcome::Succeeded,
            content_blocks: vec![],
        };
    }
    event
}

pub(super) fn cases() {
    let kinds = [
        "Prompt", "Steering", "Response", "Control", "Edit", "Result",
    ];
    let agent = PublicId::new(IdKind::Agent);
    for a in kinds {
        for b in kinds {
            for c in kinds {
                let events = [
                    history_event(agent, 1, a),
                    history_event(agent, 2, b),
                    history_event(agent, 3, c),
                ];
                for marker in 0..=4 {
                    let actual = protected_opening_sequence(&events, marker);
                    row(
                        12,
                        "history_opening",
                        format!("(= (opening-three {marker} {a} {b} {c}) {actual})"),
                    );
                }
            }
        }
    }

    for plain in 0..4 {
        for quote in 0..3 {
            for control in 0..3 {
                for emoji in 0..3 {
                    for cjk in 0..3 {
                        let text = "a".repeat(plain)
                            + &"\"".repeat(quote)
                            + &"\u{1}".repeat(control)
                            + &"🪐".repeat(emoji)
                            + &"漢".repeat(cjk);
                        let Ok(encoded) = serde_json::to_string(&text) else {
                            unreachable!("a string is valid JSON");
                        };
                        let actual = estimate_text_tokens(&encoded);
                        row(
                            12,
                            "history_cost",
                            format!(
                                "(= (json-estimate {plain} {quote} {control} {emoji} {cjk}) {actual})"
                            ),
                        );
                    }
                }
            }
        }
    }

    let flags = [
        (None, "Inherit"),
        (Some(true), "Enabled"),
        (Some(false), "Disabled"),
    ];
    for (default_enabled, server) in flags {
        for deferred in [false, true] {
            for (enabled, tool) in flags {
                for (override_defer, override_label) in flags {
                    let config = McpServerConfig {
                        url: "https://example.invalid".to_owned(),
                        auth: None,
                        default_enabled,
                        permission: None,
                        deferred,
                        code_mode: None,
                        tools: BTreeMap::from([(
                            "lookup".to_owned(),
                            McpToolOverride {
                                enabled,
                                permission: None,
                                deferred: override_defer,
                                code_mode: None,
                            },
                        )]),
                    };
                    for search in [false, true] {
                        let actual = config.has_enabled_tools(search);
                        row(
                            12,
                            "mcp_discovery",
                            format!(
                                "(= (discover {server} {deferred} {tool} {override_label} {search}) {actual})"
                            ),
                        );
                    }
                }
            }
        }
    }
}
