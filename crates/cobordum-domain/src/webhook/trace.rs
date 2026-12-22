//! One OTLP projection for both GET turn trace and background delivery.
//! Only operational attributes are exported, never prompts or tool arguments.
use super::*;
use crate::events::{AgentEvent, AgentEventKind, AgentEventPayload, ContentBlock};
fn otlp_str_attr(key: &str, val: impl Into<String>) -> serde_json::Value {
    serde_json::json!({ "key": key, "value": { "stringValue": val.into() } })
}

fn otlp_int_attr(key: &str, val: i64) -> serde_json::Value {
    serde_json::json!({ "key": key, "value": { "intValue": val.to_string() } })
}

/// Validated caller IDs from [W3C Trace Context](https://www.w3.org/TR/trace-context/).
/// Only the version 00 fields survive parsing. Unrecognized version extensions
/// are neither stored with inputs nor echoed in HTTP responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceParent {
    trace_id: u128,
    parent_id: u64,
    flags: u8,
}

impl TraceParent {
    pub fn parse(value: &str) -> Option<Self> {
        fn field(value: &str, width: usize) -> Option<&str> {
            (value.len() == width
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')))
            .then_some(value)
        }
        // A combined set of multiple headers cannot name a single caller.
        if value.contains(',') {
            return None;
        }
        let mut parts = value.splitn(5, '-');
        let version = field(parts.next()?, 2)?;
        let trace_id = u128::from_str_radix(field(parts.next()?, 32)?, 16).ok()?;
        let parent_id = u64::from_str_radix(field(parts.next()?, 16)?, 16).ok()?;
        let flags = u8::from_str_radix(field(parts.next()?, 2)?, 16).ok()?;
        if version == "ff"
            || (version == "00" && parts.next().is_some())
            || trace_id == 0
            || parent_id == 0
        {
            return None;
        }
        Some(Self {
            trace_id,
            parent_id,
            flags: if version == "00" { flags } else { flags & 1 },
        })
    }
}

impl std::fmt::Display for TraceParent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "00-{:032x}-{:016x}-{:02x}",
            self.trace_id, self.parent_id, self.flags
        )
    }
}

/// Preserve each generated ID as the turn grows. Skip the caller's slot
/// if its span ID happens to lie in the same range as our event ordinals.
fn span_id(base: u64, index: usize, parent: Option<TraceParent>) -> String {
    let index = index as u64;
    let skip = parent.is_some_and(|p| (base ^ p.parent_id) <= index);
    format!("{:016x}", base ^ (index + u64::from(skip)))
}

pub fn turn_trace(
    oid: PublicId,
    pid: PublicId,
    aid: PublicId,
    tid: PublicId,
    events: &[AgentEvent],
    parent: Option<TraceParent>,
) -> DomainResult<serde_json::Value> {
    if events.is_empty()
        || events.iter().any(|e| {
            e.org_id != oid || e.project_id != pid || e.agent_id != aid || e.turn_id != tid
        })
    {
        return Err(DomainError::not_found("turn not found in project"));
    }
    let trace_id = parent.map_or_else(
        || hex::encode(tid.uuid().as_bytes()),
        |p| format!("{:032x}", p.trace_id),
    );
    // UUIDv7 prefixes can repeat within a millisecond. Distinguish spans by
    // their position within this trace, preserving IDs as more events arrive.
    let root = (tid.uuid().as_u128() as u64) | (1 << 63);
    let root_span_id = span_id(root, 0, parent);

    // Map tool_call_id -> tool_name from ModelOutput content blocks so ToolResult spans carry `tool.name`.
    let mut tool_names_by_id: BTreeMap<String, String> = BTreeMap::new();
    for ev in events {
        if let AgentEventPayload::ModelOutput { content_blocks, .. } = &ev.payload {
            for blk in content_blocks {
                if let ContentBlock::ToolCall {
                    tool_call_id, name, ..
                } = blk
                {
                    tool_names_by_id.insert(tool_call_id.encode(), name.clone());
                }
            }
        }
    }

    let mut spans = Vec::with_capacity(events.len() + 1);
    let timestamp = |ev: &AgentEvent| ev.created_at.timestamp_nanos_opt().unwrap_or(0).max(0);
    let first = &events[0];
    let start_ns = timestamp(first);
    let end_ns = events.iter().map(timestamp).max().unwrap_or(start_ns);
    let (input_tokens, output_tokens) = events.iter().fold((0u64, 0u64), |(i, o), ev| {
        if let AgentEventPayload::ModelOutput {
            usage: Some(usage), ..
        } = &ev.payload
        {
            (
                i.saturating_add(usage.input_tokens_total),
                o.saturating_add(usage.output_tokens_total),
            )
        } else {
            (i, o)
        }
    });
    spans.push(serde_json::json!({
            "traceId": trace_id,
            "spanId": root_span_id,
            "name":"invoke_agent",
            "kind": 1,
            "startTimeUnixNano": start_ns.to_string(),
            "endTimeUnixNano": end_ns.to_string(),
            "attributes": [
                otlp_str_attr("gen_ai.operation.name","invoke_agent"),
                otlp_str_attr("gen_ai.agent.id",aid.encode()),
                otlp_int_attr("gen_ai.usage.input_tokens",i64::try_from(input_tokens).unwrap_or(i64::MAX)),
                otlp_int_attr("gen_ai.usage.output_tokens",i64::try_from(output_tokens).unwrap_or(i64::MAX)),
                otlp_int_attr("cobordum.turn.latency_ms",(end_ns-start_ns)/1_000_000),
                otlp_str_attr("cobordum.org.id", oid.encode()),
                otlp_str_attr("cobordum.project.id", pid.encode()),
                otlp_str_attr("cobordum.agent.id", aid.encode()),
                otlp_str_attr("cobordum.turn.id", tid.encode()),
                otlp_int_attr("cobordum.turn.sequence", first.turn_sequence),
            ],
        }));

    if let Some(parent) = parent {
        spans[0]["parentSpanId"] = format!("{:016x}", parent.parent_id).into();
    }

    let mut previous = start_ns;
    for (idx, ev) in events.iter().enumerate() {
        let start_ns = previous;
        let end_ns = timestamp(ev).max(previous);
        previous = end_ns;
        let mut attrs = vec![
            otlp_str_attr("cobordum.event.id", ev.id.encode()),
            otlp_str_attr("cobordum.event.kind", format!("{:?}", ev.event_kind)),
            otlp_int_attr("cobordum.event.sequence", ev.sequence),
            otlp_str_attr("cobordum.agent.id", ev.agent_id.encode()),
        ];

        let span_name = match &ev.payload {
            AgentEventPayload::AgentInput {
                agent_input_id,
                input_kind,
                ..
            } => {
                attrs.push(otlp_str_attr("cobordum.input.id", agent_input_id.encode()));
                attrs.push(otlp_str_attr(
                    "cobordum.input.kind",
                    format!("{input_kind:?}"),
                ));
                "agent.input".to_owned()
            }
            AgentEventPayload::ModelOutput {
                stop_reason,
                content_blocks,
                usage,
                ..
            } => {
                attrs.push(otlp_str_attr("gen_ai.operation.name", "chat"));
                attrs.push(otlp_str_attr(
                    "gen_ai.response.finish_reason",
                    format!("{stop_reason:?}"),
                ));
                if let Some(u) = usage {
                    attrs.push(otlp_int_attr(
                        "gen_ai.usage.input_tokens",
                        i64::try_from(u.input_tokens_total).unwrap_or(i64::MAX),
                    ));
                    attrs.push(otlp_int_attr(
                        "gen_ai.usage.output_tokens",
                        i64::try_from(u.output_tokens_total).unwrap_or(i64::MAX),
                    ));
                    if let Some(cr) = u.cache_read_input_tokens {
                        attrs.push(otlp_int_attr(
                            "gen_ai.usage.cache_read_input_tokens",
                            i64::try_from(cr).unwrap_or(i64::MAX),
                        ));
                    }
                    if let Some(cw) = u.cache_write_input_tokens {
                        attrs.push(otlp_int_attr(
                            "gen_ai.usage.cache_creation_input_tokens",
                            i64::try_from(cw).unwrap_or(i64::MAX),
                        ));
                    }
                }
                let called_tools: Vec<&str> = content_blocks
                    .iter()
                    .filter_map(|b| match b {
                        ContentBlock::ToolCall { name, .. } => Some(name.as_str()),
                        _ => None,
                    })
                    .collect();
                if let Some(first_tool) = called_tools.first() {
                    attrs.push(otlp_str_attr("tool.name", *first_tool));
                }
                "chat".to_owned()
            }
            AgentEventPayload::ToolResult {
                tool_call_id,
                outcome,
                ..
            } => {
                let tc_enc = tool_call_id.encode();
                attrs.push(otlp_str_attr("gen_ai.operation.name", "execute_tool"));
                attrs.push(otlp_str_attr("tool.call_id", tc_enc.clone()));
                attrs.push(otlp_str_attr("tool.outcome", format!("{outcome:?}")));
                if let Some(tname) = tool_names_by_id.get(&tc_enc) {
                    attrs.push(otlp_str_attr("tool.name", tname.clone()));
                }
                "execute_tool".to_owned()
            }
            AgentEventPayload::ContextCheckpoint {
                summarized_through_event_sequence,
                ..
            } => {
                attrs.push(otlp_int_attr(
                    "cobordum.checkpoint.through_sequence",
                    *summarized_through_event_sequence,
                ));
                "context.checkpoint".to_owned()
            }
        };

        spans.push(serde_json::json!({
            "traceId": trace_id,
            "spanId":span_id(root, idx + 1, parent),
            "parentSpanId": root_span_id,
            "name": span_name,
            "kind": match ev.event_kind {
                AgentEventKind::ModelOutput => 3, // CLIENT
                _ => 1, // INTERNAL
            },
            "startTimeUnixNano": start_ns.to_string(),
            "endTimeUnixNano": end_ns.to_string(),
            "attributes": attrs,
        }));
    }

    Ok(serde_json::json!({
        "resourceSpans": [{
            "resource": {"attributes": [
                otlp_str_attr("service.name", "cobordum"),
                otlp_str_attr("service.version", env!("CARGO_PKG_VERSION")),
                otlp_str_attr("cobordum.org_id",oid.encode()),
                otlp_str_attr("cobordum.project_id",pid.encode()),
                otlp_str_attr("cobordum.agent_id",aid.encode()),
            ]},
            "scopeSpans": [{
                "scope": {"name": "cobordum.agent.runtime"},
                "spans": spans,
            }]
        }]
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const VALID: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    #[test]
    fn traceparent_requires_lowercase_fixed_width_nonzero_ids() {
        assert_eq!(
            TraceParent::parse(VALID).map(|p| p.to_string()).as_deref(),
            Some(VALID)
        );
        for index in 0..VALID.len() {
            assert!(TraceParent::parse(&VALID[..index]).is_none());
            let mut corrupted = VALID.to_owned();
            corrupted.replace_range(index..=index, "x");
            assert!(TraceParent::parse(&corrupted).is_none());
        }
        for value in [
            VALID.to_uppercase(),
            format!("{VALID}-extension"),
            VALID.replacen("00-", "ff-", 1),
            VALID.replace(&VALID[3..35], &"0".repeat(32)),
            VALID.replace(&VALID[36..52], &"0".repeat(16)),
            format!("{VALID},{VALID}"),
        ] {
            assert!(TraceParent::parse(&value).is_none());
        }
        let future = format!("05-{}-ff-extension", &VALID[3..52]);
        assert_eq!(TraceParent::parse(&future), TraceParent::parse(VALID));
    }

    #[test]
    fn caller_and_generated_span_ids_are_disjoint_and_stable() {
        let base = 0x8000000000000000;
        for i in 0..64 {
            let parent = TraceParent {
                trace_id: 1,
                parent_id: base ^ i,
                flags: 1,
            };
            let ids: BTreeSet<_> = (0..63).map(|k| span_id(base, k, Some(parent))).collect();
            assert_eq!(ids.len(), 63);
            assert!(!ids.contains(&format!("{:016x}", parent.parent_id)));
            assert!(!ids.contains("0000000000000000"));
        }
    }
}
