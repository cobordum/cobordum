//! Byte-bounded NDJSON and SSE decoders. Only protocol terminal events end
//! a successful stream, a transport EOF cannot complete an outstanding call.
use super::protocol::{
    Draft, PendingCall, billed, calls_in, chat_choice, chat_reason, messages_reason, ollama_usage,
    reject_provider_error, responses_snapshot, responses_usage, string, upstream,
};
use super::*;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

async fn lines(
    mut response: reqwest::Response,
    label: &str,
    mut on_line: impl FnMut(&str) -> DomainResult<bool>,
) -> DomainResult<()> {
    let mut total = 0usize;
    let mut pending = Vec::new();
    let mut process = |line: &[u8]| {
        let line = std::str::from_utf8(line)
            .map_err(|_| upstream(format!("{label} stream contains invalid UTF-8")))?;
        on_line(line.trim_end_matches(['\r', '\n']))
    };
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| upstream(e.to_string()))?
    {
        total = total.saturating_add(chunk.len());
        if total > MAX_MODEL_RESPONSE_BYTES {
            return Err(upstream(format!(
                "model stream exceeded {MAX_MODEL_RESPONSE_BYTES} byte cap"
            )));
        }
        // Only scan new bytes, even if a single large event spans many chunks.
        for part in chunk.split_inclusive(|b| *b == b'\n') {
            pending.extend_from_slice(part);
            if part.ends_with(b"\n") {
                if !process(&pending)? {
                    return Ok(());
                }
                pending.clear();
            }
        }
    }
    // Some compatible servers omit the newline after the final marker.
    if (!pending.is_empty() && !process(&pending)?) || !process(&[])? {
        return Ok(());
    }
    Err(upstream(format!(
        "{label} stream ended before its terminal event"
    )))
}

fn parse_event(payload: &str, label: &str) -> DomainResult<Value> {
    let event = serde_json::from_str(payload)
        .map_err(|e| upstream(format!("{label} stream JSON error: {e}")))?;
    reject_provider_error(&event, label)?;
    Ok(event)
}

async fn sse(
    response: reqwest::Response,
    label: &str,
    chat: bool,
    mut on_event: impl FnMut(Value) -> DomainResult<bool>,
) -> DomainResult<()> {
    let mut data = String::new();
    let mut event_type = String::new();
    lines(response, label, |line| {
        if let Some(value) = line.strip_prefix("event:") {
            event_type.clear();
            event_type.push_str(value.trim());
        } else if let Some(value) = line.strip_prefix("data:") {
            if !data.is_empty() {
                data.push('\n');
            }
            data.push_str(value.strip_prefix(' ').unwrap_or(value));
        } else if line.is_empty() {
            if event_type == "error" && (data.is_empty() || data.trim() == "[DONE]") {
                return Err(upstream(format!("{label} stream error")));
            }
            if data.is_empty() {
                event_type.clear();
                return Ok(true);
            }
            if data.trim() == "[DONE]" {
                if chat {
                    return Ok(false);
                }
                return Err(upstream(format!("{label} received premature [DONE]")));
            }
            let mut event = parse_event(&data, label)?;
            if !event_type.is_empty() && event_type != "message" {
                if event["type"]
                    .as_str()
                    .is_some_and(|kind| kind != event_type)
                {
                    return Err(upstream(format!("{label} conflicting SSE event types")));
                }
                event["type"] = Value::from(std::mem::take(&mut event_type));
                reject_provider_error(&event, label)?;
            }
            event_type.clear();
            data.clear();
            return on_event(event);
        }
        Ok(true)
    })
    .await
}

fn index(value: &Value) -> DomainResult<usize> {
    value
        .as_u64()
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| upstream("missing or invalid stream block index"))
}

pub(super) async fn parse_ollama_ndjson_stream(
    response: reqwest::Response,
    req: &ModelInvokeRequest,
) -> DomainResult<ModelInvokeResponse> {
    let mut draft = Draft::default();
    let mut stop = None;
    let mut saw_message = false;
    lines(response, "ollama", |line| {
        if line.trim().is_empty() {
            return Ok(true);
        }
        let chunk = parse_event(line, "ollama")?;
        draft.observe(&chunk);
        if let Some(message) = chunk.get("message") {
            draft.ollama_message(message)?;
            saw_message = true;
        }
        if chunk["done"] == true {
            let reason = draft.ollama_stop(&chunk);
            stop = Some(reason.map_err(|e| billed(e, ollama_usage(&chunk)))?);
            return Ok(false);
        }
        Ok(true)
    })
    .await?;
    if !saw_message {
        return Err(upstream("ollama stream missing message"));
    }
    draft.finish(
        req,
        stop.ok_or_else(|| upstream("missing ollama done=true"))?,
    )
}

pub(super) async fn parse_openai_chat_sse_stream(
    response: reqwest::Response,
    req: &ModelInvokeRequest,
) -> DomainResult<ModelInvokeResponse> {
    let mut draft = Draft::default();
    let mut reason = None;
    sse(response, "openai-chat", true, |chunk| {
        draft.observe(&chunk);
        if !chunk["usage"].is_null() {
            draft.usage = parse_openai_chat_usage(chunk.get("usage"));
        }
        let Some(choice) = chat_choice(&chunk)? else {
            return Ok(true);
        };
        let delta = &choice["delta"];
        let finish = &choice["finish_reason"];
        if let Some((ended, _)) = &reason {
            // OpenRouter repeats the choice without content next to the usage.
            let empty = ["content", "reasoning", "reasoning_content", "refusal"]
                .iter()
                .all(|name| delta[name].is_null() || delta[name] == "");
            if empty && calls_in(delta)?.is_empty() && (finish.is_null() || finish == ended) {
                return Ok(true);
            }
            return Err(upstream("chat choice after finish_reason"));
        }
        if !finish.is_null() {
            // The usage follows, even if the reason is unsupported.
            reason = Some((finish.clone(), chat_reason(finish.as_str())));
        }
        draft.chat_content(delta);
        for tc in calls_in(delta)? {
            let idx = index(&tc["index"])?;
            let call = draft.call(idx);
            if let Some(id) = tc["id"].as_str().filter(|s| !s.is_empty()) {
                if !call.id.is_empty() && call.id != id {
                    return Err(upstream("conflicting chat tool IDs for one index"));
                }
                if call.id.is_empty() {
                    call.id = id.to_owned();
                }
            }
            let function = &tc["function"];
            if let Some(name) = function["name"].as_str() {
                call.name.push_str(name);
            }
            if let Some(part) = function.get("arguments") {
                call.append(part)?;
            }
        }
        Ok(true)
    })
    .await?;
    let usage = draft.usage.clone();
    reason
        .map_or_else(
            || Err(upstream("chat stream missing finish_reason")),
            |(_, reason)| reason,
        )
        .and_then(|reason| draft.finish(req, reason))
        .map_err(|e| billed(e, usage))
}

pub(super) async fn parse_anthropic_sse_stream(
    response: reqwest::Response,
    req: &ModelInvokeRequest,
) -> DomainResult<ModelInvokeResponse> {
    let mut draft = Draft::default();
    let mut started = false;
    let mut reason = None;
    let mut active = BTreeMap::new();
    let mut seen = BTreeSet::new();
    sse(response, "anthropic", false, |event| {
        match event["type"].as_str() {
            Some("message_start") => {
                if started || !event["message"].is_object() {
                    return Err(upstream("invalid message_start"));
                }
                started = true;
                draft.observe(&event["message"]);
                apply_messages_usage(&mut draft.usage, &event["message"]["usage"]);
            }
            Some("content_block_start") => {
                let idx = index(&event["index"])?;
                if !started || reason.is_some() || !seen.insert(idx) {
                    return Err(upstream("unexpected or repeated content block"));
                }
                let block = &event["content_block"];
                let kind = string(&block["type"]);
                active.insert(idx, kind.to_owned());
                match kind {
                    "text" => draft.text(&block["text"]),
                    "thinking" => draft.thinking(&block["thinking"], true),
                    "tool_use" => {
                        *draft.call(idx) =
                            PendingCall::new(&block["id"], &block["name"], &block["input"]);
                    }
                    _ => {}
                }
            }
            Some("content_block_delta") => {
                if reason.is_some() {
                    return Err(upstream("content delta after messages stop_reason"));
                }
                let idx = index(&event["index"])?;
                let kind = active
                    .get(&idx)
                    .ok_or_else(|| upstream("delta outside content block"))?;
                let delta = &event["delta"];
                match (kind.as_str(), string(&delta["type"])) {
                    ("text", "text_delta") => draft.text(&delta["text"]),
                    ("thinking", "thinking_delta") => draft.thinking(&delta["thinking"], false),
                    ("tool_use", "input_json_delta") => {
                        draft
                            .calls
                            .get_mut(&idx)
                            .ok_or_else(|| upstream("missing tool block"))?
                            .append(&delta["partial_json"])?;
                    }
                    (_, "text_delta" | "thinking_delta" | "input_json_delta") => {
                        return Err(upstream("delta does not match content block"));
                    }
                    _ => {}
                }
            }
            Some("content_block_stop") => {
                let idx = index(&event["index"])?;
                if active.remove(&idx).is_none() {
                    return Err(upstream("unexpected content_block_stop"));
                }
            }
            Some("message_delta") => {
                if !started {
                    return Err(upstream("message_delta before message_start"));
                }
                if !event["delta"]["stop_reason"].is_null() {
                    if reason.is_some() {
                        return Err(upstream("duplicate messages stop_reason"));
                    }
                    reason = Some(messages_reason(event["delta"]["stop_reason"].as_str()));
                }
                apply_messages_usage(&mut draft.usage, &event["usage"]);
            }
            Some("message_stop") => return Ok(false),
            _ => {}
        }
        Ok(true)
    })
    .await?;
    let usage = draft.usage.clone();
    let reason = reason
        .unwrap_or_else(|| Err(upstream("messages stream missing stop_reason")))
        .map_err(|e| billed(e, usage.clone()))?;
    if !active.is_empty()
        && matches!(
            reason,
            ModelOutputStopReason::ToolUse | ModelOutputStopReason::EndTurn
        )
    {
        return Err(billed(
            upstream("messages stream contains unclosed content blocks"),
            usage,
        ));
    }
    draft.finish(req, reason)
}

/// An item ID identifies a Responses output entry. Its call_id, which is
/// distinct, is the only identifier that can be used to return a tool result.
struct ResponseCall {
    item_id: String,
    call: PendingCall,
    done: bool,
    incomplete: bool,
}

impl ResponseCall {
    fn new(item: &Value) -> Self {
        Self {
            item_id: string(&item["id"]).to_owned(),
            call: PendingCall::new(&item["call_id"], &item["name"], &item["arguments"]),
            done: false,
            incomplete: false,
        }
    }

    fn observe(&mut self, item: &Value) -> DomainResult<()> {
        for (previous, field) in [
            (&mut self.item_id, &item["id"]),
            (&mut self.call.id, &item["call_id"]),
            (&mut self.call.name, &item["name"]),
        ] {
            if let Some(s) = field.as_str().filter(|s| !s.is_empty()) {
                if !previous.is_empty() && previous != s {
                    return Err(upstream("conflicting Responses function identity"));
                }
                if previous.is_empty() {
                    *previous = s.to_owned();
                }
            }
        }
        if let Some(input) = item.get("arguments") {
            if self.call.input != "" && !self.call.input.is_null() && self.call.input != *input {
                return Err(upstream("conflicting Responses argument snapshots"));
            }
            self.call.input = input.clone();
        }
        Ok(())
    }
}

pub(super) async fn parse_openai_responses_sse_stream(
    response: reqwest::Response,
    req: &ModelInvokeRequest,
) -> DomainResult<ModelInvokeResponse> {
    let mut draft = Draft::default();
    let mut pending = BTreeMap::new();
    let mut final_obj = None;
    sse(response, "openai-responses", false, |mut event| {
        match event["type"].as_str() {
            Some("response.reasoning_summary_text.delta" | "response.reasoning_text.delta") => {
                draft.thinking(&event["delta"], false)
            }
            Some("response.output_text.delta") => draft.text(&event["delta"]),
            Some("response.refusal.delta") => draft.refusal(&event["delta"]),
            Some("response.output_item.added" | "response.output_item.done")
                if event["item"]["type"] == "function_call" =>
            {
                let idx = index(&event["output_index"])?;
                let item = &event["item"];
                draft.call(idx);
                if event["type"] == "response.output_item.added" {
                    if pending.insert(idx, ResponseCall::new(item)).is_some() {
                        return Err(upstream("repeated Responses function index"));
                    }
                } else {
                    let entry = pending
                        .entry(idx)
                        .or_insert_with(|| ResponseCall::new(item));
                    if entry.done {
                        return Err(upstream("repeated Responses function completion"));
                    }
                    entry.observe(item)?;
                    entry.done = true;
                    entry.incomplete = item.get("status").is_some_and(|s| s != "completed");
                }
            }
            Some(
                "response.function_call_arguments.delta" | "response.function_call_arguments.done",
            ) => {
                let idx = index(&event["output_index"])?;
                let entry = pending
                    .get_mut(&idx)
                    .ok_or_else(|| upstream("Responses arguments without function item"))?;
                if entry.done
                    || event["item_id"]
                        .as_str()
                        .is_some_and(|s| !entry.item_id.is_empty() && entry.item_id != s)
                {
                    return Err(upstream("Responses arguments for wrong item"));
                }
                if event["type"] == "response.function_call_arguments.delta" {
                    entry.call.append(&event["delta"])?;
                } else {
                    entry.observe(&event)?;
                }
            }
            Some("response.completed" | "response.incomplete") => {
                let status = if event["type"] == "response.completed" {
                    "completed"
                } else {
                    "incomplete"
                };
                let mut value = event["response"].take();
                if !value.is_object() || value.get("status").is_some_and(|s| s != status) {
                    return Err(upstream("missing or conflicting terminal Responses object"));
                }
                value["status"] = Value::from(status);
                final_obj = Some(value);
                return Ok(false);
            }
            _ => {}
        }
        Ok(true)
    })
    .await?;
    let obj = final_obj.ok_or_else(|| upstream("missing terminal Responses object"))?;
    responses_result(&obj, draft, pending, req).map_err(|e| billed(e, responses_usage(&obj)))
}

fn responses_result(
    obj: &Value,
    draft: Draft,
    pending: BTreeMap<usize, ResponseCall>,
    req: &ModelInvokeRequest,
) -> DomainResult<ModelInvokeResponse> {
    let (mut snapshot, mut reason) = responses_snapshot(obj)?;
    snapshot.refused |= draft.refused;
    if obj["status"] == "completed" && !snapshot.refused {
        for (idx, mut entry) in pending {
            if entry.incomplete {
                return Err(upstream("incomplete function item in completed stream"));
            }
            if let Some(items) = obj["output"].as_array() {
                let item = items
                    .get(idx)
                    .filter(|i| i["type"] == "function_call")
                    .ok_or_else(|| upstream("streamed call missing from terminal output"))?;
                entry.observe(item)?;
            } else if !entry.done {
                return Err(upstream("Responses stream contains an unclosed function"));
            }
            *snapshot.call(idx) = entry.call;
        }
        reason = snapshot.natural_stop();
    }
    snapshot.merge_preview(draft);
    if obj.get("output").is_none()
        && !snapshot.has_text()
        && reason == ModelOutputStopReason::EndTurn
        && !snapshot.refused
    {
        return Err(upstream("completed Responses stream missing output"));
    }
    snapshot.finish(req, reason)
}
