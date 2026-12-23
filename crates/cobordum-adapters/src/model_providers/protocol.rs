//! Normalize JSON responses and streaming events at the same commit point.
//! A tool fragment is never an executable call until the terminal state permits it.
use super::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

pub(super) fn upstream(message: impl Into<String>) -> DomainError {
    DomainError::new(ErrorCode::UpstreamUnavailable, message)
}

pub(super) fn reject_provider_error(value: &Value, label: &str) -> DomainResult<()> {
    if !value.is_object() {
        return Err(upstream(format!("{label} returned a non-object response")));
    }
    let error = value
        .get("error")
        .filter(|v| !v.is_null())
        .or_else(|| value.pointer("/response/error").filter(|v| !v.is_null()));
    if error.is_some()
        || matches!(
            value["type"].as_str(),
            Some("error" | "response.failed" | "response.cancelled")
        )
    {
        let detail = error
            .and_then(|e| e["message"].as_str().or_else(|| e.as_str()))
            .or_else(|| value["message"].as_str())
            .unwrap_or("provider request failed");
        let mut rejected = upstream(format!(
            "{label} error: {}",
            &detail[..detail.floor_char_boundary(MAX_ERROR_BODY_BYTES)]
        ));
        // Anthropic reports HTTP 529 this way once a stream is open. Nothing
        // of the response is published before its terminal event.
        rejected.transient = error.is_some_and(|e| e["type"] == "overloaded_error");
        return Err(rejected);
    }
    Ok(())
}

pub(super) fn string(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

pub(super) fn calls_in(message: &Value) -> DomainResult<&[Value]> {
    match &message["tool_calls"] {
        Value::Null => Ok(&[]),
        Value::Array(calls) => Ok(calls),
        _ => Err(upstream("expected a tool_calls array")),
    }
}

#[derive(Default)]
pub(super) struct PendingCall {
    pub id: String,
    pub name: String,
    // Messages and Ollama send objects, Chat and Responses can encode JSON as a string.
    pub input: Value,
    pub fragments: Vec<String>,
}

impl PendingCall {
    pub(super) fn new(id: &Value, name: &Value, input: &Value) -> Self {
        Self {
            id: string(id).to_owned(),
            name: string(name).to_owned(),
            input: input.clone(),
            fragments: Vec::new(),
        }
    }

    pub(super) fn append(&mut self, value: &Value) -> DomainResult<()> {
        let part = value
            .as_str()
            .ok_or_else(|| upstream("tool argument fragment must be a string"))?;
        if !part.is_empty() {
            self.fragments.push(part.to_owned());
        }
        Ok(())
    }

    fn decode(self, format: ModelApiFormat) -> DomainResult<(ModelToolCallRequest, Vec<String>)> {
        if self.id.trim().is_empty() || self.name.trim().is_empty() {
            return Err(upstream("tool call missing provider ID or name"));
        }
        let mut fragments = self.fragments;
        let arguments = if !fragments.is_empty() {
            let args = parse_arguments(&fragments.concat())?;
            let matches = match &self.input {
                Value::Null => true,
                Value::Object(initial)
                    if initial.is_empty() && format == ModelApiFormat::AnthropicMessages =>
                {
                    true
                }
                Value::String(snapshot) if format == ModelApiFormat::OpenaiResponses => {
                    snapshot.is_empty() || parse_arguments(snapshot)? == args
                }
                _ => self.input == args,
            };
            if !matches {
                return Err(upstream("tool input conflicts with streamed arguments"));
            }
            args
        } else {
            match self.input {
                Value::String(s)
                    if matches!(
                        format,
                        ModelApiFormat::OpenaiChatCompletions | ModelApiFormat::OpenaiResponses
                    ) =>
                {
                    parse_arguments(&s)?
                }
                object @ Value::Object(_) => object,
                _ => return Err(upstream("tool arguments must be a JSON object")),
            }
        };
        if fragments.is_empty() {
            fragments.push(arguments.to_string());
        }
        Ok((
            ModelToolCallRequest {
                provider_call_id: self.id,
                name: self.name,
                arguments,
            },
            fragments,
        ))
    }
}

/// The provider charges for a completed response even if it is unusable.
pub(super) fn billed(mut error: DomainError, usage: ModelUsage) -> DomainError {
    if usage.input_tokens_total + usage.output_tokens_total > 0 {
        error.billed_usage = Some(Box::new(usage));
    }
    error
}

fn parse_arguments(input: &str) -> DomainResult<Value> {
    serde_json::from_str::<Value>(input)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| upstream("invalid tool arguments, expected a JSON object"))
}

/// Text chunks retain their original boundaries. Tool IDs, names and arguments
/// are assembled by provider index, then materialized once in both views.
#[derive(Default)]
pub(super) struct Draft {
    blocks: Vec<Block>,
    pub calls: BTreeMap<usize, PendingCall>,
    pub refused: bool,
    pub usage: ModelUsage,
    served_model: String,
    provider: Option<String>,
}

enum Block {
    Text(Vec<String>),
    Thinking(Vec<String>),
    Tool(usize),
}

impl Draft {
    pub(super) fn observe(&mut self, value: &Value) {
        if let Some(model) = value["model"].as_str().filter(|s| !s.is_empty()) {
            self.served_model = model.to_owned();
        }
        if let Some(provider) = value["provider"].as_str().filter(|s| !s.is_empty()) {
            self.provider = Some(provider.to_owned());
        }
    }

    pub(super) fn text(&mut self, value: &Value) {
        if let Some(s) = value.as_str().filter(|s| !s.is_empty()) {
            match self.blocks.last_mut() {
                Some(Block::Text(parts)) => parts.push(s.to_owned()),
                _ => self.blocks.push(Block::Text(vec![s.to_owned()])),
            }
        }
    }

    pub(super) fn thinking(&mut self, value: &Value, separate: bool) {
        if let Some(s) = value.as_str().filter(|s| !s.is_empty()) {
            match self.blocks.last_mut() {
                Some(Block::Thinking(parts)) if !separate => parts.push(s.to_owned()),
                _ => self.blocks.push(Block::Thinking(vec![s.to_owned()])),
            }
        }
    }

    pub(super) fn call(&mut self, idx: usize) -> &mut PendingCall {
        self.calls.entry(idx).or_insert_with(|| {
            self.blocks.push(Block::Tool(idx));
            PendingCall::default()
        })
    }

    pub(super) fn has_text(&self) -> bool {
        self.blocks.iter().any(|b| matches!(b, Block::Text(_)))
    }

    // Some Responses endpoints supply just a final snapshot, others send
    // both it and incremental chunks. Keep the chunks only when they encode
    // the same completed blocks. Never append a snapshot to its own prefix.
    pub(super) fn merge_preview(&mut self, streamed: Self) {
        if streamed.blocks.is_empty() {
            return;
        }
        let content = |blocks: &[Block]| {
            let mut text = String::new();
            let mut reasoning = String::new();
            for block in blocks {
                match block {
                    Block::Text(parts) => text.extend(parts.iter().map(String::as_str)),
                    Block::Thinking(parts) => reasoning.extend(parts.iter().map(String::as_str)),
                    Block::Tool(_) => {}
                }
            }
            (text, reasoning)
        };
        let (text, thinking) = content(&self.blocks);
        let (preview_text, preview_thinking) = content(&streamed.blocks);
        if (text.is_empty() || text == preview_text)
            && (thinking.is_empty() || thinking == preview_thinking)
            && self.calls.keys().eq(streamed.calls.keys())
        {
            self.blocks = streamed.blocks;
        } else {
            if text.is_empty() && !preview_text.is_empty() {
                self.blocks.push(Block::Text(vec![preview_text]));
            }
            if thinking.is_empty() && !preview_thinking.is_empty() {
                self.blocks
                    .insert(0, Block::Thinking(vec![preview_thinking]));
            }
        }
    }

    pub(super) fn refusal(&mut self, value: &Value) {
        self.refused = true;
        self.text(value);
    }

    pub(super) fn finish(
        self,
        req: &ModelInvokeRequest,
        reason: ModelOutputStopReason,
    ) -> DomainResult<ModelInvokeResponse> {
        let usage = self.usage.clone();
        self.assemble(req, reason).map_err(|e| billed(e, usage))
    }

    fn assemble(
        mut self,
        req: &ModelInvokeRequest,
        reason: ModelOutputStopReason,
    ) -> DomainResult<ModelInvokeResponse> {
        use ModelOutputStopReason::{ContentFilter, EndTurn, MaxTokens, Refusal, ToolUse};
        let format = req.api_format;
        let stop_reason = match reason {
            ModelOutputStopReason::Error => {
                return Err(upstream("provider indicated a failed response"));
            }
            MaxTokens | ContentFilter | Refusal => reason,
            _ if self.refused => Refusal,
            _ => reason,
        };
        // Truncation often cuts a JSON document mid-token. Preserve the usage
        // and terminal reason without inventing arguments or publishing a call.
        match stop_reason {
            MaxTokens | ContentFilter | Refusal => self.calls.clear(),
            ToolUse if self.calls.is_empty() => {
                return Err(upstream("tool-use stop without calls"));
            }
            EndTurn if !self.calls.is_empty() => {
                return Err(upstream("unexpected calls at end of turn"));
            }
            _ => {}
        }
        let mut ids = BTreeSet::new();
        let mut decoded = BTreeMap::new();
        for (index, pending) in self.calls {
            let (call, fragments) = pending.decode(format)?;
            if !ids.insert(call.provider_call_id.clone()) {
                return Err(upstream("duplicate tool call ID"));
            }
            decoded.insert(index, (call, fragments));
        }
        let mut text = String::new();
        let mut thinking = String::new();
        let mut deltas = Vec::new();
        let mut idx = 0;
        for block in self.blocks {
            let (kind, parts) = match block {
                Block::Text(parts) => (StreamBlockStart::Text, parts),
                Block::Thinking(mut parts) => {
                    if !thinking.is_empty() {
                        parts.insert(0, "\n".into());
                    }
                    (StreamBlockStart::Thinking, parts)
                }
                Block::Tool(_) if stop_reason != ToolUse => continue,
                Block::Tool(index) => {
                    let (call, parts) = decoded
                        .get_mut(&index)
                        .ok_or_else(|| upstream("missing validated tool call"))?;
                    (
                        StreamBlockStart::ToolUse {
                            tool_call_id: call.provider_call_id.clone(),
                            tool_name: call.name.clone(),
                        },
                        std::mem::take(parts),
                    )
                }
            };
            deltas.push(ModelDeltaKind::BlockStart {
                block_index: idx,
                block: kind.clone(),
            });
            for delta in parts {
                deltas.push(match kind {
                    StreamBlockStart::Text => {
                        text.push_str(&delta);
                        ModelDeltaKind::TextDelta {
                            block_index: idx,
                            delta,
                        }
                    }
                    StreamBlockStart::Thinking => {
                        thinking.push_str(&delta);
                        ModelDeltaKind::ThinkingDelta {
                            block_index: idx,
                            delta,
                        }
                    }
                    StreamBlockStart::ToolUse { .. } => ModelDeltaKind::ToolArgumentsDelta {
                        block_index: idx,
                        delta,
                    },
                });
            }
            deltas.push(ModelDeltaKind::BlockStop { block_index: idx });
            idx += 1;
        }
        let reasoning = (!thinking.is_empty()).then_some(thinking);
        let tool_calls = decoded.into_values().map(|(call, _)| call).collect();
        let usage = self.usage.normalize();
        deltas.push(ModelDeltaKind::MessageStop {
            stop: StreamMessageStop {
                reason: map_stream_stop_reason(stop_reason),
                usage: usage.clone(),
            },
        });
        let mut metadata = match format {
            ModelApiFormat::OllamaNative => json!({"provider":"ollama"}),
            ModelApiFormat::OpenaiChatCompletions => json!({"format":"openai-chat-completions"}),
            ModelApiFormat::OpenaiResponses => json!({"format":"openai-responses"}),
            ModelApiFormat::AnthropicMessages => json!({"format":"anthropic-messages"}),
        };
        if req.stream_deltas {
            metadata["streamed"] = json!(true);
        }
        if req.api_variant == ModelApiVariant::Openrouter
            && let Some(provider) = self.provider
        {
            metadata["openrouter"] = json!({"provider":provider});
        }
        let served_model = if self.served_model.is_empty() {
            req.model_name.clone()
        } else {
            self.served_model
        };
        Ok(ModelInvokeResponse {
            text,
            reasoning,
            tool_calls,
            stop_reason,
            usage,
            served_model,
            provider_metadata: Some(metadata),
            deltas,
        })
    }

    pub(super) fn ollama_message(&mut self, msg: &Value) -> DomainResult<()> {
        if !msg.is_object() {
            return Err(upstream("ollama response missing message"));
        }
        self.thinking(&msg["thinking"], false);
        self.text(&msg["content"]);
        for tc in calls_in(msg)? {
            let function = &tc["function"];
            let mut call = PendingCall::new(&tc["id"], &function["name"], &function["arguments"]);
            // Native Ollama does not require an ID. Only synthesize an ID
            // when the provider omitted it, never to repair a duplicate.
            if tc.get("id").is_none() {
                call.id = format!("call_{}", Uuid::now_v7().simple());
            }
            *self.call(self.calls.len()) = call;
        }
        Ok(())
    }

    pub(super) fn ollama_stop(&mut self, raw: &Value) -> DomainResult<ModelOutputStopReason> {
        if raw["done"] != true {
            return Err(upstream("ollama response missing done=true"));
        }
        self.usage = ollama_usage(raw);
        match raw.get("done_reason").map(|v| v.as_str()) {
            Some(Some("length")) => Ok(ModelOutputStopReason::MaxTokens),
            Some(Some("content_filter")) => Ok(ModelOutputStopReason::ContentFilter),
            Some(Some("stop" | "")) | None => Ok(self.natural_stop()),
            _ => Err(upstream("unsupported ollama done_reason")),
        }
    }

    pub(super) fn natural_stop(&self) -> ModelOutputStopReason {
        if self.calls.is_empty() {
            ModelOutputStopReason::EndTurn
        } else {
            ModelOutputStopReason::ToolUse
        }
    }

    pub(super) fn chat_content(&mut self, msg: &Value) {
        self.thinking(
            msg.get("reasoning")
                .filter(|r| r.is_string())
                .unwrap_or(&msg["reasoning_content"]),
            false,
        );
        self.text(&msg["content"]);
        if msg["refusal"].as_str().is_some_and(|s| !s.is_empty()) {
            self.refusal(&msg["refusal"]);
        }
    }
}

pub(super) fn parse_ollama_json(
    raw: &Value,
    req: &ModelInvokeRequest,
) -> DomainResult<ModelInvokeResponse> {
    read_ollama_json(raw, req).map_err(|e| billed(e, ollama_usage(raw)))
}

fn read_ollama_json(raw: &Value, req: &ModelInvokeRequest) -> DomainResult<ModelInvokeResponse> {
    let mut draft = Draft::default();
    draft.observe(raw);
    draft.ollama_message(&raw["message"])?;
    let reason = draft.ollama_stop(raw)?;
    draft.finish(req, reason)
}

/// Requests use a single choice. Never join tool argument fragments from
/// different alternatives, even if they reuse the same local tool index.
pub(super) fn chat_choice(raw: &Value) -> DomainResult<Option<&Value>> {
    let Some(choices) = raw.get("choices") else {
        return Ok(None);
    };
    let choices = choices
        .as_array()
        .ok_or_else(|| upstream("invalid chat choices"))?;
    match choices.as_slice() {
        [] => Ok(None), // usage-only trailer
        [choice] if choice.get("index").is_none_or(|i| i == 0) => {
            reject_provider_error(choice, "openai-chat choice")?;
            Ok(Some(choice))
        }
        _ => Err(upstream("unexpected chat choice index or count")),
    }
}

pub(super) fn chat_reason(finish: Option<&str>) -> DomainResult<ModelOutputStopReason> {
    match finish {
        Some("length") => Ok(ModelOutputStopReason::MaxTokens),
        Some("content_filter") => Ok(ModelOutputStopReason::ContentFilter),
        Some("refusal") => Ok(ModelOutputStopReason::Refusal),
        Some("tool_calls") => Ok(ModelOutputStopReason::ToolUse),
        Some("stop") => Ok(ModelOutputStopReason::EndTurn),
        _ => Err(upstream("missing or unsupported chat finish_reason")),
    }
}

pub(super) fn parse_openai_chat_json(
    raw: &Value,
    req: &ModelInvokeRequest,
) -> DomainResult<ModelInvokeResponse> {
    read_openai_chat_json(raw, req)
        .map_err(|e| billed(e, parse_openai_chat_usage(raw.get("usage"))))
}

fn read_openai_chat_json(
    raw: &Value,
    req: &ModelInvokeRequest,
) -> DomainResult<ModelInvokeResponse> {
    let choice = chat_choice(raw)?.ok_or_else(|| upstream("empty chat choices"))?;
    let msg = &choice["message"];
    let reason = chat_reason(choice["finish_reason"].as_str())?;
    if !msg.is_object() && reason != ModelOutputStopReason::ContentFilter {
        return Err(upstream("chat response missing message"));
    }
    let mut draft = Draft::default();
    draft.observe(raw);
    draft.chat_content(msg);
    draft.usage = parse_openai_chat_usage(raw.get("usage"));
    for (i, tc) in calls_in(msg)?.iter().enumerate() {
        let function = &tc["function"];
        *draft.call(i) = PendingCall::new(&tc["id"], &function["name"], &function["arguments"]);
    }
    draft.finish(req, reason)
}

pub(super) fn messages_reason(stop: Option<&str>) -> DomainResult<ModelOutputStopReason> {
    match stop {
        Some("max_tokens" | "model_context_window_exceeded") => {
            Ok(ModelOutputStopReason::MaxTokens)
        }
        Some("tool_use") => Ok(ModelOutputStopReason::ToolUse),
        Some("refusal") => Ok(ModelOutputStopReason::Refusal),
        Some("end_turn" | "stop_sequence") => Ok(ModelOutputStopReason::EndTurn),
        _ => Err(upstream("missing or unsupported messages stop_reason")),
    }
}

pub(super) fn parse_anthropic_json(
    raw: &Value,
    req: &ModelInvokeRequest,
) -> DomainResult<ModelInvokeResponse> {
    read_anthropic_json(raw, req).map_err(|e| billed(e, messages_usage(raw)))
}

fn read_anthropic_json(raw: &Value, req: &ModelInvokeRequest) -> DomainResult<ModelInvokeResponse> {
    let reason = messages_reason(raw["stop_reason"].as_str())?;
    let mut draft = Draft::default();
    draft.observe(raw);
    draft.usage = messages_usage(raw);
    let blocks = raw["content"]
        .as_array()
        .ok_or_else(|| upstream("messages response missing content"))?;
    for (idx, block) in blocks.iter().enumerate() {
        match block["type"].as_str() {
            Some("text") => draft.text(&block["text"]),
            Some("thinking") => draft.thinking(&block["thinking"], true),
            Some("tool_use") => {
                *draft.call(idx) = PendingCall::new(&block["id"], &block["name"], &block["input"]);
            }
            _ => {}
        }
    }
    draft.finish(req, reason)
}

pub(super) fn ollama_usage(raw: &Value) -> ModelUsage {
    ModelUsage {
        input_tokens_total: raw["prompt_eval_count"].as_u64().unwrap_or_default(),
        output_tokens_total: raw["eval_count"].as_u64().unwrap_or_default(),
        ..Default::default()
    }
}

fn messages_usage(raw: &Value) -> ModelUsage {
    let mut usage = ModelUsage::default();
    apply_messages_usage(&mut usage, &raw["usage"]);
    usage
}

pub(super) fn responses_usage(raw: &Value) -> ModelUsage {
    let u = &raw["usage"];
    ModelUsage {
        input_tokens_total: u["input_tokens"].as_u64().unwrap_or_default(),
        output_tokens_total: u["output_tokens"].as_u64().unwrap_or_default(),
        reasoning_output_tokens: u["output_tokens_details"]["reasoning_tokens"].as_u64(),
        cache_read_input_tokens: u["input_tokens_details"]["cached_tokens"].as_u64(),
        reported_usd: super::reported_usd(u),
        ..Default::default()
    }
}

pub(super) fn responses_snapshot(raw: &Value) -> DomainResult<(Draft, ModelOutputStopReason)> {
    reject_provider_error(raw, "openai-responses")?;
    let mut draft = Draft::default();
    draft.observe(raw);
    let status = raw["status"].as_str();
    if !matches!(status, Some("completed" | "incomplete")) {
        return Err(upstream("missing or unsuccessful Responses status"));
    }
    draft.usage = responses_usage(raw);
    draft.text(&raw["output_text"]);
    let has_text = draft.has_text();
    if let Some(output) = raw.get("output") {
        let items = output
            .as_array()
            .ok_or_else(|| upstream("invalid Responses output array"))?;
        for (idx, item) in items.iter().enumerate() {
            match item["type"].as_str() {
                Some("message") => {
                    if let Some(parts) = item["content"].as_array() {
                        for part in parts {
                            if part["type"] == "refusal" {
                                draft.refusal(&part["refusal"]);
                            } else if !has_text {
                                draft.text(&part["text"]);
                            }
                        }
                    }
                }
                Some("reasoning") => {
                    if let Some(parts) = item["summary"].as_array() {
                        for part in parts {
                            draft.thinking(&part["text"], true);
                        }
                    }
                }
                Some("function_call") => {
                    if status == Some("completed")
                        && item.get("status").is_some_and(|s| s != "completed")
                    {
                        return Err(upstream("incomplete function call in completed response"));
                    }
                    *draft.call(idx) =
                        PendingCall::new(&item["call_id"], &item["name"], &item["arguments"]);
                }
                _ => {}
            }
        }
    }
    let reason = if status == Some("incomplete") {
        match raw["incomplete_details"]["reason"].as_str() {
            Some("content_filter") => ModelOutputStopReason::ContentFilter,
            Some("max_output_tokens") => ModelOutputStopReason::MaxTokens,
            _ => return Err(upstream("unsupported Responses incomplete reason")),
        }
    } else {
        draft.natural_stop()
    };
    Ok((draft, reason))
}

pub(super) fn parse_openai_responses_json(
    raw: &Value,
    req: &ModelInvokeRequest,
) -> DomainResult<ModelInvokeResponse> {
    read_openai_responses_json(raw, req).map_err(|e| billed(e, responses_usage(raw)))
}

fn read_openai_responses_json(
    raw: &Value,
    req: &ModelInvokeRequest,
) -> DomainResult<ModelInvokeResponse> {
    let (draft, reason) = responses_snapshot(raw)?;
    if raw.get("output").is_none()
        && !raw["output_text"].is_string()
        && reason == ModelOutputStopReason::EndTurn
    {
        return Err(upstream("completed Responses object missing output"));
    }
    draft.finish(req, reason)
}
