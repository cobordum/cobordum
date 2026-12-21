//! Model Provider HTTP Adapter supporting ALL Omnara wire protocols + Native Local Ollama:
//! - `OllamaNative` (`/api/chat`, `/api/tags` — full tool calling + thinking support for local E2E!)
//! - `OpenaiChatCompletions` (`/chat/completions` + OpenRouter/Bedrock variants + `/models`)
//! - `OpenaiResponses` (`/responses`)
//! - `AnthropicMessages` (`/messages` with `Anthropic-Version: 2023-06-01`)

use async_trait::async_trait;
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::events::{
    ModelDeltaKind, ModelOutputStopReason, ModelStreamStopReason, ModelUsage, StreamBlockStart,
    StreamMessageStop,
};
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_ports::model_provider::{
    DiscoveredModel, ModelApiFormat, ModelApiVariant, ModelChatMessage, ModelInvokeRequest,
    ModelInvokeResponse, ModelProviderPort, ModelToolCallRequest,
};
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct ReqwestModelProvider {
    client: reqwest::Client,
    ssrf: SsrfPolicy,
}

impl ReqwestModelProvider {
    pub fn new(ssrf: SsrfPolicy) -> DomainResult<Self> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(300))
            .user_agent("cobordum-model-client/1.0")
            .build()
            .map_err(|e| DomainError::internal(format!("model http client init failed: {e}")))?;
        Ok(Self { client, ssrf })
    }

    fn build_url(&self, base_url: &str, default_path: &str, override_path: Option<&str>) -> DomainResult<String> {
        let base = base_url.trim_end_matches('/');
        let path = override_path.unwrap_or(default_path);
        let full = if path.starts_with('/') {
            format!("{base}{path}")
        } else {
            format!("{base}/{path}")
        };
        self.ssrf.validate_endpoint_url(&full, "model_provider")?;
        Ok(full)
    }

    async fn invoke_ollama_native(&self, req: &ModelInvokeRequest) -> DomainResult<ModelInvokeResponse> {
        let url = self.build_url(&req.base_url, "/api/chat", req.endpoint_path.as_deref())?;
        let mut msgs = Vec::new();
        if !req.system_instruction.trim().is_empty() {
            msgs.push(serde_json::json!({
                "role": "system",
                "content": req.system_instruction,
            }));
        }
        for m in &req.messages {
            match m {
                ModelChatMessage::System { content } => {
                    msgs.push(serde_json::json!({"role": "system", "content": content}));
                }
                ModelChatMessage::User { content } => {
                    msgs.push(serde_json::json!({"role": "user", "content": content}));
                }
                ModelChatMessage::Assistant { content, tool_calls } => {
                    let mut obj = serde_json::json!({"role": "assistant", "content": content});
                    if !tool_calls.is_empty() {
                        let tcs: Vec<serde_json::Value> = tool_calls
                            .iter()
                            .map(|tc| {
                                serde_json::json!({
                                    "function": {
                                        "name": tc.name,
                                        "arguments": tc.arguments,
                                    }
                                })
                            })
                            .collect();
                        obj["tool_calls"] = serde_json::Value::Array(tcs);
                    }
                    msgs.push(obj);
                }
                ModelChatMessage::Tool { tool_name, content, .. } => {
                    msgs.push(serde_json::json!({
                        "role": "tool",
                        "tool_name": tool_name,
                        "content": content,
                    }));
                }
            }
        }

        let tools: Vec<serde_json::Value> = req
            .tools
            .iter()
            .map(|t| {
                serde_json::json!({
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.input_schema,
                    }
                })
            })
            .collect();

        let mut body = serde_json::json!({
            "model": req.model_name,
            "messages": msgs,
            "stream": false,
            "think": false,
        });
        if !tools.is_empty() {
            body["tools"] = serde_json::Value::Array(tools);
        }
        if let Some(max_tok) = req.max_output_tokens {
            body["options"] = serde_json::json!({"num_predict": max_tok});
        }

        let mut http_req = self.client.post(&url).json(&body);
        if let (Some(k), Some(v)) = (&req.auth_header_name, &req.auth_header_value) {
            http_req = http_req.header(k, v);
        }
        for (k, v) in &req.extra_headers {
            http_req = http_req.header(k, v);
        }

        let resp = http_req
            .send()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, format!("ollama request failed: {e}")))?;
        let status = resp.status();
        let raw: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, format!("ollama parse error: {e}")))?;
        if !status.is_success() {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("ollama HTTP {status}: {raw}"),
            ));
        }

        let msg = raw.get("message").cloned().unwrap_or(serde_json::Value::Null);
        let text = msg
            .get("content")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        let reasoning = msg
            .get("thinking")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let mut tool_calls = Vec::new();
        if let Some(arr) = msg.get("tool_calls").and_then(serde_json::Value::as_array) {
            for tc in arr {
                if let Some(func) = tc.get("function") {
                    let name = func
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned();
                    let arguments = func
                        .get("arguments")
                        .cloned()
                        .unwrap_or_else(|| serde_json::json!({}));
                    let call_id = tc
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("call_{}", Uuid::now_v7().simple()));
                    tool_calls.push(ModelToolCallRequest {
                        provider_call_id: call_id,
                        name,
                        arguments,
                    });
                }
            }
        }

        let input_tokens = raw
            .get("prompt_eval_count")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let output_tokens = raw
            .get("eval_count")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let usage = ModelUsage {
            input_tokens_total: input_tokens,
            uncached_input_tokens: Some(input_tokens),
            output_tokens_total: output_tokens,
            reasoning_output_tokens: None,
            cache_read_input_tokens: None,
            cache_write_input_tokens: None,
        };
        let stop_reason = if !tool_calls.is_empty() {
            ModelOutputStopReason::ToolUse
        } else {
            ModelOutputStopReason::EndTurn
        };
        let served_model = raw
            .get("model")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(&req.model_name)
            .to_owned();

        let deltas = build_synthetic_deltas(&text, &reasoning, &tool_calls, stop_reason, &usage);
        Ok(ModelInvokeResponse {
            text,
            reasoning,
            tool_calls,
            stop_reason,
            usage,
            served_model,
            provider_metadata: Some(serde_json::json!({"provider": "ollama"})),
            deltas,
        })
    }

    async fn invoke_openai_chat(&self, req: &ModelInvokeRequest) -> DomainResult<ModelInvokeResponse> {
        let url = self.build_url(&req.base_url, "/chat/completions", req.endpoint_path.as_deref())?;
        let mut msgs = Vec::new();
        if !req.system_instruction.trim().is_empty() {
            msgs.push(serde_json::json!({"role": "system", "content": req.system_instruction}));
        }
        for m in &req.messages {
            match m {
                ModelChatMessage::System { content } => {
                    msgs.push(serde_json::json!({"role": "system", "content": content}));
                }
                ModelChatMessage::User { content } => {
                    msgs.push(serde_json::json!({"role": "user", "content": content}));
                }
                ModelChatMessage::Assistant { content, tool_calls } => {
                    let mut obj = serde_json::json!({"role": "assistant", "content": content});
                    if !tool_calls.is_empty() {
                        let tcs: Vec<serde_json::Value> = tool_calls
                            .iter()
                            .map(|tc| {
                                serde_json::json!({
                                    "id": tc.provider_call_id,
                                    "type": "function",
                                    "function": {
                                        "name": tc.name,
                                        "arguments": serde_json::to_string(&tc.arguments).unwrap_or_else(|_| "{}".to_owned()),
                                    }
                                })
                            })
                            .collect();
                        obj["tool_calls"] = serde_json::Value::Array(tcs);
                    }
                    msgs.push(obj);
                }
                ModelChatMessage::Tool { tool_call_id, content, .. } => {
                    msgs.push(serde_json::json!({
                        "role": "tool",
                        "tool_call_id": tool_call_id,
                        "content": content,
                    }));
                }
            }
        }

        let mut body = serde_json::json!({
            "model": req.model_name,
            "messages": msgs,
            "stream": false,
        });
        if !req.tools.is_empty() {
            let tools: Vec<serde_json::Value> = req
                .tools
                .iter()
                .map(|t| {
                    serde_json::json!({
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.input_schema,
                        }
                    })
                })
                .collect();
            body["tools"] = serde_json::Value::Array(tools);
        }
        if let Some(max_tok) = req.max_output_tokens {
            body["max_tokens"] = serde_json::json!(max_tok);
        }

        let mut http_req = self.client.post(&url).json(&body);
        if req.api_variant == ModelApiVariant::Openrouter {
            http_req = http_req
                .header("HTTP-Referer", "https://omnara.com")
                .header("X-OpenRouter-Title", "Cobordum")
                .header("X-OpenRouter-Categories", "cloud-agent");
        }
        if let (Some(k), Some(v)) = (&req.auth_header_name, &req.auth_header_value) {
            http_req = http_req.header(k, v);
        }
        for (k, v) in &req.extra_headers {
            http_req = http_req.header(k, v);
        }

        let resp = http_req
            .send()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        let status = resp.status();
        let raw: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        if !status.is_success() {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("openai-chat HTTP {status}: {raw}"),
            ));
        }

        let choice = raw
            .get("choices")
            .and_then(|c| c.get(0))
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let msg = choice.get("message").cloned().unwrap_or(serde_json::Value::Null);
        let text = msg
            .get("content")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        let reasoning = msg
            .get("reasoning")
            .or_else(|| msg.get("reasoning_content"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let mut tool_calls = Vec::new();
        if let Some(arr) = msg.get("tool_calls").and_then(serde_json::Value::as_array) {
            for tc in arr {
                let id = tc
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("call_{}", Uuid::now_v7().simple()));
                let func = tc.get("function").cloned().unwrap_or(serde_json::Value::Null);
                let name = func
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unparseable_tool_call")
                    .to_owned();
                let args_val = match func.get("arguments") {
                    Some(serde_json::Value::String(s)) => {
                        serde_json::from_str(s).unwrap_or_else(|_| serde_json::json!({}))
                    }
                    Some(v) if v.is_object() => v.clone(),
                    _ => serde_json::json!({}),
                };
                tool_calls.push(ModelToolCallRequest {
                    provider_call_id: id,
                    name,
                    arguments: args_val,
                });
            }
        }

        let usage_obj = raw.get("usage");
        let usage = ModelUsage {
            input_tokens_total: usage_obj
                .and_then(|u| u.get("prompt_tokens"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            uncached_input_tokens: None,
            output_tokens_total: usage_obj
                .and_then(|u| u.get("completion_tokens"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            reasoning_output_tokens: None,
            cache_read_input_tokens: usage_obj
                .and_then(|u| u.get("prompt_tokens_details"))
                .and_then(|d| d.get("cached_tokens"))
                .and_then(serde_json::Value::as_u64),
            cache_write_input_tokens: None,
        }
        .normalize();

        let finish = choice
            .get("finish_reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("stop");
        let stop_reason = if !tool_calls.is_empty() || finish == "tool_calls" {
            ModelOutputStopReason::ToolUse
        } else if finish == "length" {
            ModelOutputStopReason::MaxTokens
        } else if finish == "content_filter" {
            ModelOutputStopReason::ContentFilter
        } else {
            ModelOutputStopReason::EndTurn
        };
        let served_model = raw
            .get("model")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(&req.model_name)
            .to_owned();

        let deltas = build_synthetic_deltas(&text, &reasoning, &tool_calls, stop_reason, &usage);
        Ok(ModelInvokeResponse {
            text,
            reasoning,
            tool_calls,
            stop_reason,
            usage,
            served_model,
            provider_metadata: Some(serde_json::json!({"format": "openai-chat-completions"})),
            deltas,
        })
    }

    async fn invoke_anthropic(&self, req: &ModelInvokeRequest) -> DomainResult<ModelInvokeResponse> {
        let url = self.build_url(&req.base_url, "/messages", req.endpoint_path.as_deref())?;
        let mut msgs = Vec::new();
        for m in &req.messages {
            match m {
                ModelChatMessage::User { content } => {
                    msgs.push(serde_json::json!({"role": "user", "content": content}));
                }
                ModelChatMessage::Assistant { content, tool_calls } => {
                    let mut blocks = Vec::new();
                    if !content.is_empty() {
                        blocks.push(serde_json::json!({"type": "text", "text": content}));
                    }
                    for tc in tool_calls {
                        blocks.push(serde_json::json!({
                            "type": "tool_use",
                            "id": tc.provider_call_id,
                            "name": tc.name,
                            "input": tc.arguments,
                        }));
                    }
                    msgs.push(serde_json::json!({"role": "assistant", "content": blocks}));
                }
                ModelChatMessage::Tool { tool_call_id, content, .. } => {
                    msgs.push(serde_json::json!({
                        "role": "user",
                        "content": [{
                            "type": "tool_result",
                            "tool_use_id": tool_call_id,
                            "content": content,
                        }]
                    }));
                }
                ModelChatMessage::System { .. } => {}
            }
        }
        let mut body = serde_json::json!({
            "model": req.model_name,
            "max_tokens": req.max_output_tokens.unwrap_or(4096),
            "system": req.system_instruction,
            "messages": msgs,
        });
        if !req.tools.is_empty() {
            let tools: Vec<serde_json::Value> = req
                .tools
                .iter()
                .map(|t| {
                    serde_json::json!({
                        "name": t.name,
                        "description": t.description,
                        "input_schema": t.input_schema,
                    })
                })
                .collect();
            body["tools"] = serde_json::Value::Array(tools);
        }

        let mut http_req = self
            .client
            .post(&url)
            .header("Anthropic-Version", "2023-06-01")
            .json(&body);
        if let (Some(k), Some(v)) = (&req.auth_header_name, &req.auth_header_value) {
            http_req = http_req.header(k, v);
        }
        let resp = http_req
            .send()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        let status = resp.status();
        let raw: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        if !status.is_success() {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("anthropic HTTP {status}: {raw}"),
            ));
        }

        let mut text = String::new();
        let mut reasoning = None;
        let mut tool_calls = Vec::new();
        if let Some(blocks) = raw.get("content").and_then(serde_json::Value::as_array) {
            for b in blocks {
                match b.get("type").and_then(serde_json::Value::as_str) {
                    Some("text") => {
                        if let Some(t) = b.get("text").and_then(serde_json::Value::as_str) {
                            text.push_str(t);
                        }
                    }
                    Some("thinking") => {
                        if let Some(t) = b.get("thinking").and_then(serde_json::Value::as_str) {
                            reasoning = Some(t.to_owned());
                        }
                    }
                    Some("tool_use") => {
                        tool_calls.push(ModelToolCallRequest {
                            provider_call_id: b
                                .get("id")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("call_1")
                                .to_owned(),
                            name: b
                                .get("name")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("unknown")
                                .to_owned(),
                            arguments: b.get("input").cloned().unwrap_or_else(|| serde_json::json!({})),
                        });
                    }
                    _ => {}
                }
            }
        }
        let u = raw.get("usage");
        let usage = ModelUsage {
            input_tokens_total: u.and_then(|x| x.get("input_tokens")).and_then(serde_json::Value::as_u64).unwrap_or(0),
            uncached_input_tokens: None,
            output_tokens_total: u.and_then(|x| x.get("output_tokens")).and_then(serde_json::Value::as_u64).unwrap_or(0),
            reasoning_output_tokens: None,
            cache_read_input_tokens: u.and_then(|x| x.get("cache_read_input_tokens")).and_then(serde_json::Value::as_u64),
            cache_write_input_tokens: u.and_then(|x| x.get("cache_creation_input_tokens")).and_then(serde_json::Value::as_u64),
        }
        .normalize();
        let stop_reason = if !tool_calls.is_empty() {
            ModelOutputStopReason::ToolUse
        } else {
            ModelOutputStopReason::EndTurn
        };
        let deltas = build_synthetic_deltas(&text, &reasoning, &tool_calls, stop_reason, &usage);
        Ok(ModelInvokeResponse {
            text,
            reasoning,
            tool_calls,
            stop_reason,
            usage,
            served_model: raw
                .get("model")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(&req.model_name)
                .to_owned(),
            provider_metadata: Some(serde_json::json!({"format": "anthropic-messages"})),
            deltas,
        })
    }

    async fn invoke_openai_responses(&self, req: &ModelInvokeRequest) -> DomainResult<ModelInvokeResponse> {
        let url = self.build_url(&req.base_url, "/responses", req.endpoint_path.as_deref())?;
        let input: Vec<serde_json::Value> = req
            .messages
            .iter()
            .filter_map(|m| match m {
                ModelChatMessage::User { content } => Some(serde_json::json!({"role": "user", "content": content})),
                ModelChatMessage::Assistant { content, .. } => Some(serde_json::json!({"role": "assistant", "content": content})),
                ModelChatMessage::Tool { tool_call_id, content, .. } => Some(serde_json::json!({
                    "type": "function_call_output",
                    "call_id": tool_call_id,
                    "output": content,
                })),
                ModelChatMessage::System { .. } => None,
            })
            .collect();
        let mut body = serde_json::json!({
            "model": req.model_name,
            "instructions": req.system_instruction,
            "input": input,
            "store": false,
            "stream": false,
        });
        if !req.tools.is_empty() {
            let tools: Vec<serde_json::Value> = req
                .tools
                .iter()
                .map(|t| {
                    serde_json::json!({
                        "type": "function",
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.input_schema,
                        "strict": false,
                    })
                })
                .collect();
            body["tools"] = serde_json::Value::Array(tools);
        }
        let mut http_req = self.client.post(&url).json(&body);
        if let (Some(k), Some(v)) = (&req.auth_header_name, &req.auth_header_value) {
            http_req = http_req.header(k, v);
        }
        let resp = http_req
            .send()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        let status = resp.status();
        let raw: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        if !status.is_success() {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("openai-responses HTTP {status}: {raw}"),
            ));
        }

        let mut text = raw
            .get("output_text")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        let mut tool_calls = Vec::new();
        if let Some(arr) = raw.get("output").and_then(serde_json::Value::as_array) {
            for item in arr {
                match item.get("type").and_then(serde_json::Value::as_str) {
                    Some("message") if text.is_empty() => {
                        if let Some(parts) = item.get("content").and_then(serde_json::Value::as_array) {
                            for p in parts {
                                if let Some(t) = p.get("text").and_then(serde_json::Value::as_str) {
                                    text.push_str(t);
                                }
                            }
                        }
                    }
                    Some("function_call") => {
                        let args_str = item
                            .get("arguments")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("{}");
                        tool_calls.push(ModelToolCallRequest {
                            provider_call_id: item
                                .get("call_id")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("call_1")
                                .to_owned(),
                            name: item
                                .get("name")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("unknown")
                                .to_owned(),
                            arguments: serde_json::from_str(args_str)
                                .unwrap_or_else(|_| serde_json::json!({})),
                        });
                    }
                    _ => {}
                }
            }
        }
        let u = raw.get("usage");
        let usage = ModelUsage {
            input_tokens_total: u.and_then(|x| x.get("input_tokens")).and_then(serde_json::Value::as_u64).unwrap_or(0),
            uncached_input_tokens: None,
            output_tokens_total: u.and_then(|x| x.get("output_tokens")).and_then(serde_json::Value::as_u64).unwrap_or(0),
            reasoning_output_tokens: None,
            cache_read_input_tokens: None,
            cache_write_input_tokens: None,
        }
        .normalize();
        let stop_reason = if !tool_calls.is_empty() {
            ModelOutputStopReason::ToolUse
        } else {
            ModelOutputStopReason::EndTurn
        };
        let deltas = build_synthetic_deltas(&text, &None, &tool_calls, stop_reason, &usage);
        Ok(ModelInvokeResponse {
            text,
            reasoning: None,
            tool_calls,
            stop_reason,
            usage,
            served_model: req.model_name.clone(),
            provider_metadata: Some(serde_json::json!({"format": "openai-responses"})),
            deltas,
        })
    }
}

fn build_synthetic_deltas(
    text: &str,
    reasoning: &Option<String>,
    tool_calls: &[ModelToolCallRequest],
    stop_reason: ModelOutputStopReason,
    usage: &ModelUsage,
) -> Vec<ModelDeltaKind> {
    let mut deltas = Vec::new();
    let mut idx = 0usize;
    if let Some(r) = reasoning {
        deltas.push(ModelDeltaKind::BlockStart {
            block_index: idx,
            block: StreamBlockStart::Thinking,
        });
        deltas.push(ModelDeltaKind::ThinkingDelta {
            block_index: idx,
            delta: r.clone(),
        });
        deltas.push(ModelDeltaKind::BlockStop { block_index: idx });
        idx += 1;
    }
    if !text.is_empty() {
        deltas.push(ModelDeltaKind::BlockStart {
            block_index: idx,
            block: StreamBlockStart::Text,
        });
        deltas.push(ModelDeltaKind::TextDelta {
            block_index: idx,
            delta: text.to_owned(),
        });
        deltas.push(ModelDeltaKind::BlockStop { block_index: idx });
        idx += 1;
    }
    for tc in tool_calls {
        deltas.push(ModelDeltaKind::BlockStart {
            block_index: idx,
            block: StreamBlockStart::ToolUse {
                tool_call_id: tc.provider_call_id.clone(),
                tool_name: tc.name.clone(),
            },
        });
        deltas.push(ModelDeltaKind::ToolArgumentsDelta {
            block_index: idx,
            delta: serde_json::to_string(&tc.arguments).unwrap_or_else(|_| "{}".to_owned()),
        });
        deltas.push(ModelDeltaKind::BlockStop { block_index: idx });
        idx += 1;
    }
    let stream_reason = match stop_reason {
        ModelOutputStopReason::EndTurn => ModelStreamStopReason::EndTurn,
        ModelOutputStopReason::ToolUse => ModelStreamStopReason::ToolUse,
        ModelOutputStopReason::MaxTokens => ModelStreamStopReason::MaxTokens,
        ModelOutputStopReason::Refusal => ModelStreamStopReason::Refusal,
        ModelOutputStopReason::ContentFilter => ModelStreamStopReason::ContentFilter,
        ModelOutputStopReason::Error => ModelStreamStopReason::Unknown,
    };
    deltas.push(ModelDeltaKind::MessageStop {
        stop: StreamMessageStop {
            reason: stream_reason,
            usage: usage.clone(),
        },
    });
    deltas
}

#[async_trait]
impl ModelProviderPort for ReqwestModelProvider {
    async fn invoke(&self, req: ModelInvokeRequest) -> DomainResult<ModelInvokeResponse> {
        match req.api_format {
            ModelApiFormat::OllamaNative => self.invoke_ollama_native(&req).await,
            ModelApiFormat::OpenaiChatCompletions => self.invoke_openai_chat(&req).await,
            ModelApiFormat::OpenaiResponses => self.invoke_openai_responses(&req).await,
            ModelApiFormat::AnthropicMessages => self.invoke_anthropic(&req).await,
        }
    }

    async fn list_models(
        &self,
        api_format: ModelApiFormat,
        base_url: &str,
        auth_header: Option<(&str, &str)>,
    ) -> DomainResult<Vec<DiscoveredModel>> {
        let path = match api_format {
            ModelApiFormat::OllamaNative => "/api/tags",
            _ => "/models",
        };
        let url = self.build_url(base_url, path, None)?;
        let mut req = self.client.get(&url);
        if let Some((k, v)) = auth_header {
            req = req.header(k, v);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        let raw: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        let mut out = Vec::new();
        if let Some(arr) = raw
            .get("models")
            .or_else(|| raw.get("data"))
            .and_then(serde_json::Value::as_array)
        {
            for item in arr {
                if let Some(id) = item
                    .get("name")
                    .or_else(|| item.get("id"))
                    .and_then(serde_json::Value::as_str)
                {
                    out.push(DiscoveredModel {
                        id: id.to_owned(),
                        context_window_tokens: item
                            .get("context_length")
                            .and_then(serde_json::Value::as_u64)
                            .map(|v| v as u32),
                        max_output_tokens: None,
                        supports_tools: true,
                        supports_reasoning: true,
                    });
                }
            }
        }
        Ok(out)
    }
}
