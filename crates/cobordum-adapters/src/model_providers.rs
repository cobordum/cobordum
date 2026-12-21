//! Model Provider HTTP Adapter supporting ALL Cobordum wire protocols + Native Local Ollama:
//! - `OllamaNative` (`/api/chat`, `/api/tags` — full tool calling, thinking & NDJSON streaming)
//! - `OpenaiChatCompletions` (`/chat/completions` + OpenRouter/Bedrock variants + SSE streaming + `/models`)
//! - `OpenaiResponses` (`/responses` + SSE streaming)
//! - `AnthropicMessages` (`/messages` with `Anthropic-Version: 2023-06-01` + SSE streaming + `/models`)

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
use std::collections::BTreeMap;
use std::time::Duration;
use uuid::Uuid;

const MAX_MODEL_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct ReqwestModelProvider {
    client: reqwest::Client,
    ssrf: SsrfPolicy,
}

impl ReqwestModelProvider {
    pub fn new(ssrf: SsrfPolicy) -> DomainResult<Self> {
        let client = crate::ssrf_http::build_ssrf_safe_client(
            ssrf.clone(),
            Duration::from_secs(300),
            "cobordum-model-client/1.0",
        )?;
        Ok(Self { client, ssrf })
    }

    fn build_url(
        &self,
        base_url: &str,
        default_path: &str,
        override_path: Option<&str>,
    ) -> DomainResult<url::Url> {
        let base = base_url.trim_end_matches('/');
        let path = override_path.unwrap_or(default_path);
        let full = if path.starts_with('/') {
            format!("{base}{path}")
        } else {
            format!("{base}/{path}")
        };
        self.ssrf.validate_endpoint_url(&full, "model_provider")
    }

    fn client_for_url(&self, url: &url::Url) -> DomainResult<reqwest::Client> {
        if self.ssrf.has_port_scoped_allowlist_entries() {
            crate::ssrf_http::build_ssrf_safe_client_for_url_with_ua(
                &self.ssrf,
                url,
                Duration::from_secs(300),
                "cobordum-model-client/1.0",
            )
        } else {
            Ok(self.client.clone())
        }
    }

    async fn check_status_and_read_json(
        resp: reqwest::Response,
        provider_label: &str,
    ) -> DomainResult<serde_json::Value> {
        let status = resp.status();
        if !status.is_success() {
            let err_bytes = crate::ssrf_http::read_bounded_response(resp, MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default();
            let err_text = String::from_utf8_lossy(&err_bytes);
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("{provider_label} HTTP {status}: {err_text}"),
            ));
        }
        let bytes = crate::ssrf_http::read_bounded_response(resp, MAX_MODEL_RESPONSE_BYTES).await?;
        serde_json::from_slice(&bytes).map_err(|e| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("{provider_label} JSON parse error: {e}"),
            )
        })
    }

    async fn ensure_stream_success(
        resp: reqwest::Response,
        provider_label: &str,
    ) -> DomainResult<reqwest::Response> {
        let status = resp.status();
        if !status.is_success() {
            let err_bytes = crate::ssrf_http::read_bounded_response(resp, MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default();
            let err_text = String::from_utf8_lossy(&err_bytes);
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("{provider_label} HTTP {status}: {err_text}"),
            ));
        }
        Ok(resp)
    }

    async fn invoke_ollama_native(
        &self,
        req: &ModelInvokeRequest,
    ) -> DomainResult<ModelInvokeResponse> {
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
                ModelChatMessage::Assistant {
                    content,
                    tool_calls,
                } => {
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
                ModelChatMessage::Tool {
                    tool_name, content, ..
                } => {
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
            "stream": req.stream_deltas,
            "think": req.reasoning_effort.is_some(),
        });
        if !tools.is_empty() {
            body["tools"] = serde_json::Value::Array(tools);
        }
        if let Some(max_tok) = req.max_output_tokens {
            body["options"] = serde_json::json!({"num_predict": max_tok});
        }

        let client = self.client_for_url(&url)?;
        let mut http_req = client.post(url.as_str()).json(&body);
        if let (Some(k), Some(v)) = (&req.auth_header_name, &req.auth_header_value) {
            http_req = http_req.header(k, v);
        }
        for (k, v) in &req.extra_headers {
            http_req = http_req.header(k, v);
        }

        let resp = http_req.send().await.map_err(|e| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("ollama request failed: {e}"),
            )
        })?;

        if req.stream_deltas {
            let resp = Self::ensure_stream_success(resp, "ollama").await?;
            return parse_ollama_ndjson_stream(resp, &req.model_name).await;
        }

        let raw = Self::check_status_and_read_json(resp, "ollama").await?;
        let msg = raw
            .get("message")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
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

        let tool_calls = parse_ollama_tool_calls(&msg);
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
        let done_reason = raw
            .get("done_reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let stop_reason = if !tool_calls.is_empty() {
            ModelOutputStopReason::ToolUse
        } else if done_reason == "length" {
            ModelOutputStopReason::MaxTokens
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

    async fn invoke_openai_chat(
        &self,
        req: &ModelInvokeRequest,
    ) -> DomainResult<ModelInvokeResponse> {
        let url = self.build_url(
            &req.base_url,
            "/chat/completions",
            req.endpoint_path.as_deref(),
        )?;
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
                ModelChatMessage::Assistant {
                    content,
                    tool_calls,
                } => {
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
                ModelChatMessage::Tool {
                    tool_call_id,
                    content,
                    ..
                } => {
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
            "stream": req.stream_deltas,
        });
        if req.stream_deltas {
            body["stream_options"] = serde_json::json!({"include_usage": true});
        }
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
        if let Some(effort) = &req.reasoning_effort {
            body["reasoning_effort"] = serde_json::json!(effort);
        }

        let client = self.client_for_url(&url)?;
        let mut http_req = client.post(url.as_str()).json(&body);
        if req.api_variant == ModelApiVariant::Openrouter {
            http_req = http_req
                .header("HTTP-Referer", "https://cobordum.dev")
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

        if req.stream_deltas {
            let resp = Self::ensure_stream_success(resp, "openai-chat").await?;
            return parse_openai_chat_sse_stream(resp, &req.model_name).await;
        }

        let raw = Self::check_status_and_read_json(resp, "openai-chat").await?;
        let choice = raw
            .get("choices")
            .and_then(|c| c.get(0))
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let msg = choice
            .get("message")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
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
                let func = tc
                    .get("function")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null);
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

        let usage = parse_openai_chat_usage(raw.get("usage"));
        let finish = choice
            .get("finish_reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("stop");
        let stop_reason = map_openai_finish_reason(finish, !tool_calls.is_empty());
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

    async fn invoke_anthropic(
        &self,
        req: &ModelInvokeRequest,
    ) -> DomainResult<ModelInvokeResponse> {
        let url = self.build_url(&req.base_url, "/messages", req.endpoint_path.as_deref())?;
        let mut msgs: Vec<serde_json::Value> = Vec::new();
        for m in &req.messages {
            match m {
                ModelChatMessage::User { content } => {
                    msgs.push(serde_json::json!({"role": "user", "content": content}));
                }
                ModelChatMessage::Assistant {
                    content,
                    tool_calls,
                } => {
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
                ModelChatMessage::Tool {
                    tool_call_id,
                    content,
                    ..
                } => {
                    let block = serde_json::json!({
                        "type": "tool_result",
                        "tool_use_id": tool_call_id,
                        "content": content,
                    });
                    // Coalesce consecutive tool_result messages into a SINGLE user message array.
                    let can_append = msgs.last().is_some_and(|prev| {
                        prev.get("role").and_then(serde_json::Value::as_str) == Some("user")
                            && prev
                                .get("content")
                                .and_then(serde_json::Value::as_array)
                                .is_some_and(|arr| {
                                    arr.first()
                                        .and_then(|b| b.get("type"))
                                        .and_then(serde_json::Value::as_str)
                                        == Some("tool_result")
                                })
                    });
                    if can_append
                        && let Some(arr) = msgs
                            .last_mut()
                            .and_then(|prev| prev.get_mut("content"))
                            .and_then(serde_json::Value::as_array_mut)
                    {
                        arr.push(block);
                    } else {
                        msgs.push(serde_json::json!({
                            "role": "user",
                            "content": [block],
                        }));
                    }
                }
                ModelChatMessage::System { .. } => {}
            }
        }
        let mut body = serde_json::json!({
            "model": req.model_name,
            "max_tokens": req.max_output_tokens.unwrap_or(4096),
            "system": req.system_instruction,
            "messages": msgs,
            "stream": req.stream_deltas,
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

        let client = self.client_for_url(&url)?;
        let mut http_req = client
            .post(url.as_str())
            .header("Anthropic-Version", "2023-06-01")
            .json(&body);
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

        if req.stream_deltas {
            let resp = Self::ensure_stream_success(resp, "anthropic").await?;
            return parse_anthropic_sse_stream(resp, &req.model_name).await;
        }

        let raw = Self::check_status_and_read_json(resp, "anthropic").await?;
        let mut text = String::new();
        let mut thinking_buf = String::new();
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
                        if let Some(t) = b.get("thinking").and_then(serde_json::Value::as_str)
                            && !t.is_empty()
                        {
                            if !thinking_buf.is_empty() {
                                thinking_buf.push('\n');
                            }
                            thinking_buf.push_str(t);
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
                            arguments: b
                                .get("input")
                                .cloned()
                                .unwrap_or_else(|| serde_json::json!({})),
                        });
                    }
                    _ => {}
                }
            }
        }
        let reasoning = (!thinking_buf.is_empty()).then_some(thinking_buf);
        let u = raw.get("usage");
        let usage = ModelUsage {
            input_tokens_total: u
                .and_then(|x| x.get("input_tokens"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            uncached_input_tokens: None,
            output_tokens_total: u
                .and_then(|x| x.get("output_tokens"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            reasoning_output_tokens: None,
            cache_read_input_tokens: u
                .and_then(|x| x.get("cache_read_input_tokens"))
                .and_then(serde_json::Value::as_u64),
            cache_write_input_tokens: u
                .and_then(|x| x.get("cache_creation_input_tokens"))
                .and_then(serde_json::Value::as_u64),
        }
        .normalize();

        let stop_reason = map_anthropic_stop_reason(
            raw.get("stop_reason").and_then(serde_json::Value::as_str),
            !tool_calls.is_empty(),
        );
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

    async fn invoke_openai_responses(
        &self,
        req: &ModelInvokeRequest,
    ) -> DomainResult<ModelInvokeResponse> {
        let url = self.build_url(&req.base_url, "/responses", req.endpoint_path.as_deref())?;
        let mut input: Vec<serde_json::Value> = Vec::new();
        for m in &req.messages {
            match m {
                ModelChatMessage::User { content } => {
                    input.push(serde_json::json!({"role": "user", "content": content}));
                }
                ModelChatMessage::Assistant {
                    content,
                    tool_calls,
                } => {
                    if !content.is_empty() {
                        input.push(serde_json::json!({"role": "assistant", "content": content}));
                    }
                    for tc in tool_calls {
                        input.push(serde_json::json!({
                            "type": "function_call",
                            "call_id": tc.provider_call_id,
                            "name": tc.name,
                            "arguments": serde_json::to_string(&tc.arguments).unwrap_or_else(|_| "{}".to_owned()),
                        }));
                    }
                }
                ModelChatMessage::Tool {
                    tool_call_id,
                    content,
                    ..
                } => {
                    input.push(serde_json::json!({
                        "type": "function_call_output",
                        "call_id": tool_call_id,
                        "output": content,
                    }));
                }
                ModelChatMessage::System { .. } => {}
            }
        }

        let mut body = serde_json::json!({
            "model": req.model_name,
            "instructions": req.system_instruction,
            "input": input,
            "store": false,
            "stream": req.stream_deltas,
        });
        if let Some(max_tok) = req.max_output_tokens {
            body["max_output_tokens"] = serde_json::json!(max_tok);
        }
        if let Some(effort) = &req.reasoning_effort {
            body["reasoning"] = serde_json::json!({"effort": effort});
        }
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

        let client = self.client_for_url(&url)?;
        let mut http_req = client.post(url.as_str()).json(&body);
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

        if req.stream_deltas {
            let resp = Self::ensure_stream_success(resp, "openai-responses").await?;
            return parse_openai_responses_sse_stream(resp, &req.model_name).await;
        }

        let raw = Self::check_status_and_read_json(resp, "openai-responses").await?;
        Ok(parse_openai_responses_json(&raw, &req.model_name))
    }
}

fn parse_ollama_tool_calls(msg: &serde_json::Value) -> Vec<ModelToolCallRequest> {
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
    tool_calls
}

fn parse_openai_chat_usage(usage_obj: Option<&serde_json::Value>) -> ModelUsage {
    ModelUsage {
        input_tokens_total: usage_obj
            .and_then(|u| u.get("prompt_tokens"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        uncached_input_tokens: None,
        output_tokens_total: usage_obj
            .and_then(|u| u.get("completion_tokens"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        reasoning_output_tokens: usage_obj
            .and_then(|u| u.get("completion_tokens_details"))
            .and_then(|d| d.get("reasoning_tokens"))
            .and_then(serde_json::Value::as_u64),
        cache_read_input_tokens: usage_obj
            .and_then(|u| u.get("prompt_tokens_details"))
            .and_then(|d| d.get("cached_tokens"))
            .and_then(serde_json::Value::as_u64),
        cache_write_input_tokens: None,
    }
    .normalize()
}

fn map_openai_finish_reason(finish: &str, has_tool_calls: bool) -> ModelOutputStopReason {
    if has_tool_calls || finish == "tool_calls" {
        ModelOutputStopReason::ToolUse
    } else if finish == "length" {
        ModelOutputStopReason::MaxTokens
    } else if finish == "content_filter" {
        ModelOutputStopReason::ContentFilter
    } else {
        ModelOutputStopReason::EndTurn
    }
}

fn map_anthropic_stop_reason(stop: Option<&str>, has_tool_calls: bool) -> ModelOutputStopReason {
    match stop {
        Some("max_tokens") => ModelOutputStopReason::MaxTokens,
        Some("tool_use") => ModelOutputStopReason::ToolUse,
        Some("refusal") => ModelOutputStopReason::Refusal,
        Some("end_turn") | Some("stop_sequence") => ModelOutputStopReason::EndTurn,
        _ if has_tool_calls => ModelOutputStopReason::ToolUse,
        _ => ModelOutputStopReason::EndTurn,
    }
}

fn map_stream_stop_reason(stop_reason: ModelOutputStopReason) -> ModelStreamStopReason {
    match stop_reason {
        ModelOutputStopReason::EndTurn => ModelStreamStopReason::EndTurn,
        ModelOutputStopReason::ToolUse => ModelStreamStopReason::ToolUse,
        ModelOutputStopReason::MaxTokens => ModelStreamStopReason::MaxTokens,
        ModelOutputStopReason::Refusal => ModelStreamStopReason::Refusal,
        ModelOutputStopReason::ContentFilter => ModelStreamStopReason::ContentFilter,
        ModelOutputStopReason::Error => ModelStreamStopReason::Unknown,
    }
}

fn parse_openai_responses_json(
    raw: &serde_json::Value,
    requested_model: &str,
) -> ModelInvokeResponse {
    let mut text = raw
        .get("output_text")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let mut reasoning_buf = String::new();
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
                Some("reasoning") => {
                    if let Some(summary) = item.get("summary").and_then(serde_json::Value::as_array)
                    {
                        for s in summary {
                            if let Some(t) = s.get("text").and_then(serde_json::Value::as_str)
                                && !t.is_empty()
                            {
                                if !reasoning_buf.is_empty() {
                                    reasoning_buf.push('\n');
                                }
                                reasoning_buf.push_str(t);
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
    let reasoning = (!reasoning_buf.is_empty()).then_some(reasoning_buf);
    let u = raw.get("usage");
    let usage = ModelUsage {
        input_tokens_total: u
            .and_then(|x| x.get("input_tokens"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        uncached_input_tokens: None,
        output_tokens_total: u
            .and_then(|x| x.get("output_tokens"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        reasoning_output_tokens: u
            .and_then(|x| x.get("output_tokens_details"))
            .and_then(|d| d.get("reasoning_tokens"))
            .and_then(serde_json::Value::as_u64),
        cache_read_input_tokens: u
            .and_then(|x| x.get("input_tokens_details"))
            .and_then(|d| d.get("cached_tokens"))
            .and_then(serde_json::Value::as_u64),
        cache_write_input_tokens: None,
    }
    .normalize();

    let status_str = raw.get("status").and_then(serde_json::Value::as_str);
    let incomplete_reason = raw
        .pointer("/incomplete_details/reason")
        .and_then(serde_json::Value::as_str);
    let stop_reason = if !tool_calls.is_empty() {
        ModelOutputStopReason::ToolUse
    } else if status_str == Some("incomplete") {
        if incomplete_reason == Some("content_filter") {
            ModelOutputStopReason::ContentFilter
        } else {
            ModelOutputStopReason::MaxTokens
        }
    } else {
        ModelOutputStopReason::EndTurn
    };
    let served_model = raw
        .get("model")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(requested_model)
        .to_owned();
    let deltas = build_synthetic_deltas(&text, &reasoning, &tool_calls, stop_reason, &usage);
    ModelInvokeResponse {
        text,
        reasoning,
        tool_calls,
        stop_reason,
        usage,
        served_model,
        provider_metadata: Some(serde_json::json!({"format": "openai-responses"})),
        deltas,
    }
}

/// Streams a `reqwest::Response` incrementally line-by-line up to `MAX_MODEL_RESPONSE_BYTES`.
async fn for_each_bounded_line<F>(mut resp: reqwest::Response, mut on_line: F) -> DomainResult<()>
where
    F: FnMut(&str) -> DomainResult<bool>,
{
    let mut total_bytes: usize = 0;
    let mut pending = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?
    {
        total_bytes = total_bytes.saturating_add(chunk.len());
        if total_bytes > MAX_MODEL_RESPONSE_BYTES {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("model stream exceeded {MAX_MODEL_RESPONSE_BYTES} byte cap"),
            ));
        }
        pending.extend_from_slice(&chunk);
        let mut start = 0usize;
        while let Some(rel_nl) = pending[start..].iter().position(|&b| b == b'\n') {
            let nl = start + rel_nl;
            let mut line_bytes = &pending[start..nl];
            if line_bytes.ends_with(b"\r") {
                line_bytes = &line_bytes[..line_bytes.len() - 1];
            }
            let line = String::from_utf8_lossy(line_bytes);
            let keep_going = on_line(&line)?;
            start = nl + 1;
            if !keep_going {
                return Ok(());
            }
        }
        if start > 0 {
            pending.drain(..start);
        }
    }
    if !pending.is_empty() {
        let mut line_bytes = pending.as_slice();
        if line_bytes.ends_with(b"\r") {
            line_bytes = &line_bytes[..line_bytes.len() - 1];
        }
        let line = String::from_utf8_lossy(line_bytes);
        let _ = on_line(&line)?;
    }
    Ok(())
}

/// Real line-by-line NDJSON streaming parser for Ollama `/api/chat` (`stream: true`).
async fn parse_ollama_ndjson_stream(
    resp: reqwest::Response,
    requested_model: &str,
) -> DomainResult<ModelInvokeResponse> {
    let mut text = String::new();
    let mut thinking_buf = String::new();
    let mut tool_calls: Vec<ModelToolCallRequest> = Vec::new();
    let mut deltas: Vec<ModelDeltaKind> = Vec::new();
    let mut next_block_idx = 0usize;
    let mut thinking_block_idx: Option<usize> = None;
    let mut text_block_idx: Option<usize> = None;
    let mut usage = ModelUsage::default();
    let mut done_reason = String::new();
    let mut served_model = requested_model.to_owned();

    for_each_bounded_line(resp, |line| {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Ok(true);
        }
        let chunk: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("ollama NDJSON stream parse error: {e}"),
            )
        })?;
        if let Some(m) = chunk.get("model").and_then(serde_json::Value::as_str)
            && !m.is_empty()
        {
            served_model = m.to_owned();
        }
        if let Some(msg) = chunk.get("message") {
            if let Some(th) = msg.get("thinking").and_then(serde_json::Value::as_str)
                && !th.is_empty()
            {
                let idx = *thinking_block_idx.get_or_insert_with(|| {
                    let i = next_block_idx;
                    next_block_idx += 1;
                    deltas.push(ModelDeltaKind::BlockStart {
                        block_index: i,
                        block: StreamBlockStart::Thinking,
                    });
                    i
                });
                thinking_buf.push_str(th);
                deltas.push(ModelDeltaKind::ThinkingDelta {
                    block_index: idx,
                    delta: th.to_owned(),
                });
            }
            if let Some(ct) = msg.get("content").and_then(serde_json::Value::as_str)
                && !ct.is_empty()
            {
                if let Some(t_idx) = thinking_block_idx.take() {
                    deltas.push(ModelDeltaKind::BlockStop { block_index: t_idx });
                }
                let idx = *text_block_idx.get_or_insert_with(|| {
                    let i = next_block_idx;
                    next_block_idx += 1;
                    deltas.push(ModelDeltaKind::BlockStart {
                        block_index: i,
                        block: StreamBlockStart::Text,
                    });
                    i
                });
                text.push_str(ct);
                deltas.push(ModelDeltaKind::TextDelta {
                    block_index: idx,
                    delta: ct.to_owned(),
                });
            }
            let chunk_tcs = parse_ollama_tool_calls(msg);
            for tc in chunk_tcs {
                if let Some(t_idx) = thinking_block_idx.take() {
                    deltas.push(ModelDeltaKind::BlockStop { block_index: t_idx });
                }
                if let Some(txt_idx) = text_block_idx.take() {
                    deltas.push(ModelDeltaKind::BlockStop {
                        block_index: txt_idx,
                    });
                }
                let idx = next_block_idx;
                next_block_idx += 1;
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
                tool_calls.push(tc);
            }
        }
        if chunk.get("done").and_then(serde_json::Value::as_bool) == Some(true) {
            let input_tokens = chunk
                .get("prompt_eval_count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let output_tokens = chunk
                .get("eval_count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            usage = ModelUsage {
                input_tokens_total: input_tokens,
                uncached_input_tokens: Some(input_tokens),
                output_tokens_total: output_tokens,
                reasoning_output_tokens: None,
                cache_read_input_tokens: None,
                cache_write_input_tokens: None,
            };
            if let Some(dr) = chunk.get("done_reason").and_then(serde_json::Value::as_str) {
                done_reason = dr.to_owned();
            }
            return Ok(false);
        }
        Ok(true)
    })
    .await?;

    if let Some(t_idx) = thinking_block_idx.take() {
        deltas.push(ModelDeltaKind::BlockStop { block_index: t_idx });
    }
    if let Some(txt_idx) = text_block_idx.take() {
        deltas.push(ModelDeltaKind::BlockStop {
            block_index: txt_idx,
        });
    }
    let stop_reason = if !tool_calls.is_empty() {
        ModelOutputStopReason::ToolUse
    } else if done_reason == "length" {
        ModelOutputStopReason::MaxTokens
    } else {
        ModelOutputStopReason::EndTurn
    };
    deltas.push(ModelDeltaKind::MessageStop {
        stop: StreamMessageStop {
            reason: map_stream_stop_reason(stop_reason),
            usage: usage.clone(),
        },
    });
    let reasoning = (!thinking_buf.is_empty()).then_some(thinking_buf);
    Ok(ModelInvokeResponse {
        text,
        reasoning,
        tool_calls,
        stop_reason,
        usage,
        served_model,
        provider_metadata: Some(serde_json::json!({"provider": "ollama", "streamed": true})),
        deltas,
    })
}

/// Real SSE line-by-line streaming parser for OpenAI Chat Completions (`stream: true`).
async fn parse_openai_chat_sse_stream(
    resp: reqwest::Response,
    requested_model: &str,
) -> DomainResult<ModelInvokeResponse> {
    struct PartialToolCall {
        block_index: usize,
        id: String,
        name: String,
        arguments: String,
    }

    let mut text = String::new();
    let mut reasoning_buf = String::new();
    let mut deltas: Vec<ModelDeltaKind> = Vec::new();
    let mut next_block_idx = 0usize;
    let mut thinking_block_idx: Option<usize> = None;
    let mut text_block_idx: Option<usize> = None;
    let mut partial_tools: BTreeMap<usize, PartialToolCall> = BTreeMap::new();
    let mut usage = ModelUsage::default();
    let mut finish_reason = String::new();
    let mut served_model = requested_model.to_owned();

    for_each_bounded_line(resp, |line| {
        let trimmed = line.trim();
        let Some(data) = trimmed.strip_prefix("data:") else {
            return Ok(true);
        };
        let payload = data.trim();
        if payload.is_empty() {
            return Ok(true);
        }
        if payload == "[DONE]" {
            return Ok(false);
        }
        let chunk: serde_json::Value = serde_json::from_str(payload).map_err(|e| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("openai-chat SSE parse error: {e}"),
            )
        })?;
        if let Some(m) = chunk.get("model").and_then(serde_json::Value::as_str)
            && !m.is_empty()
        {
            served_model = m.to_owned();
        }
        if chunk.get("usage").is_some_and(|u| !u.is_null()) {
            usage = parse_openai_chat_usage(chunk.get("usage"));
        }
        if let Some(choice) = chunk.get("choices").and_then(|c| c.get(0)) {
            if let Some(fr) = choice
                .get("finish_reason")
                .and_then(serde_json::Value::as_str)
                && !fr.is_empty()
            {
                finish_reason = fr.to_owned();
            }
            if let Some(delta) = choice.get("delta") {
                if let Some(r) = delta
                    .get("reasoning")
                    .or_else(|| delta.get("reasoning_content"))
                    .and_then(serde_json::Value::as_str)
                    && !r.is_empty()
                {
                    let idx = *thinking_block_idx.get_or_insert_with(|| {
                        let i = next_block_idx;
                        next_block_idx += 1;
                        deltas.push(ModelDeltaKind::BlockStart {
                            block_index: i,
                            block: StreamBlockStart::Thinking,
                        });
                        i
                    });
                    reasoning_buf.push_str(r);
                    deltas.push(ModelDeltaKind::ThinkingDelta {
                        block_index: idx,
                        delta: r.to_owned(),
                    });
                }
                if let Some(c) = delta.get("content").and_then(serde_json::Value::as_str)
                    && !c.is_empty()
                {
                    if let Some(t_idx) = thinking_block_idx.take() {
                        deltas.push(ModelDeltaKind::BlockStop { block_index: t_idx });
                    }
                    let idx = *text_block_idx.get_or_insert_with(|| {
                        let i = next_block_idx;
                        next_block_idx += 1;
                        deltas.push(ModelDeltaKind::BlockStart {
                            block_index: i,
                            block: StreamBlockStart::Text,
                        });
                        i
                    });
                    text.push_str(c);
                    deltas.push(ModelDeltaKind::TextDelta {
                        block_index: idx,
                        delta: c.to_owned(),
                    });
                }
                if let Some(arr) = delta
                    .get("tool_calls")
                    .and_then(serde_json::Value::as_array)
                {
                    for tc in arr {
                        let tc_idx = tc
                            .get("index")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0) as usize;
                        let mut is_new = false;
                        let entry = partial_tools.entry(tc_idx).or_insert_with(|| {
                            is_new = true;
                            if let Some(t_idx) = thinking_block_idx.take() {
                                deltas.push(ModelDeltaKind::BlockStop { block_index: t_idx });
                            }
                            if let Some(txt_idx) = text_block_idx.take() {
                                deltas.push(ModelDeltaKind::BlockStop {
                                    block_index: txt_idx,
                                });
                            }
                            let blk = next_block_idx;
                            next_block_idx += 1;
                            let id = tc
                                .get("id")
                                .and_then(serde_json::Value::as_str)
                                .map(str::to_owned)
                                .unwrap_or_else(|| format!("call_{}", Uuid::now_v7().simple()));
                            let name = tc
                                .pointer("/function/name")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("")
                                .to_owned();
                            deltas.push(ModelDeltaKind::BlockStart {
                                block_index: blk,
                                block: StreamBlockStart::ToolUse {
                                    tool_call_id: id.clone(),
                                    tool_name: name.clone(),
                                },
                            });
                            PartialToolCall {
                                block_index: blk,
                                id,
                                name,
                                arguments: String::new(),
                            }
                        });
                        if !is_new {
                            if let Some(id) = tc.get("id").and_then(serde_json::Value::as_str)
                                && !id.is_empty()
                            {
                                entry.id = id.to_owned();
                            }
                            if let Some(name) = tc
                                .pointer("/function/name")
                                .and_then(serde_json::Value::as_str)
                                && !name.is_empty()
                            {
                                entry.name.push_str(name);
                            }
                        }
                        if let Some(args_delta) = tc
                            .pointer("/function/arguments")
                            .and_then(serde_json::Value::as_str)
                            && !args_delta.is_empty()
                        {
                            entry.arguments.push_str(args_delta);
                            deltas.push(ModelDeltaKind::ToolArgumentsDelta {
                                block_index: entry.block_index,
                                delta: args_delta.to_owned(),
                            });
                        }
                    }
                }
            }
        }
        Ok(true)
    })
    .await?;

    if let Some(t_idx) = thinking_block_idx.take() {
        deltas.push(ModelDeltaKind::BlockStop { block_index: t_idx });
    }
    if let Some(txt_idx) = text_block_idx.take() {
        deltas.push(ModelDeltaKind::BlockStop {
            block_index: txt_idx,
        });
    }
    let mut tool_calls = Vec::new();
    for (_, ptc) in partial_tools {
        deltas.push(ModelDeltaKind::BlockStop {
            block_index: ptc.block_index,
        });
        let args = serde_json::from_str(&ptc.arguments).unwrap_or_else(|_| serde_json::json!({}));
        tool_calls.push(ModelToolCallRequest {
            provider_call_id: ptc.id,
            name: if ptc.name.is_empty() {
                "unparseable_tool_call".to_owned()
            } else {
                ptc.name
            },
            arguments: args,
        });
    }

    let stop_reason = map_openai_finish_reason(&finish_reason, !tool_calls.is_empty());
    deltas.push(ModelDeltaKind::MessageStop {
        stop: StreamMessageStop {
            reason: map_stream_stop_reason(stop_reason),
            usage: usage.clone(),
        },
    });
    let reasoning = (!reasoning_buf.is_empty()).then_some(reasoning_buf);
    Ok(ModelInvokeResponse {
        text,
        reasoning,
        tool_calls,
        stop_reason,
        usage,
        served_model,
        provider_metadata: Some(
            serde_json::json!({"format": "openai-chat-completions", "streamed": true}),
        ),
        deltas,
    })
}

/// Real SSE line-by-line streaming parser for Anthropic Messages (`stream: true`).
async fn parse_anthropic_sse_stream(
    resp: reqwest::Response,
    requested_model: &str,
) -> DomainResult<ModelInvokeResponse> {
    struct ActiveTool {
        id: String,
        name: String,
        input_json: String,
    }

    let mut text = String::new();
    let mut thinking_buf = String::new();
    let mut active_tools: BTreeMap<usize, ActiveTool> = BTreeMap::new();
    let mut tool_calls: Vec<ModelToolCallRequest> = Vec::new();
    let mut deltas: Vec<ModelDeltaKind> = Vec::new();
    let mut usage = ModelUsage::default();
    let mut stop_reason_raw: Option<String> = None;
    let mut served_model = requested_model.to_owned();

    for_each_bounded_line(resp, |line| {
        let trimmed = line.trim();
        let Some(data) = trimmed.strip_prefix("data:") else {
            return Ok(true);
        };
        let payload = data.trim();
        if payload.is_empty() {
            return Ok(true);
        }
        let ev: serde_json::Value = serde_json::from_str(payload).map_err(|e| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("anthropic SSE parse error: {e}"),
            )
        })?;
        match ev.get("type").and_then(serde_json::Value::as_str) {
            Some("message_start") => {
                if let Some(msg) = ev.get("message") {
                    if let Some(m) = msg.get("model").and_then(serde_json::Value::as_str) {
                        served_model = m.to_owned();
                    }
                    if let Some(u) = msg.get("usage") {
                        usage.input_tokens_total = u
                            .get("input_tokens")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(usage.input_tokens_total);
                        usage.cache_read_input_tokens = u
                            .get("cache_read_input_tokens")
                            .and_then(serde_json::Value::as_u64)
                            .or(usage.cache_read_input_tokens);
                        usage.cache_write_input_tokens = u
                            .get("cache_creation_input_tokens")
                            .and_then(serde_json::Value::as_u64)
                            .or(usage.cache_write_input_tokens);
                    }
                }
            }
            Some("content_block_start") => {
                let idx = ev
                    .get("index")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                if let Some(cb) = ev.get("content_block") {
                    match cb.get("type").and_then(serde_json::Value::as_str) {
                        Some("text") => {
                            deltas.push(ModelDeltaKind::BlockStart {
                                block_index: idx,
                                block: StreamBlockStart::Text,
                            });
                            if let Some(t) = cb.get("text").and_then(serde_json::Value::as_str)
                                && !t.is_empty()
                            {
                                text.push_str(t);
                                deltas.push(ModelDeltaKind::TextDelta {
                                    block_index: idx,
                                    delta: t.to_owned(),
                                });
                            }
                        }
                        Some("thinking") => {
                            deltas.push(ModelDeltaKind::BlockStart {
                                block_index: idx,
                                block: StreamBlockStart::Thinking,
                            });
                            if let Some(t) = cb.get("thinking").and_then(serde_json::Value::as_str)
                                && !t.is_empty()
                            {
                                if !thinking_buf.is_empty() {
                                    thinking_buf.push('\n');
                                }
                                thinking_buf.push_str(t);
                                deltas.push(ModelDeltaKind::ThinkingDelta {
                                    block_index: idx,
                                    delta: t.to_owned(),
                                });
                            }
                        }
                        Some("tool_use") => {
                            let id = cb
                                .get("id")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("call_1")
                                .to_owned();
                            let name = cb
                                .get("name")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("unknown")
                                .to_owned();
                            deltas.push(ModelDeltaKind::BlockStart {
                                block_index: idx,
                                block: StreamBlockStart::ToolUse {
                                    tool_call_id: id.clone(),
                                    tool_name: name.clone(),
                                },
                            });
                            active_tools.insert(
                                idx,
                                ActiveTool {
                                    id,
                                    name,
                                    input_json: String::new(),
                                },
                            );
                        }
                        _ => {}
                    }
                }
            }
            Some("content_block_delta") => {
                let idx = ev
                    .get("index")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                if let Some(delta) = ev.get("delta") {
                    match delta.get("type").and_then(serde_json::Value::as_str) {
                        Some("text_delta") => {
                            if let Some(t) = delta.get("text").and_then(serde_json::Value::as_str)
                                && !t.is_empty()
                            {
                                text.push_str(t);
                                deltas.push(ModelDeltaKind::TextDelta {
                                    block_index: idx,
                                    delta: t.to_owned(),
                                });
                            }
                        }
                        Some("thinking_delta") => {
                            if let Some(t) =
                                delta.get("thinking").and_then(serde_json::Value::as_str)
                                && !t.is_empty()
                            {
                                thinking_buf.push_str(t);
                                deltas.push(ModelDeltaKind::ThinkingDelta {
                                    block_index: idx,
                                    delta: t.to_owned(),
                                });
                            }
                        }
                        Some("input_json_delta") => {
                            if let Some(pj) = delta
                                .get("partial_json")
                                .and_then(serde_json::Value::as_str)
                                && !pj.is_empty()
                            {
                                if let Some(at) = active_tools.get_mut(&idx) {
                                    at.input_json.push_str(pj);
                                }
                                deltas.push(ModelDeltaKind::ToolArgumentsDelta {
                                    block_index: idx,
                                    delta: pj.to_owned(),
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            Some("content_block_stop") => {
                let idx = ev
                    .get("index")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                if let Some(at) = active_tools.remove(&idx) {
                    let args = serde_json::from_str(&at.input_json)
                        .unwrap_or_else(|_| serde_json::json!({}));
                    tool_calls.push(ModelToolCallRequest {
                        provider_call_id: at.id,
                        name: at.name,
                        arguments: args,
                    });
                }
                deltas.push(ModelDeltaKind::BlockStop { block_index: idx });
            }
            Some("message_delta") => {
                if let Some(sr) = ev
                    .pointer("/delta/stop_reason")
                    .and_then(serde_json::Value::as_str)
                {
                    stop_reason_raw = Some(sr.to_owned());
                }
                if let Some(out_tok) = ev
                    .pointer("/usage/output_tokens")
                    .and_then(serde_json::Value::as_u64)
                {
                    usage.output_tokens_total = out_tok;
                }
            }
            Some("message_stop") => {
                return Ok(false);
            }
            Some("error") => {
                let msg = ev
                    .pointer("/error/message")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("anthropic stream error");
                return Err(DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    format!("anthropic SSE error: {msg}"),
                ));
            }
            _ => {}
        }
        Ok(true)
    })
    .await?;

    for (_, at) in active_tools {
        let args = serde_json::from_str(&at.input_json).unwrap_or_else(|_| serde_json::json!({}));
        tool_calls.push(ModelToolCallRequest {
            provider_call_id: at.id,
            name: at.name,
            arguments: args,
        });
    }
    let usage = usage.normalize();
    let stop_reason = map_anthropic_stop_reason(stop_reason_raw.as_deref(), !tool_calls.is_empty());
    deltas.push(ModelDeltaKind::MessageStop {
        stop: StreamMessageStop {
            reason: map_stream_stop_reason(stop_reason),
            usage: usage.clone(),
        },
    });
    let reasoning = (!thinking_buf.is_empty()).then_some(thinking_buf);
    Ok(ModelInvokeResponse {
        text,
        reasoning,
        tool_calls,
        stop_reason,
        usage,
        served_model,
        provider_metadata: Some(
            serde_json::json!({"format": "anthropic-messages", "streamed": true}),
        ),
        deltas,
    })
}

/// Real SSE line-by-line streaming parser for OpenAI Responses API (`stream: true`).
async fn parse_openai_responses_sse_stream(
    resp: reqwest::Response,
    requested_model: &str,
) -> DomainResult<ModelInvokeResponse> {
    struct PartialFn {
        block_index: usize,
        call_id: String,
        name: String,
        arguments: String,
    }

    let mut text = String::new();
    let mut reasoning_buf = String::new();
    let mut partial_fns: BTreeMap<usize, PartialFn> = BTreeMap::new();
    let mut tool_calls: Vec<ModelToolCallRequest> = Vec::new();
    let mut deltas: Vec<ModelDeltaKind> = Vec::new();
    let mut next_block_idx = 0usize;
    let mut thinking_block_idx: Option<usize> = None;
    let mut text_block_idx: Option<usize> = None;
    let mut final_response_obj: Option<serde_json::Value> = None;

    for_each_bounded_line(resp, |line| {
        let trimmed = line.trim();
        let Some(data) = trimmed.strip_prefix("data:") else {
            return Ok(true);
        };
        let payload = data.trim();
        if payload.is_empty() || payload == "[DONE]" {
            return Ok(payload != "[DONE]");
        }
        let ev: serde_json::Value = serde_json::from_str(payload).map_err(|e| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("openai-responses SSE parse error: {e}"),
            )
        })?;
        match ev.get("type").and_then(serde_json::Value::as_str) {
            Some("response.reasoning_summary_text.delta")
            | Some("response.reasoning_text.delta") => {
                if let Some(d) = ev.get("delta").and_then(serde_json::Value::as_str)
                    && !d.is_empty()
                {
                    let idx = *thinking_block_idx.get_or_insert_with(|| {
                        let i = next_block_idx;
                        next_block_idx += 1;
                        deltas.push(ModelDeltaKind::BlockStart {
                            block_index: i,
                            block: StreamBlockStart::Thinking,
                        });
                        i
                    });
                    reasoning_buf.push_str(d);
                    deltas.push(ModelDeltaKind::ThinkingDelta {
                        block_index: idx,
                        delta: d.to_owned(),
                    });
                }
            }
            Some("response.output_text.delta") => {
                if let Some(d) = ev.get("delta").and_then(serde_json::Value::as_str)
                    && !d.is_empty()
                {
                    if let Some(t_idx) = thinking_block_idx.take() {
                        deltas.push(ModelDeltaKind::BlockStop { block_index: t_idx });
                    }
                    let idx = *text_block_idx.get_or_insert_with(|| {
                        let i = next_block_idx;
                        next_block_idx += 1;
                        deltas.push(ModelDeltaKind::BlockStart {
                            block_index: i,
                            block: StreamBlockStart::Text,
                        });
                        i
                    });
                    text.push_str(d);
                    deltas.push(ModelDeltaKind::TextDelta {
                        block_index: idx,
                        delta: d.to_owned(),
                    });
                }
            }
            Some("response.output_item.added") => {
                let out_idx = ev
                    .get("output_index")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                if let Some(item) = ev.get("item")
                    && item.get("type").and_then(serde_json::Value::as_str) == Some("function_call")
                {
                    if let Some(t_idx) = thinking_block_idx.take() {
                        deltas.push(ModelDeltaKind::BlockStop { block_index: t_idx });
                    }
                    if let Some(txt_idx) = text_block_idx.take() {
                        deltas.push(ModelDeltaKind::BlockStop {
                            block_index: txt_idx,
                        });
                    }
                    let blk = next_block_idx;
                    next_block_idx += 1;
                    let call_id = item
                        .get("call_id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("call_1")
                        .to_owned();
                    let name = item
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned();
                    deltas.push(ModelDeltaKind::BlockStart {
                        block_index: blk,
                        block: StreamBlockStart::ToolUse {
                            tool_call_id: call_id.clone(),
                            tool_name: name.clone(),
                        },
                    });
                    partial_fns.insert(
                        out_idx,
                        PartialFn {
                            block_index: blk,
                            call_id,
                            name,
                            arguments: String::new(),
                        },
                    );
                }
            }
            Some("response.function_call_arguments.delta") => {
                let out_idx = ev
                    .get("output_index")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                if let Some(d) = ev.get("delta").and_then(serde_json::Value::as_str)
                    && !d.is_empty()
                    && let Some(pf) = partial_fns.get_mut(&out_idx)
                {
                    pf.arguments.push_str(d);
                    deltas.push(ModelDeltaKind::ToolArgumentsDelta {
                        block_index: pf.block_index,
                        delta: d.to_owned(),
                    });
                }
            }
            Some("response.output_item.done") => {
                let out_idx = ev
                    .get("output_index")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                if let Some(pf) = partial_fns.remove(&out_idx) {
                    deltas.push(ModelDeltaKind::BlockStop {
                        block_index: pf.block_index,
                    });
                    let args_str = if pf.arguments.is_empty() {
                        ev.pointer("/item/arguments")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("{}")
                    } else {
                        pf.arguments.as_str()
                    };
                    tool_calls.push(ModelToolCallRequest {
                        provider_call_id: pf.call_id,
                        name: pf.name,
                        arguments: serde_json::from_str(args_str)
                            .unwrap_or_else(|_| serde_json::json!({})),
                    });
                }
            }
            Some("response.completed") | Some("response.incomplete") => {
                if let Some(r) = ev.get("response") {
                    final_response_obj = Some(r.clone());
                }
                return Ok(false);
            }
            Some("response.failed") | Some("error") => {
                let msg = ev
                    .pointer("/response/error/message")
                    .or_else(|| ev.pointer("/error/message"))
                    .or_else(|| ev.get("message"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("openai-responses stream failed");
                return Err(DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    format!("openai-responses SSE error: {msg}"),
                ));
            }
            _ => {}
        }
        Ok(true)
    })
    .await?;

    if let Some(t_idx) = thinking_block_idx.take() {
        deltas.push(ModelDeltaKind::BlockStop { block_index: t_idx });
    }
    if let Some(txt_idx) = text_block_idx.take() {
        deltas.push(ModelDeltaKind::BlockStop {
            block_index: txt_idx,
        });
    }
    for (_, pf) in partial_fns {
        deltas.push(ModelDeltaKind::BlockStop {
            block_index: pf.block_index,
        });
        tool_calls.push(ModelToolCallRequest {
            provider_call_id: pf.call_id,
            name: pf.name,
            arguments: serde_json::from_str(&pf.arguments)
                .unwrap_or_else(|_| serde_json::json!({})),
        });
    }

    let (usage, stop_reason, served_model, fallback_reasoning) =
        if let Some(ref fin) = final_response_obj {
            let parsed = parse_openai_responses_json(fin, requested_model);
            let sr = if !tool_calls.is_empty() {
                ModelOutputStopReason::ToolUse
            } else {
                parsed.stop_reason
            };
            if text.is_empty() {
                text = parsed.text;
            }
            if tool_calls.is_empty() {
                tool_calls = parsed.tool_calls;
            }
            (parsed.usage, sr, parsed.served_model, parsed.reasoning)
        } else {
            let sr = if !tool_calls.is_empty() {
                ModelOutputStopReason::ToolUse
            } else {
                ModelOutputStopReason::EndTurn
            };
            (ModelUsage::default(), sr, requested_model.to_owned(), None)
        };

    deltas.push(ModelDeltaKind::MessageStop {
        stop: StreamMessageStop {
            reason: map_stream_stop_reason(stop_reason),
            usage: usage.clone(),
        },
    });
    let reasoning = if reasoning_buf.is_empty() {
        fallback_reasoning
    } else {
        Some(reasoning_buf)
    };
    Ok(ModelInvokeResponse {
        text,
        reasoning,
        tool_calls,
        stop_reason,
        usage,
        served_model,
        provider_metadata: Some(
            serde_json::json!({"format": "openai-responses", "streamed": true}),
        ),
        deltas,
    })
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
    deltas.push(ModelDeltaKind::MessageStop {
        stop: StreamMessageStop {
            reason: map_stream_stop_reason(stop_reason),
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
        let client = self.client_for_url(&url)?;
        let mut req = client.get(url.as_str());
        if api_format == ModelApiFormat::AnthropicMessages {
            req = req.header("Anthropic-Version", "2023-06-01");
        }
        if let Some((k, v)) = auth_header {
            req = req.header(k, v);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        let raw = Self::check_status_and_read_json(resp, "list_models").await?;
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn loopback_provider() -> ReqwestModelProvider {
        ReqwestModelProvider::new(SsrfPolicy {
            allowlist: vec![],
            allow_loopback: true,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn ollama_ndjson_streaming_honors_think_and_length_stop_reason() {
        let server = MockServer::start().await;
        let ndjson = concat!(
            "{\"model\":\"qwen3\",\"message\":{\"role\":\"assistant\",\"thinking\":\"plan\"},\"done\":false}\n",
            "{\"model\":\"qwen3\",\"message\":{\"role\":\"assistant\",\"content\":\"hel\"},\"done\":false}\n",
            "{\"model\":\"qwen3\",\"message\":{\"role\":\"assistant\",\"content\":\"lo\"},\"done\":false}\n",
            "{\"model\":\"qwen3\",\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true,\"done_reason\":\"length\",\"prompt_eval_count\":12,\"eval_count\":5}\n"
        );
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(ResponseTemplate::new(200).set_body_string(ndjson))
            .mount(&server)
            .await;

        let prov = loopback_provider();
        let resp = prov
            .invoke(ModelInvokeRequest {
                api_format: ModelApiFormat::OllamaNative,
                api_variant: ModelApiVariant::Default,
                base_url: server.uri(),
                endpoint_path: None,
                model_name: "qwen3".to_owned(),
                auth_header_name: None,
                auth_header_value: None,
                extra_headers: vec![],
                system_instruction: "sys".to_owned(),
                messages: vec![ModelChatMessage::User {
                    content: "hi".to_owned(),
                }],
                tools: vec![],
                max_output_tokens: Some(32),
                reasoning_effort: Some("medium".to_owned()),
                stream_deltas: true,
            })
            .await
            .unwrap();

        assert_eq!(resp.text, "hello");
        assert_eq!(resp.reasoning.as_deref(), Some("plan"));
        assert_eq!(resp.stop_reason, ModelOutputStopReason::MaxTokens);
        assert_eq!(resp.usage.input_tokens_total, 12);
        assert_eq!(resp.usage.output_tokens_total, 5);
        // Verify stream received real incremental text deltas ("hel" then "lo")
        let text_deltas: Vec<&str> = resp
            .deltas
            .iter()
            .filter_map(|d| match d {
                ModelDeltaKind::TextDelta { delta, .. } => Some(delta.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(text_deltas, vec!["hel", "lo"]);

        let reqs = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(body["think"], serde_json::json!(true));
        assert_eq!(body["stream"], serde_json::json!(true));
    }

    #[tokio::test]
    async fn openai_responses_serializes_assistant_tool_calls_extra_headers_and_incomplete() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/responses"))
            .and(header("X-Custom-Trace", "trace-42"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "model": "gpt-5",
                "status": "incomplete",
                "incomplete_details": { "reason": "max_output_tokens" },
                "output_text": "partial answer",
                "usage": { "input_tokens": 20, "output_tokens": 100 }
            })))
            .mount(&server)
            .await;

        let prov = loopback_provider();
        let resp = prov
            .invoke(ModelInvokeRequest {
                api_format: ModelApiFormat::OpenaiResponses,
                api_variant: ModelApiVariant::Default,
                base_url: server.uri(),
                endpoint_path: None,
                model_name: "gpt-5".to_owned(),
                auth_header_name: Some("Authorization".to_owned()),
                auth_header_value: Some("Bearer sk-test".to_owned()),
                extra_headers: vec![("X-Custom-Trace".to_owned(), "trace-42".to_owned())],
                system_instruction: "sys".to_owned(),
                messages: vec![
                    ModelChatMessage::Assistant {
                        content: "Calling tool".to_owned(),
                        tool_calls: vec![ModelToolCallRequest {
                            provider_call_id: "call_99".to_owned(),
                            name: "get_time".to_owned(),
                            arguments: serde_json::json!({"tz": "UTC"}),
                        }],
                    },
                    ModelChatMessage::Tool {
                        tool_call_id: "call_99".to_owned(),
                        tool_name: "get_time".to_owned(),
                        content: "12:00Z".to_owned(),
                    },
                ],
                tools: vec![],
                max_output_tokens: Some(100),
                reasoning_effort: None,
                stream_deltas: false,
            })
            .await
            .unwrap();

        assert_eq!(resp.stop_reason, ModelOutputStopReason::MaxTokens);
        assert_eq!(resp.text, "partial answer");

        let reqs = server.received_requests().await.unwrap();
        let sent: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(sent["max_output_tokens"], serde_json::json!(100));
        let input = sent["input"].as_array().unwrap();
        assert_eq!(input.len(), 3);
        assert_eq!(input[0]["role"], "assistant");
        assert_eq!(input[1]["type"], "function_call");
        assert_eq!(input[1]["call_id"], "call_99");
        assert_eq!(input[2]["type"], "function_call_output");
    }

    #[tokio::test]
    async fn anthropic_coalesces_tool_results_concatenates_thinking_and_sends_version_in_list_models()
     {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/messages"))
            .and(header("Anthropic-Version", "2023-06-01"))
            .and(header("X-Tenant", "t1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "model": "claude-sonnet-4",
                "stop_reason": "max_tokens",
                "content": [
                    { "type": "thinking", "thinking": "step 1" },
                    { "type": "thinking", "thinking": "step 2" },
                    { "type": "text", "text": "done" }
                ],
                "usage": { "input_tokens": 10, "output_tokens": 20 }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/models"))
            .and(header("Anthropic-Version", "2023-06-01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{ "id": "claude-sonnet-4" }]
            })))
            .mount(&server)
            .await;

        let prov = loopback_provider();
        let resp = prov
            .invoke(ModelInvokeRequest {
                api_format: ModelApiFormat::AnthropicMessages,
                api_variant: ModelApiVariant::Default,
                base_url: server.uri(),
                endpoint_path: None,
                model_name: "claude-sonnet-4".to_owned(),
                auth_header_name: Some("x-api-key".to_owned()),
                auth_header_value: Some("sk-ant-test".to_owned()),
                extra_headers: vec![("X-Tenant".to_owned(), "t1".to_owned())],
                system_instruction: "sys".to_owned(),
                messages: vec![
                    ModelChatMessage::Tool {
                        tool_call_id: "t1".to_owned(),
                        tool_name: "a".to_owned(),
                        content: "res1".to_owned(),
                    },
                    ModelChatMessage::Tool {
                        tool_call_id: "t2".to_owned(),
                        tool_name: "b".to_owned(),
                        content: "res2".to_owned(),
                    },
                ],
                tools: vec![],
                max_output_tokens: Some(128),
                reasoning_effort: None,
                stream_deltas: false,
            })
            .await
            .unwrap();

        assert_eq!(resp.reasoning.as_deref(), Some("step 1\nstep 2"));
        assert_eq!(resp.stop_reason, ModelOutputStopReason::MaxTokens);

        let reqs = server.received_requests().await.unwrap();
        let sent: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        let msgs = sent["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0]["role"], "user");
        assert_eq!(msgs[0]["content"].as_array().unwrap().len(), 2);

        let models = prov
            .list_models(
                ModelApiFormat::AnthropicMessages,
                &server.uri(),
                Some(("x-api-key", "sk-ant-test")),
            )
            .await
            .unwrap();
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].id, "claude-sonnet-4");
    }

    #[tokio::test]
    async fn non_2xx_html_error_fails_cleanly_before_json_parse() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(502).set_body_string("<html>Bad Gateway</html>"))
            .mount(&server)
            .await;

        let prov = loopback_provider();
        let err = prov
            .invoke(ModelInvokeRequest {
                api_format: ModelApiFormat::OpenaiChatCompletions,
                api_variant: ModelApiVariant::Default,
                base_url: server.uri(),
                endpoint_path: None,
                model_name: "gpt-4o".to_owned(),
                auth_header_name: None,
                auth_header_value: None,
                extra_headers: vec![],
                system_instruction: String::new(),
                messages: vec![ModelChatMessage::User {
                    content: "hi".to_owned(),
                }],
                tools: vec![],
                max_output_tokens: None,
                reasoning_effort: None,
                stream_deltas: false,
            })
            .await
            .unwrap_err();
        assert!(err.message.contains("502"));
        assert!(err.message.contains("Bad Gateway"));
    }

    #[tokio::test]
    async fn openai_chat_and_anthropic_real_sse_streaming_parsers() {
        let server = MockServer::start().await;
        let openai_sse = concat!(
            "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"Hi \"},\"finish_reason\":null}]}\n\n",
            "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"there\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: {\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3}}\n\n",
            "data: [DONE]\n\n"
        );
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(openai_sse, "text/event-stream"))
            .mount(&server)
            .await;

        let anthropic_sse = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4\",\"usage\":{\"input_tokens\":9}}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"A\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"B\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":4}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );
        Mock::given(method("POST"))
            .and(path("/messages"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(anthropic_sse, "text/event-stream"),
            )
            .mount(&server)
            .await;

        let prov = loopback_provider();
        let oai = prov
            .invoke(ModelInvokeRequest {
                api_format: ModelApiFormat::OpenaiChatCompletions,
                api_variant: ModelApiVariant::Default,
                base_url: server.uri(),
                endpoint_path: None,
                model_name: "gpt-4o".to_owned(),
                auth_header_name: None,
                auth_header_value: None,
                extra_headers: vec![],
                system_instruction: String::new(),
                messages: vec![ModelChatMessage::User {
                    content: "hi".to_owned(),
                }],
                tools: vec![],
                max_output_tokens: None,
                reasoning_effort: None,
                stream_deltas: true,
            })
            .await
            .unwrap();
        assert_eq!(oai.text, "Hi there");
        assert_eq!(oai.usage.input_tokens_total, 7);
        assert_eq!(oai.usage.output_tokens_total, 3);

        let ant = prov
            .invoke(ModelInvokeRequest {
                api_format: ModelApiFormat::AnthropicMessages,
                api_variant: ModelApiVariant::Default,
                base_url: server.uri(),
                endpoint_path: None,
                model_name: "claude-sonnet-4".to_owned(),
                auth_header_name: None,
                auth_header_value: None,
                extra_headers: vec![],
                system_instruction: String::new(),
                messages: vec![ModelChatMessage::User {
                    content: "hi".to_owned(),
                }],
                tools: vec![],
                max_output_tokens: None,
                reasoning_effort: None,
                stream_deltas: true,
            })
            .await
            .unwrap();
        assert_eq!(ant.text, "AB");
        assert_eq!(ant.usage.input_tokens_total, 9);
        assert_eq!(ant.usage.output_tokens_total, 4);
    }

    #[tokio::test]
    async fn openai_chat_sse_tool_call_does_not_double_append_name_and_responses_errors_surface() {
        let server = MockServer::start().await;
        let tool_sse = concat!(
            "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_abc\",\"type\":\"function\",\"function\":{\"name\":\"run_command\",\"arguments\":\"{\\\"cmd\\\":\"}}]},\"finish_reason\":null}]}\n\n",
            "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"ls\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(tool_sse, "text/event-stream"))
            .mount(&server)
            .await;

        let failed_responses_sse = "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"message\":\"context_length_exceeded\"}}}\n\n";
        Mock::given(method("POST"))
            .and(path("/responses"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(failed_responses_sse, "text/event-stream"),
            )
            .mount(&server)
            .await;

        let prov = loopback_provider();
        let oai = prov
            .invoke(ModelInvokeRequest {
                api_format: ModelApiFormat::OpenaiChatCompletions,
                api_variant: ModelApiVariant::Default,
                base_url: server.uri(),
                endpoint_path: None,
                model_name: "gpt-4o".to_owned(),
                auth_header_name: None,
                auth_header_value: None,
                extra_headers: vec![],
                system_instruction: String::new(),
                messages: vec![ModelChatMessage::User {
                    content: "list files".to_owned(),
                }],
                tools: vec![],
                max_output_tokens: None,
                reasoning_effort: None,
                stream_deltas: true,
            })
            .await
            .unwrap();
        assert_eq!(oai.tool_calls.len(), 1);
        assert_eq!(oai.tool_calls[0].provider_call_id, "call_abc");
        assert_eq!(oai.tool_calls[0].name, "run_command");
        assert_eq!(
            oai.tool_calls[0].arguments,
            serde_json::json!({"cmd": "ls"})
        );

        let err = prov
            .invoke(ModelInvokeRequest {
                api_format: ModelApiFormat::OpenaiResponses,
                api_variant: ModelApiVariant::Default,
                base_url: server.uri(),
                endpoint_path: None,
                model_name: "gpt-5".to_owned(),
                auth_header_name: None,
                auth_header_value: None,
                extra_headers: vec![],
                system_instruction: String::new(),
                messages: vec![ModelChatMessage::User {
                    content: "hi".to_owned(),
                }],
                tools: vec![],
                max_output_tokens: None,
                reasoning_effort: None,
                stream_deltas: true,
            })
            .await
            .unwrap_err();
        assert!(err.message.contains("context_length_exceeded"));
    }
}
