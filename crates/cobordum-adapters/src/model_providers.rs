//! Model Provider HTTP Adapter supporting ALL Cobordum wire protocols + Native Local Ollama:
//! - `OllamaNative` (`/api/chat`, `/api/tags` — full tool calling, thinking & NDJSON streaming)
//! - `OpenaiChatCompletions` (`/chat/completions` + OpenRouter/Bedrock variants + SSE streaming + `/models`)
//! - `OpenaiResponses` (`/responses` + SSE streaming)
//! - `AnthropicMessages` (`/messages` with `Anthropic-Version: 2023-06-01` + SSE streaming + `/models`)

use async_trait::async_trait;
use cobordum_domain::agent_config::CacheRetention;
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::events::{
    ModelDeltaKind, ModelOutputStopReason, ModelStreamStopReason, ModelUsage, StreamBlockStart,
    StreamMessageStop,
};
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_ports::model_provider::{
    DEFAULT_REQUEST_TIMEOUT_MS, DiscoveredModel, ModelApiFormat, ModelApiVariant, ModelChatMessage,
    ModelConnection, ModelInvokeRequest, ModelInvokeResponse, ModelProviderPort,
    ModelToolCallRequest, ModelTransport,
};
use rust_decimal::Decimal;
use std::time::Duration;

mod protocol;
const MAX_ERROR_BODY_BYTES: usize = 4096;
mod stream;

use protocol::{
    parse_anthropic_json, parse_ollama_json, parse_openai_chat_json, parse_openai_responses_json,
    reject_provider_error,
};
use stream::{
    parse_anthropic_sse_stream, parse_ollama_ndjson_stream, parse_openai_chat_sse_stream,
    parse_openai_responses_sse_stream,
};

const MAX_MODEL_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ReqwestModelProvider {
    client: reqwest::Client,
    ssrf: SsrfPolicy,
}

impl ReqwestModelProvider {
    pub fn new(ssrf: SsrfPolicy) -> DomainResult<Self> {
        let client = crate::ssrf_http::build_client_with_read_timeout(
            ssrf.clone(),
            Duration::from_secs(3600),
            Some(Duration::from_secs(300)),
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

    fn client_for_url(
        &self,
        url: &url::Url,
        settings: &ModelTransport,
    ) -> DomainResult<reqwest::Client> {
        let idle = settings.idle_timeout_ms.unwrap_or(300_000);
        if idle != 300_000 || self.ssrf.has_port_scoped_allowlist_entries() {
            crate::ssrf_http::build_scoped_client(
                &self.ssrf,
                url,
                Duration::from_secs(3600),
                Some(Duration::from_millis(u64::from(idle))),
                "cobordum-model-client/1.0",
            )
        } else {
            Ok(self.client.clone())
        }
    }

    /// Keep a single credential on each wire request. Only an explicit
    /// rejection may select the next configured key for the same endpoint.
    async fn send(
        mut request: reqwest::RequestBuilder,
        auth: Option<(&str, &str)>,
        extra: &[(String, String)],
        settings: &ModelTransport,
        label: &str,
    ) -> DomainResult<reqwest::Response> {
        request = request.timeout(Duration::from_millis(u64::from(
            settings
                .request_timeout_ms
                .unwrap_or(DEFAULT_REQUEST_TIMEOUT_MS),
        )));
        for (name, value) in extra {
            request = request.header(name, value);
        }
        let Some((name, mut value)) = auth else {
            return Self::send_once(request, None, label).await;
        };
        for fallback in &settings.fallback_auth_header_values {
            let http = request
                .try_clone()
                .ok_or_else(|| DomainError::internal("model payload is not replayable"))?;
            let response = Self::send_once(http, Some((name, value)), label).await?;
            if !matches!(response.status().as_u16(), 401..=403) {
                return Ok(response);
            }
            value = fallback;
        }
        Self::send_once(request, Some((name, value)), label).await
    }

    async fn send_once(
        mut request: reqwest::RequestBuilder,
        auth: Option<(&str, &str)>,
        label: &str,
    ) -> DomainResult<reqwest::Response> {
        if let Some((name, value)) = auth {
            request = request.header(name, value);
        }
        request.send().await.map_err(|e| {
            let transient = e.is_connect();
            let mut err =
                protocol::upstream(format!("{label} request failed: {}", e.without_url()));
            err.transient = transient;
            err
        })
    }

    async fn check_status_and_read_json(
        resp: reqwest::Response,
        provider_label: &str,
    ) -> DomainResult<serde_json::Value> {
        let resp = Self::ensure_success(resp, provider_label)?;
        let bytes = crate::ssrf_http::read_bounded_response(resp, MAX_MODEL_RESPONSE_BYTES).await?;
        let value = serde_json::from_slice(&bytes).map_err(|e| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("{provider_label} JSON parse error: {e}"),
            )
        })?;
        reject_provider_error(&value, provider_label)?;
        Ok(value)
    }

    fn ensure_success(
        resp: reqwest::Response,
        provider_label: &str,
    ) -> DomainResult<reqwest::Response> {
        let status = resp.status();
        if !status.is_success() {
            let retry_after_seconds = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse().ok());
            // Error pages can echo request headers and user or model text.
            let message = format!("{provider_label} HTTP {status}");
            let mut error = DomainError::new(ErrorCode::UpstreamUnavailable, message);
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                error.code = ErrorCode::RateLimited;
            }
            // 529 is Anthropic's overload response.
            // Never replay a malformed success, ordinary 4xx or partial stream.
            error.transient = matches!(status.as_u16(), 408 | 429 | 500 | 502..=504 | 529);
            if error.transient {
                error.retry_after_seconds = retry_after_seconds;
            }
            return Err(error);
        }
        Ok(resp)
    }
}

/// OpenAI's reasoning models reject `max_tokens`. Many compatible servers
/// know no other field, so only use the new one on OpenAI's own hosts.
fn chat_output_limit_field(base_url: &str) -> &'static str {
    let openai = url::Url::parse(base_url).is_ok_and(|url| {
        url.host_str().is_some_and(|host| {
            host == "api.openai.com"
                || host.ends_with(".api.openai.com")
                || host.ends_with(".openai.azure.com")
        })
    });
    if openai {
        "max_completion_tokens"
    } else {
        "max_tokens"
    }
}

// Native Ollama and Chat Completions share the message envelope and tool
// declarations, but use different tool argument and result representations.
fn chat_body(req: &ModelInvokeRequest) -> serde_json::Value {
    let native = req.api_format == ModelApiFormat::OllamaNative;
    let mut messages = Vec::new();
    if !req.system_instruction.trim().is_empty() {
        messages.push(serde_json::json!({"role":"system","content":req.system_instruction}));
    }
    for message in &req.messages {
        let wire = match message {
            ModelChatMessage::System { content } => {
                serde_json::json!({"role":"system","content":content})
            }
            ModelChatMessage::User { content } => {
                serde_json::json!({"role":"user","content":content})
            }
            ModelChatMessage::Assistant {
                content,
                tool_calls,
            } => {
                let mut wire = serde_json::json!({"role":"assistant","content":content});
                if !tool_calls.is_empty() {
                    let calls = tool_calls
                        .iter()
                        .map(|call| {
                            if native {
                                serde_json::json!({
                                    "function": {
                                        "name": call.name,
                                        "arguments": call.arguments,
                                    }
                                })
                            } else {
                                serde_json::json!({
                                    "id": call.provider_call_id,
                                    "type": "function",
                                    "function": {
                                        "name": call.name,
                                        "arguments": call.arguments.to_string(),
                                    }
                                })
                            }
                        })
                        .collect();
                    wire["tool_calls"] = serde_json::Value::Array(calls);
                }
                wire
            }
            ModelChatMessage::Tool {
                tool_call_id,
                tool_name,
                content,
            } => {
                if native {
                    serde_json::json!({"role":"tool","tool_name":tool_name,"content":content})
                } else {
                    serde_json::json!({"role":"tool","tool_call_id":tool_call_id,"content":content})
                }
            }
        };
        messages.push(wire);
    }
    let mut body = serde_json::json!({
        "model":req.model_name,
        "messages":messages,
        "stream":req.stream_deltas,
    });
    if !req.tools.is_empty() {
        let tools = req
            .tools
            .iter()
            .map(|tool| {
                serde_json::json!({
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.input_schema,
                    }
                })
            })
            .collect();
        body["tools"] = serde_json::Value::Array(tools);
    }
    if native {
        body["think"] = serde_json::json!(req.reasoning_effort.is_some());
        for (option, limit) in [
            ("num_predict", req.max_output_tokens),
            ("num_ctx", req.options.context_window_tokens),
        ] {
            if let Some(limit) = limit {
                body["options"][option] = serde_json::json!(limit);
            }
        }
    } else {
        if req.stream_deltas {
            body["stream_options"] = serde_json::json!({"include_usage": true});
        }
        if let Some(max) = req.max_output_tokens {
            body[chat_output_limit_field(&req.base_url)] = serde_json::json!(max);
        }
        if let Some(effort) = &req.reasoning_effort {
            body["reasoning_effort"] = serde_json::json!(effort);
        }
    }
    body
}

fn messages_body(req: &ModelInvokeRequest) -> serde_json::Value {
    let mut msgs: Vec<serde_json::Value> = Vec::new();
    let mut system = req.system_instruction.clone();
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
                if !content.trim().is_empty() {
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
            ModelChatMessage::System { content } => {
                if !system.is_empty() && !content.is_empty() {
                    system.push_str("\n\n");
                }
                system.push_str(content);
            }
        }
    }
    let mut body = serde_json::json!({
        "model": req.model_name,
        "max_tokens": req.max_output_tokens.unwrap_or(64_000),
        "system": system,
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

    body
}

fn responses_body(req: &ModelInvokeRequest) -> serde_json::Value {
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
                        "arguments": tc.arguments.to_string(),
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
            ModelChatMessage::System { content } => {
                input.push(serde_json::json!({"role":"system","content":content}));
            }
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

    body
}

/// Keep the request shape, tools, routing identity, generation limit and
/// reasoning policy under application control. Only forward sampling knobs
/// and the OpenRouter provider preferences appropriate to the wire format.
fn apply_request_options(req: &ModelInvokeRequest, body: &mut serde_json::Value) {
    for (field, value) in &req.options.variant {
        match (req.api_format, field.as_str()) {
            (
                ModelApiFormat::OllamaNative,
                "temperature" | "top_k" | "top_p" | "seed" | "min_p",
            ) => body["options"][field] = value.clone(),
            (ModelApiFormat::OllamaNative, _) => {}
            (_, "temperature" | "top_p") | (ModelApiFormat::AnthropicMessages, "top_k") => {
                body[field] = value.clone()
            }
            (
                ModelApiFormat::OpenaiChatCompletions,
                "seed" | "frequency_penalty" | "presence_penalty",
            ) => body[field] = value.clone(),
            (ModelApiFormat::OpenaiChatCompletions, "top_k" | "min_p" | "repetition_penalty")
                if req.api_variant == ModelApiVariant::Openrouter =>
            {
                body[field] = value.clone()
            }
            (
                ModelApiFormat::OpenaiChatCompletions | ModelApiFormat::OpenaiResponses,
                "provider",
            ) if req.api_variant == ModelApiVariant::Openrouter && value.is_object() => {
                body[field] = value.clone()
            }
            _ => {}
        }
    }
    if req.api_format == ModelApiFormat::AnthropicMessages
        && let Some(effort) = &req.reasoning_effort
    {
        body["output_config"] = serde_json::json!({"effort": effort});
    }
    if req.options.cache_retention == CacheRetention::None {
        return;
    }
    match req.api_format {
        ModelApiFormat::AnthropicMessages if req.api_variant == ModelApiVariant::Default => {
            body["cache_control"] = if req.options.cache_retention == CacheRetention::Long {
                serde_json::json!({"type": "ephemeral", "ttl": "1h"})
            } else {
                serde_json::json!({"type": "ephemeral"})
            };
        }
        ModelApiFormat::OpenaiChatCompletions | ModelApiFormat::OpenaiResponses
            if req.api_variant == ModelApiVariant::Default =>
        {
            if let Some(key) = &req.options.conversation_key {
                body["prompt_cache_key"] = serde_json::json!(key);
            }
        }
        _ => {}
    }
}

/// Anthropic reports disjoint uncached, cache-read and cache-write counts.
/// SSE deltas are cumulative and may omit fields supplied at message start.
/// See https://platform.claude.com/docs/en/build-with-claude/prompt-caching
fn apply_messages_usage(usage: &mut ModelUsage, wire: &serde_json::Value) {
    let count = |key: &str| wire.get(key).and_then(serde_json::Value::as_u64);
    let uncached = count("input_tokens")
        .or(usage.uncached_input_tokens)
        .unwrap_or_default();
    usage.uncached_input_tokens = Some(uncached);
    usage.cache_read_input_tokens =
        count("cache_read_input_tokens").or(usage.cache_read_input_tokens);
    usage.cache_write_input_tokens =
        count("cache_creation_input_tokens").or(usage.cache_write_input_tokens);
    usage.input_tokens_total = uncached
        .saturating_add(usage.cache_read_input_tokens.unwrap_or_default())
        .saturating_add(usage.cache_write_input_tokens.unwrap_or_default());
    usage.output_tokens_total = count("output_tokens").unwrap_or(usage.output_tokens_total);
    usage.reported_usd = reported_usd(wire).or(usage.reported_usd);
}

fn is_openrouter_host(base_url: &str) -> bool {
    url::Url::parse(base_url).is_ok_and(|url| {
        url.host_str()
            .is_some_and(|host| host == "openrouter.ai" || host.ends_with(".openrouter.ai"))
    })
}

fn models_path(api_format: ModelApiFormat, base_url: &str) -> &'static str {
    match api_format {
        ModelApiFormat::OllamaNative => "/api/tags",
        // OpenRouter lists its models even for an invalid key. This list
        // needs a valid one and holds the models that the key can use.
        _ if is_openrouter_host(base_url) => "/models/user",
        _ => "/models",
    }
}

/// OpenRouter's charge for a call. With the user's own provider key, `cost` is
/// only OpenRouter's fee and the provider bills the rest.
/// See https://openrouter.ai/docs/use-cases/usage-accounting
fn reported_usd(usage: &serde_json::Value) -> Option<Decimal> {
    let amount = |value: &serde_json::Value| {
        let text = value.as_number()?.to_string();
        text.parse()
            .or_else(|_| Decimal::from_scientific(&text))
            .ok()
            .filter(|usd: &Decimal| !usd.is_sign_negative())
    };
    let cost = amount(&usage["cost"])?;
    if usage["is_byok"] == true {
        return cost.checked_add(amount(&usage["cost_details"]["upstream_inference_cost"])?);
    }
    Some(cost)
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
        reported_usd: usage_obj.and_then(reported_usd),
    }
    .normalize()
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

#[async_trait]
impl ModelProviderPort for ReqwestModelProvider {
    async fn invoke(&self, req: ModelInvokeRequest) -> DomainResult<ModelInvokeResponse> {
        use ModelApiFormat::{
            AnthropicMessages, OllamaNative, OpenaiChatCompletions, OpenaiResponses,
        };
        let (path, label, mut body) = match req.api_format {
            OllamaNative => ("/api/chat", "ollama", chat_body(&req)),
            OpenaiChatCompletions => ("/chat/completions", "openai-chat", chat_body(&req)),
            OpenaiResponses => ("/responses", "openai-responses", responses_body(&req)),
            AnthropicMessages => ("/messages", "anthropic", messages_body(&req)),
        };
        let url = self.build_url(&req.base_url, path, req.endpoint_path.as_deref())?;
        apply_request_options(&req, &mut body);
        let mut http = self
            .client_for_url(&url, &req.options.transport)?
            .post(url)
            .json(&body);
        if req.api_format == AnthropicMessages {
            http = http.header("Anthropic-Version", "2023-06-01");
        }
        if req.api_variant == ModelApiVariant::Openrouter
            && matches!(req.api_format, OpenaiChatCompletions | OpenaiResponses)
        {
            http = http
                .header("HTTP-Referer", "https://cobordum.dev")
                .header("X-OpenRouter-Title", "Cobordum")
                .header("X-OpenRouter-Categories", "cloud-agent");
        }
        let response = Self::send(
            http,
            req.auth_header_name
                .as_deref()
                .zip(req.auth_header_value.as_deref()),
            &req.extra_headers,
            &req.options.transport,
            label,
        )
        .await?;
        let mut result = if req.stream_deltas {
            let response = Self::ensure_success(response, label)?;
            match req.api_format {
                OllamaNative => parse_ollama_ndjson_stream(response, &req).await,
                OpenaiChatCompletions => parse_openai_chat_sse_stream(response, &req).await,
                AnthropicMessages => parse_anthropic_sse_stream(response, &req).await,
                OpenaiResponses => parse_openai_responses_sse_stream(response, &req).await,
            }
        } else {
            let raw = Self::check_status_and_read_json(response, label).await?;
            match req.api_format {
                OllamaNative => parse_ollama_json(&raw, &req),
                OpenaiChatCompletions => parse_openai_chat_json(&raw, &req),
                AnthropicMessages => parse_anthropic_json(&raw, &req),
                OpenaiResponses => parse_openai_responses_json(&raw, &req),
            }
        };
        // Other servers may report a `cost` in another unit.
        if req.api_variant != ModelApiVariant::Openrouter && !is_openrouter_host(&req.base_url) {
            match &mut result {
                Ok(response) => response.usage.reported_usd = None,
                Err(error) => {
                    if let Some(usage) = &mut error.billed_usage {
                        usage.reported_usd = None;
                    }
                }
            }
        }
        result
    }

    async fn list_models(
        &self,
        api_format: ModelApiFormat,
        base_url: &str,
        auth_header: Option<(&str, &str)>,
    ) -> DomainResult<Vec<DiscoveredModel>> {
        self.list_models_for(&ModelConnection {
            api_format,
            api_variant: ModelApiVariant::Default,
            base_url: base_url.to_owned(),
            endpoint_path: None,
            auth: auth_header.map(|(k, v)| (k.to_owned(), v.to_owned())),
            headers: Vec::new(),
            transport: Default::default(),
        })
        .await
    }

    async fn list_models_for(
        &self,
        connection: &ModelConnection,
    ) -> DomainResult<Vec<DiscoveredModel>> {
        let api_format = connection.api_format;
        let path = models_path(api_format, &connection.base_url);
        let url = self.build_url(&connection.base_url, path, None)?;
        let client = self.client_for_url(&url, &connection.transport)?;
        let mut req = client.get(url);
        if api_format == ModelApiFormat::AnthropicMessages {
            req = req.header("Anthropic-Version", "2023-06-01");
        }
        let auth = connection
            .auth
            .as_ref()
            .map(|(k, v)| (k.as_str(), v.as_str()));
        let resp = Self::send(
            req,
            auth,
            &connection.headers,
            &connection.transport,
            "list_models",
        )
        .await?;
        let raw = Self::check_status_and_read_json(resp, "list_models").await?;
        let entries = raw
            .get("models")
            .or_else(|| raw.get("data"))
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| protocol::upstream("list_models response missing model array"))?;
        let capacity = |value: &serde_json::Value, min| {
            value
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .filter(|n| (min..=i32::MAX as u32).contains(n))
        };
        let mut out = Vec::new();
        for entry in entries {
            // OpenRouter also publishes a display name. Only its ID is routable.
            let fields = if api_format == ModelApiFormat::OllamaNative {
                ["name", "model", "id"]
            } else {
                ["id", "name", "model"]
            };
            let Some(id) = fields
                .iter()
                .find_map(|field| entry[*field].as_str().filter(|s| !s.trim().is_empty()))
            else {
                continue;
            };
            // Ollama lists its capabilities. Others list accepted parameters.
            let listed = if api_format == ModelApiFormat::OllamaNative {
                &entry["capabilities"]
            } else {
                &entry["supported_parameters"]
            };
            let supports = |flag: &serde_json::Value, names: &[&str]| {
                flag.as_bool().unwrap_or_else(|| {
                    listed.as_array().is_none_or(|listed| {
                        listed
                            .iter()
                            .any(|value| value.as_str().is_some_and(|s| names.contains(&s)))
                    })
                })
            };
            let anthropic = api_format == ModelApiFormat::AnthropicMessages;
            let reasoning = if anthropic && entry["supports_reasoning"].is_null() {
                &entry["capabilities"]["effort"]["supported"]
            } else {
                &entry["supports_reasoning"]
            };
            out.push(DiscoveredModel {
                id: id.to_owned(),
                context_window_tokens: capacity(&entry["context_length"], 2)
                    .or_else(|| capacity(&entry["context_window_tokens"], 2))
                    .or_else(|| capacity(&entry["max_input_tokens"], 2).filter(|_| anthropic)),
                max_output_tokens: capacity(&entry["max_output_tokens"], 1)
                    .or_else(|| capacity(&entry["top_provider"]["max_completion_tokens"], 1))
                    .or_else(|| capacity(&entry["max_tokens"], 1).filter(|_| anthropic)),
                supports_tools: supports(&entry["supports_tools"], &["tools"]),
                supports_reasoning: supports(
                    reasoning,
                    &["reasoning", "reasoning_effort", "thinking"],
                ),
            });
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
                options: Default::default(),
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
                options: Default::default(),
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
                "usage": { "input_tokens": 10, "output_tokens": 20,
                    "cache_read_input_tokens": 80, "cache_creation_input_tokens": 30 }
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
                options: Default::default(),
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

        assert_eq!(resp.usage.input_tokens_total, 120);
        assert_eq!(resp.usage.uncached_input_tokens, Some(10));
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
                options: Default::default(),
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
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4\",\"usage\":{\"input_tokens\":10,\"cache_read_input_tokens\":80,\"cache_creation_input_tokens\":30}}}\n\n",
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
                options: Default::default(),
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
                options: Default::default(),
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
        assert_eq!(ant.usage.input_tokens_total, 120);
        assert_eq!(ant.usage.uncached_input_tokens, Some(10));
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
                options: Default::default(),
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
                options: Default::default(),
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod protocol_tests;
