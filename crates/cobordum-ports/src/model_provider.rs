use async_trait::async_trait;
use cobordum_domain::agent_config::CacheRetention;
use cobordum_domain::error::DomainResult;
use cobordum_domain::events::{ModelDeltaKind, ModelOutputStopReason, ModelUsage};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModelApiFormat {
    OpenaiResponses,
    OpenaiChatCompletions,
    AnthropicMessages,
    /// Native local/self-hosted Ollama `/api/chat` protocol (also supports OpenAI-compatible `/v1/chat/completions`).
    OllamaNative,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelApiVariant {
    #[default]
    Default,
    Openrouter,
    Bedrock,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelToolSpec {
    pub name: String,
    pub description: String,
    pub input_schema: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum ModelChatMessage {
    System {
        content: String,
    },
    User {
        content: String,
    },
    Assistant {
        content: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tool_calls: Vec<ModelToolCallRequest>,
    },
    Tool {
        tool_call_id: String,
        tool_name: String,
        content: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelToolCallRequest {
    pub provider_call_id: String,
    pub name: String,
    pub arguments: serde_json::Value,
}

/// Applies to one request when the provider sets no other limit.
pub const DEFAULT_REQUEST_TIMEOUT_MS: u32 = 3_600_000;

/// Transport-only material. A fallback is another org-managed credential
/// for the same provider. Do not copy resolved credentials into events or logs.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ModelTransport {
    pub request_timeout_ms: Option<u32>,
    pub idle_timeout_ms: Option<u32>,
    pub fallback_auth_header_values: Vec<String>,
}

impl std::fmt::Debug for ModelTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelTransport")
            .field("request_timeout_ms", &self.request_timeout_ms)
            .field("idle_timeout_ms", &self.idle_timeout_ms)
            .field("fallback_count", &self.fallback_auth_header_values.len())
            .finish()
    }
}

#[derive(Clone)]
pub struct ModelConnection {
    pub api_format: ModelApiFormat,
    pub api_variant: ModelApiVariant,
    pub base_url: String,
    pub endpoint_path: Option<String>,
    pub auth: Option<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub transport: ModelTransport,
}

impl std::fmt::Debug for ModelConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelConnection")
            .field("api_format", &self.api_format)
            .field("api_variant", &self.api_variant)
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl ModelConnection {
    pub fn request(self, model_name: String, system_instruction: String) -> ModelInvokeRequest {
        let (auth_header_name, auth_header_value) = self.auth.unzip();
        ModelInvokeRequest {
            api_format: self.api_format,
            api_variant: self.api_variant,
            base_url: self.base_url,
            endpoint_path: self.endpoint_path,
            auth_header_name,
            auth_header_value,
            extra_headers: self.headers,
            model_name,
            system_instruction,
            options: ModelRequestOptions {
                transport: self.transport,
                ..Default::default()
            },
            messages: Vec::new(),
            tools: Vec::new(),
            max_output_tokens: None,
            reasoning_effort: None,
            stream_deltas: false,
        }
    }
}

/// Provider settings resolved from the model, project, and agent in that order.
/// Adapters keep ownership of all request structure and policy-sensitive fields.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelRequestOptions {
    #[serde(skip)]
    pub transport: ModelTransport,
    pub cache_retention: CacheRetention,
    pub conversation_key: Option<String>,
    /// Ollama picks its own window and drops old messages without an error
    /// unless the request names one.
    pub context_window_tokens: Option<u32>,
    pub variant: serde_json::Map<String, serde_json::Value>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ModelInvokeRequest {
    #[serde(default)]
    pub options: ModelRequestOptions,
    pub api_format: ModelApiFormat,
    pub api_variant: ModelApiVariant,
    pub base_url: String,
    pub endpoint_path: Option<String>,
    pub model_name: String,
    pub auth_header_name: Option<String>,
    #[serde(skip)]
    pub auth_header_value: Option<String>,
    #[serde(skip)]
    pub extra_headers: Vec<(String, String)>,
    pub system_instruction: String,
    pub messages: Vec<ModelChatMessage>,
    pub tools: Vec<ModelToolSpec>,
    pub max_output_tokens: Option<u32>,
    pub reasoning_effort: Option<String>,
    pub stream_deltas: bool,
}

impl std::fmt::Debug for ModelInvokeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelInvokeRequest")
            .field("api_format", &self.api_format)
            .field("model_name", &self.model_name)
            .field("messages", &self.messages.len())
            .field("tools", &self.tools.len())
            .field("stream_deltas", &self.stream_deltas)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelInvokeResponse {
    pub text: String,
    pub reasoning: Option<String>,
    pub tool_calls: Vec<ModelToolCallRequest>,
    pub stop_reason: ModelOutputStopReason,
    pub usage: ModelUsage,
    pub served_model: String,
    pub provider_metadata: Option<serde_json::Value>,
    pub deltas: Vec<ModelDeltaKind>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredModel {
    pub id: String,
    pub context_window_tokens: Option<u32>,
    pub max_output_tokens: Option<u32>,
    pub supports_tools: bool,
    pub supports_reasoning: bool,
}

/// Driven port for invoking any LLM provider (OpenAI Responses, OpenAI Chat Completions,
/// Anthropic Messages, OpenRouter, Bedrock, and local Ollama).
#[async_trait]
pub trait ModelProviderPort: Send + Sync {
    async fn invoke(&self, req: ModelInvokeRequest) -> DomainResult<ModelInvokeResponse>;
    /// Catalog discovery uses the same validated credentials and transport
    /// settings as inference. Simple provider implementations may support only
    /// the original single-header interface.
    async fn list_models_for(
        &self,
        connection: &ModelConnection,
    ) -> DomainResult<Vec<DiscoveredModel>> {
        if !connection.headers.is_empty() || connection.transport != ModelTransport::default() {
            return Err(cobordum_domain::error::DomainError::validation(
                "model adapter does not support configured catalog transport",
            ));
        }
        self.list_models(
            connection.api_format,
            &connection.base_url,
            connection
                .auth
                .as_ref()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        )
        .await
    }

    async fn list_models(
        &self,
        api_format: ModelApiFormat,
        base_url: &str,
        auth_header: Option<(&str, &str)>,
    ) -> DomainResult<Vec<DiscoveredModel>>;
}
