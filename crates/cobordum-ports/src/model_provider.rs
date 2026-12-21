use async_trait::async_trait;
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelInvokeRequest {
    pub api_format: ModelApiFormat,
    pub api_variant: ModelApiVariant,
    pub base_url: String,
    pub endpoint_path: Option<String>,
    pub model_name: String,
    pub auth_header_name: Option<String>,
    pub auth_header_value: Option<String>,
    pub extra_headers: Vec<(String, String)>,
    pub system_instruction: String,
    pub messages: Vec<ModelChatMessage>,
    pub tools: Vec<ModelToolSpec>,
    pub max_output_tokens: Option<u32>,
    pub reasoning_effort: Option<String>,
    pub stream_deltas: bool,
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
    async fn list_models(
        &self,
        api_format: ModelApiFormat,
        base_url: &str,
        auth_header: Option<(&str, &str)>,
    ) -> DomainResult<Vec<DiscoveredModel>>;
}
