mod timeline;
use crate::error::{DomainError, DomainResult};
use crate::execution::{
    AgentControlType, AgentInputKind, ToolCallOutcome, ToolCallState, ToolCallType,
};
use crate::interaction::{AgentInteractionKind, AgentInteractionState};
use crate::public_id::PublicId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
pub use timeline::{
    AgentTurn, EventPage, EventWindow, MAX_AGENT_SEQUENCE, TurnPage, TurnWindow,
    next_agent_sequence,
};

pub const MAX_INLINE_MEDIA_BLOCKS: usize = 20;
pub const MAX_INLINE_MEDIA_FILE_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_INLINE_MEDIA_TOTAL_BYTES: usize = 24 * 1024 * 1024;
pub const MAX_NON_MEDIA_BLOCKS_BYTES: usize = 1024 * 1024;
pub const MAX_TOOL_RESULT_INLINE_BYTES: usize = 50 * 1024;
pub const TOOL_RESULT_PREVIEW_BYTES: usize = 8 * 1024;

/// Exact allowed MIME types for Cobordum inline media blocks.
pub const ALLOWED_MEDIA_MIME_TYPES: &[&str] = &[
    // Images (4)
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    // Audio (4)
    "audio/wav",
    "audio/mpeg",
    "audio/mp4",
    "audio/flac",
    // Documents & Text (16)
    "application/pdf",
    "text/plain",
    "text/markdown",
    "text/csv",
    "text/tab-separated-values",
    "text/x-iif",
    "application/msword",
    "application/rtf",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.apple.pages",
    "application/vnd.apple.keynote",
    "application/vnd.apple.iwork",
    "application/vnd.ms-powerpoint",
    "application/vnd.ms-excel",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
];

pub fn is_allowed_media_mime(mime: &str) -> bool {
    let base = mime.split(';').next().unwrap_or(mime).trim();
    ALLOWED_MEDIA_MIME_TYPES
        .iter()
        .any(|m| m.eq_ignore_ascii_case(base))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentBlock {
    Text {
        text: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        metadata: Option<serde_json::Value>,
    },
    Media {
        media_type: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        filename: Option<String>,
        data: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        metadata: Option<serde_json::Value>,
    },
    MediaRef {
        artifact_id: PublicId,
        #[serde(default, skip_serializing_if = "is_false")]
        exclude_from_model_context: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        metadata: Option<serde_json::Value>,
    },
    Reasoning {
        text: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        metadata: Option<serde_json::Value>,
    },
    Error {
        text: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        metadata: Option<serde_json::Value>,
    },
    ToolCall {
        tool_call_id: PublicId,
        tool_type: ToolCallType,
        name: String,
        input: serde_json::Value,
        #[serde(skip_serializing_if = "Option::is_none")]
        metadata: Option<serde_json::Value>,
    },
    StructuredData {
        value: serde_json::Value,
        #[serde(default, skip_serializing_if = "is_false")]
        exclude_from_model_context: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        metadata: Option<serde_json::Value>,
    },
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Validates user/API input content blocks (`text` and `media` only, with exact Cobordum limits).
pub fn validate_input_content_blocks(blocks: &[ContentBlock]) -> DomainResult<()> {
    if blocks.is_empty() {
        return Err(DomainError::validation(
            "content_blocks must contain at least one block",
        ));
    }
    // Providers reject blank text, also in every later request with this history.
    if blocks
        .iter()
        .all(|block| matches!(block, ContentBlock::Text { text, .. } if text.trim().is_empty()))
    {
        return Err(DomainError::validation("the message must not be blank"));
    }
    let mut media_count = 0usize;
    let mut total_media_bytes = 0usize;
    let mut non_media_bytes = 0usize;

    for block in blocks {
        match block {
            ContentBlock::Text { text, .. } => {
                non_media_bytes += text.len();
            }
            ContentBlock::Media {
                media_type, data, ..
            } => {
                if !is_allowed_media_mime(media_type) {
                    return Err(DomainError::validation(format!(
                        "unsupported media_type '{media_type}'"
                    )));
                }
                media_count += 1;
                if media_count > MAX_INLINE_MEDIA_BLOCKS {
                    return Err(DomainError::validation(
                        "too many inline media blocks (max 20)",
                    ));
                }
                let decoded_len = (data.len() * 3) / 4;
                if decoded_len > MAX_INLINE_MEDIA_FILE_BYTES {
                    return Err(DomainError::new(
                        crate::error::ErrorCode::RequestTooLarge,
                        "inline media block exceeds 10 MiB limit",
                    ));
                }
                total_media_bytes += decoded_len;
                if total_media_bytes > MAX_INLINE_MEDIA_TOTAL_BYTES {
                    return Err(DomainError::new(
                        crate::error::ErrorCode::RequestTooLarge,
                        "total inline media exceeds 24 MiB limit",
                    ));
                }
            }
            _ => {
                return Err(DomainError::validation(
                    "agent inputs only accept text and media content blocks",
                ));
            }
        }
    }
    if non_media_bytes > MAX_NON_MEDIA_BLOCKS_BYTES {
        return Err(DomainError::new(
            crate::error::ErrorCode::RequestTooLarge,
            "non-media input content exceeds 1 MiB limit",
        ));
    }
    Ok(())
}

/// Exact 4 durable `agent_events` event kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentEventKind {
    AgentInput,
    ModelOutput,
    ToolResult,
    ContextCheckpoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelOutputStopReason {
    EndTurn,
    ToolUse,
    MaxTokens,
    Refusal,
    ContentFilter,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelStreamStopReason {
    EndTurn,
    ToolUse,
    MaxTokens,
    Refusal,
    ContentFilter,
    Pause,
    ContextWindow,
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelUsage {
    pub input_tokens_total: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uncached_input_tokens: Option<u64>,
    pub output_tokens_total: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_output_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_read_input_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_write_input_tokens: Option<u64>,
    /// What the provider says the call cost. Only the usage ledger keeps it.
    #[serde(skip)]
    pub reported_usd: Option<rust_decimal::Decimal>,
}

impl ModelUsage {
    pub fn normalize(mut self) -> Self {
        let cr = self.cache_read_input_tokens.unwrap_or(0);
        let cw = self.cache_write_input_tokens.unwrap_or(0);
        if self.uncached_input_tokens.is_none() {
            self.uncached_input_tokens = self
                .input_tokens_total
                .checked_sub(cr)
                .and_then(|n| n.checked_sub(cw));
        }
        self
    }
}

/// Durable append-only agent event stored in `agent_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentEvent {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub agent_id: PublicId,
    pub agent_profile_id: Option<PublicId>,
    pub parent_agent_id: Option<PublicId>,
    pub root_agent_id: PublicId,
    pub turn_id: PublicId,
    pub turn_sequence: i64,
    pub is_opening_event: bool,
    pub sequence: i64,
    pub event_kind: AgentEventKind,
    pub created_at: DateTime<Utc>,
    #[serde(flatten)]
    pub payload: AgentEventPayload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AgentEventPayload {
    AgentInput {
        agent_input_id: PublicId,
        input_kind: AgentInputKind,
        #[serde(skip_serializing_if = "Option::is_none")]
        actor_id: Option<PublicId>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_idempotency_key: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        control_type: Option<AgentControlType>,
        #[serde(skip_serializing_if = "Option::is_none")]
        interaction_id: Option<PublicId>,
        #[serde(skip_serializing_if = "Option::is_none")]
        agent_config_id: Option<PublicId>,
        content_blocks: Vec<ContentBlock>,
    },
    ModelOutput {
        model_call_context_id: PublicId,
        stop_reason: ModelOutputStopReason,
        content_blocks: Vec<ContentBlock>,
        #[serde(skip_serializing_if = "Option::is_none")]
        usage: Option<ModelUsage>,
        #[serde(skip_serializing_if = "Option::is_none")]
        provider_metadata: Option<serde_json::Value>,
    },
    ToolResult {
        tool_call_id: PublicId,
        outcome: ToolCallOutcome,
        content_blocks: Vec<ContentBlock>,
    },
    ContextCheckpoint {
        context_checkpoint_id: PublicId,
        summarized_through_event_sequence: i64,
        summary: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionUpdatePayload {
    pub id: PublicId,
    pub interaction_kind: AgentInteractionKind,
    pub state: AgentInteractionState,
}

/// Ephemeral SSE + Webhook event emitted on tool call state transitions (including descendant subagents).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallUpdateEvent {
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub agent_id: PublicId,
    pub agent_profile_id: Option<PublicId>,
    pub parent_agent_id: Option<PublicId>,
    pub root_agent_id: PublicId,
    pub tool_call_id: PublicId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_tool_call_id: Option<PublicId>,
    pub state: ToolCallState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interaction_update: Option<InteractionUpdatePayload>,
}

/// Exact 7 `ModelOutputDelta` event variants for opt-in `?stream_deltas=true` SSE streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ModelDeltaKind {
    BlockStart {
        block_index: usize,
        block: StreamBlockStart,
    },
    TextDelta {
        block_index: usize,
        delta: String,
    },
    ThinkingDelta {
        block_index: usize,
        delta: String,
    },
    ToolArgumentsDelta {
        block_index: usize,
        delta: String,
    },
    BlockStop {
        block_index: usize,
    },
    MessageStop {
        stop: StreamMessageStop,
    },
    Error {
        error: StreamDeltaError,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StreamBlockStart {
    Text,
    Thinking,
    ToolUse {
        tool_call_id: String,
        tool_name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamMessageStop {
    pub reason: ModelStreamStopReason,
    pub usage: ModelUsage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamDeltaError {
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelOutputDeltaEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<PublicId>,
    pub turn_id: PublicId,
    pub model_call_context_id: PublicId,
    pub seq: u64,
    pub source_seq_start: u64,
    pub source_seq_end: u64,
    pub coalesced_count: u64,
    pub event: ModelDeltaKind,
}

/// All 7 named SSE stream event frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SseStreamEvent {
    AgentEvent(AgentEvent),
    ToolCallUpdate(ToolCallUpdateEvent),
    ModelOutputDelta(ModelOutputDeltaEvent),
    Error { code: String, error: String },
}

impl SseStreamEvent {
    pub fn event_name(&self) -> &'static str {
        match self {
            Self::AgentEvent(ev) => match ev.event_kind {
                AgentEventKind::AgentInput => "agent_input",
                AgentEventKind::ModelOutput => "model_output",
                AgentEventKind::ToolResult => "tool_result",
                AgentEventKind::ContextCheckpoint => "context_checkpoint",
            },
            Self::ToolCallUpdate(_) => "tool_call_update",
            Self::ModelOutputDelta(_) => "model_output_delta",
            Self::Error { .. } => "error",
        }
    }

    /// Per-agent sequence for streams limited to one owner. A stream covering
    /// descendants must use its persisted tree position as the replay cursor.
    pub fn sse_id(&self) -> Option<String> {
        match self {
            Self::AgentEvent(ev) => Some(ev.sequence.to_string()),
            _ => None,
        }
    }
}
