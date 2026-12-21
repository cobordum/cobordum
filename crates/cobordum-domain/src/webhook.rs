use crate::error::{DomainError, DomainResult};
use crate::public_id::PublicId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_WEBHOOKS_PER_PROJECT: usize = 100;
pub const MAX_OTEL_EXPORTERS_PER_PROJECT: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookScopeType {
    Project,
    Profile,
    Agent,
}

/// Exact 5 Cobordum event webhook types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookEventType {
    AgentInput,
    ModelOutput,
    ToolResult,
    ContextCheckpoint,
    ToolCallUpdate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventWebhook {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub scope_type: WebhookScopeType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_profile_id: Option<PublicId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<PublicId>,
    pub url: String,
    pub event_types: Vec<WebhookEventType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_secret_id: Option<PublicId>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtelExporterVariant {
    #[default]
    Otel,
    Langfuse,
    Braintrust,
    Langsmith,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtelExporterEncoding {
    #[default]
    Protobuf,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtelAuthKind {
    #[default]
    None,
    BearerToken,
    ApiKeyHeader,
    Basic,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtelExporter {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub name: String,
    pub endpoint_url: String,
    pub variant: OtelExporterVariant,
    pub encoding: OtelExporterEncoding,
    pub auth_kind: OtelAuthKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_options: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_secret_id: Option<PublicId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_headers: BTreeMap<String, PublicId>,
    pub sample_percent: f64,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub fn validate_otel_exporter(
    variant: OtelExporterVariant,
    encoding: OtelExporterEncoding,
    sample_percent: f64,
    headers: &BTreeMap<String, String>,
) -> DomainResult<()> {
    if matches!(
        variant,
        OtelExporterVariant::Braintrust | OtelExporterVariant::Langsmith
    ) && encoding != OtelExporterEncoding::Protobuf
    {
        return Err(DomainError::validation(
            "braintrust and langsmith OTel exporters only accept protobuf encoding",
        ));
    }
    if !(0.0..=100.0).contains(&sample_percent) || sample_percent.is_nan() {
        return Err(DomainError::validation(
            "sample_percent must be between 0 and 100",
        ));
    }
    if headers.len() > 20 {
        return Err(DomainError::validation("at most 20 custom headers allowed"));
    }
    let forbidden = [
        "authorization",
        "content-type",
        "content-length",
        "content-encoding",
        "host",
        "accept-encoding",
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
        "expect",
    ];
    for (k, v) in headers {
        if forbidden.contains(&k.to_ascii_lowercase().as_str()) {
            return Err(DomainError::validation(format!(
                "header '{k}' is reserved and cannot be set on an OTel exporter"
            )));
        }
        if v.len() > 8192 {
            return Err(DomainError::validation(format!(
                "header '{k}' value exceeds 8192 bytes"
            )));
        }
    }
    Ok(())
}
