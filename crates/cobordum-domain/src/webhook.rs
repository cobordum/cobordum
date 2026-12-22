mod trace;
pub use trace::{TraceParent, turn_trace};

use crate::error::{DomainError, DomainResult};
use crate::public_id::{IdKind, PublicId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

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

impl From<crate::events::AgentEventKind> for WebhookEventType {
    fn from(kind: crate::events::AgentEventKind) -> Self {
        use crate::events::AgentEventKind;
        match kind {
            AgentEventKind::AgentInput => Self::AgentInput,
            AgentEventKind::ModelOutput => Self::ModelOutput,
            AgentEventKind::ToolResult => Self::ToolResult,
            AgentEventKind::ContextCheckpoint => Self::ContextCheckpoint,
        }
    }
}

/// Preserve the original wire format for pre-envelope destinations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookPayloadFormat {
    #[default]
    Raw,
    Envelope,
}

impl WebhookPayloadFormat {
    pub fn body(self, kind: WebhookEventType, data: &impl Serialize) -> DomainResult<Vec<u8>> {
        let invalid = |e: serde_json::Error| DomainError::internal(e.to_string());
        match self {
            Self::Raw => serde_json::to_vec(data).map_err(invalid),
            Self::Envelope => {
                let mut data = serde_json::to_value(data).map_err(invalid)?;
                let fields = data
                    .as_object_mut()
                    .ok_or_else(|| DomainError::validation("webhook data must be an object"))?;
                for key in ["agent_profile_id", "parent_agent_id"] {
                    fields.entry(key).or_insert(serde_json::Value::Null);
                }
                serde_json::to_vec(&serde_json::json!({"event":kind,"data":data})).map_err(invalid)
            }
        }
    }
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
    #[serde(default)]
    pub payload_format: WebhookPayloadFormat,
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
    let mut names = BTreeSet::new();
    for (name, value) in headers {
        register_header(&mut names, name, false)?;
        validate_header_value(value)?;
    }
    Ok(())
}

pub fn validate_header_value(value: &str) -> DomainResult<()> {
    if value.is_empty()
        || value.len() > 8192
        || !value.bytes().all(|b| b == b'\t' || (32..=126).contains(&b))
    {
        return Err(DomainError::validation(
            "OTel header values must be nonempty printable ASCII of at most 8192 bytes",
        ));
    }
    Ok(())
}

fn register_header(names: &mut BTreeSet<String>, name: &str, secret: bool) -> DomainResult<()> {
    let name = name.to_ascii_lowercase();
    let valid = !name.is_empty()
        && name.len() <= 1024
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if !valid
        || matches!(
            name.as_str(),
            "content-type"
                | "content-length"
                | "content-encoding"
                | "host"
                | "accept-encoding"
                | "connection"
                | "keep-alive"
                | "proxy-connection"
                | "proxy-authorization"
                | "transfer-encoding"
                | "te"
                | "trailer"
                | "upgrade"
                | "expect"
        )
        || (!secret && name == "authorization")
    {
        return Err(DomainError::validation(
            "invalid, reserved or forbidden hop-by-hop OTLP header",
        ));
    }
    if !names.insert(name) {
        return Err(DomainError::validation(
            "OTel header names must be distinct ignoring case",
        ));
    }
    Ok(())
}

impl OtelExporter {
    pub fn validate(&self) -> DomainResult<()> {
        validate_otel_exporter(
            self.variant,
            self.encoding,
            self.sample_percent,
            &self.headers,
        )?;
        if self.name.trim().is_empty() {
            return Err(DomainError::validation(
                "OTel exporter name cannot be empty",
            ));
        }
        if self.credential_secret_id.is_some() != (self.auth_kind != OtelAuthKind::None) {
            return Err(DomainError::validation(
                "credential_secret_id is required exactly when authentication is enabled",
            ));
        }
        if self
            .credential_secret_id
            .iter()
            .chain(self.secret_headers.values())
            .any(|id| id.kind() != IdKind::Secret)
        {
            return Err(DomainError::validation("invalid OTel secret reference"));
        }
        if self.secret_headers.len() > 20 {
            return Err(DomainError::validation("at most 20 secret headers allowed"));
        }
        let mut names = self
            .headers
            .keys()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        for name in self.secret_headers.keys() {
            register_header(&mut names, name, true)?;
        }
        let invalid =
            || DomainError::validation("auth_options do not match the OTel authentication method");
        let empty = serde_json::Map::new();
        let options = match &self.auth_options {
            None => &empty,
            Some(options) => options.as_object().ok_or_else(invalid)?,
        };
        match self.auth_kind {
            OtelAuthKind::None if options.is_empty() => {}
            OtelAuthKind::BearerToken if options.is_empty() => {
                register_header(&mut names, "authorization", true)?
            }
            OtelAuthKind::ApiKeyHeader if options.len() == 1 => {
                let name = options
                    .get("header_name")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(invalid)?;
                register_header(&mut names, name, false)?;
            }
            OtelAuthKind::Basic if options.len() == 1 => {
                let username = options
                    .get("username")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(invalid)?;
                if username.trim().is_empty()
                    || username.len() > 1024
                    || username.contains(':')
                    || username.chars().any(char::is_control)
                {
                    return Err(invalid());
                }
                register_header(&mut names, "authorization", true)?;
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }
}

impl WebhookScopeType {
    pub fn validate(self, profile: Option<PublicId>, agent: Option<PublicId>) -> DomainResult<()> {
        match (self, profile, agent) {
            (Self::Project, None, None) => Ok(()),
            (Self::Profile, Some(id), None) if id.kind() == IdKind::AgentProfile => Ok(()),
            (Self::Agent, None, Some(id)) if id.kind() == IdKind::Agent => Ok(()),
            _ => Err(DomainError::validation(
                "webhook scope and selected IDs must match",
            )),
        }
    }
}

impl EventWebhook {
    pub fn validate(&self) -> DomainResult<()> {
        self.scope_type
            .validate(self.agent_profile_id, self.agent_id)?;
        if self.event_types.is_empty()
            || self
                .event_types
                .iter()
                .enumerate()
                .any(|(i, k)| self.event_types[..i].contains(k))
        {
            return Err(DomainError::validation(
                "event_types must contain at least one event type without duplicates",
            ));
        }
        if self
            .signing_secret_id
            .is_some_and(|id| id.kind() != IdKind::Secret)
        {
            return Err(DomainError::validation("invalid signing secret ID"));
        }
        Ok(())
    }

    pub fn matches(
        &self,
        kind: WebhookEventType,
        profile: Option<PublicId>,
        agent: PublicId,
    ) -> bool {
        self.enabled
            && self.event_types.contains(&kind)
            && self
                .scope_type
                .validate(self.agent_profile_id, self.agent_id)
                .is_ok()
            && match self.scope_type {
                WebhookScopeType::Project => true,
                WebhookScopeType::Profile => self.agent_profile_id == profile,
                WebhookScopeType::Agent => self.agent_id == Some(agent),
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn exporter() -> OtelExporter {
        let now = Utc::now();
        OtelExporter {
            id: PublicId::new(IdKind::OtelExporter),
            org_id: PublicId::new(IdKind::Organization),
            project_id: PublicId::new(IdKind::Project),
            name: "fixture".into(),
            endpoint_url: "https://example.test/".into(),
            variant: OtelExporterVariant::Otel,
            encoding: OtelExporterEncoding::Protobuf,
            auth_kind: OtelAuthKind::None,
            auth_options: None,
            credential_secret_id: None,
            headers: BTreeMap::new(),
            secret_headers: BTreeMap::new(),
            sample_percent: 100.0,
            enabled: true,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn header_sources_are_disjoint_and_transport_headers_are_reserved() {
        let mut exp = exporter();
        let id = PublicId::new(IdKind::Secret);
        assert!(exp.validate().is_ok());
        exp.headers.insert("X-Custom".into(), "label".into());
        exp.secret_headers.insert("x-CUSTOM".into(), id);
        assert!(exp.validate().is_err());
        exp.secret_headers.clear();
        exp.auth_kind = OtelAuthKind::ApiKeyHeader;
        exp.auth_options = Some(json!({"header_name":"x-custom"}));
        exp.credential_secret_id = Some(id);
        assert!(exp.validate().is_err());
        exp.auth_options = Some(json!({"header_name":"X-Access-Key"}));
        assert!(exp.validate().is_ok());
        for reserved in [
            "host",
            "CONTENT-length",
            "Transfer-Encoding",
            "Bad Name",
            "accept-encoding",
            "expect",
        ] {
            exp.secret_headers = BTreeMap::from([(reserved.into(), id)]);
            assert!(exp.validate().is_err(), "{reserved}");
        }
        exp.secret_headers.clear();
        for malformed in ["", "\0", "one\ntwo", "bad\rvalue", "\u{7f}", "diseño"] {
            exp.headers = BTreeMap::from([("x-public".into(), malformed.into())]);
            assert!(exp.validate().is_err());
        }
    }

    #[test]
    fn typed_credentials_and_scope_must_be_complete() {
        let mut exp = exporter();
        exp.auth_kind = OtelAuthKind::Basic;
        assert!(exp.validate().is_err());
        exp.credential_secret_id = Some(PublicId::new(IdKind::Secret));
        for options in [
            json!({"username":""}),
            json!({"username":"a:b"}),
            json!({"username":"ok","password":"extra"}),
        ] {
            exp.auth_options = Some(options);
            assert!(exp.validate().is_err());
        }
        exp.auth_options = Some(json!({"username":"ok"}));
        assert!(exp.validate().is_ok());
        let agent = Some(PublicId::new(IdKind::Agent));
        let profile = Some(PublicId::new(IdKind::AgentProfile));
        assert!(WebhookScopeType::Agent.validate(None, agent).is_ok());
        assert!(WebhookScopeType::Agent.validate(None, profile).is_err());
        assert!(WebhookScopeType::Agent.validate(profile, agent).is_err());
        assert!(WebhookScopeType::Profile.validate(profile, None).is_ok());
        assert!(WebhookScopeType::Project.validate(None, agent).is_err());
        assert!(
            WebhookPayloadFormat::Envelope
                .body(WebhookEventType::AgentInput, &42)
                .is_err()
        );
    }
}
