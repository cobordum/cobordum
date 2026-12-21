use crate::public_id::PublicId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationKind {
    SlackThread,
    DiscordThread,
    GithubPr,
}

impl IntegrationKind {
    pub const fn provider_name(self) -> &'static str {
        match self {
            Self::SlackThread => "slack",
            Self::DiscordThread => "discord",
            Self::GithubPr => "github",
        }
    }

    pub const fn supports_interaction_handler(self) -> bool {
        matches!(self, Self::SlackThread | Self::DiscordThread)
    }

    pub const fn supports_schedule(self) -> bool {
        matches!(self, Self::SlackThread | Self::DiscordThread)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Integration {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub name: String,
    pub kind: IntegrationKind,
    pub enabled: bool,
    pub connected: bool,
    pub settings: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_secret_id: Option<PublicId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrationSubscription {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub integration_id: PublicId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<PublicId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_profile_id: Option<PublicId>,
    pub event_kinds: Vec<String>,
    pub conversation_kind: String,
    pub conversation_key: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrationDefinitionInfo {
    pub kind: IntegrationKind,
    pub provider: &'static str,
    pub subscription_events: Vec<&'static str>,
    pub supports_interaction_handler: bool,
    pub supports_schedule: bool,
    pub tools: Vec<&'static str>,
}

pub fn builtin_integration_definitions() -> Vec<IntegrationDefinitionInfo> {
    vec![
        IntegrationDefinitionInfo {
            kind: IntegrationKind::SlackThread,
            provider: "slack",
            subscription_events: vec!["message"],
            supports_interaction_handler: true,
            supports_schedule: true,
            tools: vec!["read", "post_message"],
        },
        IntegrationDefinitionInfo {
            kind: IntegrationKind::DiscordThread,
            provider: "discord",
            subscription_events: vec!["message"],
            supports_interaction_handler: true,
            supports_schedule: true,
            tools: vec!["read", "post_message"],
        },
        IntegrationDefinitionInfo {
            kind: IntegrationKind::GithubPr,
            provider: "github",
            subscription_events: vec!["discussion_comment", "review_comment", "commit"],
            supports_interaction_handler: false,
            supports_schedule: false,
            tools: vec![
                "read",
                "discussion_comment",
                "review_comment",
                "start_review",
                "submit_review",
                "discard_review",
                "reply",
                "resolve_thread",
                "attach_pull_request",
                "detach_pull_request",
                "list_attached_pull_requests",
            ],
        },
    ]
}
