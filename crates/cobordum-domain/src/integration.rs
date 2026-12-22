mod settings;
pub use settings::GitHubRepository;

use crate::error::{DomainError, DomainResult};
use crate::public_id::PublicId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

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
    #[serde(default = "initial_revision")]
    pub setup_revision: u64,
    /// Server-assigned identity of the manager who delegated permission decisions.
    /// Never infer this value from legacy caller-writable settings or actor metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approvers_user_id: Option<PublicId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_secret_id: Option<PublicId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn initial_revision() -> u64 {
    1
}

impl Integration {
    pub const CREDENTIAL_FIELDS: &'static [&'static str] = &[
        "signing_secret",
        "webhook_secret",
        "access_token",
        "installation_token",
        "client_secret",
        "private_key",
        "bot_token",
        "token",
        "app_configuration_token",
    ];

    pub fn advance_setup_revision(&mut self) -> DomainResult<()> {
        self.setup_revision = self
            .setup_revision
            .checked_add(1)
            .ok_or_else(|| DomainError::conflict("integration setup revision exhausted"))?;
        Ok(())
    }

    pub fn matches_snapshot(&self, value: &Value) -> bool {
        Self::deserialize(value).is_ok_and(|stored| stored == *self)
    }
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
            subscription_events: IntegrationKind::SlackThread.subscription_events().to_vec(),
            supports_interaction_handler: true,
            supports_schedule: true,
            tools: vec!["read", "post_message"],
        },
        IntegrationDefinitionInfo {
            kind: IntegrationKind::DiscordThread,
            provider: "discord",
            subscription_events: IntegrationKind::DiscordThread
                .subscription_events()
                .to_vec(),
            supports_interaction_handler: true,
            supports_schedule: true,
            tools: vec!["read", "post_message"],
        },
        IntegrationDefinitionInfo {
            kind: IntegrationKind::GithubPr,
            provider: "github",
            subscription_events: IntegrationKind::GithubPr.subscription_events().to_vec(),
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

impl IntegrationKind {
    /// Discover only operations supported by the hosted callback runtime.
    pub fn capabilities(self) -> Value {
        let decimal = json!({"type":"string","pattern":"^[1-9][0-9]*$"});
        let conversation = match self {
            Self::SlackThread => json!({
                "type":"object","required":["channel_id"],"additionalProperties":false,
                "properties":{"channel_id":{"type":"string","pattern":"^[A-Za-z0-9_.-]{1,128}$"},
                    "thread_ts":{"type":"string","pattern":"^[1-9][0-9]*[.][0-9]+$","maxLength":128}}
            }),
            Self::DiscordThread => json!({
                "type":"object","additionalProperties":false,
                "anyOf":[{"required":["channel_id"]},{"required":["thread_id"]}],
                "properties":{"channel_id":decimal,"thread_id":decimal,"guild_id":decimal}
            }),
            Self::GithubPr => json!({
                "type":"object","required":["repository_id","pull_request"],"additionalProperties":false,
                "properties":{"repository_id":decimal,"pull_request":{"type":"integer","minimum":1}}
            }),
        };
        json!({"tools":{},"subscription":{"conversation_schema":conversation}})
    }

    pub fn subscription_events(self) -> &'static [&'static str] {
        match self {
            Self::SlackThread | Self::DiscordThread => &["message"],
            Self::GithubPr => &["discussion_comment", "review_comment", "commit"],
        }
    }

    /// Convert a provider address to the same lookup key used by incoming events.
    /// These are concrete addresses. An incomplete one must never become a wildcard.
    pub fn conversation_key(self, address: &Value) -> DomainResult<(String, String)> {
        let invalid = || DomainError::validation("invalid provider conversation");
        let fields = address.as_object().ok_or_else(invalid)?;
        let text = |key: &str| {
            fields
                .get(key)
                .and_then(Value::as_str)
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 128
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                })
                .ok_or_else(invalid)
        };
        let decimal = |key: &str| {
            text(key).and_then(|s| {
                if positive_id(s) {
                    Ok(s)
                } else {
                    Err(invalid())
                }
            })
        };
        let only = |names: &[&str]| fields.keys().all(|k| names.contains(&k.as_str()));
        let (kind, key) = match self {
            Self::SlackThread if only(&["channel_id", "thread_ts"]) => {
                let channel = text("channel_id")?;
                if fields.contains_key("thread_ts") {
                    let thread = text("thread_ts")?;
                    if !thread.split_once('.').is_some_and(|(secs, frac)| {
                        positive_id(secs)
                            && !frac.is_empty()
                            && frac.bytes().all(|b| b.is_ascii_digit())
                    }) {
                        return Err(invalid());
                    }
                    ("thread", format!("{channel}:{thread}"))
                } else {
                    ("channel", channel.to_owned())
                }
            }
            Self::DiscordThread if only(&["thread_id", "channel_id", "guild_id"]) => {
                for key in fields.keys() {
                    decimal(key)?;
                }
                if fields.contains_key("thread_id") {
                    ("thread", decimal("thread_id")?.to_owned())
                } else {
                    ("channel", decimal("channel_id")?.to_owned())
                }
            }
            Self::GithubPr if only(&["repository_id", "pull_request"]) => {
                let repository = decimal("repository_id")?;
                let number = fields
                    .get("pull_request")
                    .and_then(Value::as_u64)
                    .filter(|n| *n > 0)
                    .ok_or_else(invalid)?;
                ("pull_request", format!("{repository}#{number}"))
            }
            _ => return Err(invalid()),
        };
        Ok((kind.to_owned(), key))
    }

    pub fn conversation(self, kind: &str, key: &str) -> Value {
        match (self, kind) {
            (Self::SlackThread, "thread") => key
                .split_once(':')
                .map(|(channel, thread)| json!({"channel_id":channel,"thread_ts":thread}))
                .unwrap_or_else(|| json!({"conversation_kind":kind,"conversation_key":key})),
            (Self::DiscordThread, "thread") => json!({"thread_id":key}),
            (Self::SlackThread | Self::DiscordThread, "channel") => json!({"channel_id":key}),
            (Self::GithubPr, _) => key
                .split_once('#')
                .and_then(|(repo, number)| {
                    number
                        .parse::<u64>()
                        .ok()
                        .map(|number| json!({"repository_id":repo,"pull_request":number}))
                })
                .unwrap_or_else(|| json!({"conversation_kind":kind,"conversation_key":key})),
            _ => json!({"conversation_kind":kind,"conversation_key":key}),
        }
    }
}

fn positive_id(value: &str) -> bool {
    !value.is_empty() && !value.starts_with('0') && value.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[test]
    fn provider_addresses_roundtrip_and_reject_missing_or_ambiguous_destinations() {
        for (kind, address) in [
            (
                IntegrationKind::SlackThread,
                json!({"channel_id":"C1","thread_ts":"123.456"}),
            ),
            (IntegrationKind::DiscordThread, json!({"thread_id":"123"})),
            (
                IntegrationKind::GithubPr,
                json!({"repository_id":"123","pull_request":7}),
            ),
        ] {
            let (category, key) = kind.conversation_key(&address).unwrap();
            assert_eq!(kind.conversation(&category, &key), address);
            for invalid in [
                json!({}),
                json!({"channel_id":"*"}),
                json!({"channel_id":"C1","thread_id":"999"}),
                json!({"repository_id":"123","pull_request":0}),
            ] {
                assert!(kind.conversation_key(&invalid).is_err());
            }
        }
        let discord = IntegrationKind::DiscordThread;
        let (category, key) = discord
            .conversation_key(&json!({"thread_id":"123","channel_id":"98","guild_id":"45"}))
            .unwrap();
        assert_eq!(
            discord.conversation(&category, &key),
            json!({"thread_id":"123"})
        );
    }
}
