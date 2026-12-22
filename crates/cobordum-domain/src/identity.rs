use crate::error::{DomainError, DomainResult};
use crate::public_id::PublicId;
use crate::rbac::{OrgRole, ProjectRole};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

/// Normalize before measuring or comparing user-selected resource names.
/// A leading or trailing space is an error, never a silent rename.
pub fn resource_name(value: &str) -> DomainResult<String> {
    let name: String = value.nfc().collect();
    if !(1..=64).contains(&name.chars().count())
        || name.trim() != name
        || name.chars().any(|c| {
            matches!(
                c.general_category(),
                GeneralCategory::Format
                    | GeneralCategory::Control
                    | GeneralCategory::LineSeparator
                    | GeneralCategory::ParagraphSeparator
            ) || matches!(
                c,
                '\u{034f}' | '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}'
            )
        })
    {
        return Err(DomainError::validation(
            "name must have 1–64 visible characters with no surrounding whitespace",
        ));
    }
    Ok(name)
}

/// Free-form labels that never had the display-name rules. Reject only what
/// an indexed PostgreSQL text column cannot hold, so both databases agree:
/// NUL, and values that could exceed the size of one index entry.
pub fn validate_indexed_text(field: &str, value: &str) -> DomainResult<()> {
    if value.len() > 2048 || value.contains('\0') {
        return Err(DomainError::validation(format!(
            "{field} must have at most 2048 bytes and no NUL characters"
        )));
    }
    Ok(())
}

#[test]
fn indexed_text_only_rejects_what_postgres_cannot_store() {
    let limit = "é".repeat(1024);
    for valid in ["", " spaced\tname ", limit.as_str()] {
        validate_indexed_text("name", valid).unwrap();
    }
    for invalid in ["a\0b".to_owned(), format!("{limit}x")] {
        assert!(validate_indexed_text("name", &invalid).is_err());
    }
}

/// An explicitly empty agent name means the caller wants an unnamed agent.
pub fn agent_name(value: &str) -> DomainResult<String> {
    if value.is_empty() {
        return Ok(String::new());
    }
    resource_name(value)
}

/// Workflow keys are allowed to exceed the display-name limits. Keep their
/// exact spelling in execution records and use a stable ID for display when
/// necessary. Never use this fallback for user-selected resource names.
pub fn generated_resource_name(label: &str, fallback: PublicId) -> String {
    resource_name(label).unwrap_or_else(|_| fallback.encode())
}

/// Provider names are exact lookup keys, including their Unicode spelling.
pub fn validate_provider_name(name: &str) -> DomainResult<()> {
    if name != name.trim()
        || !(1..=64).contains(&name.chars().count())
        || name.chars().any(char::is_control)
    {
        return Err(DomainError::validation("invalid provider name"));
    }
    Ok(())
}

#[test]
fn generated_labels_always_have_a_valid_fallback() {
    use crate::public_id::IdKind;
    for kind in IdKind::ALL {
        let id = PublicId::new(kind);
        assert_eq!(generated_resource_name("Cafe\u{301}", id), "Café");
        for invalid in ["", " a", "a\0b", &"é".repeat(65)] {
            let label = generated_resource_name(invalid, id);
            assert_eq!(label, id.encode());
            assert_eq!(resource_name(&label).as_ref().ok(), Some(&label));
            assert_eq!(agent_name(invalid).is_ok(), invalid.is_empty());
        }
    }
}

#[test]
fn resource_names_normalize_before_comparison() {
    assert_eq!(
        resource_name("Cafe\u{301} 2").ok().as_deref(),
        Some("Café 2")
    );
    assert!(resource_name(&"e\u{301}".repeat(64)).is_ok());
    assert!(resource_name(&"é".repeat(65)).is_err());
    for invalid in ["", " a", "a ", "a\tb", "a\u{200b}b", "a\u{202e}b"] {
        assert!(resource_name(invalid).is_err());
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: PublicId,
    pub email: String,
    pub email_verified: bool,
    pub display_name: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Organization {
    pub id: PublicId,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    pub id: PublicId,
    pub org_id: PublicId,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub kind: String,
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_tenant_id: Option<String>,
    pub display_name: String,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Use with `serde(default)` on optional request fields. Omission leaves
/// the value unchanged, while an explicit null invalidates the whole update.
pub fn non_null_field<'de, D, T>(de: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    match Option::<T>::deserialize(de)? {
        Some(value) => Ok(Some(value)),
        None => Err(serde::de::Error::custom("field cannot be null")),
    }
}

/// A project-scoped identity supplied by an API key. The caller cannot
/// impersonate a Cobordum user or a hosted integration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalActorParams {
    #[serde(default, alias = "provider", deserialize_with = "non_null_field")]
    pub kind: Option<String>,
    #[serde(default, deserialize_with = "non_null_field")]
    pub provider_tenant_id: Option<String>,
    #[serde(alias = "external_id")]
    pub provider_user_id: String,
    #[serde(default, deserialize_with = "non_null_field")]
    pub display_name: Option<String>,
    #[serde(default, deserialize_with = "non_null_field")]
    pub metadata: Option<std::collections::BTreeMap<String, String>>,
}

#[test]
fn actor_attributes_can_be_omitted_or_cleared_but_never_null() {
    let decode = serde_json::from_value::<ExternalActorParams>;
    let omitted = decode(serde_json::json!({"provider_user_id": "local"})).unwrap();
    assert!(omitted.display_name.is_none() && omitted.metadata.is_none());
    let cleared = decode(serde_json::json!({
        "external_id": "local", "provider": "external", "display_name": "", "metadata": {}
    }))
    .unwrap();
    assert_eq!(cleared.display_name.as_deref(), Some(""));
    assert!(cleared.metadata.is_some_and(|m| m.is_empty()));
    for field in [
        "provider",
        "kind",
        "provider_tenant_id",
        "display_name",
        "metadata",
    ] {
        assert!(decode(serde_json::json!({"provider_user_id": "local", (field): null})).is_err());
    }
}

#[test]
fn actor_identity_and_name_reject_nul() {
    for field in ["provider_user_id", "provider_tenant_id", "display_name"] {
        let mut value = serde_json::json!({"provider_user_id": "local"});
        value[field] = "a\0b".into();
        let params: ExternalActorParams = serde_json::from_value(value).unwrap();
        assert!(params.validate().is_err(), "{field}");
    }
}

impl ExternalActorParams {
    pub fn validate(&self) -> DomainResult<()> {
        if self.kind.as_deref().is_some_and(|kind| kind != "external")
            || !(1..=128).contains(&self.provider_user_id.chars().count())
            || self
                .provider_tenant_id
                .as_ref()
                .is_some_and(|v| !(1..=128).contains(&v.chars().count()))
            || self
                .display_name
                .as_ref()
                .is_some_and(|v| v.chars().count() > 256)
            // Identity and name reach text columns or index expressions.
            || [Some(&self.provider_user_id), self.provider_tenant_id.as_ref(), self.display_name.as_ref()]
                .into_iter()
                .flatten()
                .any(|v| v.contains('\0'))
            || self.metadata.as_ref().is_some_and(|m| {
                m.len() > 16
                    || m.iter().any(|(k, v)| {
                        !(1..=64).contains(&k.chars().count()) || v.chars().count() > 512
                    })
            })
        {
            return Err(DomainError::validation("invalid external actor attributes"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgMembership {
    #[serde(default)]
    pub welcome_pending: bool,
    pub org_id: PublicId,
    pub user_id: PublicId,
    pub role: OrgRole,
    pub email: String,
    pub display_name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectMembership {
    pub project_id: PublicId,
    pub org_id: PublicId,
    pub principal_id: PublicId,
    pub role: ProjectRole,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalAccessToken {
    pub id: PublicId,
    pub user_id: PublicId,
    pub name: String,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgApiKey {
    #[serde(default)]
    pub created_by_user_id: Option<PublicId>,
    #[serde(default)]
    pub updated_at: Option<DateTime<Utc>>,
    pub id: PublicId,
    pub org_id: PublicId,
    pub name: String,
    pub role: OrgRole,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgInvitation {
    #[serde(default)]
    pub org_name: String,
    pub id: PublicId,
    pub org_id: PublicId,
    pub email: String,
    pub role: OrgRole,
    pub invited_by: PublicId,
    pub status: String, // pending | accepted | declined | canceled
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Only in the response that creates the invitation: its email was not
    /// accepted for delivery. The invitation is valid anyway.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub email_failed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserSession {
    pub id: uuid::Uuid,
    pub user_id: PublicId,
    pub token_hash: String,
    pub csrf_token_hash: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Validates Cobordum's exact password policy:
/// 12..=1024 bytes, >=1 lowercase, >=1 uppercase, >=1 digit, >=1 ASCII symbol, must not contain email.
pub fn validate_password_policy(password: &str, email: &str) -> DomainResult<()> {
    if password.len() < 12 || password.len() > 1024 {
        return Err(DomainError::validation(
            "password must be between 12 and 1024 bytes",
        ));
    }
    let has_lower = password.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = password.bytes().any(|b| b.is_ascii_uppercase());
    let has_digit = password.bytes().any(|b| b.is_ascii_digit());
    let has_symbol = password
        .bytes()
        .any(|b| b.is_ascii_punctuation() || b == b' ');
    if !(has_lower && has_upper && has_digit && has_symbol) {
        return Err(DomainError::validation(
            "password must contain lowercase, uppercase, digit, and ASCII symbol characters",
        ));
    }
    let lower_pw = password.to_lowercase();
    let norm_email = email.trim().to_lowercase();
    if !norm_email.is_empty() && lower_pw.contains(&norm_email) {
        return Err(DomainError::validation(
            "password must not contain your email address",
        ));
    }
    Ok(())
}

pub fn normalize_display_name(raw: &str) -> DomainResult<String> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 128 {
        return Err(DomainError::validation(
            "display_name must be 1 to 128 characters",
        ));
    }
    Ok(name.to_owned())
}

pub fn normalize_email(raw: &str) -> DomainResult<String> {
    let trimmed = raw.trim().to_lowercase();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(DomainError::validation("invalid email address"));
    };
    if local.is_empty() || domain.is_empty() || !domain.contains('.') || trimmed.len() > 320 {
        return Err(DomainError::validation("invalid email address"));
    }
    Ok(trimmed)
}
