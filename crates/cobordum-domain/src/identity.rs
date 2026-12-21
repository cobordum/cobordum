use crate::error::{DomainError, DomainResult};
use crate::public_id::PublicId;
use crate::rbac::{OrgRole, ProjectRole};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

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
    pub display_name: String,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgMembership {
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
    pub id: PublicId,
    pub org_id: PublicId,
    pub email: String,
    pub role: OrgRole,
    pub invited_by: PublicId,
    pub status: String, // pending | accepted | declined | canceled
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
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
