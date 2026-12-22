mod material;
pub use material::{
    OAuthRefresh, SecretMaterial, check_access_token_expiry, set_access_token_expiry,
};

use crate::error::{DomainError, DomainResult};
use crate::public_id::PublicId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_SECRET_VALUE_BYTES: usize = 64 * 1024;
pub const MAX_SECRET_METADATA_BYTES: usize = 16 * 1024;
pub const SECRET_ENVELOPE_SCHEME: &str = "aes-256-gcm-hkdf-sha3-256-envelope-v1";

/// Exact 5 Cobordum secret kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    Generic,
    OauthTokenSet,
    SlackAppCredentials,
    GithubAppCredentials,
    AwsCredentials,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretOwnerKind {
    Org,
    Project,
    User,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretManagementKind {
    Tenant,
    Cluster,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub id: PublicId,
    pub org_id: PublicId,
    pub name: String,
    pub kind: SecretKind,
    pub owner_kind: SecretOwnerKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_project_id: Option<PublicId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<PublicId>,
    pub management_kind: SecretManagementKind,
    pub current_version_number: i32,
    pub payload_keys: Vec<String>,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Encrypted envelope stored in `secret_versions` — plaintext is NEVER returned via HTTP API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedSecretEnvelope {
    pub scheme: String,
    pub key_id: String,
    pub wrapped_by: String,
    pub payload_keys: Vec<String>,
    pub encrypted_dek_b64: String,
    pub dek_nonce_b64: String,
    pub payload_nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Pinned canonical AAD with fixed JSON field order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretEnvelopeAad {
    pub schema_version: u32,
    pub org_id: String,
    pub secret_id: String,
    pub version_id: String,
    pub version_number: i32,
    pub kind: SecretKind,
    pub payload_keys: Vec<String>,
}

impl SecretEnvelopeAad {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretGrant {
    pub id: PublicId,
    pub org_id: PublicId,
    pub secret_id: PublicId,
    pub project_id: PublicId,
    pub created_at: DateTime<Utc>,
}

/// Validates required and allowed payload keys for all 5 Cobordum secret kinds.
pub fn validate_secret_payload(
    kind: SecretKind,
    payload: &BTreeMap<String, String>,
) -> DomainResult<Vec<String>> {
    if payload.is_empty() {
        return Err(DomainError::validation("secret payload cannot be empty"));
    }
    for (k, v) in payload {
        if k.trim().is_empty() {
            return Err(DomainError::validation(
                "secret payload key cannot be empty",
            ));
        }
        if v.is_empty() || v.len() > MAX_SECRET_VALUE_BYTES {
            return Err(DomainError::validation(format!(
                "secret value for key '{k}' must be between 1 and {MAX_SECRET_VALUE_BYTES} bytes"
            )));
        }
    }

    let has = |k: &str| payload.contains_key(k);
    match kind {
        SecretKind::Generic => {
            if !has("value") || payload.len() != 1 {
                return Err(DomainError::validation(
                    "generic secret must contain exactly the 'value' key",
                ));
            }
        }
        SecretKind::OauthTokenSet => {
            if !has("access_token") {
                return Err(DomainError::validation(
                    "oauth_token_set secret requires 'access_token'",
                ));
            }
            if payload
                .get("access_token_expires_at")
                .is_some_and(|s| DateTime::parse_from_rfc3339(s).is_err())
            {
                return Err(DomainError::validation("invalid access token expiration"));
            }
            let allowed = [
                "access_token",
                "access_token_expires_at",
                "refresh_token",
                "id_token",
                "client_secret",
                "client_id",
                "mcp_url",
                "resource",
                "token_endpoint",
                "scopes",
                "token_type",
            ];
            for k in payload.keys() {
                if !allowed.contains(&k.as_str()) {
                    return Err(DomainError::validation(format!(
                        "unexpected key '{k}' in oauth_token_set secret"
                    )));
                }
            }
            let any_refresh = [
                "refresh_token",
                "token_endpoint",
                "client_id",
                "resource",
                "client_secret",
            ]
            .iter()
            .any(|k| has(k));
            if any_refresh
                && !(has("refresh_token")
                    && has("token_endpoint")
                    && has("client_id")
                    && has("resource"))
            {
                return Err(DomainError::validation(
                    "oauth_token_set refresh metadata requires refresh_token, token_endpoint, client_id, and resource",
                ));
            }
        }
        SecretKind::SlackAppCredentials => {
            for req in [
                "access_token",
                "client_id",
                "client_secret",
                "signing_secret",
            ] {
                if !has(req) {
                    return Err(DomainError::validation(format!(
                        "slack_app_credentials requires '{req}'"
                    )));
                }
            }
        }
        SecretKind::GithubAppCredentials => {
            for req in ["app_id", "private_key", "webhook_secret"] {
                if !has(req) {
                    return Err(DomainError::validation(format!(
                        "github_app_credentials requires '{req}'"
                    )));
                }
            }
        }
        SecretKind::AwsCredentials => {
            if !has("access_key_id") || !has("secret_access_key") {
                return Err(DomainError::validation(
                    "aws_credentials requires access_key_id and secret_access_key",
                ));
            }
            if has("external_id") && !has("role_arn") {
                return Err(DomainError::validation(
                    "aws_credentials external_id requires role_arn",
                ));
            }
        }
    }

    Ok(payload.keys().cloned().collect())
}
