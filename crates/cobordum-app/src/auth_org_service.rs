use crate::audit_service::AuditService;
use crate::context::AppDeps;
use base64::Engine;
use chrono::Duration;
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::bearer_token::{
    BearerTokenKind, encode_unbiased_secret_from_entropy, format_bearer_token, hash_token_sha256,
    parse_bearer_token,
};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::identity::{
    Actor, OrgApiKey, OrgInvitation, OrgMembership, Organization, PersonalAccessToken, Project,
    User, normalize_email, validate_password_policy,
};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{
    Action, AuthContext, OrgRole, PrincipalKind, ProjectAccessSummary, ProjectRole,
    validate_api_key_org_role, validate_membership_change,
};
use cobordum_ports::storage::StoredResource;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use subtle::ConstantTimeEq;

pub const KIND_USER: &str = "user";
pub const KIND_CREDENTIAL: &str = "user_credential";
pub const KIND_SESSION: &str = "browser_session";
pub const KIND_PAT: &str = "pat";
pub const KIND_ORG: &str = "org";
pub const KIND_PROJECT: &str = "project";
pub const KIND_ORG_MEMBER: &str = "org_membership";
pub const KIND_PROJECT_MEMBER: &str = "project_membership";
pub const KIND_ORG_API_KEY: &str = "org_api_key";
pub const KIND_INVITATION: &str = "org_invitation";
pub const KIND_ACTOR: &str = "actor";
pub const KIND_VERIFY_TOKEN: &str = "auth_verify_token";
pub const KIND_DEVICE_FLOW: &str = "auth_device_flow";
pub const KIND_OAUTH_TOKEN: &str = "oauth_token";
pub const KIND_OAUTH_CODE: &str = "oauth_code";
pub const KIND_DAEMON_TOKEN: &str = "machine_daemon_token";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSessionTokens {
    pub user: User,
    pub session_token: String,
    pub csrf_token: String,
}

#[derive(Clone)]
pub struct AuthOrgService {
    deps: Arc<AppDeps>,
    audit: AuditService,
}

impl std::fmt::Debug for AuthOrgService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthOrgService").finish()
    }
}

impl AuthOrgService {
    pub fn new(deps: Arc<AppDeps>, audit: AuditService) -> Self {
        Self { deps, audit }
    }

    pub async fn signup_request(&self, raw_email: &str) -> DomainResult<String> {
        if !self.deps.config.signup_enabled {
            return Err(DomainError::forbidden("signup is disabled"));
        }
        let email = normalize_email(raw_email)?;
        let token = hex::encode(self.deps.ids.random_bytes(24));
        let token_hash = hash_token_sha256(&token);
        let now = self.deps.clock.now();
        self.deps
            .resources
            .upsert(StoredResource {
                id: token_hash,
                org_id: None,
                project_id: None,
                parent_id: None,
                kind: KIND_VERIFY_TOKEN.to_owned(),
                name: Some(email.clone()),
                state: Some("pending".to_owned()),
                payload: serde_json::json!({
                    "email": email,
                    "purpose": "signup",
                    "expires_at": (now + Duration::hours(1)).to_rfc3339(),
                }),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        let link = format!("{}/verify-email#token={token}", self.deps.config.public_url);
        self.deps
            .email
            .send_email(&email, "Verify your Cobordum account", &link)
            .await?;
        let _ = self
            .audit
            .record(
                None,
                None,
                None,
                AuditCategory::Auth,
                "auth.signup_requested",
                None,
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"email": email}),
            )
            .await;
        Ok(token)
    }

    pub async fn verify_signup_and_create_user(
        &self,
        token: &str,
        password: &str,
        display_name: &str,
    ) -> DomainResult<AuthSessionTokens> {
        let token_hash = hash_token_sha256(token);
        let rec = self
            .deps
            .resources
            .get(KIND_VERIFY_TOKEN, &token_hash)
            .await?
            .ok_or_else(|| DomainError::unauthorized("invalid or expired verification token"))?;
        if rec
            .payload
            .get("purpose")
            .and_then(serde_json::Value::as_str)
            != Some("signup")
        {
            return Err(DomainError::unauthorized(
                "invalid verification token purpose",
            ));
        }
        if let Some(exp_s) = rec
            .payload
            .get("expires_at")
            .and_then(serde_json::Value::as_str)
            && let Ok(exp) = chrono::DateTime::parse_from_rfc3339(exp_s)
            && exp.with_timezone(&chrono::Utc) < self.deps.clock.now()
        {
            let _ = self
                .deps
                .resources
                .hard_delete(KIND_VERIFY_TOKEN, &token_hash)
                .await;
            return Err(DomainError::unauthorized("verification token has expired"));
        }
        let email = rec
            .payload
            .get("email")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::internal("corrupt verify token"))?
            .to_owned();
        validate_password_policy(password, &email)?;
        if !self
            .deps
            .resources
            .hard_delete(KIND_VERIFY_TOKEN, &token_hash)
            .await?
        {
            return Err(DomainError::unauthorized(
                "verification token has already been consumed",
            ));
        }
        self.create_user_with_password(&email, password, display_name)
            .await
    }

    pub async fn request_password_reset(&self, raw_email: &str) -> DomainResult<Option<String>> {
        if !self.deps.config.password_reset_enabled {
            return Err(DomainError::forbidden("password reset is disabled"));
        }
        let email = normalize_email(raw_email)?;
        let Some(user_rec) = self
            .deps
            .resources
            .find_by_name(KIND_USER, None, None, &email)
            .await?
        else {
            // Do not leak whether email exists
            return Ok(None);
        };
        let token = hex::encode(self.deps.ids.random_bytes(24));
        let token_hash = hash_token_sha256(&token);
        let now = self.deps.clock.now();
        self.deps
            .resources
            .upsert(StoredResource {
                id: token_hash,
                org_id: None,
                project_id: None,
                parent_id: Some(user_rec.id.clone()),
                kind: KIND_VERIFY_TOKEN.to_owned(),
                name: Some(email.clone()),
                state: Some("pending".to_owned()),
                payload: serde_json::json!({
                    "email": email,
                    "user_id": user_rec.id,
                    "purpose": "password_reset",
                    "expires_at": (now + Duration::hours(1)).to_rfc3339(),
                }),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        let link = format!(
            "{}/reset-password#token={token}",
            self.deps.config.public_url
        );
        self.deps
            .email
            .send_email(&email, "Reset your Cobordum password", &link)
            .await?;
        let _ = self
            .audit
            .record(
                None,
                None,
                PublicId::parse_any(&user_rec.id).ok(),
                AuditCategory::Auth,
                "auth.password_reset_requested",
                Some(user_rec.id),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"email": email}),
            )
            .await;
        Ok(Some(token))
    }

    pub async fn confirm_password_reset(
        &self,
        token: &str,
        new_password: &str,
    ) -> DomainResult<()> {
        if !self.deps.config.password_reset_enabled {
            return Err(DomainError::forbidden("password reset is disabled"));
        }
        let token_hash = hash_token_sha256(token);
        let rec = self
            .deps
            .resources
            .get(KIND_VERIFY_TOKEN, &token_hash)
            .await?
            .ok_or_else(|| DomainError::unauthorized("invalid or expired password reset token"))?;
        if rec
            .payload
            .get("purpose")
            .and_then(serde_json::Value::as_str)
            != Some("password_reset")
        {
            return Err(DomainError::unauthorized(
                "invalid password reset token purpose",
            ));
        }
        if let Some(exp_s) = rec
            .payload
            .get("expires_at")
            .and_then(serde_json::Value::as_str)
            && let Ok(exp) = chrono::DateTime::parse_from_rfc3339(exp_s)
            && exp.with_timezone(&chrono::Utc) < self.deps.clock.now()
        {
            let _ = self
                .deps
                .resources
                .hard_delete(KIND_VERIFY_TOKEN, &token_hash)
                .await;
            return Err(DomainError::unauthorized(
                "password reset token has expired",
            ));
        }
        let user_id_s = rec
            .payload
            .get("user_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::internal("corrupt password reset token"))?
            .to_owned();
        let email = rec
            .payload
            .get("email")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::internal("corrupt password reset token"))?
            .to_owned();
        if self
            .deps
            .resources
            .get(KIND_USER, &user_id_s)
            .await?
            .is_none()
        {
            return Err(DomainError::unauthorized("user account is deactivated"));
        }
        validate_password_policy(new_password, &email)?;
        if !self
            .deps
            .resources
            .hard_delete(KIND_VERIFY_TOKEN, &token_hash)
            .await?
        {
            return Err(DomainError::unauthorized(
                "password reset token has already been consumed",
            ));
        }
        let pw_hash = self.deps.password_hasher.hash_password(new_password)?;
        let now = self.deps.clock.now();
        self.deps
            .resources
            .upsert(StoredResource {
                id: user_id_s.clone(),
                org_id: None,
                project_id: None,
                parent_id: None,
                kind: KIND_CREDENTIAL.to_owned(),
                name: Some(email),
                state: Some("active".to_owned()),
                payload: serde_json::json!({"password_hash": pw_hash}),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        // Revoke all active browser sessions and OAuth tokens on password reset
        for sess in self
            .deps
            .resources
            .list(KIND_SESSION, None, None, Some(&user_id_s), false)
            .await?
        {
            let _ = self
                .deps
                .resources
                .hard_delete(KIND_SESSION, &sess.id)
                .await;
        }
        for tok in self
            .deps
            .resources
            .list(KIND_OAUTH_TOKEN, None, None, Some(&user_id_s), false)
            .await?
        {
            let _ = self
                .deps
                .resources
                .hard_delete(KIND_OAUTH_TOKEN, &tok.id)
                .await;
        }
        let _ = self
            .audit
            .record(
                None,
                None,
                PublicId::parse_any(&user_id_s).ok(),
                AuditCategory::Auth,
                "auth.password_reset_completed",
                Some(user_id_s),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({}),
            )
            .await;
        Ok(())
    }

    async fn mint_oauth_access_token(
        &self,
        user_id: PublicId,
        client_id: &str,
        scope: &str,
    ) -> DomainResult<serde_json::Value> {
        let now = self.deps.clock.now();
        let ttl_secs: i64 = 3600;
        let expires_at = now + Duration::seconds(ttl_secs);
        let entropy = self.deps.ids.random_bytes(96);
        let secret = encode_unbiased_secret_from_entropy(&entropy)?;
        let raw_token = format_bearer_token(BearerTokenKind::Oauth, &secret)?;
        let token_hash = hash_token_sha256(&raw_token);
        let tok_id = self.deps.ids.next_uuid().to_string();
        self.deps
            .resources
            .upsert(StoredResource {
                id: tok_id.clone(),
                org_id: None,
                project_id: None,
                parent_id: Some(user_id.encode()),
                kind: KIND_OAUTH_TOKEN.to_owned(),
                name: Some(token_hash),
                state: Some("active".to_owned()),
                payload: serde_json::json!({
                    "id": tok_id,
                    "user_id": user_id.encode(),
                    "client_id": client_id,
                    "scope": scope,
                    "expires_at": expires_at.to_rfc3339(),
                    "last_used_at": null,
                }),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(serde_json::json!({
            "access_token": raw_token,
            "token_type": "Bearer",
            "expires_in": ttl_secs,
            "scope": scope,
        }))
    }

    pub async fn create_device_flow(
        &self,
        client_id: &str,
        scope: &str,
    ) -> DomainResult<serde_json::Value> {
        let now = self.deps.clock.now();
        let expires_in = 600i64;
        let device_code = hex::encode(self.deps.ids.random_bytes(32));
        let device_hash = hash_token_sha256(&device_code);
        let raw_uc = self.deps.ids.random_bytes(8);
        const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        let chars: String = raw_uc
            .iter()
            .map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char)
            .collect();
        let user_code = format!("{}-{}", &chars[..4], &chars[4..]);
        self.deps
            .resources
            .upsert(StoredResource {
                id: device_hash,
                org_id: None,
                project_id: None,
                parent_id: None,
                kind: KIND_DEVICE_FLOW.to_owned(),
                name: Some(user_code.clone()),
                state: Some("pending".to_owned()),
                payload: serde_json::json!({
                    "client_id": client_id,
                    "scope": scope,
                    "user_code": user_code,
                    "expires_at": (now + Duration::seconds(expires_in)).to_rfc3339(),
                }),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        let verification_uri = format!("{}/device", self.deps.config.public_url);
        Ok(serde_json::json!({
            "device_code": device_code,
            "user_code": user_code,
            "verification_uri": verification_uri,
            "verification_uri_complete": format!("{}/device?user_code={}", self.deps.config.public_url, user_code),
            "expires_in": expires_in,
            "interval": 5,
        }))
    }

    pub async fn authorize_device_flow(
        &self,
        ctx: &AuthContext,
        user_code: &str,
        approve: bool,
    ) -> DomainResult<()> {
        ctx.require_user()?;
        let norm_code = user_code.trim().to_ascii_uppercase();
        let mut rec = self
            .deps
            .resources
            .find_by_name(KIND_DEVICE_FLOW, None, None, &norm_code)
            .await?
            .ok_or_else(|| DomainError::not_found("device authorization code not found"))?;
        if let Some(exp_s) = rec
            .payload
            .get("expires_at")
            .and_then(serde_json::Value::as_str)
            && let Ok(exp) = chrono::DateTime::parse_from_rfc3339(exp_s)
            && exp.with_timezone(&chrono::Utc) < self.deps.clock.now()
        {
            let _ = self
                .deps
                .resources
                .hard_delete(KIND_DEVICE_FLOW, &rec.id)
                .await;
            return Err(DomainError::new(
                cobordum_domain::error::ErrorCode::Gone,
                "device authorization code has expired",
            ));
        }
        if rec.state.as_deref() != Some("pending") {
            return Err(DomainError::conflict(
                "device authorization code has already been processed",
            ));
        }
        let now = self.deps.clock.now();
        rec.state = Some(if approve { "authorized" } else { "denied" }.to_owned());
        if let Some(obj) = rec.payload.as_object_mut() {
            obj.insert(
                "user_id".to_owned(),
                serde_json::json!(ctx.principal_id.encode()),
            );
        }
        rec.updated_at = now;
        self.deps.resources.upsert(rec).await?;
        let _ = self
            .audit
            .record(
                None,
                None,
                Some(ctx.principal_id),
                AuditCategory::Auth,
                if approve {
                    "auth.device_flow_authorized"
                } else {
                    "auth.device_flow_denied"
                },
                None,
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"user_code": norm_code}),
            )
            .await;
        Ok(())
    }

    pub async fn exchange_device_token(
        &self,
        device_code: &str,
    ) -> DomainResult<serde_json::Value> {
        let hash = hash_token_sha256(device_code);
        let rec = self
            .deps
            .resources
            .get(KIND_DEVICE_FLOW, &hash)
            .await?
            .ok_or_else(|| DomainError::unauthorized("invalid or expired device_code"))?;
        if let Some(exp_s) = rec
            .payload
            .get("expires_at")
            .and_then(serde_json::Value::as_str)
            && let Ok(exp) = chrono::DateTime::parse_from_rfc3339(exp_s)
            && exp.with_timezone(&chrono::Utc) < self.deps.clock.now()
        {
            let _ = self
                .deps
                .resources
                .hard_delete(KIND_DEVICE_FLOW, &hash)
                .await;
            return Err(DomainError::new(
                cobordum_domain::error::ErrorCode::Gone,
                "expired_token",
            ));
        }
        match rec.state.as_deref() {
            Some("pending") => Err(DomainError::conflict("authorization_pending")),
            Some("denied") => {
                let _ = self
                    .deps
                    .resources
                    .hard_delete(KIND_DEVICE_FLOW, &hash)
                    .await;
                Err(DomainError::forbidden("access_denied"))
            }
            Some("authorized") => {
                let user_id_s = rec
                    .payload
                    .get("user_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::internal("corrupt device flow record"))?;
                let user_id = PublicId::parse(IdKind::User, user_id_s)?;
                let client_id = rec
                    .payload
                    .get("client_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("cli");
                let scope = rec
                    .payload
                    .get("scope")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("mcp");
                if !self
                    .deps
                    .resources
                    .hard_delete(KIND_DEVICE_FLOW, &hash)
                    .await?
                {
                    return Err(DomainError::unauthorized(
                        "device_code has already been consumed",
                    ));
                }
                self.mint_oauth_access_token(user_id, client_id, scope)
                    .await
            }
            _ => Err(DomainError::unauthorized("invalid device flow state")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_oauth_code(
        &self,
        ctx: &AuthContext,
        client_id: &str,
        redirect_uri: &str,
        code_challenge: &str,
        code_challenge_method: &str,
        scope: &str,
    ) -> DomainResult<String> {
        ctx.require_user()?;
        if !code_challenge_method.eq_ignore_ascii_case("S256") {
            return Err(DomainError::validation(
                "only PKCE code_challenge_method=S256 is supported",
            ));
        }
        let challenge = code_challenge.trim();
        if !(43..=128).contains(&challenge.len()) {
            return Err(DomainError::validation(
                "PKCE code_challenge must be between 43 and 128 characters",
            ));
        }
        let parsed_redirect = url::Url::parse(redirect_uri)
            .map_err(|e| DomainError::validation(format!("invalid redirect_uri: {e}")))?;
        if parsed_redirect.fragment().is_some() {
            return Err(DomainError::validation(
                "redirect_uri must not contain a URL fragment",
            ));
        }
        let is_loopback_http = parsed_redirect.scheme() == "http"
            && matches!(
                parsed_redirect.host_str(),
                Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
            );
        if parsed_redirect.scheme() != "https" && !is_loopback_http {
            return Err(DomainError::validation(
                "redirect_uri must use https:// (or http:// on loopback)",
            ));
        }
        let now = self.deps.clock.now();
        let raw_code = hex::encode(self.deps.ids.random_bytes(24));
        let code_hash = hash_token_sha256(&raw_code);
        self.deps
            .resources
            .upsert(StoredResource {
                id: code_hash,
                org_id: None,
                project_id: None,
                parent_id: Some(ctx.principal_id.encode()),
                kind: KIND_OAUTH_CODE.to_owned(),
                name: Some(client_id.to_owned()),
                state: Some("pending".to_owned()),
                payload: serde_json::json!({
                    "user_id": ctx.principal_id.encode(),
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": scope,
                    "expires_at": (now + Duration::minutes(5)).to_rfc3339(),
                }),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(raw_code)
    }

    pub async fn exchange_oauth_code(
        &self,
        code: &str,
        client_id: &str,
        redirect_uri: &str,
        code_verifier: &str,
    ) -> DomainResult<serde_json::Value> {
        if !(43..=128).contains(&code_verifier.len()) {
            return Err(DomainError::validation(
                "PKCE code_verifier must be between 43 and 128 characters",
            ));
        }
        let code_hash = hash_token_sha256(code);
        let rec = self
            .deps
            .resources
            .get(KIND_OAUTH_CODE, &code_hash)
            .await?
            .ok_or_else(|| DomainError::unauthorized("invalid or expired authorization code"))?;
        // Atomic single-use authorization code consumption
        if !self
            .deps
            .resources
            .hard_delete(KIND_OAUTH_CODE, &code_hash)
            .await?
        {
            return Err(DomainError::unauthorized(
                "authorization code has already been consumed",
            ));
        }
        if let Some(exp_s) = rec
            .payload
            .get("expires_at")
            .and_then(serde_json::Value::as_str)
            && let Ok(exp) = chrono::DateTime::parse_from_rfc3339(exp_s)
            && exp.with_timezone(&chrono::Utc) < self.deps.clock.now()
        {
            return Err(DomainError::unauthorized("authorization code has expired"));
        }
        let stored_client = rec
            .payload
            .get("client_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let stored_redirect = rec
            .payload
            .get("redirect_uri")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let stored_challenge = rec
            .payload
            .get("code_challenge")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if stored_client != client_id || stored_redirect != redirect_uri {
            return Err(DomainError::unauthorized(
                "client_id or redirect_uri mismatch",
            ));
        }
        // Verify PKCE S256: BASE64URL-NO-PAD(SHA256(code_verifier)) == code_challenge
        let digest = Sha256::digest(code_verifier.as_bytes());
        let computed_challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
        if computed_challenge.len() != stored_challenge.len()
            || !bool::from(
                computed_challenge
                    .as_bytes()
                    .ct_eq(stored_challenge.as_bytes()),
            )
        {
            return Err(DomainError::unauthorized("PKCE code_verifier check failed"));
        }
        let user_id_s = rec
            .payload
            .get("user_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::internal("corrupt oauth code record"))?;
        let user_id = PublicId::parse(IdKind::User, user_id_s)?;
        let scope = rec
            .payload
            .get("scope")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("mcp");
        self.mint_oauth_access_token(user_id, client_id, scope)
            .await
    }

    /// Direct user creation helper (used by verify_signup and local dev bootstrap/tests).
    pub async fn create_user_with_password(
        &self,
        raw_email: &str,
        password: &str,
        display_name: &str,
    ) -> DomainResult<AuthSessionTokens> {
        let email = normalize_email(raw_email)?;
        validate_password_policy(password, &email)?;
        if self
            .deps
            .resources
            .find_by_name(KIND_USER, None, None, &email)
            .await?
            .is_some()
        {
            return Err(DomainError::conflict(
                "an account with this email already exists",
            ));
        }
        let now = self.deps.clock.now();
        let user_id = PublicId::new(IdKind::User);
        let user = User {
            id: user_id,
            email: email.clone(),
            email_verified: true,
            display_name: if display_name.trim().is_empty() {
                email.clone()
            } else {
                display_name.trim().to_owned()
            },
            created_at: now,
            updated_at: now,
        };
        let pw_hash = self.deps.password_hasher.hash_password(password)?;
        self.deps
            .resources
            .upsert(StoredResource {
                id: user_id.encode(),
                org_id: None,
                project_id: None,
                parent_id: None,
                kind: KIND_USER.to_owned(),
                name: Some(email.clone()),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&user)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        self.deps
            .resources
            .upsert(StoredResource {
                id: user_id.encode(),
                org_id: None,
                project_id: None,
                parent_id: None,
                kind: KIND_CREDENTIAL.to_owned(),
                name: Some(email),
                state: Some("active".to_owned()),
                payload: serde_json::json!({"password_hash": pw_hash}),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;

        let tokens = self.issue_browser_session(user).await?;
        let _ = self
            .audit
            .record(
                None,
                None,
                Some(user_id),
                AuditCategory::Auth,
                "auth.user_created",
                Some(user_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({}),
            )
            .await;
        Ok(tokens)
    }

    pub async fn login(&self, raw_email: &str, password: &str) -> DomainResult<AuthSessionTokens> {
        let email = normalize_email(raw_email)?;
        let Some(user_rec) = self
            .deps
            .resources
            .find_by_name(KIND_USER, None, None, &email)
            .await?
        else {
            return Err(DomainError::unauthorized("invalid email or password"));
        };
        let Some(cred_rec) = self
            .deps
            .resources
            .get(KIND_CREDENTIAL, &user_rec.id)
            .await?
        else {
            return Err(DomainError::unauthorized("invalid email or password"));
        };
        let hash = cred_rec
            .payload
            .get("password_hash")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if !self.deps.password_hasher.verify_password(password, hash)? {
            let _ = self
                .audit
                .record(
                    None,
                    None,
                    PublicId::parse_any(&user_rec.id).ok(),
                    AuditCategory::Auth,
                    "auth.login_failed",
                    Some(user_rec.id.clone()),
                    AuditOutcome::Denied,
                    Some("api"),
                    serde_json::json!({}),
                )
                .await;
            return Err(DomainError::unauthorized("invalid email or password"));
        }
        let user: User = serde_json::from_value(user_rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let tokens = self.issue_browser_session(user.clone()).await?;
        let _ = self
            .audit
            .record(
                None,
                None,
                Some(user.id),
                AuditCategory::Auth,
                "auth.login",
                Some(user.id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({}),
            )
            .await;
        Ok(tokens)
    }

    async fn issue_browser_session(&self, user: User) -> DomainResult<AuthSessionTokens> {
        let now = self.deps.clock.now();
        let session_token = hex::encode(self.deps.ids.random_bytes(32));
        let csrf_token = hex::encode(self.deps.ids.random_bytes(24));
        let session_hash = hash_token_sha256(&session_token);
        let csrf_hash = hash_token_sha256(&csrf_token);
        self.deps
            .resources
            .upsert(StoredResource {
                id: session_hash,
                org_id: None,
                project_id: None,
                parent_id: Some(user.id.encode()),
                kind: KIND_SESSION.to_owned(),
                name: None,
                state: Some("active".to_owned()),
                payload: serde_json::json!({
                    "user_id": user.id.encode(),
                    "csrf_token_hash": csrf_hash,
                    "expires_at": (now + Duration::days(30)).to_rfc3339(),
                }),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(AuthSessionTokens {
            user,
            session_token,
            csrf_token,
        })
    }

    pub async fn create_pat(
        &self,
        ctx: &AuthContext,
        name: &str,
    ) -> DomainResult<(PersonalAccessToken, String)> {
        ctx.require_user()?;
        let now = self.deps.clock.now();
        let pat_id = PublicId::new(IdKind::PersonalAccessToken);
        let entropy = self.deps.ids.random_bytes(96);
        let secret = encode_unbiased_secret_from_entropy(&entropy)?;
        let raw_token = format_bearer_token(BearerTokenKind::Pat, &secret)?;
        let token_hash = hash_token_sha256(&raw_token);
        let pat = PersonalAccessToken {
            id: pat_id,
            user_id: ctx.principal_id,
            name: name.trim().to_owned(),
            created_at: now,
            last_used_at: None,
            revoked_at: None,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: pat_id.encode(),
                org_id: None,
                project_id: None,
                parent_id: Some(ctx.principal_id.encode()),
                kind: KIND_PAT.to_owned(),
                name: Some(token_hash),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&pat)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        let _ = self
            .audit
            .record(
                None,
                None,
                Some(ctx.principal_id),
                AuditCategory::Auth,
                "auth.pat_created",
                Some(pat_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"name": pat.name}),
            )
            .await;
        Ok((pat, raw_token))
    }

    pub async fn list_pats(&self, ctx: &AuthContext) -> DomainResult<Vec<PersonalAccessToken>> {
        ctx.require_user()?;
        let rows = self
            .deps
            .resources
            .list(
                KIND_PAT,
                None,
                None,
                Some(&ctx.principal_id.encode()),
                false,
            )
            .await?;
        rows.into_iter()
            .map(|r| {
                serde_json::from_value(r.payload).map_err(|e| DomainError::internal(e.to_string()))
            })
            .collect()
    }

    pub async fn revoke_pat(&self, ctx: &AuthContext, pat_id: PublicId) -> DomainResult<()> {
        ctx.require_user()?;
        let rec = self
            .deps
            .resources
            .get(KIND_PAT, &pat_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("PAT not found"))?;
        if rec.parent_id.as_deref() != Some(&ctx.principal_id.encode()) {
            return Err(DomainError::forbidden("PAT belongs to another user"));
        }
        self.deps
            .resources
            .soft_delete(KIND_PAT, &pat_id.encode())
            .await?;
        let _ = self
            .audit
            .record(
                None,
                None,
                Some(ctx.principal_id),
                AuditCategory::Auth,
                "auth.pat_revoked",
                Some(pat_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({}),
            )
            .await;
        Ok(())
    }

    /// Authenticate a Bearer token (`cobordum_<kind>_v1_...`) enforcing strict OAuth `/mcp` scoping
    /// and zero org-role privilege for `MachineDaemon` tokens.
    pub async fn authenticate_bearer(
        &self,
        raw_token: &str,
        request_path: &str,
    ) -> DomainResult<AuthContext> {
        let parsed = parse_bearer_token(raw_token)?;
        match parsed.kind {
            BearerTokenKind::Oauth => {
                if !(request_path == "/mcp" || request_path.starts_with("/mcp/"))
                    && request_path != "/api/auth/userinfo"
                {
                    return Err(DomainError::forbidden(
                        "OAuth bearer tokens are scoped strictly to /mcp and /api/auth/userinfo",
                    ));
                }
                let Some(mut tok_rec) = self
                    .deps
                    .resources
                    .find_by_name(KIND_OAUTH_TOKEN, None, None, &parsed.sha256_hash_hex)
                    .await?
                else {
                    return Err(DomainError::unauthorized("invalid or revoked oauth token"));
                };
                if let Some(exp_s) = tok_rec
                    .payload
                    .get("expires_at")
                    .and_then(serde_json::Value::as_str)
                    && let Ok(exp) = chrono::DateTime::parse_from_rfc3339(exp_s)
                    && exp.with_timezone(&chrono::Utc) < self.deps.clock.now()
                {
                    let _ = self
                        .deps
                        .resources
                        .hard_delete(KIND_OAUTH_TOKEN, &tok_rec.id)
                        .await;
                    return Err(DomainError::unauthorized("oauth token has expired"));
                }
                let now = self.deps.clock.now();
                if let Some(obj) = tok_rec.payload.as_object_mut() {
                    obj.insert(
                        "last_used_at".to_owned(),
                        serde_json::json!(now.to_rfc3339()),
                    );
                }
                tok_rec.updated_at = now;
                let _ = self.deps.resources.upsert(tok_rec.clone()).await;
                let user_id_str = tok_rec
                    .parent_id
                    .as_deref()
                    .ok_or_else(|| DomainError::unauthorized("corrupt oauth token"))?;
                let user_id = PublicId::parse(IdKind::User, user_id_str)?;
                self.build_auth_context(PrincipalKind::User, user_id, false)
                    .await
            }
            BearerTokenKind::Pat => {
                let Some(mut pat_rec) = self
                    .deps
                    .resources
                    .find_by_name(KIND_PAT, None, None, &parsed.sha256_hash_hex)
                    .await?
                else {
                    return Err(DomainError::unauthorized("invalid or revoked bearer token"));
                };
                let now = self.deps.clock.now();
                if let Ok(mut pat) =
                    serde_json::from_value::<PersonalAccessToken>(pat_rec.payload.clone())
                {
                    pat.last_used_at = Some(now);
                    if let Ok(v) = serde_json::to_value(&pat) {
                        pat_rec.payload = v;
                        pat_rec.updated_at = now;
                        let _ = self.deps.resources.upsert(pat_rec.clone()).await;
                    }
                }
                let user_id_str = pat_rec
                    .parent_id
                    .as_deref()
                    .ok_or_else(|| DomainError::unauthorized("corrupt PAT"))?;
                let user_id = PublicId::parse(IdKind::User, user_id_str)?;
                self.build_auth_context(PrincipalKind::User, user_id, false)
                    .await
            }
            BearerTokenKind::Org => {
                let Some(mut key_rec) = self
                    .deps
                    .resources
                    .find_by_name(KIND_ORG_API_KEY, None, None, &parsed.sha256_hash_hex)
                    .await?
                else {
                    return Err(DomainError::unauthorized("invalid or revoked org API key"));
                };
                let now = self.deps.clock.now();
                if let Ok(mut key) = serde_json::from_value::<OrgApiKey>(key_rec.payload.clone()) {
                    key.last_used_at = Some(now);
                    if let Ok(v) = serde_json::to_value(&key) {
                        key_rec.payload = v;
                        key_rec.updated_at = now;
                        let _ = self.deps.resources.upsert(key_rec.clone()).await;
                    }
                }
                let key_id = PublicId::parse(IdKind::OrgApiKey, &key_rec.id)?;
                self.build_auth_context(PrincipalKind::OrgApiKey, key_id, false)
                    .await
            }
            BearerTokenKind::Daemon => {
                let Some(dt_rec) = self
                    .deps
                    .resources
                    .find_by_name(KIND_DAEMON_TOKEN, None, None, &parsed.sha256_hash_hex)
                    .await?
                else {
                    return Err(DomainError::unauthorized("invalid or revoked daemon token"));
                };
                let machine_id_str = dt_rec
                    .parent_id
                    .as_deref()
                    .ok_or_else(|| DomainError::unauthorized("corrupt daemon token"))?;
                let machine_id = PublicId::parse(IdKind::Machine, machine_id_str)?;
                // H2: Deleted machines immediately lose daemon authentication
                if self
                    .deps
                    .resources
                    .get(crate::platform_service::KIND_MACHINE, machine_id_str)
                    .await?
                    .is_none()
                {
                    return Err(DomainError::unauthorized(
                        "machine has been deleted or revoked",
                    ));
                }
                // MachineDaemons strictly hold ZERO org or project roles!
                Ok(AuthContext {
                    principal_kind: PrincipalKind::MachineDaemon,
                    principal_id: machine_id,
                    has_browser_session: false,
                    org_roles: HashMap::new(),
                    project_roles: HashMap::new(),
                })
            }
        }
    }

    pub async fn logout_session(&self, session_token: &str) -> DomainResult<()> {
        let hash = hash_token_sha256(session_token);
        let _ = self.deps.resources.hard_delete(KIND_SESSION, &hash).await?;
        Ok(())
    }

    /// M4: Mints an AEAD-sealed stateless CSRF token bound to a principal/session ID & expiry.
    pub fn issue_stateless_csrf_token(
        &self,
        principal_id: PublicId,
        ttl_seconds: i64,
    ) -> DomainResult<String> {
        let expires_at = self.deps.clock.now().timestamp() + ttl_seconds.clamp(60, 86_400);
        let payload = serde_json::json!({
            "sub": principal_id.encode(),
            "exp": expires_at,
            "nonce": hex::encode(self.deps.ids.random_bytes(12)),
        });
        let bytes =
            serde_json::to_vec(&payload).map_err(|e| DomainError::internal(e.to_string()))?;
        self.deps
            .secret_crypto
            .seal_stateless_token("csrf-v1", &bytes)
    }

    /// M4: Unseals and verifies a stateless CSRF token bound to `expected_principal_id`.
    pub fn verify_stateless_csrf_token(
        &self,
        expected_principal_id: PublicId,
        token: &str,
    ) -> DomainResult<()> {
        let plaintext = self
            .deps
            .secret_crypto
            .unseal_stateless_token("csrf-v1", token)
            .map_err(|_| {
                DomainError::new(
                    cobordum_domain::error::ErrorCode::CsrfCheckFailed,
                    "invalid stateless CSRF token",
                )
            })?;
        let val: serde_json::Value = serde_json::from_slice(&plaintext).map_err(|_| {
            DomainError::new(
                cobordum_domain::error::ErrorCode::CsrfCheckFailed,
                "corrupt stateless CSRF token",
            )
        })?;
        let sub = val
            .get("sub")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let exp = val
            .get("exp")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let expected_sub = expected_principal_id.encode();
        if sub.len() != expected_sub.len()
            || !bool::from(sub.as_bytes().ct_eq(expected_sub.as_bytes()))
        {
            return Err(DomainError::new(
                cobordum_domain::error::ErrorCode::CsrfCheckFailed,
                "CSRF token principal mismatch",
            ));
        }
        if self.deps.clock.now().timestamp() > exp {
            return Err(DomainError::new(
                cobordum_domain::error::ErrorCode::CsrfCheckFailed,
                "CSRF token has expired",
            ));
        }
        Ok(())
    }

    pub async fn authenticate_session(
        &self,
        session_token: &str,
        csrf_header: Option<&str>,
        is_mutating: bool,
    ) -> DomainResult<AuthContext> {
        let hash = hash_token_sha256(session_token);
        let rec = self
            .deps
            .resources
            .get(KIND_SESSION, &hash)
            .await?
            .ok_or_else(|| DomainError::unauthorized("invalid or expired browser session"))?;
        if let Some(exp_s) = rec
            .payload
            .get("expires_at")
            .and_then(serde_json::Value::as_str)
            && let Ok(exp) = chrono::DateTime::parse_from_rfc3339(exp_s)
            && exp.with_timezone(&chrono::Utc) < self.deps.clock.now()
        {
            let _ = self.deps.resources.hard_delete(KIND_SESSION, &hash).await;
            return Err(DomainError::unauthorized("browser session has expired"));
        }
        if is_mutating {
            let expected_csrf = rec
                .payload
                .get("csrf_token_hash")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let provided_hash = csrf_header.map(hash_token_sha256).unwrap_or_default();
            if !bool::from(subtle::ConstantTimeEq::ct_eq(
                expected_csrf.as_bytes(),
                provided_hash.as_bytes(),
            )) {
                return Err(DomainError::new(
                    cobordum_domain::error::ErrorCode::CsrfCheckFailed,
                    "CSRF token mismatch",
                ));
            }
        }
        let user_id_str = rec
            .parent_id
            .as_deref()
            .ok_or_else(|| DomainError::unauthorized("corrupt session"))?;
        let user_id = PublicId::parse(IdKind::User, user_id_str)?;
        self.build_auth_context(PrincipalKind::User, user_id, true)
            .await
    }

    pub async fn build_auth_context(
        &self,
        principal_kind: PrincipalKind,
        principal_id: PublicId,
        has_browser_session: bool,
    ) -> DomainResult<AuthContext> {
        let pid = principal_id.encode();
        let org_mem_rows = self
            .deps
            .resources
            .list(KIND_ORG_MEMBER, None, None, Some(&pid), false)
            .await?;
        let mut org_roles = HashMap::new();
        for r in org_mem_rows {
            if let Some(oid_s) = r.org_id.as_deref()
                && let Ok(oid) = PublicId::parse(IdKind::Organization, oid_s)
                && let Some(role_v) = r.payload.get("role")
                && let Ok(role) = serde_json::from_value::<OrgRole>(role_v.clone())
                && self.deps.resources.get(KIND_ORG, oid_s).await?.is_some()
            {
                org_roles.insert(oid, role);
            }
        }

        if principal_kind == PrincipalKind::User {
            // Soft-deleted / deactivated users lose all session & PAT access immediately
            if self.deps.resources.get(KIND_USER, &pid).await?.is_none() {
                return Err(DomainError::unauthorized("user account is deactivated"));
            }
        }

        let proj_mem_rows = self
            .deps
            .resources
            .list(KIND_PROJECT_MEMBER, None, None, Some(&pid), false)
            .await?;
        let mut project_roles = HashMap::new();
        for r in proj_mem_rows {
            if let (Some(oid_s), Some(proj_s)) = (r.org_id.as_deref(), r.project_id.as_deref())
                && let (Ok(oid), Ok(proj_id)) = (
                    PublicId::parse(IdKind::Organization, oid_s),
                    PublicId::parse(IdKind::Project, proj_s),
                )
                && org_roles.contains_key(&oid)
                && let Some(role_v) = r.payload.get("role")
                && let Ok(role) = serde_json::from_value::<ProjectRole>(role_v.clone())
            {
                project_roles.insert((oid, proj_id), role);
            }
        }

        Ok(AuthContext {
            principal_kind,
            principal_id,
            has_browser_session,
            org_roles,
            project_roles,
        })
    }

    pub async fn get_me(&self, ctx: &AuthContext) -> DomainResult<User> {
        ctx.require_user()?;
        let rec = self
            .deps
            .resources
            .get(KIND_USER, &ctx.principal_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("user not found"))?;
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))
    }

    pub async fn create_org(
        &self,
        ctx: &AuthContext,
        name: &str,
    ) -> DomainResult<(Organization, Project)> {
        ctx.require_user()?;
        if name.trim().is_empty() {
            return Err(DomainError::validation("organization name cannot be empty"));
        }
        let now = self.deps.clock.now();
        let org_id = PublicId::new(IdKind::Organization);
        let org = Organization {
            id: org_id,
            name: name.trim().to_owned(),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: org_id.encode(),
                org_id: Some(org_id.encode()),
                project_id: None,
                parent_id: None,
                kind: KIND_ORG.to_owned(),
                name: Some(org.name.clone()),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&org)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;

        // Owner membership for creator
        let me = self.get_me(ctx).await?;
        let membership = OrgMembership {
            org_id,
            user_id: me.id,
            role: OrgRole::Owner,
            email: me.email,
            display_name: me.display_name,
            created_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: format!("{}:{}", org_id.encode(), me.id.encode()),
                org_id: Some(org_id.encode()),
                project_id: None,
                parent_id: Some(me.id.encode()),
                kind: KIND_ORG_MEMBER.to_owned(),
                name: None,
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&membership)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;

        // Default project created atomically with org
        let proj_id = PublicId::new(IdKind::Project);
        let project = Project {
            id: proj_id,
            org_id,
            name: "Default".to_owned(),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: proj_id.encode(),
                org_id: Some(org_id.encode()),
                project_id: Some(proj_id.encode()),
                parent_id: Some(org_id.encode()),
                kind: KIND_PROJECT.to_owned(),
                name: Some(project.name.clone()),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&project)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;

        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(proj_id),
                Some(ctx.principal_id),
                AuditCategory::Rbac,
                "org.created",
                Some(org_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"name": org.name}),
            )
            .await;

        Ok((org, project))
    }

    pub async fn list_orgs(&self, ctx: &AuthContext) -> DomainResult<Vec<Organization>> {
        ctx.require_account()?;
        let mut out = Vec::new();
        for org_id in ctx.org_roles.keys() {
            if let Some(rec) = self.deps.resources.get(KIND_ORG, &org_id.encode()).await?
                && let Ok(org) = serde_json::from_value::<Organization>(rec.payload)
            {
                out.push(org);
            }
        }
        Ok(out)
    }

    pub async fn delete_org(&self, ctx: &AuthContext, org_id: PublicId) -> DomainResult<()> {
        ctx.require_org(org_id, Action::OrgOwn)?;
        self.deps
            .resources
            .soft_delete(KIND_ORG, &org_id.encode())
            .await?;
        let _ = self
            .audit
            .record(
                Some(org_id),
                None,
                Some(ctx.principal_id),
                AuditCategory::Rbac,
                "org.deleted",
                Some(org_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({}),
            )
            .await;
        Ok(())
    }

    pub async fn create_project(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        name: &str,
    ) -> DomainResult<Project> {
        ctx.require_org(org_id, Action::OrgManage)?;
        if name.trim().is_empty() {
            return Err(DomainError::validation("project name cannot be empty"));
        }
        let now = self.deps.clock.now();
        let proj_id = PublicId::new(IdKind::Project);
        let project = Project {
            id: proj_id,
            org_id,
            name: name.trim().to_owned(),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: proj_id.encode(),
                org_id: Some(org_id.encode()),
                project_id: Some(proj_id.encode()),
                parent_id: Some(org_id.encode()),
                kind: KIND_PROJECT.to_owned(),
                name: Some(project.name.clone()),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&project)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(project)
    }

    pub async fn list_visible_projects(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
    ) -> DomainResult<Vec<(Project, ProjectAccessSummary)>> {
        ctx.require_org(org_id, Action::OrgRead)?;
        let rows = self
            .deps
            .resources
            .list(KIND_PROJECT, Some(&org_id.encode()), None, None, false)
            .await?;
        let mut out = Vec::new();
        for r in rows {
            if let Ok(proj) = serde_json::from_value::<Project>(r.payload)
                && ctx.can_project(org_id, proj.id, Action::ProjectRead)
            {
                let access = ProjectAccessSummary::for_context(ctx, org_id, proj.id);
                out.push((proj, access));
            }
        }
        Ok(out)
    }

    pub async fn get_project(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
    ) -> DomainResult<Project> {
        ctx.require_project(org_id, project_id, Action::ProjectRead)?;
        let rec = self
            .deps
            .resources
            .get(KIND_PROJECT, &project_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("project not found"))?;
        if rec.org_id.as_deref() != Some(&org_id.encode()) {
            return Err(DomainError::not_found("project not found in org"));
        }
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))
    }

    pub async fn rename_project(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        new_name: &str,
    ) -> DomainResult<Project> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            return Err(DomainError::validation("project name cannot be empty"));
        }
        let mut rec = self
            .deps
            .resources
            .get(KIND_PROJECT, &project_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("project not found"))?;
        if rec.org_id.as_deref() != Some(&org_id.encode()) {
            return Err(DomainError::not_found("project not found in org"));
        }
        let mut project: Project = serde_json::from_value(rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let now = self.deps.clock.now();
        project.name = trimmed.to_owned();
        project.updated_at = now;
        rec.name = Some(project.name.clone());
        rec.payload =
            serde_json::to_value(&project).map_err(|e| DomainError::internal(e.to_string()))?;
        rec.updated_at = now;
        self.deps.resources.upsert(rec).await?;
        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Rbac,
                "project.renamed",
                Some(project_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"name": project.name}),
            )
            .await;
        Ok(project)
    }

    pub async fn list_principal_projects(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        principal_id: PublicId,
    ) -> DomainResult<Vec<(PublicId, ProjectRole)>> {
        ctx.require_org(org_id, Action::OrgRead)?;
        let rows = self
            .deps
            .resources
            .list(
                KIND_PROJECT_MEMBER,
                Some(&org_id.encode()),
                None,
                Some(&principal_id.encode()),
                false,
            )
            .await?;
        let mut out = Vec::new();
        for r in rows {
            if let Some(pid_s) = r.project_id.as_deref()
                && let Ok(pid) = PublicId::parse(IdKind::Project, pid_s)
                && let Some(role_v) = r.payload.get("role")
                && let Ok(role) = serde_json::from_value::<ProjectRole>(role_v.clone())
            {
                out.push((pid, role));
            }
        }
        Ok(out)
    }

    pub async fn update_member_role(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        target_user_id: PublicId,
        new_role: OrgRole,
    ) -> DomainResult<OrgMembership> {
        let actor_role = ctx
            .effective_org_role(org_id)
            .ok_or_else(|| DomainError::forbidden("not a member of this organization"))?;
        let members = self.list_org_members(ctx, org_id).await?;
        let owner_count = members.iter().filter(|m| m.role == OrgRole::Owner).count();
        let target = members
            .into_iter()
            .find(|m| m.user_id == target_user_id)
            .ok_or_else(|| DomainError::not_found("member not found"))?;
        validate_membership_change(actor_role, Some(target.role), Some(new_role), owner_count)?;
        let mut updated = target;
        updated.role = new_role;
        let now = self.deps.clock.now();
        self.deps
            .resources
            .upsert(StoredResource {
                id: format!("{}:{}", org_id.encode(), target_user_id.encode()),
                org_id: Some(org_id.encode()),
                project_id: None,
                parent_id: Some(target_user_id.encode()),
                kind: KIND_ORG_MEMBER.to_owned(),
                name: None,
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&updated)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: updated.created_at,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        let _ = self
            .audit
            .record(
                Some(org_id),
                None,
                Some(ctx.principal_id),
                AuditCategory::Rbac,
                "rbac.member_role_updated",
                Some(target_user_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"new_role": new_role}),
            )
            .await;
        Ok(updated)
    }

    pub async fn list_org_members(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
    ) -> DomainResult<Vec<OrgMembership>> {
        ctx.require_org(org_id, Action::OrgRead)?;
        let rows = self
            .deps
            .resources
            .list(KIND_ORG_MEMBER, Some(&org_id.encode()), None, None, false)
            .await?;
        rows.into_iter()
            .filter_map(|r| serde_json::from_value::<OrgMembership>(r.payload).ok())
            .collect::<Vec<_>>()
            .pipe(Ok)
    }

    pub async fn create_org_api_key(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        name: &str,
        role: OrgRole,
    ) -> DomainResult<(OrgApiKey, String)> {
        ctx.require_org(org_id, Action::OrgManage)?;
        validate_api_key_org_role(role)?;
        let now = self.deps.clock.now();
        let key_id = PublicId::new(IdKind::OrgApiKey);
        let entropy = self.deps.ids.random_bytes(96);
        let secret = encode_unbiased_secret_from_entropy(&entropy)?;
        let raw_token = format_bearer_token(BearerTokenKind::Org, &secret)?;
        let token_hash = hash_token_sha256(&raw_token);
        let key = OrgApiKey {
            id: key_id,
            org_id,
            name: name.trim().to_owned(),
            role,
            created_at: now,
            last_used_at: None,
            revoked_at: None,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: key_id.encode(),
                org_id: Some(org_id.encode()),
                project_id: None,
                parent_id: Some(org_id.encode()),
                kind: KIND_ORG_API_KEY.to_owned(),
                name: Some(token_hash),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&key)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        // Mirror org membership for uniform RBAC evaluation
        self.deps
            .resources
            .upsert(StoredResource {
                id: format!("{}:{}", org_id.encode(), key_id.encode()),
                org_id: Some(org_id.encode()),
                project_id: None,
                parent_id: Some(key_id.encode()),
                kind: KIND_ORG_MEMBER.to_owned(),
                name: None,
                state: Some("active".to_owned()),
                payload: serde_json::json!({"role": role}),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        let _ = self
            .audit
            .record(
                Some(org_id),
                None,
                Some(ctx.principal_id),
                AuditCategory::Auth,
                "auth.org_api_key_created",
                Some(key_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"name": key.name, "role": role}),
            )
            .await;
        Ok((key, raw_token))
    }

    pub async fn update_org_api_key(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        key_id: PublicId,
        new_name: Option<String>,
        new_role: Option<OrgRole>,
    ) -> DomainResult<OrgApiKey> {
        ctx.require_org(org_id, Action::OrgManage)?;
        if let Some(role) = new_role {
            validate_api_key_org_role(role)?;
        }
        let mut rec = self
            .deps
            .resources
            .get(KIND_ORG_API_KEY, &key_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("API key not found"))?;
        if rec.org_id.as_deref() != Some(org_id.encode().as_str()) {
            return Err(DomainError::not_found("API key not found"));
        }
        let mut key: OrgApiKey = serde_json::from_value(rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if let Some(name) = new_name {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(DomainError::validation("API key name cannot be empty"));
            }
            key.name = trimmed.to_owned();
        }
        let now = self.deps.clock.now();
        if let Some(role) = new_role {
            key.role = role;
            // Keep mirrored KIND_ORG_MEMBER in sync with updated role
            self.deps
                .resources
                .upsert(StoredResource {
                    id: format!("{}:{}", org_id.encode(), key_id.encode()),
                    org_id: Some(org_id.encode()),
                    project_id: None,
                    parent_id: Some(key_id.encode()),
                    kind: KIND_ORG_MEMBER.to_owned(),
                    name: None,
                    state: Some("active".to_owned()),
                    payload: serde_json::json!({"role": role}),
                    created_at: key.created_at,
                    updated_at: now,
                    deleted_at: None,
                })
                .await?;
        }
        // IMPORTANT: preserve `rec.name` which stores the SHA-256 token_hash for auth lookup!
        rec.payload =
            serde_json::to_value(&key).map_err(|e| DomainError::internal(e.to_string()))?;
        rec.updated_at = now;
        self.deps.resources.upsert(rec).await?;
        Ok(key)
    }

    pub async fn list_org_api_keys(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
    ) -> DomainResult<Vec<OrgApiKey>> {
        ctx.require_org(org_id, Action::OrgRead)?;
        let rows = self
            .deps
            .resources
            .list(KIND_ORG_API_KEY, Some(&org_id.encode()), None, None, false)
            .await?;
        Ok(rows
            .into_iter()
            .filter_map(|r| serde_json::from_value::<OrgApiKey>(r.payload).ok())
            .collect())
    }

    pub async fn revoke_org_api_key(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        key_id: PublicId,
    ) -> DomainResult<()> {
        ctx.require_org(org_id, Action::OrgManage)?;
        let rec = self
            .deps
            .resources
            .get(KIND_ORG_API_KEY, &key_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("API key not found"))?;
        if rec.org_id.as_deref() != Some(org_id.encode().as_str()) {
            return Err(DomainError::not_found("API key not found"));
        }
        self.deps
            .resources
            .soft_delete(KIND_ORG_API_KEY, &key_id.encode())
            .await?;
        let _ = self
            .deps
            .resources
            .hard_delete(
                KIND_ORG_MEMBER,
                &format!("{}:{}", org_id.encode(), key_id.encode()),
            )
            .await?;
        let _ = self
            .audit
            .record(
                Some(org_id),
                None,
                Some(ctx.principal_id),
                AuditCategory::Auth,
                "auth.org_api_key_revoked",
                Some(key_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({}),
            )
            .await;
        Ok(())
    }

    pub async fn set_project_role(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        principal_id: PublicId,
        role: ProjectRole,
    ) -> DomainResult<()> {
        ctx.require_project(org_id, project_id, Action::ProjectAccessManage)?;
        let proj = self
            .deps
            .resources
            .get(KIND_PROJECT, &project_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("project not found"))?;
        if proj.org_id.as_deref() != Some(org_id.encode().as_str()) {
            return Err(DomainError::not_found("project not found in organization"));
        }
        let now = self.deps.clock.now();
        self.deps
            .resources
            .upsert(StoredResource {
                id: format!("{}:{}", project_id.encode(), principal_id.encode()),
                org_id: Some(org_id.encode()),
                project_id: Some(project_id.encode()),
                parent_id: Some(principal_id.encode()),
                kind: KIND_PROJECT_MEMBER.to_owned(),
                name: None,
                state: Some("active".to_owned()),
                payload: serde_json::json!({"role": role}),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(())
    }

    pub async fn remove_project_role(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        principal_id: PublicId,
    ) -> DomainResult<()> {
        ctx.require_project(org_id, project_id, Action::ProjectAccessManage)?;
        let proj = self
            .deps
            .resources
            .get(KIND_PROJECT, &project_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("project not found"))?;
        if proj.org_id.as_deref() != Some(org_id.encode().as_str()) {
            return Err(DomainError::not_found("project not found in organization"));
        }
        self.deps
            .resources
            .hard_delete(
                KIND_PROJECT_MEMBER,
                &format!("{}:{}", project_id.encode(), principal_id.encode()),
            )
            .await?;
        Ok(())
    }

    pub async fn deactivate_me(&self, ctx: &AuthContext) -> DomainResult<()> {
        ctx.require_browser_session()?;
        // Sole-owner protection: reject deactivating the sole owner of any active organization
        for (&org_id, &role) in &ctx.org_roles {
            if role == OrgRole::Owner
                && self
                    .deps
                    .resources
                    .get(KIND_ORG, &org_id.encode())
                    .await?
                    .is_some()
            {
                let members = self
                    .deps
                    .resources
                    .list(KIND_ORG_MEMBER, Some(&org_id.encode()), None, None, false)
                    .await?;
                let owner_count = members
                    .into_iter()
                    .filter_map(|r| serde_json::from_value::<OrgMembership>(r.payload).ok())
                    .filter(|m| m.role == OrgRole::Owner)
                    .count();
                if owner_count <= 1 {
                    return Err(DomainError::conflict(
                        "cannot deactivate account while sole owner of an active organization; transfer ownership or delete the organization first",
                    ));
                }
            }
        }
        let uid = ctx.principal_id.encode();
        // Revoke all active sessions, PATs, and OAuth tokens immediately
        for sess in self
            .deps
            .resources
            .list(KIND_SESSION, None, None, Some(&uid), false)
            .await?
        {
            let _ = self
                .deps
                .resources
                .soft_delete(KIND_SESSION, &sess.id)
                .await;
        }
        for pat in self
            .deps
            .resources
            .list(KIND_PAT, None, None, Some(&uid), false)
            .await?
        {
            let _ = self.deps.resources.soft_delete(KIND_PAT, &pat.id).await;
        }
        for tok in self
            .deps
            .resources
            .list(KIND_OAUTH_TOKEN, None, None, Some(&uid), false)
            .await?
        {
            let _ = self
                .deps
                .resources
                .soft_delete(KIND_OAUTH_TOKEN, &tok.id)
                .await;
        }
        self.deps.resources.soft_delete(KIND_USER, &uid).await?;
        let _ = self
            .audit
            .record(
                None,
                None,
                Some(ctx.principal_id),
                AuditCategory::Auth,
                "auth.user_deactivated",
                Some(uid),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({}),
            )
            .await;
        Ok(())
    }

    pub async fn remove_org_member(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        target_user_id: PublicId,
    ) -> DomainResult<()> {
        let actor_role = ctx
            .effective_org_role(org_id)
            .ok_or_else(|| DomainError::forbidden("not a member of this organization"))?;
        let members = self.list_org_members(ctx, org_id).await?;
        let owner_count = members.iter().filter(|m| m.role == OrgRole::Owner).count();
        let target = members
            .into_iter()
            .find(|m| m.user_id == target_user_id)
            .ok_or_else(|| DomainError::not_found("member not found"))?;
        validate_membership_change(actor_role, Some(target.role), None, owner_count)?;
        self.deps
            .resources
            .soft_delete(
                KIND_ORG_MEMBER,
                &format!("{}:{}", org_id.encode(), target_user_id.encode()),
            )
            .await?;
        let _ = self
            .audit
            .record(
                Some(org_id),
                None,
                Some(ctx.principal_id),
                AuditCategory::Rbac,
                "rbac.member_removed",
                Some(target_user_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({}),
            )
            .await;
        Ok(())
    }

    pub async fn respond_invitation(
        &self,
        ctx: &AuthContext,
        invitation_id: PublicId,
        accept: bool,
    ) -> DomainResult<OrgInvitation> {
        ctx.require_user()?;
        let me = self.get_me(ctx).await?;
        let rec = self
            .deps
            .resources
            .get(KIND_INVITATION, &invitation_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("invitation not found"))?;
        let mut inv: OrgInvitation = serde_json::from_value(rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if !inv.email.eq_ignore_ascii_case(&me.email) {
            return Err(DomainError::forbidden(
                "invitation is addressed to another user",
            ));
        }
        if inv.status != "pending" {
            return Err(DomainError::conflict("invitation is no longer pending"));
        }
        let now = self.deps.clock.now();
        if inv.expires_at < now {
            return Err(DomainError::new(
                cobordum_domain::error::ErrorCode::Gone,
                "invitation has expired",
            ));
        }
        inv.status = if accept {
            "accepted".to_owned()
        } else {
            "declined".to_owned()
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: inv.id.encode(),
                org_id: Some(inv.org_id.encode()),
                project_id: None,
                parent_id: Some(inv.org_id.encode()),
                kind: KIND_INVITATION.to_owned(),
                name: Some(inv.email.clone()),
                state: Some(inv.status.clone()),
                payload: serde_json::to_value(&inv)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: inv.created_at,
                updated_at: now,
                deleted_at: None,
            })
            .await?;

        if accept {
            let membership = OrgMembership {
                org_id: inv.org_id,
                user_id: me.id,
                role: inv.role,
                email: me.email,
                display_name: me.display_name,
                created_at: now,
            };
            self.deps
                .resources
                .upsert(StoredResource {
                    id: format!("{}:{}", inv.org_id.encode(), me.id.encode()),
                    org_id: Some(inv.org_id.encode()),
                    project_id: None,
                    parent_id: Some(me.id.encode()),
                    kind: KIND_ORG_MEMBER.to_owned(),
                    name: None,
                    state: Some("active".to_owned()),
                    payload: serde_json::to_value(&membership)
                        .map_err(|e| DomainError::internal(e.to_string()))?,
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                })
                .await?;
        }
        Ok(inv)
    }

    pub async fn create_invitation(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        email: &str,
        role: OrgRole,
    ) -> DomainResult<OrgInvitation> {
        let actor_role = ctx
            .effective_org_role(org_id)
            .ok_or_else(|| DomainError::forbidden("not in org"))?;
        validate_membership_change(actor_role, None, Some(role), 1)?;
        let norm = normalize_email(email)?;
        let now = self.deps.clock.now();
        // Reject duplicate pending non-expired invitations for the same email in this org
        let existing_invs = self
            .deps
            .resources
            .list(KIND_INVITATION, Some(&org_id.encode()), None, None, false)
            .await?;
        for r in existing_invs {
            if let Ok(existing) = serde_json::from_value::<OrgInvitation>(r.payload)
                && existing.email.eq_ignore_ascii_case(&norm)
                && existing.status == "pending"
                && existing.expires_at > now
            {
                return Err(DomainError::conflict(
                    "a pending invitation already exists for this email in the organization",
                ));
            }
        }
        let inv = OrgInvitation {
            id: PublicId::new(IdKind::OrgInvitation),
            org_id,
            email: norm.clone(),
            role,
            invited_by: ctx.principal_id,
            status: "pending".to_owned(),
            created_at: now,
            expires_at: now + Duration::days(7),
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: inv.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: None,
                parent_id: Some(org_id.encode()),
                kind: KIND_INVITATION.to_owned(),
                name: Some(norm.clone()),
                state: Some("pending".to_owned()),
                payload: serde_json::to_value(&inv)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        let invite_link = format!(
            "{}/invitations/{}",
            self.deps.config.public_url,
            inv.id.encode()
        );
        self.deps
            .email
            .send_email(
                &norm,
                "You have been invited to a Cobordum organization",
                &invite_link,
            )
            .await?;
        let _ = self
            .audit
            .record(
                Some(org_id),
                None,
                Some(ctx.principal_id),
                AuditCategory::Rbac,
                "rbac.invitation_created",
                Some(inv.id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"email": norm, "role": role}),
            )
            .await;
        Ok(inv)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_actor(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        kind: &str,
        external_id: Option<String>,
        display_name: &str,
        metadata: serde_json::Value,
    ) -> DomainResult<Actor> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        let now = self.deps.clock.now();
        let existing = if let Some(ref ext) = external_id {
            let rows = self
                .deps
                .resources
                .list(
                    KIND_ACTOR,
                    Some(&org_id.encode()),
                    Some(&project_id.encode()),
                    None,
                    false,
                )
                .await?;
            rows.into_iter()
                .filter_map(|r| serde_json::from_value::<Actor>(r.payload).ok())
                .find(|a| a.kind == kind && a.external_id.as_deref() == Some(ext.as_str()))
        } else {
            None
        };
        let (actor_id, created_at) = if let Some(prev) = existing {
            (prev.id, prev.created_at)
        } else {
            (PublicId::new(IdKind::Actor), now)
        };
        let actor = Actor {
            id: actor_id,
            org_id,
            project_id,
            kind: kind.to_owned(),
            external_id,
            display_name: display_name.to_owned(),
            metadata,
            created_at,
            updated_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: actor.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: Some(project_id.encode()),
                parent_id: Some(project_id.encode()),
                kind: KIND_ACTOR.to_owned(),
                name: Some(actor.display_name.clone()),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&actor)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(actor)
    }
}

trait PipeExt: Sized {
    fn pipe<B>(self, f: impl FnOnce(Self) -> B) -> B {
        f(self)
    }
}
impl<T> PipeExt for T {}
