use super::*;
use tokio::sync::Semaphore;

/// Each check fills 19 MiB of memory and a CPU core, so bound them per process.
/// Only existing accounts get here, and each has its own attempt limit.
static PASSWORD_CHECKS: Semaphore = Semaphore::const_new(4);
const PASSWORD_SESSION: Duration = Duration::days(30);
const PASSWORD_CHECK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// Every rejected sign-in takes at least this long. It must exceed a password
/// check, or the response time reveals which addresses are registered.
const REJECTED_LOGIN_TIME: std::time::Duration = std::time::Duration::from_secs(1);

fn has_password(credential: &StoredResource) -> bool {
    credential.payload["password_hash"]
        .as_str()
        .is_some_and(|hash| !hash.is_empty())
}

impl AuthOrgService {
    async fn check_password(&self, password: &str, hash: String) -> DomainResult<bool> {
        let permit = tokio::time::timeout(PASSWORD_CHECK_WAIT, PASSWORD_CHECKS.acquire())
            .await
            .map_err(|_| DomainError::rate_limited("sign-in is busy; try again later", 5))?
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let hasher = Arc::clone(&self.deps.password_hasher);
        let password = password.to_owned();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            hasher.verify_password(&password, &hash)
        })
        .await
        .map_err(|e| DomainError::internal(e.to_string()))?
    }

    pub async fn signup_request(&self, raw_email: &str) -> DomainResult<String> {
        if !self.deps.config.signup_enabled {
            return Err(DomainError::forbidden("signup is disabled"));
        }
        let email = normalize_email(raw_email)?;
        let token = hex::encode(self.deps.ids.random_bytes(24));
        let token_hash = hash_token_sha256(&token);
        let now = self.deps.clock.now();
        let mut tx = self.deps.resources.begin_resource_write().await?;
        tx.insert(&StoredResource {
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
        let entry = self.audit.succeeded(
            None,
            None,
            None,
            AuditCategory::Auth,
            "auth.signup_requested",
            None,
            serde_json::json!({"email": email}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        let link = format!("{}/verify-email#token={token}", self.deps.config.public_url);
        self.deps
            .email
            .send_email(&email, "Verify your Cobordum account", &link)
            .await?;
        Ok(token)
    }

    pub async fn verify_signup_and_create_user(
        &self,
        token: &str,
        password: &str,
        display_name: &str,
    ) -> DomainResult<AuthSessionTokens> {
        if !self.deps.config.signup_enabled {
            return Err(DomainError::forbidden("signup is disabled"));
        }
        let rec = self.verification(token, "signup").await?;
        let email = rec.payload["email"]
            .as_str()
            .ok_or_else(|| DomainError::unauthorized("invalid verification token"))?;
        self.create_account(email, password, display_name, Some(&rec))
            .await
    }

    async fn verification(&self, token: &str, purpose: &str) -> DomainResult<StoredResource> {
        self.deps
            .resources
            .get(KIND_VERIFY_TOKEN, &hash_token_sha256(token))
            .await?
            .filter(|r| {
                r.payload["purpose"] == purpose
                    && r.state.as_deref() == Some("pending")
                    && !self.expired(r)
            })
            .ok_or_else(|| DomainError::unauthorized("invalid or expired verification token"))
    }

    /// The result and duration depend on whether the account exists. Never
    /// expose either to an anonymous caller.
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
        let mut tx = self.deps.resources.begin_resource_write().await?;
        if !tx
            .lock(KIND_USER, &user_rec.id)
            .await?
            .is_some_and(|r| r.name == user_rec.name && r.state.as_deref() == Some("active"))
        {
            return Ok(None);
        }
        // An account of an identity provider must not gain a password that
        // keeps working after the provider has disabled its user.
        if !tx
            .lock(KIND_CREDENTIAL, &user_rec.id)
            .await?
            .is_some_and(|credential| has_password(&credential))
        {
            return Ok(None);
        }
        tx.insert(&StoredResource {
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
        let entry = self.audit.succeeded(
            None,
            None,
            PublicId::parse_any(&user_rec.id).ok(),
            AuditCategory::Auth,
            "auth.password_reset_requested",
            Some(user_rec.id),
            serde_json::json!({"email": email}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        let link = format!(
            "{}/reset-password#token={token}",
            self.deps.config.public_url
        );
        self.deps
            .email
            .send_email(&email, "Reset your Cobordum password", &link)
            .await?;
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
        let rec = self.verification(token, "password_reset").await?;
        let invalid = || DomainError::unauthorized("invalid or expired password reset token");
        let user_id_s = rec.parent_id.as_deref().ok_or_else(invalid)?.to_owned();
        let uid = PublicId::parse(IdKind::User, &user_id_s).map_err(|_| invalid())?;
        let email = rec.payload["email"].as_str().ok_or_else(invalid)?;
        validate_password_policy(new_password, email)?;
        // Hash outside the transaction, then verify every assumption again
        // while holding the same account lock taken by login and token minting.
        let pw_hash = self.deps.password_hasher.hash_password(new_password)?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let account = lock_user(&mut *tx, uid).await?;
        if account.name.as_deref() != Some(email)
            || rec.payload["user_id"] != user_id_s
            || tx.lock(KIND_VERIFY_TOKEN, &rec.id).await?.as_ref() != Some(&rec)
            || self.expired(&rec)
        {
            return Err(invalid());
        }
        let credential = tx
            .lock(KIND_CREDENTIAL, &user_id_s)
            .await?
            .filter(has_password)
            .ok_or_else(invalid)?;
        let now = self.deps.clock.now();
        let mut updated = credential.clone();
        updated.payload =
            serde_json::json!({"password_hash": pw_hash, "generation": self.deps.ids.next_uuid()});
        updated.updated_at = now;
        tx.replace(&credential, &updated).await?;
        // This consumes every pending reset for the account. Device grants
        // issued before the reset also lose their credential generation.
        let filter = ResourceFilter {
            parent_id: Some(&user_id_s),
            ..Default::default()
        };
        for kind in [
            KIND_VERIFY_TOKEN,
            KIND_SESSION,
            KIND_OAUTH_CODE,
            KIND_OAUTH_TOKEN,
        ] {
            remove_rows(&mut *tx, kind, filter, now).await?;
        }
        let entry = self.audit.succeeded(
            None,
            None,
            PublicId::parse_any(&user_id_s).ok(),
            AuditCategory::Auth,
            "auth.password_reset_completed",
            Some(user_id_s),
            serde_json::json!({}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok(())
    }

    /// Direct user creation helper (used by verify_signup and local dev bootstrap/tests).
    pub async fn create_user_with_password(
        &self,
        raw_email: &str,
        password: &str,
        display_name: &str,
    ) -> DomainResult<AuthSessionTokens> {
        self.create_account(raw_email, password, display_name, None)
            .await
    }

    async fn create_account(
        &self,
        raw_email: &str,
        password: &str,
        display_name: &str,
        verification: Option<&StoredResource>,
    ) -> DomainResult<AuthSessionTokens> {
        let email = normalize_email(raw_email)?;
        validate_password_policy(password, &email)?;
        let now = self.deps.clock.now();
        let user_id = PublicId::new(IdKind::User);
        let user = User {
            id: user_id,
            email: email.clone(),
            email_verified: true,
            display_name: if display_name.trim().is_empty() {
                email.clone()
            } else {
                cobordum_domain::identity::normalize_display_name(display_name)?
            },
            created_at: now,
            updated_at: now,
        };
        let pw_hash = self.deps.password_hasher.hash_password(password)?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        if let Some(row) = verification {
            self.consume_code(&mut *tx, row).await?;
        }
        self.insert_user(&mut *tx, &user, Some(pw_hash)).await?;
        let tokens = self
            .issue_browser_session(&mut *tx, user, PASSWORD_SESSION)
            .await?;
        let entry = self.audit.succeeded(
            None,
            None,
            Some(user_id),
            AuditCategory::Auth,
            "auth.user_created",
            Some(user_id.encode()),
            serde_json::json!({}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok(tokens)
    }

    /// Without a password, only another way to sign in opens the account.
    pub(super) async fn insert_user(
        &self,
        tx: &mut dyn ResourceWritePort,
        user: &User,
        password_hash: Option<String>,
    ) -> DomainResult<()> {
        let row = |kind: &str, payload| StoredResource {
            id: user.id.encode(),
            org_id: None,
            project_id: None,
            parent_id: None,
            kind: kind.to_owned(),
            name: Some(user.email.clone()),
            state: Some("active".to_owned()),
            payload,
            created_at: user.created_at,
            updated_at: user.updated_at,
            deleted_at: None,
        };
        tx.insert_unique_name(&row(KIND_USER, serialize(user)?))
            .await?;
        let credential = match password_hash {
            Some(hash) => serde_json::json!({"password_hash": hash}),
            None => serde_json::json!({}),
        };
        tx.insert(&row(KIND_CREDENTIAL, credential)).await
    }

    /// An unknown address costs one lookup and no password check. Otherwise
    /// made-up addresses could keep every account from signing in.
    pub async fn login(&self, raw_email: &str, password: &str) -> DomainResult<AuthSessionTokens> {
        let answer_at = tokio::time::Instant::now() + REJECTED_LOGIN_TIME;
        let result = self.try_login(raw_email, password).await;
        if matches!(&result, Err(error) if error.code == ErrorCode::Unauthorized) {
            tokio::time::sleep_until(answer_at).await;
        }
        result
    }

    async fn try_login(&self, raw_email: &str, password: &str) -> DomainResult<AuthSessionTokens> {
        let invalid = || DomainError::unauthorized("invalid email or password");
        let email = normalize_email(raw_email)?;
        let user = self
            .deps
            .resources
            .find_by_name(KIND_USER, None, None, &email)
            .await?;
        let Some(user_rec) = user else {
            return Err(invalid());
        };
        let Some(cred_rec) = self
            .deps
            .resources
            .get(KIND_CREDENTIAL, &user_rec.id)
            .await?
        else {
            return Err(invalid());
        };
        let hash = cred_rec.payload["password_hash"].as_str();
        let Some(hash) = hash.filter(|hash| !hash.is_empty()) else {
            return Err(invalid());
        };
        let verified = self.check_password(password, hash.to_owned()).await?;
        if !verified {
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
            return Err(invalid());
        }
        let uid = PublicId::parse(IdKind::User, &user_rec.id)?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let account = lock_user(&mut *tx, uid).await?;
        if account.name.as_deref() != Some(&email)
            || cred_rec.state.as_deref() != Some("active")
            || tx.lock(KIND_CREDENTIAL, &account.id).await?.as_ref() != Some(&cred_rec)
        {
            return Err(invalid());
        }
        let user: User = deserialize(&account)?;
        let tokens = self
            .issue_browser_session(&mut *tx, user.clone(), PASSWORD_SESSION)
            .await?;
        let entry = self.audit.succeeded(
            None,
            None,
            Some(user.id),
            AuditCategory::Auth,
            "auth.login",
            Some(user.id.encode()),
            serde_json::json!({}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok(tokens)
    }

    pub(super) async fn issue_browser_session(
        &self,
        tx: &mut dyn ResourceWritePort,
        user: User,
        lifetime: Duration,
    ) -> DomainResult<AuthSessionTokens> {
        let now = self.deps.clock.now();
        let session_token = hex::encode(self.deps.ids.random_bytes(32));
        let csrf_token = hex::encode(self.deps.ids.random_bytes(24));
        let session_hash = hash_token_sha256(&session_token);
        let csrf_hash = hash_token_sha256(&csrf_token);
        tx.insert(&StoredResource {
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
                "expires_at": (now + lifetime).to_rfc3339(),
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
        ctx.require_browser_session()?;
        let now = self.deps.clock.now();
        let pat_id = PublicId::new(IdKind::PersonalAccessToken);
        let entropy = self.deps.ids.random_bytes(96);
        let secret = encode_unbiased_secret_from_entropy(&entropy)?;
        let raw_token = format_bearer_token(BearerTokenKind::Pat, &secret)?;
        let token_hash = hash_token_sha256(&raw_token);
        let pat = PersonalAccessToken {
            id: pat_id,
            user_id: ctx.principal_id,
            name: resource_name(name)?,
            created_at: now,
            last_used_at: None,
            revoked_at: None,
        };
        let mut tx = self.deps.resources.begin_resource_write().await?;
        lock_user(&mut *tx, ctx.principal_id).await?;
        tx.insert(&StoredResource {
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
        let entry = self.audit.succeeded(
            None,
            None,
            Some(ctx.principal_id),
            AuditCategory::Auth,
            "auth.pat_created",
            Some(pat_id.encode()),
            serde_json::json!({"name": pat.name}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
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

    pub async fn revoke_pat(
        &self,
        ctx: &AuthContext,
        pat_id: PublicId,
    ) -> DomainResult<PersonalAccessToken> {
        ctx.require_user()?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        lock_user(&mut *tx, ctx.principal_id).await?;
        let rec = tx
            .lock(KIND_PAT, &pat_id.encode())
            .await?
            .filter(|r| r.parent_id.as_deref() == Some(&ctx.principal_id.encode()))
            .ok_or_else(|| DomainError::not_found("PAT not found"))?;
        let mut pat: PersonalAccessToken = deserialize(&rec)?;
        if pat.id != pat_id || pat.user_id != ctx.principal_id {
            return Err(DomainError::not_found("PAT not found"));
        }
        let now = self.deps.clock.now();
        pat.revoked_at = Some(now);
        tx.remove(&rec, now).await?;
        let entry = self.audit.succeeded(
            None,
            None,
            Some(ctx.principal_id),
            AuditCategory::Auth,
            "auth.pat_revoked",
            Some(pat_id.encode()),
            serde_json::json!({}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok(pat)
    }

    pub async fn logout_session(&self, session_token: &str) -> DomainResult<()> {
        let hash = hash_token_sha256(session_token);
        let _ = self.deps.resources.hard_delete(KIND_SESSION, &hash).await?;
        Ok(())
    }

    /// M4: Mints an AEAD-sealed stateless CSRF token bound to a principal/session ID & expiry.
    #[deprecated(note = "sessions carry their own CSRF token")]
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
    #[deprecated(note = "use authenticate_session")]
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
        if self.deps.clock.now().timestamp() >= exp {
            return Err(DomainError::new(
                cobordum_domain::error::ErrorCode::CsrfCheckFailed,
                "CSRF token has expired",
            ));
        }
        Ok(())
    }
}
